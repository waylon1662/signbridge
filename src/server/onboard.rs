//! SideBridge first-run onboarding wizard (direct + loopback dual mode).
//!
//! Flow (agreed with Nolan + Finch, 2026-12-27):
//!   1. Desktop helper (USB) generates BOTH pairing files — lockdown
//!      (direct, no loopback) and RPPairing (loopback) — and uploads them
//!      with the wizard session token + one-time 6-digit code. The UDID
//!      in the upload locks the session; no Tailscale/IP identification.
//!   2. Wizard guides Apple ID login (existing portal flow, incl. 2FA).
//!   3. Register the device on the Apple developer team (independent
//!      step, not a side effect of installing).
//!   4. Issue the device token the client uses on public HTTPS
//!      (shown once, stored hashed; re-issuing rotates it).
//!   5. Sign SideBridge server-side and hand out an itms-services
//!      install link, with an explicit certificate-revocation
//!      confirmation before signing.
//!
//! Pairing-code status the wizard polls: waiting （配对中） ->
//! ready_to_upload （配对码已核对，完成请上传） -> uploaded （上传完成） ->
//! next steps. Pairing files are AES-GCM encrypted at rest, stored per
//! UDID and per type. Self-hosted per user — keep the wizard page and
//! its session/state endpoints behind your reverse-proxy login (e.g.
//! Authelia). The paths that bypass that login (code verification,
//! pairing upload, helper state/download, install link) rely on their
//! own scoped credentials instead: the one-time code, the helper token
//! (sign state + package download only, returned by both the
//! code-verification and pairing-upload responses), and a
//! download-only install token that is not the session token. The
//! Known-device recovery (SB-X-01/SB-HIST-01): a pairing code
//! alone can never overwrite a known device, and a code-only
//! first registration lands unverified until an administrator
//! confirms it. Overwriting a known (or pending) device requires
//! a verified administrator credential (`X-Helper-Admin-Token`
//! or portal login) plus explicit recovery confirmation bound to
//! the session and UDID (`X-Recover-Known-Device: 1` +
//! `X-Recover-Udid: <UDID>`, or JSON `recoverKnownDevice` /
//! `recoverUdid`); recovery revokes the old device token and is
//! audit-logged. The helper polls GET /onboard/api/state and downloads
//! GET /onboard/api/helper/app.ipa, both with X-Helper-Token;
//! /onboard/api/helper/state and /onboard/api/helper/download are
//! kept as aliases of the same handlers.
//! The proxy must strip client-supplied Remote-* / X-Forwarded-User /
//! X-Auth-Request-* headers on every bypass path, so only its login
//! layer can assert a portal identity.

use std::path::PathBuf;

use axum::{
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::prelude::*;
use isideload::dev::{certificates::CertificatesApi, devices::DevicesApi};
use rand::{Rng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tracing::{info, warn};

use crate::server::{admin, api, auth, helper, ops, sideload, state::AppState};

pub(crate) const SESSION_TTL_SECS: i64 = 2 * 3600;
pub(crate) const PAIRING_UPLOAD_WINDOW_SECS: i64 = 15 * 60;
const PAIRING_MAX_BYTES: usize = 1024 * 1024;
/// The wizard is a dual-mode flow: the helper generates BOTH
/// pairing files (lockdown = direct, rppairing = loopback) in one
/// session batch. Registration / token issuance / signing require
/// the complete verified batch, not whichever single file arrived
/// first (see `require_pairing_complete`).
const PAIRING_TYPES: [&str; 2] = ["lockdown", "rppairing"];
const INSTALL_MAX_DOWNLOADS: i64 = 5;
/// Cap on uncounted Range resumes per install link per window:
/// a resume inside the window after a counted download is free,
/// but not repeatable without bound.
const INSTALL_RESUME_MAX: usize = 64;
const INSTALL_RESUME_WINDOW_SECS: i64 = 15 * 60;
/// Pairing audit trail retention (pruned opportunistically when a
/// wizard session is created).
const AUDIT_RETENTION_SECS: i64 = 730 * 24 * 3600;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/onboard", get(wizard_page))
        .route("/onboard/api/sessions", post(create_session))
        .route(
            "/onboard/api/code-verify",
            post(code_verify).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/onboard/api/helper/state", get(helper_state))
        .route("/onboard/api/helper/download", get(helper_download))
        .route("/onboard/api/helper/app.ipa", get(helper_download))
        .route("/onboard/api/helper/revoke", post(helper_revoke))
        .route(
            "/onboard/api/pairing",
            post(upload_pairing_raw).layer(DefaultBodyLimit::max(PAIRING_MAX_BYTES + 4096)),
        )
        .route(
            "/device/pairing",
            post(upload_pairing_json).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route(
            "/onboard/api/pairing/confirm",
            post(confirm_pairing).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/onboard/api/state", get(session_state))
        .route("/onboard/api/register-team", post(register_team))
        .route(
            "/onboard/api/device-token",
            post(issue_token).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/onboard/api/cert-status", get(cert_status))
        .route(
            "/onboard/api/sign-sb",
            post(sign_sb).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/onboard/install/{token}/manifest.plist", get(manifest))
        .route("/onboard/install/{token}/app.ipa", get(install_ipa))
        // Every onboard response is sensitive (session/helper/
        // device/install tokens, pairing state, signed package):
        // never cacheable, regardless of proxy/gate behaviour.
        .layer(axum::middleware::from_fn(no_store))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    auth::api_error(status, code, message)
}

async fn no_store(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Internal failure: detail goes to the server log (redacted),
/// never to the client — DB/driver errors can carry paths, SQL
/// and constraint internals that are not the caller's business.
fn internal_error(context: &str, err: impl std::fmt::Display) -> Response {
    warn!(
        "Onboard internal error ({context}): {}",
        auth::redact_sensitive(&err.to_string())
    );
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "服务器内部错误，请稍后重试",
    )
}

/// Unauthenticated IP budget, reserved before any body parsing or
/// credential lookup on the bypass paths.
fn unauth_rate_limit(
    headers: &HeaderMap,
    bucket: &str,
    max: usize,
    window: i64,
) -> Result<(), Response> {
    let key = format!("{bucket}:{}", auth::client_ip(headers));
    if auth::rate_limit_reserve(&key, max, window) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "请求太频繁，稍后再试",
        ))
    }
}

#[derive(Clone, Default)]
#[allow(dead_code)] // sign_started_at/helper_token_version loaded for state reporting
struct Session {
    id: String,
    step: String,
    udid: Option<String>,
    device_name: Option<String>,
    bundle_id: Option<String>,
    error: Option<String>,
    created_at: i64,
    pairing_uploaded_at: Option<i64>,
    code_verified_at: Option<i64>,
    code_used_at: Option<i64>,
    signed_version: Option<String>,
    signed_at: Option<i64>,
    signed_sha256: Option<String>,
    sign_started_at: Option<i64>,
    helper_token_version: i64,
    install_token_version: i64,
    pairing_authorization: Option<String>,
    pairing_authorized_udid: Option<String>,
}

const SESSION_COLS: &str = "id, step, udid, device_name, bundle_id, \
     error, created_at, pairing_uploaded_at, code_verified_at, code_used_at, \
     signed_version, signed_at, signed_sha256, sign_started_at, helper_token_version, install_token_version, \
     pairing_authorization, pairing_authorized_udid";

fn row_to_session(row: &sqlx::sqlite::SqliteRow) -> Session {
    Session {
        id: row.get("id"),
        step: row.get("step"),
        udid: row.get("udid"),
        device_name: row.get("device_name"),
        bundle_id: row.get("bundle_id"),
        error: row.get("error"),
        created_at: row.get("created_at"),
        pairing_uploaded_at: row.get("pairing_uploaded_at"),
        code_verified_at: row.get("code_verified_at"),
        code_used_at: row.get("code_used_at"),
        signed_version: row.try_get("signed_version").ok().flatten(),
        signed_at: row.try_get("signed_at").ok().flatten(),
        signed_sha256: row.try_get("signed_sha256").ok().flatten(),
        sign_started_at: row.try_get("sign_started_at").ok().flatten(),
        helper_token_version: row.try_get("helper_token_version").unwrap_or(1),
        install_token_version: row.try_get("install_token_version").unwrap_or(1),
        pairing_authorization: row.try_get("pairing_authorization").ok().flatten(),
        pairing_authorized_udid: row
            .try_get("pairing_authorized_udid")
            .ok()
            .flatten(),
    }
}

/// CSRF gate credential check: a presented onboard/helper token
/// must actually resolve to a live session.
pub(crate) async fn verify_scoped_credential(state: &AppState, headers: &HeaderMap) -> bool {
    if let Some(token) = token_from(headers, None) {
        // Fail closed on DB error too (already logged by the loader).
        if matches!(load_session(state, &token).await, Ok(Some(_))) {
            return true;
        }
    }
    require_helper_session(state, headers).await.is_ok()
}

fn helper_token_label(version: i64) -> String {
    if version <= 1 {
        "onboard-helper".to_string()
    } else {
        format!("onboard-helper:v{version}")
    }
}

fn install_token_label(version: i64) -> String {
    if version <= 1 {
        "onboard-install".to_string()
    } else {
        format!("onboard-install:v{version}")
    }
}

/// Sessions stuck in 'signing' (crash/restart mid-sign, or a sign
/// that never reported back) return to team_registered so the user
/// can retry instead of being locked out forever.
pub async fn recover_signing_sessions(state: &AppState) {
    recover_signing_sessions_inner(state, false).await
}

/// Startup variant (SB-SRV-11): this process just started under the
/// single-instance lock, so no signing runner of ours can be alive;
/// every 'signing' session is a restart leftover and returns to
/// team_registered immediately instead of locking the wizard for
/// 30 minutes. Runtime callers keep the 30-minute stuck bound.
pub async fn recover_signing_sessions_on_startup(state: &AppState) {
    recover_signing_sessions_inner(state, true).await
}

fn signing_recovery_cutoff(startup: bool, now: i64) -> i64 {
    if startup { i64::MAX } else { (now - 30 * 60) * 1_000_000 }
}

async fn recover_signing_sessions_inner(state: &AppState, startup: bool) {
    // sign_started_at is a scaled generation (now * 1e6 + random
    // suffix, REV-01); legacy second-resolution rows are below
    // any scaled cutoff and recover immediately after upgrade.
    let cutoff = signing_recovery_cutoff(startup, auth::now());
    match sqlx::query(
        "UPDATE onboard_sessions SET step = 'team_registered', \
         error = '签名中断（服务器重启或超时），请重新签名' \
         WHERE step = 'signing' AND COALESCE(sign_started_at, created_at) < ?",
    )
    .bind(cutoff)
    .execute(&state.db)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            warn!("Recovered {} stuck signing session(s)", r.rows_affected())
        }
        Ok(_) => {}
        Err(e) => warn!("Signing-session recovery failed: {e}"),
    }
}

/// Session loaders distinguish "no such session" from a DB
/// failure: the latter is a 500, never a disguised 401 that sends
/// the user re-running the helper for a server-side fault.
async fn load_session(state: &AppState, token: &str) -> Result<Option<Session>, Response> {
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE token_hash = ? AND expires_at > ?"
    ))
    .bind(auth::hash_hex(token))
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load onboard session", e))?;
    Ok(row.as_ref().map(row_to_session))
}

async fn load_session_by_id(
    state: &AppState,
    id: &str,
) -> Result<Option<Session>, Response> {
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE id = ? AND expires_at > ?"
    ))
    .bind(id)
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load onboard session by id", e))?;
    Ok(row.as_ref().map(row_to_session))
}

async fn load_session_by_code(
    state: &AppState,
    code: &str,
) -> Result<Option<Session>, Response> {
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE code_hash = ? AND expires_at > ? ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(auth::hash_hex(code.trim()))
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load onboard session by code", e))?;
    Ok(row.as_ref().map(row_to_session))
}

fn token_from(headers: &HeaderMap, query_token: Option<&str>) -> Option<String> {
    headers
        .get("x-onboard-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| query_token.map(|s| s.to_string()))
        .filter(|s| !s.is_empty())
}

async fn require_session(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<Session, Response> {
    let Some(token) = token_from(headers, query_token) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_token_missing",
            "缺少向导会话令牌，请从小助手打开的链接进入",
        ));
    };
    load_session(state, &token).await?.ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_session_expired",
            "向导会话不存在或已过期，请重新运行小助手",
        )
    })
}

fn step_rank(step: &str) -> i64 {
    match step {
        "created" => 0,
        "pairing_uploaded" => 1,
        "identified" | "ts_not_found" | "ts_unavailable" => 2,
        "team_registered" => 3,
        "signing" => 4,
        "signed" => 5,
        _ => 0,
    }
}

/// Advance the wizard step without ever regressing it (a late
/// pairing upload or a re-register must not move a signing or
/// signed session backwards). CAS on the current step so
/// concurrent writers cannot interleave.
async fn set_step(state: &AppState, id: &str, step: &str, error: Option<&str>) {
    set_step_inner(state, id, step, error, false).await
}

/// The one allowed backwards move, signing -> team_registered
/// after a failed/interrupted sign. Only the sign runner may
/// use it, and only for its own attempt generation
/// (`sign_started_at` stamped by the claim CAS): a superseded
/// runner must not regress a newer attempt.
async fn set_step_after_sign_failure(
    state: &AppState,
    id: &str,
    generation: i64,
    error: Option<&str>,
) {
    match sqlx::query(
        "UPDATE onboard_sessions SET step = 'team_registered', error = ? \
         WHERE id = ? AND step = 'signing' AND sign_started_at = ?",
    )
    .bind(error)
    .bind(id)
    .bind(generation)
    .execute(&state.db)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => {}
        Ok(_) => warn!(
            "Onboard sign-failure reset skipped for session {}: attempt {generation} superseded",
            auth::mask_tail(id)
        ),
        Err(e) => warn!(
            "Onboard sign-failure reset failed for session {}: {}",
            auth::mask_tail(id),
            auth::redact_sensitive(&e.to_string())
        ),
    }
}

/// True only while `generation` is still the live signing attempt.
fn sign_completion_allowed(
    step: &str,
    current_generation: Option<i64>,
    generation: i64,
) -> bool {
    step == "signing" && current_generation == Some(generation)
}

async fn set_step_inner(
    state: &AppState,
    id: &str,
    step: &str,
    error: Option<&str>,
    allow_signing_regress: bool,
) {
    // CAS with one re-evaluation: a lost race is logged and
    // re-checked against the fresh step instead of silently
    // dropping the transition (or its error).
    for attempt in 0..2 {
        let current: Option<String> = match sqlx::query_scalar(
            "SELECT step FROM onboard_sessions WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(row) => row,
            Err(e) => {
                warn!(
                    "Onboard set_step read failed for session {}: {}",
                    auth::mask_tail(id),
                    auth::redact_sensitive(&e.to_string())
                );
                return;
            }
        };
        let Some(current) = current else {
            warn!(
                "Onboard set_step skipped: session {} gone (wanted {step})",
                auth::mask_tail(id)
            );
            return;
        };
        let allowed = step_rank(step) >= step_rank(&current)
            || (allow_signing_regress && current == "signing" && step == "team_registered");
        let result = if allowed {
            sqlx::query(
                "UPDATE onboard_sessions SET step = ?, error = ? WHERE id = ? AND step = ?",
            )
            .bind(step)
            .bind(error)
            .bind(id)
            .bind(&current)
            .execute(&state.db)
            .await
        } else if error.is_some() {
            // Still record the error for visibility, keep the step.
            sqlx::query("UPDATE onboard_sessions SET error = ? WHERE id = ? AND step = ?")
                .bind(error)
                .bind(id)
                .bind(&current)
                .execute(&state.db)
                .await
        } else {
            return;
        };
        match result {
            Ok(r) if r.rows_affected() > 0 => return,
            Ok(_) => warn!(
                "Onboard set_step CAS lost for session {} ({current} -> {step}, attempt {})",
                auth::mask_tail(id),
                attempt + 1
            ),
            Err(e) => {
                warn!(
                    "Onboard set_step write failed for session {}: {}",
                    auth::mask_tail(id),
                    auth::redact_sensitive(&e.to_string())
                );
                return;
            }
        }
    }
}

pub(crate) fn sanitize_device_name(raw: Option<&str>) -> Option<String> {
    let name: String = raw?
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    (!name.is_empty()).then_some(name)
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

/// An install link may be hash-healed/handed out only while it
/// was never revoked (hash still stored) and its download budget
/// is not exhausted.
fn install_link_heal_allowed(hash_present: bool, install_downloads: i64) -> bool {
    hash_present && install_downloads < INSTALL_MAX_DOWNLOADS
}

fn pairing_status(session: &Session) -> &'static str {
    if session.pairing_uploaded_at.is_some() {
        "uploaded"
    } else if session.code_verified_at.is_some() {
        "ready_to_upload"
    } else {
        "waiting"
    }
}

/// UDIDs: modern 8hex-16hex or legacy 40 hex, uppercase-normalized
/// (shared strict validator in auth).
fn normalize_udid(raw: &str) -> Option<String> {
    auth::normalize_udid(raw)
}

// ---------------------------------------------------------------------------
// Session creation + pairing-code verification
// ---------------------------------------------------------------------------

async fn create_session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    // Sessions are created from the wizard page, which sits behind the
    // portal login. The desktop helper creates its own through
    // POST /helper/api/onboard/sessions (helper admin token); both go
    // through create_onboard_session. Management channel passes as
    // before.
    if let Err(resp) = auth::require_portal_login(&headers).await {
        return resp;
    }
    let bucket = format!("session:{}", auth::client_ip(&headers));
    if !auth::rate_limit_ok(&bucket, 30, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "创建向导会话太频繁，稍后再试",
        );
    }
    let created = match create_onboard_session(&state).await {
        Ok(c) => c,
        Err(resp) => {
            // Quota is for sessions actually created, not for
            // server-side failures.
            auth::rate_limit_clear(&bucket);
            return resp;
        }
    };
    Json(json!({
        "sessionId": created.id,
        "token": created.token,
        "code": created.code,
        "pairingStatus": "waiting",
        "wizardPath": format!("/onboard?token={}&code={}", created.token, created.code),
        "pairingUploadPath": "/device/pairing",
        "expiresInSecs": SESSION_TTL_SECS,
        "pairingWindowSecs": PAIRING_UPLOAD_WINDOW_SECS,
        "pairingCodeExpiresAt": created.expires_at - SESSION_TTL_SECS + PAIRING_UPLOAD_WINDOW_SECS,
        "expiresAt": created.expires_at,
        "serverTime": auth::now(),
    }))
    .into_response()
}

/// A freshly created wizard session. `token` is the wizard session
/// token (X-Onboard-Token); `code` is the one-time pairing code.
pub(crate) struct CreatedSession {
    pub id: String,
    pub token: String,
    pub code: String,
    pub expires_at: i64,
}

/// Create a wizard session (shared by the portal wizard page and the
/// desktop-helper API). Callers do their own auth + rate limiting.
pub(crate) async fn create_onboard_session(
    state: &AppState,
) -> Result<CreatedSession, Response> {
    // Opportunistic housekeeping: expired sessions and audit
    // events past retention. Best-effort, but failures are logged
    // rather than silently accumulating forever.
    if let Err(e) = sqlx::query("DELETE FROM onboard_sessions WHERE expires_at <= ?")
        .bind(auth::now())
        .execute(&state.db)
        .await
    {
        warn!(
            "Onboard expired-session prune failed: {}",
            auth::redact_sensitive(&e.to_string())
        );
    }
    if let Err(e) = sqlx::query("DELETE FROM pairing_audit_events WHERE created_at < ?")
        .bind(auth::now() - AUDIT_RETENTION_SECS)
        .execute(&state.db)
        .await
    {
        warn!(
            "Pairing audit prune failed: {}",
            auth::redact_sensitive(&e.to_string())
        );
    }

    // The 6-digit code must be unique among live sessions: code-only
    // verification/upload looks the session up by code hash.
    let mut code = String::new();
    let mut code_unique = false;
    for _ in 0..20 {
        code = (0..6)
            .map(|_| char::from_digit(rand::thread_rng().gen_range(0..10), 10).unwrap())
            .collect();
        let clash: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM onboard_sessions WHERE code_hash = ? AND expires_at > ?",
        )
        .bind(auth::hash_hex(&code))
        .bind(auth::now())
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("pairing code clash check", e))?;
        if clash.is_none() {
            code_unique = true;
            break;
        }
    }
    if !code_unique {
        // Exhausted the uniqueness loop: fail loudly instead of
        // proceeding with a code that collides with a live session.
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "pairing_code_unavailable",
            "配对码暂时生成不出来，请稍后重试",
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let token = uuid::Uuid::new_v4().to_string();
    let mut code = code;
    // Download-only install-link token, derived from the server secret
    // and stored hashed; the wizard gets the plaintext back through
    // the portal-logged-in state endpoint once signing finishes. A
    // leaked install link can fetch the package, nothing else.
    let download_token = state.crypto.derive_token("onboard-install", &id);
    let created = auth::now();
    // Unique indexes on code/token hashes backstop the clash check
    // above; on a race, regenerate the code and retry.
    let mut last_err = None;
    for _ in 0..5 {
        let result = sqlx::query(
            "INSERT INTO onboard_sessions \
             (id, token_hash, code_hash, download_token_hash, step, created_at, expires_at) \
             VALUES (?, ?, ?, ?, 'created', ?, ?)",
        )
        .bind(&id)
        .bind(auth::hash_hex(&token))
        .bind(auth::hash_hex(&code))
        .bind(auth::hash_hex(&download_token))
        .bind(created)
        .bind(created + SESSION_TTL_SECS)
        .execute(&state.db)
        .await;
        match result {
            Ok(_) => {
                last_err = None;
                break;
            }
            Err(e) => {
                last_err = Some(e);
                code = (0..6)
                    .map(|_| {
                        char::from_digit(rand::thread_rng().gen_range(0..10), 10).unwrap()
                    })
                    .collect();
            }
        }
    }
    if let Some(e) = last_err {
        return Err(internal_error("create onboard session", e));
    }
    info!("Onboard session {} created", auth::mask_tail(&id));
    Ok(CreatedSession {
        id,
        token,
        code,
        expires_at: created + SESSION_TTL_SECS,
    })
}

#[derive(Deserialize)]
struct CodeVerifyRequest {
    code: String,
}

/// Issue (or re-issue) the scoped helper token for a session and
/// return its plaintext. Derived from the server secret like the
/// install-link token, so the code-verification response and every
/// pairing-upload response hand out the same token — the helper
/// keeps the first one it sees, so rotating on upload would strand
/// it. Only the hash is stored; it expires with the session and is
/// rejected everywhere except the helper state/download handlers.
pub(crate) async fn issue_helper_token(
    state: &AppState,
    session_id: &str,
) -> Result<(String, i64), String> {
    issue_helper_token_retry(state, session_id, false).await
}

/// Helper-token issuance is idempotent (deterministic derived
/// token, CAS on version): a transient DB failure is retried
/// in place instead of stranding the helper — e.g. a pairing
/// upload that already committed must not 500 on token issue
/// and then refuse the retry as already-uploaded.
async fn issue_helper_token_retry(
    state: &AppState,
    session_id: &str,
    code_guard: bool,
) -> Result<(String, i64), String> {
    let mut last_err = String::new();
    for attempt in 0..3 {
        match issue_helper_token_inner(state, session_id, code_guard).await {
            Ok(v) => return Ok(v),
            Err(e) if e == CODE_SPENT_ERR => return Err(e),
            Err(e) => {
                warn!(
                    "Helper token issue failed for session {} (attempt {}): {}",
                    auth::mask_tail(session_id),
                    attempt + 1,
                    auth::redact_sensitive(&e)
                );
                last_err = e;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
    Err(last_err)
}

/// Sentinel error: the pairing code was spent/expired between
/// the caller's check and the token-issuing UPDATE.
const CODE_SPENT_ERR: &str = "pairing_code_used";

/// With `code_guard`, the issuing UPDATE itself carries the
/// code conditions (unused, session unexpired, inside the
/// pairing window) and stamps code_verified_at in the same
/// statement: a pairing upload marking the code used (or the
/// window expiring) between a separate verify-CAS and the issue
/// must not still mint a helper token for a spent code.
async fn issue_helper_token_inner(
    state: &AppState,
    session_id: &str,
    code_guard: bool,
) -> Result<(String, i64), String> {
    let row: Option<(i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT helper_token_version, expires_at, helper_token_expires_at \
         FROM onboard_sessions WHERE id = ?",
    )
    .bind(session_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    let Some((version, expires_at, helper_expires_at)) = row else {
        return Err("onboard session not found".to_string());
    };
    // Revoked (version bumped, hash cleared): re-issuing on the
    // next code-verify/upload would silently undo the revoke.
    // Hand back an empty token; a fresh session is the remedy.
    if version > 1 && helper_expires_at.is_none() {
        let hash_set: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM onboard_sessions WHERE id = ? AND helper_token_hash IS NOT NULL",
        )
        .bind(session_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| e.to_string())?
        .flatten();
        if hash_set.is_none() {
            return Ok((String::new(), 0));
        }
    }
    let token = state
        .crypto
        .derive_token(&helper_token_label(version), session_id);
    // Expiry never extends past the session itself, and re-issuing
    // does not push it out (no sliding renewal via repeat uploads).
    let effective_expiry = helper_expires_at
        .map(|h| h.min(expires_at))
        .unwrap_or(expires_at);
    // CAS on the version read above: a revoke landing between
    // the read and this write bumps the version and clears the
    // hash, and an unconditional update would resurrect the
    // revoked token. Zero rows = revoked (or gone); hand back an
    // empty token like the already-revoked path. With the code
    // guard, zero rows instead means the code was spent/expired
    // in between (or a revoke raced): either way no token is
    // handed out, reported as CODE_SPENT_ERR.
    let now = auth::now();
    let mut query = sqlx::query(if code_guard {
        "UPDATE onboard_sessions SET helper_token_hash = ?, \
         helper_token_expires_at = ?, \
         code_verified_at = COALESCE(code_verified_at, ?) \
         WHERE id = ? AND helper_token_version = ? \
         AND code_used_at IS NULL AND expires_at > ? \
         AND created_at >= ?"
    } else {
        "UPDATE onboard_sessions SET helper_token_hash = ?, \
         helper_token_expires_at = ? WHERE id = ? AND helper_token_version = ?"
    })
    .bind(auth::hash_hex(&token))
    .bind(effective_expiry);
    if code_guard {
        query = query.bind(now);
    }
    query = query.bind(session_id).bind(version);
    if code_guard {
        query = query.bind(now).bind(now - PAIRING_UPLOAD_WINDOW_SECS);
    }
    let updated = query
        .execute(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    if updated.rows_affected() == 0 {
        if code_guard {
            return Err(CODE_SPENT_ERR.to_string());
        }
        return Ok((String::new(), 0));
    }
    Ok((token, (effective_expiry - auth::now()).max(0)))
}

/// Self-revoke: the presented helper token invalidates itself by
/// bumping the token version (derived token changes) and clearing
/// the stored hash.
async fn helper_revoke(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_helper_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match sqlx::query(
        "UPDATE onboard_sessions SET helper_token_version = helper_token_version + 1, \
         helper_token_hash = NULL, helper_token_expires_at = NULL WHERE id = ?",
    )
    .bind(&session.id)
    .execute(&state.db)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            Json(json!({ "ok": true, "revoked": true })).into_response()
        }
        Ok(_) => api_error(
            StatusCode::UNAUTHORIZED,
            "helper_token_invalid",
            "小助手凭证不对或已过期，请重新运行小助手输配对码",
        ),
        Err(e) => internal_error("helper token revoke", e),
    }
}

/// Helper entered the code shown in the wizard: mark it verified so the
/// wizard flips from 配对中 to 完成请上传. Does not hand out the session
/// token; upload still needs the code (and token/device token if held).
/// It does hand out a scoped helper token: the helper may only poll
/// this session's sign state and download the signed package (for USB
/// install + writing the pairing files into Documents). It cannot
/// register the team, issue device tokens, or trigger signing — those
/// stay in the portal-logged-in wizard.
//
// Global pairing-code failure budget (SB-SRV-05): per-IP limits do
// not stop distributed guessing of a 6-digit code. Failures across
// all IPs share one bucket; successes never clear it (an attacker
// must not reset the budget with their own correct code). 100
// failures / 10 min tolerates normal mistyping by a household.
const CODE_GLOBAL_FAILURE_MAX: usize = 100;
const CODE_GLOBAL_FAILURE_WINDOW_SECS: i64 = 600;
fn code_global_budget_ok() -> bool {
    auth::rate_limit_check(
        "code-global-failures",
        CODE_GLOBAL_FAILURE_MAX,
        CODE_GLOBAL_FAILURE_WINDOW_SECS,
    )
}
fn record_code_failure() {
    auth::rate_limit_record_window(
        "code-global-failures",
        CODE_GLOBAL_FAILURE_WINDOW_SECS,
    );
}
fn code_global_rate_limited() -> Response {
    api_error(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "配对码失败次数太多（全局保护），10 分钟后重新生成配对码再试",
    )
}

async fn code_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Reserve the IP attempt BEFORE parsing the body (unauthenticated
    // endpoint: malformed floods must spend budget too) and never
    // clear it on success: clearing would let an attacker spend
    // their own correct code to reset the budget for guessing
    // someone else's 6-digit code.
    if !code_global_budget_ok() {
        return code_global_rate_limited();
    }
    let bucket = format!("code:{}", auth::client_ip(&headers));
    if !auth::rate_limit_reserve(&bucket, 20, 600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "配对码尝试太频繁，10 分钟后再试",
        );
    }
    let req: CodeVerifyRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "请求格式不对")
        }
    };
    if req.code.trim().len() != 6
        || !req.code.trim().bytes().all(|b| b.is_ascii_digit())
    {
        record_code_failure();
        return api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_code_mismatch",
            "一次性配对码不对或已过期，请核对向导页的 6 位数字",
        );
    }
    let session = match load_session_by_code(&state, &req.code).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            record_code_failure();
            return api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_code_mismatch",
                "一次性配对码不对或已过期，请核对向导页的 6 位数字",
            )
        }
        Err(resp) => return resp,
    };
    if session.code_used_at.is_some() {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_code_used",
            "这个配对码已经用过了，请重新生成",
        );
    }
    if auth::now() - session.created_at > PAIRING_UPLOAD_WINDOW_SECS {
        return api_error(
            StatusCode::GONE,
            "pairing_window_expired",
            "配对码已超时（15 分钟），请在向导页重新生成",
        );
    }
    // One guarded UPDATE stamps code_verified_at and issues the
    // helper token atomically under the code conditions (unused,
    // unexpired, in-window): a pairing upload spending the code
    // between the load above and this write cannot still mint a
    // token for a spent code.
    let (helper_token, helper_token_expires_in) =
        match issue_helper_token_retry(&state, &session.id, true).await {
            Ok(v) => v,
            Err(e) if e == CODE_SPENT_ERR => {
                return api_error(
                    StatusCode::CONFLICT,
                    "pairing_code_used",
                    "这个配对码已经用过了或已过期，请重新生成",
                )
            }
            Err(e) => return internal_error("code-verify helper token issue", e),
        };
    Json(json!({
        "ok": true,
        "pairingStatus": "ready_to_upload",
        "helperToken": helper_token,
        "helperTokenExpiresInSecs": helper_token_expires_in,
        "helperStatePath": "/onboard/api/state",
        "helperDownloadPath": "/onboard/api/helper/app.ipa",
    }))
    .into_response()
}

/// Helper token from X-Helper-Token, or Authorization: Bearer (the
/// helper sends both; either is accepted).
fn helper_token_from(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-helper-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// Resolve the session a helper token belongs to. The token is scoped
/// to one session and expires with it (or sooner); it is not a wizard
/// session token and is rejected everywhere else.
async fn require_helper_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Session, Response> {
    let Some(token) = helper_token_from(headers) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "helper_token_missing",
            "缺少小助手凭证（X-Helper-Token），请重新运行小助手输配对码",
        ));
    };
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE helper_token_hash = ? AND helper_token_expires_at > ? \
         AND expires_at > ?"
    ))
    .bind(auth::hash_hex(&token))
    .bind(auth::now())
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("helper session lookup", e))?;
    row.map(|r| row_to_session(&r)).ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "helper_token_invalid",
            "小助手凭证不对或已过期，请重新运行小助手输配对码",
        )
    })
}

/// Helper polls whether the wizard has finished signing.
async fn helper_state(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = unauth_rate_limit(&headers, "helper-state-ip", 900, 600) {
        return resp;
    }
    let session = match require_helper_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // The helper may be the only poller after a crash/restart:
    // run the same stuck-signing recovery the wizard state does,
    // then reload so the response is not the stale 'signing'.
    recover_signing_sessions(&state).await;
    let session = match load_session_by_id(&state, &session.id).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "helper_token_invalid",
                "小助手凭证不对或已过期，请重新运行小助手输配对码",
            )
        }
        Err(resp) => return resp,
    };
    // Scoped view only: no Apple ID, no install/session tokens.
    let (pairing_verified_value, batch) = match &session.udid {
        Some(udid) => {
            let verified = match pairing_verified(&state, udid).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let batch = match pairing_batch_status(&state, &session, udid).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            (verified, batch)
        }
        None => (false, PairingBatch::default()),
    };
    Json(json!({
        "step": session.step,
        "pairingStatus": pairing_status(&session),
        "pairingVerified": pairing_verified_value,
        "pairingComplete": batch.complete_verified(),
        "missingPairingTypes": batch.missing,
        "signed": session.step == "signed",
        "signedAt": session.signed_at,
        "version": session.signed_version,
        "sha256": session.signed_sha256,
        "generation": session.sign_started_at,
        "signGeneration": session.sign_started_at,
        "signStartedAt": session.sign_started_at.map(|g| if g > 1_000_000_000_000 { g / 1_000_000 } else { g }),
        "bundleId": session.bundle_id,
        "deviceName": session.device_name,
        "udidTail": session.udid.as_ref().map(|u| auth::mask_tail(u)),
        "error": session.error.as_deref().map(auth::redact_sensitive),
    }))
    .into_response()
}

/// Helper downloads the signed SideBridge package for USB install.
async fn helper_download(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = unauth_rate_limit(&headers, "helper-download-ip", 120, 600) {
        return resp;
    }
    let session = match require_helper_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.step != "signed" {
        return api_error(
            StatusCode::CONFLICT,
            "job_not_ready",
            "SideBridge 还没签好，先回网页向导完成签名",
        );
    }
    let path = session_dir(&state, &session.id).join("signed.ipa");
    api::stream_file_response(path, "SideBridge.ipa")
        .await
        .unwrap_or_else(|resp| resp)
}

// ---------------------------------------------------------------------------
// Pairing upload: POST /device/pairing (JSON) and the helper's raw upload
// POST /onboard/api/pairing?type=lockdown|rppairing (X-Device-Udid header).
// Both land in store_pairing: encrypted, per UDID, per type.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingUploadRequest {
    udid: String,
    #[serde(rename = "type")]
    pairing_type: String,
    pairing_base64: String,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    code: Option<String>,
    /// Explicit known-device recovery confirmation (SB-X-01).
    /// Only honoured together with a verified administrator
    /// credential and a `recoverUdid` matching the upload UDID.
    #[serde(default)]
    recover_known_device: bool,
    #[serde(default)]
    recover_udid: Option<String>,
}

/// Verified administrator identity for pairing uploads.
#[derive(Clone)]
enum PairingAdmin {
    HelperAdmin(String),
    Portal,
}

impl PairingAdmin {
    fn actor(&self) -> (&'static str, Option<&str>) {
        match self {
            PairingAdmin::HelperAdmin(id) => ("helper_admin", Some(id.as_str())),
            PairingAdmin::Portal => ("portal_admin", None),
        }
    }
    fn rate_key(&self) -> String {
        match self {
            PairingAdmin::HelperAdmin(id) => format!("helper-admin:{id}"),
            PairingAdmin::Portal => "portal".to_string(),
        }
    }
}

/// Authorization presented with one pairing upload.
#[derive(Clone, Default)]
struct PairingUploadAuth {
    admin: Option<PairingAdmin>,
    recover_confirmed: bool,
    recover_udid: Option<String>,
    /// IF-08: Helper's live-ownership claim header. The server
    /// cannot verify it (device is not reachable from here), so it
    /// is recorded in the audit detail as a claim, never trusted
    /// as authorization — admin credential + confirmation remain
    /// the gate for recovery overwrites.
    ownership_claimed: bool,
}

/// Resolve the administrator credential on a pairing upload.
/// A presented `X-Helper-Admin-Token` must verify — an invalid
/// one fails closed instead of silently degrading to code-only.
/// Without it, only the strict built-in admin login counts
/// (E-1, same口径 as SB-SRV-04): management-channel presence
/// or a proxy identity is not an administrator credential, so
/// a tailnet peer / rebound browser cannot confirm a recovery
/// overwrite or mark a pairing verified. Anything else is
/// code-only and can never overwrite a known device.
async fn resolve_pairing_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<PairingAdmin>, Response> {
    if headers.contains_key("x-helper-admin-token") {
        let id = helper::require_helper_admin(state, headers).await?;
        return Ok(Some(PairingAdmin::HelperAdmin(id)));
    }
    if admin::admin_logged_in(headers).await {
        return Ok(Some(PairingAdmin::Portal));
    }
    Ok(None)
}

fn recover_confirmation_from_headers(headers: &HeaderMap) -> (bool, Option<String>) {
    let confirmed = headers
        .get("x-recover-known-device")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false);
    let udid = headers
        .get("x-recover-udid")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (confirmed, udid)
}

/// True when every stored pairing for `udid` is verified and at
/// least one exists. Code-only first registrations are stored
/// unverified (SB-HIST-01) and must be administrator-confirmed
/// (or replaced by a trusted upload) before token issuance,
/// team registration or signing. DB failure is a 500, not a
/// disguised "unverified".
async fn pairing_verified(state: &AppState, udid: &str) -> Result<bool, Response> {
    let counts: Option<(i64, i64)> = sqlx::query_as(
        "SELECT \
           (SELECT COUNT(*) FROM device_pairings WHERE udid = ? AND verified = 1), \
           (SELECT COUNT(*) FROM device_pairings WHERE udid = ? AND verified = 0)",
    )
    .bind(udid)
    .bind(udid)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("pairing verified lookup", e))?;
    Ok(matches!(counts, Some((verified, unverified)) if verified > 0 && unverified == 0))
}

async fn require_pairing_verified(state: &AppState, udid: &str) -> Result<(), Response> {
    if pairing_verified(state, udid).await? {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::CONFLICT,
            "pairing_unverified_confirmation_required",
            "这台设备的配对文件未经管理员确认（仅凭配对码登记）：请管理员核对设备 UDID 尾号后，             在小助手/向导里显式确认，或用小助手管理员登录重新上传双配对，再继续",
        ))
    }
}

/// Completeness of one wizard session's pairing batch. The dual
/// flow generates both files per session; a batch is complete
/// only when BOTH types were uploaded in this session
/// (rows carry the uploading session's id, migration 012;
/// second-resolution timestamps are never used for batch
/// membership) and both are
/// verified. A historical file from an earlier pairing — e.g.
/// the second type not yet re-uploaded during a recovery — does
/// not complete the batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PairingBatch {
    present: Vec<String>,
    missing: Vec<&'static str>,
    unverified: Vec<String>,
}

impl PairingBatch {
    fn complete_verified(&self) -> bool {
        self.missing.is_empty() && self.unverified.is_empty() && !self.present.is_empty()
    }
}

/// Pure batch evaluation over `(pairing_type, verified)` rows
/// already scoped to the session batch.
fn evaluate_pairing_batch(rows: &[(String, i64)]) -> PairingBatch {
    let mut batch = PairingBatch::default();
    for pairing_type in PAIRING_TYPES {
        match rows.iter().find(|(t, _)| t.as_str() == pairing_type) {
            Some((_, verified)) => {
                batch.present.push(pairing_type.to_string());
                if *verified == 0 {
                    batch.unverified.push(pairing_type.to_string());
                }
            }
            None => batch.missing.push(pairing_type),
        }
    }
    batch
}

/// Batch membership is exact session association (migration
/// 012), never a timestamp window: a row uploaded by another
/// session in the same second, or a historical row with NULL
/// session_id, cannot complete this session's batch.
const PAIRING_BATCH_SQL: &str = "SELECT pairing_type, verified FROM device_pairings \
     WHERE udid = ? AND session_id = ? ORDER BY pairing_type";

async fn pairing_batch_status(
    state: &AppState,
    session: &Session,
    udid: &str,
) -> Result<PairingBatch, Response> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        PAIRING_BATCH_SQL,
    )
    .bind(udid)
    .bind(&session.id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("pairing batch lookup", e))?;
    Ok(evaluate_pairing_batch(&rows))
}

/// Gate for team registration / device-token issuance / signing:
/// the session batch must be complete (both types) and verified.
/// Partial recovery therefore stays explicitly incomplete — the
/// old token is already revoked, but nothing new is issued until
/// the second file lands and is verified/confirmed.
async fn require_pairing_complete(
    state: &AppState,
    session: &Session,
    udid: &str,
) -> Result<(), Response> {
    let batch = pairing_batch_status(state, session, udid).await?;
    if !batch.missing.is_empty() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "pairing_incomplete",
            format!(
                "双配对还没传齐（缺 {}）：小助手需在本会话上传 lockdown + rppairing 两份配对文件后才能继续",
                batch.missing.join("、")
            ),
        ));
    }
    if !batch.unverified.is_empty() {
        return require_pairing_verified(state, udid).await;
    }
    Ok(())
}

/// In-transaction device-token recheck verdict (P1-O1).
#[derive(Debug, PartialEq, Eq)]
enum DeviceTokenRecheck {
    Ok,
    /// Token row gone/revoked/expired at recheck time — e.g. a
    /// known-device recovery revoked it after the fast-fail
    /// check outside the transaction.
    Invalid,
    UdidMismatch,
}

fn device_token_recheck(row_udid: Option<&str>, udid: &str) -> DeviceTokenRecheck {
    match row_udid {
        Some(bound) if bound == udid => DeviceTokenRecheck::Ok,
        Some(_) => DeviceTokenRecheck::UdidMismatch,
        None => DeviceTokenRecheck::Invalid,
    }
}

/// Resolve the wizard session for a pairing upload from, in order:
/// session token, one-time code, or device token + code (re-pairing).
/// Returns the session, the UDID a presented device token is bound
/// to, and that token's hash. The check here is only a fast fail:
/// `store_pairing` re-verifies the hash inside its BEGIN IMMEDIATE
/// transaction (P1-O1), because a recovery can revoke the token
/// between this check and the overwrite.
async fn pairing_session(
    state: &AppState,
    headers: &HeaderMap,
    code_hint: Option<&str>,
) -> Result<(Session, Option<String>, Option<String>, PairingUploadAuth), Response> {
    // Administrator credential first: an invalid helper-admin
    // token fails closed before any pairing-code budget is spent.
    let admin = resolve_pairing_admin(state, headers).await?;
    let (recover_confirmed, recover_udid) = recover_confirmation_from_headers(headers);
    let upload_auth = PairingUploadAuth {
        admin,
        recover_confirmed,
        recover_udid,
        ownership_claimed: headers
            .get("x-device-ownership-verified")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false),
    };
    let ip = auth::client_ip(headers);
    let code = headers
        .get("x-onboard-code")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .or_else(|| code_hint.map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());
    // Pairing upload always requires the one-time code, session token
    // or not (client contract: X-Onboard-Code header or JSON `code`).
    let Some(code) = code else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "pairing_code_missing",
            "缺少一次性配对码：请带 X-Onboard-Code 头或 JSON code 字段（向导页显示的 6 位数字），有会话令牌也要带",
        ));
    };

    // A presented device token must always be valid (fast fail;
    // authoritative recheck happens in the store transaction).
    // Queried here rather than via auth::verify_device_token so a
    // DB failure is a 500, not a disguised 401.
    let mut token_udid = None;
    let mut token_hash = None;
    if let Some(token) = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let hash = auth::hash_hex(&token);
        let bound: Option<String> = sqlx::query_scalar(
            "SELECT udid FROM device_tokens WHERE token_hash = ? \
             AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(&hash)
        .bind(auth::now())
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("device token lookup", e))?;
        match bound {
            Some(udid) => {
                token_udid = Some(udid);
                token_hash = Some(hash);
            }
            None => {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "device_token_invalid",
                    "设备令牌不对或已被更换",
                ))
            }
        }
    }

    if let Some(token) = token_from(headers, None) {
        let session = load_session(state, &token).await?.ok_or_else(|| {
            api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_session_expired",
                "向导会话不存在或已过期，请重新运行小助手",
            )
        })?;
        // Same failure budget as code-only verification, keyed by
        // both IP and session: holding a session token must not
        // allow unlimited guessing of the 6-digit code.
        let ip_bucket = format!("code:{ip}");
        let session_bucket = format!("code-session:{}", session.id);
        // Atomic pair (REV-18): rejection by either bucket must
        // not consume the other.
        if !auth::rate_limit_reserve_pair(&ip_bucket, 20, 600, &session_bucket, 20, 600) {
            return Err(api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "配对码尝试太频繁，10 分钟后再试",
            ));
        }
        // Code is mandatory and cross-checked against the session.
        let ok: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM onboard_sessions WHERE id = ? AND code_hash = ?",
        )
        .bind(&session.id)
        .bind(auth::hash_hex(&code))
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("pairing code cross-check", e))?;
        if ok.is_none() {
            record_code_failure();
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_code_mismatch",
                "一次性配对码不对，请核对向导页/小助手显示的 6 位数字（X-Onboard-Code 头或 JSON code 字段）",
            ));
        }
        // Only the session bucket clears; the shared IP bucket
        // must not be resettable with one's own correct code.
        auth::rate_limit_clear(&session_bucket);
        return Ok((session, token_udid, token_hash, upload_auth));
    }

    // No session token: the one-time code itself is the credential.
    if !code_global_budget_ok() {
        return Err(code_global_rate_limited());
    }
    let bucket = format!("code:{ip}");
    if !auth::rate_limit_reserve(&bucket, 20, 600) {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "配对码尝试太频繁，10 分钟后再试",
        ));
    }
    let session = match load_session_by_code(state, &code).await? {
        Some(session) => session,
        None => {
            record_code_failure();
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_code_mismatch",
                "一次性配对码不对或已过期，请核对向导页的 6 位数字",
            ));
        }
    };
    // IP bucket intentionally not cleared (see code_verify).
    Ok((session, token_udid, token_hash, upload_auth))
}

async fn store_pairing(
    state: &AppState,
    session: &Session,
    token_udid: Option<&str>,
    token_hash: Option<&str>,
    upload_auth: &PairingUploadAuth,
    udid_raw: &str,
    pairing_type: &str,
    bytes: &[u8],
    device_name: Option<&str>,
) -> Response {
    let Some(udid) = normalize_udid(udid_raw) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "udid_invalid",
            "UDID 格式不对，请核对设备 UDID",
        );
    };
    if pairing_type != "lockdown" && pairing_type != "rppairing" {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "type 只能是 lockdown 或 rppairing",
        );
    }
    if let Some(bound) = token_udid {
        if bound != udid {
            return api_error(
                StatusCode::FORBIDDEN,
                "device_token_udid_mismatch",
                "设备令牌绑定的不是这台设备",
            );
        }
    }
    // Recovery confirmation is bound to this UDID and only means
    // anything with a verified administrator credential; a
    // pairing code can never confirm its own overwrite.
    if upload_auth.recover_confirmed {
        if upload_auth.admin.is_none() {
            return api_error(
                StatusCode::FORBIDDEN,
                "pairing_recovery_admin_required",
                "覆盖已登记设备需要管理员凭据（小助手管理员登录或管理员密码登录门户，仅管理通道/代理身份不够），配对码不能覆盖",
            );
        }
        match upload_auth
            .recover_udid
            .as_deref()
            .and_then(normalize_udid)
        {
            Some(confirmed) if confirmed == udid => {}
            _ => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "pairing_recovery_udid_mismatch",
                    "恢复确认绑定的 UDID 与本次上传的设备不一致，请核对设备后重新确认",
                )
            }
        }
        // Recovery attempts are rare and destructive (old token
        // revoked): budget them per administrator + device, but
        // count one wizard session + UDID only once. A recovery
        // uploads two pairing files (lockdown + rppairing); the
        // old per-file counting burned two slots per recovery and
        // could 429 the second file — or a retry after the first
        // file succeeded and the second failed — leaving the
        // device half-recovered with its old token already
        // revoked. Retries inside the same session are admitted;
        // each fresh session still counts against the budget.
        let actor_key = upload_auth
            .admin
            .as_ref()
            .map(|a| a.rate_key())
            .unwrap_or_default();
        // Per-session attempt cap (same-session retries are free
        // of the recovery budget, but not unbounded) counted
        // atomically with the once-per-session recovery budget
        // (REV-18): rejection by either consumes neither.
        if !auth::rate_limit_ok_attempt_and_once_per(
            &format!("pairing-recovery-attempts:{}:{udid}", session.id),
            10,
            &format!("pairing-recovery:{actor_key}:{udid}"),
            &format!("pairing-recovery-session:{}:{udid}", session.id),
            5,
            3600,
        ) {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "pairing_recovery_rate_limited",
                "已知设备恢复尝试太频繁，请稍后再试或重新生成配对码",
            );
        }
    }
    if let Some(locked) = &session.udid {
        if locked != &udid {
            return api_error(
                StatusCode::CONFLICT,
                "udid_locked",
                "这个向导会话已经锁定另一台设备，请重新生成配对码",
            );
        }
    }
    if auth::now() - session.created_at > PAIRING_UPLOAD_WINDOW_SECS {
        return api_error(
            StatusCode::GONE,
            "pairing_window_expired",
            "配对文件上传已超时（15 分钟），请重新生成配对码",
        );
    }
    if bytes.is_empty() || bytes.len() > PAIRING_MAX_BYTES {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "配对文件为空或过大");
    }
    // Lockdown records embed their device UDID: cross-check it
    // against the declared UDID so another device's file cannot be
    // stored under this UDID (absent key is fine, it is optional).
    // RemotePairing files carry no UDID key, so the same check is a
    // no-op there unless a stray mismatched key is present.
    let validated = if pairing_type == "lockdown" {
        sideload::validate_lockdown_pairing_bytes_for_udid(bytes, &udid)
    } else {
        sideload::validate_pairing_bytes(bytes)
            .and_then(|()| sideload::check_embedded_udid_matches(bytes, &udid))
    };
    if let Err(e) = validated {
        return api_error(
            StatusCode::BAD_REQUEST,
            "pairing_invalid",
            format!("配对文件格式不对：{}", auth::redact_sensitive(&e.to_string())),
        );
    }

    // Issue the helper token BEFORE the store transaction: it is
    // deterministic/idempotent, and a failure here leaves nothing
    // stored, so the helper can simply retry the upload. Issuing
    // only after commit could 500 a stored pairing whose retry is
    // then refused as already-uploaded, stranding the helper.
    let (helper_token, helper_token_expires_in) =
        match issue_helper_token(state, &session.id).await {
            Ok(v) => v,
            Err(e) => return internal_error("pairing-upload helper token issue", e),
        };

    // All three writes (device_pairings, devices row, session) in
    // one immediate transaction with in-tx re-validation: concurrent
    // same-type uploads serialize, and a failure anywhere rolls
    // everything back instead of leaving half-stored state.
    let clean_name = sanitize_device_name(device_name);
    // `advance` is computed inside the transaction from the fresh
    // row: the pre-transaction snapshot may already be stale (e.g.
    // signing finished meanwhile) and must not regress the step.
    let enc_pairing = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_pairing(&udid, pairing_type),
        bytes,
    );
    let enc_device = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_device_pairing(&udid),
        bytes,
    );
    let enc_session = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_onboard_pairing(&session.id),
        bytes,
    );
    // (step, recovered_known_device, revoked_token_count,
    //  stored_verified, authorization tier, revoked_other_sessions,
    //  batch_complete_verified, missing_pairing_types)
    type StoreOutcome = (String, bool, u64, bool, String, u64, bool, Vec<&'static str>);
    let tx_result: Result<StoreOutcome, Response> = async {
        // Real sqlx transaction, not manual BEGIN on a pooled
        // connection: if COMMIT/ROLLBACK fails, sqlx does not hand
        // a still-in-transaction connection back to the pool for
        // the next borrower to inherit.
        let mut conn = state
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| internal_error("pairing store", e))?;
        let inner: Result<StoreOutcome, Response> = async {
            // Re-read the session inside the transaction (CAS).
            let row = sqlx::query(&format!(
                "SELECT {SESSION_COLS} FROM onboard_sessions WHERE id = ? AND expires_at > ?"
            ))
            .bind(&session.id)
            .bind(auth::now())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| internal_error("pairing store", e))?;
            let Some(row) = row else {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "onboard_session_expired",
                    "向导会话不存在或已过期，请重新运行小助手",
                ));
            };
            let fresh = row_to_session(&row);
            // REV-10: pairing window rechecked in-tx with the
            // fresh row; the pre-tx snapshot check can be crossed
            // while waiting on token issue / DB write lock.
            if auth::now() - fresh.created_at > PAIRING_UPLOAD_WINDOW_SECS {
                return Err(api_error(
                    StatusCode::GONE,
                    "pairing_window_expired",
                    "配对文件上传已超时（15 分钟），请重新生成配对码",
                ));
            }
            let advance = matches!(
                fresh.step.as_str(),
                "created"
                    | "pairing_uploaded"
                    | "identified"
                    | "ts_not_found"
                    | "ts_unavailable"
            );
            let mut result_step = if advance {
                "identified".to_string()
            } else {
                fresh.step.clone()
            };
            if let Some(locked) = &fresh.udid {
                if locked != &udid {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "udid_locked",
                        "这个向导会话已经锁定另一台设备，请重新生成配对码",
                    ));
                }
            }
            // P1-O1: re-verify a presented device token INSIDE this
            // BEGIN IMMEDIATE transaction, by hash, bound UDID and
            // not revoked/expired. The pairing_session check was
            // only a fast fail: a known-device recovery committing
            // between it and here revokes the old token, and that
            // token must not then overwrite the pairing as trusted.
            // BEGIN IMMEDIATE serializes against the recovery's own
            // transaction, so exactly one of them wins.
            if let Some(hash) = token_hash {
                let bound: Option<String> = sqlx::query_scalar(
                    "SELECT udid FROM device_tokens WHERE token_hash = ? \
                     AND revoked_at IS NULL \
                     AND (expires_at IS NULL OR expires_at > ?)",
                )
                .bind(hash)
                .bind(auth::now())
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| internal_error("device token in-tx recheck", e))?;
                match device_token_recheck(bound.as_deref(), &udid) {
                    DeviceTokenRecheck::Ok => {
                        // Throttled last-used stamp, same tx.
                        sqlx::query(
                            "UPDATE device_tokens SET last_used_at = ? WHERE udid = ? \
                             AND (last_used_at IS NULL OR last_used_at < ?)",
                        )
                        .bind(auth::now())
                        .bind(&udid)
                        .bind(auth::now() - 60)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| internal_error("device token last-used stamp", e))?;
                    }
                    DeviceTokenRecheck::UdidMismatch => {
                        return Err(api_error(
                            StatusCode::FORBIDDEN,
                            "device_token_udid_mismatch",
                            "设备令牌绑定的不是这台设备",
                        ));
                    }
                    DeviceTokenRecheck::Invalid => {
                        return Err(api_error(
                            StatusCode::UNAUTHORIZED,
                            "device_token_invalid",
                            "设备令牌不对或已被撤销（可能刚完成已知设备恢复），请重新配对",
                        ));
                    }
                }
            } else if token_udid.is_some() {
                // Fast-fail said a token was presented but no hash
                // reached the transaction: fail closed.
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "device_token_invalid",
                    "设备令牌不对或已被更换",
                ));
            }
            // Ownership / recovery authorization (SB-X-01 +
            // SB-HIST-01). Structural validation alone does not
            // prove the pairing belongs to the claimed UDID:
            //  - a pairing code alone NEVER overwrites a known
            //    device (verified registration) or a pending
            //    unverified one;
            //  - overwriting either requires a verified
            //    administrator credential plus explicit recovery
            //    confirmation bound to this session + UDID
            //    (validated before the transaction);
            //  - a code-only first registration is stored
            //    unverified and cannot issue tokens / register /
            //    sign until an administrator confirms it or a
            //    trusted upload replaces it;
            //  - the second pairing type in the same session
            //    continues the first upload's authorization tier,
            //    but an administrator/device-token tier must
            //    present that credential again, so a leaked code
            //    cannot complete a trusted session with a fake
            //    second file.
            let (known_verified, known_any): (i64, i64) = sqlx::query_as(
                "SELECT \
                   (SELECT COUNT(*) FROM device_pairings WHERE udid = ? AND verified = 1) + \
                   (SELECT COUNT(*) FROM devices WHERE udid = ? AND pairing_verified = 1), \
                   (SELECT COUNT(*) FROM device_pairings WHERE udid = ?) + \
                   (SELECT COUNT(*) FROM devices WHERE udid = ?)",
            )
            .bind(&udid)
            .bind(&udid)
            .bind(&udid)
            .bind(&udid)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| {
                internal_error("pairing store", e)
            })?;
            let existing_same: Option<(Option<String>, i64)> = sqlx::query_as(
                "SELECT session_id, verified FROM device_pairings \
                 WHERE udid = ? AND pairing_type = ?",
            )
            .bind(&udid)
            .bind(pairing_type)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| {
                internal_error("pairing store", e)
            })?;
            let trusted = upload_auth.admin.is_some()
                || token_udid == Some(udid.as_str());
            let mut authorization: &str = if token_udid == Some(udid.as_str()) {
                "device_token"
            } else if upload_auth.admin.is_some() {
                "admin"
            } else {
                "code_only"
            };
            let continuation_ok = fresh.udid.as_deref() == Some(udid.as_str())
                && fresh.pairing_authorized_udid.as_deref() == Some(udid.as_str())
                && match fresh.pairing_authorization.as_deref() {
                    Some("admin") | Some("admin_recovery") | Some("admin_confirmed") => {
                        upload_auth.admin.is_some()
                    }
                    Some("device_token") => token_udid == Some(udid.as_str()),
                    // Code-only continuation may only complete its
                    // own unverified registration.
                    Some("code_only") => known_verified == 0,
                    _ => false,
                };
            let mut recovered_known_device = false;
            if token_udid != Some(udid.as_str()) && !continuation_ok && known_any > 0 {
                if upload_auth.admin.is_none() {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "pairing_device_known",
                        "这台设备已在服务器登记，配对码不能覆盖它的配对文件；                         请在小助手里以管理员登录走「已知设备恢复」并显式确认，                         或用设备令牌重新配对，或在管理页重新导入配对文件",
                    ));
                }
                if !upload_auth.recover_confirmed {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "pairing_recovery_confirmation_required",
                        "这台设备已在服务器登记：覆盖它的配对文件并撤销旧设备令牌前，                         必须显式确认恢复（带恢复确认标志并绑定该设备 UDID）",
                    ));
                }
                recovered_known_device = true;
                authorization = "admin_recovery";
            }
            // Administrator + explicit confirmation replacing an
            // existing same-type file (e.g. a pending fake uploaded
            // earlier in this session) is also a recovery overwrite.
            if upload_auth.admin.is_some()
                && upload_auth.recover_confirmed
                && existing_same.is_some()
                && token_udid != Some(udid.as_str())
            {
                recovered_known_device = true;
                authorization = "admin_recovery";
            }
            if recovered_known_device {
                // Recovery invalidates any earlier sign in this
                // session too: back to identified, re-register and
                // re-sign with the new pairing.
                result_step = "identified".to_string();
            }
            // Repeat upload of the same type in one session must not
            // silently overwrite (code may have leaked after the real
            // upload). Device-token re-pairing and confirmed
            // administrator recovery still work.
            // Trusted (administrator) same-session retry is the
            // recovery path for a half-uploaded batch (IF-02):
            // re-uploading both types in the same session must
            // work. Code-only repeats stay blocked (leaked code).
            if fresh.code_used_at.is_some()
                && token_udid != Some(udid.as_str())
                && !recovered_known_device
                && upload_auth.admin.is_none()
            {
                if let Some((existing_session, _)) = existing_same {
                    // Exact session association, not a timestamp
                    // window: an old row from the same second is
                    // not this session's upload, and this
                    // session's row is caught at any later time.
                    if existing_session.as_deref() == Some(session.id.as_str()) {
                        return Err(api_error(
                            StatusCode::CONFLICT,
                            "pairing_already_uploaded",
                            "这台设备的配对文件已上传过；要重新配对请重新生成配对码",
                        ));
                    }
                }
            }
            // Recovery revokes the old device token in the same
            // transaction as the overwrite: the old token and the
            // new pairing must never be valid together. It also
            // revokes every OTHER session bound to this UDID —
            // wizard session, helper token and install link — so a
            // pre-recovery session cannot keep polling, downloading
            // or handing out its install link afterwards. A signing
            // step there is regressed so its runner's completion
            // CAS cannot resurrect a signed state.
            let mut revoked_tokens: u64 = 0;
            let mut revoked_sessions: u64 = 0;
            if recovered_known_device {
                let revoked = sqlx::query(
                    "UPDATE device_tokens SET revoked_at = ? \
                     WHERE udid = ? AND revoked_at IS NULL",
                )
                .bind(auth::now())
                .bind(&udid)
                .execute(&mut *conn)
                .await
                .map_err(|e| internal_error("recovery device-token revoke", e))?;
                revoked_tokens = revoked.rows_affected();
                let others = sqlx::query(
                    "UPDATE onboard_sessions SET \
                     expires_at = MIN(expires_at, ?), \
                     helper_token_version = helper_token_version + 1, \
                     helper_token_hash = NULL, helper_token_expires_at = NULL, \
                     install_token_version = install_token_version + 1, \
                     download_token_hash = NULL, \
                     step = CASE WHEN step IN ('signing', 'signed') \
                                 THEN 'identified' ELSE step END, \
                     error = '这台设备已被管理员恢复，旧会话已撤销' \
                     WHERE udid = ? AND id != ?",
                )
                .bind(auth::now())
                .bind(&udid)
                .bind(&session.id)
                .execute(&mut *conn)
                .await
                .map_err(|e| internal_error("recovery other-session revoke", e))?;
                revoked_sessions = others.rows_affected();
            }
            sqlx::query(
                "INSERT INTO device_pairings \
                 (udid, pairing_type, pairing_blob, updated_at, verified, session_id) \
                 VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(udid, pairing_type) DO UPDATE SET \
                 pairing_blob = excluded.pairing_blob, \
                 updated_at = excluded.updated_at, verified = excluded.verified, \
                 session_id = excluded.session_id",
            )
            .bind(&udid)
            .bind(pairing_type)
            .bind(&enc_pairing)
            .bind(auth::now())
            .bind(trusted as i64)
            .bind(&session.id)
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("pairing store", e))?;

            if pairing_type == "rppairing" {
                let name = clean_name
                    .clone()
                    .or_else(|| fresh.device_name.clone())
                    .unwrap_or_else(|| format!("设备 {}", auth::mask_tail(&udid)));
                let existing: Option<(String, String)> =
                    sqlx::query_as("SELECT id, name FROM devices WHERE udid = ?")
                        .bind(&udid)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| {
                            internal_error("pairing store", e)
                        })?;
                match existing {
                    Some((device_id, existing_name)) => {
                        let may_rename = token_udid == Some(udid.as_str())
                            || recovered_known_device
                            || existing_name.starts_with("设备 ");
                        sqlx::query(
                            "UPDATE devices SET name = CASE WHEN ? THEN ? ELSE name END, \
                             pairing_blob = ?, last_seen = ?, \
                             pairing_verified = CASE WHEN ? THEN 1 ELSE pairing_verified END \
                             WHERE id = ?",
                        )
                        .bind(may_rename as i64)
                        .bind(&name)
                        .bind(&enc_device)
                        .bind(auth::now())
                        .bind(trusted as i64)
                        .bind(&device_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| {
                            internal_error("pairing store", e)
                        })?;
                    }
                    None => {
                        sqlx::query(
                            "INSERT INTO devices \
                             (id, name, udid, ip, port, pairing_blob, discovery, pairing_verified) \
                             VALUES (?, ?, ?, '', 49152, ?, 'direct', ?)",
                        )
                        .bind(uuid::Uuid::new_v4().to_string())
                        .bind(&name)
                        .bind(&udid)
                        .bind(&enc_device)
                        .bind(trusted as i64)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| {
                            internal_error("pairing store", e)
                        })?;
                    }
                }
            }

            // Session pairing_blob keeps the first uploaded type:
            // the per-type device_pairings rows are authoritative,
            // and a second type must not overwrite the first here.
            // error is only cleared when advancing, so a late upload
            // cannot erase a signed/signing error state either.
            // A recovery additionally regresses signing/signed to
            // identified and revokes this session's old install
            // link (version bump + hash cleared; session_state must
            // not resurrect it — see install_link_heal_allowed).
            sqlx::query(
                "UPDATE onboard_sessions SET \
                 pairing_blob = COALESCE(pairing_blob, ?), pairing_uploaded_at = ?, \
                 code_used_at = COALESCE(code_used_at, ?), udid = ?, \
                 device_name = COALESCE(?, device_name), \
                 pairing_authorization = ?, pairing_authorized_udid = ?, \
                 step = CASE WHEN ? OR ? THEN 'identified' ELSE step END, \
                 error = CASE WHEN ? OR ? THEN NULL ELSE error END, \
                 bundle_id = CASE WHEN ? THEN NULL ELSE bundle_id END, \
                 signed_version = CASE WHEN ? THEN NULL ELSE signed_version END, \
                 install_token_version = install_token_version + ?, \
                 download_token_hash = CASE WHEN ? THEN NULL ELSE download_token_hash END \
                 WHERE id = ?",
            )
            .bind(&enc_session)
            .bind(auth::now())
            .bind(auth::now())
            .bind(&udid)
            .bind(&clean_name)
            .bind(authorization)
            .bind(&udid)
            .bind(advance as i64)
            .bind(recovered_known_device as i64)
            .bind(advance as i64)
            .bind(recovered_known_device as i64)
            .bind(recovered_known_device as i64)
            .bind(recovered_known_device as i64)
            .bind(recovered_known_device as i64)
            .bind(recovered_known_device as i64)
            .bind(&session.id)
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("pairing store", e))?;
            // Batch completeness after this store, still in-tx:
            // a partial recovery reports itself incomplete instead
            // of looking finished after the first file.
            let batch_rows: Vec<(String, i64)> = sqlx::query_as(
                PAIRING_BATCH_SQL,
            )
            .bind(&udid)
            .bind(&session.id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| internal_error("pairing batch in-tx lookup", e))?;
            let batch = evaluate_pairing_batch(&batch_rows);
            // Audit every pairing store in the same transaction:
            // recovery overwrites, unverified registrations and
            // trusted stores are all reconstructable afterwards.
            let (actor_kind, actor_id) = match &upload_auth.admin {
                Some(admin) => admin.actor(),
                None if token_udid == Some(udid.as_str()) => ("device_token", None),
                None => ("pairing_code", None),
            };
            let event = if recovered_known_device {
                "pairing_recovery_overwrite"
            } else if trusted {
                "pairing_trusted_stored"
            } else {
                "pairing_unverified_registered"
            };
            sqlx::query(
                "INSERT INTO pairing_audit_events \
                 (id, created_at, event, udid, pairing_type, actor_kind, actor_id, \
                  session_id, detail) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(auth::now())
            .bind(event)
            .bind(&udid)
            .bind(pairing_type)
            .bind(actor_kind)
            .bind(actor_id)
            .bind(&session.id)
            .bind(format!(
                "authorization={authorization} known_verified={known_verified} \
                 known_any={known_any} revoked_device_tokens={revoked_tokens} \
                 revoked_other_sessions={revoked_sessions} \
                 batch_complete={} missing={} ownership_claimed={}",
                batch.complete_verified(),
                batch.missing.join(","),
                upload_auth.ownership_claimed
            ))
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("pairing store", e))?;
            Ok((
                result_step,
                recovered_known_device,
                revoked_tokens,
                trusted,
                authorization.to_string(),
                revoked_sessions,
                batch.complete_verified(),
                batch.missing,
            ))
        }
        .await;
        match inner {
            Ok(outcome) => match conn.commit().await {
                Ok(()) => Ok(outcome),
                Err(e) => Err(internal_error("pairing store commit", e)),
            },
            Err(resp) => {
                if let Err(e) = conn.rollback().await {
                    warn!(
                        "Pairing store rollback failed: {}",
                        auth::redact_sensitive(&e.to_string())
                    );
                }
                Err(resp)
            }
        }
    }
    .await;
    let (
        result_step,
        recovered_known_device,
        revoked_tokens,
        stored_verified,
        authorization,
        revoked_sessions,
        batch_complete,
        missing_types,
    ) = match tx_result {
        Ok(outcome) => outcome,
        Err(resp) => return resp,
    };
    if recovered_known_device {
        // Drop persisted/in-memory sign jobs for this UDID too:
        // their download links are pre-recovery credentials.
        api::purge_sign_jobs_for_udid(&udid).await;
    }
    if recovered_known_device {
        warn!(
            "已知设备恢复：UDID {} 的 {} 配对已被管理员覆盖，撤销旧设备令牌 {} 张（审计已落库）",
            auth::mask_tail(&udid),
            pairing_type,
            revoked_tokens
        );
    } else if !stored_verified {
        warn!(
            "配对 {} 已登记为待确认（仅配对码）UDID {}：管理员确认前不能发令牌/注册/签名",
            pairing_type,
            auth::mask_tail(&udid)
        );
    }
    info!(
        "Pairing {} stored for UDID {} ({} bytes)",
        pairing_type,
        auth::mask_tail(&udid),
        bytes.len()
    );
    // Helper token was issued before the transaction (see above);
    // same token the code-verification response gave.
    Json(json!({
        "ok": true,
        "step": result_step,
        "pairingStatus": "uploaded",
        "pairingType": pairing_type,
        "udidTail": auth::mask_tail(&udid),
        // SB-X-01/SB-HIST-01 contract additions (additive):
        "recoveredKnownDevice": recovered_known_device,
        "deviceTokenRevoked": revoked_tokens > 0,
        "pairingVerified": stored_verified,
        "requiresAdminConfirmation": !stored_verified,
        "pairingAuthorization": authorization,
        // Batch completeness (additive): partial uploads/recoveries
        // are explicitly incomplete until both types are in.
        "pairingComplete": batch_complete,
        "missingPairingTypes": missing_types,
        "recoveryIncomplete": recovered_known_device && !batch_complete,
        "revokedOtherSessions": revoked_sessions,
        "helperToken": helper_token,
        "helperTokenExpiresInSecs": helper_token_expires_in,
        "helperStatePath": "/onboard/api/state",
        "helperDownloadPath": "/onboard/api/helper/app.ipa",
    }))
    .into_response()
}

async fn upload_pairing_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Unauthenticated IP budget before parsing the (up to 2MB)
    // JSON/base64 body; the pairing-code budget inside
    // pairing_session still applies on top.
    if let Err(resp) = unauth_rate_limit(&headers, "pairing-upload-ip", 60, 600) {
        return resp;
    }
    let req: PairingUploadRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("请求格式不对：{e}"),
            )
        }
    };
    let (session, token_udid, token_hash, mut upload_auth) =
        match pairing_session(&state, &headers, req.code.as_deref()).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    // JSON confirmation fields merge with (never weaken) headers.
    if req.recover_known_device {
        upload_auth.recover_confirmed = true;
    }
    if req.recover_udid.is_some() {
        upload_auth.recover_udid = req.recover_udid.clone();
    }
    let bytes = match BASE64_STANDARD.decode(req.pairing_base64.trim()) {
        Ok(b) => b,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "pairing_invalid",
                "pairingBase64 不是有效的 base64",
            )
        }
    };
    store_pairing(
        &state,
        &session,
        token_udid.as_deref(),
        token_hash.as_deref(),
        &upload_auth,
        &req.udid,
        &req.pairing_type,
        &bytes,
        req.device_name.as_deref(),
    )
    .await
}

#[derive(Deserialize)]
struct PairingTypeQuery {
    #[serde(rename = "type")]
    pairing_type: Option<String>,
}

/// Helper raw upload: body is the pairing file bytes, type in query,
/// UDID in X-Device-Udid header (required — the legacy no-UDID
/// session-only upload is retired; it skipped binding/overwrite
/// checks). No type = rppairing.
async fn upload_pairing_raw(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PairingTypeQuery>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = unauth_rate_limit(&headers, "pairing-upload-ip", 60, 600) {
        return resp;
    }
    let (session, token_udid, token_hash, upload_auth) =
        match pairing_session(&state, &headers, None).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let pairing_type = q.pairing_type.as_deref().unwrap_or("rppairing");
    let Some(udid) = headers
        .get("x-device-udid")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "udid_required",
            "缺少 X-Device-Udid 头：配对上传必须带设备 UDID",
        );
    };
    store_pairing(
        &state,
        &session,
        token_udid.as_deref(),
        token_hash.as_deref(),
        &upload_auth,
        &udid,
        pairing_type,
        &body,
        None,
    )
    .await
}

// ---------------------------------------------------------------------------
// Administrator confirmation of a code-only registration
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmPairingRequest {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    udid: Option<String>,
}

/// Explicitly confirm a pending (code-only) pairing registration
/// for this session's locked UDID. Administrator credential
/// required (portal login or Helper admin token); the UDID must
/// be named in the body and match the session, so confirmation
/// cannot be replayed onto another device/session. Confirmation
/// is scoped to THIS session's batch (both types, uploaded since
/// the session was created): it must not bless a pending pairing
/// another session uploaded, and a partial batch cannot be
/// confirmed into a verified state. The administrator is
/// asserting they checked the device identity (e.g. Helper USB
/// connection); confirmation is audit-logged. If a
/// pairing type might be a pre-empted fake, re-upload both types
/// with the administrator credential instead of confirming.
async fn confirm_pairing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_strict_admin_or_helper_admin(&state, &headers).await {
        return resp;
    }
    let admin = match resolve_pairing_admin(&state, &headers).await {
        Ok(Some(admin)) => admin,
        Ok(None) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "pairing_recovery_admin_required",
                "确认配对登记需要管理员凭据（小助手管理员登录或管理员密码登录门户，仅管理通道/代理身份不够）",
            )
        }
        Err(resp) => return resp,
    };
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let req: ConfirmPairingRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("请求格式不对：{e}"),
            )
        }
    };
    let Some(udid) = session.udid.clone() else {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_not_uploaded",
            "还没锁定设备 UDID，先完成配对上传再确认",
        );
    };
    if session.pairing_uploaded_at.is_none() {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_not_uploaded",
            "先完成配对上传再确认",
        );
    }
    if !req.confirm
        || req.udid.as_deref().and_then(normalize_udid).as_deref()
            != Some(udid.as_str())
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "pairing_confirmation_mismatch",
            "确认必须带 confirm=true 且 udid 与本会话锁定设备一致",
        );
    }
    if !auth::rate_limit_ok(&format!("pairing-confirm:{}", session.id), 10, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "确认配对登记太频繁，稍后再试",
        );
    }
    let (actor_kind, actor_id) = admin.actor();
    let tx_result: Result<u64, Response> = async {
        let mut conn = state
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| internal_error("confirm pairing begin", e))?;
        let inner: Result<u64, Response> = async {
            // Session must still be live and locked to this UDID.
            let live: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM onboard_sessions \
                 WHERE id = ? AND udid = ? AND expires_at > ? \
                   AND pairing_uploaded_at IS NOT NULL",
            )
            .bind(&session.id)
            .bind(&udid)
            .bind(auth::now())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| internal_error("confirm pairing session check", e))?;
            if live.is_none() {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "onboard_session_expired",
                    "向导会话不存在、已过期或设备已变更，请重新运行小助手",
                ));
            }
            // Batch scope + completeness, in-tx: only types this
            // session uploaded, and both must be present. Zero /
            // partial batch rows never report verified.
            let batch_rows: Vec<(String, i64)> = sqlx::query_as(
                PAIRING_BATCH_SQL,
            )
            .bind(&udid)
            .bind(&session.id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| internal_error("confirm pairing batch lookup", e))?;
            let batch = evaluate_pairing_batch(&batch_rows);
            if !batch.missing.is_empty() {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "pairing_incomplete",
                    format!(
                        "双配对还没传齐（缺 {}），传齐两份后再确认",
                        batch.missing.join("、")
                    ),
                ));
            }
            let updated = sqlx::query(
                "UPDATE device_pairings SET verified = 1 \
                 WHERE udid = ? AND verified = 0 AND session_id = ?",
            )
            .bind(&udid)
            .bind(&session.id)
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("confirm pairing update", e))?;
            // devices row carries the rppairing blob/verified flag:
            // its update error is not swallowed, and a missing row
            // (batch claims rppairing but no device) rolls back
            // instead of reporting a verified pairing.
            let device_updated = sqlx::query(
                "UPDATE devices SET pairing_verified = 1 WHERE udid = ?",
            )
            .bind(&udid)
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("confirm pairing device update", e))?;
            if device_updated.rows_affected() == 0 {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "pairing_device_row_missing",
                    "设备记录不存在，无法确认配对登记，请重新上传双配对",
                ));
            }
            let session_updated = sqlx::query(
                "UPDATE onboard_sessions SET pairing_authorization = 'admin_confirmed', \
                 pairing_authorized_udid = ? WHERE id = ? AND udid = ? AND expires_at > ?",
            )
            .bind(&udid)
            .bind(&session.id)
            .bind(&udid)
            .bind(auth::now())
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("confirm pairing session update", e))?;
            if session_updated.rows_affected() == 0 {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "onboard_session_expired",
                    "向导会话不存在、已过期或设备已变更，请重新运行小助手",
                ));
            }
            sqlx::query(
                "INSERT INTO pairing_audit_events \
                 (id, created_at, event, udid, pairing_type, actor_kind, actor_id, \
                  session_id, detail) \
                 VALUES (?, ?, 'pairing_admin_confirmed', ?, NULL, ?, ?, ?, ?)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(auth::now())
            .bind(&udid)
            .bind(actor_kind)
            .bind(actor_id)
            .bind(&session.id)
            .bind(format!(
                "confirmed_pairing_types={} batch_types={}",
                updated.rows_affected(),
                batch.present.join(",")
            ))
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("confirm pairing audit", e))?;
            Ok(updated.rows_affected())
        }
        .await;
        match inner {
            Ok(n) => match conn.commit().await {
                Ok(()) => Ok(n),
                Err(e) => Err(internal_error("confirm pairing commit", e)),
            },
            Err(resp) => {
                if let Err(e) = conn.rollback().await {
                    warn!(
                        "Confirm pairing rollback failed: {}",
                        auth::redact_sensitive(&e.to_string())
                    );
                }
                Err(resp)
            }
        }
    }
    .await;
    match tx_result {
        Ok(confirmed) => {
            info!(
                "管理员已确认配对登记 UDID {}（{} 份配对）",
                auth::mask_tail(&udid),
                confirmed
            );
            Json(json!({
                "ok": true,
                // Only reached with a complete batch in-tx (an
                // already-verified batch confirms idempotently
                // with confirmedPairingTypes = 0).
                "pairingVerified": true,
                "pairingComplete": true,
                "confirmedPairingTypes": confirmed,
                "udidTail": auth::mask_tail(&udid),
            }))
            .into_response()
        }
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// Wizard state
// ---------------------------------------------------------------------------

async fn session_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    // The helper polls this same path with its scoped token
    // (X-Helper-Token / Bearer): state only, no portal login, and an
    // invalid token is a plain 401 — never the wizard view. But a
    // scoped token must not shadow a real portal/helper-admin login
    // presented alongside it: admin credentials win the full view.
    // A merely-present (possibly bogus) helper-admin header must
    // not shadow a valid scoped token; only a verified one wins.
    let has_admin_credential = auth::portal_logged_in(&headers).await
        || (headers.contains_key("x-helper-admin-token")
            && helper::require_helper_admin(&state, &headers).await.is_ok());
    if helper_token_from(&headers).is_some() && !has_admin_credential {
        return helper_state(State(state), headers).await;
    }
    // Full wizard state: portal login (web wizard) or helper admin
    // token (desktop helper), like the other wizard steps.
    if let Err(resp) = helper::require_portal_or_helper_admin(&state, &headers).await {
        return resp;
    }
    recover_signing_sessions(&state).await;
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match api::first_account(&state).await {
        Ok(a) => a.map(|(row, _)| row.apple_id),
        // A DB failure is not "not logged in".
        Err(resp) => return resp,
    };
    let session_missing = account.is_none();
    let account = match account {
        Some(a) => Some(a),
        None => api::primary_account_row(&state)
            .await
            .map(|row| row.apple_id),
    };
    // Apple ID is masked in client-facing payloads.
    let apple_id = account.as_deref().map(auth::mask_email);
    let pairing_types: Vec<String> = match &session.udid {
        // Only types uploaded in THIS session: a historical row
        // from an earlier pairing must not make the wizard claim
        // both files arrived when only one was uploaded now.
        Some(udid) => match sqlx::query_scalar(
            "SELECT pairing_type FROM device_pairings \
             WHERE udid = ? AND session_id = ? ORDER BY pairing_type",
        )
        .bind(udid)
        .bind(&session.id)
        .fetch_all(&state.db)
        .await
        {
            Ok(types) => types,
            Err(e) => return internal_error("session state pairing types", e),
        },
        None => Vec::new(),
    };
    let token_issued = match &session.udid {
        Some(udid) => match auth::device_token_issued(&state, udid).await {
            Ok(issued) => issued,
            Err(e) => return internal_error("device token issued lookup", e),
        },
        None => false,
    };
    // The install link carries a download-only token, never the
    // session token; it is handed out here (portal-logged-in) only
    // once signing has finished.
    let mut install_token = if session.step == "signed" {
        Some(state.crypto.derive_token(&install_token_label(session.install_token_version), &session.id))
    } else {
        None
    };
    if let Some(token) = &install_token {
        // Self-heal the stored hash (token derivation changed in
        // the HMAC migration): portal-logged-in state is the only
        // place the plaintext is handed out, so re-storing its
        // hash here keeps the handed-out link valid. But never
        // resurrect a revoked link: a cleared hash (recovery /
        // revocation) or an exhausted download count stays dead,
        // and the heal UPDATE carries the same guards atomically.
        // Only hand the link out if its hash is actually stored:
        // a failed/raced heal would otherwise return a token the
        // install endpoints reject (fake success).
        let link_state: Option<(Option<String>, i64)> = match sqlx::query_as(
            "SELECT download_token_hash, install_downloads \
             FROM onboard_sessions WHERE id = ?",
        )
        .bind(&session.id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(row) => row,
            Err(e) => return internal_error("install link state lookup", e),
        };
        let heal_allowed = matches!(
            &link_state,
            Some((hash, downloads))
                if install_link_heal_allowed(hash.is_some(), *downloads)
        );
        if !heal_allowed {
            install_token = None;
        } else {
            let healed = sqlx::query(
                "UPDATE onboard_sessions SET download_token_hash = ? \
                 WHERE id = ? AND step = 'signed' AND install_token_version = ? \
                   AND download_token_hash IS NOT NULL \
                   AND install_downloads < ?",
            )
            .bind(auth::hash_hex(token))
            .bind(&session.id)
            .bind(session.install_token_version)
            .bind(INSTALL_MAX_DOWNLOADS)
            .execute(&state.db)
            .await;
            match healed {
                Ok(r) if r.rows_affected() > 0 => {}
                Ok(_) => install_token = None,
                Err(e) => {
                    warn!(
                        "Install link heal failed for session {}: {}",
                        auth::mask_tail(&session.id),
                        auth::redact_sensitive(&e.to_string())
                    );
                    install_token = None;
                }
            }
        }
    }
    let (pairing_verified_value, batch) = match &session.udid {
        Some(udid) => {
            let verified = match pairing_verified(&state, udid).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let batch = match pairing_batch_status(&state, &session, udid).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            (Some(verified), batch)
        }
        None => (None, PairingBatch::default()),
    };
    Json(json!({
        "step": session.step,
        "pairingStatus": pairing_status(&session),
        "pairingUploaded": session.pairing_uploaded_at.is_some(),
        "pairingTypes": pairing_types,
        "pairingVerified": pairing_verified_value,
        "pairingComplete": batch.complete_verified(),
        "missingPairingTypes": batch.missing,
        "pairingAuthorization": session.pairing_authorization,
        "appleIdLoggedIn": account.is_some() && !session_missing,
        "sessionMissing": session_missing && account.is_some(),
        "appleId": apple_id,
        "deviceName": session.device_name,
        "udid": session.udid,
        "udidTail": session.udid.as_ref().map(|u| auth::mask_tail(u)),
        "deviceTokenIssued": token_issued,
        "signedAt": session.signed_at,
        "version": session.signed_version,
        "sha256": session.signed_sha256,
        "generation": session.sign_started_at,
        "signGeneration": session.sign_started_at,
        "signStartedAt": session.sign_started_at.map(|g| if g > 1_000_000_000_000 { g / 1_000_000 } else { g }),
        "bundleId": session.bundle_id,
        "installToken": install_token,
        "error": session.error.as_deref().map(auth::redact_sensitive),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Team registration (independent step) + device token issuance
// ---------------------------------------------------------------------------

/// SB-SRV-10: account snapshot taken before the portal-lock wait
/// may be stale (admin switched/logged out while queued). Reload
/// after acquiring the lock and refuse to act on a changed account.
async fn reload_account_unchanged(
    state: &AppState,
    snapshot_id: &str,
    snapshot_team: Option<&str>,
) -> Result<(crate::server::db::AccountRow, Vec<u8>), Response> {
    match api::first_account(state).await {
        Ok(Some((row, spd)))
            if row.id == snapshot_id && row.team_id.as_deref() == snapshot_team =>
        {
            Ok((row, spd))
        }
        Ok(_) => Err(api_error(
            StatusCode::CONFLICT,
            "account_changed",
            "排队期间 Apple 账号已变化，请重试这一步",
        )),
        Err(resp) => Err(resp),
    }
}

async fn register_team(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = helper::require_strict_admin_or_helper_admin(&state, &headers).await {
        return resp;
    }
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(udid) = session.udid.clone() else {
        return api_error(
            StatusCode::CONFLICT,
            "device_not_identified",
            "还没锁定设备 UDID，先完成配对上传",
        );
    };
    // Prerequisites, enforced server-side (not just wizard button
    // state): pairing actually uploaded in this session, and no
    // sign in flight racing the registration.
    if session.pairing_uploaded_at.is_none() || session.step == "created" {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_not_uploaded",
            "先完成配对上传再注册设备",
        );
    }
    if session.step == "signing" {
        return api_error(
            StatusCode::CONFLICT,
            "sign_in_progress",
            "签名正在进行，签完再注册设备",
        );
    }
    // Complete verified dual batch in this session, not just any
    // single verified file.
    if let Err(resp) = require_pairing_complete(&state, &session, &udid).await {
        return resp;
    }
    let name = session
        .device_name
        .clone()
        .unwrap_or_else(|| format!("设备 {}", auth::mask_tail(&udid)));
    let account = match api::first_account(&state).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "not_logged_in",
                "服务器还没登录 Apple ID，先在账号页登录",
            )
        }
        Err(resp) => return resp,
    };
    // Quota consumed only after validation (pairing complete,
    // account logged in) passes.
    if !auth::rate_limit_ok(&format!("register-team:{}", session.id), 10, 600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "注册设备太频繁，稍后再试",
        );
    }
    let (row, encrypted_spd) = account;
    let _portal_guard = match auth::acquire_portal_lock().await {
        Ok(guard) => guard,
        Err(_) => return auth::portal_busy_response(),
    };
    // Re-check the session inside the portal lock: the snapshot
    // above predates the lock wait, and a sign may have started
    // (or the session expired / re-locked to another UDID) while
    // queued. Registering under a signing session, then writing
    // team_registered over it, would corrupt the wizard state.
    let fresh = match load_session_by_id(&state, &session.id).await {
        Ok(fresh) => fresh,
        Err(resp) => return resp,
    };
    let Some(fresh) = fresh else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_session_expired",
            "向导会话不存在或已过期，请重新运行小助手",
        );
    };
    if fresh.udid.as_deref() != Some(udid.as_str())
        || fresh.pairing_uploaded_at.is_none()
        || fresh.step == "created"
    {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_not_uploaded",
            "会话状态已变化，先完成配对上传再注册设备",
        );
    }
    if fresh.step == "signing" {
        return api_error(
            StatusCode::CONFLICT,
            "sign_in_progress",
            "签名正在进行，签完再注册设备",
        );
    }
    // A recovery may have overwritten/revoked while queued on the
    // portal lock: batch must still be complete+verified.
    if let Err(resp) = require_pairing_complete(&state, &fresh, &udid).await {
        return resp;
    }
    let (row, encrypted_spd) =
        match reload_account_unchanged(&state, &row.id, row.team_id.as_deref()).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    // External calls under the portal lock get a hard deadline:
    // a silent Apple/anisette peer must not wedge the queue.
    let mut dev_session = match tokio::time::timeout(
        auth::PORTAL_EXTERNAL_TIMEOUT_LONG,
        api::dev_session(&state, &row, &encrypted_spd),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(resp)) => return resp,
        Err(_) => {
            return api_error(
                StatusCode::GATEWAY_TIMEOUT,
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
                "连接 Apple 开发者服务超时，请稍后重试",
            )
        }
    };
    let team = match tokio::time::timeout(
        auth::PORTAL_EXTERNAL_TIMEOUT,
        api::fetch_team(&mut dev_session, &row),
    )
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(resp)) => return resp,
        Err(_) => {
            return api_error(
                StatusCode::GATEWAY_TIMEOUT,
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
                "获取开发者团队超时，请稍后重试",
            )
        }
    };
    if let Err(e) = auth::with_portal_timeout(
        "注册设备到 team",
        auth::PORTAL_EXTERNAL_TIMEOUT,
        dev_session.ensure_device_registered(
            &team,
            &name,
            &udid,
            isideload::dev::device_type::DeveloperDeviceType::Ios,
        ),
    )
    .await
    {
        let message = auth::redact_sensitive(&format!("注册设备到 team 失败：{e}"));
        set_step(&state, &session.id, "identified", Some(&message)).await;
        return api_error(StatusCode::BAD_GATEWAY, "team_register_failed", message);
    }
    // A newly registered device is not covered by profiles or signed
    // packages cached before it joined the team.
    api::clear_portal_caches(&state);
    set_step(&state, &session.id, "team_registered", None).await;
    info!(
        "Onboard session {} device {} registered on team {}",
        auth::mask_tail(&session.id),
        auth::mask_tail(&udid),
        auth::mask_tail(&team.team_id)
    );
    Json(json!({ "ok": true, "step": "team_registered" })).into_response()
}

/// Issue/rotate the device token from the wizard session. The plaintext
/// is returned once for the user to paste into SideBridge.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueTokenRequest {
    #[serde(default)]
    confirm_rotate: bool,
}

async fn issue_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_strict_admin_or_helper_admin(&state, &headers).await {
        return resp;
    }
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.pairing_uploaded_at.is_none() {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_not_uploaded",
            "先完成配对上传再生成令牌",
        );
    }
    let Some(udid) = session.udid.clone() else {
        return api_error(
            StatusCode::CONFLICT,
            "device_not_identified",
            "还没锁定设备 UDID，先完成配对上传再生成令牌",
        );
    };
    if let Err(resp) = require_pairing_complete(&state, &session, &udid).await {
        return resp;
    }
    // Rotating an existing token kills the phone's current one:
    // require explicit confirmation.
    let confirm = if body.iter().all(|b| b.is_ascii_whitespace()) {
        false
    } else {
        match serde_json::from_slice::<IssueTokenRequest>(&body) {
            Ok(r) => r.confirm_rotate,
            Err(e) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("invalid JSON body: {e}"),
                )
            }
        }
    };
    // Serialize requests within this process. The final no-rotation UPSERT
    // also has a database-level condition, which protects multiple server
    // processes sharing this SQLite database.
    fn issue_token_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
            std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }
    let _issue_guard = issue_token_lock().lock().await;
    let token_already_issued = match auth::device_token_issued(&state, &udid).await {
        Ok(issued) => issued,
        Err(e) => return internal_error("device token issued lookup", e),
    };
    if token_already_issued && !confirm {
        return api_error(
            StatusCode::CONFLICT,
            "token_already_issued",
            "这台设备已有令牌；重新生成会让旧令牌失效，确认后带 confirmRotate=true 再提交",
        );
    }
    // Quota only once every validation passed; refunded below if
    // the issuing transaction does not actually mint a token.
    let quota_bucket = format!("issue-token:{}", session.id);
    if !auth::rate_limit_ok(&quota_bucket, 5, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "生成设备令牌太频繁，稍后再试",
        );
    }
    match issue_device_token_tx(&state, &session, &udid, confirm).await {
        Ok(Some(token)) => Json(json!({
            "ok": true,
            "deviceToken": token,
            "udidTail": auth::mask_tail(&udid),
            "warning": "令牌只显示这一次；重新生成会让旧令牌失效，SideBridge 里要同步更换",
        }))
        .into_response(),
        // Another server process may have issued a token after the
        // status pre-check. Never overwrite it without explicit confirmation.
        Ok(None) => {
            auth::rate_limit_clear(&quota_bucket);
            api_error(
                StatusCode::CONFLICT,
                "token_already_issued",
                "这台设备已有令牌；重新生成会让旧令牌失效，确认后带 confirmRotate=true 再提交",
            )
        }
        Err(resp) => {
            auth::rate_limit_clear(&quota_bucket);
            resp
        }
    }
}

/// Mint the device token in one BEGIN IMMEDIATE transaction that
/// re-validates the session (live, same UDID, pairing uploaded)
/// and the complete verified batch. A known-device recovery
/// committing first expires this session and revokes the old
/// token; issuing from the pre-recovery snapshot afterwards must
/// not mint a fresh token for the recovered device. The
/// no-rotation UPSERT condition is the same as
/// auth::issue_device_token's (kept there for other callers).
async fn issue_device_token_tx(
    state: &AppState,
    session: &Session,
    udid: &str,
    confirm_rotate: bool,
) -> Result<Option<String>, Response> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let issued_at = auth::now();
    let expires_at = issued_at + auth::DEVICE_TOKEN_TTL_SECS;
    let mut conn = state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| internal_error("issue device token begin", e))?;
    let inner: Result<Option<String>, Response> = async {
        let live: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM onboard_sessions \
             WHERE id = ? AND udid = ? AND expires_at > ? \
               AND pairing_uploaded_at IS NOT NULL",
        )
        .bind(&session.id)
        .bind(udid)
        .bind(auth::now())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| internal_error("issue device token session check", e))?;
        if live.is_none() {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_session_expired",
                "向导会话不存在、已过期或设备已变更，请重新运行小助手",
            ));
        }
        let batch_rows: Vec<(String, i64)> = sqlx::query_as(
            PAIRING_BATCH_SQL,
        )
        .bind(udid)
        .bind(&session.id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| internal_error("issue device token batch check", e))?;
        if !evaluate_pairing_batch(&batch_rows).complete_verified() {
            return Err(api_error(
                StatusCode::CONFLICT,
                "pairing_incomplete",
                "双配对未传齐或未经管理员确认，不能生成设备令牌",
            ));
        }
        let sql = if confirm_rotate {
            "INSERT INTO device_tokens (udid, token_hash, created_at, last_used_at, revoked_at, expires_at) \
             VALUES (?, ?, ?, NULL, NULL, ?) \
             ON CONFLICT(udid) DO UPDATE SET token_hash = excluded.token_hash, \
             created_at = excluded.created_at, last_used_at = NULL, revoked_at = NULL, \
             expires_at = excluded.expires_at"
        } else {
            "INSERT INTO device_tokens (udid, token_hash, created_at, last_used_at, revoked_at, expires_at) \
             VALUES (?, ?, ?, NULL, NULL, ?) \
             ON CONFLICT(udid) DO UPDATE SET token_hash = excluded.token_hash, \
             created_at = excluded.created_at, last_used_at = NULL, revoked_at = NULL, \
             expires_at = excluded.expires_at \
             WHERE device_tokens.revoked_at IS NOT NULL \
                OR (device_tokens.expires_at IS NOT NULL AND device_tokens.expires_at <= ?)"
        };
        let mut query = sqlx::query(sql)
            .bind(udid)
            .bind(auth::hash_hex(&token))
            .bind(issued_at)
            .bind(expires_at);
        if !confirm_rotate {
            query = query.bind(issued_at);
        }
        let result = query
            .execute(&mut *conn)
            .await
            .map_err(|e| internal_error("issue device token write", e))?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        Ok(Some(token.clone()))
    }
    .await;
    match inner {
        Ok(outcome) => match conn.commit().await {
            Ok(()) => {
                if outcome.is_some() {
                    info!("Device token issued for UDID {}", auth::mask_tail(udid));
                }
                Ok(outcome)
            }
            Err(e) => Err(internal_error("issue device token commit", e)),
        },
        Err(resp) => {
            if let Err(e) = conn.rollback().await {
                warn!(
                        "Issue device token rollback failed: {}",
                        auth::redact_sensitive(&e.to_string())
                    );
            }
            Err(resp)
        }
    }
}

// ---------------------------------------------------------------------------
// Certificate status + sign SideBridge + install link
// ---------------------------------------------------------------------------

async fn cert_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = helper::require_portal_or_helper_admin(&state, &headers).await {
        return resp;
    }
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !auth::rate_limit_ok(&format!("cert-status:{}", session.id), 10, 60) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "查询证书太频繁，稍后再试",
        );
    }
    match cert_status_value_forced(&state, true).await {
        Ok(value) => Json(value).into_response(),
        Err(resp) => resp,
    }
}

/// Certificate count/limit for the stored Apple account (shared by
/// the wizard cert-status step and GET /helper/api/status). Hits
/// Apple's portal under the serial portal lock; callers that only
/// need a summary should treat Err as "unknown", not fatal.
/// Cert cache bound to the account it was fetched for: switching
/// the primary account must not serve the previous account's count.
fn cert_cache() -> &'static std::sync::Mutex<Option<(i64, String, Value)>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<(i64, String, Value)>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

pub(crate) fn clear_cert_cache() {
    *cert_cache().lock().unwrap_or_else(|p| p.into_inner()) = None;
}

pub(crate) fn cert_status_cached_for(account_id: &str) -> Option<Value> {
    cert_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .filter(|(at, id, _)| id == account_id && auth::now() - at < 60)
        .map(|(_, _, v)| v)
}

/// Single-flight for live cert queries: concurrent forced callers
/// share one portal round-trip instead of queueing on the lock.
fn cert_query_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// 不限年龄的旧证书缓存（查询超时兜底显示真值）。
/// 证书列表接口查到真值后回填缓存，overview/status 共用。
pub(crate) fn store_cert_cache(account_id: &str, count: usize, limit: Option<usize>) {
    *cert_cache().lock().unwrap_or_else(|p| p.into_inner()) = Some((
        auth::now(),
        account_id.to_string(),
        json!({ "loggedIn": true, "certCount": count, "certLimit": limit }),
    ));
}

pub(crate) fn cert_status_stale_for(account_id: &str) -> Option<Value> {
    cert_cache().lock().unwrap_or_else(|p| p.into_inner()).clone()
        .filter(|(_, id, _)| id == account_id).map(|(_, _, v)| v)
}

pub(crate) async fn cert_status_value(state: &AppState) -> Result<Value, Response> {
    cert_status_value_forced(state, false).await
}

pub(crate) async fn cert_status_value_forced(
    state: &AppState,
    force: bool,
) -> Result<Value, Response> {
    let account = match api::first_account(state).await {
        Ok(Some(a)) => a,
        Ok(None) => return Ok(json!({ "loggedIn": false, "certCount": null })),
        Err(resp) => return Err(resp),
    };
    let (row, encrypted_spd) = account;
    // Even forced queries reuse a <15s snapshot (single-flight
    // below collapses concurrent callers onto one Apple call).
    let ttl = if force { 15 } else { 60 };
    if let Some((at, id, value)) = cert_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        if id == row.id && auth::now() - at < ttl {
            return Ok(value);
        }
    }
    let _flight = match tokio::time::timeout(
        std::time::Duration::from_secs(25),
        cert_query_lock().lock(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(_) => return Err(auth::portal_busy_response()),
    };
    if let Some(value) = cert_status_cached_for(&row.id) {
        if force {
            if let Some((at, _, _)) = cert_cache()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                if auth::now() - at < 15 {
                    return Ok(value);
                }
            }
        } else {
            return Ok(value);
        }
    }
    let _portal_guard = match auth::acquire_portal_lock().await {
        Ok(guard) => guard,
        Err(_) => return Err(auth::portal_busy_response()),
    };
    // SB-SRV-10: do not cache cert status under a stale account.
    let (row, encrypted_spd) =
        reload_account_unchanged(state, &row.id, row.team_id.as_deref()).await?;
    let mut dev_session = match tokio::time::timeout(
        auth::PORTAL_EXTERNAL_TIMEOUT_LONG,
        api::dev_session(state, &row, &encrypted_spd),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(resp)) => return Err(resp),
        Err(_) => {
            return Err(api_error(
                StatusCode::GATEWAY_TIMEOUT,
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
                "连接 Apple 开发者服务超时，请稍后重试",
            ))
        }
    };
    let team = match tokio::time::timeout(
        auth::PORTAL_EXTERNAL_TIMEOUT,
        api::fetch_team(&mut dev_session, &row),
    )
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(resp)) => return Err(resp),
        Err(_) => {
            return Err(api_error(
                StatusCode::GATEWAY_TIMEOUT,
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
                "获取开发者团队超时，请稍后重试",
            ))
        }
    };
    // Free (personal) teams hold at most 2 active development
    // certificates; paid teams get no number here. Type alone
    // cannot decide (free personal teams report "Individual"),
    // so combine it with the stored AppID quota snapshot.
    let cert_limit = api::cert_limit_for(
        team.r#type.as_deref(),
        ops::stored_app_id_max(&state.db).await,
    );
    match auth::with_portal_timeout(
        "列出证书",
        auth::PORTAL_EXTERNAL_TIMEOUT,
        dev_session.list_ios_certs(&team),
    )
    .await
    {
        Ok(certs) => {
            let value = json!({
                "loggedIn": true,
                "certCount": certs.len(),
                "certLimit": cert_limit,
                "warning": if cert_limit.is_some() {
                    "免费账号最多 2 张证书；签名时如果证书已满，旧证书会被吊销，用旧证书签的 App 会失效。确认后再签。"
                } else {
                    "签名时如果证书已满，旧证书会被吊销，用旧证书签的 App 会失效。确认后再签。"
                },
            });
            *cert_cache().lock().unwrap_or_else(|p| p.into_inner()) =
                Some((auth::now(), row.id.clone(), value.clone()));
            Ok(value)
        }
        Err(e) => Err(api_error(
            StatusCode::BAD_GATEWAY,
            "internal",
            auth::redact_sensitive(&format!("查询证书失败：{e}")),
        )),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignSbRequest {
    #[serde(default)]
    confirm_cert_risk: bool,
}

fn session_dir(state: &AppState, session_id: &str) -> PathBuf {
    PathBuf::from(&state.config.storage.ipa_dir)
        .join("onboard")
        .join(session_id)
}

async fn sign_sb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_strict_admin_or_helper_admin(&state, &headers).await {
        return resp;
    }
    recover_signing_sessions(&state).await;
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let req: SignSbRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        SignSbRequest {
            confirm_cert_risk: false,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("invalid JSON body: {e}"),
                )
            }
        }
    };
    if !req.confirm_cert_risk {
        return api_error(
            StatusCode::BAD_REQUEST,
            "cert_risk_not_confirmed",
            "请先勾选确认证书吊销风险再签名",
        );
    }
    if session.step != "team_registered" && session.step != "signed" {
        return api_error(
            StatusCode::CONFLICT,
            "team_not_registered",
            "先把设备注册到 team 再签名",
        );
    }
    // No UDID = no verified pairing: never sign for an
    // unidentified session (previously udid=None skipped the
    // verified check entirely).
    let Some(udid) = session.udid.clone() else {
        return api_error(
            StatusCode::CONFLICT,
            "device_not_identified",
            "还没锁定设备 UDID，先完成配对上传再签名",
        );
    };
    if let Err(resp) = require_pairing_complete(&state, &session, &udid).await {
        return resp;
    }
    let ipa_path = api::sidebridge_ipa_path(&state);
    if tokio::fs::metadata(&ipa_path).await.is_err() {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "sidebridge_ipa_missing",
            "服务器上没有未签名的 SideBridge 安装包，请管理员先放好",
        );
    }
    // Peek the quota BEFORE the certificate query: an exhausted
    // quota must not still cost a portal round-trip (and queue
    // behind the portal lock) on every retry. Recorded only
    // after the CAS below wins, so duplicates do not burn it.
    if !auth::rate_limit_check(&format!("sign-sb:{}", session.id), 5, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "签名太频繁，稍后再试",
        );
    }
    // Confirming the revocation risk is only meaningful when the
    // current certificate count is actually known: if the cert
    // query failed / no account, refuse instead of letting a
    // blind confirmation revoke unknown certificates.
    match cert_status_value(&state).await {
        Ok(value)
            if value.get("loggedIn").and_then(|v| v.as_bool()) == Some(true)
                && value
                    .get("certCount")
                    .map(|v| v.is_number())
                    .unwrap_or(false) => {}
        Ok(_) => {
            return api_error(
                StatusCode::CONFLICT,
                "cert_status_unknown",
                "证书状态未知（还没登录 Apple ID 或查询失败），先确认证书状态再签名",
            )
        }
        Err(resp) => return resp,
    }
    // P2-1 admission (REV-06/07 parity with /sign): refuse while
    // the device/account is being deleted, reserve disk bytes,
    // and count toward the active-sign ceiling. Held by the
    // spawned runner until it finishes.
    if crate::server::db::deletion_claimed(&format!("udid:{udid}")) {
        return api_error(
            StatusCode::CONFLICT,
            "device_deleting",
            "设备正在删除中，不能签名",
        );
    }
    if let Ok(Some(account)) = crate::server::db::primary_account(&state.db).await {
        if crate::server::db::deletion_claimed(&format!("account:{}", account.id)) {
            return api_error(
                StatusCode::CONFLICT,
                "account_deleting",
                "账号正在删除中，不能签名",
            );
        }
    }
    let ipa_len = tokio::fs::metadata(&ipa_path).await.map(|m| m.len()).unwrap_or(0);
    let disk_reservation = match api::reserve_disk_bytes(
        &state,
        api::portal_sign_reserve_bytes(ipa_len),
    )
    .await
    {
        Ok(r) => r,
        Err(message) => {
            return api_error(StatusCode::INSUFFICIENT_STORAGE, "disk_full", message)
        }
    };
    let Some(wizard_guard) = WizardSignGuard::try_new() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sign_queue_full",
            "签名队列已满，稍后再试",
        );
    };
    // CAS into 'signing': a double submit (or helper + wizard race)
    // spawns exactly one sign. sign_started_at doubles as the
    // attempt generation: only the runner holding this generation
    // may complete/reset the session, so a superseded runner
    // (stuck-signing recovery + retry, or a recovery regress)
    // cannot overwrite the newer attempt. The batch EXISTS
    // clauses re-check complete+verified atomically with the claim.
    // Generation must be unique per attempt, not second-resolution
    // time: same-second retry would share the attempt directory
    // and CAS identity with the previous runner (REV-01). Scaled
    // epoch keeps stuck-signing recovery ordering meaningful.
    let generation = auth::now() * 1_000_000
        + (uuid::Uuid::new_v4().as_u128() % 1_000_000) as i64;
    let claimed = sqlx::query(
        "UPDATE onboard_sessions SET step = 'signing', error = NULL, \
         sign_started_at = ? \
         WHERE id = ? AND step IN ('team_registered', 'signed') AND udid = ? \
           AND expires_at > ? \
           AND EXISTS (SELECT 1 FROM device_pairings \
                       WHERE udid = ? AND pairing_type = 'lockdown' \
                         AND verified = 1 AND session_id = ?) \
           AND EXISTS (SELECT 1 FROM device_pairings \
                       WHERE udid = ? AND pairing_type = 'rppairing' \
                         AND verified = 1 AND session_id = ?)",
    )
    .bind(generation)
    .bind(&session.id)
    .bind(&udid)
    .bind(auth::now())
    .bind(&udid)
    .bind(&session.id)
    .bind(&udid)
    .bind(&session.id)
    .execute(&state.db)
    .await;
    match claimed {
        Ok(r) if r.rows_affected() > 0 => {}
        Ok(_) => {
            return api_error(
                StatusCode::CONFLICT,
                "sign_in_progress",
                "签名正在进行或状态已变化，请稍等",
            )
        }
        Err(e) => return internal_error("sign claim", e),
    }
    if !auth::rate_limit_ok(&format!("sign-sb:{}", session.id), 5, 3600) {
        // Quota raced away: hand the step back (generation-guarded).
        match sqlx::query(
            "UPDATE onboard_sessions SET step = ? \
             WHERE id = ? AND step = 'signing' AND sign_started_at = ?",
        )
        .bind(&session.step)
        .bind(&session.id)
        .bind(generation)
        .execute(&state.db)
        .await
        {
            Ok(r) if r.rows_affected() > 0 => {}
            Ok(_) => warn!(
                "Sign quota hand-back skipped for session {}: superseded",
                auth::mask_tail(&session.id)
            ),
            Err(e) => warn!(
                "Sign quota hand-back failed for session {}: {}",
                auth::mask_tail(&session.id),
                auth::redact_sensitive(&e.to_string())
            ),
        }
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "签名太频繁，稍后再试",
        );
    }
    let account_row = match api::first_account(&state).await {
        Ok(Some((row, _))) => Some(row),
        _ => None,
    };
    let inflight_key = match &account_row {
        Some(row) => api::ipa_cache_key(&row.apple_id, row.team_id.as_deref(), session.udid.as_deref(), &ipa_path)
            .await
            .unwrap_or_else(|| format!("onboard:{}", session.id)),
        None => format!("onboard:{}", session.id),
    };
    let inflight = api::register_sign_inflight(inflight_key, true);
    tokio::spawn(run_sign_sb(
        state,
        session,
        generation,
        ipa_path,
        req.confirm_cert_risk,
        inflight,
        disk_reservation,
        wizard_guard,
    ));
    Json(json!({ "ok": true, "step": "signing" })).into_response()
}

/// P2-1: wizard signs count toward the same active-sign ceiling
/// and disk waterline as /sign jobs (REV-06/07); previously
/// run_sign_sb bypassed both.
static ACTIVE_WIZARD_SIGNS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub fn active_wizard_signs() -> usize {
    ACTIVE_WIZARD_SIGNS.load(std::sync::atomic::Ordering::SeqCst)
}
struct WizardSignGuard;
impl WizardSignGuard {
    fn try_new() -> Option<Self> {
        let prev = ACTIVE_WIZARD_SIGNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if prev + api::active_sign_jobs() >= 8 {
            ACTIVE_WIZARD_SIGNS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return None;
        }
        Some(Self)
    }
}
impl Drop for WizardSignGuard {
    fn drop(&mut self) {
        ACTIVE_WIZARD_SIGNS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

async fn run_sign_sb(
    state: AppState,
    session: Session,
    generation: i64,
    ipa_path: PathBuf,
    confirm_cert_risk: bool,
    mut inflight: api::SignInflightGuard,
    _disk_reservation: api::DiskReservation,
    _wizard_guard: WizardSignGuard,
) {
    // Per-attempt output dir: a superseded runner writes only its
    // own attempt directory and can never clobber the package a
    // newer attempt promoted to signed.ipa.
    let base_dir = session_dir(&state, &session.id);
    let dir = base_dir.join(format!("attempt-{}", uuid::Uuid::new_v4()));
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        let message = format!("创建目录失败：{e}");
        set_step_after_sign_failure(&state, &session.id, generation, Some(&message)).await;
        inflight.finish(&Err(message));
        return;
    }
    // First SideBridge sign never reuses a day-cached package: it
    // must be signed with the current certificate set. The
    // inflight guard is passed through so a duplicate wizard sign
    // waits on the leader (and takes over if it fails) instead of
    // signing the same package twice.
    let signed = tokio::time::timeout(
        std::time::Duration::from_secs(20 * 60),
        api::sign_ipa_guarded(
            &state,
            &ipa_path,
            &dir,
            confirm_cert_risk,
            false,
            Some(&mut inflight),
            None,
            None,
            None,
            session.udid.as_deref(),
        ),
    )
    .await;
    let signed = match signed {
        Ok(r) => r,
        Err(_) => Err("签名超时（20 分钟），请重试".to_string()),
    };
    match signed {
        Ok(bundle_id) => {
            let signed_version = sideload::read_ipa_info_file(&dir.join("signed.ipa"))
                .ok()
                .and_then(|info| info.version);
            // Package identity recorded with completion (IF-05);
            // hashing the attempt dir's file is exact because the
            // promote rename moves these same bytes.
            let signed_sha256 =
                auth::hash_hex_file(&dir.join("signed.ipa")).await;
            // Promote + record completion in one BEGIN IMMEDIATE
            // transaction guarded by the attempt generation: if a
            // recovery/retry superseded this runner, it neither
            // replaces signed.ipa nor flips the session to signed.
            // The install token rotates on every (re)sign, from the
            // fresh version read inside the transaction.
            let promote: Result<bool, String> = async {
                let mut conn = state
                    .db
                    .begin_with("BEGIN IMMEDIATE")
                    .await
                    .map_err(|e| e.to_string())?;
                let inner: Result<bool, String> = async {
                    let current: Option<(String, Option<i64>, i64)> = sqlx::query_as(
                        "SELECT step, sign_started_at, install_token_version \
                         FROM onboard_sessions WHERE id = ?",
                    )
                    .bind(&session.id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| e.to_string())?;
                    let Some((step, current_generation, install_version)) = current else {
                        return Ok(false);
                    };
                    if !sign_completion_allowed(&step, current_generation, generation) {
                        return Ok(false);
                    }
                    tokio::fs::rename(dir.join("signed.ipa"), base_dir.join("signed.ipa"))
                        .await
                        .map_err(|e| format!("保存签名包失败：{e}"))?;
                    let new_version = install_version + 1;
                    let new_install_token = state
                        .crypto
                        .derive_token(&install_token_label(new_version), &session.id);
                    let updated = sqlx::query(
                        "UPDATE onboard_sessions SET step = 'signed', error = NULL, bundle_id = ?, \
                         signed_at = ?, install_downloads = 0, install_resume_count = 0, \
                         install_last_download_at = NULL, signed_version = ?, signed_sha256 = ?, \
                         install_token_version = ?, download_token_hash = ? \
                         WHERE id = ? AND step = 'signing' AND sign_started_at = ?",
                    )
                    .bind(&bundle_id)
                    .bind(auth::now())
                    .bind(&signed_version)
                    .bind(&signed_sha256)
                    .bind(new_version)
                    .bind(auth::hash_hex(&new_install_token))
                    .bind(&session.id)
                    .bind(generation)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| e.to_string())?;
                    Ok(updated.rows_affected() > 0)
                }
                .await;
                match inner {
                    Ok(done) => match conn.commit().await {
                        Ok(()) => Ok(done),
                        Err(e) => Err(e.to_string()),
                    },
                    Err(e) => {
                        if let Err(re) = conn.rollback().await {
                            warn!("Sign promote rollback failed: {}", auth::redact_sensitive(&re.to_string()));
                        }
                        Err(e)
                    }
                }
            }
            .await;
            let _ = tokio::fs::remove_dir_all(&dir).await;
            match promote {
                Ok(true) => {}
                Ok(false) => {
                    warn!(
                        "Onboard sign {} attempt {generation} superseded; result discarded",
                        auth::mask_tail(&session.id)
                    );
                    inflight.finish(&Err("签名已被新的尝试取代，请以最新状态为准".to_string()));
                    return;
                }
                Err(e) => {
                    warn!(
                        "Onboard sign {} completion failed: {}",
                        auth::mask_tail(&session.id),
                        auth::redact_sensitive(&e)
                    );
                    set_step_after_sign_failure(
                        &state,
                        &session.id,
                        generation,
                        Some("签名完成但状态保存失败，请重试"),
                    )
                    .await;
                    inflight.finish(&Err("签名完成但状态保存失败，请重试".to_string()));
                    return;
                }
            }
            if let Some(udid) = &session.udid {
                if let Err(e) = sqlx::query(
                    "INSERT INTO sb_resign (udid, bundle_id, last_signed_at) VALUES (?, ?, ?) \
                     ON CONFLICT(udid) DO UPDATE SET bundle_id = excluded.bundle_id, \
                     last_signed_at = excluded.last_signed_at",
                )
                .bind(udid)
                .bind(&bundle_id)
                .bind(auth::now())
                .execute(&state.db)
                .await
                {
                    warn!(
                        "sb_resign update failed for UDID {}: {}",
                        auth::mask_tail(udid),
                        auth::redact_sensitive(&e.to_string())
                    );
                }
            }
            info!(
                "Onboard session {} SideBridge signed: {bundle_id}",
                auth::mask_tail(&session.id)
            );
            inflight.finish(&Ok(bundle_id));
        }
        Err(message) => {
            let message = auth::redact_sensitive(&message);
            warn!(
                "Onboard sign {} failed: {message}",
                auth::mask_tail(&session.id)
            );
            let _ = tokio::fs::remove_dir_all(&dir).await;
            set_step_after_sign_failure(&state, &session.id, generation, Some(&message)).await;
            inflight.finish(&Err(message));
        }
    }
}

fn base_url(headers: &HeaderMap) -> String {
    // Forwarded host/proto are only believed from the trusted proxy
    // (middleware stamps x-sb-forwarded-*); a client-supplied
    // X-Forwarded-Host must not poison the install link. The Host
    // header is validated before it goes into a URL we hand out.
    let host = headers
        .get("x-sb-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| auth::valid_host(s))
        .unwrap_or_else(|| "localhost".to_string());
    // Exact loopback host only: localhost.evil.example and
    // 127.evil.example are public names and must not downgrade
    // the install link to http.
    let host_name = host
        .strip_prefix('[')
        .and_then(|r| r.split(']').next())
        .unwrap_or_else(|| host.split(':').next().unwrap_or_default())
        .to_ascii_lowercase();
    let is_loopback = host_name == "localhost"
        || host_name
            .parse::<std::net::IpAddr>()
            .map(|ip| auth::normalize_ip(ip).is_loopback())
            .unwrap_or(false);
    let proto = headers
        .get("x-sb-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|p| *p == "http" || *p == "https")
        .unwrap_or(if is_loopback { "http" } else { "https" });
    format!("{proto}://{host}")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Install-link lookup by download-only token. The wizard session
/// token is deliberately not accepted here, and this token is not
/// accepted by any wizard endpoint.
async fn signed_session(state: &AppState, token: &str) -> Result<Session, Response> {
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS}, expires_at FROM onboard_sessions \
         WHERE download_token_hash = ?"
    ))
    .bind(auth::hash_hex(token))
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("install link lookup", e))?;
    let Some(row) = row else {
        return Err(api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            "安装链接不存在，请回向导重新生成",
        ));
    };
    let expires_at: i64 = row.get("expires_at");
    let session = row_to_session(&row);
    if expires_at <= auth::now() {
        return Err(api_error(
            StatusCode::GONE,
            "install_link_expired",
            "安装链接已过期，请回向导重新生成链接再安装",
        ));
    }
    if session.step != "signed" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "job_not_ready",
            "SideBridge 还没签好",
        ));
    }
    Ok(session)
}

async fn manifest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Response {
    if let Err(resp) = unauth_rate_limit(&headers, "install-ip", 180, 600) {
        return resp;
    }
    let session = match signed_session(&state, &token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let base = base_url(&headers);
    let ipa_url = format!("{base}/onboard/install/{token}/app.ipa");
    let bundle_id = session.bundle_id.clone().unwrap_or_default();
    // Version recorded at sign time from the signed package (the
    // unsigned source package may have been replaced since).
    let bundle_version = session
        .signed_version
        .clone()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            sideload::read_ipa_info_file(&session_dir(&state, &session.id).join("signed.ipa"))
                .ok()
                .and_then(|info| info.version)
        })
        .unwrap_or_else(|| "1.0".to_string());
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>{}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>{}</string>
        <key>bundle-version</key>
        <string>{}</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>SideBridge</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#,
        xml_escape(&ipa_url),
        xml_escape(&bundle_id),
        xml_escape(&bundle_version),
    );
    (
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        plist,
    )
        .into_response()
}

/// Start offset of a `bytes=N-...` resume Range, when N > 0.
/// Suffix ranges (`bytes=-N`), byte-0 ranges and malformed
/// headers are not resumes and count as full downloads.
fn parse_resume_start(range_header: Option<&str>) -> Option<u64> {
    let spec = range_header?.trim().strip_prefix("bytes=")?;
    let (start, _) = spec.split_once('-')?;
    start.trim().parse::<u64>().ok().filter(|s| *s > 0)
}

async fn install_ipa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Response {
    if let Err(resp) = unauth_rate_limit(&headers, "install-ip", 180, 600) {
        return resp;
    }
    let session = match signed_session(&state, &token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let path = session_dir(&state, &session.id).join("signed.ipa");
    if tokio::fs::metadata(&path).await.is_err() {
        return api_error(
            StatusCode::GONE,
            "install_link_expired",
            "已签安装包已过期清理，请回向导重新签名",
        );
    }
    // Open the stream first: a download_busy / gone failure must
    // not spend one of the 5 downloads. A resume Range starting
    // past byte 0 does not count either (the first chunk already
    // did); full downloads and ranges from byte 0 do.
    let range_header = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    let if_range = headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    let resp = match api::stream_file_response_range(
        path,
        "SideBridge.ipa",
        range_header.as_deref(),
        if_range.as_deref(),
    )
    .await
    {
        Ok(resp) => resp,
        Err(resp) => return resp,
    };
    // A resume Range (start > 0) is uncounted only within 15
    // minutes of a counted download; otherwise bytes=1- would
    // fetch nearly the whole package forever, bypassing the cap.
    // Even inside the window, resumes are capped per link: the
    // same range repeated without bound must not become a free
    // download channel.
    let resume_start = parse_resume_start(range_header.as_deref());
    // SB-X-15: count by what was actually served, not by what
    // was asked for. An If-Range mismatch makes the stream
    // ignore Range and serve the full body (200); counting
    // that as an uncounted resume let bytes=1- plus a bogus
    // If-Range fetch the whole package free inside the window.
    let served_partial = resp.status() == StatusCode::PARTIAL_CONTENT;
    let counts = match resume_start.filter(|_| served_partial) {
        None => true,
        Some(_) => {
            let last: Option<i64> = match sqlx::query_scalar(
                "SELECT install_last_download_at FROM onboard_sessions WHERE id = ?",
            )
            .bind(&session.id)
            .fetch_optional(&state.db)
            .await
            {
                // Row exists (signed_session found it); the column
                // itself is nullable.
                Ok(row) => row.flatten(),
                Err(e) => return internal_error("install resume lookup", e),
            };
            !matches!(last, Some(t) if auth::now() - t < INSTALL_RESUME_WINDOW_SECS)
        }
    };
    // Resume count is persisted (migration 014): the in-memory
    // limiter reset on restart, reopening the free-download
    // channel every reboot. Atomic increment under the cap and
    // inside the counted-download window.
    let resume_over_cap = if counts {
        false
    } else {
        match sqlx::query(
            "UPDATE onboard_sessions SET install_resume_count = install_resume_count + 1 \
             WHERE id = ? AND install_resume_count < ? \
               AND install_last_download_at IS NOT NULL \
               AND install_last_download_at > ?",
        )
        .bind(&session.id)
        .bind(INSTALL_RESUME_MAX as i64)
        .bind(auth::now() - INSTALL_RESUME_WINDOW_SECS)
        .execute(&state.db)
        .await
        {
            Ok(r) => r.rows_affected() == 0,
            Err(e) => return internal_error("install resume count", e),
        }
    };
    if resume_over_cap {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "install_resume_rate_limited",
            "安装包续传太频繁，请回向导重新生成链接再安装",
        );
    }
    if counts {
        let counted = sqlx::query(
            "UPDATE onboard_sessions SET install_downloads = install_downloads + 1, \
             install_resume_count = 0, install_last_download_at = ? \
             WHERE id = ? AND install_downloads < ?",
        )
        .bind(auth::now())
        .bind(&session.id)
        .bind(INSTALL_MAX_DOWNLOADS)
        .execute(&state.db)
        .await;
        match counted {
            Ok(r) if r.rows_affected() > 0 => {}
            Ok(_) => {
                return api_error(
                    StatusCode::GONE,
                    "install_link_expired",
                    "安装链接下载次数已用完，请回向导重新生成链接",
                )
            }
            Err(e) => return internal_error("install download count", e),
        }
    }
    resp
}

async fn wizard_page() -> Html<&'static str> {
    Html(WIZARD_HTML)
}

const WIZARD_HTML: &str = include_str!("onboard_wizard.html");

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(pairs: &[(&str, i64)]) -> Vec<(String, i64)> {
        pairs.iter().map(|(t, v)| (t.to_string(), *v)).collect()
    }

    /// P1-O1: the device token verified outside the transaction
    /// (fast fail) is revoked by a known-device recovery that
    /// commits first; the in-transaction recheck by hash then
    /// finds no live row and must refuse the trusted overwrite.
    #[test]
    fn signing_recovery_startup_immediate_runtime_bounded() {
        // SB-SRV-11: startup recovers every signing session;
        // runtime keeps the 30-minute stuck bound.
        assert_eq!(signing_recovery_cutoff(true, 1_700_000_000), i64::MAX);
        assert_eq!(
            signing_recovery_cutoff(false, 1_700_000_000),
            (1_700_000_000 - 1800) * 1_000_000
        );
    }

    #[test]
    fn old_device_token_revoked_by_recovery_fails_in_tx_recheck() {
        let udid = "00008110-001A2B3C4D5E6F70";
        // Outside check passed while the token was live...
        assert_eq!(
            device_token_recheck(Some(udid), udid),
            DeviceTokenRecheck::Ok
        );
        // ...recovery revokes it, so the in-tx lookup by hash
        // returns nothing: not trusted, not a mismatch, invalid.
        assert_eq!(
            device_token_recheck(None, udid),
            DeviceTokenRecheck::Invalid
        );
        // A live token bound to another device is a mismatch.
        assert_eq!(
            device_token_recheck(Some("00008110-001A2B3C4D5E6F71"), udid),
            DeviceTokenRecheck::UdidMismatch
        );
    }

    /// Pairing completeness: both types in the session batch,
    /// both verified. One file (partial recovery), or both files
    /// with one unverified (code-only pending), is not complete.
    #[test]
    fn pairing_batch_requires_both_types_verified() {
        let both = evaluate_pairing_batch(&rows(&[("lockdown", 1), ("rppairing", 1)]));
        assert!(both.complete_verified());
        assert!(both.missing.is_empty());

        let partial = evaluate_pairing_batch(&rows(&[("lockdown", 1)]));
        assert!(!partial.complete_verified());
        assert_eq!(partial.missing, vec!["rppairing"]);

        let pending = evaluate_pairing_batch(&rows(&[("lockdown", 0), ("rppairing", 0)]));
        assert!(!pending.complete_verified());
        assert!(pending.missing.is_empty());
        assert_eq!(pending.unverified.len(), 2);

        let mixed = evaluate_pairing_batch(&rows(&[("lockdown", 1), ("rppairing", 0)]));
        assert!(!mixed.complete_verified());

        let empty = evaluate_pairing_batch(&[]);
        assert!(!empty.complete_verified());
        assert_eq!(empty.missing.len(), 2);
    }

    /// Migration 012 batch scoping against a real migrated DB:
    /// same-second rows from another session, historical NULL
    /// rows, session switching, repeat upload and concurrent
    /// uploads must never complete the wrong session's batch.
    #[tokio::test]
    async fn pairing_batch_scoped_by_session_id_not_timestamp() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        // Re-running migrations (restart / rollback-then-upgrade)
        // is a no-op, not an error.
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        let udid = "00008110-001A2B3C4D5E6F70";
        let same_second = 1_800_000_000i64;
        let insert = |pairing_type: &'static str,
                      session: Option<&'static str>,
                      updated_at: i64| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO device_pairings \
                     (udid, pairing_type, pairing_blob, updated_at, verified, session_id) \
                     VALUES (?, ?, X'01', ?, 1, ?) \
                     ON CONFLICT(udid, pairing_type) DO UPDATE SET \
                     updated_at = excluded.updated_at, \
                     session_id = excluded.session_id",
                )
                .bind(udid)
                .bind(pairing_type)
                .bind(updated_at)
                .bind(session)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let batch = |session: &'static str| {
            let pool = pool.clone();
            async move {
                let rows: Vec<(String, i64)> = sqlx::query_as(PAIRING_BATCH_SQL)
                    .bind(udid)
                    .bind(session)
                    .fetch_all(&pool)
                    .await
                    .unwrap();
                evaluate_pairing_batch(&rows)
            }
        };

        // Historical row (NULL session) + old session's row, both
        // timestamped in the same second the new session starts:
        // neither completes the new session's batch.
        insert("lockdown", None, same_second).await;
        insert("rppairing", Some("old-session"), same_second).await;
        let b = batch("new-session").await;
        assert!(!b.complete_verified());
        assert_eq!(b.missing.len(), 2);

        // New session uploads one type: still incomplete; the old
        // session's other type (same second) does not fill in.
        insert("lockdown", Some("new-session"), same_second).await;
        let b = batch("new-session").await;
        assert!(!b.complete_verified());
        assert_eq!(b.missing, vec!["rppairing"]);

        // Repeat upload of the same type in the same session
        // stays a single batch row.
        insert("lockdown", Some("new-session"), same_second + 5).await;
        let b = batch("new-session").await;
        assert_eq!(b.present, vec!["lockdown".to_string()]);

        // Session switch: a third session sees none of it.
        let b = batch("third-session").await;
        assert_eq!(b.missing.len(), 2);

        // Concurrent uploads of the second type by the owning
        // session converge to one row and complete the batch;
        // a concurrent foreign-session upload of the same type
        // is serialized by the PK and whichever lands last owns
        // the row — the batch then reflects exactly that owner,
        // never a mix counted for both.
        let mut handles = Vec::new();
        for _ in 0..4 {
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                sqlx::query(
                    "INSERT INTO device_pairings \
                     (udid, pairing_type, pairing_blob, updated_at, verified, session_id) \
                     VALUES (?, 'rppairing', X'01', ?, 1, 'new-session') \
                     ON CONFLICT(udid, pairing_type) DO UPDATE SET \
                     session_id = excluded.session_id",
                )
                .bind(udid)
                .bind(same_second)
                .execute(&pool)
                .await
                .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert!(batch("new-session").await.complete_verified());
        assert_eq!(batch("old-session").await.missing.len(), 2);
    }

    /// A superseded sign runner (older generation, or session no
    /// longer signing after recovery/retry) cannot complete.
    #[test]
    fn sign_completion_requires_current_generation() {
        assert!(sign_completion_allowed("signing", Some(100), 100));
        assert!(!sign_completion_allowed("signing", Some(200), 100));
        assert!(!sign_completion_allowed("identified", Some(100), 100));
        assert!(!sign_completion_allowed("signed", Some(100), 100));
        assert!(!sign_completion_allowed("signing", None, 100));
    }

    /// Only byte-offset resumes are uncounted (and capped);
    /// suffix/byte-0/malformed ranges count as downloads.
    #[test]
    fn resume_range_parsing() {
        assert_eq!(parse_resume_start(Some("bytes=1-")), Some(1));
        assert_eq!(parse_resume_start(Some("bytes=1024-2048")), Some(1024));
        assert_eq!(parse_resume_start(Some("bytes=0-")), None);
        assert_eq!(parse_resume_start(Some("bytes=-500")), None);
        assert_eq!(parse_resume_start(Some("items=1-")), None);
        assert_eq!(parse_resume_start(None), None);
    }

    /// Revoked (hash cleared) or exhausted install links are not
    /// resurrected by session_state hash healing.
    #[test]
    fn install_link_heal_never_resurrects_revoked() {
        assert!(install_link_heal_allowed(true, 0));
        assert!(install_link_heal_allowed(true, INSTALL_MAX_DOWNLOADS - 1));
        assert!(!install_link_heal_allowed(false, 0));
        assert!(!install_link_heal_allowed(true, INSTALL_MAX_DOWNLOADS));
    }
}
