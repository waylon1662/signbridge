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
//! helper polls GET /onboard/api/state and downloads
//! GET /onboard/api/helper/app.ipa, both with X-Helper-Token;
//! /onboard/api/helper/state and /onboard/api/helper/download are
//! kept as aliases of the same handlers.
//! The proxy must strip client-supplied Remote-* / X-Forwarded-User /
//! X-Auth-Request-* headers on every bypass path, so only its login
//! layer can assert a portal identity.

use std::path::PathBuf;

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::prelude::*;
use isideload::dev::{certificates::CertificatesApi, devices::DevicesApi};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tracing::{info, warn};

use crate::server::{api, auth, helper, sideload, state::AppState};

const SESSION_TTL_SECS: i64 = 2 * 3600;
const PAIRING_UPLOAD_WINDOW_SECS: i64 = 15 * 60;
const PAIRING_MAX_BYTES: usize = 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/onboard", get(wizard_page))
        .route("/onboard/api/sessions", post(create_session))
        .route("/onboard/api/code-verify", post(code_verify))
        .route("/onboard/api/helper/state", get(helper_state))
        .route("/onboard/api/helper/download", get(helper_download))
        .route("/onboard/api/helper/app.ipa", get(helper_download))
        .route("/onboard/api/pairing", post(upload_pairing_raw))
        .route("/device/pairing", post(upload_pairing_json))
        .route("/onboard/api/state", get(session_state))
        .route("/onboard/api/register-team", post(register_team))
        .route("/onboard/api/device-token", post(issue_token))
        .route("/onboard/api/cert-status", get(cert_status))
        .route("/onboard/api/sign-sb", post(sign_sb))
        .route("/onboard/install/{token}/manifest.plist", get(manifest))
        .route("/onboard/install/{token}/app.ipa", get(install_ipa))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    auth::api_error(status, code, message)
}

#[derive(Clone, Default)]
struct Session {
    id: String,
    step: String,
    pairing_blob: Option<Vec<u8>>,
    udid: Option<String>,
    device_name: Option<String>,
    bundle_id: Option<String>,
    error: Option<String>,
    created_at: i64,
    pairing_uploaded_at: Option<i64>,
    code_verified_at: Option<i64>,
    code_used_at: Option<i64>,
}

const SESSION_COLS: &str = "id, step, pairing_blob, udid, device_name, bundle_id, \
     error, created_at, pairing_uploaded_at, code_verified_at, code_used_at";

fn row_to_session(row: &sqlx::sqlite::SqliteRow) -> Session {
    Session {
        id: row.get("id"),
        step: row.get("step"),
        pairing_blob: row.get("pairing_blob"),
        udid: row.get("udid"),
        device_name: row.get("device_name"),
        bundle_id: row.get("bundle_id"),
        error: row.get("error"),
        created_at: row.get("created_at"),
        pairing_uploaded_at: row.get("pairing_uploaded_at"),
        code_verified_at: row.get("code_verified_at"),
        code_used_at: row.get("code_used_at"),
    }
}

async fn load_session(state: &AppState, token: &str) -> Option<Session> {
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE token_hash = ? AND expires_at > ?"
    ))
    .bind(auth::hash_hex(token))
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()?;
    Some(row_to_session(&row))
}

async fn load_session_by_code(state: &AppState, code: &str) -> Option<Session> {
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE code_hash = ? AND expires_at > ? ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(auth::hash_hex(code.trim()))
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()?;
    Some(row_to_session(&row))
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
    load_session(state, &token).await.ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_session_expired",
            "向导会话不存在或已过期，请重新运行小助手",
        )
    })
}

async fn set_step(state: &AppState, id: &str, step: &str, error: Option<&str>) {
    let _ = sqlx::query("UPDATE onboard_sessions SET step = ?, error = ? WHERE id = ?")
        .bind(step)
        .bind(error)
        .bind(id)
        .execute(&state.db)
        .await;
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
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

/// UDIDs are hex (modern: 8 hex, dash, 16 hex; legacy: 40 hex).
/// Normalize to uppercase so storage/binding is consistent.
fn normalize_udid(raw: &str) -> Option<String> {
    let udid = raw.trim().to_uppercase();
    let ok = (8..=64).contains(&udid.len())
        && udid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        && udid.chars().any(|c| c.is_ascii_hexdigit());
    ok.then_some(udid)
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
    if let Err(resp) = auth::require_portal_login(&headers) {
        return resp;
    }
    let ip = auth::client_ip(&headers);
    if !auth::rate_limit_ok(&format!("session:{ip}"), 30, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "创建向导会话太频繁，稍后再试",
        );
    }
    let created = match create_onboard_session(&state).await {
        Ok(c) => c,
        Err(resp) => return resp,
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
    let _ = sqlx::query("DELETE FROM onboard_sessions WHERE expires_at <= ?")
        .bind(auth::now())
        .execute(&state.db)
        .await;

    // The 6-digit code must be unique among live sessions: code-only
    // verification/upload looks the session up by code hash.
    let mut code = String::new();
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
        .ok()
        .flatten();
        if clash.is_none() {
            break;
        }
    }

    let id = uuid::Uuid::new_v4().to_string();
    let token = uuid::Uuid::new_v4().to_string();
    // Download-only install-link token, derived from the server secret
    // and stored hashed; the wizard gets the plaintext back through
    // the portal-logged-in state endpoint once signing finishes. A
    // leaked install link can fetch the package, nothing else.
    let download_token = state.crypto.derive_token("onboard-install", &id);
    let created = auth::now();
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
    if let Err(e) = result {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            e.to_string(),
        ));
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
pub(crate) async fn issue_helper_token(state: &AppState, session_id: &str) -> String {
    let token = state.crypto.derive_token("onboard-helper", session_id);
    let _ = sqlx::query(
        "UPDATE onboard_sessions SET helper_token_hash = ?, \
         helper_token_expires_at = ? WHERE id = ?",
    )
    .bind(auth::hash_hex(&token))
    .bind(auth::now() + SESSION_TTL_SECS)
    .bind(session_id)
    .execute(&state.db)
    .await;
    token
}

/// Helper entered the code shown in the wizard: mark it verified so the
/// wizard flips from 配对中 to 完成请上传. Does not hand out the session
/// token; upload still needs the code (and token/device token if held).
/// It does hand out a scoped helper token: the helper may only poll
/// this session's sign state and download the signed package (for USB
/// install + writing the pairing files into Documents). It cannot
/// register the team, issue device tokens, or trigger signing — those
/// stay in the portal-logged-in wizard.
async fn code_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let ip = auth::client_ip(&headers);
    if !auth::rate_limit_ok(&format!("code:{ip}"), 20, 600) {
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
    let Some(session) = load_session_by_code(&state, &req.code).await else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_code_mismatch",
            "一次性配对码不对或已过期，请核对向导页的 6 位数字",
        );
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
    let _ = sqlx::query(
        "UPDATE onboard_sessions SET code_verified_at = COALESCE(code_verified_at, ?) \
         WHERE id = ?",
    )
    .bind(auth::now())
    .bind(&session.id)
    .execute(&state.db)
    .await;
    let helper_token = issue_helper_token(&state, &session.id).await;
    Json(json!({
        "ok": true,
        "pairingStatus": "ready_to_upload",
        "helperToken": helper_token,
        "helperTokenExpiresInSecs": SESSION_TTL_SECS,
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
    .ok()
    .flatten();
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
    let session = match require_helper_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // Scoped view only: no Apple ID, no install/session tokens.
    Json(json!({
        "step": session.step,
        "pairingStatus": pairing_status(&session),
        "signed": session.step == "signed",
        "bundleId": session.bundle_id,
        "deviceName": session.device_name,
        "udidTail": session.udid.as_ref().map(|u| auth::mask_tail(u)),
        "error": session.error,
    }))
    .into_response()
}

/// Helper downloads the signed SideBridge package for USB install.
async fn helper_download(State(state): State<AppState>, headers: HeaderMap) -> Response {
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
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"SideBridge.ipa\"".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("读取已签安装包失败：{e}"),
        ),
    }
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
}

/// Resolve the wizard session for a pairing upload from, in order:
/// session token, one-time code, or device token + code (re-pairing).
/// Returns the session plus the UDID a presented device token is bound to.
async fn pairing_session(
    state: &AppState,
    headers: &HeaderMap,
    code_hint: Option<&str>,
) -> Result<(Session, Option<String>), Response> {
    let ip = auth::client_ip(headers);
    let code = headers
        .get("x-onboard-code")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .or_else(|| code_hint.map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());

    // A presented device token must always be valid.
    let mut token_udid = None;
    if let Some(token) = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        match auth::verify_device_token(state, &token).await {
            Some(udid) => token_udid = Some(udid),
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
        let session = load_session(state, &token).await.ok_or_else(|| {
            api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_session_expired",
                "向导会话不存在或已过期，请重新运行小助手",
            )
        })?;
        // With a session token the code is a cross-check when presented.
        if let Some(code) = &code {
            let ok: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM onboard_sessions WHERE id = ? AND code_hash = ?",
            )
            .bind(&session.id)
            .bind(auth::hash_hex(code))
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            if ok.is_none() {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "onboard_code_mismatch",
                    "一次性配对码不对，请核对小助手显示的 6 位数字",
                ));
            }
        }
        return Ok((session, token_udid));
    }

    // No session token: the one-time code itself is the credential.
    let Some(code) = code else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "pairing_code_missing",
            "缺少一次性配对码（X-Onboard-Code）",
        ));
    };
    if !auth::rate_limit_ok(&format!("code:{ip}"), 20, 600) {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "配对码尝试太频繁，10 分钟后再试",
        ));
    }
    let session = load_session_by_code(state, &code).await.ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_code_mismatch",
            "一次性配对码不对或已过期，请核对向导页的 6 位数字",
        )
    })?;
    Ok((session, token_udid))
}

async fn store_pairing(
    state: &AppState,
    session: &Session,
    token_udid: Option<&str>,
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
    let validated = if pairing_type == "lockdown" {
        sideload::validate_lockdown_pairing_bytes(bytes)
    } else {
        sideload::validate_pairing_bytes(bytes)
    };
    if let Err(e) = validated {
        return api_error(
            StatusCode::BAD_REQUEST,
            "pairing_invalid",
            format!("配对文件格式不对：{e}"),
        );
    }

    let encrypted = state.crypto.encrypt(bytes);
    let stored = sqlx::query(
        "INSERT INTO device_pairings (udid, pairing_type, pairing_blob, updated_at) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(udid, pairing_type) DO UPDATE SET \
         pairing_blob = excluded.pairing_blob, updated_at = excluded.updated_at",
    )
    .bind(&udid)
    .bind(pairing_type)
    .bind(&encrypted)
    .bind(auth::now())
    .execute(&state.db)
    .await;
    if let Err(e) = stored {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
    }

    // Keep the devices row in step for the portal/scheduler. Only the
    // RPPairing blob goes there (that is what the scheduler speaks);
    // a lockdown-only device gets no row yet (ip/pairing are NOT NULL).
    if pairing_type == "rppairing" {
        let name = device_name
            .filter(|n| !n.trim().is_empty())
            .map(|n| n.trim().to_string())
            .or_else(|| session.device_name.clone())
            .unwrap_or_else(|| format!("设备 {}", auth::mask_tail(&udid)));
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM devices WHERE udid = ?")
                .bind(&udid)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        match existing {
            Some(device_id) => {
                let _ = sqlx::query(
                    "UPDATE devices SET name = ?, pairing_blob = ?, last_seen = ? WHERE id = ?",
                )
                .bind(&name)
                .bind(&encrypted)
                .bind(auth::now())
                .bind(&device_id)
                .execute(&state.db)
                .await;
            }
            None => {
                let _ = sqlx::query(
                    "INSERT INTO devices (id, name, udid, ip, port, pairing_blob, discovery) \
                     VALUES (?, ?, ?, '', 49152, ?, 'direct')",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&name)
                .bind(&udid)
                .bind(&encrypted)
                .execute(&state.db)
                .await;
            }
        }
    }

    // Lock the session to this UDID. Step moves to 'identified' (the
    // helper's label for 等注册）; later steps are never regressed by the
    // second pairing file arriving.
    let advance = matches!(
        session.step.as_str(),
        "created" | "pairing_uploaded" | "identified" | "ts_not_found" | "ts_unavailable"
    );
    let _ = sqlx::query(
        "UPDATE onboard_sessions SET pairing_blob = ?, pairing_uploaded_at = ?, \
         code_used_at = COALESCE(code_used_at, ?), udid = ?, \
         device_name = COALESCE(?, device_name), \
         step = CASE WHEN ? THEN 'identified' ELSE step END, error = NULL \
         WHERE id = ?",
    )
    .bind(&encrypted)
    .bind(auth::now())
    .bind(auth::now())
    .bind(&udid)
    .bind(device_name)
    .bind(advance as i64)
    .bind(&session.id)
    .execute(&state.db)
    .await;

    info!(
        "Pairing {} stored for UDID {} ({} bytes)",
        pairing_type,
        auth::mask_tail(&udid),
        bytes.len()
    );
    // Upload success also hands out the helper token (same token the
    // code-verification response gave; see issue_helper_token).
    let helper_token = issue_helper_token(state, &session.id).await;
    Json(json!({
        "ok": true,
        "step": if advance { "identified" } else { session.step.as_str() },
        "pairingStatus": "uploaded",
        "pairingType": pairing_type,
        "udidTail": auth::mask_tail(&udid),
        "helperToken": helper_token,
        "helperTokenExpiresInSecs": SESSION_TTL_SECS,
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
    let (session, token_udid) =
        match pairing_session(&state, &headers, req.code.as_deref()).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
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

/// Helper raw upload: body is the pairing file bytes, type/UDID in
/// query/header. No type = rppairing (pre-dual-mode behaviour); no UDID
/// header = legacy session-only upload (wizard then asks for the UDID).
async fn upload_pairing_raw(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PairingTypeQuery>,
    body: axum::body::Bytes,
) -> Response {
    let (session, token_udid) = match pairing_session(&state, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let pairing_type = q.pairing_type.as_deref().unwrap_or("rppairing");
    let udid_header = headers
        .get("x-device-udid")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    match udid_header {
        Some(udid) => {
            store_pairing(&state, &session, token_udid.as_deref(), &udid, pairing_type, &body, None)
                .await
        }
        None => {
            if auth::now() - session.created_at > PAIRING_UPLOAD_WINDOW_SECS {
                return api_error(
                    StatusCode::GONE,
                    "pairing_window_expired",
                    "配对文件上传已超时（15 分钟），请重新运行小助手",
                );
            }
            // Legacy: validate + keep on the session only.
            if body.is_empty() || body.len() > PAIRING_MAX_BYTES {
                return api_error(StatusCode::BAD_REQUEST, "bad_request", "配对文件为空或过大");
            }
            if let Err(e) = sideload::validate_pairing_bytes(&body) {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "pairing_invalid",
                    format!("配对文件格式不对：{e}"),
                );
            }
            let encrypted = state.crypto.encrypt(&body);
            let _ = sqlx::query(
                "UPDATE onboard_sessions SET pairing_blob = ?, pairing_uploaded_at = ?, \
                 code_used_at = COALESCE(code_used_at, ?), step = 'pairing_uploaded', \
                 error = NULL WHERE id = ?",
            )
            .bind(&encrypted)
            .bind(auth::now())
            .bind(auth::now())
            .bind(&session.id)
            .execute(&state.db)
            .await;
            let helper_token = issue_helper_token(&state, &session.id).await;
            Json(json!({
                "ok": true,
                "step": "pairing_uploaded",
                "pairingStatus": "uploaded",
                "helperToken": helper_token,
                "helperTokenExpiresInSecs": SESSION_TTL_SECS,
                "helperStatePath": "/onboard/api/state",
                "helperDownloadPath": "/onboard/api/helper/app.ipa",
            }))
            .into_response()
        }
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
    // invalid token is a plain 401 — never the wizard view.
    if helper_token_from(&headers).is_some() {
        return helper_state(State(state), headers).await;
    }
    // Full wizard state: portal login (web wizard) or helper admin
    // token (desktop helper), like the other wizard steps.
    if let Err(resp) = helper::require_portal_or_helper_admin(&state, &headers).await {
        return resp;
    }
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match api::first_account(&state).await {
        Ok(a) => a.map(|(row, _)| row.apple_id),
        Err(_) => None,
    };
    // Reaching here means portal login or a valid helper admin token
    // (the scoped helper-token view returned above), so the Apple ID
    // itself may be shown.
    let apple_id = account.clone();
    let pairing_types: Vec<String> = match &session.udid {
        Some(udid) => sqlx::query_scalar(
            "SELECT pairing_type FROM device_pairings WHERE udid = ? ORDER BY pairing_type",
        )
        .bind(udid)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default(),
        None => Vec::new(),
    };
    let token_issued = match &session.udid {
        Some(udid) => auth::device_token_issued(&state, udid).await,
        None => false,
    };
    // The install link carries a download-only token, never the
    // session token; it is handed out here (portal-logged-in) only
    // once signing has finished.
    let install_token = if session.step == "signed" {
        Some(state.crypto.derive_token("onboard-install", &session.id))
    } else {
        None
    };
    Json(json!({
        "step": session.step,
        "pairingStatus": pairing_status(&session),
        "pairingUploaded": session.pairing_uploaded_at.is_some(),
        "pairingTypes": pairing_types,
        "appleIdLoggedIn": account.is_some(),
        "appleId": apple_id,
        "deviceName": session.device_name,
        "udidTail": session.udid.as_ref().map(|u| auth::mask_tail(u)),
        "deviceTokenIssued": token_issued,
        "bundleId": session.bundle_id,
        "installToken": install_token,
        "error": session.error,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Team registration (independent step) + device token issuance
// ---------------------------------------------------------------------------

async fn register_team(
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
    let Some(udid) = session.udid.clone() else {
        return api_error(
            StatusCode::CONFLICT,
            "device_not_identified",
            "还没锁定设备 UDID，先完成配对上传",
        );
    };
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
    let (row, encrypted_spd) = account;
    let _portal_guard = match auth::acquire_portal_lock().await {
        Ok(guard) => guard,
        Err(_) => return auth::portal_busy_response(),
    };
    let mut dev_session = match api::dev_session(&state, &row, &encrypted_spd).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let team = match api::fetch_team(&mut dev_session, &row).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Err(e) = dev_session
        .ensure_device_registered(&team, &name, &udid, None)
        .await
    {
        let message = format!("注册设备到 team 失败：{e}");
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
async fn issue_token(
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
    let Some(udid) = session.udid.clone() else {
        return api_error(
            StatusCode::CONFLICT,
            "device_not_identified",
            "还没锁定设备 UDID，先完成配对上传再生成令牌",
        );
    };
    match auth::issue_device_token(&state, &udid).await {
        Ok(token) => Json(json!({
            "ok": true,
            "deviceToken": token,
            "udidTail": auth::mask_tail(&udid),
            "warning": "令牌只显示这一次；重新生成会让旧令牌失效，SideBridge 里要同步更换",
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e),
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
    let _session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match cert_status_value(&state).await {
        Ok(value) => Json(value).into_response(),
        Err(resp) => resp,
    }
}

/// Certificate count/limit for the stored Apple account (shared by
/// the wizard cert-status step and GET /helper/api/status). Hits
/// Apple's portal under the serial portal lock; callers that only
/// need a summary should treat Err as "unknown", not fatal.
pub(crate) async fn cert_status_value(state: &AppState) -> Result<Value, Response> {
    let account = match api::first_account(state).await {
        Ok(Some(a)) => a,
        Ok(None) => return Ok(json!({ "loggedIn": false, "certCount": null })),
        Err(resp) => return Err(resp),
    };
    let (row, encrypted_spd) = account;
    let _portal_guard = match auth::acquire_portal_lock().await {
        Ok(guard) => guard,
        Err(_) => return Err(auth::portal_busy_response()),
    };
    let mut dev_session = match api::dev_session(state, &row, &encrypted_spd).await {
        Ok(s) => s,
        Err(resp) => return Err(resp),
    };
    let team = match api::fetch_team(&mut dev_session, &row).await {
        Ok(t) => t,
        Err(resp) => return Err(resp),
    };
    // Free (personal) teams hold at most 2 active development
    // certificates; paid teams get no number here.
    let cert_limit = match team.r#type.as_deref() {
        Some(t) if t.to_lowercase().contains("free") => Some(api::FREE_TEAM_CERT_LIMIT),
        _ => None,
    };
    match dev_session.list_ios_certs(&team).await {
        Ok(certs) => Ok(json!({
            "loggedIn": true,
            "certCount": certs.len(),
            "certLimit": cert_limit,
            "warning": "免费账号最多 2 张证书；签名时如果证书已满，旧证书会被吊销，用旧证书签的 App 会失效。确认后再签。",
        })),
        Err(e) => Err(api_error(
            StatusCode::BAD_GATEWAY,
            "internal",
            format!("查询证书失败：{e}"),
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
    if let Err(resp) = helper::require_portal_or_helper_admin(&state, &headers).await {
        return resp;
    }
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let req: SignSbRequest = serde_json::from_slice(&body).unwrap_or(SignSbRequest {
        confirm_cert_risk: false,
    });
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
    let ipa_path = api::sidebridge_ipa_path(&state);
    if tokio::fs::metadata(&ipa_path).await.is_err() {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "sidebridge_ipa_missing",
            "服务器上没有未签名的 SideBridge 安装包，请管理员先放好",
        );
    }
    set_step(&state, &session.id, "signing", None).await;
    tokio::spawn(run_sign_sb(state, session, ipa_path, req.confirm_cert_risk));
    Json(json!({ "ok": true, "step": "signing" })).into_response()
}

async fn run_sign_sb(state: AppState, session: Session, ipa_path: PathBuf, confirm_cert_risk: bool) {
    let dir = session_dir(&state, &session.id);
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        set_step(&state, &session.id, "team_registered", Some(&format!("创建目录失败：{e}"))).await;
        return;
    }
    // First SideBridge sign never reuses a cached package either:
    // it must be signed with the current certificate set.
    match api::sign_ipa(&state, &ipa_path, &dir, confirm_cert_risk, false).await {
        Ok(bundle_id) => {
            let _ = sqlx::query(
                "UPDATE onboard_sessions SET step = 'signed', error = NULL, bundle_id = ? WHERE id = ?",
            )
            .bind(&bundle_id)
            .bind(&session.id)
            .execute(&state.db)
            .await;
            if let Some(udid) = &session.udid {
                let _ = sqlx::query(
                    "INSERT INTO sb_resign (udid, bundle_id, last_signed_at) VALUES (?, ?, ?) \
                     ON CONFLICT(udid) DO UPDATE SET bundle_id = excluded.bundle_id, \
                     last_signed_at = excluded.last_signed_at",
                )
                .bind(udid)
                .bind(&bundle_id)
                .bind(auth::now())
                .execute(&state.db)
                .await;
            }
            info!(
                "Onboard session {} SideBridge signed: {bundle_id}",
                auth::mask_tail(&session.id)
            );
        }
        Err(message) => {
            warn!(
                "Onboard sign {} failed: {message}",
                auth::mask_tail(&session.id)
            );
            set_step(&state, &session.id, "team_registered", Some(&message)).await;
        }
    }
}

fn base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(if host.starts_with("localhost") || host.starts_with("127.") {
            "http"
        } else {
            "https"
        });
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
        "SELECT {SESSION_COLS} FROM onboard_sessions \
         WHERE download_token_hash = ? AND expires_at > ?"
    ))
    .bind(auth::hash_hex(token))
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let session = row.map(|r| row_to_session(&r)).ok_or_else(|| {
        api_error(StatusCode::NOT_FOUND, "job_not_found", "安装链接不存在或已过期")
    })?;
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
    let session = match signed_session(&state, &token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let base = base_url(&headers);
    let ipa_url = format!("{base}/onboard/install/{token}/app.ipa");
    let bundle_id = session.bundle_id.clone().unwrap_or_default();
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
        <string>1.0</string>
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
    );
    (
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        plist,
    )
        .into_response()
}

async fn install_ipa(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let session = match signed_session(&state, &token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let path = session_dir(&state, &session.id).join("signed.ipa");
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"SideBridge.ipa\"".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("读取已签安装包失败：{e}"),
        ),
    }
}

async fn wizard_page() -> Html<&'static str> {
    Html(WIZARD_HTML)
}

const WIZARD_HTML: &str = include_str!("onboard_wizard.html");

