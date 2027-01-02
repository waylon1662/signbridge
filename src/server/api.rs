//! REST API for the SideBridge client (方案 B: login + signing stay server-side).
//!
//! Routes (served on the same listener as the Leptos portal; clients reach
//! them over public HTTPS with a device token, or over Tailscale Serve
//! 8443 as the management channel — see auth.rs for the exact policy):
//!   GET  /status              -> {loggedIn, account, team, sidebridge,
//!                                 transport}（transport 为小助手下发的
//!                                 传输模式 auto/direct/loopback，未设 null）
//!   POST /device/backup/ack   {lastBackupAt}「我已备份」（旧 /backup/ack 同通）
//!   POST /refresh-profiles    -> {profiles: [{bundleIdentifier, profileDataBase64,
//!                                 warnings}], warnings}
//!   POST /sign                -> 202 {jobId}   (multipart: ipa file + profiles JSON)
//!                                 jobs persist in DB (sign_jobs): restart keeps
//!                                 terminal jobs and resumes queued/running ones
//!   GET  /sign/{jobId}        -> {jobId, status, error, bundleId, createdAt}
//!   GET  /sign/{jobId}/download -> signed IPA bytes
//!   POST /device/resign-sb    -> 202 {jobId}   (re-sign stored SideBridge IPA)
//!
//! Errors are uniformly `{error: {code, message}}`.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::prelude::*;
use isideload::{
    dev::{
        app_groups::AppGroupsApi, app_ids::AppIdsApi, certificates::CertificatesApi,
        developer_session::DeveloperSession, device_type::DeveloperDeviceType,
        teams::{DeveloperTeam, TeamsApi},
        v1::{app_ids::V1AppIdsApi, capabilities::CapabilitiesApi, v1_dev_url},
    },
    sideload::{
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        sideloader::Sideloader,
        SideloaderBuilder, TeamSelection,
    },
    util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::server::{
    auth, ops,
    db::{storage::DbStorage, AccountRow},
    sideload,
    state::AppState,
};

const SIGN_JOB_RETENTION_SECS: i64 = 24 * 3600;
const SIGN_UPLOAD_LIMIT: usize = 512 * 1024 * 1024;
/// Free-space waterline signing admission must leave untouched,
/// on top of every in-flight job's byte reservation (P1-B2).
const DISK_WATERLINE_BYTES: u64 = 1024 * 1024 * 1024;
/// Terminal jobs retained for status/download: global caps, oldest
/// evicted first (P1-B2). The byte cap uses each job's reservation
/// estimate, so retained done packages cannot fill the disk either.
const TERMINAL_JOB_CAP_COUNT: usize = 32;
const TERMINAL_JOB_CAP_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/version", get(version))
        .route("/backup/ack", post(backup_ack))
        .route("/device/backup/ack", post(backup_ack))
        .route("/refresh-profiles", post(refresh_profiles))
        .route(
            "/sign",
            post(sign).layer(DefaultBodyLimit::max(SIGN_UPLOAD_LIMIT)),
        )
        .route("/sign/{job_id}", get(sign_status).delete(sign_cancel))
        .route("/sign/{job_id}/download", get(sign_download))
        .route("/sign/{job_id}/cancel", post(sign_cancel))
        .route("/device/resign-sb", post(resign_sb))
        .route("/device/token/revoke", post(revoke_own_token))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    auth::api_error(status, code, message)
}

fn bad_request(message: impl Into<String>) -> Response {
    api_error(StatusCode::BAD_REQUEST, "bad_request", message)
}

fn not_logged_in() -> Response {
    api_error(
        StatusCode::UNAUTHORIZED,
        "not_logged_in",
        "JAS has no Apple ID account; log in via the JAS portal first",
    )
}

/// Map a portal / sideload error message onto the agreed error codes.
fn map_portal_error(message: &str) -> (StatusCode, &'static str) {
    let m = message.to_lowercase();
    if auth::is_portal_external_timeout(message) {
        // Deadline expiry (SB-SRV-03): remote state unknown.
        (StatusCode::GATEWAY_TIMEOUT, auth::PORTAL_EXTERNAL_TIMEOUT_CODE)
    } else if m.contains("portal_busy") {
        (StatusCode::SERVICE_UNAVAILABLE, "portal_busy")
    } else if m.contains("rate") && (m.contains("limit") || m.contains("429"))
        || m.contains("too many requests")
    {
        (StatusCode::TOO_MANY_REQUESTS, "portal_rate_limited")
    } else if m.contains("app id")
        && (m.contains("maximum") || m.contains("limit") || m.contains("too many"))
    {
        (StatusCode::CONFLICT, "app_id_limit")
    } else if m.contains("maximum number of certificates") || m.contains("7460") {
        // Signing needed a new certificate but the team is at its limit
        // and the caller did not confirm revoking an old one.
        (StatusCode::BAD_REQUEST, "cert_risk_not_confirmed")
    } else if m.contains("certificate") && m.contains("revok") {
        (StatusCode::CONFLICT, "certificate_revoked")
    } else if m.contains("device") && (m.contains("not registered") || m.contains("register")) {
        (StatusCode::CONFLICT, "device_not_registered")
    } else if m.contains("session")
        || m.contains("token")
        || m.contains("unauthorized")
        || m.contains("authentication")
        || m.contains("grandslam")
        || m.contains("-29004")
    {
        (StatusCode::UNAUTHORIZED, "session_expired")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
}

/// Retry only transient failures (network, 429, 5xx, timeouts).
/// Auth/session, App-ID-limit and certificate errors will fail
/// identically on retry and must surface immediately.
pub(crate) fn is_transient_portal_error(message: &str) -> bool {
    let m = message.to_lowercase();
    if auth::is_portal_external_timeout(message) {
        // Never auto-retry a deadline expiry: Apple may already
        // have accepted the request (SB-SRV-03).
        return false;
    }
    if m.contains("unauthorized")
        || m.contains("authentication")
        || m.contains("-29004")
        || m.contains("session expired")
        || m.contains("maximum number of certificates")
        || (m.contains("app id") && (m.contains("maximum") || m.contains("limit")))
        || m.contains("portal_busy")
    {
        return false;
    }
    m.contains("429")
        || m.contains("too many requests")
        || m.contains("rate")
        || m.contains("timeout")
        || m.contains("timed out")
        || m.contains("connection")
        || m.contains("network")
        || m.contains("502")
        || m.contains("503")
        || m.contains("504")
        || m.contains("temporarily")
}

fn portal_error(context: &str, err: impl std::fmt::Display) -> Response {
    let message = format!("{context}: {err}");
    warn!("API portal error: {}", auth::redact_sensitive(&message));
    let (status, code) = map_portal_error(&message);
    api_error(status, code, message)
}

/// Job errors are persisted and later served verbatim, including
/// rows written by older builds: re-redact on the way out and keep
/// only the agreed {code, message} shape.
fn sanitize_job_error(error: Option<Value>) -> Option<Value> {
    let error = error?;
    let code = error
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("internal");
    let message = error
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("签名失败");
    Some(json!({
        "code": code,
        "message": auth::redact_sensitive(message),
    }))
}

/// Percent-encode one URL query/path component (RFC 3986
/// unreserved set passes through). Bundle identifiers are
/// charset-checked on refresh, but AppID identifiers read back
/// from Apple are not ours to trust inside a query string.
fn percent_encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Account / session helpers (same pattern as the Leptos server functions)
// ---------------------------------------------------------------------------

/// The explicit primary account (migration 008 is_primary, earliest
/// row as fallback), consistently across the client API, wizard and
/// helper (scheduler jobs carry their own account_id). Team choice
/// is likewise unified via pick_team.
pub(crate) async fn first_account(state: &AppState) -> Result<Option<(AccountRow, Vec<u8>)>, Response> {
    let row = sqlx::query(
        "SELECT id, apple_id, team_id, team_name FROM apple_accounts \
         ORDER BY is_primary DESC, rowid ASC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let row = {
        use sqlx::Row;
        AccountRow {
            id: row.get("id"),
            apple_id: row.get("apple_id"),
            team_id: row.get("team_id"),
            team_name: row.get("team_name"),
        }
    };
    let encrypted_spd: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT session_blob FROM apple_accounts WHERE id = ?")
            .bind(&row.id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
            })?;
    match encrypted_spd {
        Some(spd) => Ok(Some((row, spd))),
        None => Ok(None),
    }
}

/// Re-read one account by id and verify it is still the same
/// identity (REV-06): a caller that queued for the portal lock
/// with a snapshot row must not proceed on a stale session after
/// the account was deleted (claim already released) or replaced
/// while it waited. Returns the fresh row + session blob, or
/// `None` when the account is gone or its identity changed.
/// P3-3: DB errors are Err (500-class), not "account deleted" —
/// conflating them told users to re-login for a server fault.
pub(crate) async fn account_still_current(
    state: &AppState,
    id: &str,
    apple_id: &str,
) -> Result<Option<(AccountRow, Vec<u8>)>, Response> {
    let row = sqlx::query(
        "SELECT id, apple_id, team_id, team_name, session_blob \
         FROM apple_accounts WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", format!("账号复查失败：{e}")))?;
    let Some(row) = row else { return Ok(None) };
    use sqlx::Row;
    let fresh = AccountRow {
        id: row.get("id"),
        apple_id: row.get("apple_id"),
        team_id: row.get("team_id"),
        team_name: row.get("team_name"),
    };
    if fresh.apple_id != apple_id {
        return Ok(None);
    }
    let spd: Vec<u8> = row.get("session_blob");
    Ok(Some((fresh, spd)))
}

/// SB-SRV-10 (sign path): pure snapshot comparison shared by the
/// under-lock recheck below. Identity is id + apple_id + team:
/// a primary switch, a re-login replacing the row, or a team
/// change while queued all invalidate the snapshot (and any
/// cert-risk confirmation taken against it).
fn account_snapshot_unchanged(snapshot: &AccountRow, fresh: &AccountRow) -> bool {
    snapshot.id == fresh.id
        && snapshot.apple_id == fresh.apple_id
        && snapshot.team_id == fresh.team_id
}

/// Reload the primary account after a queue wait (portal lock /
/// inflight follower) and refuse to sign under a changed one,
/// mirroring onboard::reload_account_unchanged. Returns the
/// fresh row + session blob on success.
async fn reload_primary_unchanged(
    state: &AppState,
    snapshot: &AccountRow,
) -> Result<(AccountRow, Vec<u8>), String> {
    match first_account(state).await {
        Ok(Some((row, spd))) if account_snapshot_unchanged(snapshot, &row) => Ok((row, spd)),
        Ok(_) => Err(
            "account_changed: 排队期间 Apple 账号已变化，请重试签名".to_string(),
        ),
        Err(_) => Err("failed to reload account".to_string()),
    }
}

/// Primary account row regardless of session blob presence, so a
/// stored account whose session is missing is reported as existing
/// (sessionMissing) instead of vanishing into "not logged in".
pub(crate) async fn primary_account_row(state: &AppState) -> Option<AccountRow> {
    crate::server::db::primary_account(&state.db).await.ok().flatten()
}

pub(crate) async fn dev_session(
    state: &AppState,
    row: &AccountRow,
    encrypted_spd: &[u8],
) -> Result<DeveloperSession, Response> {
    dev_session_within(state, row, encrypted_spd, None).await
}

/// Developer-session construction clipped to a caller's total
/// deadline (P1-B1): the inner 180s bound is the per-call cap,
/// the remaining total budget wins when it is smaller. Exhausted
/// budget never starts the call.
async fn dev_session_within(
    state: &AppState,
    row: &AccountRow,
    encrypted_spd: &[u8],
    budget: Option<&DeadlineBudget>,
) -> Result<DeveloperSession, Response> {
    let anisette_url = state.anisette_url.read().await.clone();
    let fut = sideload::get_dev_session(
        &state.db,
        &row.apple_id,
        encrypted_spd,
        &state.crypto,
        &anisette_url,
    );
    let result = match budget {
        Some(budget) => {
            let Some(limit) = budget.call_timeout(std::time::Duration::from_secs(180))
            else {
                return Err(refresh_deadline_response());
            };
            match tokio::time::timeout(limit, fut).await {
                Ok(result) => result,
                Err(_) => {
                    return Err(portal_error(
                        "developer session",
                        format!(
                            "{}: 构建开发者会话超过刷新总期限未返回，远端状态请核对后再重试",
                            auth::PORTAL_EXTERNAL_TIMEOUT_CODE
                        ),
                    ))
                }
            }
        }
        None => fut.await,
    };
    result.map_err(|e| portal_error("developer session", e))
}

/// SB-SRV-13 checked selection (see sideload::pick_team_checked):
/// a vanished stored team is an error, never a silent fall-back.
fn pick_team_checked(
    teams: Vec<DeveloperTeam>,
    preferred_id: Option<&str>,
) -> Option<DeveloperTeam> {
    sideload::pick_team_checked(teams, preferred_id).ok()
}

pub(crate) async fn fetch_team(
    session: &mut DeveloperSession,
    row: &AccountRow,
) -> Result<DeveloperTeam, Response> {
    fetch_team_within(session, row, None).await
}

async fn fetch_team_within(
    session: &mut DeveloperSession,
    row: &AccountRow,
    budget: Option<&DeadlineBudget>,
) -> Result<DeveloperTeam, Response> {
    let limit = match budget {
        Some(budget) => match budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT) {
            Some(limit) => limit,
            None => return Err(refresh_deadline_response()),
        },
        None => auth::PORTAL_EXTERNAL_TIMEOUT,
    };
    let teams = auth::with_portal_timeout("获取开发者团队", limit, session.list_teams())
        .await
        .map_err(|e| portal_error("list teams", e))?;
    pick_team_checked(teams, row.team_id.as_deref()).ok_or_else(|| {
        api_error(
            StatusCode::CONFLICT,
            "team_not_found",
            "账号保存的团队已不在该 Apple ID 下，请重新登录选择团队",
        )
    })
}

/// Portal-lock acquire shielded from caller cancellation. The
/// waiter counter itself is RAII-guarded in auth.rs (SB-SRV-01),
/// so cancellation can no longer leak it; the spawn is retained
/// so a caller dropped mid-wait still cannot leave a half-taken
/// guard behind — the spawned task runs the wait to completion
/// and the guard drops with its result if the caller is gone.
async fn acquire_portal_lock()
-> Result<tokio::sync::MutexGuard<'static, ()>, auth::PortalBusy> {
    match tokio::spawn(auth::acquire_portal_lock()).await {
        Ok(result) => result,
        Err(_) => Err(auth::PortalBusy),
    }
}

// ---------------------------------------------------------------------------
// GET /status
// ---------------------------------------------------------------------------

/// Read-only version info, no sensitive data: reachable without the
/// portal login or a device token so clients can check compatibility.
async fn version() -> Response {
    Json(ops::version_info()).into_response()
}

/// "我已备份": record the acknowledgement server-side (30-day cycle).
async fn backup_ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = auth::require_device_auth(&state, &headers).await {
        return resp;
    }
    if let Err(e) = ops::record_backup_ack_at(&state.db, ops::backup_ack_time(&body)).await {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e);
    }
    let notices = ops::notices(&state, None).await;
    Json(json!({
        "ok": true,
        "backup": notices["backup"].clone(),
        "notices": notices["messages"].clone(),
    }))
    .into_response()
}

/// Self-service device-token revocation (lost phone): the presented
/// token revokes itself.
async fn revoke_own_token(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(Some(udid)) => udid,
        Ok(None) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "device_token_required",
                "需要设备令牌",
            )
        }
        Err(resp) => return resp,
    };
    // CAS on the presented token itself: verify-then-revoke-by-UDID
    // would let a token rotated away in between revoke its
    // replacement. Zero rows = already rotated/revoked.
    let presented = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let result = sqlx::query(
        "UPDATE device_tokens SET revoked_at = ? WHERE udid = ? \
         AND token_hash = ? AND revoked_at IS NULL",
    )
    .bind(auth::now())
    .bind(&udid)
    .bind(auth::hash_hex(&presented))
    .execute(&state.db)
    .await;
    match result {
        Ok(r) => {
            Json(json!({ "ok": true, "revoked": r.rows_affected() > 0 })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()),
    }
}

#[derive(Clone)]
struct StatusSnapshot {
    account_id: String,
    team_id: Option<String>,
    team_name: Option<String>,
    team_type: Option<&'static str>,
    /// None = never successfully probed (unknown, not "invalid").
    session_valid: Option<bool>,
    usage: Option<Value>,
    /// Last successful probe.
    at: i64,
    /// Last probe attempt (throttles retries after a failure).
    attempted_at: i64,
    /// Last probe error, when serving stale data.
    error: Option<String>,
}

const STATUS_SNAPSHOT_TTL_SECS: i64 = 60;

/// Free-team judgement shared by /status and refresh-profiles:
/// a type naming "free", or a free-shaped AppID quota
/// (max_quantity <= 10), means free. An unknown quota stays
/// conservative and
/// treat the team as free, so free-blocked capabilities are
/// warned about instead of silently attempted.
fn team_is_free(team_type: Option<&str>, max_quantity: Option<u64>) -> bool {
    team_type
        .map(|t| t.to_lowercase().contains("free"))
        .unwrap_or(false)
        || max_quantity.map(|q| q <= 10).unwrap_or(true)
}

/// Certificate limit to display. Apple does not report a cert
/// limit directly: free (personal) teams hold at most
/// FREE_TEAM_CERT_LIMIT, paid teams get no number here. The
/// team type alone cannot decide it -- a free personal team
/// reports type "Individual", same as a paid individual team;
/// only the AppID quota separates them (free-shaped <= 10).
/// Unknown quota + non-free type stays unknown (None) instead
/// of fabricating a limit.
pub(crate) fn cert_limit_for(team_type: Option<&str>, max_quantity: Option<u64>) -> Option<usize> {
    if team_type
        .map(|t| t.to_lowercase().contains("free"))
        .unwrap_or(false)
    {
        return Some(FREE_TEAM_CERT_LIMIT);
    }
    match max_quantity {
        Some(q) if q <= 10 => Some(FREE_TEAM_CERT_LIMIT),
        _ => None,
    }
}

fn status_snapshot_cell() -> &'static Mutex<Option<StatusSnapshot>> {
    static CELL: OnceLock<Mutex<Option<StatusSnapshot>>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(None))
}

fn status_refreshing() -> &'static std::sync::atomic::AtomicBool {
    static FLAG: OnceLock<std::sync::atomic::AtomicBool> = OnceLock::new();
    FLAG.get_or_init(|| std::sync::atomic::AtomicBool::new(false))
}

fn status_snapshot_generation() -> &'static std::sync::atomic::AtomicU64 {
    static GEN: OnceLock<std::sync::atomic::AtomicU64> = OnceLock::new();
    GEN.get_or_init(|| std::sync::atomic::AtomicU64::new(0))
}

pub(crate) fn clear_status_snapshot() {
    // Bump first: a probe already in flight must not refill the
    // snapshot with pre-clear (e.g. pre-revocation) data.
    status_snapshot_generation().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    *status_snapshot_cell()
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
}

async fn status_snapshot(
    state: &AppState,
    row: &AccountRow,
    encrypted_spd: &[u8],
) -> Option<StatusSnapshot> {
    use std::sync::atomic::Ordering;
    let cached = status_snapshot_cell()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .filter(|s| s.account_id == row.id);
    if let Some(snap) = &cached {
        let fresh = if snap.error.is_none() {
            auth::now() - snap.at < STATUS_SNAPSHOT_TTL_SECS
        } else {
            // Failed probe: retry at most every 15s, serve stale.
            auth::now() - snap.attempted_at < 15
        };
        if fresh {
            return cached;
        }
    }
    // Single-flight: only one caller refreshes; others serve stale.
    if status_refreshing()
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return cached;
    }
    struct RefreshGuard;
    impl Drop for RefreshGuard {
        fn drop(&mut self) {
            status_refreshing().store(false, Ordering::SeqCst);
        }
    }
    let _guard = RefreshGuard;
    let generation = status_snapshot_generation().load(Ordering::SeqCst);
    // Never queue behind signing (or jump the portal queue): busy
    // portal = serve stale.
    let Some(_portal_guard) = auth::try_acquire_portal_lock() else {
        return cached;
    };
    let enrich = async {
        let mut session = dev_session(state, row, encrypted_spd).await.ok()?;
        let teams = session.list_teams().await.ok()?;
        let team = pick_team_checked(teams, row.team_id.as_deref())?;
        let app_ids = session
            .list_app_ids(&team, DeveloperDeviceType::Ios)
            .await
            .ok();
        let usage = app_ids.as_ref().map(|resp| {
            (
                resp.app_ids.len() as i64,
                resp.max_quantity.map(|q| q as i64),
                resp.available_quantity,
            )
        });
        let max_quantity = app_ids.as_ref().and_then(|r| r.max_quantity);
        let ty = if team_is_free(team.r#type.as_deref(), max_quantity.map(|q| q as u64)) {
            // Unknown type + unknown quota is conservative-free for
            // capability planning, but /status must not claim a
            // type it does not know.
            if team.r#type.is_none() && max_quantity.is_none() {
                None
            } else {
                Some("free")
            }
        } else {
            Some("paid")
        };
        Some((team, ty, usage))
    };
    let snap = match tokio::time::timeout(std::time::Duration::from_secs(15), enrich).await {
        Ok(Some((team, ty, usage))) => {
            let usage_value = match usage {
                Some((used, max, avail)) => {
                    ops::record_app_id_usage(&state.db, used, max, avail).await;
                    Some(ops::app_id_usage_value(
                        Some(used),
                        max,
                        avail,
                        Some(auth::now()),
                    ))
                }
                None => None,
            };
            StatusSnapshot {
                account_id: row.id.clone(),
                team_id: Some(team.team_id),
                team_name: team.name,
                team_type: ty,
                session_valid: Some(true),
                usage: usage_value,
                at: auth::now(),
                attempted_at: auth::now(),
                error: None,
            }
        }
        // Probe failed/timed out: keep the last good snapshot marked
        // stale with the error instead of overwriting it with a
        // fabricated "session invalid".
        _ => match cached.clone() {
            Some(mut snap) => {
                snap.attempted_at = auth::now();
                snap.error = Some("状态刷新失败，显示的是上次成功的数据".to_string());
                snap
            }
            None => StatusSnapshot {
                account_id: row.id.clone(),
                team_id: row.team_id.clone(),
                team_name: row.team_name.clone(),
                team_type: None,
                session_valid: None,
                usage: None,
                at: 0,
                attempted_at: auth::now(),
                error: Some("状态刷新失败".to_string()),
            },
        },
    };
    if status_snapshot_generation().load(Ordering::SeqCst) == generation {
        *status_snapshot_cell()
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(snap.clone());
    }
    Some(snap)
}

/// 助手 overview/status 用：查苹果真实 AppID 用量（60s 快照+
/// 单飞，查不到回 None 走快照/估算兜底），不再只靠估算。
pub(crate) async fn live_app_id_usage(state: &AppState) -> Option<serde_json::Value> {
    let (row, spd) = first_account(state).await.ok()??;
    status_snapshot(state, &row, &spd).await.and_then(|s| s.usage)
}

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let device_udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    // SB-X-17: require_device_auth success always carries a UDID;
    // the old "management" value was unreachable.
    let device_auth = "token";
    // Throttled (1h) background cleanup also rides /status polling,
    // not only sign submissions; the periodic task covers idle.
    spawn_background_cleanup(&state);
    let sidebridge = sidebridge_status(&state, device_udid.as_deref()).await;
    // 小助手下发的传输模式，手机端读此字段生效；未设过为 null。
    let transport = ops::transport_mode_for(&state.db, device_udid.as_deref()).await;
    // Helper-reported free-slot count for THIS device (device
    // token identifies it); explicit unknown until reported.
    let free_slots = ops::free_slots_for(&state.db, device_udid.as_deref()).await;
    let account = match first_account(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some((row, encrypted_spd)) = account else {
        let notices = ops::notices(&state, None).await;
        // Account exists but its session blob is missing: say so
        // instead of reporting no account at all.
        let existing = primary_account_row(&state).await;
        let account_count = crate::server::db::account_count(&state.db).await;
        let (account_json, team_json) = match &existing {
            Some(row) => (
                json!({
                    "appleID": auth::mask_email(&row.apple_id),
                    "identifier": row.id,
                    "primary": true,
                    "accountCount": account_count,
                    "sessionMissing": true,
                }),
                match &row.team_id {
                    Some(id) => json!({
                        "identifier": id,
                        "name": row.team_name.clone().unwrap_or_default(),
                        "type": Value::Null,
                    }),
                    None => Value::Null,
                },
            ),
            None => (Value::Null, Value::Null),
        };
        return Json(json!({
            "loggedIn": false,
            "sessionMissing": existing.is_some(),
            "account": account_json, "team": team_json,
            "deviceAuth": device_auth,
            "deviceTokenRequired": true,
            "mustChangePassword": crate::server::admin::must_change_password(),
            "sidebridge": sidebridge,
            "transport": transport,
            "freeSlotsUsed": free_slots.as_ref().map(|r| json!(r.used)).unwrap_or(Value::Null),
            "freeSlots": ops::free_slots_value(free_slots.as_ref()),
            "version": ops::version_info(),
            "appIdUsage": notices["appIdUsage"].clone(),
            "backup": notices["backup"].clone(),
            "refreshFailures": notices["refreshFailures"].clone(),
            "notices": notices["messages"].clone(),
            "serverTime": auth::now(),
        }))
        .into_response();
    };

    // Live portal enrichment (team name/type, session validity,
    // AppID usage) behind a 60s snapshot with single-flight refresh:
    // /status polling must not hit Apple (and grab the portal lock)
    // on every call. Stale snapshot is served while one refresh is
    // in flight or the portal queue is busy; the stored account
    // remains the source of truth for loggedIn.
    let snapshot = status_snapshot(&state, &row, &encrypted_spd).await;
    let team_id = snapshot
        .as_ref()
        .and_then(|s| s.team_id.clone())
        .or_else(|| row.team_id.clone());
    let team_name = snapshot
        .as_ref()
        .and_then(|s| s.team_name.clone())
        .or_else(|| row.team_name.clone());
    let team_type = snapshot.as_ref().and_then(|s| s.team_type);
    let session_valid = snapshot.as_ref().and_then(|s| s.session_valid);
    let session_stale = snapshot
        .as_ref()
        .map(|s| s.error.is_some() || auth::now() - s.at >= STATUS_SNAPSHOT_TTL_SECS)
        .unwrap_or(true);
    let session_error = snapshot.as_ref().and_then(|s| s.error.clone());
    let live_usage = snapshot.as_ref().and_then(|s| s.usage.clone());
    let account_count = crate::server::db::account_count(&state.db).await;
    let latest_login = crate::server::apple_login::latest_login(&state).await;
    let (login_key, login_progress) = match &latest_login {
        Some(l) => (
            json!(l.key),
            crate::server::apple_login::login_progress_json(&l.progress),
        ),
        None => (Value::Null, Value::Null),
    };
    let notices = ops::notices(&state, live_usage).await;

    let team = match (team_id, team_name) {
        (Some(id), name) => json!({
            "identifier": id,
            "name": name.unwrap_or_default(),
            "type": team_type,
        }),
        _ => Value::Null,
    };

    Json(json!({
        "loggedIn": true,
        "account": {
            "appleID": auth::mask_email(&row.apple_id),
            "identifier": row.id,
            "primary": true,
            "accountCount": account_count,
        },
        "team": team,
        "sessionValid": session_valid,
        "sessionStale": session_stale,
        "sessionError": session_error,
        "loginKey": login_key,
        "loginProgress": login_progress,
        "deviceAuth": device_auth,
        "deviceTokenRequired": true,
            "mustChangePassword": crate::server::admin::must_change_password(),
        "sidebridge": sidebridge,
        "transport": transport,
        "freeSlotsUsed": free_slots.as_ref().map(|r| json!(r.used)).unwrap_or(Value::Null),
        "freeSlots": ops::free_slots_value(free_slots.as_ref()),
        "version": ops::version_info(),
        "appIdUsage": notices["appIdUsage"].clone(),
        "backup": notices["backup"].clone(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// POST /refresh-profiles
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    device_type: String,
    items: Vec<RefreshItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshItem {
    bundle_identifier: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    app_groups: Vec<String>,
    #[serde(default)]
    entitlement_keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// Entitlement keys -> App ID capabilities.
//
// The client sends every entitlement key of the app. Three classes:
// - inherent keys every team profile already carries (no capability);
// - com.apple.security.application-groups (handled by the app-group
//   feature + group assignment below);
// - everything else needs the matching App ID capability enabled or
//   the downloaded profile will not contain that entitlement.
// Capability mapping comes from Apple's v1 capabilities list
// (profileKey -> capability id), the same source isideload's sign
// path uses; keys with no mapping, or mapped to a capability a free
// team cannot use, are reported back as explicit warnings (response
// + log) instead of being silently dropped.
// ---------------------------------------------------------------------------

const APP_GROUPS_ENTITLEMENT_KEY: &str = "com.apple.security.application-groups";

const INHERENT_ENTITLEMENT_KEYS: &[&str] = &[
    "application-identifier",
    "com.apple.developer.team-identifier",
    "get-task-allow",
    "keychain-access-groups",
];

/// Capabilities a free (personal) team cannot enable; mirrors
/// isideload's FREE_BLOCKED_CAPS so refresh and sign agree.
const FREE_BLOCKED_CAPABILITIES: &[&str] = &[
    "AUTOFILL_CREDENTIAL_PROVIDER",
    "APPLE_ID_AUTH",
    "MERCHANT_ACCESSIBILITY_CONTROL",
    "ICLOUD",
    "NETWORK_SLICING",
    "ICLOUD_EXTENDED_SHARE_ACCESS",
    "IN_APP_PURCHASE",
    "MDM_MANAGED_ASSOCIATED_DOMAINS",
    "JOURNALING_SUGGESTIONS",
];

#[derive(PartialEq)]
enum EntitlementClass {
    Inherent,
    AppGroups,
    NeedsCapability,
}

fn classify_entitlement_key(key: &str) -> EntitlementClass {
    if key == APP_GROUPS_ENTITLEMENT_KEY {
        EntitlementClass::AppGroups
    } else if INHERENT_ENTITLEMENT_KEYS.contains(&key) {
        EntitlementClass::Inherent
    } else {
        EntitlementClass::NeedsCapability
    }
}

/// Pure planning: given (capability id, profile keys) pairs, decide
/// which capabilities to enable for these entitlement keys and which
/// keys cannot be satisfied (explicit warnings, never silent).
/// When app groups are wanted (or already enabled on the AppID),
/// their capability rides along in the same update so a
/// replace-style PATCH cannot drop it. Whether Apple's internal
/// v1 PATCH replaces or merges the capability set is not
/// documented and unverified against a real account, so this
/// code assumes the worst (replace): the client sends the app's
/// complete entitlement key list, app-groups is preserved above,
/// and settings-bearing capabilities enabled here carry
/// `settings: []` in isideload's payload, which is warned about
/// explicitly instead of silently assumed safe.
fn plan_capabilities(
    entitlement_keys: &[String],
    capabilities: &[(String, Vec<String>)],
    wants_groups: bool,
    team_is_free: bool,
) -> (Vec<String>, Vec<String>) {
    let find_cap = |key: &str| {
        capabilities
            .iter()
            .find(|(_, keys)| keys.iter().any(|k| k == key))
            .map(|(id, _)| id.clone())
    };
    let mut enable: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for key in entitlement_keys {
        if classify_entitlement_key(key) != EntitlementClass::NeedsCapability {
            continue;
        }
        match find_cap(key) {
            None => warnings.push(format!(
                "entitlement {key} 无对应 capability，未启用，profile 可能不含该权限"
            )),
            Some(cap)
                if team_is_free && FREE_BLOCKED_CAPABILITIES.contains(&cap.as_str()) =>
            {
                warnings.push(format!(
                    "entitlement {key} 对应 capability {cap} 免费团队不支持，未启用，profile 可能不含该权限"
                ))
            }
            Some(cap) => {
                if !team_is_free && FREE_BLOCKED_CAPABILITIES.contains(&cap.as_str()) {
                    warnings.push(format!(
                        "entitlement {key} 对应 capability {cap} 已启用，但启用请求不带 settings，容器等配置请在开发者门户确认"
                    ));
                }
                if !enable.contains(&cap) {
                    enable.push(cap);
                }
            }
        }
    }
    if wants_groups && !enable.is_empty() {
        if let Some(cap) = find_cap(APP_GROUPS_ENTITLEMENT_KEY) {
            if !enable.contains(&cap) {
                enable.push(cap);
            }
        }
    }
    (enable, warnings)
}

/// Merge already-enabled capabilities with the ones this refresh
/// needs, preserving the existing order. isideload's
/// v1_update_app_id PATCHes relationships.bundleIdCapabilities.data
/// as exactly the list it is given (full-object attributes resent,
/// no read/merge of the current set), so the caller must pass the
/// complete desired set or omitted capabilities are dropped.
fn merge_capabilities(existing: &[String], enable: &[String]) -> Vec<String> {
    let mut merged = existing.to_vec();
    for cap in enable {
        if !merged.contains(cap) {
            merged.push(cap.clone());
        }
    }
    merged
}

/// Parse the currently enabled capability ids out of a v1
/// bundleIds response (include=bundleIdCapabilities). Accepts the
/// private shape (full bundleIdCapabilities objects carrying
/// attributes.enabled + relationships.capability.data.id) and the
/// JSON:API linkage shape (relationship data = {type, id} plus
/// top-level included[] with attributes.capabilityType). Returns
/// None when the shape is not recognisable or any linked entry
/// cannot be resolved: a partial set must never be PATCHed back,
/// because the replace-style update would clear the rest.
#[cfg(test)]
fn parse_enabled_capabilities(
    response: &Value,
    identifier: &str,
    known: &[String],
) -> Option<Vec<String>> {
    parse_enabled_capabilities_with_settings(response, identifier, known)
        .map(|caps| caps.into_iter().map(|(id, _)| id).collect())
}

/// Like parse_enabled_capabilities, but also returns each enabled
/// capability's existing `settings` value. The replace-style PATCH
/// must resend those settings: isideload's v1_update_app_id hardcodes
/// `settings: []` for every capability, which wipes container /
/// iCloud-style configuration on capabilities this refresh did not
/// even touch. `None` settings = the response shape did not carry
/// them, so the caller must fail closed and skip the PATCH rather
/// than guess an empty list.
fn parse_enabled_capabilities_with_settings(
    response: &Value,
    identifier: &str,
    known: &[String],
) -> Option<Vec<(String, Option<Value>)>> {
    let bundle = response
        .get("data")?
        .as_array()?
        .iter()
        .find(|b| {
            b.get("attributes")
                .and_then(|a| a.get("identifier"))
                .and_then(|v| v.as_str())
                == Some(identifier)
        })?;
    let linked = bundle
        .get("relationships")?
        .get("bundleIdCapabilities")?
        .get("data")?
        .as_array()?;
    let included: Vec<&Value> = response
        .get("included")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter(|item| {
                    item.get("type").and_then(|v| v.as_str()) == Some("bundleIdCapabilities")
                })
                .collect()
        })
        .unwrap_or_default();
    if linked.is_empty() && !included.is_empty() {
        return None;
    }
    let mut enabled: Vec<(String, Option<Value>)> = Vec::new();
    for entry in linked {
        let mut candidates: Vec<&Value> = vec![entry];
        if let Some(id) = entry.get("id").and_then(|v| v.as_str()) {
            if let Some(full) = included
                .iter()
                .find(|item| item.get("id").and_then(|v| v.as_str()) == Some(id))
            {
                candidates.push(*full);
            }
        }
        let explicitly_disabled = candidates.iter().any(|c| {
            c.get("attributes")
                .and_then(|a| a.get("enabled"))
                .and_then(|v| v.as_bool())
                == Some(false)
        });
        if explicitly_disabled {
            continue;
        }
        let mut cap_id: Option<String> = None;
        for candidate in &candidates {
            if let Some(id) = candidate
                .get("relationships")
                .and_then(|r| r.get("capability"))
                .and_then(|r| r.get("data"))
                .and_then(|d| d.get("id"))
                .and_then(|v| v.as_str())
            {
                cap_id = Some(id.to_string());
                break;
            }
            if let Some(id) = candidate
                .get("attributes")
                .and_then(|a| a.get("capabilityType"))
                .and_then(|v| v.as_str())
            {
                cap_id = Some(id.to_string());
                break;
            }
        }
        if cap_id.is_none() {
            // Linkage-only entries: the id is either the capability
            // id itself or "<bundleId resource id>_<CAPABILITY>".
            for candidate in &candidates {
                let Some(id) = candidate.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                if known.iter().any(|k| k == id) {
                    cap_id = Some(id.to_string());
                    break;
                }
                // Capability ids contain '_' themselves
                // (PUSH_NOTIFICATIONS): match a known id as the
                // "_<CAPABILITY>" suffix, longest first.
                let mut known_sorted: Vec<&String> = known.iter().collect();
                known_sorted.sort_by_key(|k| std::cmp::Reverse(k.len()));
                if let Some(k) = known_sorted
                    .iter()
                    .find(|k| id.ends_with(&format!("_{}", k.as_str())))
                {
                    cap_id = Some((*k).clone());
                    break;
                }
            }
        }
        let cap_id = cap_id?;
        // Existing settings ride along verbatim (null included);
        // absent key = unknown, never assumed empty.
        let settings = candidates.iter().find_map(|c| {
            c.get("attributes")
                .and_then(|a| a.get("settings"))
                .cloned()
        });
        if !enabled.iter().any(|(id, _)| id == &cap_id) {
            enabled.push((cap_id, settings));
        }
    }
    Some(enabled)
}

/// Read the App ID's currently enabled capabilities from the v1
/// API so the replace-style PATCH can carry them along.
async fn fetch_enabled_capabilities(
    session: &mut DeveloperSession,
    team: &DeveloperTeam,
    app_id: &isideload::dev::app_ids::AppId,
    known: &[String],
    budget: &DeadlineBudget,
) -> Result<Vec<(String, Option<Value>)>, String> {
    let endpoint = v1_dev_url("bundleIds");
    // Prefer include= so the relationship is populated; fall back
    // to the plain list query (same shape v1_get_app_id uses) in
    // case the private endpoint rejects include but still embeds
    // the relationship by default.
    let encoded_identifier = percent_encode_component(&app_id.identifier);
    let queries = [
        format!(
            "limit=100&filter[identifier]={encoded_identifier}&include=bundleIdCapabilities"
        ),
        format!("limit=100&filter[identifier]={encoded_identifier}"),
    ];
    let mut last_error = "响应未带可识别的 bundleIdCapabilities 关系".to_string();
    for query in queries {
        let body = json!({
            "teamId": team.team_id,
            "urlEncodedQueryParams": query,
        });
        let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT) else {
            return Err(format!(
                "{}: 读取 App ID capability 前刷新总期限已耗尽",
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE
            ));
        };
        match auth::with_portal_timeout("读取 App ID capability", limit, session.v1_get(&endpoint, Some(body))).await {
            Ok(response) => {
                if let Some(enabled) = parse_enabled_capabilities_with_settings(
                    &response,
                    &app_id.identifier,
                    known,
                ) {
                    return Ok(enabled);
                }
            }
            Err(e) => last_error = auth::redact_sensitive(&e.to_string()),
        }
    }
    Err(last_error)
}

/// Build the replace-style bundleIds PATCH payload, resending each
/// capability's existing settings verbatim (newly enabled ones get
/// the empty list isideload would send, warned about by the
/// planner). Pure so the settings-preservation is unit-testable.
fn build_capability_patch_payload(
    resource_id: &str,
    identifier: &str,
    seed_id: &str,
    team_id: &str,
    name: &str,
    wildcard: bool,
    capabilities: &[(String, Value)],
) -> Value {
    let bundle_id_capabilities: Vec<Value> = capabilities
        .iter()
        .map(|(capability_id, settings)| {
            json!({
                "type": "bundleIdCapabilities",
                "attributes": {
                    "enabled": true,
                    "settings": settings,
                },
                "relationships": {
                    "capability": {
                        "data": {
                            "type": "capabilities",
                            "id": capability_id,
                        }
                    }
                }
            })
        })
        .collect();
    json!({
        "data": {
            "type": "bundleIds",
            "id": resource_id,
            "attributes": {
                "identifier": identifier,
                "seedId": seed_id,
                "teamId": team_id,
                "name": name,
                "wildcard": wildcard,
            },
            "relationships": {
                "bundleIdCapabilities": {
                    "data": bundle_id_capabilities
                }
            }
        }
    })
}

/// Enable the capabilities this item's entitlement keys need.
/// Failures degrade to warnings (the profile is still returned, as
/// before) but are never silent: response warnings + server log.
/// The capabilities list is fetched once per refresh request.
async fn apply_entitlement_capabilities(
    session: &mut DeveloperSession,
    team: &DeveloperTeam,
    app_id: &isideload::dev::app_ids::AppId,
    item: &RefreshItem,
    wants_groups: bool,
    team_is_free: bool,
    caps_cache: &mut Option<Result<Vec<(String, Vec<String>)>, String>>,
    budget: &DeadlineBudget,
) -> Vec<String> {
    let needs: Vec<&String> = item
        .entitlement_keys
        .iter()
        .filter(|k| classify_entitlement_key(k) == EntitlementClass::NeedsCapability)
        .collect();
    if needs.is_empty() {
        return Vec::new();
    }
    if caps_cache.is_none() {
        let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT) else {
            let warning = format!(
                "{}: 获取 capability 列表前刷新总期限已耗尽，未启用 {}",
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
                needs
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            warn!("API refresh-profiles: {} {warning}", item.bundle_identifier);
            return vec![warning];
        };
        *caps_cache = Some(
            auth::with_portal_timeout(
                "获取 capability 列表",
                limit,
                session.v1_list_capabilities(team),
            )
            .await
                .map(|resp| {
                    resp.data
                        .into_iter()
                        .map(|cap| {
                            let keys = cap
                                .attributes
                                .entitlements
                                .unwrap_or_default()
                                .into_iter()
                                .map(|e| e.profile_key)
                                .collect();
                            (cap.id, keys)
                        })
                        .collect()
                })
                .map_err(|e| auth::redact_sensitive(&e.to_string())),
        );
    }
    let capabilities = match caps_cache.as_ref().unwrap() {
        Ok(caps) => caps,
        Err(e) => {
            let warning = format!(
                "entitlement capability 列表获取失败，未启用 {}：{e}",
                needs
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            warn!("API refresh-profiles: {} {warning}", item.bundle_identifier);
            return vec![warning];
        }
    };
    let (enable, mut warnings) = plan_capabilities(
        &item.entitlement_keys,
        capabilities,
        wants_groups,
        team_is_free,
    );
    for warning in &warnings {
        warn!("API refresh-profiles: {} {warning}", item.bundle_identifier);
    }
    if !enable.is_empty() {
        // v1_update_app_id is replace-style: PATCH only the merged
        // set (existing + needed), never just the new ones. If the
        // existing set cannot be read, skip the PATCH entirely
        // rather than risk clearing capabilities already enabled.
        let known: Vec<String> = capabilities.iter().map(|(id, _)| id.clone()).collect();
        match fetch_enabled_capabilities(session, team, app_id, &known, budget).await {
            Err(e) => {
                let warning = format!(
                    "entitlement capability 现有启用集合读取失败，未 PATCH 以免清掉已有 capability（{}）：{e}",
                    enable.join(", ")
                );
                warn!("API refresh-profiles: {} {warning}", item.bundle_identifier);
                warnings.push(warning);
            }
            Ok(existing) => {
                let existing_ids: Vec<String> =
                    existing.iter().map(|(id, _)| id.clone()).collect();
                let merged = merge_capabilities(&existing_ids, &enable);
                if merged == existing_ids {
                    info!(
                        "API refresh-profiles: {} capabilities {:?} already enabled, no PATCH",
                        item.bundle_identifier, enable
                    );
                } else if existing.iter().any(|(_, settings)| settings.is_none()) {
                    // Settings of an already-enabled capability are
                    // unknown in this response shape: a replace-style
                    // PATCH would resend settings: [] and wipe them.
                    // Fail closed, same as an unreadable existing set.
                    let warning = format!(
                        "entitlement capability 已有 settings 读取不到，未 PATCH 以免清掉已有配置（{}）",
                        enable.join(", ")
                    );
                    warn!("API refresh-profiles: {} {warning}", item.bundle_identifier);
                    warnings.push(warning);
                } else {
                    // Own PATCH instead of isideload's v1_update_app_id
                    // (which hardcodes settings: [] for every
                    // capability): existing settings are resent
                    // verbatim, only newly enabled ones start empty.
                    let patch_caps: Vec<(String, Value)> = merged
                        .iter()
                        .map(|id| {
                            let settings = existing
                                .iter()
                                .find(|(existing_id, _)| existing_id == id)
                                .and_then(|(_, settings)| settings.clone())
                                .unwrap_or_else(|| json!([]));
                            (id.clone(), settings)
                        })
                        .collect();
                    let resource = match budget
                        .call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
                    {
                        Some(limit) => {
                            auth::with_portal_timeout(
                                "读取 App ID 资源",
                                limit,
                                session.v1_get_app_id(team, app_id),
                            )
                            .await
                        }
                        None => Err(format!(
                            "{}: 读取 App ID 资源前刷新总期限已耗尽",
                            auth::PORTAL_EXTERNAL_TIMEOUT_CODE
                        )),
                    };
                    match resource {
                        Ok(Some(resource)) => {
                            let payload = build_capability_patch_payload(
                                &resource.id,
                                &resource.attributes.identifier,
                                &resource.attributes.seed_id,
                                &team.team_id,
                                &resource.attributes.name,
                                resource.attributes.wildcard,
                                &patch_caps,
                            );
                            let endpoint = v1_dev_url(&format!(
                                "bundleIds/{}",
                                percent_encode_component(&resource.id)
                            ));
                            let patched = match budget
                                .call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
                            {
                                Some(limit) => {
                                    auth::with_portal_timeout(
                                        "启用 App ID capability",
                                        limit,
                                        session.v1_patch(&endpoint, payload),
                                    )
                                    .await
                                }
                                None => Err(format!(
                                    "{}: 启用 App ID capability 前刷新总期限已耗尽",
                                    auth::PORTAL_EXTERNAL_TIMEOUT_CODE
                                )),
                            };
                            match patched {
                                Ok(_) => info!(
                                    "API refresh-profiles: {} enabled capabilities {:?} (merged set {:?}, existing settings preserved)",
                                    item.bundle_identifier, enable, merged
                                ),
                                Err(e) => {
                                    let warning = format!(
                                        "entitlement capability 启用失败（{}）：{}",
                                        enable.join(", "),
                                        auth::redact_sensitive(&e)
                                    );
                                    warn!(
                                        "API refresh-profiles: {} {warning}",
                                        item.bundle_identifier
                                    );
                                    warnings.push(warning);
                                }
                            }
                        }
                        Ok(None) => {
                            let warning = format!(
                                "entitlement capability 启用失败（{}）：v1 App ID 资源不存在",
                                enable.join(", ")
                            );
                            warn!(
                                "API refresh-profiles: {} {warning}",
                                item.bundle_identifier
                            );
                            warnings.push(warning);
                        }
                        Err(e) => {
                            let warning = format!(
                                "entitlement capability 启用失败（{}）：{}",
                                enable.join(", "),
                                auth::redact_sensitive(&e)
                            );
                            warn!(
                                "API refresh-profiles: {} {warning}",
                                item.bundle_identifier
                            );
                            warnings.push(warning);
                        }
                    }
                }
            }
        }
    }
    warnings
}

/// Flatten per-profile warnings into one top-level list (bundle id
/// prefixed) for clients that only read the top level.
fn collect_profile_warnings(profiles: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for profile in profiles {
        let bundle = profile
            .get("bundleIdentifier")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some(warnings) = profile.get("warnings").and_then(|v| v.as_array()) {
            for warning in warnings.iter().filter_map(|v| v.as_str()) {
                out.push(format!("{bundle}: {warning}"));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Profile cache: short-lived de-duplication only. A refresh must fetch
// a fresh profile from Apple so the expiry moves forward; reusing a
// still-valid profile for days would silently stop renewing. Entries
// therefore live a few minutes at most, keyed by account + bundle id +
// app groups + entitlement keys. The cache is also dropped when a
// device registers on the team (cached profiles do not cover the new
// device), after any certificate revocation, and on restart.
// Signing-result cache invalidation is documented at sign_ipa.
// ---------------------------------------------------------------------------

const PROFILE_CACHE_TTL_SECS: i64 = 180;

struct CachedProfile {
    profile_b64: String,
    valid_until: i64,
    /// Entitlement warnings from the fetch that produced this
    /// profile; replayed on cache hits so they are not lost.
    warnings: Vec<String>,
}

fn profile_cache() -> &'static Mutex<HashMap<String, CachedProfile>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedProfile>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn profile_cache_key(
    apple_id: &str,
    team_id: Option<&str>,
    device_type: &str,
    device_udid: Option<&str>,
    item: &RefreshItem,
) -> String {
    // JSON array encoding: comma-joined lists collide (["a,b"] vs
    // ["a","b"]); sorted+deduped so order doesn't fragment the cache.
    let norm = |v: &[String]| -> Vec<String> {
        let mut out: Vec<String> = v.iter().map(|s| s.trim().to_string()).collect();
        out.sort_unstable();
        out.dedup();
        out
    };
    serde_json::json!([
        apple_id.trim().to_lowercase(),
        team_id.unwrap_or(""),
        device_type.to_lowercase(),
        device_udid.unwrap_or(""),
        item.bundle_identifier,
        norm(&item.app_groups),
        norm(&item.entitlement_keys),
    ])
    .to_string()
}

/// Fill still-empty profile slots from the cache under `team_id`.
/// Store and lookup must use the same team identity: entries are
/// stored under the team actually fetched from, so when the
/// stored row has no team_id the pre-fetch lookups (team_id None)
/// can never hit and the caller re-checks with the fetched team.
fn fill_profiles_from_cache(
    profiles: &mut [Option<Value>],
    items: &[RefreshItem],
    apple_id: &str,
    team_id: Option<&str>,
    device_type: &str,
    device_udid: Option<&str>,
) {
    for (index, item) in items.iter().enumerate() {
        if profiles[index].is_none() {
            profiles[index] = cached_profile(&profile_cache_key(
                apple_id,
                team_id,
                device_type,
                device_udid,
                item,
            ))
            .map(|(profile_b64, warnings)| {
                json!({
                    "bundleIdentifier": item.bundle_identifier,
                    "profileDataBase64": profile_b64,
                    "warnings": warnings,
                })
            });
        }
    }
}

fn cached_profile(key: &str) -> Option<(String, Vec<String>)> {
    let mut cache = profile_cache().lock().unwrap_or_else(|p| p.into_inner());
    match cache.get(key) {
        Some(entry) if entry.valid_until > auth::now() => {
            Some((entry.profile_b64.clone(), entry.warnings.clone()))
        }
        Some(_) => {
            cache.remove(key);
            None
        }
        None => None,
    }
}

/// ExpirationDate inside a .mobileprovision (the signed plist keeps the
/// XML readable). None when it cannot be parsed.
fn profile_expiry_unix(bytes: &[u8]) -> Option<i64> {
    let text = String::from_utf8_lossy(bytes);
    let after_key = text.split("<key>ExpirationDate</key>").nth(1)?;
    let date = after_key.split("<date>").nth(1)?.split("</date>").next()?;
    chrono::DateTime::parse_from_rfc3339(date.trim())
        .ok()
        .map(|t| t.timestamp())
}

fn store_cached_profile(
    key: String,
    profile_b64: String,
    profile_bytes: &[u8],
    warnings: Vec<String>,
) {
    // A few minutes at most, and never past the profile's own expiry
    // (one hour of margin). A profile already near expiry is not
    // cached at all, so the next refresh goes back to Apple.
    let mut valid_until = auth::now() + PROFILE_CACHE_TTL_SECS;
    if let Some(expiry) = profile_expiry_unix(profile_bytes) {
        valid_until = valid_until.min(expiry - 3600);
    }
    if valid_until <= auth::now() {
        return;
    }
    // Byte cap as well as entry cap: 256 profiles of unbounded
    // size must not pin arbitrary memory. One oversized profile
    // is simply not cached.
    const PROFILE_CACHE_CAP_BYTES: usize = 8 * 1024 * 1024;
    if profile_b64.len() > 1024 * 1024
        || warnings.iter().map(|w| w.len()).sum::<usize>() > 64 * 1024
    {
        return;
    }
    let mut cache = profile_cache().lock().unwrap_or_else(|p| p.into_inner());
    cache.retain(|_, e| e.valid_until > auth::now());
    cache.remove(&key);
    let mut total: usize = cache.values().map(|e| e.profile_b64.len()).sum();
    while cache.len() >= 256 || total + profile_b64.len() > PROFILE_CACHE_CAP_BYTES {
        let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, e)| e.valid_until)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        if let Some(evicted) = cache.remove(&oldest) {
            total = total.saturating_sub(evicted.profile_b64.len());
        }
    }
    cache.insert(
        key,
        CachedProfile {
            profile_b64,
            valid_until,
            warnings,
        },
    );
}

/// Drop cached signed packages. Called after any certificate
/// revocation: packages signed with a revoked certificate are dead.
fn sign_cache_generation() -> &'static std::sync::atomic::AtomicU64 {
    static GEN: OnceLock<std::sync::atomic::AtomicU64> = OnceLock::new();
    GEN.get_or_init(|| std::sync::atomic::AtomicU64::new(0))
}

/// Move a cache directory aside atomically (rename) so deletion
/// can happen off the caller's thread/lock without racing new
/// commits recreating the same path: the trash path is unique and
/// nothing new is ever written into it. Returns the trash path.
fn retire_dir(dir: &PathBuf) -> Option<PathBuf> {
    let trash = dir.with_extension(format!("trash-{}", uuid::Uuid::new_v4()));
    std::fs::rename(dir, &trash).ok()?;
    Some(trash)
}

pub(crate) fn clear_sign_cache(state: &AppState) {
    // Bump first: a cache hit copying concurrently with a revocation
    // observes the generation change and discards the stale package.
    sign_cache_generation().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // Never recursively delete synchronously: callers hold the
    // portal lock. Rename is O(1); the recursive delete runs on a
    // blocking thread (or inline only when no runtime exists,
    // e.g. early startup).
    if let Some(trash) = retire_dir(&sign_cache_dir(state)) {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(move || {
                    let _ = std::fs::remove_dir_all(trash);
                });
            }
            Err(_) => {
                let _ = std::fs::remove_dir_all(trash);
            }
        }
    }
}

/// Per-device + global sign admission: concurrent jobs, hourly rate,
/// and a disk-space waterline, checked before any upload is read.
///
/// Admission is split so invalid requests do not burn the hourly
/// quota and concurrent requests cannot overshoot the queue:
/// `reserve_sign_slot` atomically reserves a queue slot (peek-only
/// on the hourly rate), and the hourly rate is recorded only once
/// the request has validated and is really going to sign (leader
/// only; cache hits and dedup followers do not burn quota).
fn sign_rate_bucket(udid: Option<&str>, kind: &str) -> (usize, String) {
    let who = udid.unwrap_or("management");
    if kind == "sidebridge" {
        (6, format!("resign-sb:{who}"))
    } else {
        (10, format!("sign:{who}"))
    }
}

fn sign_slot_reservations() -> &'static Mutex<HashMap<String, usize>> {
    static RES: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    RES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Total bytes reserved by admitted-but-not-terminal sign jobs
/// (P1-B2). Admission checks free space against waterline +
/// already-reserved + new reservation atomically under this lock,
/// so N concurrent admissions cannot each pass a bare 1GB check
/// and then write N packages into the same last gigabyte.
fn sign_disk_reserved() -> &'static Mutex<u64> {
    static RESERVED: OnceLock<Mutex<u64>> = OnceLock::new();
    RESERVED.get_or_init(|| Mutex::new(0))
}

fn disk_reserved_total() -> u64 {
    *sign_disk_reserved()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Pure admission arithmetic (unit-tested): free space must cover
/// the waterline, every existing reservation, and the new one.
fn disk_admission_ok(free: u64, reserved: u64, new_reserve: u64) -> bool {
    free >= DISK_WATERLINE_BYTES
        .saturating_add(reserved)
        .saturating_add(new_reserve)
}

#[derive(Debug, PartialEq, Eq)]
enum DiskReject {
    /// Free space confirmed but below waterline + reservations.
    Full,
    /// Free space could not be confirmed (df failed / timed out /
    /// unparsable). Admission must fail closed: an unknown disk
    /// state must never bypass the waterline.
    Unknown,
}

/// Check-and-reserve under the caller's lock (unit-tested,
/// including concurrent callers sharing one reservation total).
/// On any rejection the reservation total is left untouched, so
/// failure paths cannot leak or double-count reservations.
fn try_reserve_disk(
    reserved_total: &mut u64,
    free: Option<u64>,
    reserve_bytes: u64,
) -> Result<(), DiskReject> {
    let free = free.ok_or(DiskReject::Unknown)?;
    if !disk_admission_ok(free, *reserved_total, reserve_bytes) {
        return Err(DiskReject::Full);
    }
    *reserved_total = reserved_total.saturating_add(reserve_bytes);
    Ok(())
}

pub(crate) struct SignSlotGuard {
    who: String,
    disk_bytes: u64,
    /// False once the reservation has been transferred to the
    /// queued job (which releases it at its terminal transition).
    disk_armed: bool,
}

impl SignSlotGuard {
    /// Transfer the byte reservation to the created job; the job
    /// releases it when it reaches a terminal state.
    fn disarm_disk(&mut self) {
        self.disk_armed = false;
    }
}

impl Drop for SignSlotGuard {
    fn drop(&mut self) {
        if self.disk_armed && self.disk_bytes > 0 {
            let mut total = sign_disk_reserved()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *total = total.saturating_sub(self.disk_bytes);
        }
        let mut map = sign_slot_reservations()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(n) = map.get_mut(&self.who) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.who);
            }
        }
    }
}

/// Standalone disk byte reservation for portal/scheduler signing
/// (REV-07), sharing the /sign reservation accounting and
/// waterline. Released on drop (job terminal / admission abort).
#[derive(Clone)]
pub struct DiskReservation {
    _inner: std::sync::Arc<DiskReservationInner>,
}

struct DiskReservationInner {
    bytes: u64,
}

impl Drop for DiskReservationInner {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let mut total = sign_disk_reserved()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *total = total.saturating_sub(self.bytes);
        }
    }
}

/// Reserve `bytes` against the disk waterline, fail-closed when
/// free space is unknown (same policy as /sign admission).
pub(crate) async fn reserve_disk_bytes(
    state: &AppState,
    bytes: u64,
) -> Result<DiskReservation, String> {
    let ipa_dir = PathBuf::from(&state.config.storage.ipa_dir);
    let free = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::task::spawn_blocking(move || free_disk_bytes(&ipa_dir)),
    )
    .await
    .ok()
    .and_then(|joined| joined.ok())
    .flatten();
    let mut reserved = sign_disk_reserved()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    match try_reserve_disk(&mut reserved, free, bytes) {
        Ok(()) => Ok(DiskReservation {
            _inner: std::sync::Arc::new(DiskReservationInner { bytes }),
        }),
        Err(DiskReject::Full) => Err(
            "服务器磁盘空间不足（预留后剩余不到 1GB），请管理员清理".to_string(),
        ),
        Err(DiskReject::Unknown) => Err(
            "暂时无法确认服务器磁盘空间，已拒绝本次操作，请稍后再试".to_string(),
        ),
    }
}

/// Reservation size for signing a package of `ipa_len` bytes via
/// the portal/scheduler: stored copy + signing temp/output.
pub(crate) fn portal_sign_reserve_bytes(ipa_len: u64) -> u64 {
    ipa_len
        .saturating_mul(3)
        .saturating_add(16 * 1024 * 1024)
}

async fn reserve_sign_slot(
    state: &AppState,
    udid: Option<&str>,
    kind: &str,
    reserve_bytes: u64,
) -> Result<SignSlotGuard, Response> {
    let (max_per_hour, bucket) = sign_rate_bucket(udid, kind);
    if !auth::rate_limit_check(&bucket, max_per_hour, 3600) {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "签名太频繁，稍后再试",
        ));
    }
    // df runs on a blocking thread with its own timeout inside;
    // admission never forks/waits on an async worker.
    let ipa_dir = PathBuf::from(&state.config.storage.ipa_dir);
    let free = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::task::spawn_blocking(move || free_disk_bytes(&ipa_dir)),
    )
    .await
    .ok()
    .and_then(|joined| joined.ok())
    .flatten();
    {
        // Check-and-reserve atomically: the cached free figure is
        // shared, the reservation total is what serializes us.
        // Fail closed when free space is unknown (df failed,
        // timed out, or unparsable): never admit a sign job past
        // an unconfirmed waterline, and add no reservation on
        // the rejection path.
        let mut reserved = sign_disk_reserved()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match try_reserve_disk(&mut reserved, free, reserve_bytes) {
            Ok(()) => {}
            Err(DiskReject::Full) => {
                return Err(api_error(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "disk_full",
                    "服务器磁盘空间不足（预留后剩余不到 1GB），请管理员清理",
                ));
            }
            Err(DiskReject::Unknown) => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "disk_unknown",
                    "暂时无法确认服务器磁盘空间，签名任务已拒绝，请稍后再试",
                ));
            }
        }
    }
    let who = udid.unwrap_or("management").to_string();
    // Count active jobs + reservations under both locks so two
    // concurrent admissions cannot both take the last slot.
    let mut reservations = sign_slot_reservations()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (mine, total) = {
        let jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        let active: Vec<&SignJob> = jobs
            .values()
            .filter(|j| matches!(j.status, "queued" | "running"))
            .collect();
        let reserved_total: usize = reservations.values().sum();
        (
            active.iter().filter(|j| j.udid.as_deref() == udid).count()
                + reservations.get(&who).copied().unwrap_or(0),
            active.len() + reserved_total,
        )
    };
    if mine >= 2 || total >= 8 {
        // Queue-full rejection must not leak the byte reservation.
        let mut reserved = sign_disk_reserved()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *reserved = reserved.saturating_sub(reserve_bytes);
        drop(reserved);
    }
    if mine >= 2 {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "sign_queue_full",
            "这台设备已有 2 个签名任务在排队/运行，等它们结束再签",
        ));
    }
    if total >= 8 {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sign_queue_full",
            "签名队列已满，稍后再试",
        ));
    }
    *reservations.entry(who.clone()).or_insert(0) += 1;
    Ok(SignSlotGuard {
        who,
        disk_bytes: reserve_bytes,
        disk_armed: true,
    })
}

/// Record the hourly sign quota once a validated leader sign is
/// really being admitted.
fn record_sign_rate(udid: Option<&str>, kind: &str) -> Result<(), Response> {
    let (max_per_hour, bucket) = sign_rate_bucket(udid, kind);
    if auth::rate_limit_ok(&bucket, max_per_hour, 3600) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "签名太频繁，稍后再试",
        ))
    }
}

/// True while an in-memory sign job for this UDID is queued/running
/// (device deletion must not race it).
pub(crate) fn active_sign_job_for_udid(udid: &str) -> bool {
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .any(|j| j.udid.as_deref() == Some(udid) && matches!(j.status, "queued" | "running"))
}

/// REV-06 admission fence: a sign job may only be created while
/// its device is not being deleted and its device token is still
/// live. Checked before and after inserting the in-memory job;
/// the post-insert check closes the window where deletion
/// completes during a long upload (token revoked, claim already
/// released) — without it the job signed for a deleted device.
async fn sign_admission_still_valid(state: &AppState, udid: Option<&str>) -> bool {
    let Some(udid) = udid else {
        return true;
    };
    if crate::server::db::deletion_claimed(&format!("udid:{udid}")) {
        return false;
    }
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM device_tokens WHERE udid = ? \
         AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(udid)
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    .map(|row| row.is_some())
    .unwrap_or(false)
}

/// Revoke a just-admitted sign job whose post-insert admission
/// recheck failed (REV-06): drop the in-memory job, delete any
/// persisted row (tombstoned, so a restart cannot resume it), and
/// remove its directory. Used by every admission path — cache-hit
/// and resign-sb previously checked only before inserting, so a
/// deletion completing during the insert/persist window still got
/// a signed package or a queued job for a gone device.
async fn revoke_admitted_sign_job(job_id: &str, dir: &PathBuf) {
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(job_id);
    delete_persisted_sign_jobs(&[job_id.to_string()]).await;
    let _ = tokio::fs::remove_dir_all(dir).await;
}

fn device_deleted_response() -> Response {
    api_error(
        StatusCode::CONFLICT,
        "device_deleted",
        "设备正在删除或已删除，签名任务已取消",
    )
}

fn free_disk_bytes(path: &PathBuf) -> Option<u64> {
    // Cached 30s: admission must not fork df per request.
    static CACHE: OnceLock<Mutex<Option<(i64, PathBuf, u64)>>> = OnceLock::new();
    // Single-flight: concurrent cache misses share one df run
    // (double-checked after acquiring), instead of each forking.
    static DF_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let cached = |cache: &Mutex<Option<(i64, PathBuf, u64)>>| -> Option<u64> {
        cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .filter(|(at, cached_path, _)| {
                cached_path == path && auth::now() - at < 30
            })
            .map(|(_, _, free)| free)
    };
    if let Some(free) = cached(cache) {
        return Some(free);
    }
    let _df_guard = DF_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(free) = cached(cache) {
        return Some(free);
    }
    let free = free_disk_bytes_uncached(path)?;
    *cache.lock().unwrap_or_else(|p| p.into_inner()) =
        Some((auth::now(), path.clone(), free));
    Some(free)
}

fn free_disk_bytes_uncached(path: &PathBuf) -> Option<u64> {
    // ipa_dir may not exist yet on a fresh install: df the nearest
    // existing ancestor instead of giving up (which disabled the
    // disk waterline exactly when the disk could be full).
    let mut probe = path.as_path();
    while !probe.exists() {
        probe = probe.parent()?;
    }
    // Hard 2s bound: a wedged df (stuck mount) must not wedge
    // admission; on timeout the child is killed and free space is
    // reported unknown.
    let mut child = std::process::Command::new("df")
        .arg("-Pk")
        .arg(probe)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    };
    if !status.success() {
        return None;
    }
    use std::io::Read;
    let mut text = String::new();
    child.stdout.take()?.read_to_string(&mut text).ok()?;
    let line = text.lines().nth(1)?;
    let avail_kb: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(avail_kb.saturating_mul(1024))
}

/// 下载流空闲上限：客户端停止读取不得永久占下载许可。
/// 契约 fixture serverWorstSyncSecs.signDownloadIdle 与
/// 此常量对齐（contract_tests 断言）。
pub(crate) const DOWNLOAD_IDLE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(120);
/// 下载流总上限：整包传输天花板。iOS signDownload
/// 预算须覆盖此值 + 余量（契约 fixture
/// signDownloadTotal / timeoutBudgetsSecs.signDownload，
/// contract_tests 断言；旧客户端 1500 < 1800 未覆盖）。
pub(crate) const DOWNLOAD_TOTAL_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30 * 60);

fn download_semaphore() -> &'static tokio::sync::Semaphore {
    static SEM: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    SEM.get_or_init(|| tokio::sync::Semaphore::new(4))
}

/// Parse a single-range `Range: bytes=...` header against `len`.
/// Returns (start, end_inclusive); None = no/invalid range (serve
/// full body), Some(Err) = unsatisfiable.
pub(crate) fn parse_range(
    header_value: Option<&str>,
    len: u64,
) -> Option<Result<(u64, u64), ()>> {
    let raw = header_value?.trim().strip_prefix("bytes=")?.trim();
    if len == 0 {
        return None;
    }
    if raw.contains(',') {
        // Multi-range is not served; but a first range starting
        // past byte 0 must not fall back to a full-body 200 that
        // install-link accounting treats as an uncounted resume.
        let first_start = raw
            .split(',')
            .next()
            .and_then(|spec| spec.split_once('-'))
            .and_then(|(start, _)| start.trim().parse::<u64>().ok());
        return match first_start {
            Some(start) if start > 0 => Some(Err(())),
            _ => None,
        };
    }
    let (start_s, end_s) = raw.split_once('-')?;
    // Trim both sides: "bytes= 1-" must parse as the resume range
    // it is, not fall back to a full-body 200 that install-link
    // accounting treats as an uncounted resume.
    let (start_s, end_s) = (start_s.trim(), end_s.trim());
    if start_s.is_empty() {
        // Suffix range: last N bytes.
        let n: u64 = end_s.parse().ok()?;
        if n == 0 {
            return Some(Err(()));
        }
        let start = len.saturating_sub(n);
        return Some(Ok((start, len - 1)));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= len {
        return Some(Err(()));
    }
    let end = if end_s.is_empty() {
        len - 1
    } else {
        match end_s.parse::<u64>() {
            Ok(end) => end.min(len - 1),
            // Malformed end on a resume range: 416, never a
            // full-body fallback (see multi-range above).
            Err(_) if start > 0 => return Some(Err(())),
            Err(_) => return None,
        }
    };
    if end < start {
        return Some(Err(()));
    }
    Some(Ok((start, end)))
}

/// Stream a file as the response body with a bounded number of
/// concurrent downloads (never whole-IPA in memory).
pub(crate) async fn stream_file_response(
    path: PathBuf,
    filename: &str,
) -> Result<Response, Response> {
    stream_file_response_range(path, filename, None, None).await
}

/// Strong-enough validator for resume consistency (SB-X-15):
/// length + mtime nanos. A re-signed package replaces the file,
/// changing at least one of them; If-Range mismatch then serves
/// the full body instead of splicing two packages.
fn file_etag(len: u64, modified: Option<std::time::SystemTime>) -> String {
    let nanos = modified
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("\"{len:x}-{nanos:x}\"")
}

pub(crate) async fn stream_file_response_range(
    path: PathBuf,
    filename: &str,
    range_header: Option<&str>,
    if_range: Option<&str>,
) -> Result<Response, Response> {
    let permit = download_semaphore().try_acquire().map_err(|_| {
        api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "download_busy",
            "同时下载太多，稍后再试",
        )
    })?;
    let mut file = tokio::fs::File::open(&path).await.map_err(|_| {
        api_error(
            StatusCode::GONE,
            "job_expired",
            "已签安装包已过期清理，请重新签名",
        )
    })?;
    let metadata = file.metadata().await.ok();
    let len = metadata.as_ref().map(|m| m.len()).unwrap_or(0);
    let etag = file_etag(len, metadata.and_then(|m| m.modified().ok()));
    // If-Range present but not matching: ignore Range entirely.
    let range_header = match if_range {
        Some(v) if v.trim() != etag => None,
        _ => range_header,
    };
    let (start, end, partial) = match parse_range(range_header, len) {
        Some(Ok((start, end))) => (start, end, true),
        Some(Err(())) => {
            return Err((
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{len}"))],
            )
                .into_response());
        }
        None => (0, len.saturating_sub(1), false),
    };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    if start > 0 {
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "读取安装包失败",
                )
            })?;
    }
    let take_len = if len == 0 { 0 } else { end - start + 1 };
    let stream = async_stream_with_permit(file.take(take_len), permit);
    let body = axum::body::Body::from_stream(stream);
    let mut resp = (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (header::CONTENT_LENGTH, take_len.to_string()),
            (header::ACCEPT_RANGES, "bytes".to_string()),
            (header::ETAG, etag),
        ],
        body,
    )
        .into_response();
    if partial {
        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
        if let Ok(v) = format!("bytes {start}-{end}/{len}").parse() {
            resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
    }
    Ok(resp)
}

fn async_stream_with_permit(
    file: tokio::io::Take<tokio::fs::File>,
    permit: tokio::sync::SemaphorePermit<'static>,
) -> impl futures_core::Stream<Item = Result<axum::body::Bytes, std::io::Error>> {
    struct Held {
        inner: tokio_util::io::ReaderStream<tokio::io::Take<tokio::fs::File>>,
        _permit: tokio::sync::SemaphorePermit<'static>,
        /// Idle bound: a client that stops reading must not hold
        /// one of the 4 download permits forever.
        idle: std::pin::Pin<Box<tokio::time::Sleep>>,
        /// Total bound for the whole transfer.
        total: std::pin::Pin<Box<tokio::time::Sleep>>,
        done: bool,
    }
    impl futures_core::Stream for Held {
        type Item = Result<axum::body::Bytes, std::io::Error>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            use std::future::Future as _;
            if self.done {
                return std::task::Poll::Ready(None);
            }
            match std::pin::Pin::new(&mut self.inner).poll_next(cx) {
                std::task::Poll::Ready(Some(item)) => {
                    self.idle
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DOWNLOAD_IDLE_TIMEOUT);
                    if item.is_err() {
                        self.done = true;
                    }
                    std::task::Poll::Ready(Some(item))
                }
                std::task::Poll::Ready(None) => {
                    self.done = true;
                    std::task::Poll::Ready(None)
                }
                std::task::Poll::Pending => {
                    if self.idle.as_mut().poll(cx).is_ready()
                        || self.total.as_mut().poll(cx).is_ready()
                    {
                        self.done = true;
                        return std::task::Poll::Ready(Some(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "download timed out",
                        ))));
                    }
                    std::task::Poll::Pending
                }
            }
        }
    }
    Held {
        inner: tokio_util::io::ReaderStream::new(file),
        _permit: permit,
        idle: Box::pin(tokio::time::sleep(DOWNLOAD_IDLE_TIMEOUT)),
        total: Box::pin(tokio::time::sleep(DOWNLOAD_TOTAL_TIMEOUT)),
        done: false,
    }
}

/// Drop cached profiles and signed packages. Called after a device
/// registers on the team (earlier profiles do not cover it) and after
/// any certificate revocation (profiles name the revoked certificate).
pub(crate) fn clear_portal_caches(state: &AppState) {
    profile_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    clear_sign_cache(state);
    clear_status_snapshot();
    crate::server::onboard::clear_cert_cache();
}

fn sign_cache_dir(state: &AppState) -> PathBuf {
    PathBuf::from(&state.config.storage.ipa_dir).join("sign-cache")
}

/// Record a client refresh failure as a notice (no job row is created
/// on this path) and return the portal error response.
async fn refresh_failure(state: &AppState, context: &str, err: impl std::fmt::Display) -> Response {
    ops::record_client_refresh_failure(&state.db, &format!("{context}: {err}")).await;
    portal_error(context, err)
}

/// Shared total budget for the refresh-profiles rollback segment
/// (P2-1). The normal refresh segment is capped at 10 minutes,
/// but rollback used to run each step under its own
/// PORTAL_EXTERNAL_TIMEOUT with no shared deadline: up to ~20
/// app-group feature rollbacks plus created-AppID deletions
/// against a silent peer could hold the portal lock for tens of
/// minutes past the refresh deadline. Rollback now gets one
/// total budget; each step's timeout is the smaller of the
/// per-call cap and the remaining budget. When the budget is
/// exhausted rollback stops — it does not blind-retry — the
/// not-rolled-back items are logged, and the portal lock is
/// released with the response. Remote state after a stopped
/// rollback is explicitly "check before retrying", matching the
/// SB-SRV-03 deadline semantics.
const ROLLBACK_TOTAL_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(5 * 60);

/// Total budget for the normal refresh segment (P1-B1): every
/// Apple call inside it is clipped to min(remaining, per-call
/// cap) instead of each getting a fresh per-call timeout past
/// the 10-minute total. Rollback keeps its own independent
/// 5-minute budget (P2-1), started only when rollback begins.
const REFRESH_TOTAL_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);

fn refresh_deadline_response() -> Response {
    api_error(
        StatusCode::GATEWAY_TIMEOUT,
        auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
        "刷新 profile 总时长超过 10 分钟，已放弃并释放门户锁；已创建的 App ID 将回滚，远端状态请核对后再重试",
    )
}

struct DeadlineBudget {
    deadline: tokio::time::Instant,
}

/// Backwards-compatible name for the rollback segment's budget.
type RollbackBudget = DeadlineBudget;

impl DeadlineBudget {
    fn new(total: std::time::Duration) -> Self {
        Self {
            deadline: tokio::time::Instant::now() + total,
        }
    }

    /// Timeout for the next rollback step at `now`: `None` when
    /// the total budget is exhausted (stop, do not start another
    /// remote call), otherwise the per-call cap clipped to the
    /// remaining budget so one step cannot overrun the total.
    fn call_timeout_at(
        &self,
        now: tokio::time::Instant,
        per_call_cap: std::time::Duration,
    ) -> Option<std::time::Duration> {
        let remaining = self.deadline.checked_duration_since(now)?;
        if remaining.is_zero() {
            return None;
        }
        Some(remaining.min(per_call_cap))
    }

    fn call_timeout(
        &self,
        per_call_cap: std::time::Duration,
    ) -> Option<std::time::Duration> {
        self.call_timeout_at(tokio::time::Instant::now(), per_call_cap)
    }

    fn remaining(&self) -> std::time::Duration {
        self.deadline
            .saturating_duration_since(tokio::time::Instant::now())
    }

    fn expired(&self) -> bool {
        self.remaining().is_zero()
    }
}

/// Outcome of reconciling an add_app_id call whose result was
/// unknown (REV-05): quota is recorded unless creation is
/// confirmed absent or the AppID pre-existed.
#[derive(Debug, PartialEq, Eq)]
enum UnknownCreation {
    ConfirmedCreated,
    ConfirmedAbsent,
    Unresolved,
    PreExisting,
}

fn unknown_creation_outcome(
    bundle: &str,
    existing_bundles: &std::collections::HashSet<&str>,
    listed_bundles: Option<&[String]>,
) -> UnknownCreation {
    if existing_bundles.contains(bundle) {
        return UnknownCreation::PreExisting;
    }
    match listed_bundles {
        Some(listed) if listed.iter().any(|b| b == bundle) => {
            UnknownCreation::ConfirmedCreated
        }
        Some(_) => UnknownCreation::ConfirmedAbsent,
        None => UnknownCreation::Unresolved,
    }
}

static ACTIVE_REFRESH_JOBS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Detached refresh executions still running (shutdown drain).
pub fn active_refresh_jobs() -> usize {
    ACTIVE_REFRESH_JOBS.load(std::sync::atomic::Ordering::SeqCst)
}

struct ActiveRefreshGuard;

impl ActiveRefreshGuard {
    fn new() -> Self {
        ACTIVE_REFRESH_JOBS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

impl Drop for ActiveRefreshGuard {
    fn drop(&mut self) {
        ACTIVE_REFRESH_JOBS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Run `fut` on a detached task: dropping/cancelling the caller
/// (client disconnect) does not cancel the work (REV-04).
async fn run_detached<Fut>(fut: Fut) -> Result<Fut::Output, tokio::task::JoinError>
where
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    tokio::spawn(fut).await
}

async fn refresh_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // REV-04: the whole refresh (including rollback of created
    // AppIDs / group features on failure) runs detached. A client
    // disconnect used to drop the handler future at whatever
    // await point it was on, skipping rollback entirely and
    // leaking created AppIDs while releasing the portal lock.
    match run_detached(async move {
        let _active = ActiveRefreshGuard::new();
        refresh_profiles_inner(state, headers, body).await
    })
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            warn!("API refresh-profiles task failed: {e}");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "刷新任务异常终止，请核对远端状态后再重试",
            )
        }
    }
}

async fn refresh_profiles_inner(
    state: AppState,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let device_udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let req: RefreshRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid JSON body: {e}")),
    };
    // Only iphone / ipad (case-insensitive: the client currently sends
    // String(describing: ALTDeviceType), e.g. "iPhone").
    match req.device_type.to_lowercase().as_str() {
        "iphone" | "ipad" => {}
        other => {
            return bad_request(format!(
                "deviceType must be \"iphone\" or \"ipad\", got {other:?}"
            ))
        }
    }
    if req.items.is_empty() {
        return bad_request("items must not be empty");
    }
    if req.items.len() > 20 {
        return bad_request("items 最多 20 个");
    }
    let mut seen_bundles = std::collections::HashSet::new();
    for item in &req.items {
        // Reject surrounding whitespace instead of validating the
        // trimmed value and then using the raw one downstream.
        let bundle = item.bundle_identifier.as_str();
        if bundle != bundle.trim()
            || bundle.is_empty()
            || bundle.len() > 255
            || bundle.starts_with(['.', '-'])
            || bundle.ends_with(['.', '-'])
            || bundle.contains("..")
            || !bundle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            || !seen_bundles.insert(bundle.to_string())
        {
            return bad_request(format!("bundleIdentifier 不合法或重复：{bundle}"));
        }
        if item.app_groups.len() > 20 || item.entitlement_keys.len() > 50 {
            return bad_request("appGroups/entitlementKeys 太多");
        }
        if item.name.chars().count() > 64
            || item.name.chars().any(|c| c.is_control())
        {
            return bad_request("name 不合法（最多 64 字、无控制字符）");
        }
        let mut seen_groups = std::collections::HashSet::new();
        let mut seen_keys = std::collections::HashSet::new();
        for key in &item.entitlement_keys {
            if key.is_empty()
                || key.len() > 128
                || key != key.trim()
                || !key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                || !seen_keys.insert(key.clone())
            {
                return bad_request(format!("entitlementKey 不合法或重复：{key}"));
            }
        }
        for group in &item.app_groups {
            if !seen_groups.insert(group.clone()) {
                return bad_request(format!("appGroup 重复：{group}"));
            }
            if group != group.trim()
                || group.is_empty()
                || group.len() > 255
                || !group
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                return bad_request(format!("appGroup 不合法：{group}"));
            }
        }
    }

    let account = match first_account(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some((mut row, _stale_spd)) = account else {
        return not_logged_in();
    };

    // P2-3: cache is served only after the portal-lock account
    // recheck below — serving it from the pre-queue snapshot
    // could hand profiles of a just-deleted/replaced account to
    // the caller. The under-lock fill still dedupes duplicates.
    let mut profiles: Vec<Option<Value>> = vec![None; req.items.len()];

    // Refresh rate limit is checked BEFORE queueing for the portal
    // lock: an over-quota caller must get its 429 immediately, not
    // after waiting behind a 10-minute refresh. Peek only here and
    // under the lock; the quota is recorded after a successful
    // fetch (below), so cache hits and failed refreshes do not
    // burn it. Concurrent callers all passing the peek are still
    // serialized by the lock and re-peeked inside it.
    let refresh_rate_key = format!(
        "refresh-profiles:{}",
        device_udid.as_deref().unwrap_or("management")
    );
    if !auth::rate_limit_check(&refresh_rate_key, 30, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "刷新太频繁，稍后再试",
        );
    }
    let _portal_guard = match acquire_portal_lock().await {
        Ok(guard) => guard,
        Err(_) => return auth::portal_busy_response(),
    };
    // REV-06: the account snapshot predates the portal-queue wait.
    // A deletion that completed while this refresh queued has
    // already released its claim, so the claim check below cannot
    // see it — re-read the account under the lock and refuse (or
    // adopt the fresh row/session) before serving cache or
    // touching Apple with a deleted account's session.
    let encrypted_spd = match account_still_current(&state, &row.id, &row.apple_id).await {
        Ok(Some((fresh_row, fresh_spd))) => {
            row = fresh_row;
            fresh_spd
        }
        Ok(None) => return device_deleted_response(),
        Err(resp) => return resp,
    };
    // SB-SRV-03 / P1-B1 total bound for the whole refresh segment:
    // every Apple call below (session, team, list, create, groups,
    // capabilities, download, retries) is clipped to
    // min(remaining budget, per-call cap), so their sum can never
    // hold the portal lock past 10 minutes. Exhaustion goes
    // through the normal rollback path, which gets its own
    // independent 5-minute budget (P2-1).
    let budget = DeadlineBudget::new(REFRESH_TOTAL_BUDGET);
    // Re-check the cache under the portal lock: concurrent
    // duplicates all missed above and queued here; the leader has
    // since stored fresh profiles, so followers must not each
    // re-download from Apple (quota/rate-limit stampede).
    fill_profiles_from_cache(
        &mut profiles,
        &req.items,
        &row.apple_id,
        row.team_id.as_deref(),
        &req.device_type,
        device_udid.as_deref(),
    );
    if profiles.iter().all(|p| p.is_some()) {
        let profiles: Vec<Value> = profiles.into_iter().map(|p| p.unwrap()).collect();
        let warnings = collect_profile_warnings(&profiles);
        return Json(json!({ "profiles": profiles, "warnings": warnings })).into_response();
    }
    // Re-peek under the lock (a concurrent refresh may have
    // recorded quota while this one queued); recording happens
    // only after success, below.
    if !auth::rate_limit_check(&refresh_rate_key, 30, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "刷新太频繁，稍后再试",
        );
    }
    // Deletion fence (REV-06): account/device deletion claims
    // the identity and try-acquires the portal lock, so holding
    // the lock here plus a live claim/token recheck means no
    // deletion is in flight under this refresh.
    if crate::server::db::deletion_claimed(&format!("account:{}", row.id))
        || !sign_admission_still_valid(&state, device_udid.as_deref()).await
    {
        return device_deleted_response();
    }
    let mut session = match dev_session_within(&state, &row, &encrypted_spd, Some(&budget)).await {
        Ok(s) => s,
        Err(resp) => {
            ops::record_client_refresh_failure(&state.db, "刷新失败：开发者会话失效，请重新登录 Apple ID").await;
            return resp;
        }
    };
    let team = match fetch_team_within(&mut session, &row, Some(&budget)).await {
        Ok(t) => t,
        Err(resp) => {
            ops::record_client_refresh_failure(&state.db, "刷新失败：获取团队失败").await;
            return resp;
        }
    };
    // Entries are stored under the fetched team; when the stored
    // row had no team_id the lookups above used None and could
    // never hit. Re-check now that the actual team is known, so
    // store/lookup keys agree.
    fill_profiles_from_cache(
        &mut profiles,
        &req.items,
        &row.apple_id,
        Some(&team.team_id),
        &req.device_type,
        device_udid.as_deref(),
    );
    if profiles.iter().all(|p| p.is_some()) {
        let profiles: Vec<Value> = profiles.into_iter().map(|p| p.unwrap()).collect();
        let warnings = collect_profile_warnings(&profiles);
        return Json(json!({ "profiles": profiles, "warnings": warnings })).into_response();
    }

    // 刷新失败自动重试（有限次）：列 AppID / 下 profile 是最常见的
    // 瞬时失败点，各重试 3 次、间隔递增；最终失败才返回错误，
    // 失败状态经 /status 的 refreshFailures 与队列页可见。
    let mut existing = Vec::new();
    let mut team_max_quantity: Option<u64> = None;
    let mut list_err = None;
    for attempt in 1..=3u32 {
        let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT) else {
            list_err = Some(format!(
                "{}: 列出 App ID 前刷新总期限已耗尽，远端状态请核对后再重试",
                auth::PORTAL_EXTERNAL_TIMEOUT_CODE
            ));
            break;
        };
        match auth::with_portal_timeout(
            "列出 App ID",
            limit,
            session.list_app_ids(&team, DeveloperDeviceType::Ios),
        )
        .await
        {
            Ok(resp) => {
                ops::record_app_id_usage(
                    &state.db,
                    resp.app_ids.len() as i64,
                    resp.max_quantity.map(|q| q as i64),
                    resp.available_quantity,
                )
                .await;
                team_max_quantity = resp.max_quantity.map(|q| q as u64);
                existing = resp.app_ids;
                list_err = None;
                break;
            }
            Err(e) => {
                let retryable = is_transient_portal_error(&e.to_string());
                list_err = Some(e);
                if attempt < 3 && retryable && !budget.expired() {
                    // Backoff while holding the portal lock (2-4s),
                    // clipped to the remaining total budget:
                    // dropping it let a concurrent revoke/register
                    // invalidate this session/team mid-refresh, and
                    // a busy re-acquire rolled back created AppIDs.
                    tokio::time::sleep(
                        std::time::Duration::from_secs(2 * attempt as u64)
                            .min(budget.remaining()),
                    )
                    .await;
                } else {
                    break;
                }
            }
        }
    }
    if let Some(e) = list_err {
        return refresh_failure(&state, "list app ids（已自动重试 3 次）", e).await;
    }
    // Same judgement as /status (see team_is_free): type naming
    // "free" OR a free-shaped quota means free, unknown stays
    // conservative. A non-free type string must not override a
    // max_quantity <= 10 quota into "paid".
    let team_is_free = team_is_free(team.r#type.as_deref(), team_max_quantity);

    // New AppIDs created by this request, for quota + rollback.
    let mut created_app_ids: Vec<(String, String)> = Vec::new();
    // Bundles whose add_app_id outcome is unknown (timeout /
    // transport error after Apple may have accepted): reconciled
    // against a fresh list during rollback (REV-05), with quota
    // recorded when creation is confirmed or cannot be ruled out.
    let mut unknown_created: Vec<(String, String)> = Vec::new();
    // Profile cache keys written by this request: a rolled-back
    // refresh must not leave a cached profile for a deleted AppID.
    let mut cached_keys: Vec<String> = Vec::new();
    // Pre-existing AppIDs whose app-group feature this request
    // enabled: rollback turns it back off.
    let mut group_feature_enabled: Vec<isideload::dev::app_ids::AppId> = Vec::new();
    // App groups that did not exist before this request (Apple has
    // no delete-group call in isideload; they are reusable orphans,
    // logged on rollback instead of silently forgotten).
    let mut created_groups: Vec<String> = Vec::new();
    let mut known_groups: Option<std::collections::HashSet<String>> = None;
    // v1 capabilities list, fetched lazily once per request.
    let mut caps_cache: Option<Result<Vec<(String, Vec<String>)>, String>> = None;
    let loop_result: Result<(), Response> = 'items: {
        for (index, item) in req.items.iter().enumerate() {
            if profiles[index].is_some() {
                continue;
            }
            if budget.expired() {
                break 'items Err(refresh_deadline_response());
            }
        let mut app_id = match existing
            .iter()
            .find(|a| a.identifier == item.bundle_identifier)
        {
            Some(found) => found.clone(),
            None => {
                // Per-device new-AppID quota + audit: a device token
                // must not burn the team's 7-day AppID allowance on
                // arbitrary bundle ids.
                let quota_key = format!(
                    "appid-new:{}",
                    device_udid.as_deref().unwrap_or("management")
                );
                // Peek only: quota is recorded after add_app_id
                // actually succeeds, so a failed create does not
                // burn the 7-day allowance. The portal lock held
                // here serializes refreshes, so peek+add+record
                // cannot race another refresh.
                if created_app_ids.len() >= 3
                    || !auth::rate_limit_check(&quota_key, 5, 7 * 86400)
                {
                    break 'items Err(api_error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "app_id_quota",
                        "新建 AppID 太频繁（每台设备 7 天最多 5 个、单次最多 3 个），稍后再试",
                    ));
                }
                info!(
                    "API refresh-profiles: device {} creating AppID {}",
                    device_udid
                        .as_deref()
                        .map(auth::mask_tail)
                        .unwrap_or_else(|| "management".to_string()),
                    item.bundle_identifier
                );
                let name = if item.name.is_empty() {
                    item.bundle_identifier.as_str()
                } else {
                    item.name.as_str()
                };
                let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
                else {
                    break 'items Err(refresh_deadline_response());
                };
                match auth::with_portal_timeout(
                    "创建 App ID",
                    limit,
                    session.add_app_id(
                        &team,
                        name,
                        &item.bundle_identifier,
                        DeveloperDeviceType::Ios,
                    ),
                )
                .await
                {
                    Ok(created) => {
                        auth::rate_limit_record(&quota_key);
                        created_app_ids.push((
                            created.app_id_id.clone(),
                            item.bundle_identifier.clone(),
                        ));
                        created
                    }
                    Err(e) => {
                        // Outcome unknown: Apple may have created
                        // it. Record for rollback reconciliation
                        // instead of silently losing quota +
                        // rollback accounting (REV-05).
                        unknown_created.push((
                            item.bundle_identifier.clone(),
                            quota_key.clone(),
                        ));
                        break 'items Err(
                            refresh_failure(
                                &state,
                                &format!("add app id {}", item.bundle_identifier),
                                e,
                            )
                            .await,
                        );
                    }
                }
            }
        };

        let wants_groups = !item.app_groups.is_empty()
            || item
                .entitlement_keys
                .iter()
                .any(|k| k == APP_GROUPS_ENTITLEMENT_KEY);
        if wants_groups {
            let pre_existing = !created_app_ids
                .iter()
                .any(|(id, _)| id == &app_id.app_id_id);
            let feature_was_enabled = app_id
                .features
                .get("APG3427HIY")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);
            let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
            else {
                break 'items Err(refresh_deadline_response());
            };
            if let Err(e) = auth::with_portal_timeout(
                "启用 App Groups 功能",
                limit,
                app_id.ensure_group_feature(&mut session, &team),
            )
            .await
            {
                // Timeout: the feature may have been enabled.
                // Turning it back off is idempotent, so queue the
                // rollback anyway instead of leaking the change.
                if pre_existing
                    && !feature_was_enabled
                    && auth::is_portal_external_timeout(&e)
                {
                    group_feature_enabled.push(app_id.clone());
                }
                break 'items Err(
                    refresh_failure(&state, "enable app group feature", e).await,
                );
            }
            if pre_existing && !feature_was_enabled {
                group_feature_enabled.push(app_id.clone());
            }
            for group_id in &item.app_groups {
                let group_name = if item.name.is_empty() {
                    item.bundle_identifier.as_str()
                } else {
                    item.name.as_str()
                };
                // List once so groups created by this request are
                // known for rollback accounting.
                if known_groups.is_none() {
                    let Some(limit) =
                        budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
                    else {
                        break 'items Err(refresh_deadline_response());
                    };
                    match auth::with_portal_timeout(
                        "列出 App Groups",
                        limit,
                        session.list_app_groups(&team, DeveloperDeviceType::Ios),
                    )
                    .await
                    {
                        Ok(groups) => {
                            known_groups = Some(
                                groups.iter().map(|g| g.identifier.clone()).collect(),
                            );
                        }
                        Err(e) => {
                            break 'items Err(
                                refresh_failure(&state, "list app groups", e).await,
                            )
                        }
                    }
                }
                let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
                else {
                    break 'items Err(refresh_deadline_response());
                };
                let group = match auth::with_portal_timeout(
                    "创建/确认 App Group",
                    limit,
                    session.ensure_app_group(
                        &team,
                        group_name,
                        group_id,
                        DeveloperDeviceType::Ios,
                    ),
                )
                .await
                {
                    Ok(g) => {
                        if let Some(known) = known_groups.as_mut() {
                            if known.insert(group_id.clone()) {
                                created_groups.push(group_id.clone());
                            }
                        }
                        g
                    }
                    Err(e) => {
                        if auth::is_portal_external_timeout(&e) {
                            if let Some(known) = known_groups.as_mut() {
                                if known.insert(group_id.clone()) {
                                    created_groups.push(group_id.clone());
                                }
                            }
                        }
                        break 'items Err(
                            refresh_failure(
                                &state,
                                &format!("ensure app group {group_id}"),
                                e,
                            )
                            .await,
                        )
                    }
                };
                let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
                else {
                    break 'items Err(refresh_deadline_response());
                };
                if let Err(e) = auth::with_portal_timeout(
                    "分配 App Group",
                    limit,
                    session.assign_app_group(
                        &team,
                        &group,
                        &app_id,
                        DeveloperDeviceType::Ios,
                    ),
                )
                .await
                {
                    break 'items Err(
                        refresh_failure(
                            &state,
                            &format!("assign app group {group_id}"),
                            e,
                        )
                        .await,
                    );
                }
            }
        }

        // Non-app-group entitlement keys: enable the matching App
        // ID capabilities before downloading, so the profile
        // actually carries them. Unmappable / free-blocked keys
        // come back as explicit warnings, never silent drops.
        // (The capability PATCH is replace-style and is sent with
        // the existing set merged in; rollback below does not undo
        // enables on pre-existing AppIDs, same as created groups.)
        let item_warnings = apply_entitlement_capabilities(
            &mut session,
            &team,
            &app_id,
            item,
            wants_groups
                || app_id
                    .features
                    .get("APG3427HIY")
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false),
            team_is_free,
            &mut caps_cache,
            &budget,
        )
        .await;
        // Capability work is clipped to the same total budget; if
        // it consumed the rest, roll back instead of starting the
        // download with no time left.
        if budget.expired() {
            break 'items Err(refresh_deadline_response());
        }

        let mut profile = None;
        let mut profile_err = None;
        for attempt in 1..=3u32 {
            let Some(limit) = budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
            else {
                profile_err = Some(format!(
                    "{}: 下载 provisioning profile 前刷新总期限已耗尽，远端状态请核对后再重试",
                    auth::PORTAL_EXTERNAL_TIMEOUT_CODE
                ));
                break;
            };
            match auth::with_portal_timeout(
                "下载 provisioning profile",
                limit,
                session.download_team_provisioning_profile(
                    &team,
                    &app_id,
                    DeveloperDeviceType::Ios,
                ),
            )
            .await
            {
                Ok(p) => {
                    profile = Some(p);
                    profile_err = None;
                    break;
                }
                Err(e) => {
                    let retryable = is_transient_portal_error(&e.to_string());
                    profile_err = Some(e);
                    if attempt < 3 && retryable && !budget.expired() {
                        // Hold the lock across the short backoff,
                        // clipped to the remaining total budget
                        // (see list_app_ids retry above).
                        tokio::time::sleep(
                            std::time::Duration::from_secs(2 * attempt as u64)
                                .min(budget.remaining()),
                        )
                        .await;
                    } else {
                        break;
                    }
                }
            }
        }
        let profile = match profile {
            Some(p) => p,
            None => {
                break 'items Err(
                    refresh_failure(
                        &state,
                        &format!(
                            "download profile for {}（已自动重试 3 次）",
                            item.bundle_identifier
                        ),
                        profile_err.unwrap(),
                    )
                    .await,
                );
            }
        };
        info!(
            "API refresh-profiles: {} -> profile {} ({} bytes)",
            item.bundle_identifier,
            profile.uuid,
            profile.encoded_profile.as_ref().len()
        );
        let profile_b64 = BASE64_STANDARD.encode(profile.encoded_profile.as_ref());
        // Store under the team actually fetched from, not the
        // stored preference: a profile must never be served for a
        // different team than the one that issued it.
        let cache_key = profile_cache_key(
            &row.apple_id,
            Some(&team.team_id),
            &req.device_type,
            device_udid.as_deref(),
            item,
        );
        store_cached_profile(
            cache_key.clone(),
            profile_b64.clone(),
            profile.encoded_profile.as_ref(),
            item_warnings.clone(),
        );
        cached_keys.push(cache_key);
        profiles[index] = Some(json!({
            "bundleIdentifier": item.bundle_identifier,
            "profileDataBase64": profile_b64,
            "warnings": item_warnings,
        }));
        }
        Ok(())
    };
    if let Err(resp) = loop_result {
        // Cached profiles from this request may name AppIDs that
        // are about to be rolled back: drop them first.
        {
            let mut cache = profile_cache().lock().unwrap_or_else(|p| p.into_inner());
            for key in &cached_keys {
                cache.remove(key);
            }
        }
        // Rollback under one shared total budget (P2-1): see
        // RollbackBudget. Steps that never start because the
        // budget ran out are collected and logged as not rolled
        // back; nothing is blind-retried.
        let rollback_budget = RollbackBudget::new(ROLLBACK_TOTAL_BUDGET);
        let mut not_rolled_back: Vec<String> = Vec::new();
        // Turn the app-group feature back off on pre-existing
        // AppIDs this request enabled it on.
        for app_id in &group_feature_enabled {
            let Some(limit) =
                rollback_budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
            else {
                not_rolled_back.push(format!(
                    "app-group feature off for {}",
                    app_id.identifier
                ));
                continue;
            };
            let mut features = plist::Dictionary::new();
            features.insert(
                "APG3427HIY".to_string(),
                plist::Value::Boolean(false),
            );
            if let Err(e) = auth::with_portal_timeout(
                "回滚 App Groups 功能",
                limit,
                session.update_app_id(&team, app_id, features, DeveloperDeviceType::Ios),
            )
            .await
            {
                warn!(
                    "API refresh-profiles: rollback app-group feature for {} failed: {}",
                    app_id.identifier,
                    auth::redact_sensitive(&e.to_string())
                );
                not_rolled_back.push(format!(
                    "app-group feature off for {}",
                    app_id.identifier
                ));
            }
        }
        if !created_groups.is_empty() {
            // No delete-group call exists in isideload; the groups
            // stay as reusable orphans (assignments die with the
            // rolled-back AppIDs below).
            warn!(
                "API refresh-profiles: rollback leaves {} created app group(s) reusable: {}",
                created_groups.len(),
                created_groups.join(", ")
            );
            not_rolled_back.push(format!(
                "created app group(s) left reusable: {}",
                created_groups.join(", ")
            ));
        }
        // Reconcile unknown-outcome creations (REV-05) before
        // deleting: list once under the rollback budget. Found
        // (and not pre-existing) => quota recorded + queued for
        // deletion. Confirmed absent => no quota, nothing to undo.
        // List failure/timeout => quota recorded conservatively
        // and reported not-rolled-back, never silently dropped.
        if !unknown_created.is_empty() {
            let existing_bundles: std::collections::HashSet<&str> =
                existing.iter().map(|a| a.identifier.as_str()).collect();
            let listed = match rollback_budget
                .call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
            {
                Some(limit) => auth::with_portal_timeout(
                    "核对已创建 App ID",
                    limit,
                    session.list_app_ids(&team, DeveloperDeviceType::Ios),
                )
                .await
                .ok(),
                None => None,
            };
            let listed_bundles: Option<Vec<String>> = listed
                .as_ref()
                .map(|resp| resp.app_ids.iter().map(|a| a.identifier.clone()).collect());
            for (bundle, quota_key) in &unknown_created {
                match unknown_creation_outcome(
                    bundle,
                    &existing_bundles,
                    listed_bundles.as_deref(),
                ) {
                    UnknownCreation::PreExisting => {}
                    UnknownCreation::ConfirmedAbsent => {
                        info!(
                            "API refresh-profiles: add AppID {bundle} confirmed not created; no quota recorded"
                        );
                    }
                    UnknownCreation::ConfirmedCreated => {
                        auth::rate_limit_record(quota_key);
                        if let Some(found) = listed
                            .as_ref()
                            .and_then(|resp| {
                                resp.app_ids.iter().find(|a| &a.identifier == bundle)
                            })
                        {
                            if !created_app_ids
                                .iter()
                                .any(|(id, _)| id == &found.app_id_id)
                            {
                                created_app_ids.push((
                                    found.app_id_id.clone(),
                                    bundle.clone(),
                                ));
                            }
                        }
                    }
                    UnknownCreation::Unresolved => {
                        auth::rate_limit_record(quota_key);
                        not_rolled_back.push(format!(
                            "verify possibly-created AppID {bundle} (quota recorded conservatively)"
                        ));
                    }
                }
            }
        }
        // Roll back AppIDs created by this request so a half-failed
        // refresh does not leave orphan AppIDs behind.
        for (app_id_id, bundle) in created_app_ids {
            let Some(limit) =
                rollback_budget.call_timeout(auth::PORTAL_EXTERNAL_TIMEOUT)
            else {
                not_rolled_back.push(format!("delete created AppID {bundle}"));
                continue;
            };
            match auth::with_portal_timeout(
                "回滚删除 App ID",
                limit,
                session.delete_app_id(&team, &app_id_id, DeveloperDeviceType::Ios),
            )
            .await
            {
                Ok(()) => info!("API refresh-profiles: rolled back AppID {bundle}"),
                Err(e) => {
                    warn!(
                        "API refresh-profiles: rollback delete AppID {bundle} failed: {}",
                        auth::redact_sensitive(&e.to_string())
                    );
                    not_rolled_back.push(format!("delete created AppID {bundle}"));
                }
            }
        }
        if !not_rolled_back.is_empty() {
            warn!(
                "API refresh-profiles: rollback incomplete, {} item(s) NOT rolled back: {}; portal lock released, check remote state before retrying, do not blind-retry",
                not_rolled_back.len(),
                not_rolled_back.join(", ")
            );
            // Tell the client, not just the log: an incomplete
            // rollback means remote state differs from before the
            // refresh and must be checked before retrying. The
            // original error status/code/message are preserved and
            // augmented, never replaced.
            let (mut parts, body) = resp.into_parts();
            if let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024).await {
                if let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(error) = value
                        .get_mut("error")
                        .and_then(|e| e.as_object_mut())
                    {
                        let message = error
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or_default()
                            .to_string();
                        error.insert(
                            "message".to_string(),
                            json!(format!(
                                "{message}；回滚未完全完成（{}），远端状态请核对后再重试，不要盲目重试",
                                not_rolled_back.join(", ")
                            )),
                        );
                        error.insert("rollbackIncomplete".to_string(), json!(true));
                        error.insert(
                            "notRolledBack".to_string(),
                            json!(not_rolled_back),
                        );
                    }
                    parts.headers.remove(header::CONTENT_LENGTH);
                    return Response::from_parts(
                        parts,
                        axum::body::Body::from(value.to_string()),
                    );
                }
                return Response::from_parts(parts, axum::body::Body::from(bytes));
            }
            return Response::from_parts(parts, axum::body::Body::empty());
        }
        return resp;
    }

    // Quota recorded only after a successful fetch (cache hits
    // returned earlier and failures above never reach here).
    auth::rate_limit_record(&refresh_rate_key);
    let profiles: Vec<Value> = profiles.into_iter().map(|p| p.unwrap()).collect();
    let warnings = collect_profile_warnings(&profiles);
    Json(json!({ "profiles": profiles, "warnings": warnings })).into_response()
}

// ---------------------------------------------------------------------------
// POST /sign, GET /sign/{jobId}, GET /sign/{jobId}/download
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SignJob {
    status: &'static str, // queued | running | done | failed | cancelled
    error: Option<Value>,
    bundle_id: Option<String>,
    created_at: i64,
    dir: PathBuf,
    kind: &'static str, // "upload" | "sidebridge"
    udid: Option<String>,
    confirm_cert_risk: bool,
    cancel_requested: bool,
    /// Package cache key, persisted so a resumed job dedupes the
    /// same way it did before the restart.
    cache_key: Option<String>,
    /// Byte reservation held while queued/running (P1-B2),
    /// released at the terminal transition. Afterwards it stays
    /// as the retained-size estimate for terminal-cap eviction.
    disk_reserved_bytes: u64,
    reservation_released: bool,
}

fn is_terminal_status(status: &str) -> bool {
    matches!(status, "done" | "failed" | "cancelled")
}

/// Pure transition rule (unit-tested): a terminal job never moves
/// again — in particular a late worker/persist path must not
/// resurrect it to queued/running or flip done<->failed.
fn terminal_transition_allowed(old: &str, new: &str) -> bool {
    !is_terminal_status(old) || old == new
}

/// Release a job's byte reservation exactly once (terminal
/// transition, purge, or removal). Idempotent via the flag.
fn release_job_reservation(job_id: &str) {
    let bytes = {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        match jobs.get_mut(job_id) {
            Some(job) if !job.reservation_released => {
                job.reservation_released = true;
                job.disk_reserved_bytes
            }
            _ => 0,
        }
    };
    if bytes > 0 {
        let mut total = sign_disk_reserved()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *total = total.saturating_sub(bytes);
    }
}

/// Pure terminal-cap selection (unit-tested): oldest terminal
/// jobs first, until both the count and retained-byte caps hold.
/// `protect` (the job that just finished) is never evicted by its
/// own completion. Entries: (id, created_at, status, estimate).
fn terminal_eviction_ids(
    jobs: &[(String, i64, &str, u64)],
    protect: Option<&str>,
) -> Vec<String> {
    let mut terminal: Vec<&(String, i64, &str, u64)> = jobs
        .iter()
        .filter(|(_, _, status, _)| is_terminal_status(status))
        .collect();
    terminal.sort_by_key(|(_, created_at, _, _)| *created_at);
    let mut count = terminal.len();
    let mut bytes: u64 = terminal.iter().map(|(_, _, _, b)| *b).sum();
    let mut evict = Vec::new();
    for (id, _, _, estimate) in terminal {
        if count <= TERMINAL_JOB_CAP_COUNT && bytes <= TERMINAL_JOB_CAP_BYTES {
            break;
        }
        if protect == Some(id.as_str()) {
            continue;
        }
        evict.push(id.clone());
        count -= 1;
        bytes = bytes.saturating_sub(*estimate);
    }
    evict
}

/// Enforce the global terminal-job cap: evict oldest terminal
/// jobs (memory + DB row + directory) past the count/byte caps.
async fn enforce_terminal_job_cap(protect: Option<&str>) {
    // REV-08: refresh retained-size estimates from the actual
    // job directories before eviction selection. The admission
    // reservation (upload: 2x512MB regardless of package size)
    // used to double as the terminal estimate, so four small
    // packages could evict each other against the 4GB cap while
    // a directory holding extra temp files was under-counted.
    let terminal_dirs: Vec<(String, PathBuf)> = sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .filter(|(_, job)| is_terminal_status(job.status) && job.reservation_released)
        .map(|(id, job)| (id.clone(), job.dir.clone()))
        .collect();
    if !terminal_dirs.is_empty() {
        let sizes = tokio::task::spawn_blocking(move || {
            terminal_dirs
                .into_iter()
                .map(|(id, dir)| {
                    let size = retained_dir_bytes(&dir);
                    (id, size)
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        for (id, size) in sizes {
            if let Some(job) = jobs.get_mut(&id) {
                if is_terminal_status(job.status) && job.reservation_released {
                    job.disk_reserved_bytes = size;
                }
            }
        }
    }
    let snapshot: Vec<(String, i64, &'static str, u64)> = sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .map(|(id, job)| {
            (
                id.clone(),
                job.created_at,
                job.status,
                job.disk_reserved_bytes,
            )
        })
        .collect();
    let evict = terminal_eviction_ids(&snapshot, protect);
    if evict.is_empty() {
        return;
    }
    let mut dirs = Vec::new();
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        for id in &evict {
            if let Some(job) = jobs.remove(id) {
                dirs.push(job.dir);
            }
        }
    }
    delete_persisted_sign_jobs(&evict).await;
    for dir in dirs {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
    info!(
        "API sign jobs: evicted {} oldest terminal job(s) past cap",
        evict.len()
    );
}

const JOB_NOT_FOUND_MSG: &str =
    "签名任务不存在（ID 不对、已过期清理，或服务器重启后任务已失效），请重新提交签名";

/// Sign jobs still queued/running. The shutdown drain waits on
/// this (plus scheduler jobs): HTTP draining alone does not cover
/// detached run_sign_job tasks, and exiting under them mid-sign
/// would lose the result the client is polling for.
pub fn active_sign_jobs() -> usize {
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .filter(|j| matches!(j.status, "queued" | "running"))
        .count()
}

pub(crate) fn sign_job_cancel_requested(job_id: &str) -> bool {
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(job_id)
        .map(|j| j.cancel_requested)
        // Missing = purged (device deleted) mid-sign: stop at the
        // next checkpoint instead of signing for a gone device.
        .unwrap_or(true)
}

/// Drop sign jobs for a deleted device (memory, DB rows, dirs).
pub(crate) async fn purge_sign_jobs_for_udid(udid: &str) {
    let mut ids = Vec::new();
    let mut dirs = Vec::new();
    let mut reserved_bytes: u64 = 0;
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|id, job| {
            let keep = job.udid.as_deref() != Some(udid);
            if !keep {
                ids.push(id.clone());
                dirs.push(job.dir.clone());
                if !job.reservation_released {
                    reserved_bytes =
                        reserved_bytes.saturating_add(job.disk_reserved_bytes);
                }
            }
            keep
        });
    }
    if reserved_bytes > 0 {
        let mut total = sign_disk_reserved()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *total = total.saturating_sub(reserved_bytes);
    }
    delete_persisted_sign_jobs(&ids).await;
    for dir in dirs {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}

fn sign_jobs() -> &'static Arc<Mutex<HashMap<String, SignJob>>> {
    static JOBS: OnceLock<Arc<Mutex<HashMap<String, SignJob>>>> = OnceLock::new();
    JOBS.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

// ---------------------------------------------------------------------------
// Sign-job persistence (migration 010, table sign_jobs).
//
// The in-memory map stays authoritative while running; every create
// and status transition is written through to SQLite. On startup
// init_sign_jobs reloads the table: terminal jobs stay queryable
// (done jobs downloadable while signed.ipa is still on disk) and
// queued/running jobs resume from their on-disk input, so a restart
// no longer loses jobs. A job whose input/package is gone becomes
// an explicit failed job telling the client to resubmit, instead of
// a bare 404. Paths are derived from job id + kind, never trusted
// from the row (a tampered/imported DB must not point downloads or
// deletions outside sign-jobs/).
// ---------------------------------------------------------------------------

static SIGN_JOB_STATE: OnceLock<AppState> = OnceLock::new();

fn sign_job_db() -> Option<sqlx::SqlitePool> {
    SIGN_JOB_STATE.get().map(|state| state.db.clone())
}

/// Serializes snapshot+write (and deletes) for sign-job rows:
/// without it a slow earlier persist (status=running) can land
/// after a later one (cancelled/done) and resurrect the job on
/// restart, and a persist racing a delete can re-insert a purged
/// row. Snapshot is taken inside the lock, so the last writer
/// always writes the newest in-memory state.
fn sign_job_persist_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Write-through upsert of the in-memory snapshot. Returns false
/// when the row could not be written (or the job is already
/// gone); creation paths must not answer 202 for a job a restart
/// would lose. Transition paths only warn, as before.
async fn persist_sign_job(job_id: &str) -> bool {
    persist_sign_job_inner(job_id, false).await
}

/// `allow_terminal_overwrite` is only for startup restore, which
/// legitimately rewrites a persisted done row whose package is
/// gone into failed. Every runtime path is guarded in SQL: a
/// terminal row is never overwritten by a different status, so a
/// stale/racing persist cannot resurrect a finished job on the
/// next restart. A failed terminal persist is not swallowed: it
/// logs and retries in the background (bounded), because the DB
/// still saying queued/running would resume a finished job.
async fn persist_sign_job_inner(job_id: &str, allow_terminal_overwrite: bool) -> bool {
    let Some(db) = sign_job_db() else {
        warn!(
            "API sign job {} persist skipped: no DB handle registered",
            auth::mask_tail(job_id)
        );
        return false;
    };
    let _persist_guard = sign_job_persist_lock().lock().await;
    // Scope the guard: it must not live across the await below or
    // every handler future awaiting this stops being Send.
    let job = {
        sign_jobs()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(job_id)
            .cloned()
    };
    let Some(job) = job else { return false };
    let terminal = is_terminal_status(job.status);
    // REV-15: a tombstoned job was deleted/purged; a racing
    // persist must never re-insert its row (it would resume on
    // restart). Fail closed if the tombstone check itself errors.
    match sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sign_job_tombstones WHERE id = ?",
    )
    .bind(job_id)
    .fetch_one(&db)
    .await
    {
        Ok(0) => {}
        Ok(_) => {
            warn!(
                "API sign job {} persist refused: job is tombstoned (deleted)",
                auth::mask_tail(job_id)
            );
            return false;
        }
        Err(e) => {
            warn!(
                "API sign job {} tombstone check failed: {e}",
                auth::mask_tail(job_id)
            );
            drop(_persist_guard);
            if terminal {
                spawn_persist_retry(job_id.to_string());
            }
            return false;
        }
    }
    let error = sanitize_job_error(job.error.clone()).map(|e| e.to_string());
    let guard_clause = if allow_terminal_overwrite {
        ""
    } else {
        " WHERE sign_jobs.status NOT IN ('done', 'failed', 'cancelled') \
          OR sign_jobs.status = excluded.status"
    };
    let sql = format!(
        "INSERT INTO sign_jobs (id, status, error, bundle_id, created_at, \
         updated_at, kind, udid, confirm_cert_risk, cancel_requested, cache_key) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET status = excluded.status, \
         error = excluded.error, bundle_id = excluded.bundle_id, \
         updated_at = excluded.updated_at, \
         cancel_requested = excluded.cancel_requested, \
         cache_key = excluded.cache_key{guard_clause}"
    );
    let result = sqlx::query(&sql)
        .bind(job_id)
        .bind(job.status)
        .bind(error)
        .bind(&job.bundle_id)
        .bind(job.created_at)
        .bind(auth::now())
        .bind(job.kind)
        .bind(&job.udid)
        .bind(job.confirm_cert_risk as i64)
        .bind(job.cancel_requested as i64)
        .bind(&job.cache_key)
        .execute(&db)
        .await;
    match result {
        Ok(done) => {
            if done.rows_affected() == 0 {
                warn!(
                    "API sign job {} persist blocked by terminal-row guard (snapshot status {})",
                    auth::mask_tail(job_id),
                    job.status
                );
            }
            true
        }
        Err(e) => {
            warn!(
                "API sign job {} persist failed (status {}): {e}",
                auth::mask_tail(job_id),
                job.status
            );
            drop(_persist_guard);
            if terminal {
                spawn_persist_retry(job_id.to_string());
            }
            false
        }
    }
}

/// Background sign-job retry loops (terminal persist + row
/// delete) currently running. The shutdown drain waits on this:
/// exiting under a delete retry used to leave the row to
/// resurrect on restart (the tombstone now covers that too, but
/// the drain should still give the retry its bounded chance).
static SIGN_JOB_RETRY_ACTIVE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn active_sign_job_retries() -> usize {
    SIGN_JOB_RETRY_ACTIVE.load(std::sync::atomic::Ordering::SeqCst)
}

/// RAII dedup guard for one retry loop: removes the job id from
/// the dedup set and decrements the drain counter on drop —
/// including when the loop panics, which previously leaked the id
/// in the set forever and silently disabled all future retries
/// for that job.
struct RetryGuard {
    set: &'static Mutex<std::collections::HashSet<String>>,
    job_id: String,
}

impl Drop for RetryGuard {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.job_id);
        SIGN_JOB_RETRY_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn claim_retry(
    set: &'static Mutex<std::collections::HashSet<String>>,
    job_id: &str,
) -> Option<RetryGuard> {
    let mut guard = set.lock().unwrap_or_else(|p| p.into_inner());
    if !guard.insert(job_id.to_string()) {
        return None;
    }
    SIGN_JOB_RETRY_ACTIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Some(RetryGuard {
        set,
        job_id: job_id.to_string(),
    })
}

fn persist_retry_set() -> &'static Mutex<std::collections::HashSet<String>> {
    static SET: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

fn delete_retry_set() -> &'static Mutex<std::collections::HashSet<String>> {
    static SET: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

#[derive(Debug, PartialEq, Eq)]
enum RetryOutcome {
    Done,
    Retry,
    Abandon,
}

/// Bounded retry loop shared by persist/delete retries. The guard
/// is owned by the loop future, so completion, abandonment and
/// panic all release the dedup slot and the drain counter.
async fn run_retry_loop<F, Fut>(
    _guard: RetryGuard,
    interval: std::time::Duration,
    max_attempts: u32,
    mut attempt: F,
) where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = RetryOutcome>,
{
    for n in 1..=max_attempts {
        tokio::time::sleep(interval).await;
        match attempt(n).await {
            RetryOutcome::Done | RetryOutcome::Abandon => return,
            RetryOutcome::Retry => {}
        }
    }
}

/// Bounded background retry for a terminal job whose persist
/// failed; one retry loop per job at a time. Each attempt
/// re-snapshots under the persist lock, so it always writes the
/// newest state and the SQL terminal guard still applies.
fn spawn_persist_retry(job_id: String) {
    let Some(guard) = claim_retry(persist_retry_set(), &job_id) else {
        return;
    };
    tokio::spawn(run_retry_loop(
        guard,
        std::time::Duration::from_secs(5),
        60,
        move |attempt| {
            let job_id = job_id.clone();
            async move {
                let still_terminal = sign_jobs()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&job_id)
                    .map(|job| is_terminal_status(job.status))
                    .unwrap_or(false);
                if !still_terminal {
                    return RetryOutcome::Abandon;
                }
                if persist_sign_job(&job_id).await {
                    info!(
                        "API sign job {} terminal persist recovered on retry {attempt}",
                        auth::mask_tail(&job_id)
                    );
                    return RetryOutcome::Done;
                }
                if attempt == 60 {
                    warn!(
                        "API sign job {} terminal persist still failing after {attempt} retries; DB row may resume it after restart",
                        auth::mask_tail(&job_id)
                    );
                }
                RetryOutcome::Retry
            }
        },
    ));
}

async fn delete_persisted_sign_jobs(ids: &[String]) {
    let Some(db) = sign_job_db() else { return };
    let failed = delete_persisted_sign_jobs_once(&db, ids).await;
    // REV-15: a failed delete used to be log-only; the row then
    // resurrected the job on restart (a queued row could even
    // resume signing). The tombstone written before the delete
    // makes the intent durable across restarts, and the bounded
    // background retry (tracked by the shutdown drain) finishes
    // the delete in this process when it can.
    for (id, _tombstoned) in failed {
        spawn_delete_retry(id);
    }
}

/// One delete pass: record the tombstone first, then delete the
/// row, then clear the tombstone. Any step failing reports the id
/// for retry; a surviving tombstone makes startup delete the row
/// instead of resuming it, and blocks racing persists meanwhile.
/// Returns (id, tombstone_landed) per failure: P3-3 log honesty —
/// "tombstone will remove it at startup" is only true when the
/// tombstone insert itself succeeded.
async fn delete_persisted_sign_jobs_once(
    db: &sqlx::SqlitePool,
    ids: &[String],
) -> Vec<(String, bool)> {
    // Same lock as persist: a delete must not be overtaken by an
    // in-flight upsert of the same row (see persist lock above).
    let _persist_guard = sign_job_persist_lock().lock().await;
    let mut failed = Vec::new();
    for id in ids {
        let mut tombstoned = false;
        let step = async {
            sqlx::query(
                "INSERT OR IGNORE INTO sign_job_tombstones (id, deleted_at) \
                 VALUES (?, ?)",
            )
            .bind(id)
            .bind(auth::now())
            .execute(db)
            .await?;
            tombstoned = true;
            sqlx::query("DELETE FROM sign_jobs WHERE id = ?")
                .bind(id)
                .execute(db)
                .await?;
            sqlx::query("DELETE FROM sign_job_tombstones WHERE id = ?")
                .bind(id)
                .execute(db)
                .await?;
            Ok::<(), sqlx::Error>(())
        }
        .await;
        if let Err(e) = step {
            warn!("API sign job {} delete failed: {e}", auth::mask_tail(id));
            failed.push((id.clone(), tombstoned));
        }
    }
    failed
}

/// Startup recovery for durable delete intent (REV-15): remove
/// every tombstoned sign-job row before restore/resume reads the
/// table, so a job deleted before a crash/restart never resumes.
/// Runs before serving under the single-instance lock, so clearing
/// the fulfilled tombstones cannot race a persist. Errors are
/// fatal to restore (caller must not resume anything) rather than
/// risk resurrecting a deleted queued job.
async fn apply_sign_job_tombstones(db: &sqlx::SqlitePool) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query(
        "DELETE FROM sign_jobs WHERE id IN (SELECT id FROM sign_job_tombstones)",
    )
    .execute(db)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM sign_job_tombstones")
        .execute(db)
        .await?;
    Ok(removed)
}

/// Bounded background retry for a sign-job row delete (REV-15),
/// one loop per job id. The job is already gone from memory, so
/// no persist can re-insert it; deleting by id is idempotent.
fn spawn_delete_retry(job_id: String) {
    let Some(guard) = claim_retry(delete_retry_set(), &job_id) else {
        return;
    };
    tokio::spawn(run_retry_loop(
        guard,
        std::time::Duration::from_secs(5),
        60,
        move |attempt| {
            let job_id = job_id.clone();
            async move {
                let Some(db) = sign_job_db() else {
                    return RetryOutcome::Abandon;
                };
                if delete_persisted_sign_jobs_once(&db, std::slice::from_ref(&job_id))
                    .await
                    .is_empty()
                {
                    info!(
                        "API sign job {} row delete recovered on retry {attempt}",
                        auth::mask_tail(&job_id)
                    );
                    return RetryOutcome::Done;
                }
                if attempt == 60 {
                    warn!(
                        "API sign job {} row delete still failing after {attempt} retries; if its tombstone landed it will be removed at next startup, otherwise the row may resurrect and needs manual cleanup",
                        auth::mask_tail(&job_id)
                    );
                }
                RetryOutcome::Retry
            }
        },
    ));
}

async fn set_job_persist(job_id: &str, update: impl FnOnce(&mut SignJob)) -> bool {
    set_job(job_id, update);
    let persisted = persist_sign_job(job_id).await;
    if !persisted {
        warn!(
            "API sign job {} state transition not persisted (see persist failure above)",
            auth::mask_tail(job_id)
        );
    }
    persisted
}

/// Startup: register the DB handle, reload persisted jobs, resume
/// the ones that were queued/running when the process died.
/// Call before cleanup_orphan_dirs so restored job dirs count as
/// known and are not aged out from under a resumed job.
pub async fn init_sign_jobs(state: &AppState) {
    let _ = SIGN_JOB_STATE.set(state.clone());
    use sqlx::Row;
    // REV-15: durable delete intent first. A tombstoned row was
    // deleted/purged before the previous process died; removing
    // it here means restore/resume below can never resurrect it
    // (a queued row would otherwise resume signing). If this
    // cannot be applied, restore nothing rather than guess.
    match apply_sign_job_tombstones(&state.db).await {
        Ok(removed) if removed > 0 => {
            info!("Removed {removed} tombstoned sign job(s) at startup");
        }
        Ok(_) => {}
        Err(e) => {
            warn!("Sign job tombstone recovery failed: {e}; skipping job restore");
            return;
        }
    }
    // Bound the restore: a tampered/imported table must not load
    // (or resume) unbounded jobs into memory. Keep the newest
    // 4096 rows; older dirs age out via orphan cleanup.
    if let Err(e) = sqlx::query(
        "DELETE FROM sign_jobs WHERE id NOT IN \
         (SELECT id FROM sign_jobs ORDER BY created_at DESC LIMIT 4096)",
    )
    .execute(&state.db)
    .await
    {
        warn!("Sign job restore prune failed: {e}");
    }
    let rows = match sqlx::query(
        "SELECT id, status, error, bundle_id, created_at, kind, udid, \
         confirm_cert_risk, cancel_requested, cache_key FROM sign_jobs \
         ORDER BY created_at ASC LIMIT 4096",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!("Sign job restore failed: {e}");
            return;
        }
    };
    let now = auth::now();
    // (job_id, input, dir, confirm_cert_risk, udid)
    let mut resume: Vec<(String, PathBuf, PathBuf, bool, Option<String>)> = Vec::new();
    let mut expired_ids: Vec<String> = Vec::new();
    let mut expired_dirs: Vec<PathBuf> = Vec::new();
    let mut restored = 0usize;
    // Resume obeys the same admission caps as new jobs (8 total,
    // 2 per device); excess jobs fail explicitly instead of all
    // spawning at once after a restart.
    let mut resume_per_udid: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let id: String = row.get("id");
        // Only ids this server minted (uuid v4) may derive paths.
        if uuid::Uuid::parse_str(&id).is_err() {
            expired_ids.push(id);
            continue;
        }
        let created_at: i64 = row.get("created_at");
        let dir = PathBuf::from(&state.config.storage.ipa_dir)
            .join("sign-jobs")
            .join(&id);
        let kind: &'static str = match row.get::<String, _>("kind").as_str() {
            "sidebridge" => "sidebridge",
            _ => "upload",
        };
        let mut status: &'static str = match row.get::<String, _>("status").as_str() {
            "queued" => "queued",
            "running" => "running",
            "done" => "done",
            "cancelled" => "cancelled",
            _ => "failed",
        };
        let mut error: Option<Value> = sanitize_job_error(
            row.get::<Option<String>, _>("error")
                .and_then(|text| serde_json::from_str(&text).ok()),
        );
        let cancel_requested: bool = row.get::<i64, _>("cancel_requested") != 0;
        let confirm_cert_risk: bool = row.get::<i64, _>("confirm_cert_risk") != 0;
        // Restored keys are untrusted input: only the minted
        // digest shape may derive paths, and even a well-shaped
        // key from before UDID-keying must not be reused for a
        // resumed sign (it could serve another device's package),
        // so resumed jobs recompute theirs in sign_ipa_guarded.
        let cache_key: Option<String> = row
            .get::<Option<String>, _>("cache_key")
            .filter(|k| valid_sign_cache_key(k));
        let terminal = matches!(status, "done" | "failed" | "cancelled");
        if terminal && now - created_at >= SIGN_JOB_RETENTION_SECS {
            expired_ids.push(id);
            expired_dirs.push(dir);
            continue;
        }
        match status {
            // A cancelled job's input/output is no longer resumable.
            // Remove its directory on restart too, covering a crash
            // after the durable cancel row was written but before the
            // request/worker removed the directory.
            "cancelled" => {
                expired_dirs.push(dir.clone());
            }
            "done" if !dir.join("signed.ipa").exists() => {
                status = "failed";
                error = Some(json!({
                    "code": "job_expired",
                    "message": "已签安装包已过期清理，请重新签名",
                }));
            }
            "queued" | "running" if cancel_requested => {
                status = "cancelled";
                expired_dirs.push(dir.clone());
            }
            "queued" | "running" => {
                // Only the job's own input snapshot may resume:
                // a SideBridge job must not sign whatever version
                // the stored IPA has since been replaced with.
                let input = dir.join("input.ipa");
                let age = now - created_at;
                let who = row
                    .get::<Option<String>, _>("udid")
                    .unwrap_or_else(|| "management".to_string());
                if age < -300 || age > 2 * 3600 {
                    // Stale job: never auto-resume (a persisted
                    // confirm_cert_risk would revoke a certificate
                    // long after the user confirmed), ask to
                    // resubmit with fresh confirmation.
                    status = "failed";
                    error = Some(json!({
                        "code": "job_expired",
                        "message": "签名任务已过期（服务器重启后超过 2 小时未恢复），请重新提交签名",
                    }));
                } else if resume.len() >= 8
                    || resume_per_udid.get(&who).copied().unwrap_or(0) >= 2
                {
                    status = "failed";
                    error = Some(json!({
                        "code": "sign_queue_full",
                        "message": "服务器重启后恢复的签名任务已达上限，请重新提交签名",
                    }));
                } else if input.exists() {
                    status = "queued";
                    *resume_per_udid.entry(who).or_insert(0) += 1;
                    resume.push((
                        id.clone(),
                        input,
                        dir.clone(),
                        confirm_cert_risk,
                        row.get::<Option<String>, _>("udid"),
                    ));
                } else {
                    status = "failed";
                    error = Some(json!({
                        "code": "job_input_missing",
                        "message": "签名任务输入包已丢失（服务器重启/清理），请重新提交签名",
                    }));
                }
            }
            _ => {}
        }
        // Byte reservation accounting across the restart (P1-B2):
        // resumed jobs re-reserve input+signed estimate so new
        // admissions see them; terminal jobs only carry their
        // retained-size estimate for cap eviction.
        let terminal_now = is_terminal_status(status);
        let file_len = |name: &str| {
            std::fs::metadata(dir.join(name))
                .map(|m| m.len())
                .unwrap_or(0)
        };
        let disk_reserved_bytes = if terminal_now {
            file_len("input.ipa").saturating_add(file_len("signed.ipa"))
        } else {
            file_len("input.ipa")
                .saturating_mul(2)
                .saturating_add(16 * 1024 * 1024)
                .min(2 * SIGN_UPLOAD_LIMIT as u64 + 16 * 1024 * 1024)
        };
        if !terminal_now && disk_reserved_bytes > 0 {
            let mut total = sign_disk_reserved()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *total = total.saturating_add(disk_reserved_bytes);
        }
        let job = SignJob {
            status,
            error,
            bundle_id: row.get("bundle_id"),
            created_at,
            dir,
            kind,
            udid: row.get("udid"),
            confirm_cert_risk,
            cancel_requested,
            cache_key,
            disk_reserved_bytes,
            reservation_released: terminal_now,
        };
        sign_jobs()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), job);
        restored += 1;
        if !persist_sign_job_inner(&id, true).await {
            warn!(
                "Sign job {} restore persist failed; in-memory state kept",
                auth::mask_tail(&id)
            );
        }
    }
    delete_persisted_sign_jobs(&expired_ids).await;
    for dir in expired_dirs {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
    if restored > 0 || !resume.is_empty() {
        info!(
            "Restored {restored} sign job(s) from DB, resuming {}",
            resume.len()
        );
    }
    // Restored terminal jobs obey the same global cap as live ones.
    enforce_terminal_job_cap(None).await;
    // In-flight de-duplication across the restart: resumed jobs
    // register under the same package key a fresh duplicate would
    // compute at admission (account + team + UDID + IPA hash), so
    // two resumed copies of one package — or a resumed job and a
    // new submission of it — share one leader instead of signing
    // twice. Without a stored team, fall back to a UDID+hash key
    // that still dedupes resumed copies among themselves.
    let account_row = match first_account(state).await {
        Ok(Some((row, _))) => Some(row),
        _ => None,
    };
    for (job_id, input, dir, confirm_cert_risk, udid) in resume {
        // SideBridge-resign job dirs may have been cleaned while
        // the stored IPA survived; signing writes into the dir.
        let _ = tokio::fs::create_dir_all(&dir).await;
        let input_len = tokio::fs::metadata(&input)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let inflight_key = if input_len == 0 || input_len > SIGN_UPLOAD_LIMIT as u64 {
            None
        } else {
            match &account_row {
            Some(row) if row.team_id.is_some() => {
                ipa_cache_key(&row.apple_id, row.team_id.as_deref(), udid.as_deref(), &input)
                    .await
            }
                _ => ipa_cache_key("", None, udid.as_deref(), &input).await,
            }
        }
        .unwrap_or_else(|| format!("job:{job_id}"));
        let inflight = register_sign_inflight(inflight_key, confirm_cert_risk);
        tokio::spawn(run_sign_job(
            state.clone(),
            job_id,
            input,
            dir,
            Some(inflight),
            None,
        ));
    }
    spawn_periodic_cleanup(state);
}

/// Periodic cleanup independent of request traffic (expired jobs,
/// orphan dirs, sign-cache cap, terminal-job cap): request-driven
/// cleanup alone never runs on an idle server, so retained
/// packages would sit past their retention until the next sign.
fn spawn_periodic_cleanup(state: &AppState) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    let state = state.clone();
    STARTED.call_once(move || {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                cleanup_expired_jobs().await;
                enforce_terminal_job_cap(None).await;
                let state = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    cleanup_orphan_dirs(&state);
                })
                .await;
            }
        });
    });
}

/// In-flight sign registry keyed by package cache key + confirm
/// flag (a follower that did not confirm cert risk must never ride
/// on a leader that did, or vice versa). Registered in the request
/// handler BEFORE the certificate check. The leader broadcasts its
/// outcome; followers wait on that instead of polling a count.
///
/// Leader failure/cancel/timeout does not fail followers: exactly
/// one follower promotes itself to leader and signs, the rest wait
/// on the new leader. A leader that actually signed (fresh) lets
/// even self-resign followers take the just-signed cached package
/// instead of signing the same package again; a leader that only
/// hit the day cache does not satisfy a self-resign follower.
#[derive(Clone)]
pub(crate) enum InflightState {
    Running,
    Done { fresh: bool },
    Failed(String),
}

struct InflightEntry {
    /// Identity of this leader generation: a guard may only
    /// remove/decrement the entry it belongs to, never a newer
    /// leader's entry under the same key.
    id: u64,
    followers: usize,
    tx: tokio::sync::watch::Sender<InflightState>,
}

fn next_inflight_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

fn sign_inflight() -> &'static Mutex<HashMap<String, InflightEntry>> {
    static INFLIGHT: OnceLock<Mutex<HashMap<String, InflightEntry>>> = OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) struct SignInflightGuard {
    key: String,
    entry_id: u64,
    pub leader: bool,
    rx: tokio::sync::watch::Receiver<InflightState>,
    finished: bool,
    /// Set by sign_ipa_guarded: true when this leader really signed
    /// (not a cache hit), so followers may reuse the fresh package.
    pub(crate) fresh_signed: bool,
}

pub(crate) fn register_sign_inflight(key: String, confirm_cert_risk: bool) -> SignInflightGuard {
    let key = format!("{key}:confirm={confirm_cert_risk}");
    let mut map = sign_inflight().lock().unwrap_or_else(|p| p.into_inner());
    match map.get_mut(&key) {
        Some(entry) => {
            entry.followers += 1;
            SignInflightGuard {
                key,
                entry_id: entry.id,
                leader: false,
                rx: entry.tx.subscribe(),
                finished: false,
                fresh_signed: false,
            }
        }
        None => {
            let (tx, rx) = tokio::sync::watch::channel(InflightState::Running);
            let entry_id = next_inflight_id();
            map.insert(
                key.clone(),
                InflightEntry {
                    id: entry_id,
                    followers: 0,
                    tx,
                },
            );
            SignInflightGuard {
                key,
                entry_id,
                leader: true,
                rx,
                finished: false,
                fresh_signed: false,
            }
        }
    }
}

impl SignInflightGuard {
    /// Leader reports its outcome to followers and frees the key so
    /// a follower can promote itself (on failure) or the next
    /// duplicate becomes a fresh leader.
    pub(crate) fn finish(&mut self, result: &Result<String, String>) {
        if !self.leader || self.finished {
            return;
        }
        self.finished = true;
        let state = match result {
            Ok(_) => InflightState::Done {
                fresh: self.fresh_signed,
            },
            Err(e) => InflightState::Failed(auth::redact_sensitive(e)),
        };
        let mut map = sign_inflight().lock().unwrap_or_else(|p| p.into_inner());
        if map.get(&self.key).map(|e| e.id) == Some(self.entry_id) {
            if let Some(entry) = map.remove(&self.key) {
                let _ = entry.tx.send(state);
            }
        }
    }

    /// After a leader failure (or a Done that does not satisfy this
    /// follower): try to become the new leader. Returns true when
    /// promoted; false when another follower promoted first and
    /// this guard now waits on it.
    pub(crate) fn try_promote(&mut self) -> bool {
        let mut map = sign_inflight().lock().unwrap_or_else(|p| p.into_inner());
        match map.get_mut(&self.key) {
            Some(entry) => {
                entry.followers += 1;
                self.entry_id = entry.id;
                self.rx = entry.tx.subscribe();
                self.leader = false;
                self.finished = false;
                false
            }
            None => {
                let (tx, rx) = tokio::sync::watch::channel(InflightState::Running);
                self.entry_id = next_inflight_id();
                map.insert(
                    self.key.clone(),
                    InflightEntry {
                        id: self.entry_id,
                        followers: 0,
                        tx,
                    },
                );
                self.rx = rx;
                self.leader = true;
                self.finished = false;
                self.fresh_signed = false;
                true
            }
        }
    }

    /// Follower waits for the leader outcome (bounded past the
    /// leader's own 20-minute sign timeout, cancellable via
    /// `cancelled`). Ok carries the Done state; Err is this
    /// follower's own cancellation.
    pub(crate) async fn wait_leader(
        &mut self,
        cancelled: impl Fn() -> bool,
    ) -> Result<InflightState, String> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(22 * 60);
        loop {
            match &*self.rx.borrow() {
                InflightState::Done { fresh } => {
                    return Ok(InflightState::Done { fresh: *fresh })
                }
                InflightState::Failed(msg) => {
                    return Ok(InflightState::Failed(msg.clone()));
                }
                InflightState::Running => {}
            }
            if cancelled() {
                return Err("sign_cancelled".to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                // Leader outlived its own timeout: treat as failed
                // so a follower can take over.
                return Ok(InflightState::Failed(
                    "等待同包签名超时".to_string(),
                ));
            }
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                self.rx.changed(),
            )
            .await;
        }
    }
}

impl Drop for SignInflightGuard {
    fn drop(&mut self) {
        let mut map = sign_inflight().lock().unwrap_or_else(|p| p.into_inner());
        if self.leader {
            if !self.finished
                && map.get(&self.key).map(|e| e.id) == Some(self.entry_id)
            {
                if let Some(entry) = map.remove(&self.key) {
                    let _ = entry
                        .tx
                        .send(InflightState::Failed("签名任务中断".to_string()));
                }
            }
        } else if let Some(entry) = map.get_mut(&self.key) {
            if entry.id == self.entry_id {
                entry.followers = entry.followers.saturating_sub(1);
            }
        }
    }
}

/// Remove orphaned job/session directories (restart leftovers,
/// expired wizard sessions) and enforce the sign-cache disk cap.
/// Throttled background cleanup: request handlers must not scan
/// directories synchronously.
pub(crate) fn spawn_background_cleanup(state: &AppState) {
    static LAST: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let now = auth::now();
    let last = LAST.load(std::sync::atomic::Ordering::SeqCst);
    if now - last < 3600
        || LAST
            .compare_exchange(last, now, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst)
            .is_err()
    {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        cleanup_expired_jobs().await;
        let _ = tokio::task::spawn_blocking(move || {
            cleanup_orphan_dirs(&state);
        })
        .await;
    });
}

pub fn cleanup_orphan_dirs(state: &AppState) {
    let now = std::time::SystemTime::now();
    let known: std::collections::HashSet<PathBuf> = sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .map(|j| j.dir.clone())
        .collect();
    // REV-09: sign-cache trash dirs left by a crash between
    // rename and async delete are aged out like other orphans.
    if let Ok(entries) = std::fs::read_dir(PathBuf::from(&state.config.storage.ipa_dir)) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            // Stale one-shot temp packages from crashed installs
            // (sb-install-*.ipa zips, *.ipa.tmp-* staging files).
            if (name.starts_with("sb-install-") && name.ends_with(".ipa"))
                || name.contains(".ipa.tmp-")
            {
                let stale = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .map(|t| {
                        now.duration_since(t)
                            .map(|d| d.as_secs() > 24 * 3600)
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if stale
                    && !entry
                        .file_type()
                        .map(|t| t.is_symlink())
                        .unwrap_or(false)
                {
                    let _ = std::fs::remove_file(entry.path());
                }
                continue;
            }
            if !name.starts_with("sign-cache.trash-") {
                continue;
            }
            let path = entry.path();
            if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .map(|t| now.duration_since(t).map(|d| d.as_secs() > 3600).unwrap_or(false))
                .unwrap_or(false);
            if stale {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
    for (subdir, max_age_secs) in [
        ("sign-jobs", 24 * 3600u64),
        ("onboard", 48 * 3600),
        ("tmp", 24 * 3600),
    ] {
        let base = PathBuf::from(&state.config.storage.ipa_dir).join(subdir);
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let path = entry.path();
                // Symlinks are unlinked, never followed into.
                if entry
                    .file_type()
                    .map(|t| t.is_symlink())
                    .unwrap_or(false)
                {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                if known.contains(&path) {
                    continue;
                }
                // Stale top-level files (interrupted uploads) age
                // out on the same clock as directories.
                if !path.is_dir() {
                    let old = entry
                        .metadata()
                        .and_then(|m| m.modified())
                        .map(|t| {
                            now.duration_since(t)
                                .map(|d| d.as_secs() > max_age_secs)
                                .unwrap_or(false)
                        })
                        .unwrap_or(false);
                    if old {
                        let _ = std::fs::remove_file(&path);
                    }
                    continue;
                }
                let old = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .map(|t| {
                        now.duration_since(t)
                            .map(|d| d.as_secs() > max_age_secs)
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if old {
                    let _ = std::fs::remove_dir_all(&path);
                }
            }
        }
    }
    enforce_sign_cache_cap(state);
}

const SIGN_CACHE_CAP_BYTES: u64 = 1024 * 1024 * 1024;

fn dir_size(path: &PathBuf) -> u64 {
    dir_size_bounded(path, 0)
}

/// Actual retained bytes of a terminal job directory (REV-08).
/// A tree past the scan bounds counts as the full terminal cap
/// (conservative eviction) instead of a lower-bound size that
/// would let it sit past the cap forever.
fn retained_dir_bytes(path: &PathBuf) -> u64 {
    fn bounded(path: &PathBuf, depth: usize, entries_left: &mut usize) -> Option<u64> {
        if depth > 8 {
            return None;
        }
        let mut total = 0u64;
        for entry in std::fs::read_dir(path).ok()?.flatten() {
            if *entries_left == 0 {
                return None;
            }
            *entries_left -= 1;
            let meta = entry.path().symlink_metadata().ok()?;
            if meta.file_type().is_symlink() {
                continue;
            }
            total = total.saturating_add(if meta.is_dir() {
                bounded(&entry.path(), depth + 1, entries_left)?
            } else {
                meta.len()
            });
        }
        Some(total)
    }
    if !path.exists() {
        return 0;
    }
    let mut entries_left = 4096usize;
    bounded(path, 0, &mut entries_left).unwrap_or(TERMINAL_JOB_CAP_BYTES)
}

/// Depth- and breadth-bounded: a planted deep/wide tree inside the
/// cache must not make cap enforcement recurse or scan unbounded.
/// Past the bounds the size is a lower bound, which only makes
/// eviction more conservative for the entries actually counted.
fn dir_size_bounded(path: &PathBuf, depth: usize) -> u64 {
    const MAX_DEPTH: usize = 8;
    const MAX_ENTRIES: usize = 4096;
    if depth > MAX_DEPTH {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten().take(MAX_ENTRIES) {
            // symlink_metadata: never follow links out of the cache.
            if let Ok(meta) = entry.path().symlink_metadata() {
                if meta.file_type().is_symlink() {
                    continue;
                }
                total = total.saturating_add(if meta.is_dir() {
                    dir_size_bounded(&entry.path(), depth + 1)
                } else {
                    meta.len()
                });
            }
        }
    }
    total
}

fn enforce_sign_cache_cap(state: &AppState) {
    let base = sign_cache_dir(state);
    let Ok(entries) = std::fs::read_dir(&base) else {
        return;
    };
    let mut dirs: Vec<(i64, u64, PathBuf)> = entries
        .flatten()
        .take(4096)
        .filter(|e| !e.file_type().map(|t| t.is_symlink()).unwrap_or(false))
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .map(|p| {
            let signed_at = std::fs::read_to_string(p.join("signed_at.txt"))
                .ok()
                .and_then(|t| t.trim().parse::<i64>().ok())
                .unwrap_or(0);
            (signed_at, dir_size(&p), p)
        })
        .collect();
    let mut total: u64 = dirs.iter().map(|(_, size, _)| *size).sum();
    dirs.sort_by_key(|(at, _, _)| *at);
    for (_, size, path) in dirs {
        if total <= SIGN_CACHE_CAP_BYTES {
            break;
        }
        if std::fs::remove_dir_all(&path).is_ok() {
            total = total.saturating_sub(size);
        }
    }
}

async fn cleanup_expired_jobs() {
    let now = chrono::Utc::now().timestamp();
    let mut expired_ids = Vec::new();
    let mut expired_dirs = Vec::new();
    let mut reserved_bytes: u64 = 0;
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|id, job| {
            // Only terminal jobs expire; queued/running are never
            // deleted out from under the worker by age.
            let terminal = is_terminal_status(job.status);
            let keep = !terminal || now - job.created_at < SIGN_JOB_RETENTION_SECS;
            if !keep {
                expired_ids.push(id.clone());
                expired_dirs.push(job.dir.clone());
                if !job.reservation_released {
                    reserved_bytes =
                        reserved_bytes.saturating_add(job.disk_reserved_bytes);
                }
            }
            keep
        });
    }
    if reserved_bytes > 0 {
        let mut total = sign_disk_reserved()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *total = total.saturating_sub(reserved_bytes);
    }
    delete_persisted_sign_jobs(&expired_ids).await;
    for dir in expired_dirs {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}

fn set_job(job_id: &str, update: impl FnOnce(&mut SignJob)) {
    let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(job) = jobs.get_mut(job_id) {
        let before = job.clone();
        update(job);
        if !terminal_transition_allowed(before.status, job.status) {
            warn!(
                "API sign job {} refused terminal transition {} -> {}",
                auth::mask_tail(job_id),
                before.status,
                job.status
            );
            *job = before;
        }
    }
}

/// Read a multipart field with a hard byte cap (streamed, so an
/// oversized field is rejected without buffering it whole).
async fn read_field_capped(
    mut field: axum::extract::multipart::Field<'_>,
    cap: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        // Idle timeout AND the caller's total upload deadline: a
        // slow-drip field (a chunk every <60s) must not hold the
        // sign slot past the deadline the IPA field obeys.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("field upload timed out".to_string());
        }
        let chunk = match tokio::time::timeout(
            remaining.min(std::time::Duration::from_secs(60)),
            field.chunk(),
        )
        .await
        {
            Ok(chunk) => chunk,
            Err(_) => return Err("field upload timed out".to_string()),
        };
        match chunk {
            Ok(Some(chunk)) => {
                if out.len() + chunk.len() > cap {
                    return Err(format!("field exceeds {cap} bytes"));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(out),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// RAII cleanup for an upload job directory (REV-03): client
/// disconnect / handler future drop must not leave an orphan
/// directory whose byte reservation was already released.
/// Disarmed once the job is persisted and owns the directory.
struct JobDirGuard {
    dir: PathBuf,
    armed: bool,
}

impl Drop for JobDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let dir = self.dir.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::fs::remove_dir_all(dir).await;
                });
            } else {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }
}

async fn sign(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    // Reserve a queue slot + byte budget up front (invalid uploads
    // cannot pile up; input + signed package are both bounded by
    // the upload limit), but the hourly quota is recorded only
    // after validation.
    let reserve_bytes = 2 * SIGN_UPLOAD_LIMIT as u64;
    let mut slot = match reserve_sign_slot(&state, udid.as_deref(), "upload", reserve_bytes).await {
        Ok(guard) => guard,
        Err(resp) => return resp,
    };
    spawn_background_cleanup(&state);

    // Fail fast when there is no account to sign with.
    let account_row = match first_account(&state).await {
        Ok(Some((row, _))) => row,
        Ok(None) => return not_logged_in(),
        Err(resp) => return resp,
    };

    let job_id = uuid::Uuid::new_v4().to_string();
    let dir = PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs")
        .join(&job_id);
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("create job dir: {e}"),
        );
    }
    let mut dir_guard = JobDirGuard { dir: dir.clone(), armed: true };

    let mut ipa_path: Option<PathBuf> = None;
    let mut confirm_cert_risk = false;
    let mut field_count = 0usize;
    // The reserved slot is held for the whole upload: bound both
    // idle time (per field/chunk below) and total upload time so
    // slow uploads cannot occupy the queue indefinitely.
    let upload_deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(20 * 60);
    loop {
        if tokio::time::Instant::now() >= upload_deadline {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return api_error(
                StatusCode::REQUEST_TIMEOUT,
                "upload_timeout",
                "上传超时，请重试",
            );
        }
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(120)
                .min(upload_deadline.saturating_duration_since(tokio::time::Instant::now())),
            multipart.next_field(),
        )
        .await;
        let field = match next {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return bad_request(format!("multipart error: {e}"));
            }
            Err(_) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return api_error(
                    StatusCode::REQUEST_TIMEOUT,
                    "upload_timeout",
                    "上传超时，请重试",
                );
            }
        };
        field_count += 1;
        if field_count > 16 {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return bad_request("multipart fields too many");
        }
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            // The unsigned IPA. Streamed to disk; IPAs can be hundreds of MB.
            "ipa" | "file" | "app" => {
                if ipa_path.is_some() {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return bad_request("duplicate ipa field");
                }
                let path = dir.join("input.ipa");
                let mut field = field;
                let mut file = match tokio::fs::File::create(&path).await {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            format!("create input file: {e}"),
                        )
                    }
                };
                use tokio::io::AsyncWriteExt;
                let mut written: usize = 0;
                loop {
                    if tokio::time::Instant::now() >= upload_deadline {
                        drop(file);
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return api_error(
                            StatusCode::REQUEST_TIMEOUT,
                            "upload_timeout",
                            "上传超时，请重试",
                        );
                    }
                    let chunk = match tokio::time::timeout(
                        std::time::Duration::from_secs(120).min(
                            upload_deadline
                                .saturating_duration_since(tokio::time::Instant::now()),
                        ),
                        field.chunk(),
                    )
                    .await
                    {
                        Ok(chunk) => chunk,
                        Err(_) => {
                            drop(file);
                            let _ = tokio::fs::remove_dir_all(&dir).await;
                            return api_error(
                                StatusCode::REQUEST_TIMEOUT,
                                "upload_timeout",
                                "上传超时，请重试",
                            );
                        }
                    };
                    match chunk {
                        Ok(Some(chunk)) => {
                            written += chunk.len();
                            if written > SIGN_UPLOAD_LIMIT {
                                drop(file);
                                let _ = tokio::fs::remove_dir_all(&dir).await;
                                return api_error(
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "payload_too_large",
                                    "IPA 太大，超过上传上限",
                                );
                            }
                            // Disk write is bounded by the same total
                            // upload deadline (a wedged disk must not
                            // hold the slot past it).
                            let write_result = tokio::time::timeout(
                                upload_deadline.saturating_duration_since(
                                    tokio::time::Instant::now(),
                                ),
                                file.write_all(&chunk),
                            )
                            .await;
                            match write_result {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    let _ = tokio::fs::remove_dir_all(&dir).await;
                                    return api_error(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "internal",
                                        format!("write input file: {e}"),
                                    );
                                }
                                Err(_) => {
                                    drop(file);
                                    let _ = tokio::fs::remove_dir_all(&dir).await;
                                    return api_error(
                                        StatusCode::REQUEST_TIMEOUT,
                                        "upload_timeout",
                                        "上传超时，请重试",
                                    );
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = tokio::fs::remove_dir_all(&dir).await;
                            return bad_request(format!("upload read error: {e}"));
                        }
                    }
                }
                ipa_path = Some(path);
            }
            // Profiles the client fetched via /refresh-profiles. Recorded for
            // reference; signing regenerates profiles server-side so the
            // embedded profile always matches the signing certificate.
            // Reference-only field: oversize or invalid profiles
            // are drained and ignored, never a reason to reject
            // the sign (clients may send far more than the 1MiB
            // archive cap; signing regenerates profiles anyway).
            // The 64MiB drain bound still caps abuse.
            "profiles" | "profile" => match read_field_capped(field, 64 * 1024 * 1024, upload_deadline).await {
                Ok(bytes) => {
                    if bytes.len() <= 1024 * 1024
                        && serde_json::from_slice::<Value>(&bytes).is_ok()
                    {
                        let _ = tokio::fs::write(dir.join("profiles.json"), &bytes).await;
                    } else {
                        warn!(
                            "API sign profiles field ignored ({} bytes, oversize or invalid JSON)",
                            bytes.len()
                        );
                    }
                }
                Err(e) => {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return bad_request(format!("profiles read error: {e}"));
                }
            },
            // Explicit confirmation that revoking an old certificate is
            // acceptable if the team is at its certificate limit.
            "confirmCertRisk" | "confirm_cert_risk" => {
                match read_field_capped(field, 64, upload_deadline).await {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        confirm_cert_risk = matches!(
                            text.trim().to_lowercase().as_str(),
                            "true" | "1" | "yes"
                        );
                    }
                    Err(e) => {
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return bad_request(format!("confirmCertRisk read error: {e}"));
                    }
                }
            }
            _ => {
                // Ignore unknown fields, drained with a cap.
                if read_field_capped(field, 1024 * 1024, upload_deadline).await.is_err() {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return bad_request("unknown multipart field too large");
                }
            }
        }
    }

    let Some(ipa_path) = ipa_path else {
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return bad_request("multipart field \"ipa\" (the unsigned IPA) is required");
    };
    match tokio::fs::metadata(&ipa_path).await {
        Ok(m) if m.len() > 0 => {}
        _ => {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return bad_request("uploaded IPA is empty");
        }
    }

    // Same package signed earlier today: de-duplicate BEFORE enqueue
    // (and before the cert check, which takes the portal lock), so a
    // concurrent/duplicate request never queues behind the first sign
    // only to hit portal_busy.
    if tokio::time::Instant::now() >= upload_deadline {
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return api_error(
            StatusCode::REQUEST_TIMEOUT,
            "upload_timeout",
            "上传超时，请重试",
        );
    }
    let cache_key = tokio::time::timeout(
        upload_deadline.saturating_duration_since(tokio::time::Instant::now()),
        ipa_cache_key(&account_row.apple_id, account_row.team_id.as_deref(), udid.as_deref(), &ipa_path),
    )
    .await
    .ok()
    .flatten();
    // No stored team = no stable cache identity (see
    // sign_ipa_guarded); the key still dedupes in-flight below.
    if account_row.team_id.is_some() {
        if let Some(key) = &cache_key {
            if let Some(bundle_id) = sign_cache_hit(&state, key, &dir).await {
            // Cache hits copy a full package per request and the
            // job dir is retained 24h: they count against the
            // hourly quota or the disk fills with copies.
            if let Err(resp) = record_sign_rate(udid.as_deref(), "upload") {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return resp;
            }
            if !sign_admission_still_valid(&state, udid.as_deref()).await {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return device_deleted_response();
            }
            {
                let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
                jobs.insert(
                    job_id.clone(),
                    SignJob {
                        status: "done",
                        error: None,
                        bundle_id: Some(bundle_id),
                        created_at: chrono::Utc::now().timestamp(),
                        dir: dir.clone(),
                        kind: "upload",
                        udid: udid.clone(),
                        confirm_cert_risk,
                        cancel_requested: false,
                        cache_key: cache_key.clone(),
                        // Terminal at birth: reservation released
                        // when the admission guard drops; the
                        // estimate only feeds terminal-cap eviction.
                        disk_reserved_bytes: reserve_bytes,
                        reservation_released: true,
                    },
                );
            }
            // Post-insert recheck (REV-06): a deletion completing
            // during the cache copy/insert must revoke this
            // terminal-at-birth job instead of handing back a
            // signed package for a gone device.
            if !sign_admission_still_valid(&state, udid.as_deref()).await {
                revoke_admitted_sign_job(&job_id, &dir).await;
                return device_deleted_response();
            }
            if !persist_sign_job(&job_id).await {
                sign_jobs()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&job_id);
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "签名任务落库失败，请重试",
                );
            }
            // And again after persist: deletion may have completed
            // (claim released, token revoked) while the row was
            // being written; purge may already have run past us.
            if !sign_admission_still_valid(&state, udid.as_deref()).await {
                revoke_admitted_sign_job(&job_id, &dir).await;
                return device_deleted_response();
            }
            enforce_terminal_job_cap(Some(&job_id)).await;
            dir_guard.armed = false;
            return (
                StatusCode::ACCEPTED,
                Json(json!({ "jobId": job_id, "status": "done", "cached": true })),
            )
                .into_response();
            }
        }
    }

    // Register in-flight BEFORE the cert check: a duplicate of a
    // sign already running is a follower and skips the check (it
    // dedupes onto the leader's result in sign_ipa).
    let inflight = register_sign_inflight(
        cache_key.clone().unwrap_or_else(|| format!("job:{job_id}")),
        confirm_cert_risk,
    );

    // Without explicit confirmation signing never revokes a certificate.
    // When the team is already at its limit and this server has no
    // certificate of its own to reuse, say so now (400) instead of
    // failing the async job later.
    if !confirm_cert_risk && inflight.leader {
        match cert_full_without_own_cert(&state).await {
            Ok(true) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "cert_risk_not_confirmed",
                    "证书已满，签名需要吊销一张旧证书；确认后带 confirmCertRisk=true 重新提交",
                );
            }
            Ok(false) => {}
            // Queue wait timed out: 503 now, do not queue a second
            // time inside the sign job.
            Err(resp) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return resp;
            }
        }
    }

    if inflight.leader {
        if let Err(resp) = record_sign_rate(udid.as_deref(), "upload") {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return resp;
        }
    }
    if !sign_admission_still_valid(&state, udid.as_deref()).await {
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return device_deleted_response();
    }
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.insert(
            job_id.clone(),
            SignJob {
                status: "queued",
                error: None,
                bundle_id: None,
                created_at: chrono::Utc::now().timestamp(),
                dir: dir.clone(),
                kind: "upload",
                udid,
                confirm_cert_risk,
                cancel_requested: false,
                cache_key: cache_key.clone(),
                disk_reserved_bytes: reserve_bytes,
                reservation_released: false,
            },
        );
    }
    if !sign_admission_still_valid(&state, get_job(&job_id).and_then(|j| j.udid).as_deref()).await {
        sign_jobs()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return device_deleted_response();
    }
    if !persist_sign_job(&job_id).await {
        // No 202 for a job a restart would lose; dropping the
        // inflight guard notifies followers as a leader failure.
        sign_jobs()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "签名任务落库失败，请重试",
        );
    }
    if !sign_admission_still_valid(
        &state,
        get_job(&job_id).and_then(|j| j.udid).as_deref(),
    )
    .await
    {
        revoke_admitted_sign_job(&job_id, &dir).await;
        return device_deleted_response();
    }
    // Reservation now belongs to the queued job; it releases at
    // the job's terminal transition, not when this handler returns.
    slot.disarm_disk();
    dir_guard.armed = false;
    info!("API sign job {} queued", auth::mask_tail(&job_id));
    tokio::spawn(run_sign_job(
        state,
        job_id.clone(),
        ipa_path,
        dir,
        Some(inflight),
        cache_key,
    ));

    (
        StatusCode::ACCEPTED,
        Json(json!({ "jobId": job_id, "status": "queued" })),
    )
        .into_response()
}

/// Atomically apply a worker transition unless cancellation was
/// requested (or the job was purged): check-then-set in separate
/// lock acquisitions let a cancel landing in between be
/// overwritten by running/done. On cancel the job is settled as
/// cancelled here; returns whether the transition applied.
fn transition_job_unless_cancelled(
    job_id: &str,
    update: impl FnOnce(&mut SignJob),
) -> bool {
    let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
    match jobs.get_mut(job_id) {
        // Already terminal: never resurrect or flip it.
        Some(job) if is_terminal_status(job.status) => false,
        Some(job) if !job.cancel_requested => {
            update(job);
            true
        }
        Some(job) => {
            job.status = "cancelled";
            false
        }
        None => false,
    }
}

async fn run_sign_job(
    state: AppState,
    job_id: String,
    ipa_path: PathBuf,
    dir: PathBuf,
    mut inflight: Option<SignInflightGuard>,
    cache_key: Option<String>,
) {
    if !transition_job_unless_cancelled(&job_id, |j| j.status = "running") {
        // Cancelled while queued (or purged): never resurrect to
        // running, never sign.
        if !persist_sign_job(&job_id).await {
            warn!(
                "API sign job {} cancelled-state persist failed; background retry scheduled if terminal",
                auth::mask_tail(&job_id)
            );
        }
        release_job_reservation(&job_id);
        if let Some(guard) = inflight.as_mut() {
            guard.finish(&Err("sign_cancelled".to_string()));
        }
        let _ = tokio::fs::remove_dir_all(&dir).await;
        enforce_terminal_job_cap(Some(&job_id)).await;
        return;
    }
    if !persist_sign_job(&job_id).await {
        warn!(
            "API sign job {} running-state persist failed; job continues in memory",
            auth::mask_tail(&job_id)
        );
    }
    let job = get_job(&job_id);
    let confirm_cert_risk = job.as_ref().map(|j| j.confirm_cert_risk).unwrap_or(false);
    let rate = job.as_ref().map(|j| {
        (
            j.udid.clone(),
            if j.kind == "sidebridge" {
                "sidebridge"
            } else {
                "upload"
            },
        )
    });
    // Self-resign always really signs; only plain uploads may reuse a
    // cached signed package.
    let job_udid = job.as_ref().and_then(|j| j.udid.clone());
    let use_cache = job.map(|j| j.kind != "sidebridge").unwrap_or(true);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(20 * 60),
        sign_ipa_guarded(
            &state,
            &ipa_path,
            &dir,
            confirm_cert_risk,
            use_cache,
            inflight.as_mut(),
            Some(&job_id),
            cache_key,
            rate,
            job_udid.as_deref(),
        ),
    )
    .await
    .unwrap_or_else(|_| Err("签名超时（20 分钟），请重试".to_string()));
    if let Some(guard) = inflight.as_mut() {
        guard.finish(&result);
    }
    match result {
        Ok(bundle_id) => {
            // Atomic done-vs-cancel: a cancel landing after the
            // sign finished must still win over done/downloadable.
            let applied = transition_job_unless_cancelled(&job_id, |j| {
                j.status = "done";
                j.bundle_id = Some(bundle_id.clone());
            });
            if !persist_sign_job(&job_id).await {
                warn!(
                    "API sign job {} done-state persist failed; background retry scheduled",
                    auth::mask_tail(&job_id)
                );
            }
            release_job_reservation(&job_id);
            if !applied {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                enforce_terminal_job_cap(Some(&job_id)).await;
                return;
            }
            info!(
                "API sign job {} done: {bundle_id}",
                auth::mask_tail(&job_id)
            );
            record_sb_resign(&state, &job_id, &bundle_id).await;
            enforce_terminal_job_cap(Some(&job_id)).await;
        }
        Err(message) if message == "sign_cancelled" => {
            set_job_persist(&job_id, |j| j.status = "cancelled").await;
            release_job_reservation(&job_id);
            let _ = tokio::fs::remove_dir_all(&dir).await;
            enforce_terminal_job_cap(Some(&job_id)).await;
        }
        Err(message) => {
            warn!("API sign job {} failed: {}", auth::mask_tail(&job_id), auth::redact_sensitive(&message));
            let (_, code) = map_portal_error(&message);
            let message = auth::redact_sensitive(&message);
            let applied = transition_job_unless_cancelled(&job_id, |j| {
                j.status = "failed";
                j.error = Some(json!({ "code": code, "message": message }));
            });
            if !persist_sign_job(&job_id).await {
                warn!(
                    "API sign job {} failed-state persist failed; background retry scheduled",
                    auth::mask_tail(&job_id)
                );
            }
            release_job_reservation(&job_id);
            if !applied {
                let _ = tokio::fs::remove_dir_all(&dir).await;
            }
            enforce_terminal_job_cap(Some(&job_id)).await;
        }
    }
}

/// Free (personal) teams may hold at most 2 active development
/// certificates; a third signing identity forces a revocation.
pub(crate) const FREE_TEAM_CERT_LIMIT: usize = 2;

/// True when a free team is at its certificate limit (2) and this
/// server holds no certificate of its own (machine name "jas") to
/// reuse, so signing would have to revoke someone else's. Any doubt
/// (paid team, portal error) returns Ok(false): the signing itself
/// still refuses to revoke without confirmation, this is only the
/// early 400. A queue-wait timeout is Err(503) so the caller answers
/// immediately instead of queueing again in the sign job.
async fn cert_full_without_own_cert(state: &AppState) -> Result<bool, Response> {
    // Fresh snapshot below the free limit settles it without
    // touching Apple or the portal lock.
    let account_id = match first_account(state).await {
        Ok(Some((row, _))) => Some(row.id),
        _ => None,
    };
    if let Some(cached) = account_id
        .as_deref()
        .and_then(crate::server::onboard::cert_status_cached_for)
    {
        if let Some(count) = cached.get("certCount").and_then(|v| v.as_u64()) {
            if (count as usize) < FREE_TEAM_CERT_LIMIT {
                return Ok(false);
            }
        }
    }
    let _portal_guard = acquire_portal_lock()
        .await
        .map_err(|_| auth::portal_busy_response())?;
    let Ok(Some((row, encrypted_spd))) = first_account(state).await else {
        return Ok(false);
    };
    let Ok(mut session) = dev_session(state, &row, &encrypted_spd).await else {
        return Ok(false);
    };
    let Ok(team) = fetch_team(&mut session, &row).await else {
        return Ok(false);
    };
    // Any doubt returns false (see above): only a team positively
    // identified as free can produce the early 400. A missing type
    // must not be treated as free.
    match team.r#type.as_deref() {
        Some(team_type) if team_type.to_lowercase().contains("free") => {}
        _ => return Ok(false),
    }
    Ok(match auth::with_portal_timeout("列出证书", auth::PORTAL_EXTERNAL_TIMEOUT, session.list_ios_certs(&team)).await {
        Ok(certs) => {
            certs.len() >= FREE_TEAM_CERT_LIMIT
                && !certs
                    .iter()
                    .any(|c| c.machine_name.as_deref() == Some("jas"))
        }
        Err(_) => false,
    })
}

/// 签名缓存只在同一天（北京时间）内复用：跨天必须重签，
/// 否则 profile 到期不往后推、等于没续期。
fn same_cst_day(a: i64, b: i64) -> bool {
    let day = |t: i64| (t + 8 * 3600).div_euclid(86400);
    day(a) == day(b)
}

/// A sign-cache key is only ever a sha256 hex digest minted by
/// ipa_cache_key. Anything else (e.g. a tampered cache_key column
/// restored from the DB, "../../...") must never be joined onto
/// the cache directory: the commit-failure path recursively
/// deletes that directory.
pub(crate) fn valid_sign_cache_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// sha256 of account + team + target UDID + IPA bytes. The UDID is
/// part of the key: a package signed for one device must never be
/// served from cache to another (its profile may not cover that
/// device, and cross-device reuse leaks signing state).
pub(crate) async fn ipa_cache_key(
    apple_id: &str,
    team_id: Option<&str>,
    target_udid: Option<&str>,
    ipa_path: &PathBuf,
) -> Option<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(ipa_path).await.ok()?;
    let mut hasher = Sha256::new();
    hasher.update(apple_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(team_id.unwrap_or("").as_bytes());
    hasher.update([0u8]);
    hasher.update(target_udid.unwrap_or("").trim().to_uppercase().as_bytes());
    hasher.update([0u8]);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let read = file.read(&mut buf).await.ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Copy a still-fresh cached signed package into the job directory.
/// Cache invalidation: same-CST-day only (cross-day must re-sign
/// so the profile expiry moves), dropped when a device registers on the team and after any
/// certificate revocation, keyed by IPA hash so a changed package
/// never hits. SideBridge self-resign never reads this cache (see
/// sign_ipa): renewing must produce a newly signed package.
/// Write via a temp file + rename so readers never see a partial file.
async fn write_atomic(path: &PathBuf, bytes: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let write_result = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(bytes).await?;
        // fsync before rename: a crash must not leave a renamed but
        // empty/torn signed_at.txt or bundle_id.txt behind.
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&tmp, path).await?;
        // fsync the parent directory so the rename itself is durable.
        if let Some(parent) = path.parent() {
            if let Ok(dir) = tokio::fs::File::open(parent).await {
                let _ = dir.sync_all().await;
            }
        }
        Ok::<(), std::io::Error>(())
    }
    .await;
    if write_result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    write_result
}

/// Metadata-only cache probe (no package copy): used under the
/// portal lock so the lock is never held across a full-package
/// copy. Returns the bundle id when a same-day entry exists.
async fn sign_cache_peek(state: &AppState, key: &str) -> Option<String> {
    if !valid_sign_cache_key(key) {
        return None;
    }
    let cache_dir = sign_cache_dir(state).join(key);
    let signed_at: i64 = tokio::fs::read_to_string(cache_dir.join("signed_at.txt"))
        .await
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if !same_cst_day(signed_at, auth::now()) {
        return None;
    }
    if tokio::fs::metadata(cache_dir.join("signed.ipa"))
        .await
        .map(|m| m.len() == 0)
        .unwrap_or(true)
    {
        return None;
    }
    let bundle_id = tokio::fs::read_to_string(cache_dir.join("bundle_id.txt"))
        .await
        .ok()?;
    if bundle_id.trim().is_empty() {
        return None;
    }
    Some(bundle_id.trim().to_string())
}

async fn sign_cache_hit(state: &AppState, key: &str, dir: &PathBuf) -> Option<String> {
    if !valid_sign_cache_key(key) {
        return None;
    }
    let generation = sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst);
    let cache_dir = sign_cache_dir(state).join(key);
    let signed_at: i64 = tokio::fs::read_to_string(cache_dir.join("signed_at.txt"))
        .await
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if !same_cst_day(signed_at, auth::now()) {
        return None;
    }
    let bundle_id = tokio::fs::read_to_string(cache_dir.join("bundle_id.txt"))
        .await
        .ok()?;
    if bundle_id.trim().is_empty() {
        return None;
    }
    // Stream-copy via temp + rename; never whole package in
    // memory, and bounded so a wedged disk cannot hold the caller
    // (or, on the pre-lock path, the admission slot) forever.
    let tmp = dir.join(format!("signed.ipa.tmp-{}", uuid::Uuid::new_v4()));
    tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::fs::copy(cache_dir.join("signed.ipa"), &tmp),
    )
    .await
    .ok()?
    .ok()?;
    // A revocation clearing the cache mid-copy invalidates the hit.
    if sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst) != generation {
        let _ = tokio::fs::remove_file(&tmp).await;
        return None;
    }
    tokio::fs::rename(&tmp, dir.join("signed.ipa")).await.ok()?;
    // Re-check after the rename as well: a clear landing between
    // the check above and the rename must not leave a stale
    // (possibly revoked-cert) package as this job's result.
    if sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst) != generation {
        let _ = tokio::fs::remove_file(dir.join("signed.ipa")).await;
        return None;
    }
    info!("API sign cache hit {}", auth::mask_tail(key));
    Some(bundle_id.trim().to_string())
}

/// Sign an uploaded IPA with the stored account and write `signed.ipa`
/// into the job directory. Returns the signed bundle identifier.
/// Revoking an old certificate at the team limit only happens when
/// `confirm_cert_risk` is true; otherwise signing fails instead.
/// `use_cache` is false for SideBridge self-resign (and the wizard's
/// first SideBridge sign): renewal must really re-sign, never hand
/// back a cached package whose certificate may have been revoked.
/// A confirmed-risk sign may have revoked a certificate, so stale
/// cached profiles/packages are dropped before the fresh result is
/// cached.
pub(crate) async fn sign_ipa_guarded(
    state: &AppState,
    ipa_path: &PathBuf,
    dir: &PathBuf,
    confirm_cert_risk: bool,
    use_cache: bool,
    mut inflight: Option<&mut SignInflightGuard>,
    job_id: Option<&str>,
    precomputed_cache_key: Option<String>,
    rate: Option<(Option<String>, &'static str)>,
    target_udid: Option<&str>,
) -> Result<String, String> {
    let cancelled = || job_id.map(sign_job_cancel_requested).unwrap_or(false);
    if cancelled() {
        return Err("sign_cancelled".to_string());
    }
    // Zip total-byte budget before isideload extracts the
    // package (stored/re-signed IPAs may never have passed
    // read_ipa_info). Central-directory scan on a blocking
    // thread, fail fast before account/portal work.
    {
        let path = ipa_path.clone();
        tokio::task::spawn_blocking(move || {
            sideload::validate_ipa_zip_budget_file(&path)
        })
        .await
        .map_err(|e| format!("zip budget task panicked: {e}"))?
        .map_err(|e| format!("ipa_zip_budget: {e}"))?;
    }
    // Cache generation at sign start: a clear (revocation / device
    // registration) landing while this sign runs means the result
    // must not be committed into the fresh cache afterwards.
    let mut cache_generation_at_sign =
        sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst);
    let (mut row, mut encrypted_spd) = first_account(state)
        .await
        .map_err(|_| "failed to load account".to_string())?
        .ok_or_else(|| "not_logged_in: no Apple ID account stored".to_string())?;

    // The precomputed key was minted under the account/team seen
    // at admission; the executing account may differ (primary
    // switched while queued), and the key carries no identity to
    // check against. Recompute under the executing row instead of
    // serving/committing another account's cached package. With
    // no stored team there is no stable team identity to key on,
    // so caching is skipped rather than keyed on an empty team.
    let _ = precomputed_cache_key;
    let cache_key = match row.team_id.as_deref() {
        Some(_) => {
            ipa_cache_key(&row.apple_id, row.team_id.as_deref(), target_udid, ipa_path).await
        }
        None => None,
    };
    if use_cache {
        if let Some(key) = &cache_key {
            if let Some(bundle_id) = sign_cache_hit(state, key, dir).await {
                // A follower admitted without recording quota
                // (only the leader recorded) must record it for
                // this cache copy, same as the Done path below.
                let is_follower = inflight
                    .as_deref()
                    .map(|g| !g.leader)
                    .unwrap_or(false);
                if is_follower {
                    if let Some((udid, kind)) = &rate {
                        if record_sign_rate(udid.as_deref(), kind).is_err() {
                            let _ =
                                tokio::fs::remove_file(dir.join("signed.ipa")).await;
                            return Err(
                                "rate_limited: 签名太频繁，稍后再试".to_string()
                            );
                        }
                    }
                }
                return Ok(bundle_id);
            }
        }
    }

    // Follower of an in-flight duplicate: wait for the leader.
    // Done(fresh) satisfies everyone (take the just-signed cached
    // package, self-resign included); Done(cache-hit) satisfies
    // only cache users; Failed/cancelled/timeout promotes exactly
    // one follower to leader instead of failing them all.
    loop {
        let is_follower = inflight
            .as_deref()
            .map(|g| !g.leader)
            .unwrap_or(false);
        if !is_follower {
            break;
        }
        let outcome = {
            let guard = inflight.as_deref_mut().unwrap();
            guard.wait_leader(cancelled).await?
        };
        match outcome {
            InflightState::Done { fresh } => {
                // SB-SRV-10: the follower wait can be long; do not
                // serve the leader's package (signed under the
                // snapshot account) if the primary changed since.
                let (fresh_row, fresh_spd) = reload_primary_unchanged(state, &row).await?;
                row = fresh_row;
                encrypted_spd = fresh_spd;
                if use_cache || fresh {
                    if let Some(key) = &cache_key {
                        if let Some(bundle_id) =
                            sign_cache_hit(state, key, dir).await
                        {
                            // A follower copy is a full package
                            // retained like a cache hit: it counts
                            // against the hourly quota too, or
                            // concurrent duplicates bypass it.
                            if let Some((udid, kind)) = &rate {
                                if record_sign_rate(udid.as_deref(), kind).is_err() {
                                    let _ = tokio::fs::remove_file(
                                        dir.join("signed.ipa"),
                                    )
                                    .await;
                                    return Err(
                                        "rate_limited: 签名太频繁，稍后再试"
                                            .to_string(),
                                    );
                                }
                            }
                            return Ok(bundle_id);
                        }
                    }
                }
                // Not satisfied (self-resign vs cache-hit leader, or
                // the fresh package could not be copied): take over
                // as leader, or wait on whoever did.
                let guard = inflight.as_deref_mut().unwrap();
                if guard.try_promote() {
                    // A promoted follower really signs: it must
                    // record the hourly quota the leader recorded.
                    if let Some((udid, kind)) = &rate {
                        if record_sign_rate(udid.as_deref(), kind).is_err() {
                            return Err(
                                "rate_limited: 签名太频繁，稍后再试".to_string()
                            );
                        }
                    }
                    break;
                }
            }
            InflightState::Failed(msg) => {
                if auth::is_portal_external_timeout(&msg) {
                    // Leader timed out mid-sign (SB-SRV-03): Apple
                    // may already have revoked/created a
                    // certificate. A follower must not blindly
                    // re-sign the same package; surface the timeout
                    // for a human/state check instead.
                    return Err(msg);
                }
                if cancelled() {
                    return Err("sign_cancelled".to_string());
                }
                let guard = inflight.as_deref_mut().unwrap();
                if guard.try_promote() {
                    if let Some((udid, kind)) = &rate {
                        if record_sign_rate(udid.as_deref(), kind).is_err() {
                            return Err(
                                "rate_limited: 签名太频繁，稍后再试".to_string()
                            );
                        }
                    }
                    break;
                }
            }
            InflightState::Running => unreachable!(),
        }
    }
    if cancelled() {
        return Err("sign_cancelled".to_string());
    }
    let mut portal_guard = Some(
        acquire_portal_lock()
            .await
            .map_err(|e| e.to_string())?,
    );
    if cancelled() {
        return Err("sign_cancelled".to_string());
    }
    // SB-SRV-10: snapshot predates the follower + portal queue
    // waits. Recheck under the lock before cache probe / Apple
    // work so a switched/deleted primary (or changed team) is
    // never signed under, and the cert-risk confirmation taken
    // at admission cannot land on a different account.
    {
        let (fresh_row, fresh_spd) = reload_primary_unchanged(state, &row).await?;
        row = fresh_row;
        encrypted_spd = fresh_spd;
    }
    if use_cache {
        if let Some(key) = &cache_key {
            // Under the portal lock only probe cache metadata; the
            // full-package copy happens after dropping the lock so
            // local disk work never blocks other portal users. If
            // the copy then fails, re-acquire and really sign.
            if sign_cache_peek(state, key).await.is_some() {
                drop(portal_guard.take());
                if let Some(bundle_id) = sign_cache_hit(state, key, dir).await {
                    return Ok(bundle_id);
                }
                if cancelled() {
                    return Err("sign_cancelled".to_string());
                }
                portal_guard = Some(
                    acquire_portal_lock()
                        .await
                        .map_err(|e| e.to_string())?,
                );
                if cancelled() {
                    return Err("sign_cancelled".to_string());
                }
                // SB-SRV-10: second queue wait, same recheck.
                let (fresh_row, fresh_spd) =
                    reload_primary_unchanged(state, &row).await?;
                row = fresh_row;
                encrypted_spd = fresh_spd;
            }
        }
    }

    let anisette_url = state.anisette_url.read().await.clone();
    let mut dev_session = sideload::get_dev_session(
        &state.db,
        &row.apple_id,
        &encrypted_spd,
        &state.crypto,
        &anisette_url,
    )
    .await
    .map_err(|e| format!("developer session: {e}"))?;

    let teams = auth::with_portal_timeout("获取开发者团队", auth::PORTAL_EXTERNAL_TIMEOUT, dev_session.list_teams())
        .await
        .map_err(|e| format!("list teams: {e}"))?;
    if row.team_id.is_some()
        && !teams.iter().any(|t| Some(&t.team_id) == row.team_id.as_ref())
    {
        return Err(
            "team_not_found: 账号保存的团队已不在该 Apple ID 下，请重新登录选择团队"
                .to_string(),
        );
    }
    let team = pick_team_checked(teams, row.team_id.as_deref());
    let actual_team_id = team.as_ref().map(|t| t.team_id.clone());

    let db_storage = DbStorage::load(
        state.db.clone(),
        &sideload::account_storage_prefix(&row.apple_id),
        &state.crypto,
    )
    .await
    .map_err(|e| format!("storage load: {e}"))?;

    let mut sideloader: Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox> =
        SideloaderBuilder::new(dev_session, row.apple_id.clone())
            .team_selection(TeamSelection::First)
            .max_certs_behavior(if confirm_cert_risk {
                MaxCertsBehavior::Revoke
            } else {
                MaxCertsBehavior::Error
            })
            .storage(Box::new(db_storage))
            .machine_name("jas".to_string())
            // Extensions reuse the main App ID/profile
            // (AltStore useMainProfile style).
            .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
                ExtensionsBehavior::ReuseMain,
            ))
            .build();

    let embedded_pairing = match target_udid {
        Some(udid) => {
            sideload::pairing_bytes_for_udid(&state.db, &state.crypto, udid).await
        }
        None => None,
    };
    // NOTE: no device registration here (the request carries no UDID);
    // the profile covers devices already registered on the team.
    // SB-SRV-03: sign_app chains Apple calls (possibly certificate
    // revocation/creation) with local signing; bound the composite
    // segment explicitly instead of relying only on the caller's
    // 20-minute job timeout. On expiry the marker error stops
    // follower promotion/auto-retry (remote state unknown).
    let (signed_app_path, _special) = auth::with_portal_timeout(
        "签名（Apple 门户操作）",
        auth::PORTAL_EXTERNAL_TIMEOUT_LONG,
        sideloader.sign_app(
            ipa_path.clone(),
            team,
            None::<fn(f32) -> std::future::Ready<()>>,
            // Embedded pairing (AltStore-style) when the target
            // device is registered; cache key already includes
            // the target UDID, so packages never cross devices.
            embedded_pairing.as_deref(),
            target_udid,
        ),
    )
    .await
    .map_err(|e| format!("sign_app: {e}"))?;

    // SB-SRV-20: own the extracted tree before zipping; delete it
    // on every exit below via the guard. Isolate BEFORE releasing
    // the portal lock: extraction uses a deterministic same-name
    // dir, so rename must be atomic with sign_app under the lock
    // or a concurrent same-name sign can extract over / rename
    // away this job's tree in the gap.
    let (signed_app_path, extracted_root) =
        sideload::isolate_extracted_app(&signed_app_path);
    // Apple work is done: release the portal lock before all
    // local work (zip, info read, cache clear/commit copy) so it
    // never blocks other portal users behind disk I/O.
    drop(portal_guard.take());
    struct ExtractedGuard(Option<PathBuf>);
    impl Drop for ExtractedGuard {
        fn drop(&mut self) {
            if let Some(root) = self.0.take() {
                let _ = std::fs::remove_dir_all(root);
            }
        }
    }
    let _extracted_guard = ExtractedGuard(extracted_root);
    if cancelled() {
        return Err("sign_cancelled".to_string());
    }
    // Zip straight to the job file; no whole-package Vec.
    let signed_ipa_path = dir.join("signed.ipa");
    tokio::task::spawn_blocking({
        let out = signed_ipa_path.clone();
        move || sideload::create_ipa_file(&signed_app_path, &out)
    })
    .await
    .map_err(|e| format!("zip task panicked: {e}"))?
    .map_err(|e| format!("create signed IPA: {e}"))?;

    let bundle_id = {
        let path = signed_ipa_path.clone();
        tokio::task::spawn_blocking(move || {
            sideload::read_ipa_info_file(&path)
                .map(|info| info.bundle_id)
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    };
    if bundle_id.trim().is_empty() {
        return Err("signed IPA has no bundle identifier".to_string());
    }
    if let Some(guard) = inflight.as_deref_mut() {
        guard.fresh_signed = true;
    }

    if confirm_cert_risk {
        // This sign was allowed to revoke at the certificate limit;
        // whether it did is not reported back, so assume it may have
        // and drop everything cached under the old certificate set.
        clear_portal_caches(state);
        // Our own clear is expected; re-baseline so the commit
        // below is not aborted by it.
        cache_generation_at_sign =
            sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst);
    }
    // Commit only under the team that actually signed; the key
    // was minted from the stored preference, so any mismatch
    // (should not happen after the checked pick) skips caching
    // instead of poisoning another team's entry.
    let cache_key = cache_key.filter(|_| {
        row.team_id.is_some() && row.team_id == actual_team_id
    });
    if let Some(key) = &cache_key {
        // Pre-commit waterline recheck (P1-B2): the cache copy is
        // extra retained bytes beyond the job's reservation, so it
        // only lands when free space still covers the waterline,
        // every live reservation, and this package. Skipping the
        // cache never fails the sign itself.
        let signed_len = tokio::fs::metadata(&signed_ipa_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let ipa_dir = PathBuf::from(&state.config.storage.ipa_dir);
        let free = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::task::spawn_blocking(move || free_disk_bytes(&ipa_dir)),
        )
        .await
        .ok()
        .and_then(|joined| joined.ok())
        .flatten();
        // This job's own reservation is already partly consumed
        // (input + signed are on disk and reflected in `free`);
        // other jobs' reservations are future writes and count.
        let own_reserved = job_id
            .and_then(get_job)
            .filter(|job| !job.reservation_released)
            .map(|job| job.disk_reserved_bytes)
            .unwrap_or(0);
        let others_reserved = disk_reserved_total().saturating_sub(own_reserved);
        let commit_allowed = signed_len > 0
            && signed_len <= SIGN_CACHE_CAP_BYTES
            && sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst)
                == cache_generation_at_sign
            && free
                .map(|free| disk_admission_ok(free, others_reserved, signed_len))
                .unwrap_or(false);
        if !commit_allowed {
            warn!(
                "API sign cache commit skipped: signed_len={signed_len} free={free:?} reserved={}",
                disk_reserved_total()
            );
        }
        let cache_dir = sign_cache_dir(state).join(key);
        if commit_allowed {
        // Commit protocol: signed_at.txt is written last and only
        // when the package copy AND bundle id both landed. Any
        // failure removes the whole cache entry so a stale package
        // can never be served as today's fresh sign.
        let commit_generation =
            sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst);
        let committed: Result<(), std::io::Error> = async {
            tokio::fs::create_dir_all(&cache_dir).await?;
            // Invalidate any previous commit before replacing files.
            let _ = tokio::fs::remove_file(cache_dir.join("signed_at.txt")).await;
            let tmp_cache =
                cache_dir.join(format!("signed.ipa.tmp-{}", uuid::Uuid::new_v4()));
            let copy_result = match tokio::time::timeout(
                std::time::Duration::from_secs(120),
                tokio::fs::copy(&signed_ipa_path, &tmp_cache),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "sign cache copy timed out",
                )),
            };
            if let Err(e) = copy_result {
                let _ = tokio::fs::remove_file(&tmp_cache).await;
                return Err(e);
            }
            if let Err(e) =
                tokio::fs::rename(&tmp_cache, cache_dir.join("signed.ipa")).await
            {
                let _ = tokio::fs::remove_file(&tmp_cache).await;
                return Err(e);
            }
            write_atomic(&cache_dir.join("bundle_id.txt"), bundle_id.as_bytes()).await?;
            // A cache clear (revocation) landing mid-commit aborts
            // it: signed_at.txt is the commit marker and must not
            // be written for a package from before the clear.
            if sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst)
                != commit_generation
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "sign cache cleared during commit",
                ));
            }
            write_atomic(
                &cache_dir.join("signed_at.txt"),
                auth::now().to_string().as_bytes(),
            )
            .await?;
            if sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst)
                != commit_generation
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "sign cache cleared during commit",
                ));
            }
            Ok(())
        }
        .await;
        match committed {
            Ok(()) => {
                // Directory scan off the async worker.
                let state = state.clone();
                tokio::task::spawn_blocking(move || enforce_sign_cache_cap(&state));
            }
            Err(e) => {
                warn!("API sign cache commit failed, dropping entry: {e}");
                // Only drop the entry if no clear intervened: after
                // a clear this path may hold a fresh entry committed
                // by another sign, which is not ours to delete.
                if sign_cache_generation().load(std::sync::atomic::Ordering::SeqCst)
                    == commit_generation
                {
                    let _ = tokio::fs::remove_dir_all(&cache_dir).await;
                }
            }
        }
        }
    }

    Ok(bundle_id)
}

fn get_job(job_id: &str) -> Option<SignJob> {
    // Throttled: status polling must not scan/remove dirs per call.
    static LAST_CLEANUP: std::sync::atomic::AtomicI64 =
        std::sync::atomic::AtomicI64::new(0);
    let now = auth::now();
    let last = LAST_CLEANUP.load(std::sync::atomic::Ordering::SeqCst);
    if now - last >= 60
        && LAST_CLEANUP
            .compare_exchange(
                last,
                now,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
    {
        tokio::spawn(cleanup_expired_jobs());
    }
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(job_id)
        .cloned()
}

/// Job visibility for status/download/cancel. A device-token
/// caller sees its own UDID's jobs; management jobs (udid None,
/// created via the management channel / restored without a UDID)
/// are visible to any authenticated caller holding the unguessable
/// job id — previously the `udid.is_some()` filter made them
/// permanently unqueryable and undownloadable. Another device's
/// job stays invisible (404, not 403).
fn job_visible_to(job_udid: Option<&str>, caller_udid: Option<&str>) -> bool {
    match job_udid {
        // REV-17: legacy/restored management jobs (no UDID) are
        // visible only to management callers, never to an
        // arbitrary device token that guesses the UUID.
        None => caller_udid.is_none(),
        Some(owner) => caller_udid == Some(owner),
    }
}

async fn sign_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    match get_job(&job_id)
        .filter(|job| job_visible_to(job.udid.as_deref(), udid.as_deref()))
    {
        Some(job) => Json(json!({
            "jobId": job_id,
            "status": job.status,
            "error": sanitize_job_error(job.error),
            "bundleId": job.bundle_id,
            "createdAt": job.created_at,
        }))
        .into_response(),
        None => api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            JOB_NOT_FOUND_MSG,
        ),
    }
}

async fn sign_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Some(job) = get_job(&job_id)
        .filter(|job| job_visible_to(job.udid.as_deref(), udid.as_deref()))
    else {
        return api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            JOB_NOT_FOUND_MSG,
        );
    };
    if job.status != "done" {
        return api_error(
            StatusCode::CONFLICT,
            "job_not_ready",
            format!("sign job is {}", job.status),
        );
    }
    stream_file_response(job.dir.join("signed.ipa"), "signed.ipa").await
        .unwrap_or_else(|resp| resp)
}

/// Cancel a sign job. Device-token callers can cancel their own
/// UDID's jobs and management (udid-less) jobs, never another
/// device's.
/// Queued jobs cancel immediately; running jobs are flagged and the
/// worker stops at the next checkpoint (status becomes cancelled).
async fn sign_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let mut queued_dir_to_remove = None;
    let mut cancel_applied = false;
    let response = {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        match jobs
            .get_mut(&job_id)
            .filter(|job| job_visible_to(job.udid.as_deref(), udid.as_deref()))
        {
            None => api_error(
                StatusCode::NOT_FOUND,
                "job_not_found",
                JOB_NOT_FOUND_MSG,
            ),
            Some(job) => match job.status {
                "queued" => {
                    cancel_applied = true;
                    job.cancel_requested = true;
                    job.status = "cancelled";
                    queued_dir_to_remove = Some(job.dir.clone());
                    Json(json!({
                        "jobId": job_id,
                        "status": "cancelled",
                        "cancelRequested": true,
                    }))
                    .into_response()
                }
                "running" => {
                    cancel_applied = true;
                    job.cancel_requested = true;
                    Json(json!({
                        "jobId": job_id,
                        "status": "running",
                        "cancelRequested": true,
                    }))
                    .into_response()
                }
                "cancelled" => {
                    // SB-HIST-03: a retried cancel (e.g. after a
                    // persist failure) must re-attempt directory
                    // deletion; deletion still happens only after
                    // the persist below succeeds.
                    cancel_applied = true;
                    queued_dir_to_remove = Some(job.dir.clone());
                    Json(json!({
                        "jobId": job_id,
                        "status": "cancelled",
                        "cancelRequested": true,
                    }))
                    .into_response()
                }
                other => api_error(
                    StatusCode::CONFLICT,
                    "job_not_cancellable",
                    format!("sign job is {other}, cannot cancel"),
                ),
            },
        }
    };

    // A cancellation is not acknowledged until its durable state is
    // written. Keep the in-memory cancellation request on failure:
    // a running worker may already have observed it, so rolling it
    // back could race with the worker. Do not delete queued input on
    // failure; the persisted queued row must remain recoverable.
    if cancel_applied && !persist_sign_job(&job_id).await {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "cancel_persist_failed",
            "无法持久化取消状态，取消尚未确认。请稍后重试。",
        );
    }

    if let Some(dir) = queued_dir_to_remove {
        // Queued job reached its terminal state here: release its
        // byte reservation and enforce the terminal cap.
        release_job_reservation(&job_id);
        let _ = tokio::fs::remove_dir_all(dir).await;
        enforce_terminal_job_cap(Some(&job_id)).await;
    }
    response
}

// ---------------------------------------------------------------------------
// SideBridge self-resign: the stored unsigned IPA (data/ipas/sidebridge.ipa)
// is re-signed on demand, including SideBridge itself, so the client can
// renew before the free certificate expires (~7 days). Same confirmation
// and async job flow as the wizard's sign-sb.
// ---------------------------------------------------------------------------

pub(crate) fn sidebridge_ipa_path(state: &AppState) -> PathBuf {
    if let Ok(p) = std::env::var("JAS_SIDEBRIDGE_IPA") {
        return PathBuf::from(p);
    }
    PathBuf::from(&state.config.storage.ipa_dir).join("sidebridge.ipa")
}

async fn sidebridge_status(state: &AppState, udid: Option<&str>) -> Value {
    // Expiry is per device: only the token's own UDID counts, never
    // another device's signing time. No UDID (management channel
    // without a token) means unknown, not the global maximum.
    let last_signed_at: Option<i64> = match udid {
        Some(udid) => sqlx::query_scalar(
            "SELECT last_signed_at FROM sb_resign WHERE udid = ?",
        )
        .bind(udid)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .filter(|t| *t > 0),
        None => None,
    };
    json!({
        "ipaPresent": tokio::fs::metadata(sidebridge_ipa_path(state)).await.is_ok(),
        "lastSignedAt": last_signed_at,
        // Free-certificate lifetime is about 7 days; exact expiry is in
        // the embedded profile, this is the client's renew-by hint.
        "expiresAt": last_signed_at.map(|t| t + 7 * 86400),
    })
}

async fn record_sb_resign(state: &AppState, job_id: &str, bundle_id: &str) {
    let job = get_job(job_id);
    let Some(job) = job else { return };
    if job.kind != "sidebridge" {
        return;
    }
    let udid = job.udid.unwrap_or_else(|| "management".to_string());
    let _ = sqlx::query(
        "INSERT INTO sb_resign (udid, bundle_id, last_signed_at) VALUES (?, ?, ?) \
         ON CONFLICT(udid) DO UPDATE SET bundle_id = excluded.bundle_id, \
         last_signed_at = excluded.last_signed_at",
    )
    .bind(&udid)
    .bind(bundle_id)
    .bind(auth::now())
    .execute(&state.db)
    .await;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResignSbRequest {
    #[serde(default)]
    confirm_cert_risk: bool,
}

async fn resign_sb(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    // Empty body = no confirmation; malformed JSON is a 400, not a
    // silent confirm=false.
    let req: ResignSbRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ResignSbRequest {
            confirm_cert_risk: false,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return bad_request(format!("invalid JSON body: {e}")),
        }
    };
    if !req.confirm_cert_risk {
        return api_error(
            StatusCode::BAD_REQUEST,
            "cert_risk_not_confirmed",
            "请先确认证书吊销风险再重签（confirmCertRisk=true）",
        );
    }
    match first_account(&state).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_logged_in(),
        Err(resp) => return resp,
    }
    let ipa_path = sidebridge_ipa_path(&state);
    let ipa_len = match tokio::fs::metadata(&ipa_path).await {
        Ok(meta) if meta.len() > 0 && meta.len() <= SIGN_UPLOAD_LIMIT as u64 => {
            meta.len()
        }
        Ok(_) => {
            return api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "服务器上的 SideBridge 安装包为空或超过上限，请管理员检查",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sidebridge_ipa_missing",
                "服务器上没有未签名的 SideBridge 安装包，请管理员先放好",
            )
        }
    };
    // Validated: now reserve a queue slot + byte budget sized to
    // the actual package (snapshot + signed), hourly quota
    // recorded below, leader only.
    let reserve_bytes = ipa_len
        .saturating_mul(2)
        .saturating_add(16 * 1024 * 1024);
    let mut slot =
        match reserve_sign_slot(&state, udid.as_deref(), "sidebridge", reserve_bytes).await {
            Ok(guard) => guard,
            Err(resp) => return resp,
        };
    spawn_background_cleanup(&state);
    let job_id = uuid::Uuid::new_v4().to_string();
    let dir = PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs")
        .join(&job_id);
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("create job dir: {e}"),
        );
    }
    // Snapshot the stored IPA into the job dir: the stored file
    // may be replaced with another version before this job runs
    // or resumes after a restart, and the job must sign the
    // version it was created for, never whatever is current then.
    let snapshot_path = dir.join("input.ipa");
    match tokio::time::timeout(
        std::time::Duration::from_secs(300),
        tokio::fs::copy(&ipa_path, &snapshot_path),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("snapshot SideBridge IPA: {e}"),
            );
        }
        Err(_) => {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return api_error(
                StatusCode::REQUEST_TIMEOUT,
                "upload_timeout",
                "复制 SideBridge 安装包超时，请重试",
            );
        }
    }
    let ipa_path = snapshot_path;
    // Duplicate concurrent self-resigns dedupe via the registry.
    let account_row = match first_account(&state).await {
        Ok(Some((row, _))) => Some(row),
        _ => None,
    };
    let inflight_key = match &account_row {
        Some(row) => tokio::time::timeout(
            std::time::Duration::from_secs(120),
            ipa_cache_key(&row.apple_id, row.team_id.as_deref(), udid.as_deref(), &ipa_path),
        )
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| format!("job:{job_id}")),
        None => format!("job:{job_id}"),
    };
    let inflight = register_sign_inflight(inflight_key.clone(), true);
    if inflight.leader {
        if let Err(resp) = record_sign_rate(udid.as_deref(), "sidebridge") {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return resp;
        }
    }
    if !sign_admission_still_valid(&state, udid.as_deref()).await {
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return device_deleted_response();
    }
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.insert(
            job_id.clone(),
            SignJob {
                status: "queued",
                error: None,
                bundle_id: None,
                created_at: chrono::Utc::now().timestamp(),
                dir: dir.clone(),
                kind: "sidebridge",
                udid: udid.clone(),
                // resign-sb already required confirmCertRisk=true above.
                confirm_cert_risk: true,
                cancel_requested: false,
                cache_key: Some(inflight_key.clone()),
                disk_reserved_bytes: reserve_bytes,
                reservation_released: false,
            },
        );
    }
    // Post-insert recheck (REV-06): resign-sb previously checked
    // admission only before inserting, so a deletion completing
    // during the snapshot copy/insert still queued a self-resign
    // for a gone device.
    if !sign_admission_still_valid(&state, udid.as_deref()).await {
        revoke_admitted_sign_job(&job_id, &dir).await;
        return device_deleted_response();
    }
    if !persist_sign_job(&job_id).await {
        sign_jobs()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "签名任务落库失败，请重试",
        );
    }
    if !sign_admission_still_valid(&state, udid.as_deref()).await {
        revoke_admitted_sign_job(&job_id, &dir).await;
        return device_deleted_response();
    }
    slot.disarm_disk();
    info!(
        "API SideBridge resign job {} queued",
        auth::mask_tail(&job_id)
    );
    tokio::spawn(run_sign_job(
        state,
        job_id.clone(),
        ipa_path,
        dir,
        Some(inflight),
        Some(inflight_key),
    ));
    (
        StatusCode::ACCEPTED,
        Json(json!({ "jobId": job_id, "status": "queued" })),
    )
        .into_response()
}

#[cfg(test)]
mod srv10_account_snapshot_tests {
    use super::{account_snapshot_unchanged, AccountRow};

    fn row(id: &str, apple_id: &str, team: Option<&str>) -> AccountRow {
        AccountRow {
            id: id.to_string(),
            apple_id: apple_id.to_string(),
            team_id: team.map(str::to_string),
            team_name: None,
        }
    }

    #[test]
    fn unchanged_only_for_same_id_apple_and_team() {
        let snap = row("a1", "me@example.com", Some("TEAM1"));
        assert!(account_snapshot_unchanged(
            &snap,
            &row("a1", "me@example.com", Some("TEAM1"))
        ));
        // Primary switched to another account while queued.
        assert!(!account_snapshot_unchanged(
            &snap,
            &row("a2", "other@example.com", Some("TEAM1"))
        ));
        // Same row re-logged-in as a different Apple ID.
        assert!(!account_snapshot_unchanged(
            &snap,
            &row("a1", "other@example.com", Some("TEAM1"))
        ));
        // Team changed / cleared while queued.
        assert!(!account_snapshot_unchanged(
            &snap,
            &row("a1", "me@example.com", Some("TEAM2"))
        ));
        assert!(!account_snapshot_unchanged(
            &snap,
            &row("a1", "me@example.com", None)
        ));
    }
}

#[cfg(test)]
mod range_tests {
    use super::parse_range;

    #[test]
    fn parse_range_cases() {
        assert_eq!(parse_range(None, 100), None);
        assert_eq!(parse_range(Some("bytes=0-9"), 100), Some(Ok((0, 9))));
        assert_eq!(parse_range(Some("bytes=90-"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(Some("bytes=-10"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(Some("bytes=0-999"), 100), Some(Ok((0, 99))));
        assert_eq!(parse_range(Some("bytes=100-"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=0-1,3-4"), 100), None);
        // Malformed resume ranges must not fall back to full body.
        assert_eq!(parse_range(Some("bytes=1-2,3-4"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=1-abc"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("items=0-9"), 100), None);
        // Whitespace around the dash still parses as a range (a
        // full-body fallback would bypass install accounting).
        assert_eq!(parse_range(Some("bytes= 1-"), 100), Some(Ok((1, 99))));
        assert_eq!(parse_range(Some("bytes=1 - 9"), 100), Some(Ok((1, 9))));
    }
}

#[cfg(test)]
mod entitlement_tests {
    use super::{
        classify_entitlement_key, merge_capabilities, parse_enabled_capabilities,
        cert_limit_for, plan_capabilities, profile_cache_key, team_is_free, EntitlementClass,
        RefreshItem,
    };
    use serde_json::json;

    fn caps() -> Vec<(String, Vec<String>)> {
        vec![
            (
                "APP_GROUPS".to_string(),
                vec!["com.apple.security.application-groups".to_string()],
            ),
            (
                "PUSH_NOTIFICATIONS".to_string(),
                vec!["aps-environment".to_string()],
            ),
            (
                "ICLOUD".to_string(),
                vec!["com.apple.developer.icloud-services".to_string()],
            ),
        ]
    }

    fn keys(list: &[&str]) -> Vec<String> {
        list.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn classify_keys() {
        assert!(matches!(
            classify_entitlement_key("application-identifier"),
            EntitlementClass::Inherent
        ));
        assert!(matches!(
            classify_entitlement_key("keychain-access-groups"),
            EntitlementClass::Inherent
        ));
        assert!(matches!(
            classify_entitlement_key("com.apple.security.application-groups"),
            EntitlementClass::AppGroups
        ));
        assert!(matches!(
            classify_entitlement_key("aps-environment"),
            EntitlementClass::NeedsCapability
        ));
    }

    #[test]
    fn plan_maps_warns_and_rides_app_groups() {
        let (enable, warnings) = plan_capabilities(
            &keys(&[
                "application-identifier",
                "com.apple.security.application-groups",
                "aps-environment",
                "com.apple.developer.icloud-services",
                "com.example.unknown-entitlement",
            ]),
            &caps(),
            true,
            true,
        );
        // Push mapped, app-groups capability rides along.
        assert_eq!(enable, vec!["PUSH_NOTIFICATIONS", "APP_GROUPS"]);
        // iCloud free-blocked + unknown key: explicit warnings.
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("ICLOUD") && warnings[0].contains("免费团队不支持"));
        assert!(warnings[1].contains("无对应 capability"));
    }

    #[test]
    fn plan_paid_team_not_free_blocked() {
        let (enable, warnings) = plan_capabilities(
            &keys(&["com.apple.developer.icloud-services"]),
            &caps(),
            false,
            false,
        );
        assert_eq!(enable, vec!["ICLOUD"]);
        // Settings-bearing capability: explicit settings warning.
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("settings"));
    }

    #[test]
    fn merge_preserves_existing_and_appends_new() {
        let existing = keys(&["APP_GROUPS", "PUSH_NOTIFICATIONS"]);
        assert_eq!(
            merge_capabilities(&existing, &keys(&["PUSH_NOTIFICATIONS", "ICLOUD"])),
            keys(&["APP_GROUPS", "PUSH_NOTIFICATIONS", "ICLOUD"])
        );
        // Already-complete set merges to itself (caller skips PATCH).
        assert_eq!(
            merge_capabilities(&existing, &keys(&["APP_GROUPS"])),
            existing
        );
    }

    #[test]
    fn parse_enabled_private_full_objects() {
        let known = keys(&["APP_GROUPS", "PUSH_NOTIFICATIONS", "ICLOUD"]);
        let response = json!({
            "data": [{
                "type": "bundleIds",
                "id": "RES1",
                "attributes": {"identifier": "com.example.app"},
                "relationships": {"bundleIdCapabilities": {"data": [
                    {"type": "bundleIdCapabilities",
                     "attributes": {"enabled": true, "settings": []},
                     "relationships": {"capability": {"data": {"type": "capabilities", "id": "APP_GROUPS"}}}},
                    {"type": "bundleIdCapabilities",
                     "attributes": {"enabled": false, "settings": []},
                     "relationships": {"capability": {"data": {"type": "capabilities", "id": "ICLOUD"}}}}
                ]}}
            }]
        });
        assert_eq!(
            parse_enabled_capabilities(&response, "com.example.app", &known),
            Some(keys(&["APP_GROUPS"]))
        );
    }

    #[test]
    fn parse_enabled_linkage_and_included() {
        let known = keys(&["APP_GROUPS", "PUSH_NOTIFICATIONS"]);
        let response = json!({
            "data": [{
                "type": "bundleIds",
                "id": "RES1",
                "attributes": {"identifier": "com.example.app"},
                "relationships": {"bundleIdCapabilities": {"data": [
                    {"type": "bundleIdCapabilities", "id": "RES1_PUSH_NOTIFICATIONS"},
                    {"type": "bundleIdCapabilities", "id": "CAP2"}
                ]}}
            }],
            "included": [
                {"type": "bundleIdCapabilities", "id": "CAP2",
                 "attributes": {"capabilityType": "APP_GROUPS", "settings": null}}
            ]
        });
        assert_eq!(
            parse_enabled_capabilities(&response, "com.example.app", &known),
            Some(keys(&["PUSH_NOTIFICATIONS", "APP_GROUPS"]))
        );
    }

    #[test]
    fn parse_enabled_unknown_shape_fails_closed() {
        let known = keys(&["APP_GROUPS"]);
        // No relationships at all: cannot tell "none enabled" from
        // "include ignored", so the caller must not PATCH.
        let no_relationships = json!({
            "data": [{"type": "bundleIds", "id": "RES1",
                      "attributes": {"identifier": "com.example.app"}}]
        });
        assert_eq!(
            parse_enabled_capabilities(&no_relationships, "com.example.app", &known),
            None
        );
        // Unresolvable linkage entry: partial set must not PATCH.
        let unresolved = json!({
            "data": [{
                "type": "bundleIds", "id": "RES1",
                "attributes": {"identifier": "com.example.app"},
                "relationships": {"bundleIdCapabilities": {"data": [
                    {"type": "bundleIdCapabilities", "id": "OPAQUE123"}
                ]}}
            }]
        });
        assert_eq!(
            parse_enabled_capabilities(&unresolved, "com.example.app", &known),
            None
        );
        // Explicit empty relationship is a recognisable empty set.
        let empty = json!({
            "data": [{
                "type": "bundleIds", "id": "RES1",
                "attributes": {"identifier": "com.example.app"},
                "relationships": {"bundleIdCapabilities": {"data": []}}
            }]
        });
        assert_eq!(
            parse_enabled_capabilities(&empty, "com.example.app", &known),
            Some(Vec::new())
        );
    }

    #[test]
    fn team_is_free_matches_status_judgement() {
        // Type naming free wins regardless of quota.
        assert!(team_is_free(Some("Free"), Some(100)));
        assert!(team_is_free(Some("free"), None));
        // Non-free type string must not override a free-shaped
        // quota (the old refresh-only judgement called this paid
        // while /status called it free).
        assert!(team_is_free(Some("Individual"), Some(10)));
        assert!(team_is_free(None, Some(3)));
        // Paid: non-free type with a paid quota, or quota alone.
        assert!(!team_is_free(Some("Individual"), Some(100)));
        assert!(!team_is_free(None, Some(100)));
        // Unknown stays conservative (free), even with a
        // non-free-looking type and no quota signal.
        assert!(team_is_free(None, None));
        assert!(team_is_free(Some("Individual"), None));
    }

    #[test]
    fn cert_limit_for_matches_free_team_shape() {
        // Free personal team: type is "Individual", AppID quota
        // 10 -- this is the shape that used to show a dash.
        assert_eq!(cert_limit_for(Some("Individual"), Some(10)), Some(2));
        assert_eq!(cert_limit_for(Some("Free"), None), Some(2));
        assert_eq!(cert_limit_for(None, Some(3)), Some(2));
        // Paid individual: same type string, paid quota.
        assert_eq!(cert_limit_for(Some("Individual"), Some(100)), None);
        // Unknown quota must not fabricate a limit.
        assert_eq!(cert_limit_for(Some("Individual"), None), None);
        assert_eq!(cert_limit_for(None, None), None);
    }

    #[test]
    fn profile_cache_key_team_identity_must_match() {
        let item = RefreshItem {
            bundle_identifier: "com.example.app".to_string(),
            name: String::new(),
            app_groups: Vec::new(),
            entitlement_keys: Vec::new(),
        };
        // Stored under the fetched team; a lookup with no stored
        // team_id is a different key (hence the post-fetch
        // re-check), and the same team hits.
        assert_ne!(
            profile_cache_key("a@example.com", None, "iphone", None, &item),
            profile_cache_key("a@example.com", Some("TEAM1"), "iphone", None, &item)
        );
        assert_eq!(
            profile_cache_key("a@example.com", Some("TEAM1"), "iphone", None, &item),
            profile_cache_key("A@example.com", Some("TEAM1"), "iPhone", None, &item)
        );
    }

    #[test]
    fn plan_noop_for_inherent_and_groups_only() {
        let (enable, warnings) = plan_capabilities(
            &keys(&[
                "application-identifier",
                "get-task-allow",
                "com.apple.security.application-groups",
            ]),
            &caps(),
            true,
            true,
        );
        assert!(enable.is_empty());
        assert!(warnings.is_empty());
    }
}

#[cfg(test)]
mod rollback_budget_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rollback_budget_clips_step_timeout_to_remaining() {
        let start = tokio::time::Instant::now();
        let budget = RollbackBudget {
            deadline: start + Duration::from_secs(300),
        };
        // Plenty of budget: per-call cap applies.
        assert_eq!(
            budget.call_timeout_at(start, Duration::from_secs(120)),
            Some(Duration::from_secs(120))
        );
        // Near the end: clipped to what is left, never the full cap.
        assert_eq!(
            budget.call_timeout_at(start + Duration::from_secs(270), Duration::from_secs(120)),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn rollback_budget_exhausted_stops_further_steps() {
        let start = tokio::time::Instant::now();
        let budget = RollbackBudget {
            deadline: start + Duration::from_secs(300),
        };
        // Simulate a rollback loop against a silent peer: each
        // step consumes its whole timeout. The loop must stop
        // starting new steps once the total budget is spent and
        // report the remainder as not rolled back.
        let mut now = start;
        let mut done = 0usize;
        let mut not_rolled_back = 0usize;
        for _ in 0..23 {
            match budget.call_timeout_at(now, Duration::from_secs(120)) {
                Some(limit) => {
                    now += limit;
                    done += 1;
                }
                None => not_rolled_back += 1,
            }
        }
        // 120 + 120 + 60 = the 300s total, then stop.
        assert_eq!(done, 3);
        assert_eq!(not_rolled_back, 20);
        assert_eq!(now, start + Duration::from_secs(300));
        // At and past the deadline: no new step may start.
        assert_eq!(
            budget.call_timeout_at(start + Duration::from_secs(300), Duration::from_secs(120)),
            None
        );
        assert_eq!(
            budget.call_timeout_at(start + Duration::from_secs(3600), Duration::from_secs(120)),
            None
        );
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn refresh_budget_clips_every_step_to_remaining_total() {
        // P1-B1: the 10-minute total is shared by every step; a
        // step starting near the end gets only what is left, and
        // an exhausted budget starts no new Apple call at all
        // (caller rolls back under the separate 5-minute budget).
        let start = tokio::time::Instant::now();
        let budget = DeadlineBudget {
            deadline: start + REFRESH_TOTAL_BUDGET,
        };
        assert_eq!(
            budget.call_timeout_at(start, auth::PORTAL_EXTERNAL_TIMEOUT),
            Some(auth::PORTAL_EXTERNAL_TIMEOUT)
        );
        assert_eq!(
            budget.call_timeout_at(
                start + Duration::from_secs(590),
                auth::PORTAL_EXTERNAL_TIMEOUT
            ),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            budget.call_timeout_at(
                start + REFRESH_TOTAL_BUDGET,
                auth::PORTAL_EXTERNAL_TIMEOUT
            ),
            None
        );
        assert_eq!(
            budget.call_timeout_at(
                start + REFRESH_TOTAL_BUDGET + Duration::from_secs(3600),
                auth::PORTAL_EXTERNAL_TIMEOUT
            ),
            None
        );
        // Simulate 20 items each consuming its full clipped
        // timeout against a silent peer: total never exceeds the
        // 10-minute budget.
        let mut now = start;
        let mut started = 0usize;
        for _ in 0..20 {
            match budget.call_timeout_at(now, auth::PORTAL_EXTERNAL_TIMEOUT) {
                Some(limit) => {
                    now += limit;
                    started += 1;
                }
                None => break,
            }
        }
        assert_eq!(now, start + REFRESH_TOTAL_BUDGET);
        assert!(started < 20);
    }

    #[test]
    fn management_jobs_visible_own_jobs_visible_others_hidden() {
        // Management (udid-less) jobs: queryable/downloadable/
        // cancellable by an authenticated caller.
        assert!(!job_visible_to(None, Some("UDID-A")));
        assert!(job_visible_to(None, None));
        // Own job visible, another device's hidden.
        assert!(job_visible_to(Some("UDID-A"), Some("UDID-A")));
        assert!(!job_visible_to(Some("UDID-A"), Some("UDID-B")));
        assert!(!job_visible_to(Some("UDID-A"), None));
    }

    #[test]
    fn inflight_dedupe_one_leader_one_follower() {
        // Restart-resumed duplicates register under the same
        // package key: exactly one leader signs.
        let key = format!("test-dedupe-{}", uuid::Uuid::new_v4());
        let mut leader = register_sign_inflight(key.clone(), true);
        let follower = register_sign_inflight(key.clone(), true);
        assert!(leader.leader);
        assert!(!follower.leader);
        // A different confirm flag is a different generation.
        let other = register_sign_inflight(key, false);
        assert!(other.leader);
        leader.finish(&Ok("com.example.app".to_string()));
    }

    #[test]
    fn disk_reservation_admission_arithmetic() {
        let gb = 1024 * 1024 * 1024;
        // Bare waterline check would pass all of these; byte
        // reservations must not.
        assert!(disk_admission_ok(3 * gb, 0, gb));
        assert!(!disk_admission_ok(3 * gb, gb, gb + 1));
        assert!(disk_admission_ok(3 * gb, gb, gb));
        // Second concurrent admission sees the first reservation.
        assert!(!disk_admission_ok(2 * gb, gb, gb));
        assert!(!disk_admission_ok(gb - 1, 0, 0));
        assert!(disk_admission_ok(gb, 0, 0));
    }

    #[test]
    fn disk_unknown_free_space_rejects_without_reserving() {
        // df failure / timeout / unparsable output all surface as
        // None: admission must fail closed and leave the
        // reservation total untouched (no leak, no bypass).
        let gb = 1024 * 1024 * 1024;
        let mut reserved = gb;
        assert_eq!(
            try_reserve_disk(&mut reserved, None, gb),
            Err(DiskReject::Unknown)
        );
        assert_eq!(reserved, gb);
        // Even a zero-byte reservation is refused while the disk
        // state is unconfirmed.
        assert_eq!(
            try_reserve_disk(&mut reserved, None, 0),
            Err(DiskReject::Unknown)
        );
        assert_eq!(reserved, gb);
    }

    #[test]
    fn disk_full_rejects_without_reserving() {
        let gb = 1024 * 1024 * 1024;
        let mut reserved = 0;
        // Free space below waterline + new reservation.
        assert_eq!(
            try_reserve_disk(&mut reserved, Some(2 * gb - 1), gb),
            Err(DiskReject::Full)
        );
        assert_eq!(reserved, 0);
        // Exactly enough succeeds and accounts the reservation.
        assert_eq!(try_reserve_disk(&mut reserved, Some(2 * gb), gb), Ok(()));
        assert_eq!(reserved, gb);
        // The next admission sees the first reservation.
        assert_eq!(
            try_reserve_disk(&mut reserved, Some(2 * gb), 1),
            Err(DiskReject::Full)
        );
        assert_eq!(reserved, gb);
    }

    #[test]
    fn disk_concurrent_reservations_never_overshoot() {
        // 16 concurrent admissions, room for exactly 4 x 1GB
        // reservations above the waterline: exactly 4 succeed,
        // the rest are refused, and the total never overshoots.
        // Interleaved unknown-disk attempts never reserve.
        let gb = 1024 * 1024 * 1024;
        let total = std::sync::Arc::new(Mutex::new(0u64));
        let mut handles = Vec::new();
        for i in 0..16 {
            let total = total.clone();
            handles.push(std::thread::spawn(move || {
                let free = if i % 4 == 3 { None } else { Some(5 * gb) };
                let mut reserved = total.lock().unwrap();
                try_reserve_disk(&mut reserved, free, gb)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| **r == Ok(())).count(), 4);
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(DiskReject::Unknown))
                .count(),
            4
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(DiskReject::Full))
                .count(),
            8
        );
        assert_eq!(*total.lock().unwrap(), 4 * gb);
    }

    #[test]
    fn terminal_cap_evicts_oldest_first_and_protects_newest() {
        let gb = 1024 * 1024 * 1024;
        let mut jobs: Vec<(String, i64, &str, u64)> = (0..40)
            .map(|i| (format!("job-{i}"), i as i64, "done", gb / 4))
            .collect();
        jobs.push(("running".to_string(), 0, "running", 8 * gb));
        let evict = terminal_eviction_ids(&jobs, Some("job-39"));
        // Count cap 32 evicts the 8 oldest; byte cap (40 * 256MB
        // = 10GB > 4GB) evicts more, oldest first, never the
        // protected just-finished job or the running one.
        assert!(evict.len() > 8);
        assert_eq!(evict[0], "job-0");
        assert!(!evict.iter().any(|id| id == "job-39" || id == "running"));
        let remaining = 40 - evict.len();
        assert!(remaining <= TERMINAL_JOB_CAP_COUNT);
        assert!((remaining as u64) * (gb / 4) <= TERMINAL_JOB_CAP_BYTES);
        // Under both caps: nothing evicted.
        let small: Vec<(String, i64, &str, u64)> =
            vec![("a".to_string(), 1, "done", gb)];
        assert!(terminal_eviction_ids(&small, None).is_empty());
    }

    #[test]
    fn cache_generation_retire_moves_dir_aside() {
        // Clearing renames the cache dir to a unique trash path:
        // new commits recreate the original path and can never be
        // deleted by the pending recursive delete of the trash.
        let base = std::env::temp_dir().join(format!(
            "signbridge-cache-test-{}",
            uuid::Uuid::new_v4()
        ));
        let cache = base.join("sign-cache");
        std::fs::create_dir_all(cache.join("entry")).unwrap();
        std::fs::write(cache.join("entry/signed.ipa"), b"old").unwrap();
        let trash = retire_dir(&cache).expect("retire existing dir");
        assert!(!cache.exists());
        assert!(trash.join("entry/signed.ipa").exists());
        // A fresh commit recreates the cache path independently.
        std::fs::create_dir_all(cache.join("entry")).unwrap();
        std::fs::write(cache.join("entry/signed.ipa"), b"new").unwrap();
        std::fs::remove_dir_all(&trash).unwrap();
        assert_eq!(
            std::fs::read(cache.join("entry/signed.ipa")).unwrap(),
            b"new"
        );
        // Retiring a missing dir is a no-op.
        assert!(retire_dir(&base.join("missing")).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn capability_settings_preserved_in_patch_payload() {
        let known = vec!["APP_GROUPS".to_string(), "ICLOUD".to_string()];
        let response = json!({
            "data": [{
                "type": "bundleIds",
                "id": "RES1",
                "attributes": {"identifier": "com.example.app"},
                "relationships": {"bundleIdCapabilities": {"data": [
                    {"type": "bundleIdCapabilities",
                     "attributes": {"enabled": true, "settings": [
                         {"key": "ICLOUD_VERSION", "options": [{"key": "XCODE_6"}]}
                     ]},
                     "relationships": {"capability": {"data": {"type": "capabilities", "id": "ICLOUD"}}}}
                ]}}
            }]
        });
        let existing =
            parse_enabled_capabilities_with_settings(&response, "com.example.app", &known)
                .unwrap();
        assert_eq!(existing.len(), 1);
        assert_eq!(existing[0].0, "ICLOUD");
        let settings = existing[0].1.clone().expect("settings carried");
        assert_eq!(settings[0]["key"], "ICLOUD_VERSION");
        // The PATCH payload resends those settings verbatim and
        // only the newly enabled capability starts empty.
        let payload = build_capability_patch_payload(
            "RES1",
            "com.example.app",
            "SEED",
            "TEAM",
            "App",
            false,
            &[
                ("ICLOUD".to_string(), settings),
                ("APP_GROUPS".to_string(), json!([])),
            ],
        );
        let caps = payload["data"]["relationships"]["bundleIdCapabilities"]["data"]
            .as_array()
            .unwrap();
        assert_eq!(
            caps[0]["attributes"]["settings"][0]["key"],
            "ICLOUD_VERSION"
        );
        assert_eq!(caps[1]["attributes"]["settings"], json!([]));
        // Linkage-only shape: settings unknown (None), so the
        // caller fails closed instead of wiping them.
        let linkage = json!({
            "data": [{
                "type": "bundleIds",
                "id": "RES1",
                "attributes": {"identifier": "com.example.app"},
                "relationships": {"bundleIdCapabilities": {"data": [
                    {"type": "bundleIdCapabilities", "id": "RES1_ICLOUD"}
                ]}}
            }]
        });
        let parsed =
            parse_enabled_capabilities_with_settings(&linkage, "com.example.app", &known)
                .unwrap();
        assert_eq!(parsed, vec![("ICLOUD".to_string(), None)]);
    }

    #[test]
    fn identifier_percent_encoding() {
        assert_eq!(
            percent_encode_component("com.example.app"),
            "com.example.app"
        );
        assert_eq!(
            percent_encode_component("a/b?c=d&e f"),
            "a%2Fb%3Fc%3Dd%26e%20f"
        );
    }

    #[test]
    fn terminal_jobs_never_resurrect() {
        assert!(terminal_transition_allowed("queued", "running"));
        assert!(terminal_transition_allowed("running", "done"));
        assert!(terminal_transition_allowed("done", "done"));
        assert!(!terminal_transition_allowed("done", "running"));
        assert!(!terminal_transition_allowed("failed", "queued"));
        assert!(!terminal_transition_allowed("cancelled", "done"));
        assert!(!terminal_transition_allowed("done", "failed"));
    }

    #[test]
    fn job_error_sanitized_on_the_way_out() {
        let dirty = json!({
            "code": "internal",
            "message": "fail user@example.com token=supersecretvalue",
            "extra": "dropped",
        });
        let clean = sanitize_job_error(Some(dirty)).unwrap();
        let text = clean.to_string();
        assert!(!text.contains("user@example.com"));
        assert!(!text.contains("supersecretvalue"));
        assert!(!text.contains("extra"));
        assert_eq!(clean["code"], "internal");
        assert!(sanitize_job_error(None).is_none());
    }
}

#[cfg(test)]
mod rev_repair_tests {
    use super::*;

    /// Serializes tests that assert on the global retry counter.
    static RETRY_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[tokio::test]
    async fn refresh_detached_survives_caller_cancellation() {
        // REV-04: cancelling the awaiting caller (client
        // disconnect) must not cancel the work/rollback.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let caller = run_detached(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = tx.send(());
            42
        });
        // Caller gives up after 5ms, like a disconnect.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), caller)
                .await
                .is_err()
        );
        // The detached work still ran to completion.
        tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("detached work completes")
            .expect("completion signal");
    }

        #[test]
    fn file_etag_changes_with_len_and_mtime() {
        let t0 = std::time::UNIX_EPOCH + std::time::Duration::from_secs(10);
        let t1 = std::time::UNIX_EPOCH + std::time::Duration::from_secs(11);
        assert_eq!(file_etag(5, Some(t0)), file_etag(5, Some(t0)));
        assert_ne!(file_etag(5, Some(t0)), file_etag(6, Some(t0)));
        assert_ne!(file_etag(5, Some(t0)), file_etag(5, Some(t1)));
        assert!(file_etag(5, Some(t0)).starts_with('"'));
    }

    #[tokio::test]
    async fn refresh_detached_rollback_runs_after_caller_cancel() {
        // REV-04 handler shape: work creates, fails, rolls back;
        // caller disconnect during the create must not skip the
        // rollback steps or their order.
        let log = std::sync::Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let work_log = log.clone();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let caller = run_detached(async move {
            work_log.lock().unwrap().push("create");
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            // Failure path: rollback both creations.
            work_log.lock().unwrap().push("rollback-group");
            work_log.lock().unwrap().push("rollback-appid");
            let _ = tx.send(());
            "rolled-back"
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), caller)
                .await
                .is_err(),
            "caller cancelled"
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("rollback completes")
            .expect("signal");
        assert_eq!(
            *log.lock().unwrap(),
            vec!["create", "rollback-group", "rollback-appid"]
        );
    }

    #[test]
    fn terminal_eviction_byte_cap_protect_and_nonterminal() {
        // REV-08 selection: byte cap evicts oldest first, the
        // protected just-finished job is skipped, running jobs
        // never count toward the terminal caps.
        let gb = 1024 * 1024 * 1024u64;
        let jobs = vec![
            ("old".to_string(), 1, "done", 3 * gb),
            ("mid".to_string(), 2, "failed", 2 * gb),
            ("new".to_string(), 3, "done", 2 * gb),
            ("run".to_string(), 0, "running", 10 * gb),
        ];
        assert_eq!(
            terminal_eviction_ids(&jobs, Some("new")),
            vec!["old".to_string()]
        );
        // Protecting the oldest skips it and evicts the next.
        assert_eq!(
            terminal_eviction_ids(&jobs, Some("old")),
            // Protecting "old" skips it, but the remaining terminal
            // jobs still exceed the 4 GiB cap, so both are evicted.
            vec!["mid".to_string(), "new".to_string()]
        );
        // Under both caps: nothing evicted.
        let small = vec![("a".to_string(), 1, "done", 10u64)];
        assert!(terminal_eviction_ids(&small, None).is_empty());
    }

    #[test]
    fn unknown_creation_reconciliation_outcomes() {
        let existing: std::collections::HashSet<&str> =
            ["com.example.old"].into_iter().collect();
        let listed = vec![
            "com.example.old".to_string(),
            "com.example.new".to_string(),
        ];
        assert_eq!(
            unknown_creation_outcome("com.example.new", &existing, Some(&listed)),
            UnknownCreation::ConfirmedCreated
        );
        assert_eq!(
            unknown_creation_outcome("com.example.absent", &existing, Some(&listed)),
            UnknownCreation::ConfirmedAbsent
        );
        assert_eq!(
            unknown_creation_outcome("com.example.new", &existing, None),
            UnknownCreation::Unresolved
        );
        assert_eq!(
            unknown_creation_outcome("com.example.old", &existing, Some(&listed)),
            UnknownCreation::PreExisting
        );
    }

    #[test]
    fn terminal_retained_bytes_use_actual_dir_size() {
        let dir = std::env::temp_dir().join(format!(
            "sb-terminal-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("input.ipa"), vec![0u8; 1000]).unwrap();
        std::fs::write(dir.join("signed.ipa"), vec![0u8; 2000]).unwrap();
        std::fs::write(dir.join("sub/temp"), vec![0u8; 500]).unwrap();
        assert_eq!(retained_dir_bytes(&dir), 3500);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(retained_dir_bytes(&dir), 0);
    }

    #[tokio::test]
    async fn sign_job_delete_failure_is_reported_for_retry() {
        // REV-15: delete against a pool missing the table reports
        // the id as failed (so the caller schedules the bounded
        // background retry) instead of swallowing it.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let failed =
            delete_persisted_sign_jobs_once(&pool, &["job-x".to_string()]).await;
        assert_eq!(failed, vec![("job-x".to_string(), false)]);
        // With the tables present the delete succeeds and reports
        // nothing to retry, leaving no tombstone behind.
        sqlx::query("CREATE TABLE sign_jobs (id TEXT PRIMARY KEY)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE sign_job_tombstones (id TEXT PRIMARY KEY, deleted_at INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO sign_jobs (id) VALUES ('job-x')")
            .execute(&pool)
            .await
            .unwrap();
        let failed =
            delete_persisted_sign_jobs_once(&pool, &["job-x".to_string()]).await;
        assert!(failed.is_empty());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sign_jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        let tombstones: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sign_job_tombstones")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(tombstones, 0);
    }

    #[tokio::test]
    async fn sign_job_tombstone_survives_failed_delete_and_blocks_resume() {
        // REV-15: the row delete fails (sign_jobs table gone) but
        // the tombstone lands; startup recovery then removes the
        // queued row instead of resuming a deleted job.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE sign_job_tombstones (id TEXT PRIMARY KEY, deleted_at INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let failed =
            delete_persisted_sign_jobs_once(&pool, &["job-q".to_string()]).await;
        assert_eq!(failed, vec![("job-q".to_string(), true)]);
        let tombstones: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sign_job_tombstones")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(tombstones, 1, "delete intent is durable");

        // Simulate restart: the queued row is still there, a
        // second live job is not tombstoned.
        sqlx::query("CREATE TABLE sign_jobs (id TEXT PRIMARY KEY, status TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO sign_jobs VALUES ('job-q', 'queued'), ('job-live', 'queued')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let removed = apply_sign_job_tombstones(&pool).await.unwrap();
        assert_eq!(removed, 1);
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT id FROM sign_jobs ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec!["job-live"]);
        let tombstones: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sign_job_tombstones")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(tombstones, 0, "fulfilled tombstones cleared");
    }

    #[tokio::test]
    async fn sign_job_retry_guard_releases_on_panic_and_counts_for_drain() {
        let _retry_lock = RETRY_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // REV-15: a panicking retry loop must not leak its dedup
        // slot (future retries for the job silently disabled) and
        // must release the shutdown-drain counter.
        let job_id = format!("retry-panic-{}", uuid::Uuid::new_v4());
        let baseline = active_sign_job_retries();
        let guard = claim_retry(delete_retry_set(), &job_id).expect("claim");
        assert_eq!(active_sign_job_retries(), baseline + 1);
        // Dedup: a second claim for the same job is refused.
        assert!(claim_retry(delete_retry_set(), &job_id).is_none());
        let handle = tokio::spawn(run_retry_loop(
            guard,
            std::time::Duration::from_millis(1),
            3,
            |_attempt| async { panic!("injected retry panic") },
        ));
        assert!(handle.await.is_err(), "loop panicked");
        assert!(
            !delete_retry_set()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains(&job_id),
            "dedup slot released after panic"
        );
        assert_eq!(active_sign_job_retries(), baseline);
        // And the job can be claimed again afterwards.
        let guard = claim_retry(delete_retry_set(), &job_id).expect("reclaim");
        drop(guard);
        assert_eq!(active_sign_job_retries(), baseline);
    }

    #[tokio::test]
    async fn sign_job_retry_loop_stops_on_done_and_abandon() {
        let _retry_lock = RETRY_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let job_id = format!("retry-done-{}", uuid::Uuid::new_v4());
        let guard = claim_retry(delete_retry_set(), &job_id).expect("claim");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = attempts.clone();
        run_retry_loop(guard, std::time::Duration::from_millis(1), 60, move |_| {
            let seen = seen.clone();
            async move {
                if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
                    RetryOutcome::Done
                } else {
                    RetryOutcome::Retry
                }
            }
        })
        .await;
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(
            !delete_retry_set()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains(&job_id)
        );
    }

    #[tokio::test]
    async fn disk_reservation_integration_reserve_and_release() {
        // REV-07 integration: reserve_disk_bytes against a real
        // temp dir moves the shared reservation total, drop
        // releases it, and an impossible reservation is refused
        // without touching the total (fail-closed when free space
        // is unconfirmable, e.g. no df on Windows).
        let dir = std::env::temp_dir().join(format!(
            "sb-disk-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = crate::server::config::Config::default();
        config.storage.ipa_dir = dir.to_string_lossy().to_string();
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let (job_tx, _job_rx) = tokio::sync::mpsc::channel(1);
        let state = AppState::new(
            pool,
            config,
            [7u8; 32],
            job_tx,
            "https://ani.example.com".to_string(),
        );
        let before = disk_reserved_total();
        match reserve_disk_bytes(&state, 123_456).await {
            Ok(reservation) => {
                assert_eq!(disk_reserved_total(), before + 123_456);
                // Cloning shares the one reservation (Arc inner):
                // dropping a clone must not double-release.
                let clone = reservation.clone();
                drop(clone);
                assert_eq!(disk_reserved_total(), before + 123_456);
                drop(reservation);
                assert_eq!(disk_reserved_total(), before);
            }
            Err(_) => {
                // Free space unconfirmable on this platform:
                // admission failed closed, total untouched.
                assert_eq!(disk_reserved_total(), before);
            }
        }
        // An absurd reservation never succeeds and never leaks.
        assert!(reserve_disk_bytes(&state, u64::MAX / 2).await.is_err());
        assert_eq!(disk_reserved_total(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn portal_reserve_bytes_scales_with_package() {
        assert_eq!(
            portal_sign_reserve_bytes(100 * 1024 * 1024),
            316 * 1024 * 1024
        );
        assert_eq!(portal_sign_reserve_bytes(0), 16 * 1024 * 1024);
    }
}
