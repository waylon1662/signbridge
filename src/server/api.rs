//! REST API for the SideBridge client (方案 B: login + signing stay server-side).
//!
//! Routes (served on the same listener as the Leptos portal; clients reach
//! them over public HTTPS with a device token, or over Tailscale Serve
//! 8443 as the management channel — see auth.rs for the exact policy):
//!   GET  /status              -> {loggedIn, account, team, sidebridge,
//!                                 transport}（transport 为小助手下发的
//!                                 传输模式 auto/direct/loopback，未设 null）
//!   POST /device/backup/ack   {lastBackupAt}「我已备份」（旧 /backup/ack 同通）
//!   POST /refresh-profiles    -> {profiles: [{bundleIdentifier, profileDataBase64}]}
//!   POST /sign                -> 202 {jobId}   (multipart: ipa file + profiles JSON)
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
    },
    sideload::{builder::MaxCertsBehavior, sideloader::Sideloader, SideloaderBuilder, TeamSelection},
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
        .route("/sign/{job_id}", get(sign_status))
        .route("/sign/{job_id}/download", get(sign_download))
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
    if m.contains("portal_busy") {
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

// ---------------------------------------------------------------------------
// Account / session helpers (same pattern as the Leptos server functions)
// ---------------------------------------------------------------------------

/// The primary account: earliest inserted, consistently across the
/// client API, wizard and helper (scheduler jobs carry their own
/// account_id). Team choice is likewise unified via pick_team.
pub(crate) async fn first_account(state: &AppState) -> Result<Option<(AccountRow, Vec<u8>)>, Response> {
    let row = sqlx::query(
        "SELECT id, apple_id, team_id, team_name FROM apple_accounts ORDER BY rowid LIMIT 1",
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

pub(crate) async fn dev_session(
    state: &AppState,
    row: &AccountRow,
    encrypted_spd: &[u8],
) -> Result<DeveloperSession, Response> {
    let anisette_url = state.anisette_url.read().await.clone();
    sideload::get_dev_session(
        &state.db,
        &row.apple_id,
        encrypted_spd,
        &state.crypto,
        &anisette_url,
    )
    .await
    .map_err(|e| portal_error("developer session", e))
}

pub(crate) fn pick_team(
    teams: Vec<DeveloperTeam>,
    preferred_id: Option<&str>,
) -> Option<DeveloperTeam> {
    sideload::pick_team(teams, preferred_id)
}

pub(crate) async fn fetch_team(
    session: &mut DeveloperSession,
    row: &AccountRow,
) -> Result<DeveloperTeam, Response> {
    let teams = session
        .list_teams()
        .await
        .map_err(|e| portal_error("list teams", e))?;
    pick_team(teams, row.team_id.as_deref()).ok_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "account has no developer team",
        )
    })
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
    match auth::revoke_device_token(&state, &udid).await {
        Ok(revoked) => Json(json!({ "ok": true, "revoked": revoked })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e),
    }
}

#[derive(Clone)]
struct StatusSnapshot {
    account_id: String,
    team_id: Option<String>,
    team_name: Option<String>,
    team_type: Option<&'static str>,
    session_valid: bool,
    usage: Option<Value>,
    at: i64,
}

const STATUS_SNAPSHOT_TTL_SECS: i64 = 60;

fn status_snapshot_cell() -> &'static Mutex<Option<StatusSnapshot>> {
    static CELL: OnceLock<Mutex<Option<StatusSnapshot>>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(None))
}

fn status_refreshing() -> &'static std::sync::atomic::AtomicBool {
    static FLAG: OnceLock<std::sync::atomic::AtomicBool> = OnceLock::new();
    FLAG.get_or_init(|| std::sync::atomic::AtomicBool::new(false))
}

pub(crate) fn clear_status_snapshot() {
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
        if auth::now() - snap.at < STATUS_SNAPSHOT_TTL_SECS {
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
    // Never queue behind signing: busy portal = serve stale.
    let Ok(_portal_guard) = auth::portal_lock().try_lock() else {
        return cached;
    };
    let enrich = async {
        let mut session = dev_session(state, row, encrypted_spd).await.ok()?;
        let teams = session.list_teams().await.ok()?;
        let team = pick_team(teams, row.team_id.as_deref())?;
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
        let ty = match team.r#type.as_deref() {
            Some(t) if t.to_lowercase().contains("free") => Some("free"),
            _ => match app_ids.as_ref().and_then(|r| r.max_quantity) {
                Some(q) if q <= 10 => Some("free"),
                Some(_) => Some("paid"),
                None => None,
            },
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
                session_valid: true,
                usage: usage_value,
                at: auth::now(),
            }
        }
        _ => StatusSnapshot {
            account_id: row.id.clone(),
            team_id: row.team_id.clone(),
            team_name: row.team_name.clone(),
            team_type: None,
            session_valid: false,
            usage: None,
            // Failure snapshots expire sooner (retry in ~15s).
            at: auth::now() - (STATUS_SNAPSHOT_TTL_SECS - 15),
        },
    };
    *status_snapshot_cell()
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(snap.clone());
    Some(snap)
}

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let device_udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let device_auth = if device_udid.is_some() { "token" } else { "management" };
    let sidebridge = sidebridge_status(&state, device_udid.as_deref()).await;
    // 小助手下发的传输模式，手机端读此字段生效；未设过为 null。
    let transport = ops::transport_mode_for(&state.db, device_udid.as_deref()).await;
    let account = match first_account(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some((row, encrypted_spd)) = account else {
        let notices = ops::notices(&state, None).await;
        return Json(json!({
            "loggedIn": false, "account": null, "team": null,
            "deviceAuth": device_auth,
            "deviceTokenRequired": true,
            "sidebridge": sidebridge,
            "transport": transport,
            "version": ops::version_info(),
            "appIdUsage": notices["appIdUsage"].clone(),
            "backup": notices["backup"].clone(),
            "refreshFailures": notices["refreshFailures"].clone(),
            "notices": notices["messages"].clone(),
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
    let session_valid = snapshot.as_ref().map(|s| s.session_valid);
    let live_usage = snapshot.as_ref().and_then(|s| s.usage.clone());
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
        "account": { "appleID": auth::mask_email(&row.apple_id), "identifier": row.id },
        "team": team,
        "sessionValid": session_valid,
        "deviceAuth": device_auth,
        "deviceTokenRequired": true,
        "sidebridge": sidebridge,
        "transport": transport,
        "version": ops::version_info(),
        "appIdUsage": notices["appIdUsage"].clone(),
        "backup": notices["backup"].clone(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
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
}

fn profile_cache() -> &'static Mutex<HashMap<String, CachedProfile>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedProfile>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn profile_cache_key(apple_id: &str, team_id: Option<&str>, item: &RefreshItem) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        apple_id,
        team_id.unwrap_or(""),
        item.bundle_identifier,
        item.app_groups.join(","),
        item.entitlement_keys.join(",")
    )
}

fn cached_profile(key: &str) -> Option<String> {
    let mut cache = profile_cache().lock().unwrap_or_else(|p| p.into_inner());
    match cache.get(key) {
        Some(entry) if entry.valid_until > auth::now() => Some(entry.profile_b64.clone()),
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

fn store_cached_profile(key: String, profile_b64: String, profile_bytes: &[u8]) {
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
    let mut cache = profile_cache().lock().unwrap_or_else(|p| p.into_inner());
    cache.retain(|_, e| e.valid_until > auth::now());
    if cache.len() >= 256 && !cache.contains_key(&key) {
        if let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, e)| e.valid_until)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
    }
    cache.insert(
        key,
        CachedProfile {
            profile_b64,
            valid_until,
        },
    );
}

/// Drop cached signed packages. Called after any certificate
/// revocation: packages signed with a revoked certificate are dead.
pub(crate) fn clear_sign_cache(state: &AppState) {
    let _ = std::fs::remove_dir_all(sign_cache_dir(state));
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

async fn refresh_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = auth::require_device_auth(&state, &headers).await {
        return resp;
    }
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
        let bundle = item.bundle_identifier.trim();
        if bundle.is_empty()
            || bundle.len() > 255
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
    }

    let account = match first_account(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some((row, encrypted_spd)) = account else {
        return not_logged_in();
    };

    // Serve only minutes-old profiles from cache (duplicate-request
    // de-duplication); anything older is fetched fresh from Apple so
    // the profile expiry moves forward on every real refresh.
    let mut profiles: Vec<Option<Value>> = req
        .items
        .iter()
        .map(|item| {
            cached_profile(&profile_cache_key(&row.apple_id, row.team_id.as_deref(), item)).map(|profile_b64| {
                json!({
                    "bundleIdentifier": item.bundle_identifier,
                    "profileDataBase64": profile_b64,
                })
            })
        })
        .collect();
    if profiles.iter().all(|p| p.is_some()) {
        let profiles: Vec<Value> = profiles.into_iter().map(|p| p.unwrap()).collect();
        return Json(json!({ "profiles": profiles })).into_response();
    }

    let mut portal_guard = match auth::acquire_portal_lock().await {
        Ok(guard) => Some(guard),
        Err(_) => return auth::portal_busy_response(),
    };
    let mut session = match dev_session(&state, &row, &encrypted_spd).await {
        Ok(s) => s,
        Err(resp) => {
            ops::record_client_refresh_failure(&state.db, "刷新失败：开发者会话失效，请重新登录 Apple ID").await;
            return resp;
        }
    };
    let team = match fetch_team(&mut session, &row).await {
        Ok(t) => t,
        Err(resp) => {
            ops::record_client_refresh_failure(&state.db, "刷新失败：获取团队失败").await;
            return resp;
        }
    };

    // 刷新失败自动重试（有限次）：列 AppID / 下 profile 是最常见的
    // 瞬时失败点，各重试 3 次、间隔递增；最终失败才返回错误，
    // 失败状态经 /status 的 refreshFailures 与队列页可见。
    let mut existing = Vec::new();
    let mut list_err = None;
    for attempt in 1..=3u32 {
        match session.list_app_ids(&team, DeveloperDeviceType::Ios).await {
            Ok(resp) => {
                ops::record_app_id_usage(
                    &state.db,
                    resp.app_ids.len() as i64,
                    resp.max_quantity.map(|q| q as i64),
                    resp.available_quantity,
                )
                .await;
                existing = resp.app_ids;
                list_err = None;
                break;
            }
            Err(e) => {
                let retryable = is_transient_portal_error(&e.to_string());
                list_err = Some(e);
                if attempt < 3 && retryable {
                    // Backoff without holding the portal lock.
                    drop(portal_guard.take());
                    tokio::time::sleep(std::time::Duration::from_secs(2 * attempt as u64)).await;
                    match auth::acquire_portal_lock().await {
                        Ok(guard) => portal_guard = Some(guard),
                        Err(_) => return auth::portal_busy_response(),
                    }
                } else {
                    break;
                }
            }
        }
    }
    if let Some(e) = list_err {
        return refresh_failure(&state, "list app ids（已自动重试 3 次）", e).await;
    }

    for (index, item) in req.items.iter().enumerate() {
        if profiles[index].is_some() {
            continue;
        }
        let mut app_id = match existing
            .iter()
            .find(|a| a.identifier == item.bundle_identifier)
        {
            Some(found) => found.clone(),
            None => {
                let name = if item.name.is_empty() {
                    item.bundle_identifier.as_str()
                } else {
                    item.name.as_str()
                };
                match session
                    .add_app_id(&team, name, &item.bundle_identifier, DeveloperDeviceType::Ios)
                    .await
                {
                    Ok(created) => created,
                    Err(e) => {
                        return refresh_failure(
                            &state,
                            &format!("add app id {}", item.bundle_identifier),
                            e,
                        )
                        .await;
                    }
                }
            }
        };

        let wants_groups = !item.app_groups.is_empty()
            || item
                .entitlement_keys
                .iter()
                .any(|k| k == "com.apple.security.application-groups");
        if wants_groups {
            if let Err(e) = app_id.ensure_group_feature(&mut session, &team).await {
                return refresh_failure(&state, "enable app group feature", e).await;
            }
            for group_id in &item.app_groups {
                let group_name = if item.name.is_empty() {
                    item.bundle_identifier.as_str()
                } else {
                    item.name.as_str()
                };
                let group = match session
                    .ensure_app_group(&team, group_name, group_id, DeveloperDeviceType::Ios)
                    .await
                {
                    Ok(g) => g,
                    Err(e) => return refresh_failure(&state, &format!("ensure app group {group_id}"), e).await,
                };
                if let Err(e) = session
                    .assign_app_group(&team, &group, &app_id, DeveloperDeviceType::Ios)
                    .await
                {
                    return refresh_failure(&state, &format!("assign app group {group_id}"), e).await;
                }
            }
        }

        let mut profile = None;
        let mut profile_err = None;
        for attempt in 1..=3u32 {
            match session
                .download_team_provisioning_profile(&team, &app_id, DeveloperDeviceType::Ios)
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
                    if attempt < 3 && retryable {
                        drop(portal_guard.take());
                        tokio::time::sleep(std::time::Duration::from_secs(
                            2 * attempt as u64,
                        ))
                        .await;
                        match auth::acquire_portal_lock().await {
                            Ok(guard) => portal_guard = Some(guard),
                            Err(_) => return auth::portal_busy_response(),
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        let profile = match profile {
            Some(p) => p,
            None => {
                return refresh_failure(
                    &state,
                    &format!(
                        "download profile for {}（已自动重试 3 次）",
                        item.bundle_identifier
                    ),
                    profile_err.unwrap(),
                )
                .await;
            }
        };
        info!(
            "API refresh-profiles: {} -> profile {} ({} bytes)",
            item.bundle_identifier,
            profile.uuid,
            profile.encoded_profile.as_ref().len()
        );
        let profile_b64 = BASE64_STANDARD.encode(profile.encoded_profile.as_ref());
        store_cached_profile(
            profile_cache_key(&row.apple_id, row.team_id.as_deref(), item),
            profile_b64.clone(),
            profile.encoded_profile.as_ref(),
        );
        profiles[index] = Some(json!({
            "bundleIdentifier": item.bundle_identifier,
            "profileDataBase64": profile_b64,
        }));
    }

    let profiles: Vec<Value> = profiles.into_iter().map(|p| p.unwrap()).collect();
    Json(json!({ "profiles": profiles })).into_response()
}

// ---------------------------------------------------------------------------
// POST /sign, GET /sign/{jobId}, GET /sign/{jobId}/download
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SignJob {
    status: &'static str, // queued | running | done | failed
    error: Option<Value>,
    bundle_id: Option<String>,
    created_at: i64,
    dir: PathBuf,
    kind: &'static str, // "upload" | "sidebridge"
    udid: Option<String>,
    confirm_cert_risk: bool,
}

fn sign_jobs() -> &'static Arc<Mutex<HashMap<String, SignJob>>> {
    static JOBS: OnceLock<Arc<Mutex<HashMap<String, SignJob>>>> = OnceLock::new();
    JOBS.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

/// In-flight sign registry keyed by package cache key, registered
/// in the request handler BEFORE the certificate check: a duplicate
/// of a sign already running skips the cert check (which would
/// otherwise queue on the portal lock and fail portal_busy) and
/// dedupes onto the first sign's result instead.
fn sign_inflight() -> &'static Mutex<HashMap<String, usize>> {
    static INFLIGHT: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) struct SignInflightGuard {
    key: String,
    pub leader: bool,
}

pub(crate) fn register_sign_inflight(key: String) -> SignInflightGuard {
    let mut map = sign_inflight().lock().unwrap_or_else(|p| p.into_inner());
    let count = map.entry(key.clone()).or_insert(0);
    let leader = *count == 0;
    *count += 1;
    SignInflightGuard { key, leader }
}

fn sign_inflight_count(key: &str) -> usize {
    sign_inflight()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(key)
        .copied()
        .unwrap_or(0)
}

impl Drop for SignInflightGuard {
    fn drop(&mut self) {
        let mut map = sign_inflight().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// Remove orphaned job/session directories (restart leftovers,
/// expired wizard sessions) and enforce the sign-cache disk cap.
pub fn cleanup_orphan_dirs(state: &AppState) {
    let now = std::time::SystemTime::now();
    let known: std::collections::HashSet<PathBuf> = sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .map(|j| j.dir.clone())
        .collect();
    for (subdir, max_age_secs) in [("sign-jobs", 24 * 3600u64), ("onboard", 48 * 3600)] {
        let base = PathBuf::from(&state.config.storage.ipa_dir).join(subdir);
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() || known.contains(&path) {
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
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                total += if meta.is_dir() {
                    dir_size(&entry.path())
                } else {
                    meta.len()
                };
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

fn cleanup_expired_jobs() {
    let now = chrono::Utc::now().timestamp();
    let mut expired_dirs = Vec::new();
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|_, job| {
            let keep = now - job.created_at < SIGN_JOB_RETENTION_SECS;
            if !keep {
                expired_dirs.push(job.dir.clone());
            }
            keep
        });
    }
    for dir in expired_dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn set_job(job_id: &str, update: impl FnOnce(&mut SignJob)) {
    let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(job) = jobs.get_mut(job_id) {
        update(job);
    }
}

/// Read a multipart field with a hard byte cap (streamed, so an
/// oversized field is rejected without buffering it whole).
async fn read_field_capped(
    mut field: axum::extract::multipart::Field<'_>,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        match field.chunk().await {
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

async fn sign(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let udid = match auth::require_device_auth(&state, &headers).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    cleanup_expired_jobs();
    cleanup_orphan_dirs(&state);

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

    let mut ipa_path: Option<PathBuf> = None;
    let mut confirm_cert_risk = false;
    let mut field_count = 0usize;
    loop {
        field_count += 1;
        if field_count > 16 {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return bad_request("multipart fields too many");
        }
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return bad_request(format!("multipart error: {e}"));
            }
        };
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
                    match field.chunk().await {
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
                            if let Err(e) = file.write_all(&chunk).await {
                                let _ = tokio::fs::remove_dir_all(&dir).await;
                                return api_error(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "internal",
                                    format!("write input file: {e}"),
                                );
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
            "profiles" | "profile" => match read_field_capped(field, 1024 * 1024).await {
                Ok(bytes) => {
                    if serde_json::from_slice::<Value>(&bytes).is_err() {
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return bad_request("profiles field is not valid JSON");
                    }
                    let _ = tokio::fs::write(dir.join("profiles.json"), &bytes).await;
                }
                Err(e) => {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return bad_request(format!("profiles read error: {e}"));
                }
            },
            // Explicit confirmation that revoking an old certificate is
            // acceptable if the team is at its certificate limit.
            "confirmCertRisk" | "confirm_cert_risk" => {
                match read_field_capped(field, 64).await {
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
                if read_field_capped(field, 1024 * 1024).await.is_err() {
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
    let cache_key =
        ipa_cache_key(&account_row.apple_id, account_row.team_id.as_deref(), &ipa_path).await;
    if let Some(key) = &cache_key {
        if let Some(bundle_id) = sign_cache_hit(&state, key, &dir).await {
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
                    udid,
                    confirm_cert_risk,
                },
            );
            drop(jobs);
            return (
                StatusCode::ACCEPTED,
                Json(json!({ "jobId": job_id, "status": "done", "cached": true })),
            )
                .into_response();
        }
    }

    // Register in-flight BEFORE the cert check: a duplicate of a
    // sign already running is a follower and skips the check (it
    // dedupes onto the leader's result in sign_ipa).
    let inflight = register_sign_inflight(
        cache_key.clone().unwrap_or_else(|| format!("job:{job_id}")),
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
            },
        );
    }
    info!("API sign job {} queued", auth::mask_tail(&job_id));
    tokio::spawn(run_sign_job(
        state,
        job_id.clone(),
        ipa_path,
        dir,
        Some(inflight),
    ));

    (
        StatusCode::ACCEPTED,
        Json(json!({ "jobId": job_id, "status": "queued" })),
    )
        .into_response()
}

async fn run_sign_job(
    state: AppState,
    job_id: String,
    ipa_path: PathBuf,
    dir: PathBuf,
    _inflight: Option<SignInflightGuard>,
) {
    set_job(&job_id, |j| j.status = "running");
    let job = get_job(&job_id);
    let confirm_cert_risk = job.as_ref().map(|j| j.confirm_cert_risk).unwrap_or(false);
    // Self-resign always really signs; only plain uploads may reuse a
    // cached signed package.
    let use_cache = job.map(|j| j.kind != "sidebridge").unwrap_or(true);
    match sign_ipa(&state, &ipa_path, &dir, confirm_cert_risk, use_cache).await {
        Ok(bundle_id) => {
            info!(
                "API sign job {} done: {bundle_id}",
                auth::mask_tail(&job_id)
            );
            record_sb_resign(&state, &job_id, &bundle_id).await;
            set_job(&job_id, |j| {
                j.status = "done";
                j.bundle_id = Some(bundle_id);
            });
        }
        Err(message) => {
            warn!("API sign job {} failed: {}", auth::mask_tail(&job_id), auth::redact_sensitive(&message));
            let (_, code) = map_portal_error(&message);
            let message = auth::redact_sensitive(&message);
            set_job(&job_id, |j| {
                j.status = "failed";
                j.error = Some(json!({ "code": code, "message": message }));
            });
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
    if let Some(cached) = crate::server::onboard::cert_status_cached() {
        if let Some(count) = cached.get("certCount").and_then(|v| v.as_u64()) {
            if (count as usize) < FREE_TEAM_CERT_LIMIT {
                return Ok(false);
            }
        }
    }
    let _portal_guard = auth::acquire_portal_lock()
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
    if let Some(team_type) = team.r#type.as_deref() {
        if !team_type.to_lowercase().contains("free") {
            return Ok(false);
        }
    }
    Ok(match session.list_ios_certs(&team).await {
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

/// sha256 of account + team + IPA bytes: 同包同团队多设备只签一次；
/// 换团队/换包不命中。profile 覆盖团队已注册设备，新设备注册后
/// clear_portal_caches 会清掉缓存，不会拿旧 profile 糊弄新设备。
pub(crate) async fn ipa_cache_key(apple_id: &str, team_id: Option<&str>, ipa_path: &PathBuf) -> Option<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(ipa_path).await.ok()?;
    let mut hasher = Sha256::new();
    hasher.update(apple_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(team_id.unwrap_or("").as_bytes());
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
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    tokio::fs::write(&tmp, bytes).await?;
    match tokio::fs::rename(&tmp, path).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(e)
        }
    }
}

async fn sign_cache_hit(state: &AppState, key: &str, dir: &PathBuf) -> Option<String> {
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
    let bytes = tokio::fs::read(cache_dir.join("signed.ipa")).await.ok()?;
    write_atomic(&dir.join("signed.ipa"), &bytes).await.ok()?;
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
pub(crate) async fn sign_ipa(
    state: &AppState,
    ipa_path: &PathBuf,
    dir: &PathBuf,
    confirm_cert_risk: bool,
    use_cache: bool,
) -> Result<String, String> {
    let (row, encrypted_spd) = first_account(state)
        .await
        .map_err(|_| "failed to load account".to_string())?
        .ok_or_else(|| "not_logged_in: no Apple ID account stored".to_string())?;

    let cache_key = ipa_cache_key(&row.apple_id, row.team_id.as_deref(), ipa_path).await;
    if use_cache {
        if let Some(key) = &cache_key {
            if let Some(bundle_id) = sign_cache_hit(state, key, dir).await {
                return Ok(bundle_id);
            }
        }
    }

    // One portal operation at a time (signing included). A duplicate
    // of an in-flight sign waits for the first one's cache entry
    // instead of failing portal_busy; other work keeps the capped
    // queue wait.
    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
    let _portal_guard = loop {
        match auth::acquire_portal_lock().await {
            Ok(guard) => break guard,
            Err(e) => {
                // Follower of an in-flight duplicate (registered by
                // the handler before the cert check): wait for the
                // leader instead of failing portal_busy. Cache users
                // take the leader's result; self-resign signs fresh
                // once the leader finishes.
                if let Some(key) = &cache_key {
                    if sign_inflight_count(key) >= 2 {
                        let mut hit = None;
                        while tokio::time::Instant::now() < wait_deadline {
                            if use_cache {
                                if let Some(bundle_id) =
                                    sign_cache_hit(state, key, dir).await
                                {
                                    hit = Some(bundle_id);
                                    break;
                                }
                            }
                            if sign_inflight_count(key) <= 1 {
                                break; // leader done: sign ourselves
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        }
                        if let Some(bundle_id) = hit {
                            return Ok(bundle_id);
                        }
                        if tokio::time::Instant::now() >= wait_deadline {
                            return Err(e.to_string());
                        }
                        continue;
                    }
                }
                return Err(e.to_string());
            }
        }
    };
    if use_cache {
        if let Some(key) = &cache_key {
            if let Some(bundle_id) = sign_cache_hit(state, key, dir).await {
                return Ok(bundle_id);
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

    let teams = dev_session
        .list_teams()
        .await
        .map_err(|e| format!("list teams: {e}"))?;
    let team = pick_team(teams, row.team_id.as_deref());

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
            .build();

    // NOTE: no device registration here (the request carries no UDID);
    // the profile covers devices already registered on the team.
    let (signed_app_path, _special) = sideloader
        .sign_app(
            ipa_path.clone(),
            team,
            None::<fn(f32) -> std::future::Ready<()>>,
            None,
            None,
        )
        .await
        .map_err(|e| format!("sign_app: {e}"))?;

    let ipa_bytes = tokio::task::spawn_blocking(move || sideload::create_ipa(&signed_app_path))
        .await
        .map_err(|e| format!("zip task panicked: {e}"))?
        .map_err(|e| format!("create signed IPA: {e}"))?;

    let bundle_id = sideload::read_ipa_info(&ipa_bytes)
        .map(|info| info.bundle_id)
        .unwrap_or_default();

    write_atomic(&dir.join("signed.ipa"), &ipa_bytes)
        .await
        .map_err(|e| format!("write signed IPA: {e}"))?;

    if confirm_cert_risk {
        // This sign was allowed to revoke at the certificate limit;
        // whether it did is not reported back, so assume it may have
        // and drop everything cached under the old certificate set.
        clear_portal_caches(state);
    }
    if let Some(key) = &cache_key {
        let cache_dir = sign_cache_dir(state).join(key);
        if tokio::fs::create_dir_all(&cache_dir).await.is_ok() {
            // Atomic per file; signed_at.txt last as the commit marker
            // a cache hit checks first.
            let _ = write_atomic(&cache_dir.join("signed.ipa"), &ipa_bytes).await;
            let _ = write_atomic(&cache_dir.join("bundle_id.txt"), bundle_id.as_bytes()).await;
            let _ = write_atomic(
                &cache_dir.join("signed_at.txt"),
                auth::now().to_string().as_bytes(),
            )
            .await;
            enforce_sign_cache_cap(state);
        }
    }

    Ok(bundle_id)
}

fn get_job(job_id: &str) -> Option<SignJob> {
    cleanup_expired_jobs();
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(job_id)
        .cloned()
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
    match get_job(&job_id).filter(|job| job.udid.is_some() && job.udid == udid) {
        Some(job) => Json(json!({
            "jobId": job_id,
            "status": job.status,
            "error": job.error,
            "bundleId": job.bundle_id,
            "createdAt": job.created_at,
        }))
        .into_response(),
        None => api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            "sign job not found (unknown id, expired after 24h, or server restarted)",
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
    let Some(job) = get_job(&job_id).filter(|job| job.udid.is_some() && job.udid == udid) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            "sign job not found (unknown id, expired after 24h, or server restarted)",
        );
    };
    if job.status != "done" {
        return api_error(
            StatusCode::CONFLICT,
            "job_not_ready",
            format!("sign job is {}", job.status),
        );
    }
    match tokio::fs::read(job.dir.join("signed.ipa")).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"signed.ipa\"".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => api_error(
            StatusCode::GONE,
            "job_expired",
            "已签安装包已过期清理（保留 24 小时），请重新签名",
        ),
    }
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
    let req: ResignSbRequest = serde_json::from_slice(&body).unwrap_or(ResignSbRequest {
        confirm_cert_risk: false,
    });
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
    if tokio::fs::metadata(&ipa_path).await.is_err() {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "sidebridge_ipa_missing",
            "服务器上没有未签名的 SideBridge 安装包，请管理员先放好",
        );
    }
    cleanup_expired_jobs();
    cleanup_orphan_dirs(&state);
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
    // Duplicate concurrent self-resigns dedupe via the registry.
    let account_row = match first_account(&state).await {
        Ok(Some((row, _))) => Some(row),
        _ => None,
    };
    let inflight_key = match &account_row {
        Some(row) => {
            ipa_cache_key(&row.apple_id, row.team_id.as_deref(), &ipa_path)
                .await
                .unwrap_or_else(|| format!("job:{job_id}"))
        }
        None => format!("job:{job_id}"),
    };
    let inflight = register_sign_inflight(inflight_key);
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
                udid,
                // resign-sb already required confirmCertRisk=true above.
                confirm_cert_risk: true,
            },
        );
    }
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
    ));
    (
        StatusCode::ACCEPTED,
        Json(json!({ "jobId": job_id, "status": "queued" })),
    )
        .into_response()
}
