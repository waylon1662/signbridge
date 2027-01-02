//! Desktop-helper （小助手） API: the helper is the user's front door,
//! so it logs in with the portal admin password once and then drives
//! everything itself — no web wizard, no pairing code typed by hand.
//!
//!   POST /helper/api/login            {password} -> {token, expiresAt}
//!   POST /helper/api/admin/password   {currentPassword, newPassword}
//!                                     改管理员密码（旧密码验证+限流；
//!                                     初始密码也可改，改后旧令牌全失效）
//!   POST /helper/api/logout           revoke the presented token
//!   GET  /helper/api/status           account / devices / certs summary
//!                                     （含 transport 传输模式，未设 null）
//!   POST /helper/api/backup/ack       {lastBackupAt}「我已备份」
//!   POST /helper/api/settings/transport {transport: auto|direct|loopback}
//!                                     下发传输模式，手机读 /status 生效
//!   POST /helper/api/device-token/issue {udid, confirmRotate}
//!                                     给已配对完整的设备签发设备令牌
//!                                     （30 天滑动续期；已有令牌且未确认
//!                                     轮换回 409 token_already_issued）
//!   POST /helper/api/free-slots       {udid, used, sbInstalled}
//!                                     设备侧采集的免费名额真值上报
//!   POST /helper/api/onboard/sessions -> {sessionToken, code,
//!                                         helperToken, expiresAt}
//!   POST /helper/api/apple-login      {appleId, password}
//!                                     -> {loginKey, needs2fa, prompt, done}
//!   POST /helper/api/apple-login/2fa  {code} + X-Login-Key header
//!                                     (body loginKey also accepted)
//!                                     -> {done, needs2fa, prompt, error}
//!   GET  /helper/api/apple-login/status  X-Login-Key header
//!                                     (?loginKey= still accepted)
//!                                     -> {done, needs2fa, prompt, error}
//!        (no loginKey -> latest login's live progress + its loginKey)
//!   loginProgress: {attempt, maxAttempts/max_attempts, retrying,
//!        message, identities:[{attempt, clientInfo/client_info/
//!        clientInfoMasked/client_info_masked, userAgent/user_agent/
//!        userAgentMasked/user_agent_masked}]} (masked values only)
//!
//! Auth: `X-Helper-Admin-Token`, issued at login, hash-only in
//! `helper_admin_tokens`, 30-day expiry, revocable, and bound to the
//! admin password hash in force at issue time (changing the admin
//! password revokes all helper tokens). Login with the generated
//! initial password is allowed so first install is never blocked;
//! the login/status responses then carry `mustChangePassword: true`
//! so the helper can prompt the user to change it in the portal
//! (after which this token is revoked and the helper logs in again
//! with the new password). Scope is this API plus the
//! wizard steps the helper drives (state / register-team /
//! device-token / cert-status / sign-sb, still with X-Onboard-Token;
//! pairing upload keeps its session-token/code credential and now
//! also recognises this token as the administrator credential for
//! known-device recovery / pending-registration confirmation).
//! Web-portal management (devices/accounts/apps/queue/settings)
//! lives in `helper_admin` under `/helper/api/admin/*` with the
//! same token; destructive deletes there additionally require
//! the admin password in the body. The token still cannot
//! change the admin password or reach the
//! portal pages and Leptos server functions — the admin gate only
//! lets the header through on the paths listed in `admin::is_exempt`,
//! and every handler here verifies the token itself.
//!
//! `expiresAt` values are Unix epoch seconds. Errors are uniformly
//! `{error: {code, message}}` (Chinese message), except Apple-login
//! flow failures after a loginKey exists, which come back in the
//! `error` field of the 200 response as the contract specifies.
//! Passwords and 2FA codes are never stored or logged.

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tracing::info;

use crate::app::{LoginStep, TwoFactorAction, TwoFactorPrompt};
use crate::server::{admin, api, apple_login, auth, onboard, ops, state::AppState};

const TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/helper/api/login", post(login))
        .route("/helper/api/admin/password", post(admin_change_password))
        .route("/helper/api/logout", post(logout))
        .route("/helper/api/status", get(status))
        .route("/helper/api/backup/ack", post(backup_ack))
        .route("/helper/api/settings/transport", post(set_transport))
        .route("/helper/api/free-slots", post(report_free_slots))
        .route("/helper/api/device-token/revoke", post(revoke_device_token))
        .route("/helper/api/device-token/issue", post(issue_device_token))
        .route("/helper/api/onboard/sessions", post(onboard_session))
        .route("/helper/api/apple-login", post(apple_login_begin))
        .route("/helper/api/apple-login/2fa", post(apple_login_2fa))
        .route("/helper/api/apple-login/status", get(apple_login_status))
        .with_state(state)
}

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    auth::api_error(status, code, message)
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad_request", "请求格式不对"))
}

// ---------------------------------------------------------------------------
// Helper admin token issue / verify / revoke
// ---------------------------------------------------------------------------

fn presented_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-helper-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Verify the presented helper admin token; returns its row id.
/// Missing, unknown, expired, revoked, or issued under a previous
/// admin password all fail closed with 401.
pub(crate) async fn require_helper_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, Response> {
    let Some(token) = presented_token(headers) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "helper_admin_token_missing",
            "缺少小助手登录令牌，请先在小助手里登录",
        ));
    };
    // REV-16: a DB failure is an internal error (500), never a
    // disguised 401 — collapsing it told the helper to re-login
    // (which would fail the same way) and hid real DB outages.
    // The raw sqlx error is logged, never echoed to the client.
    let row = match sqlx::query(
        "SELECT id, admin_hash_fp FROM helper_admin_tokens \
         WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(auth::hash_hex(&token))
    .bind(auth::now())
    .fetch_optional(&state.db)
    .await
    {
        Ok(row) => row,
        Err(e) => {
            tracing::warn!("helper admin token lookup failed: {e}");
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "服务器内部错误，请稍后再试",
            ));
        }
    };
    let Some(row) = row else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "helper_admin_token_invalid",
            "小助手登录已失效，请重新登录",
        ));
    };
    let id: String = row.get("id");
    let issued_under: String = row.get("admin_hash_fp");
    if issued_under != admin::password_fingerprint() {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "helper_admin_token_invalid",
            "管理员密码已变更，小助手登录已失效，请重新登录",
        ));
    }
    // Throttled last-used stamp (status polling must not write per call).
    let _ = sqlx::query(
        "UPDATE helper_admin_tokens SET last_used_at = ? \
         WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)",
    )
    .bind(auth::now())
    .bind(&id)
    .bind(auth::now() - 60)
    .execute(&state.db)
    .await;
    Ok(id)
}

/// 日常接口调用方：管理员令牌（全权）或设备令牌（只限本机
/// UDID 范围）。手机日常路径（overview/settings/续签/装包/
/// 下载已签包/传输模式）两者都认，管理写操作仍只认管理员。
pub(crate) enum Caller {
    Admin,
    Device(String),
}

impl Caller {
    /// 设备令牌调用时返回其绑定的 UDID；管理员返回 None。
    pub(crate) fn device_udid(&self) -> Option<&str> {
        match self {
            Caller::Admin => None,
            Caller::Device(udid) => Some(udid),
        }
    }
}

pub(crate) fn presented_device_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        // 手机端也可能把设备令牌放 Authorization: Bearer；
        // handler 仍验真伪+本机范围，假令牌照样 401。
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// 管理员令牌优先；管理员令牌缺失/失效但带了有效设备令牌
/// 时按设备范围放行（手机同时带两个头，管理员临时令牌
/// 过期不该挡住日常续签）。两个都没有回管理员缺失错误，
/// 与既有口径一致；设备令牌不对回 device_token_invalid。
pub(crate) async fn require_admin_or_device(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Caller, Response> {
    if presented_token(headers).is_some() {
        match require_helper_admin(state, headers).await {
            Ok(_id) => return Ok(Caller::Admin),
            Err(admin_resp) => {
                if presented_device_token(headers).is_none() {
                    return Err(admin_resp);
                }
            }
        }
    }
    let Some(token) = presented_device_token(headers) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "helper_admin_token_missing",
            "缺少小助手登录令牌，请先在小助手里登录",
        ));
    };
    match auth::verify_device_token_result(state, &token).await {
        Ok(Some(udid)) => Ok(Caller::Device(udid)),
        Ok(None) => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "device_token_invalid",
            "设备令牌不对、已过期或已被更换，请在小助手里重新签发并填进 SideBridge",
        )),
        Err(e) => {
            tracing::warn!("device token verification DB error: {}", auth::redact_sensitive(&e));
            Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "device_token_check_failed",
                "服务器暂时无法校验设备令牌，请稍后重试",
            ))
        }
    }
}

/// 设备范围校验：管理员恒过；设备令牌只能动自己 UDID 的
/// 设备/应用/任务，越界 403 device_token_udid_mismatch。
pub(crate) fn require_device_scope(caller: &Caller, target_udid: &str) -> Result<(), Response> {
    let Some(udid) = caller.device_udid() else {
        return Ok(());
    };
    let same = auth::normalize_udid(udid)
        .zip(auth::normalize_udid(target_udid))
        .is_some_and(|(a, b)| a == b);
    if same {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::FORBIDDEN,
            "device_token_udid_mismatch",
            "设备令牌只能操作本机，不能操作其他设备",
        ))
    }
}

/// Wizard-step gate: portal login (web wizard, unchanged) or a valid
/// helper admin token (desktop helper). With no helper header the
/// error is exactly the old portal-login one.
pub(crate) async fn require_portal_or_helper_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), Response> {
    if auth::portal_logged_in(headers).await {
        return Ok(());
    }
    if presented_token(headers).is_none() {
        return auth::require_portal_login(headers).await;
    }
    require_helper_admin(state, headers).await.map(|_| ())
}

/// E-1 / SB-SRV-04 口径 for destructive onboard operations
/// (recovery confirmation, pairing confirmation, team
/// registration, device-token issue/rotate, sign-sb): the
/// management channel or a proxy identity alone is NOT
/// enough — a tailnet peer or rebound browser must not
/// revoke tokens / overwrite pairings / trigger signing.
/// Only the strict built-in admin login (cookie/Basic/header,
/// exactly `admin_logged_in`) or a verified helper-admin
/// token counts; the helper token is minted only after an
/// admin-password login and is bound to the password hash,
/// so it is the same trust root, not a weaker channel. A
/// presented-but-invalid helper token fails closed instead
/// of degrading to the cookie check.
pub(crate) async fn require_strict_admin_or_helper_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), Response> {
    if presented_token(headers).is_some() {
        return require_helper_admin(state, headers).await.map(|_| ());
    }
    if admin::admin_logged_in(headers).await {
        return Ok(());
    }
    Err(api_error(
        StatusCode::UNAUTHORIZED,
        "admin_login_required",
        "这个操作需要先用管理员密码登录门户（仅管理通道/代理身份不够），或在小助手里用管理员密码登录",
    ))
}

#[derive(Deserialize)]
struct LoginRequest {
    password: String,
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let req: LoginRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.password.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "请输入管理员密码");
    }
    if req.password.len() > 1024 {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "管理员密码太长");
    }
    let bucket = format!("helper-login:{}", auth::client_ip(&headers));
    if !admin::password_recently_verified(&req.password)
        && !auth::rate_limit_reserve(&bucket, 10, 600)
    {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "尝试太多次，请稍后再试",
        );
    }
    // Bind the token to the password fingerprint in force BEFORE
    // verification: reading it after would let a password change
    // racing this login bind the token to the NEW fingerprint,
    // surviving the very change that should revoke it.
    let issued_under = admin::password_fingerprint();
    // Snapshot with the fingerprint: a racing password change is
    // rejected below, so this flag always matches the issued token.
    // The initial password may exchange for a token (first install
    // must not be blocked); the flag tells the helper to prompt a
    // portal password change, which revokes this token via the
    // fingerprint binding.
    let must_change = admin::must_change_password();
    if !admin::verify_password_async(&req.password).await {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "admin_password_wrong",
            "管理员密码不对",
        );
    }
    if admin::password_fingerprint() != issued_under {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "admin_password_changed",
            "管理员密码刚被修改，请用新密码重新登录",
        );
    }
    // Shared IP bucket is not cleared on success: behind NAT/a
    // proxy, one user's correct login must not reset another
    // attacker's guessing budget from the same address.
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let now = auth::now();
    let expires_at = now + TOKEN_TTL_SECS;
    // Opportunistic cleanup so the table cannot grow without bound.
    let _ = sqlx::query(
        "DELETE FROM helper_admin_tokens WHERE expires_at <= ? \
         OR (revoked_at IS NOT NULL AND revoked_at < ? - 30 * 86400)",
    )
        .bind(now)
        .bind(now)
        .execute(&state.db)
        .await;
    let inserted = sqlx::query(
        "INSERT INTO helper_admin_tokens \
         (id, token_hash, admin_hash_fp, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(auth::hash_hex(&token))
    .bind(&issued_under)
    .bind(now)
    .bind(expires_at)
    .execute(&state.db)
    .await;
    if let Err(e) = inserted {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
    }
    info!("Helper admin token issued (expires in 30 days)");
    Json(json!({
        "token": token,
        "expiresAt": expires_at,
        "expiresInSecs": TOKEN_TTL_SECS,
        "mustChangePassword": must_change,
        "serverTime": auth::now(),
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
    confirm_password: Option<String>,
}

/// 改管理员密码：旧密码就是凭证（同门户 /admin/password 口径），
/// 所以初始密码状态下没令牌也能改——从零部署不用先开门户。
/// 限流在 admin::change_password 里（10 次/10 分钟/IP）。
/// 改完指纹变化，全部小助手令牌失效，前端引导用新密码重登。
async fn admin_change_password(headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let req: ChangePasswordRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.current_password.is_empty() || req.new_password.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "旧密码和新密码都要填");
    }
    if let Some(confirm) = &req.confirm_password {
        if confirm != &req.new_password {
            return api_error(StatusCode::BAD_REQUEST, "password_mismatch", "两次输入的新密码不一致");
        }
    }
    let bucket = format!("admin-change:{}", auth::client_ip(&headers));
    match admin::change_password(&req.current_password, &req.new_password, &bucket).await {
        Ok(()) => Json(json!({"ok": true, "reloginRequired": true})).into_response(),
        Err(admin::ChangePasswordError::WrongCurrent) => api_error(
            StatusCode::UNAUTHORIZED, "admin_password_wrong", "旧密码不对"),
        Err(admin::ChangePasswordError::TooShort) => api_error(
            StatusCode::BAD_REQUEST, "password_too_short", "新密码至少 12 位"),
        Err(admin::ChangePasswordError::SameAsCurrent) => api_error(
            StatusCode::BAD_REQUEST, "password_same", "新密码不能跟旧密码一样"),
        Err(admin::ChangePasswordError::TooLong) => api_error(
            StatusCode::BAD_REQUEST, "bad_request", "密码太长"),
        Err(admin::ChangePasswordError::RateLimited) => api_error(
            StatusCode::TOO_MANY_REQUESTS, "rate_limited", "尝试太多次，请稍后再试"),
        Err(admin::ChangePasswordError::Io) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR, "internal", "改密失败，服务器写不进密码文件"),
    }
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    // 只有设备令牌时没有管理员令牌可撤销，直接成功（手机
    // 重新锁定只清管理员临时令牌，设备令牌保留日常用）。
    if presented_token(&headers).is_none() && presented_device_token(&headers).is_some() {
        return match require_admin_or_device(&state, &headers).await {
            Ok(_) => Json(json!({ "ok": true })).into_response(),
            Err(resp) => resp,
        };
    }
    let id = match require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    match sqlx::query("UPDATE helper_admin_tokens SET revoked_at = ? WHERE id = ?")
        .bind(auth::now())
        .bind(&id)
        .execute(&state.db)
        .await
    {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Status summary
// ---------------------------------------------------------------------------

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_helper_admin(&state, &headers).await {
        return resp;
    }
    let account_row = match api::first_account(&state).await {
        Ok(a) => a.map(|(row, _)| row),
        Err(resp) => return resp,
    };
    // Account row with a missing session blob still exists: report
    // it (masked) with sessionMissing instead of "no account".
    let session_missing = account_row.is_none();
    let account_row = match account_row {
        Some(row) => Some(row),
        None => api::primary_account_row(&state).await,
    };
    let account = account_row.as_ref().map(|row| row.apple_id.clone());
    let account_count = crate::server::db::account_count(&state.db).await;

    // Devices from the devices table, unioned with pairing-only UDIDs
    // (lockdown uploaded, no rppairing row yet).
    let mut pairing_types: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let pairing_rows = match sqlx::query(
        "SELECT udid, pairing_type FROM device_pairings ORDER BY udid, pairing_type",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("读取设备配对失败：{e}"),
            )
        }
    };
    for row in &pairing_rows {
        let udid: String = row.get("udid");
        let pairing_type: String = row.get("pairing_type");
        pairing_types.entry(udid).or_default().push(pairing_type);
    }
    let device_rows = match sqlx::query("SELECT udid, name FROM devices ORDER BY name")
        .fetch_all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("读取设备列表失败：{e}"),
            )
        }
    };
    let free_slots = ops::free_slots_all(&state.db).await;
    let mut devices: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for row in &device_rows {
        let udid: String = row.get("udid");
        let name: String = row.get("name");
        seen.insert(udid.clone());
        let report = auth::normalize_udid(&udid)
            .and_then(|u| free_slots.get(&u));
        devices.push(json!({
            "udid": udid,
            "udidTail": auth::mask_tail(&udid),
            "name": name,
            "pairingTypes": pairing_types.get(&udid).cloned().unwrap_or_default(),
            "freeSlotsUsed": report.map(|r| json!(r.used)).unwrap_or(Value::Null),
            "freeSlots": ops::free_slots_value(report),
        }));
    }
    let mut pairing_only: Vec<&String> =
        pairing_types.keys().filter(|u| !seen.contains(*u)).collect();
    pairing_only.sort();
    for udid in pairing_only {
        let report = auth::normalize_udid(udid)
            .and_then(|u| free_slots.get(&u));
        devices.push(json!({
            "udid": udid,
            "udidTail": auth::mask_tail(udid),
            "name": format!("设备 {}", auth::mask_tail(udid)),
            "pairingTypes": pairing_types.get(udid).cloned().unwrap_or_default(),
            "freeSlotsUsed": report.map(|r| json!(r.used)).unwrap_or(Value::Null),
            "freeSlots": ops::free_slots_value(report),
        }));
    }

    let (cert_count, cert_limit, cert_error) = match &account_row {
        Some(row) if !session_missing => cert_summary(&state, &row.id).await,
        _ => (Value::Null, Value::Null, None),
    };
    let latest = apple_login::latest_login(&state).await;
    ops::backfill_installed_from_jobs(&state.db).await;
    let live = crate::server::api::live_app_id_usage(&state).await;
    let notices = ops::notices(&state, live).await;
    let transport = ops::transport_mode(&state.db).await;
    Json(json!({
        "mustChangePassword": admin::must_change_password(),
        "appleIdLoggedIn": account.is_some() && !session_missing,
        "sessionMissing": session_missing && account.is_some(),
        "appleId": account.as_deref().map(auth::mask_email),
        "primary": true,
        "accountCount": account_count,
        "loginKey": latest.as_ref().map(|l| l.key.clone()),
        "loginProgress": latest.as_ref().map(|l| apple_login::login_progress_json(&l.progress)),
        "devices": devices,
        // freeSlotsUsed is per-device (helper-reported, see
        // devices[].freeSlots). The top-level mirror is only set
        // when exactly one device is listed and it has a report,
        // so a count is never attributed to the wrong device;
        // otherwise explicit unknown, never fabricated.
        "freeSlotsUsed": top_free_slots_used(&devices),
        "freeSlots": top_free_slots(&devices),
        "certCount": cert_count,
        "certLimit": cert_limit,
        "certError": cert_error,
        "transport": transport,
        "version": ops::version_info(),
        "appIdUsage": notices["appIdUsage"].clone(),
        "backup": notices["backup"].clone(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

/// Free-account sideload slots (max 3 installed apps per
/// device) are a DEVICE-side fact: they count every sideloaded
/// app on that device, whoever signed/installed it. The server
/// cannot derive it — `apps` rows only record what this server
/// installed, `appIdUsage` is the Apple-ID AppID quota (a
/// different limit). BridgeHelper collects the real count on
/// the USB-connected device (InstallationProxy, development-
/// signed apps) and reports it per UDID via
/// POST /helper/api/free-slots; until then the contract stays
/// explicit unknown (used null + known false).
fn top_free_slots(devices: &[Value]) -> Value {
    if devices.len() == 1 {
        if let Some(v) = devices[0].get("freeSlots") {
            return v.clone();
        }
    }
    json!({
        "used": Value::Null,
        "known": false,
        "limit": 3,
        "reason": "免费名额按设备上报，看 devices 里对应设备的 freeSlots；小助手检测设备后会上报真实值",
    })
}

fn top_free_slots_used(devices: &[Value]) -> Value {
    if devices.len() == 1 {
        if let Some(v) = devices[0].get("freeSlotsUsed") {
            return v.clone();
        }
    }
    Value::Null
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FreeSlotsRequest {
    udid: String,
    used: i64,
    #[serde(default)]
    sb_installed: bool,
}

/// Helper-reported device-side free-slot count. Admin-token
/// gated like every helper write; the UDID must be well-formed
/// and the count sane, receipt time is server-stamped.
async fn report_free_slots(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    if !auth::rate_limit_ok(&format!("free-slots:helper:{token_id}"), 60, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "上报太频繁，稍后再试",
        );
    }
    let req: FreeSlotsRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if !(0..=99).contains(&req.used) {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "已用名额数值不对");
    }
    match ops::record_free_slots(&state.db, &req.udid, req.used, req.sb_installed).await {
        Ok(report) => Json(json!({
            "ok": true,
            "freeSlotsUsed": report.used,
            "freeSlots": ops::free_slots_value(Some(&report)),
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, "bad_request", e),
    }
}

/// Cert count/limit via the wizard's cert-status logic. A busy portal
/// queue or an Apple-side failure degrades to nulls + certError
/// instead of failing the whole status (and never stalls status
/// polling behind a signing job for the full queue wait).
pub(crate) async fn cert_summary(state: &AppState, account_id: &str) -> (Value, Value, Option<String>) {
    if let Some(cached) = onboard::cert_status_cached_for(account_id) {
        return (
            cached.get("certCount").cloned().unwrap_or(Value::Null),
            cached.get("certLimit").cloned().unwrap_or(Value::Null),
            None,
        );
    }
    // Probe only: the guard drops at the semicolon, before the query.
    let portal_busy = auth::try_acquire_portal_lock().is_none();
    if portal_busy {
        // 门户忙也先给上次真值，别横杠。
        if let Some(cached) = onboard::cert_status_stale_for(account_id) {
            return (
                cached.get("certCount").cloned().unwrap_or(Value::Null),
                cached.get("certLimit").cloned().unwrap_or(Value::Null),
                None,
            );
        }
        return (
            Value::Null,
            Value::Null,
            Some(auth::PORTAL_BUSY_MESSAGE.to_string()),
        );
    }
    // Bounded probe: even after the portal-free check above, the
    // cert query can queue behind another cert query / portal work;
    // helper status polling must never stall for the full queue wait.
    match tokio::time::timeout(
        std::time::Duration::from_secs(20),
        onboard::cert_status_value(state),
    )
    .await
    {
        Ok(Ok(value)) => (
            value.get("certCount").cloned().unwrap_or(Value::Null),
            value.get("certLimit").cloned().unwrap_or(Value::Null),
            None,
        ),
        _ => match onboard::cert_status_stale_for(account_id) {
            // 查苹果超时先给上次真值，别横杠；下次刷新再更新。
            Some(cached) => (
                cached.get("certCount").cloned().unwrap_or(Value::Null),
                cached.get("certLimit").cloned().unwrap_or(Value::Null),
                None,
            ),
            None => (
                Value::Null,
                Value::Null,
                Some("证书状态查询失败，稍后重试".to_string()),
            ),
        },
    }
}

// ---------------------------------------------------------------------------
// Onboard session for the helper-driven wizard flow
// ---------------------------------------------------------------------------

async fn onboard_session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let token_id = match require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // Quota per helper token (session identity), not per IP.
    if !auth::rate_limit_ok(&format!("session:helper:{token_id}"), 30, 3600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "创建向导会话太频繁，稍后再试",
        );
    }
    let created = match onboard::create_onboard_session(&state).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // The existing scoped onboard helper credential (state poll +
    // package download), same token code-verify / pairing upload
    // would hand out. `code` is for internal pairing-upload use; the
    // helper does not display it.
    let (helper_token, _helper_expires_in) =
        match onboard::issue_helper_token(&state, &created.id).await {
            Ok(v) => v,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e),
        };
    Json(json!({
        "sessionId": created.id,
        "sessionToken": created.token,
        "code": created.code,
        "helperToken": helper_token,
        "expiresAt": created.expires_at,
        "pairingCodeExpiresAt": created.expires_at - onboard::SESSION_TTL_SECS + onboard::PAIRING_UPLOAD_WINDOW_SECS,
        "serverTime": auth::now(),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Apple ID login (shared core with the portal account page)
// ---------------------------------------------------------------------------

fn prompt_json(prompt: &TwoFactorPrompt) -> Value {
    json!({
        "unknown": prompt.unknown,
        "sms": prompt.sms,
        "numbers": prompt.numbers.iter().map(|n| json!({
            "id": n.id,
            "number": n.number,
            "lastTwoDigits": n.last_two_digits,
        })).collect::<Vec<_>>(),
        "selectedNumberId": prompt.selected_number_id,
    })
}

fn step_fields(step: &LoginStep) -> (bool, bool, Value) {
    match step {
        LoginStep::Complete { .. } => (true, false, Value::Null),
        LoginStep::TwoFactor { prompt, .. } => (false, true, prompt_json(prompt)),
        LoginStep::Pending { .. } | LoginStep::Failed { .. } => {
            (false, false, Value::Null)
        }
    }
}

fn progress_json(progress: &crate::app::LoginProgress) -> Value {
    apple_login::login_progress_json(progress)
}

async fn backup_ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = require_helper_admin(&state, &headers).await {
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransportRequest {
    #[serde(default)]
    transport: Option<String>,
    // 兼容字段名 transportMode / transport_mode，主字段是 transport。
    #[serde(default, alias = "transportMode")]
    transport_mode: Option<String>,
    // Optional target device; absent = global default for all.
    #[serde(default)]
    udid: Option<String>,
    #[serde(default)]
    device_udid: Option<String>,
}

#[derive(Deserialize)]
struct RevokeTokenRequest {
    udid: String,
}

/// Revoke a device's token from the helper (lost/replaced phone).
async fn revoke_device_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = require_helper_admin(&state, &headers).await {
        return resp;
    }
    let req: RevokeTokenRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(udid) = auth::normalize_udid(&req.udid) else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "udid 格式不对");
    };
    match auth::revoke_device_token(&state, &udid).await {
        Ok(revoked) => Json(json!({ "ok": true, "revoked": revoked })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueDeviceTokenRequest {
    udid: String,
    #[serde(default, alias = "confirm_rotate")]
    confirm_rotate: bool,
}

/// POST /helper/api/device-token/issue — 小助手给已接入设备
/// 签发设备令牌（手机日常接口用，30 天滑动续期）。只认
/// 管理员令牌；设备须已存在且双配对（lockdown+rppairing，
/// 老设备 devices.pairing_blob 算 rppairing）齐全；已有
/// 有效令牌且 confirmRotate=false 回 409 不覆盖，确认
/// 轮换后旧令牌立即失效。明文只回这一次。
async fn issue_device_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = require_helper_admin(&state, &headers).await {
        return resp;
    }
    let req: IssueDeviceTokenRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(udid) = auth::normalize_udid(&req.udid) else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "udid 格式不对");
    };
    let device = match sqlx::query(
        "SELECT udid, pairing_blob FROM devices WHERE upper(udid) = ?",
    )
    .bind(&udid)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "device_not_registered",
                "这台设备还没接入服务器，先在小助手里完成添加设备",
            )
        }
        Err(e) => {
            tracing::warn!("device-token issue device lookup failed: {e}");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "服务器内部错误，请稍后再试",
            );
        }
    };
    let pairing_types: Vec<String> = match sqlx::query_scalar(
        "SELECT pairing_type FROM device_pairings WHERE upper(udid) = ?",
    )
    .bind(&udid)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("device-token issue pairing lookup failed: {e}");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "服务器内部错误，请稍后再试",
            );
        }
    };
    let has_lockdown = pairing_types.iter().any(|t| t == "lockdown");
    let legacy_blob: Vec<u8> = device.get("pairing_blob");
    let has_rppairing =
        pairing_types.iter().any(|t| t == "rppairing") || !legacy_blob.is_empty();
    if !has_lockdown || !has_rppairing {
        let missing = match (has_lockdown, has_rppairing) {
            (false, false) => "lockdown 与 rppairing 配对都缺",
            (false, true) => "缺 lockdown 配对",
            _ => "缺 rppairing 配对",
        };
        return api_error(
            StatusCode::CONFLICT,
            "pairing_incomplete",
            format!("这台设备配对不完整（{missing}），先在小助手里补齐配对再签发令牌"),
        );
    }
    match auth::issue_device_token(&state, &udid, req.confirm_rotate).await {
        Ok(Some(token)) => {
            let mut resp = Json(json!({
                "ok": true,
                "deviceToken": token,
                "udidTail": auth::mask_tail(&udid),
                "expiresInDays": auth::DEVICE_TOKEN_TTL_SECS / 86400,
            }))
            .into_response();
            resp.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            resp
        }
        Ok(None) => api_error(
            StatusCode::CONFLICT,
            "token_already_issued",
            "这台设备已有令牌；重新生成会让旧令牌失效，确认后带 confirmRotate=true 再提交",
        ),
        Err(e) => {
            tracing::warn!("device-token issue failed: {}", auth::redact_sensitive(&e));
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "服务器内部错误，请稍后再试",
            )
        }
    }
}

/// 传输模式下发：全局存 ops_state，手机端读 /status 的 transport
/// 生效，小助手 status 也回同一字段对齐显示。
async fn set_transport(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let caller = match require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: TransportRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let raw = req.transport.or(req.transport_mode).unwrap_or_default();
    let Some(mode) = ops::normalize_transport(&raw) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "传输模式不对，只能是 auto、direct 或 loopback",
        );
    };
    let udid = match req.udid.or(req.device_udid) {
        Some(raw) if !raw.trim().is_empty() => match auth::normalize_udid(&raw) {
            Some(u) => Some(u),
            None => {
                return api_error(StatusCode::BAD_REQUEST, "bad_request", "udid 格式不对")
            }
        },
        _ => None,
    };
    // 设备令牌只能改本机传输模式：未带 udid 时落到本机，
    // 带了别人的 udid 拒绝；管理员不带 udid 仍是全局默认。
    let udid = match (caller.device_udid(), udid) {
        (Some(own), None) => auth::normalize_udid(own),
        (Some(_), Some(target)) => {
            if let Err(resp) = require_device_scope(&caller, &target) {
                return resp;
            }
            Some(target)
        }
        (None, target) => target,
    };
    if let Err(e) = ops::set_transport_mode_for(&state.db, udid.as_deref(), mode).await {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e);
    }
    info!("Transport mode set to {mode} via helper");
    Json(json!({ "ok": true, "transport": mode, "udid": udid })).into_response()
}

fn step_response(step: &LoginStep) -> Response {
    let (done, needs_2fa, prompt) = step_fields(step);
    let progress = progress_json(step.progress());
    let (finished, error) = match step {
        LoginStep::Complete { .. } => (true, Value::Null),
        LoginStep::Failed { message, .. } => {
            (true, json!(auth::redact_sensitive(message)))
        }
        _ => (false, Value::Null),
    };
    Json(json!({
        "done": done,
        "finished": finished,
        "needs2fa": needs_2fa,
        "prompt": prompt,
        "error": error,
        "message": auth::redact_sensitive(&step.progress().message),
        "loginProgress": progress,
    }))
    .into_response()
}

/// Terminal failure still carries the final progress (attempts +
/// masked identities), never an empty loginProgress.
fn step_error(message: String) -> Response {
    step_error_with(message, None)
}

fn step_error_with(
    message: String,
    progress: Option<&crate::app::LoginProgress>,
) -> Response {
    Json(json!({
        "done": false,
        "finished": true,
        "needs2fa": false,
        "prompt": Value::Null,
        "error": auth::redact_sensitive(&message),
        "message": auth::redact_sensitive(&message),
        "loginProgress": progress.map(progress_json).unwrap_or(Value::Null),
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppleLoginRequest {
    apple_id: String,
    password: String,
}

async fn apple_login_begin(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: AppleLoginRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let apple_id = req.apple_id.trim().to_lowercase();
    if apple_id.is_empty() || req.password.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "请填写 Apple ID 和密码",
        );
    }
    if apple_id.len() > 254 || req.password.len() > 1024 {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "Apple ID 或密码太长");
    }
    if !auth::rate_limit_ok(&format!("apple-login:helper:{token_id}"), 10, 600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Apple ID 登录尝试太频繁，稍后再试",
        );
    }
    // Password goes straight into the login core; never stored/logged.
    match apple_login::begin_login(&state, apple_id, req.password).await {
        Ok((login_key, step)) => {
            let (done, needs_2fa, prompt) = step_fields(&step);
            Json(json!({
                "loginKey": login_key,
                "needs2fa": needs_2fa,
                "prompt": prompt,
                "done": done,
                "message": auth::redact_sensitive(&step.progress().message),
                "loginProgress": progress_json(step.progress()),
            }))
            .into_response()
        }
        // Pre-spawn failure (no loginKey exists): never attach a
        // previous login's terminal progress to this error.
        Err(message) => step_error(message),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppleLogin2faRequest {
    #[serde(default, alias = "login_key")]
    login_key: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    number_id: Option<u32>,
}

async fn apple_login_2fa(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    if !auth::rate_limit_ok(&format!("apple-2fa:helper:{token_id}"), 60, 600) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "双重认证操作太频繁，稍后再试",
        );
    }
    let req: AppleLogin2faRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // X-Login-Key header is the primary channel; body loginKey
    // remains accepted for older helpers.
    let login_key = headers
        .get("x-login-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| req.login_key.clone().filter(|s| !s.trim().is_empty()));
    let Some(login_key) = login_key else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "缺少 X-Login-Key 头（或 body loginKey）",
        );
    };
    let action = match req.action.as_deref() {
        Some("abort") => TwoFactorAction::Abort,
        Some("resend") => TwoFactorAction::ResendCode,
        Some("sendToDevices") => TwoFactorAction::SendToDevices,
        Some("sendSms") => match req.number_id {
            Some(id) => TwoFactorAction::SendSms(id),
            None => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "短信发送需要 numberId",
                )
            }
        },
        Some("submit") | None => match req.code.as_deref().map(str::trim) {
            Some(code) if !code.is_empty() => TwoFactorAction::SubmitCode(code.to_string()),
            _ => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "请提供验证码，或 action:\"abort\" 取消",
                )
            }
        },
        Some(_) => {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "action 不支持")
        }
    };
    match apple_login::submit_two_factor(&state, login_key, action).await {
        Ok(step) => step_response(&step),
        Err(message) => step_error(message),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppleLoginStatusQuery {
    #[serde(default, alias = "login_key")]
    login_key: Option<String>,
}

async fn apple_login_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AppleLoginStatusQuery>,
) -> Response {
    if let Err(resp) = require_helper_admin(&state, &headers).await {
        return resp;
    }
    let header_key = headers
        .get("x-login-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let Some(login_key) = header_key.or_else(|| q.login_key.filter(|s| !s.trim().is_empty()))
    else {
        // 无 loginKey：返回最近一次登录的实时进度或终局（done/error +
        // 进度）；从未登录也给终局，调用方不会永远轮询“进行中”。
        return match apple_login::latest_login(&state).await {
            Some(latest) => Json(json!({
                "loginKey": latest.key,
                "done": latest.done,
                "finished": latest.done || latest.error.is_some(),
                "needs2fa": latest.prompt.is_some(),
                "prompt": latest.prompt.as_ref().map(prompt_json).unwrap_or(Value::Null),
                "error": latest.error.as_deref().map(auth::redact_sensitive),
                "message": auth::redact_sensitive(&latest.progress.message),
                "loginProgress": progress_json(&latest.progress),
            }))
            .into_response(),
            None => Json(json!({
                "loginKey": Value::Null,
                "done": false,
                "finished": true,
                "needs2fa": false,
                "prompt": Value::Null,
                "error": Value::Null,
                "message": "无进行中的登录",
                "loginProgress": Value::Null,
            }))
            .into_response(),
        };
    };
    let snapshot = apple_login::login_progress(&state, &login_key).await;
    match apple_login::poll_login(&state, login_key.clone()).await {
        Ok(step) => step_response(&step),
        Err(message) => {
            let terminal = apple_login::login_terminal(&login_key);
            let progress = terminal
                .as_ref()
                .map(|t| &t.progress)
                .or(snapshot.as_ref());
            step_error_with(message, progress)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_slots_top_level_never_misattributes() {
        // No device / several devices: explicit unknown, never a
        // number borrowed from another device.
        for devices in [vec![], vec![
            json!({"freeSlotsUsed": 3, "freeSlots": {"used": 3, "known": true}}),
            json!({"freeSlotsUsed": 0, "freeSlots": {"used": 0, "known": true}}),
        ]] {
            assert_eq!(top_free_slots_used(&devices), Value::Null);
            assert_eq!(top_free_slots(&devices)["known"], json!(false));
        }
        // Exactly one device with a report: mirror it.
        let one = vec![json!({
            "freeSlotsUsed": 2,
            "freeSlots": {"used": 2, "known": true, "reportedAt": 7},
        })];
        assert_eq!(top_free_slots_used(&one), json!(2));
        assert_eq!(top_free_slots(&one)["used"], json!(2));
        // One device, never reported: stays unknown.
        let unreported = vec![json!({
            "freeSlotsUsed": Value::Null,
            "freeSlots": ops::free_slots_value(None),
        })];
        assert_eq!(top_free_slots_used(&unreported), Value::Null);
        assert_eq!(top_free_slots(&unreported)["known"], json!(false));
    }

    #[tokio::test]
    async fn require_helper_admin_db_error_is_500_not_401() {
        // Pool without the helper_admin_tokens table: the lookup
        // fails with a DB error, which must surface as a generic
        // 500 (REV-16), not as an invalid-token 401, and must not
        // echo the raw sqlx error text.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let (job_tx, _job_rx) = tokio::sync::mpsc::channel(1);
        let state = AppState::new(
            pool,
            crate::server::config::Config::default(),
            [7u8; 32],
            job_tx,
            "https://ani.example.com".to_string(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-helper-admin-token", "some-token".parse().unwrap());
        let resp = require_helper_admin(&state, &headers).await.unwrap_err();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("\"internal\""), "body: {text}");
        assert!(!text.contains("helper_admin_tokens"), "body: {text}");
        assert!(!text.contains("no such table"), "body: {text}");
    }
    async fn test_state() -> AppState {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        for ddl in [
            "CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT, udid TEXT UNIQUE, \
             ip TEXT, port INTEGER, pairing_blob BLOB, last_seen INTEGER, \
             discovery TEXT, mdns_ip TEXT, mdns_seen_at INTEGER)",
            "CREATE TABLE device_pairings (udid TEXT, pairing_type TEXT, \
             pairing_blob BLOB, updated_at INTEGER, PRIMARY KEY (udid, pairing_type))",
            "CREATE TABLE device_tokens (udid TEXT PRIMARY KEY, token_hash TEXT, \
             created_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, \
             expires_at INTEGER)",
            "CREATE TABLE helper_admin_tokens (id TEXT PRIMARY KEY, token_hash TEXT, \
             admin_hash_fp TEXT, created_at INTEGER, expires_at INTEGER, \
             last_used_at INTEGER, revoked_at INTEGER)",
        ] {
            sqlx::query(ddl).execute(&pool).await.unwrap();
        }
        let (job_tx, _job_rx) = tokio::sync::mpsc::channel(1);
        AppState::new(
            pool,
            crate::server::config::Config::default(),
            [7u8; 32],
            job_tx,
            "https://ani.example.com".to_string(),
        )
    }

    #[tokio::test]
    async fn device_token_sliding_renewal_converges_and_throttles() {
        let state = test_state().await;
        let udid = "00008110-001A2B3C4D5E6F70";
        let now = auth::now();
        // 旧 365 天令牌：验证后收敛到 now+30天。
        sqlx::query(
            "INSERT INTO device_tokens VALUES (?, ?, ?, NULL, NULL, ?)",
        )
        .bind(udid)
        .bind(auth::hash_hex("old-token"))
        .bind(now - 86400)
        .bind(now + 364 * 86400)
        .execute(&state.db)
        .await
        .unwrap();
        let got = auth::verify_device_token_result(&state, "old-token")
            .await
            .unwrap();
        assert_eq!(got.as_deref(), Some(udid));
        let exp: i64 = sqlx::query_scalar(
            "SELECT expires_at FROM device_tokens WHERE udid = ?",
        )
        .bind(udid)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(
            (now + auth::DEVICE_TOKEN_TTL_SECS - 5..=now + auth::DEVICE_TOKEN_TTL_SECS + 5)
                .contains(&exp),
            "expires_at {exp} not converged to now+30d"
        );
        // 窗口内（剩余 29.5 天）不写 expires_at。
        let in_window = now + 29 * 86400 + 43200;
        sqlx::query("UPDATE device_tokens SET expires_at = ? WHERE udid = ?")
            .bind(in_window)
            .bind(udid)
            .execute(&state.db)
            .await
            .unwrap();
        assert!(auth::verify_device_token_result(&state, "old-token")
            .await
            .unwrap()
            .is_some());
        let exp2: i64 = sqlx::query_scalar(
            "SELECT expires_at FROM device_tokens WHERE udid = ?",
        )
        .bind(udid)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(exp2, in_window);
        // 剩余 <29 天续到 now+30天；过期令牌不复活。
        sqlx::query("UPDATE device_tokens SET expires_at = ? WHERE udid = ?")
            .bind(now + 10 * 86400)
            .bind(udid)
            .execute(&state.db)
            .await
            .unwrap();
        assert!(auth::verify_device_token_result(&state, "old-token")
            .await
            .unwrap()
            .is_some());
        let exp3: i64 = sqlx::query_scalar(
            "SELECT expires_at FROM device_tokens WHERE udid = ?",
        )
        .bind(udid)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(exp3 >= now + auth::DEVICE_TOKEN_TTL_SECS - 5);
        sqlx::query("UPDATE device_tokens SET expires_at = ? WHERE udid = ?")
            .bind(now - 1)
            .bind(udid)
            .execute(&state.db)
            .await
            .unwrap();
        assert!(auth::verify_device_token_result(&state, "old-token")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn issue_device_token_requires_pairing_and_confirm_rotate() {
        let state = test_state().await;
        let udid = "00008110-001A2B3C4D5E6F70";
        let now = auth::now();
        sqlx::query(
            "INSERT INTO helper_admin_tokens VALUES ('t1', ?, ?, ?, ?, NULL, NULL)",
        )
        .bind(auth::hash_hex("admin-token"))
        .bind(admin::password_fingerprint())
        .bind(now)
        .bind(now + 86400)
        .execute(&state.db)
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-helper-admin-token", "admin-token".parse().unwrap());
        let body = |confirm: bool| {
            axum::body::Bytes::from(
                json!({"udid": udid, "confirmRotate": confirm}).to_string(),
            )
        };
        // 设备不存在 404；无管理员令牌 401。
        let resp = issue_device_token(
            State(state.clone()),
            headers.clone(),
            body(false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp =
            issue_device_token(State(state.clone()), HeaderMap::new(), body(false))
                .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        // 设备在但配对不完整 409。
        sqlx::query(
            "INSERT INTO devices (id, name, udid, ip, port, pairing_blob, discovery) \
             VALUES ('d1', 'phone', ?, '192.168.1.2', 62078, X'', 'static')",
        )
        .bind(udid)
        .execute(&state.db)
        .await
        .unwrap();
        let resp = issue_device_token(
            State(state.clone()),
            headers.clone(),
            body(false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        // 双配对齐全签发成功，30 天。
        for kind in ["lockdown", "rppairing"] {
            sqlx::query("INSERT INTO device_pairings VALUES (?, ?, X'01', ?)")
                .bind(udid)
                .bind(kind)
                .bind(now)
                .execute(&state.db)
                .await
                .unwrap();
        }
        let resp = issue_device_token(
            State(state.clone()),
            headers.clone(),
            body(false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["expiresInDays"], json!(30));
        assert!(v["deviceToken"].as_str().is_some_and(|t| t.len() == 64));
        // 已有令牌未确认轮换 409；确认后轮换成功。
        let resp = issue_device_token(
            State(state.clone()),
            headers.clone(),
            body(false),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let resp = issue_device_token(State(state), headers, body(true)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn device_scope_only_own_udid() {
        let caller = Caller::Device("00008110-001a2b3c4d5e6f70".to_string());
        assert!(require_device_scope(&caller, "00008110-001A2B3C4D5E6F70").is_ok());
        let err = require_device_scope(&caller, "00008110-001A2B3C4D5E6F71")
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        let admin = Caller::Admin;
        assert!(require_device_scope(&admin, "00008110-001A2B3C4D5E6F71").is_ok());
    }
}
