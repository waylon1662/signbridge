//! 网页管理并入 BridgeHelper：`/helper/api/admin/*`。
//!
//! 门户（Leptos）原有的设备/账号/应用/队列/设置管理，改由
//! BridgeHelper 用管理员令牌（`X-Helper-Admin-Token`，与
//! `/helper/api/status` 同一令牌）直接调用，不再要求打开网页。
//! 门禁层已放行 `/helper/api/*` 并在 CSRF 检查里验令牌；
//! 这里每个 handler 仍自验令牌（纵深防御，与 helper.rs 同口径）。
//!
//! P0 只读：
//!   GET  /helper/api/admin/overview   概览（计数+提醒+版本）
//!   GET  /helper/api/admin/devices    设备（含应用计数/到期）
//!   GET  /helper/api/admin/accounts   账号（Apple ID 脱敏）
//!   GET  /helper/api/admin/apps       应用（?deviceId= 可选过滤）
//!   GET  /helper/api/admin/jobs       续签队列（?limit=，封顶 100）
//!   GET  /helper/api/admin/logs       续签日志（任务终局/失败明细）
//!   GET  /helper/api/admin/settings   设置摘要（不下发本地路径）
//! P1 操作（令牌即可）：
//!   POST /helper/api/admin/apps/{id}/refresh            续签单个应用
//!   POST /helper/api/admin/devices/{id}/refresh         续签整台设备
//!   POST /helper/api/admin/apps/{id}/refresh-enabled    {enabled}
//!   POST /helper/api/admin/devices/{id}/ip              {ip}
//!   POST /helper/api/admin/settings/anisette            {url}
//! 破坏性操作（令牌 + 管理员密码复核，body 带 adminPassword）：
//!   POST /helper/api/admin/devices/{id}/delete
//!   POST /helper/api/admin/accounts/{id}/delete
//!   POST /helper/api/admin/apps/{id}/delete
//!   POST /helper/api/admin/devices/{id}/revoke-token
//! 密码复核：缺密码回 admin_login_required、错密码回
//! admin_password_wrong（401，与登录同码；Helper 按精确码
//! 分类，不会把复核失败误判成令牌失效而清登录）。初始密码
//! 未改时破坏性操作一律拒绝（password_change_required），
//! 先去门户改密。复核失败按令牌+IP 限流，防在线猜密码。
//! 删除语义与门户一致：删设备连带配对/令牌/应用行与无共享
//! IPA 文件；删账号连带其签名存储；删应用先从设备卸载
//! （已安装时）再删行。全部走既有 deletion claim + portal
//! 锁 + 活跃任务拒绝，不另开后门。
//!
//! 错误统一 `{error:{code,message}}` 中文 message，只复用
//! 现行契约错误码。Apple ID 只下发脱敏值；UDID 与 status
//! 同口径下发完整值供 Helper 精确匹配（界面只显示尾号）。

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::server::{
    admin, api, auth, db, helper, ops, scheduler, sideload,
    state::{AppState, JobKind, JobRequest},
};

const CERT_LIFETIME_SECS: i64 = 7 * 86400;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/helper/api/admin/overview", get(overview))
        .route("/helper/api/admin/devices", get(list_devices))
        .route("/helper/api/admin/accounts", get(list_accounts))
        .route("/helper/api/admin/apps", get(list_apps))
        .route("/helper/api/admin/jobs", get(list_jobs))
        .route("/helper/api/admin/logs", get(list_logs))
        .route("/helper/api/admin/settings", get(get_settings))
        .route("/helper/api/admin/apps/{id}/refresh", post(refresh_app))
        .route("/helper/api/admin/devices/{id}/refresh", post(refresh_device))
        .route(
            "/helper/api/admin/apps/{id}/refresh-enabled",
            post(set_refresh_enabled),
        )
        .route("/helper/api/admin/devices/{id}/ip", post(change_device_ip))
        .route("/helper/api/admin/settings/anisette", post(set_anisette))
        .route("/helper/api/admin/devices/{id}/delete", post(delete_device))
        .route("/helper/api/admin/accounts/{id}/delete", post(delete_account))
        .route("/helper/api/admin/apps/{id}/delete", post(delete_app))
        .route(
            "/helper/api/admin/devices/{id}/revoke-token",
            post(revoke_device_token),
        )
        .with_state(state)
}

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    auth::api_error(status, code, message)
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    if body.is_empty() {
        return serde_json::from_str("{}")
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad_request", "请求格式不对"));
    }
    serde_json::from_slice(body)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad_request", "请求格式不对"))
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::warn!("helper admin internal error: {e}");
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "服务器内部错误，请稍后再试",
    )
}

fn not_found(what: &str) -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "bad_request",
        format!("未找到{what}，刷新列表后重试"),
    )
}

/// 破坏性操作密码复核。令牌先验（调用方已验并拿到 token id），
/// 再验 body 里的管理员密码；初始密码未改直接拒绝。
async fn require_password_recheck(
    token_id: &str,
    headers: &HeaderMap,
    password: Option<&str>,
) -> Result<(), Response> {
    if admin::must_change_password() {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "password_change_required",
            "管理员密码还是初始密码：先去服务器门户改密，改完重新登录小助手再做删除类操作",
        ));
    }
    let Some(password) = password.filter(|p| !p.is_empty()) else {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "admin_login_required",
            "这是删除类操作，需要输入管理员密码复核后才能继续",
        ));
    };
    if password.len() > 1024 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "管理员密码太长",
        ));
    }
    let bucket = format!(
        "helper-admin-recheck:{token_id}:{}",
        auth::client_ip(headers)
    );
    if !admin::password_recently_verified(password)
        && !auth::rate_limit_reserve(&bucket, 10, 600)
    {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "密码复核尝试太多次，请稍后再试",
        ));
    }
    if !admin::verify_password_async(password).await {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "admin_password_wrong",
            "管理员密码不对，删除未执行",
        ));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DestructiveRequest {
    #[serde(default, alias = "password")]
    admin_password: Option<String>,
}

// ---------------------------------------------------------------------------
// P0 只读
// ---------------------------------------------------------------------------

fn app_expiry(app: &db::AppRow, now: i64, window_secs: i64) -> (Option<i64>, &'static str) {
    let Some(installed) = app.installed_at else {
        return (None, "not_installed");
    };
    let last = app.last_refreshed.unwrap_or(installed).max(installed);
    let expires_at = last + CERT_LIFETIME_SECS;
    let status = if expires_at <= now {
        "expired"
    } else if expires_at - now <= window_secs {
        "expiring_soon"
    } else {
        "ok"
    };
    (Some(expires_at), status)
}

async fn devices_json(state: &AppState) -> Result<Vec<Value>, Response> {
    let devices = db::list_devices(&state.db).await.map_err(internal)?;
    let mut pairing_types: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let pairing_rows = sqlx::query(
        "SELECT udid, pairing_type FROM device_pairings ORDER BY udid, pairing_type",
    )
    .fetch_all(&state.db)
    .await
    .map_err(internal)?;
    for row in &pairing_rows {
        pairing_types
            .entry(row.get::<String, _>("udid"))
            .or_default()
            .push(row.get::<String, _>("pairing_type"));
    }
    let free_slots = ops::free_slots_all(&state.db).await;
    let now = auth::now();
    let window_secs = state.config.scheduler.refresh_window_days * 86400;
    let mut out = Vec::with_capacity(devices.len());
    for d in devices {
        let apps = db::list_apps_for_device(&state.db, &d.id)
            .await
            .map_err(internal)?;
        let (mut app_count, mut expiring, mut expired) = (0usize, 0usize, 0usize);
        let mut next_expires_at: Option<i64> = None;
        for app in &apps {
            let (expires_at, status) = app_expiry(app, now, window_secs);
            if app.installed_at.is_some() {
                app_count += 1;
            }
            match status {
                "expired" => expired += 1,
                "expiring_soon" => expiring += 1,
                _ => {}
            }
            if let Some(e) = expires_at.filter(|e| *e > now) {
                next_expires_at = Some(next_expires_at.map_or(e, |p| p.min(e)));
            }
        }
        let report = auth::normalize_udid(&d.udid).and_then(|u| free_slots.get(&u));
        out.push(json!({
            "id": d.id,
            "name": d.name,
            "udid": d.udid,
            "udidTail": auth::mask_tail(&d.udid),
            "ip": d.ip,
            "port": d.port,
            "lastSeen": d.last_seen,
            "discovery": d.discovery,
            "mdnsIp": d.mdns_ip,
            "mdnsSeenAt": d.mdns_seen_at,
            "pairingTypes": pairing_types.get(&d.udid).cloned().unwrap_or_default(),
            "appCount": app_count,
            "expiringSoonCount": expiring,
            "expiredCount": expired,
            "nextExpiresAt": next_expires_at,
            "freeSlotsUsed": report.map(|r| json!(r.used)).unwrap_or(Value::Null),
            "freeSlots": ops::free_slots_value(report),
        }));
    }
    Ok(out)
}

async fn accounts_json(state: &AppState) -> Result<Vec<Value>, Response> {
    let rows = sqlx::query(
        "SELECT a.id, a.apple_id, a.team_id, a.team_name, a.is_primary, \
                (SELECT COUNT(*) FROM apps WHERE account_id = a.id) AS app_count \
         FROM apple_accounts a ORDER BY a.is_primary DESC, a.apple_id",
    )
    .fetch_all(&state.db)
    .await
    .map_err(internal)?;
    Ok(rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                // 只下发脱敏 Apple ID，与门户 list_accounts 同口径。
                "appleId": auth::mask_email(&r.get::<String, _>("apple_id")),
                "teamId": r.get::<Option<String>, _>("team_id"),
                "teamName": r.get::<Option<String>, _>("team_name"),
                "isPrimary": r.get::<i64, _>("is_primary") != 0,
                "appCount": r.get::<i64, _>("app_count"),
            })
        })
        .collect())
}

fn app_json(app: &db::AppRow, device_name: &str, now: i64, window_secs: i64) -> Value {
    let (expires_at, status) = app_expiry(app, now, window_secs);
    json!({
        "id": app.id,
        "deviceId": app.device_id,
        "deviceName": device_name,
        "bundleId": app.bundle_id,
        "displayName": app.display_name,
        "version": app.version,
        "hasIpa": app.ipa_path.is_some(),
        "accountId": app.account_id,
        "installedAt": app.installed_at,
        "lastRefreshed": app.last_refreshed,
        "refreshEnabled": app.refresh_enabled,
        "expiresAt": expires_at,
        "remainingSecs": expires_at.map(|e| e - now),
        "expiryStatus": status,
    })
}

async fn apps_json(
    state: &AppState,
    device_id: Option<&str>,
) -> Result<Vec<Value>, Response> {
    let devices = db::list_devices(&state.db).await.map_err(internal)?;
    let now = auth::now();
    let window_secs = state.config.scheduler.refresh_window_days * 86400;
    let mut out = Vec::new();
    for d in devices.iter().filter(|d| device_id.is_none_or(|id| id == d.id)) {
        for app in db::list_apps_for_device(&state.db, &d.id)
            .await
            .map_err(internal)?
        {
            out.push(app_json(&app, &d.name, now, window_secs));
        }
    }
    if let Some(id) = device_id {
        if !devices.iter().any(|d| d.id == id) {
            return Err(not_found("设备"));
        }
    }
    Ok(out)
}

fn job_json(j: &db::JobWithContext) -> Value {
    json!({
        "id": j.id,
        "appId": j.app_id,
        "appName": j.app_name,
        "deviceId": j.device_id,
        "deviceName": j.device_name,
        "kind": j.kind,
        "status": j.status,
        "error": j.error.as_deref().map(auth::redact_sensitive),
        "startedAt": j.started_at,
        "finishedAt": j.finished_at,
        "progress": j.progress,
        "stage": j.stage,
        "attempts": j.attempts,
    })
}

fn clamp_limit(limit: Option<i64>, default: i64) -> i64 {
    limit.unwrap_or(default).clamp(1, 100)
}

async fn overview(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let devices = match devices_json(&state).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let accounts = match accounts_json(&state).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let apps = match apps_json(&state, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let jobs = match db::list_jobs(&state.db, 50).await {
        Ok(rows) => rows.iter().map(job_json).collect::<Vec<_>>(),
        Err(e) => return internal(e),
    };
    let notices = ops::notices(&state, None).await;
    let count_status = |s: &str| {
        apps.iter()
            .filter(|a| a["expiryStatus"] == json!(s))
            .count()
    };
    Json(json!({
        "mustChangePassword": admin::must_change_password(),
        "deviceCount": devices.len(),
        "accountCount": accounts.len(),
        "appCount": apps.len(),
        "expiringSoonCount": count_status("expiring_soon"),
        "expiredCount": count_status("expired"),
        // 活跃任务直查计数，不拿最近 50 条截断冒充总数。
        "activeJobCount": sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running')",
        )
        .fetch_one(&state.db)
        .await
        .unwrap_or(0),
        "devices": devices,
        "accounts": accounts,
        "apps": apps,
        "jobs": jobs,
        "transport": ops::transport_mode(&state.db).await,
        "version": ops::version_info(),
        "appIdUsage": notices["appIdUsage"].clone(),
        "backup": notices["backup"].clone(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

async fn list_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    match devices_json(&state).await {
        Ok(devices) => Json(json!({
            "devices": devices,
            "serverTime": auth::now(),
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

async fn list_accounts(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    match accounts_json(&state).await {
        Ok(accounts) => Json(json!({
            "accounts": accounts,
            "serverTime": auth::now(),
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppsQuery {
    #[serde(default)]
    device_id: Option<String>,
}

async fn list_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AppsQuery>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    match apps_json(&state, q.device_id.as_deref().filter(|s| !s.is_empty())).await {
        Ok(apps) => Json(json!({
            "apps": apps,
            "serverTime": auth::now(),
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct LimitQuery {
    #[serde(default)]
    limit: Option<i64>,
}

async fn list_jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    match db::list_jobs(&state.db, clamp_limit(q.limit, 20)).await {
        Ok(rows) => Json(json!({
            "jobs": rows.iter().map(job_json).collect::<Vec<_>>(),
            "serverTime": auth::now(),
        }))
        .into_response(),
        Err(e) => internal(e),
    }
}

/// 续签日志：任务记录即日志真源（状态/阶段/失败原因/尝试次数），
/// 另附服务端提醒（续签失败汇总/备份/AppID），Helper 日志页
/// 一次拉全。error 已脱敏。
async fn list_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let rows = match db::list_jobs(&state.db, clamp_limit(q.limit, 50)).await {
        Ok(rows) => rows,
        Err(e) => return internal(e),
    };
    let notices = ops::notices(&state, None).await;
    Json(json!({
        "logs": rows.iter().map(job_json).collect::<Vec<_>>(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

async fn get_settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let cfg = &state.config;
    Json(json!({
        "mustChangePassword": admin::must_change_password(),
        "transport": ops::transport_mode(&state.db).await,
        "anisetteUrl": state.anisette_url.read().await.clone(),
        "intervalHours": cfg.scheduler.interval_hours,
        "refreshWindowDays": cfg.scheduler.refresh_window_days,
        "mdnsEnabled": cfg.discovery.mdns_enabled,
        "version": ops::version_info(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// P1 操作
// ---------------------------------------------------------------------------

/// 单个应用入队续签（与门户 refresh_app 同逻辑）：已有活跃
/// 任务直接回其 id（幂等，不重复入队）。
async fn enqueue_refresh(state: &AppState, app: &db::AppRow) -> Result<String, Response> {
    if app.ipa_path.is_none() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "无已存 IPA，无法续签",
        ));
    }
    let Some(account_id) = app.account_id.clone() else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "此应用未关联账号，无法续签",
        ));
    };
    if let Some(existing) = db::active_job_for_app(&state.db, &app.id).await {
        return Ok(existing);
    }
    let ipa_len = match &app.ipa_path {
        Some(path) => tokio::fs::metadata(path).await.map(|m| m.len()).unwrap_or(0),
        None => 0,
    };
    let disk_reservation = api::reserve_disk_bytes(
        state,
        api::portal_sign_reserve_bytes(ipa_len),
    )
    .await
    .map_err(|e| api_error(StatusCode::BAD_REQUEST, "bad_request", e))?;
    let job_id = uuid::Uuid::new_v4().to_string();
    let inserted = db::insert_job(&state.db, &job_id, &app.id, "refresh")
        .await
        .map_err(internal)?;
    if !inserted {
        if let Some(existing) = db::active_job_for_app(&state.db, &app.id).await {
            return Ok(existing);
        }
        return Err(api_error(
            StatusCode::CONFLICT,
            "sign_in_progress",
            "此应用已有排队/运行中的任务",
        ));
    }
    scheduler::enqueue_job(
        state,
        JobRequest {
            job_id: job_id.clone(),
            app_id: app.id.clone(),
            device_id: app.device_id.clone(),
            account_id,
            kind: JobKind::Refresh,
            disk_reservation: Some(disk_reservation),
        },
    )
    .await
    .map_err(|e| api_error(StatusCode::SERVICE_UNAVAILABLE, "server_busy", e))?;
    Ok(job_id)
}

async fn refresh_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    match enqueue_refresh(&state, &app).await {
        Ok(job_id) => Json(json!({ "ok": true, "jobId": job_id })).into_response(),
        Err(resp) => resp,
    }
}

async fn refresh_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    match db::get_device(&state.db, &id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    }
    let apps = match db::list_apps_for_device(&state.db, &id).await {
        Ok(apps) => apps,
        Err(e) => return internal(e),
    };
    // 与门户 refresh_device 同口径：只续已启用、已安装、有
    // IPA 且关联账号的应用；单项失败不拖垮整批，全部失败才报错。
    let mut queued = 0usize;
    let mut skipped = 0usize;
    let mut last_error: Option<String> = None;
    for app in &apps {
        if !app.refresh_enabled
            || app.ipa_path.is_none()
            || app.installed_at.is_none()
            || app.account_id.is_none()
        {
            skipped += 1;
            continue;
        }
        if db::active_job_for_app(&state.db, &app.id).await.is_some() {
            skipped += 1;
            continue;
        }
        match enqueue_refresh(&state, app).await {
            Ok(_) => queued += 1,
            Err(resp) => {
                skipped += 1;
                last_error = Some(format!("{} 入队失败", app.display_name));
                drop(resp);
            }
        }
    }
    if queued == 0 {
        if let Some(message) = last_error {
            return api_error(StatusCode::BAD_REQUEST, "bad_request", message);
        }
    }
    Json(json!({ "ok": true, "queued": queued, "skipped": skipped })).into_response()
}

#[derive(Deserialize)]
struct RefreshEnabledRequest {
    enabled: bool,
}

async fn set_refresh_enabled(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let req: RefreshEnabledRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match db::get_app(&state.db, &id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    }
    match db::set_app_refresh(&state.db, &id, req.enabled).await {
        Ok(()) => Json(json!({ "ok": true, "enabled": req.enabled })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct DeviceIpRequest {
    ip: String,
}

async fn change_device_ip(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let req: DeviceIpRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let ip = match auth::validate_device_ip(&req.ip) {
        Ok(ip) => ip.to_string(),
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "bad_request", e),
    };
    match db::get_device(&state.db, &id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    }
    match db::update_device_ip(&state.db, &id, &ip).await {
        Ok(()) => Json(json!({ "ok": true, "ip": ip })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct AnisetteRequest {
    url: String,
}

async fn set_anisette(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let req: AnisetteRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // 与门户 set_anisette_url 同校验（解析后防 SSRF）与落库。
    let url = match auth::validate_anisette_url_resolved(&req.url).await {
        Ok(url) => url,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "bad_request", e),
    };
    if let Err(e) = sqlx::query(
        "INSERT INTO sideload_storage (key, value) VALUES ('_server/anisette_url', ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(&url)
    .execute(&state.db)
    .await
    {
        return internal(e);
    }
    *state.anisette_url.write().await = url.clone();
    api::clear_portal_caches(&state);
    sideload::clear_validated_xcode_tokens();
    Json(json!({ "ok": true, "anisetteUrl": url })).into_response()
}

// ---------------------------------------------------------------------------
// 破坏性操作（密码复核）
// ---------------------------------------------------------------------------

/// 无共享 IPA 文件清理（与门户 remove_unshared_ipa_file 同
/// 安全口径：只删 ipa_dir 内的普通文件，符号链接只 unlink）。
async fn remove_unshared_ipa_file(state: &AppState, path: &str) {
    let shared: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE ipa_path = ?")
        .bind(path)
        .fetch_one(&state.db)
        .await
        .unwrap_or(1);
    if shared != 0 {
        return;
    }
    let ipa_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir);
    let target = std::path::PathBuf::from(path);
    match tokio::fs::symlink_metadata(&target).await {
        Ok(md) if md.file_type().is_symlink() => {
            if target.starts_with(&ipa_dir) {
                let _ = tokio::fs::remove_file(&target).await;
            }
        }
        Ok(_) => {
            if let (Ok(canon_dir), Ok(canon)) = (
                tokio::fs::canonicalize(&ipa_dir).await,
                tokio::fs::canonicalize(&target).await,
            ) {
                if canon.starts_with(&canon_dir) && canon != canon_dir {
                    let _ = tokio::fs::remove_file(&canon).await;
                }
            }
        }
        Err(_) => {}
    }
}

async fn delete_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DestructiveRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await
    {
        return resp;
    }
    // 与门户 delete_device 同流程：claim 当前身份 → portal 锁
    // → 内存签名任务检查 → 删行 → 清签名任务/IPA/缓存。
    let (claims, device) = match db::claim_device_deletion(&state.db, &id).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            return api_error(
                StatusCode::CONFLICT,
                "device_deleting",
                "这台设备正在删除中，请稍后再试",
            )
        }
        Err(e) => return internal(e),
    };
    let Some(device) = device else {
        return not_found("设备");
    };
    let _portal_guard = match auth::try_acquire_portal_lock() {
        Some(g) => g,
        None => {
            return api_error(
                StatusCode::CONFLICT,
                "portal_busy",
                "正在签名/刷新，等任务结束再删除",
            )
        }
    };
    if api::active_sign_job_for_udid(&device.udid) {
        return api_error(
            StatusCode::CONFLICT,
            "sign_in_progress",
            "这台设备正在签名，等签名结束再删除",
        );
    }
    let ipa_paths: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT ipa_path FROM apps WHERE device_id = ? AND ipa_path IS NOT NULL",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    if let Err(e) = db::delete_device(&state.db, &id, &claims).await {
        return api_error(StatusCode::CONFLICT, "bad_request", e.to_string());
    }
    if !api::active_sign_job_for_udid(&device.udid) {
        api::purge_sign_jobs_for_udid(&device.udid).await;
    }
    for path in &ipa_paths {
        remove_unshared_ipa_file(&state, path).await;
    }
    api::clear_portal_caches(&state);
    tracing::info!(
        "设备 …{} 已通过小助手删除（密码复核）",
        auth::mask_tail(&device.udid)
    );
    Json(json!({ "ok": true })).into_response()
}

async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DestructiveRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await
    {
        return resp;
    }
    match db::list_accounts(&state.db).await {
        Ok(rows) if rows.iter().any(|r| r.id == id) => {}
        Ok(_) => return not_found("账号"),
        Err(e) => return internal(e),
    }
    let Some(claim) = db::claim_deletion_exclusive(&db::account_claim_keys(&id)) else {
        return api_error(
            StatusCode::CONFLICT,
            "account_deleting",
            "这个账号正在删除中，请稍后再试",
        );
    };
    let _portal_guard = match auth::try_acquire_portal_lock() {
        Some(g) => g,
        None => {
            return api_error(
                StatusCode::CONFLICT,
                "portal_busy",
                "正在签名/刷新，等任务结束再删除",
            )
        }
    };
    if api::active_sign_jobs() > 0 {
        return api_error(
            StatusCode::CONFLICT,
            "sign_in_progress",
            "正在签名，等签名结束再删除账号",
        );
    }
    if let Err(e) = db::delete_account(&state.db, &id, std::slice::from_ref(&claim)).await {
        return api_error(StatusCode::CONFLICT, "bad_request", e.to_string());
    }
    api::clear_portal_caches(&state);
    tracing::info!("账号已通过小助手删除（密码复核）");
    Json(json!({ "ok": true })).into_response()
}

async fn delete_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DestructiveRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await
    {
        return resp;
    }
    // 与门户 delete_app 同流程：先 claim 再复读，已安装的先
    // 从设备卸载，卸载失败不删行（不留「以为删了其实还在」）。
    let Some(claim) = db::claim_deletion_exclusive(&db::app_claim_keys(&id)) else {
        return api_error(
            StatusCode::CONFLICT,
            "bad_request",
            "这个应用正在删除中，请稍后再试",
        );
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    {
        let _portal_guard = match auth::try_acquire_portal_lock() {
            Some(g) => g,
            None => {
                return api_error(
                    StatusCode::CONFLICT,
                    "portal_busy",
                    "正在签名/刷新，等任务结束再删除",
                )
            }
        };
        if db::active_job_for_app(&state.db, &id).await.is_some() {
            return api_error(
                StatusCode::CONFLICT,
                "sign_in_progress",
                "这个应用正在签名/刷新，等任务结束再删除",
            );
        }
    }
    if app.installed_at.is_some() {
        let device = match db::get_device(&state.db, &app.device_id).await {
            Ok(Some(d)) => d,
            Ok(None) => return not_found("设备"),
            Err(e) => return internal(e),
        };
        let pairing_bytes = match state.crypto.decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(&device.udid),
            &device.pairing_blob,
        ) {
            Ok(b) => b,
            Err(_) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "配对文件解密失败，未删除",
                )
            }
        };
        if let Err(e) = sideload::uninstall_app(
            &device.ip,
            device.mdns_ip.as_deref(),
            &pairing_bytes,
            &app.bundle_id,
            &device.udid,
        )
        .await
        {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "bad_request",
                format!("从设备卸载失败，未删除记录：{e}"),
            );
        }
    }
    let ipa_path = app.ipa_path.clone();
    if let Err(e) = db::delete_app(&state.db, &id, std::slice::from_ref(&claim)).await {
        return api_error(StatusCode::CONFLICT, "bad_request", e.to_string());
    }
    if let Some(path) = ipa_path {
        remove_unshared_ipa_file(&state, &path).await;
    }
    Json(json!({ "ok": true })).into_response()
}

async fn revoke_device_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DestructiveRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await
    {
        return resp;
    }
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(d)) => d,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    let Some(udid) = auth::normalize_udid(&device.udid) else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "udid 格式不对");
    };
    match auth::revoke_device_token(&state, &udid).await {
        Ok(revoked) => Json(json!({ "ok": true, "revoked": revoked })).into_response(),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(installed: Option<i64>, refreshed: Option<i64>) -> db::AppRow {
        db::AppRow {
            id: "a1".into(),
            device_id: "d1".into(),
            bundle_id: "com.example.app".into(),
            display_name: "示例".into(),
            version: None,
            ipa_path: Some("/tmp/x.ipa".into()),
            account_id: Some("acc1".into()),
            installed_at: installed,
            last_refreshed: refreshed,
            refresh_enabled: true,
        }
    }

    #[test]
    fn expiry_status_boundaries() {
        let now = 1_000_000_000i64;
        let window = 2 * 86400;
        // 未安装不算过期。
        assert_eq!(app_expiry(&app(None, None), now, window), (None, "not_installed"));
        // 刚续签：ok，到期 = 续签时刻 + 7 天。
        let (exp, st) = app_expiry(&app(Some(now - 86400), Some(now)), now, window);
        assert_eq!(st, "ok");
        assert_eq!(exp, Some(now + CERT_LIFETIME_SECS));
        // 窗口内：expiring_soon；恰好到期：expired。
        let (_, st) = app_expiry(
            &app(Some(now - 6 * 86400), None),
            now,
            window,
        );
        assert_eq!(st, "expiring_soon");
        let (_, st) = app_expiry(
            &app(Some(now - CERT_LIFETIME_SECS), None),
            now,
            window,
        );
        assert_eq!(st, "expired");
        // last_refreshed 早于 installed 时以 installed 为准（门户同口径）。
        let (exp, _) = app_expiry(
            &app(Some(now), Some(now - 30 * 86400)),
            now,
            window,
        );
        assert_eq!(exp, Some(now + CERT_LIFETIME_SECS));
    }

    #[test]
    fn limit_clamped() {
        assert_eq!(clamp_limit(None, 20), 20);
        assert_eq!(clamp_limit(Some(0), 20), 1);
        assert_eq!(clamp_limit(Some(10_000), 20), 100);
        assert_eq!(clamp_limit(Some(5), 20), 5);
    }

    #[test]
    fn destructive_body_accepts_admin_password_and_alias() {
        let req: DestructiveRequest =
            parse_body(br#"{"adminPassword":"x"}"#).unwrap();
        assert_eq!(req.admin_password.as_deref(), Some("x"));
        let req: DestructiveRequest = parse_body(br#"{"password":"y"}"#).unwrap();
        assert_eq!(req.admin_password.as_deref(), Some("y"));
        let req: DestructiveRequest = parse_body(b"").unwrap();
        assert!(req.admin_password.is_none());
        let req: DestructiveRequest = parse_body(b"{}").unwrap();
        assert!(req.admin_password.is_none());
    }

    #[tokio::test]
    async fn overview_requires_helper_token() {
        // 无令牌必须 401 且不泄漏数据（handler 自验，不靠门禁）。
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
        let resp = overview(State(state), HeaderMap::new()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
}
