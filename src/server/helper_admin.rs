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
//!   GET  /helper/api/admin/settings   设置摘要（与门户设置页同八项，只读）
//! P1 操作（令牌即可）：
//!   POST /helper/api/admin/apps/{id}/refresh            续签单个应用
//!   POST /helper/api/admin/apps/{id}/sign-refresh       手机本地续签只签名（设备令牌本机范围）
//!   POST /helper/api/admin/apps/{id}/local-installed    {jobId?} 本地装好回写+整条任务收尾
//!   POST /helper/api/admin/apps/{id}/local-install-failed {jobId?,error} 本地装失败，整条任务翻 failed
//!   POST /helper/api/admin/devices/{id}/refresh         续签整台设备
//!   POST /helper/api/admin/apps/{id}/refresh-enabled    {enabled}
//!   POST /helper/api/admin/devices/{id}/ip              {ip,ips?} 管理员手动改 / 手机自动上报本机直连 IP
//!   POST /helper/api/admin/devices/{id}/name            {name,udid} USB 识别真名回写
//!   POST /helper/api/admin/settings/anisette            {url}
//! P2 补齐（令牌即可，配对导出/导入另加密码复核）：
//!   GET  /helper/api/admin/certificates[?accountId=]  单张证书列表
//!   POST /helper/api/admin/accounts/{id}/primary       切换主 ID
//!   POST /helper/api/admin/devices/{id}/pairing/export {adminPassword}
//!   POST /helper/api/admin/devices/{id}/pairing/import {adminPassword}
//!   POST /helper/api/admin/devices/{id}/sync           同步已装应用
//!   POST /helper/api/admin/devices/{id}/install-ipa    multipart 任意 IPA
//!   POST /helper/api/admin/devices/{id}/sign-ipa       multipart 只签名不安装（本地 IPA）
//!   POST /helper/api/admin/devices/{id}/sign-sidebridge 服务端直下 SB 包签名（临时文件夹用完删净）
//!   GET  /helper/api/admin/jobs/{job_id}/signed.ipa    下载已签包
//!   DELETE /helper/api/admin/jobs/{job_id}/signed.ipa  删已签包连临时文件夹
//!   GET  /helper/api/admin/apps/{id}/icon              IPA 图标 PNG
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
//! 日常路径（overview/settings 只读、app/device refresh、
//! refresh-enabled、设备 IP 自动上报、install-ipa/sign-ipa、
//! signed.ipa 下载与清理、app 图标）也认设备令牌
//! `X-Device-Token`，且只能
//! 操作本机 UDID 范围（overview 只回本机设备/应用/任务，
//! settings 不下发服务器路径）；其余管理/破坏性操作仍只
//! 认管理员令牌。
//!
//! 错误统一 `{error:{code,message}}` 中文 message，只复用
//! 现行契约错误码。Apple ID 只下发脱敏值；UDID 与 status
//! 同口径下发完整值供 Helper 精确匹配（界面只显示尾号）。

use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::prelude::*;
use isideload::dev::certificates::CertificatesApi;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::server::{
    admin, api, auth, crypto, db, helper, onboard, ops, scheduler, sideload,
    state::{AppState, JobKind, JobRequest},
};

const CERT_LIFETIME_SECS: i64 = 7 * 86400;
/// 任意 IPA 上传上限，与门户 install_ipa / 客户端 /sign 同口径。
const IPA_UPLOAD_LIMIT: usize = 512 * 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/helper/api/admin/overview", get(overview))
        .route("/helper/api/admin/devices", get(list_devices))
        .route("/helper/api/admin/accounts", get(list_accounts))
        .route("/helper/api/admin/apps", get(list_apps))
        .route("/helper/api/admin/jobs", get(list_jobs))
        .route("/helper/api/admin/jobs/{id}/cancel", post(cancel_job))
        .route(
            "/helper/api/admin/jobs/{id}/delete",
            post(delete_job).delete(delete_job),
        )
        .route("/helper/api/admin/logs", get(list_logs))
        .route("/helper/api/admin/settings", get(get_settings))
        .route("/helper/api/admin/apps/{id}/refresh", post(refresh_app))
        .route("/helper/api/admin/apps/{id}/sign-refresh", post(sign_refresh_app))
        .route("/helper/api/admin/apps/{id}/local-installed", post(local_installed_app))
        .route("/helper/api/admin/apps/{id}/local-install-failed", post(local_install_failed_app))
        .route("/helper/api/admin/devices/{id}/refresh", post(refresh_device))
        .route(
            "/helper/api/admin/apps/{id}/refresh-enabled",
            post(set_refresh_enabled),
        )
        .route("/helper/api/admin/devices/{id}/ip", post(change_device_ip))
        .route("/helper/api/admin/devices/{id}/name", post(change_device_name))
        .route("/helper/api/admin/settings/anisette", post(set_anisette))
        .route("/helper/api/admin/devices/{id}/delete", post(delete_device))
        .route("/helper/api/admin/accounts/{id}/delete", post(delete_account))
        .route("/helper/api/admin/apps/{id}/delete", post(delete_app))
        .route(
            "/helper/api/admin/devices/{id}/revoke-token",
            post(revoke_device_token),
        )
        .route("/helper/api/admin/certificates", get(admin_certificates))
        .route("/helper/api/admin/certificates/delete", post(admin_delete_certificate))
        .route(
            "/helper/api/admin/accounts/{id}/primary",
            post(admin_switch_primary),
        )
        .route(
            "/helper/api/admin/devices/{id}/pairing/export",
            post(admin_pairing_export),
        )
        .route(
            "/helper/api/admin/devices/{id}/pairing/import",
            post(admin_pairing_import).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route(
            "/helper/api/admin/devices/{id}/sync",
            post(admin_device_sync),
        )
        .route(
            "/helper/api/admin/devices/{id}/install-ipa",
            post(admin_install_ipa)
                .layer(DefaultBodyLimit::max(IPA_UPLOAD_LIMIT + 1024 * 1024)),
        )
        .route(
            "/helper/api/admin/devices/{id}/sign-ipa",
            post(admin_sign_ipa)
                .layer(DefaultBodyLimit::max(IPA_UPLOAD_LIMIT + 1024 * 1024)),
        )
        .route(
            "/helper/api/admin/devices/{id}/sign-sidebridge",
            post(admin_sign_sidebridge),
        )
        .route(
            "/helper/api/admin/jobs/{job_id}/signed.ipa",
            get(admin_job_signed_ipa).delete(admin_job_signed_ipa_delete),
        )
        .route("/helper/api/admin/apps/{id}/icon", get(admin_app_icon))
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
    // installed_at 可能还没回填（快捷 USB 安装成功不回服务器），
    // last_refreshed 有值同样能算到期，别报剩余未知。
    let Some(last) = app.last_refreshed.or(app.installed_at) else {
        return (None, "not_installed");
    };
    let last = last.max(app.installed_at.unwrap_or(last));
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
        let (app_count, mut expiring, mut expired) = (apps.len(), 0usize, 0usize);
        let mut next_expires_at: Option<i64> = None;
        for app in &apps {
            let (expires_at, status) = app_expiry(app, now, window_secs);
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
        // SideBridge 自家包存服务器 ipas/sidebridge.ipa，快捷签
        // 记录可能没挂 ipa_path，也算有包（图标/续签走兜底）。
        "hasIpa": app.ipa_path.is_some() || app.bundle_id == "com.SideStore.SideStore",
        "iconUrl": format!("/helper/api/admin/apps/{}/icon", app.id),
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

/// 设备令牌范围校验（应用）：管理员恒过，设备令牌只能动
/// 本机应用。设备行缺失按未找到处理，不放行。
async fn require_app_scope(
    state: &AppState,
    caller: &helper::Caller,
    app: &db::AppRow,
) -> Result<(), Response> {
    if caller.device_udid().is_none() {
        return Ok(());
    }
    match db::get_device(&state.db, &app.device_id).await {
        Ok(Some(device)) => helper::require_device_scope(caller, &device.udid),
        Ok(None) => Err(not_found("设备")),
        Err(e) => Err(internal(e)),
    }
}

/// 设备令牌调用时返回本机 device id 集合；管理员返回 None
/// （不过滤）。列表接口据此只回本机数据。
async fn own_device_ids(
    state: &AppState,
    caller: &helper::Caller,
) -> Result<Option<Vec<String>>, Response> {
    let Some(own) = caller.device_udid() else {
        return Ok(None);
    };
    let own_norm = auth::normalize_udid(own);
    let devices = db::list_devices(&state.db).await.map_err(internal)?;
    Ok(Some(
        devices
            .iter()
            .filter(|d| {
                auth::normalize_udid(&d.udid)
                    .zip(own_norm.clone())
                    .is_some_and(|(a, b)| a == b)
            })
            .map(|d| d.id.clone())
            .collect(),
    ))
}

async fn overview(State(state): State<AppState>, headers: HeaderMap) -> Response {
    ops::backfill_installed_from_jobs(&state.db).await;
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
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
    // 设备令牌只回本机：设备/应用/任务按 UDID 过滤，账号
    // 仍是脱敏值（装包选账号要用）；计数随过滤后列表走。
    let (devices, apps, jobs) = match caller.device_udid() {
        None => (devices, apps, jobs),
        Some(own) => {
            let own_norm = auth::normalize_udid(own);
            let devices: Vec<Value> = devices
                .into_iter()
                .filter(|d| {
                    d["udid"]
                        .as_str()
                        .and_then(auth::normalize_udid)
                        .zip(own_norm.clone())
                        .is_some_and(|(a, b)| a == b)
                })
                .collect();
            let own_ids: Vec<String> = devices
                .iter()
                .filter_map(|d| d["id"].as_str().map(str::to_string))
                .collect();
            let apps: Vec<Value> = apps
                .into_iter()
                .filter(|a| {
                    a["deviceId"]
                        .as_str()
                        .is_some_and(|id| own_ids.iter().any(|o| o == id))
                })
                .collect();
            let jobs: Vec<Value> = jobs
                .into_iter()
                .filter(|j| {
                    j["deviceId"]
                        .as_str()
                        .is_some_and(|id| own_ids.iter().any(|o| o == id))
                })
                .collect();
            (devices, apps, jobs)
        }
    };
    let live = api::live_app_id_usage(&state).await;
    let notices = ops::notices(&state, live).await;
    // 首页证书数：overview 以前不带这个字段，助手只能横杠。
    // 这里只读缓存不查苹果（不拖慢 overview），真值由
    // /helper/api/status 查询后回填缓存，助手打开后补拉 status。
    let cert_cached = match api::primary_account_row(&state).await {
        Some(row) => onboard::cert_status_stale_for(&row.id),
        None => None,
    };
    let (cert_count, cert_limit) = match &cert_cached {
        Some(v) => (
            v.get("certCount").cloned().unwrap_or(Value::Null),
            v.get("certLimit").cloned().unwrap_or(Value::Null),
        ),
        None => (Value::Null, Value::Null),
    };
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
        "activeJobCount": match caller.device_udid() {
            None => sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running')",
            )
            .fetch_one(&state.db)
            .await
            .unwrap_or(0),
            Some(_) => jobs
                .iter()
                .filter(|j| matches!(j["status"].as_str(), Some("queued" | "running")))
                .count() as i64,
        },
        "devices": devices,
        "accounts": accounts,
        "apps": apps,
        "jobs": jobs,
        "transport": ops::transport_mode(&state.db).await,
        "version": ops::version_info(),
        "certCount": cert_count,
        "certLimit": cert_limit,
        "appIdUsage": notices["appIdUsage"].clone(),
        "backup": notices["backup"].clone(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

async fn list_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let own_ids = match own_device_ids(&state, &caller).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match devices_json(&state).await {
        Ok(devices) => Json(json!({
            "devices": match &own_ids {
                None => devices,
                Some(ids) => devices.into_iter()
                    .filter(|d| d["id"].as_str().is_some_and(|id| ids.iter().any(|o| o == id)))
                    .collect::<Vec<_>>(),
            },
            "serverTime": auth::now(),
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

async fn list_accounts(State(state): State<AppState>, headers: HeaderMap) -> Response {
    // 账号只下发脱敏值，设备令牌与 overview 同口径可读。
    if let Err(resp) = helper::require_admin_or_device(&state, &headers).await {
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
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let own_ids = match own_device_ids(&state, &caller).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match apps_json(&state, q.device_id.as_deref().filter(|s| !s.is_empty())).await {
        Ok(apps) => Json(json!({
            "apps": match &own_ids {
                None => apps,
                Some(ids) => apps.into_iter()
                    .filter(|a| a["deviceId"].as_str().is_some_and(|id| ids.iter().any(|o| o == id)))
                    .collect::<Vec<_>>(),
            },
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
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let own_ids = match own_device_ids(&state, &caller).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // 设备令牌先多取再按本机过滤，避免别机任务挤掉本机轮询结果。
    let fetch_limit = if own_ids.is_some() { 100 } else { clamp_limit(q.limit, 20) };
    match db::list_jobs(&state.db, fetch_limit).await {
        Ok(rows) => Json(json!({
            "jobs": rows.iter()
                .filter(|j| own_ids.as_ref().is_none_or(|ids| ids.iter().any(|o| o == &j.device_id)))
                .take(clamp_limit(q.limit, 20) as usize)
                .map(job_json).collect::<Vec<_>>(),
            "serverTime": auth::now(),
        }))
        .into_response(),
        Err(e) => internal(e),
    }
}

/// 取消队列任务：排队中立即取消；运行中标记取消，worker 在
/// 下一个检查点停（不重试）；已结束的报冲突。
async fn cancel_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if caller.device_udid().is_some() {
        match db::get_job(&state.db, &id).await {
            Ok(Some(job)) => {
                let app = match db::get_app(&state.db, &job.app_id).await {
                    Ok(Some(app)) => app,
                    Ok(None) => return api_error(StatusCode::NOT_FOUND, "job_not_found", "未找到任务"),
                    Err(e) => return internal(e),
                };
                if let Err(resp) = require_app_scope(&state, &caller, &app).await {
                    return resp;
                }
            }
            Ok(None) => return api_error(StatusCode::NOT_FOUND, "job_not_found", "未找到任务"),
            Err(e) => return internal(e),
        }
    }
    match db::cancel_queued_job(&state.db, &id).await {
        Ok(Some(status)) if status == "cancelled" => {
            Json(json!({ "ok": true, "jobId": id, "status": "cancelled" }))
                .into_response()
        }
        Ok(Some(status)) if status == "running" => {
            scheduler::request_job_cancel(&id);
            Json(json!({
                "ok": true, "jobId": id, "status": "running",
                "cancelRequested": true,
            }))
            .into_response()
        }
        Ok(Some(status)) => api_error(
            StatusCode::CONFLICT,
            "job_not_cancellable",
            format!("任务已{status}，不能取消"),
        ),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            "未找到任务",
        ),
        Err(e) => internal(e),
    }
}

/// 删除已结束的任务记录；排队/运行中的先取消再删。
async fn delete_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    match db::delete_terminal_job(&state.db, &id).await {
        Ok(true) => {
            Json(json!({ "ok": true, "jobId": id, "deleted": true }))
                .into_response()
        }
        Ok(false) => match db::get_job(&state.db, &id).await {
            Ok(Some(job)) => api_error(
                StatusCode::CONFLICT,
                "job_active",
                format!("任务{}中，先取消再删除", job.status),
            ),
            Ok(None) => api_error(
                StatusCode::NOT_FOUND,
                "job_not_found",
                "未找到任务",
            ),
            Err(e) => internal(e),
        },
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
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let own_ids = match own_device_ids(&state, &caller).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let fetch_limit = if own_ids.is_some() { 100 } else { clamp_limit(q.limit, 50) };
    let rows = match db::list_jobs(&state.db, fetch_limit).await {
        Ok(rows) => rows,
        Err(e) => return internal(e),
    };
    let notices = ops::notices(&state, None).await;
    Json(json!({
        "logs": rows.iter()
            .filter(|j| own_ids.as_ref().is_none_or(|ids| ids.iter().any(|o| o == &j.device_id)))
            .take(clamp_limit(q.limit, 50) as usize)
            .map(job_json).collect::<Vec<_>>(),
        "refreshFailures": notices["refreshFailures"].clone(),
        "notices": notices["messages"].clone(),
        "serverTime": auth::now(),
    }))
    .into_response()
}

async fn get_settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let cfg = &state.config;
    // 设备令牌不下发服务器内部路径/绑定地址（手机用不上）。
    let device_view = caller.device_udid().is_some();
    Json(json!({
        "mustChangePassword": admin::must_change_password(),
        "transport": ops::transport_mode(&state.db).await,
        "anisetteUrl": state.anisette_url.read().await.clone(),
        "bind": if device_view { "" } else { &cfg.server.bind },
        "logLevel": if device_view { "" } else { &cfg.server.log_level },
        "databasePath": if device_view { "" } else { &cfg.storage.database_path },
        "ipaDir": if device_view { "" } else { &cfg.storage.ipa_dir },
        "intervalHours": cfg.scheduler.interval_hours,
        "refreshWindowDays": cfg.scheduler.refresh_window_days,
        "workerThreads": cfg.scheduler.worker_threads,
        "mdnsEnabled": cfg.discovery.mdns_enabled,
        "mdnsInterface": cfg.discovery.mdns_interface,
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
    if app.ipa_path.is_none() && app.bundle_id != "com.SideStore.SideStore" {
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
        None => tokio::fs::metadata(api::sidebridge_ipa_path(state))
            .await
            .map(|m| m.len())
            .unwrap_or(0),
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
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = require_app_scope(&state, &caller, &app).await {
        return resp;
    }
    match enqueue_refresh(&state, &app).await {
        Ok(job_id) => Json(json!({ "ok": true, "jobId": job_id })).into_response(),
        Err(resp) => resp,
    }
}

/// POST apps/{id}/sign-refresh — 手机本地直连/回环续签：
/// 服务器只用已存 IPA 签名（SignOnly），已签包走
/// jobs/{jobId}/signed.ipa 下载，手机自己装回本机；
/// 装好后调 local-installed 回写剩余。服务器不连设备。
async fn sign_refresh_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c, Err(resp) => return resp,
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = require_app_scope(&state, &caller, &app).await { return resp; }
    let Some(account_id) = app.account_id.clone() else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "此应用未关联账号，无法续签");
    };
    let ipa_path = match &app.ipa_path {
        Some(path) => path.clone(),
        None if app.bundle_id == "com.SideStore.SideStore" =>
            api::sidebridge_ipa_path(&state).to_string_lossy().to_string(),
        None => return api_error(StatusCode::BAD_REQUEST, "bad_request", "无已存 IPA，无法续签"),
    };
    if let Some(existing) = db::active_job_for_app(&state.db, &app.id).await {
        return Json(json!({ "ok": true, "jobId": existing, "alreadyQueued": true })).into_response();
    }
    let ipa_len = tokio::fs::metadata(&ipa_path).await.map(|m| m.len()).unwrap_or(0);
    let disk_reservation = match api::reserve_disk_bytes(&state, api::portal_sign_reserve_bytes(ipa_len)).await {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "bad_request", e),
    };
    let job_id = uuid::Uuid::new_v4().to_string();
    match db::insert_job(&state.db, &job_id, &app.id, "sign").await {
        Ok(true) => {}
        Ok(false) => return api_error(StatusCode::CONFLICT, "sign_in_progress", "此应用已有排队/运行中的任务"),
        Err(e) => return internal(e),
    }
    let out_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs").join(&job_id);
    let req = JobRequest {
        job_id: job_id.clone(), app_id: app.id.clone(),
        device_id: app.device_id.clone(), account_id,
        kind: JobKind::SignOnly { ipa_path, out_dir: out_dir.to_string_lossy().to_string() },
        disk_reservation: Some(disk_reservation),
    };
    if let Err(e) = scheduler::enqueue_job(&state, req).await {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "server_busy", e);
    }
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "jobId": job_id }))).into_response()
}

/// POST apps/{id}/local-installed — 手机本地直连/回环装好后回写：
/// 只认本设备令牌/管理员且应用属本设备，更新 installed/last_refreshed，
/// 剩余天数随之刷新。不接受客户端传时间，服务器时钟为准。
/// 带 jobId 时整条续签任务一并收尾：签名 done 只是半程，
/// 本地装好才算整条完成（stage=installed，finished_at 刷新到装好时刻）。
async fn local_installed_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c, Err(resp) => return resp,
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = require_app_scope(&state, &caller, &app).await { return resp; }
    let req: LocalInstallReport = if body.is_empty() {
        LocalInstallReport::default()
    } else {
        match parse_body(&body) { Ok(r) => r, Err(resp) => return resp }
    };
    match db::mark_app_installed(&state.db, &app.id, &app.bundle_id).await {
        Ok(_) => {
            if let Some(job_id) = req.job_id.as_deref().filter(|j| !j.trim().is_empty()) {
                // 只收尾本应用的 sign 任务；对不上不误伤别的任务。
                let _ = sqlx::query(
                    "UPDATE jobs SET stage = 'installed', progress = 100, finished_at = ? \
                     WHERE id = ? AND app_id = ? AND kind = 'sign' AND status = 'done'",
                )
                .bind(auth::now())
                .bind(job_id.trim())
                .bind(&app.id)
                .execute(&state.db)
                .await;
            }
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => {
            // 回写本身失败也算整条续签失败：任务翻 failed，
            // 队列/上次结果与手机报错一致，不再假完成。
            if let Some(job_id) = req.job_id.as_deref().filter(|j| !j.trim().is_empty()) {
                mark_sign_job_failed(&state, job_id.trim(), &app.id,
                    &format!("本地安装回写失败：{e}")).await;
            }
            internal(e)
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LocalInstallReport {
    #[serde(default)]
    job_id: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// sign 任务整条失败收尾：签名 done 只是半程，本地安装/回写
/// 失败时翻 failed 并记原因，队列与 refreshFailures 同源。
async fn mark_sign_job_failed(state: &AppState, job_id: &str, app_id: &str, error: &str) {
    let _ = sqlx::query(
        "UPDATE jobs SET status = 'failed', stage = 'local_install_failed', \
         error = ?, finished_at = ? \
         WHERE id = ? AND app_id = ? AND kind = 'sign' \
         AND status IN ('done', 'running', 'queued')",
    )
    .bind(auth::redact_sensitive(error))
    .bind(auth::now())
    .bind(job_id)
    .bind(app_id)
    .execute(&state.db)
    .await;
}

/// POST apps/{id}/local-install-failed — 手机本地安装失败回写：
/// {jobId, error}。整条续签以失败收尾，队列/上次结果显示失败，
/// 不再签名 done 就假完成。只认本设备令牌/管理员且应用属本设备。
async fn local_install_failed_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c, Err(resp) => return resp,
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = require_app_scope(&state, &caller, &app).await { return resp; }
    let req: LocalInstallReport = if body.is_empty() {
        LocalInstallReport::default()
    } else {
        match parse_body(&body) { Ok(r) => r, Err(resp) => return resp }
    };
    let error = req.error.as_deref().map(str::trim).filter(|e| !e.is_empty())
        .unwrap_or("本地安装失败");
    let message = format!("本地安装失败：{error}");
    // 有 jobId 精确翻那条；没带则翻本应用最近一条 sign done
    // （旧客户端不带 jobId 也能把整条状态对齐）。
    let job_id = match req.job_id.as_deref().map(str::trim).filter(|j| !j.is_empty()) {
        Some(j) => Some(j.to_string()),
        None => sqlx::query_scalar::<_, String>(
            "SELECT id FROM jobs WHERE app_id = ? AND kind = 'sign' AND status = 'done' \
             ORDER BY finished_at DESC LIMIT 1",
        )
        .bind(&app.id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten(),
    };
    if let Some(job_id) = &job_id {
        mark_sign_job_failed(&state, job_id, &app.id, &message).await;
    }
    Json(json!({ "ok": true, "jobId": job_id, "status": "failed" })).into_response()
}

async fn refresh_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match db::get_device(&state.db, &id).await {
        Ok(Some(device)) => {
            if let Err(resp) = helper::require_device_scope(&caller, &device.udid) {
                return resp;
            }
        }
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
    let mut job_ids: Vec<String> = Vec::new();
    let mut last_error: Option<String> = None;
    for app in &apps {
        if !app.refresh_enabled
            || (app.ipa_path.is_none() && app.bundle_id != "com.SideStore.SideStore")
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
            Ok(job_id) => {
                queued += 1;
                job_ids.push(job_id);
            }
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
    Json(json!({ "ok": true, "queued": queued, "skipped": skipped, "jobIds": job_ids })).into_response()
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
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: RefreshEnabledRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = require_app_scope(&state, &caller, &app).await {
        return resp;
    }
    match db::set_app_refresh(&state.db, &id, req.enabled).await {
        Ok(()) => Json(json!({ "ok": true, "enabled": req.enabled })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct DeviceIpRequest {
    #[serde(default)]
    ip: Option<String>,
    /// 手机自动上报的候选地址（已按可达性排序：Tailscale/Wi-Fi 等），
    /// 第一个作主地址、第二个作 fallback；不用用户手填。
    #[serde(default)]
    ips: Vec<String>,
}

/// POST /helper/api/admin/devices/{id}/ip
/// 管理员：手动改设备 IP（清 mDNS fallback，旧口径）。
/// 设备令牌：只能给本机自动上报直连候选 IP，写主地址 +
/// fallback 并刷新 last_seen，不清配对端口。续签前手机先
/// 调这个，服务端不再拿空 IP 去连而报格式不对。
async fn change_device_ip(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: DeviceIpRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut raw_candidates: Vec<String> = Vec::new();
    if let Some(ip) = req.ip.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        raw_candidates.push(ip.to_string());
    }
    for ip in &req.ips {
        let ip = ip.trim();
        if !ip.is_empty() && !raw_candidates.iter().any(|v| v == ip) {
            raw_candidates.push(ip.to_string());
        }
    }
    let mut candidates: Vec<String> = Vec::new();
    for raw in &raw_candidates {
        if let Ok(ip) = auth::validate_device_ip(raw) {
            let ip = ip.to_string();
            if !candidates.contains(&ip) {
                candidates.push(ip);
            }
        }
    }
    let Some(ip) = candidates.first().cloned() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "没拿到可用的直连 IP：请连同一 Wi-Fi 后在 SideBridge 里重试，应用会自动上报，不用手填",
        );
    };
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(device)) => device,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = helper::require_device_scope(&caller, &device.udid) {
        return resp;
    }
    let fallback = candidates.get(1).map(String::as_str);
    let result = match caller {
        helper::Caller::Device(_) => {
            db::update_device_reported_endpoint(&state.db, &id, &ip, fallback).await
        }
        helper::Caller::Admin => db::update_device_ip(&state.db, &id, &ip).await,
    };
    match result {
        Ok(()) => Json(json!({
            "ok": true,
            "ip": ip,
            "fallbackIp": fallback,
        }))
        .into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct DeviceNameRequest {
    name: String,
    #[serde(default)]
    udid: Option<String>,
}

/// POST /helper/api/admin/devices/{id}/name — 助手 USB 识别到
/// lockdown DeviceName 真名时自动回写，已注册设备不用重跑向导
/// 就从尾号占位名变成真名。带 udid 时必须与该设备一致，
/// 防把 A 机的名字写到 B 机记录上。
async fn change_device_name(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let req: DeviceNameRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(name) = onboard::sanitize_device_name(Some(&req.name)) else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "设备名不能为空");
    };
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(d)) => d,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    if let Some(udid) = req.udid.as_deref().filter(|u| !u.trim().is_empty()) {
        let same = auth::normalize_udid(udid)
            .zip(auth::normalize_udid(&device.udid))
            .is_some_and(|(a, b)| a == b);
        if !same {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "设备 UDID 与记录不一致，未改名",
            );
        }
    }
    if device.name == name {
        return Json(json!({ "ok": true, "name": name, "changed": false })).into_response();
    }
    match sqlx::query("UPDATE devices SET name = ? WHERE id = ?")
        .bind(&name)
        .bind(&id)
        .execute(&state.db)
        .await
    {
        Ok(_) => {
            api::clear_portal_caches(&state);
            Json(json!({ "ok": true, "name": name, "changed": true })).into_response()
        }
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
    // 服务器存的 SideBridge 自家包是共享资产，删应用/设备不删它。
    if std::path::Path::new(path) == api::sidebridge_ipa_path(state) {
        return;
    }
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
        // 助手插 USB 时本地读已装列表上报（source=usb）：服务端在
    // VPS 上够不着家里局域网 IP，不该逼用户手填 IP。没上报才
    // 走服务端按已识别 IP（mDNS/已存）实连。
    let reported: Option<std::collections::HashSet<String>> =
        serde_json::from_slice::<Value>(&body).ok().and_then(|v| {
            v.get("installedBundleIds")?.as_array().map(|a| {
                a.iter().filter_map(|x| x.as_str().map(|x| x.to_string()))
                    .filter(|x| !x.is_empty() && x.len() <= 255).collect()
            })
        }).filter(|set: &std::collections::HashSet<String>| !set.is_empty());
    // 上报列表里已没有这个应用 = 助手已在本地卸载，只删记录；
    // 还在列表里或没上报，走服务端实连卸载（原流程）。
    let already_gone = reported.as_ref().is_some_and(|set| {
        !set.iter().any(|b| {
            b == &app.bundle_id
                || b.strip_prefix(&app.bundle_id)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    });
    if !already_gone {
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
            sideload::pairing_port(device.port),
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

// ---------------------------------------------------------------------------
// P2 补齐：证书 / 主 ID / 配对导出导入 / 同步 / 任意 IPA / 图标
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertificatesQuery {
    #[serde(default)]
    account_id: Option<String>,
}

/// GET /helper/api/admin/certificates[?accountId=] — 单张证书列表
/// （序列号/到期/状态/机器名），默认主 ID。只读 Apple 门户，走
/// portal 串行锁；不回证书内容/私钥（cert_content 不外露）。
async fn admin_certificates(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CertificatesQuery>,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    if !auth::rate_limit_ok(&format!("certificates:helper:{token_id}"), 10, 60) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "查询证书太频繁，稍后再试",
        );
    }
    // 目标账号：指定 accountId 或主 ID；会话缺失明说，不装没账号。
    let row = match q.account_id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(id) => match db::list_accounts(&state.db).await {
            Ok(rows) => match rows.into_iter().find(|r| r.id == id) {
                Some(row) => row,
                None => return not_found("账号"),
            },
            Err(e) => {
                return internal(e)
            }
        },
        None => match api::primary_account_row(&state).await {
            Some(row) => row,
            None => {
                return Json(json!({
                    "loggedIn": false,
                    "certCount": Value::Null,
                    "certLimit": Value::Null,
                    "certificates": [],
                }))
                .into_response()
            }
        },
    };
    let encrypted_spd: Option<Vec<u8>> = match sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT session_blob FROM apple_accounts WHERE id = ?",
    )
    .bind(&row.id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(v) => v.flatten().filter(|b| !b.is_empty()),
        Err(e) => return internal(e),
    };
    let Some(encrypted_spd) = encrypted_spd else {
        return api_error(
            StatusCode::CONFLICT,
            "session_missing",
            "这个账号的登录会话已丢失，请重新登录 Apple ID",
        );
    };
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
    // 免费团队证书上限口径与 onboard cert-status 一致。
    let cert_limit = match team.r#type.as_deref() {
        Some(t)
            if t.to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|token| token == "free") =>
        {
            Some(api::FREE_TEAM_CERT_LIMIT)
        }
        _ => None,
    };
    let certs = match dev_session.list_ios_certs(&team).await {
        Ok(certs) => certs,
        Err(e) => {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "internal",
                format!("查询证书失败：{e}"),
            )
        }
    };
    onboard::store_cert_cache(&row.id, certs.len(), cert_limit);
    let now = auth::now();
    let certificates: Vec<Value> = certs
        .iter()
        .map(|cert| {
            let expires_at = cert.expiration_date.map(|d| {
                let st: std::time::SystemTime = d.into();
                let dt: chrono::DateTime<chrono::Utc> = st.into();
                dt.timestamp()
            });
            json!({
                "name": cert.name,
                "certificateId": cert.certificate_id,
                "serialNumber": cert.serial_number,
                "machineName": cert.machine_name,
                "platform": cert.certificate_platform,
                "status": cert.status,
                "expiresAt": expires_at,
                "remainingSecs": expires_at.map(|at| at - now),
            })
        })
        .collect();
    Json(json!({
        "loggedIn": true,
        "accountId": row.id,
        "appleId": auth::mask_email(&row.apple_id),
        "teamId": team.team_id,
        "teamName": team.name,
        "certCount": certificates.len(),
        "certLimit": cert_limit,
        "certificates": certificates,
    }))
    .into_response()
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteCertRequest {
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default, alias = "password")]
    admin_password: Option<String>,
}

/// POST /helper/api/admin/certificates/delete — 删除（吊销）一张
/// 开发证书。管理员密码复核；删的是本服务器在用的证书
/// （machineName=jas 或未知）时先隔离本地私钥再吊销，成功删
/// 私钥、明确失败回滚、超时保持隔离，与门户 revoke_all 同口径。
/// 用这张证书签的应用会失效，界面二次确认写清。
async fn admin_delete_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DeleteCertRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await
    {
        return resp;
    }
    let Some(serial) = req.serial_number.as_deref().map(str::trim)
        .filter(|x| !x.is_empty() && x.len() <= 128
            && x.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_string)
    else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request",
            "没拿到证书序列号，刷新证书列表后再删");
    };
    if api::active_sign_jobs() > 0 {
        return api_error(StatusCode::CONFLICT, "sign_in_progress",
            "正在签名，等签名结束再删证书");
    }
    let row = match req.account_id.as_deref().filter(|x| !x.trim().is_empty()) {
        Some(id) => match db::list_accounts(&state.db).await {
            Ok(rows) => match rows.into_iter().find(|r| r.id == id) {
                Some(row) => row,
                None => return not_found("账号"),
            },
            Err(e) => return internal(e),
        },
        None => match api::primary_account_row(&state).await {
            Some(row) => row,
            None => return api_error(StatusCode::CONFLICT, "not_logged_in",
                "还没有 Apple ID 账号"),
        },
    };
    let encrypted_spd: Option<Vec<u8>> = match sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT session_blob FROM apple_accounts WHERE id = ?",
    ).bind(&row.id).fetch_optional(&state.db).await {
        Ok(v) => v.flatten().filter(|b| !b.is_empty()),
        Err(e) => return internal(e),
    };
    let Some(encrypted_spd) = encrypted_spd else {
        return api_error(StatusCode::CONFLICT, "session_missing",
            "这个账号的登录会话已丢失，请重新登录 Apple ID");
    };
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
    let certs = match auth::with_portal_timeout("列出证书",
        auth::PORTAL_EXTERNAL_TIMEOUT, dev_session.list_ios_certs(&team)).await {
        Ok(c) => c,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, "internal",
            format!("查询证书失败，未删除：{e}")),
    };
    let Some(cert) = certs.iter()
        .find(|c| c.serial_number.as_deref() == Some(serial.as_str()))
    else {
        return api_error(StatusCode::NOT_FOUND, "not_found",
            "这张证书已经不在了，刷新列表看看");
    };
    let own = cert.machine_name.as_deref().is_none_or(|m| m == "jas");
    // 本服务器在用的证书：先隔离本地私钥，隔离失败不吊销。
    let mut quarantines = Vec::new();
    if own {
        use sha2::Digest;
        let prefix = sideload::account_storage_prefix(&row.apple_id);
        let mut keys: Vec<String> = Vec::new();
        for email in [row.apple_id.clone(), row.apple_id.to_lowercase()] {
            let hash = hex::encode(sha2::Sha256::digest(email.as_bytes()));
            let key = format!("{prefix}/{hash}/key");
            if !keys.contains(&key) { keys.push(key); }
        }
        for key in &keys {
            match db::storage::prepare_revoked_key_quarantine(
                &state.db, &state.crypto, key).await {
                Ok(q) => quarantines.push(q),
                Err(e) => {
                    for q in &quarantines {
                        let _ = db::storage::rollback_revoked_key_quarantine(
                            &state.db, q).await;
                    }
                    return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal",
                        format!("删除已中止（证书还没删）：{e}"));
                }
            }
        }
    }
    let result = auth::with_portal_timeout("吊销证书",
        auth::PORTAL_EXTERNAL_TIMEOUT,
        dev_session.revoke_development_cert(&team, &serial, None)).await;
    match result {
        Ok(()) => {
            for q in &quarantines {
                let _ = db::storage::delete_quarantined_revoked_key(
                    &state.db, &state.crypto, q).await;
            }
            api::clear_portal_caches(&state);
            tracing::info!("证书 {} 已通过小助手删除", auth::mask_tail(&serial));
            Json(json!({"ok": true, "revoked": true,
                "certCount": certs.len().saturating_sub(1)})).into_response()
        }
        Err(e) => {
            let timed_out = auth::is_portal_external_timeout(&e);
            if !timed_out {
                for q in &quarantines {
                    let _ = db::storage::rollback_revoked_key_quarantine(
                        &state.db, q).await;
                }
            }
            api::clear_portal_caches(&state);
            api_error(StatusCode::BAD_GATEWAY, "internal", if timed_out {
                format!("删证书超时，结果未确认：刷新证书列表核对还在不在，不要马上重试（{e}）")
            } else {
                format!("删证书失败，证书还在：{e}")
            })
        }
    }
}

/// POST /helper/api/admin/accounts/{id}/primary — 切换主 ID。
/// 门户没有这个操作（is_primary 以前只能靠首登/删号晋升），这里
/// 补上：签名进行中拒绝（在跑的任务按旧主 ID 读的账号），切换后
/// 清证书/门户缓存，免得 status 还报旧账号的证书数。
async fn admin_switch_primary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let row = match db::list_accounts(&state.db).await {
        Ok(rows) => match rows.into_iter().find(|r| r.id == id) {
            Some(row) => row,
            None => return not_found("账号"),
        },
        Err(e) => return internal(e),
    };
    // 向导签名与门户操作在本基线持 portal 锁：拿不到锁即有人在
    // 签名/刷新，拒绝切换；守卫持有到事务提交后。
    let _portal_guard = match auth::try_acquire_portal_lock() {
        Some(guard) => guard,
        None => {
            return api_error(
                StatusCode::CONFLICT,
                "portal_busy",
                "正在签名/刷新，等任务结束再切换主 ID",
            )
        }
    };
    if api::active_sign_jobs() > 0 {
        return api_error(
            StatusCode::CONFLICT,
            "sign_in_progress",
            "正在签名，等签名结束再切换主 ID",
        );
    }
    {
        let logins = state.pending_logins.lock().await;
        if logins
            .values()
            .any(|pending| pending.apple_id.eq_ignore_ascii_case(&row.apple_id))
        {
            return api_error(
                StatusCode::CONFLICT,
                "login_in_progress",
                "这个账号正在登录，等登录结束或取消后再切换",
            );
        }
    }
    // 两步更新同一事务：任何时刻至多一个主 ID，失败全回滚。
    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    let write_result: Result<u64, sqlx::Error> = async {
        sqlx::query("UPDATE apple_accounts SET is_primary = 0 WHERE is_primary != 0")
            .execute(&mut *tx)
            .await?;
        let updated = sqlx::query("UPDATE apple_accounts SET is_primary = 1 WHERE id = ?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        Ok(updated.rows_affected())
    }
    .await;
    match write_result {
        Ok(1) => {
            if let Err(e) = tx.commit().await {
                return internal(e);
            }
        }
        Ok(_) => {
            let _ = tx.rollback().await;
            return not_found("账号");
        }
        Err(e) => {
            let _ = tx.rollback().await;
            return internal(e);
        }
    }
    onboard::clear_cert_cache();
    api::clear_portal_caches(&state);
    tracing::info!(
        "Primary Apple ID switched to {} via helper",
        auth::mask_email(&row.apple_id)
    );
    Json(json!({
        "ok": true,
        "accountId": row.id,
        "appleId": auth::mask_email(&row.apple_id),
        "isPrimary": true,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingExportRequest {
    #[serde(default)]
    admin_password: Option<String>,
    #[serde(default)]
    pairing_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingImportRequest {
    #[serde(default)]
    admin_password: Option<String>,
    #[serde(default)]
    pairing_base64: Option<String>,
    #[serde(default)]
    pairing_type: Option<String>,
}

fn pairing_file_name(udid: &str, pairing_type: &str) -> String {
    format!("pairing-{pairing_type}-{}.plist", auth::mask_tail(udid))
}

/// 解密一份 device_pairings 行：AAD 上下文按入库时的 UDID 拼写绑，
/// 大小写变体行先按行内拼写试、再按大写归一试。
fn decrypt_pairing_row(
    state: &AppState,
    stored_udid: &str,
    pairing_type: &str,
    blob: &[u8],
) -> Option<Vec<u8>> {
    state
        .crypto
        .decrypt_with_context(&crypto::ctx_pairing(stored_udid, pairing_type), blob)
        .ok()
        .or_else(|| {
            state
                .crypto
                .decrypt_with_context(
                    &crypto::ctx_pairing(&stored_udid.to_uppercase(), pairing_type),
                    blob,
                )
                .ok()
        })
}

/// POST /helper/api/admin/devices/{id}/pairing/export — 导出配对。
/// 配对文件含设备私钥：helper 令牌之外再验管理员密码（限流），
/// 响应 no-store。不指定 pairingType 时两份都给（pairings 数组），
/// 顶层 pairingBase64 为 rppairing（没有则 lockdown）。
async fn admin_pairing_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: PairingExportRequest = if body.is_empty() {
        PairingExportRequest {
            admin_password: None,
            pairing_type: None,
        }
    } else {
        match parse_body(&body) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    if let Err(resp) = require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await {
        return resp;
    }
    let want_type = match req.pairing_type.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(t @ ("lockdown" | "rppairing")) => Some(t.to_string()),
        Some(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "pairingType 只能是 lockdown 或 rppairing",
            )
        }
    };
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(device)) => device,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    let rows = match sqlx::query(
        "SELECT udid, pairing_type, pairing_blob, updated_at FROM device_pairings \
         WHERE upper(udid) = upper(?) ORDER BY pairing_type",
    )
    .bind(&device.udid)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return internal(e),
    };
    let mut pairings: Vec<Value> = Vec::new();
    for row in &rows {
        let pairing_type: String = row.get("pairing_type");
        if want_type.as_deref().is_some_and(|t| t != pairing_type) {
            continue;
        }
        let stored_udid: String = row.get("udid");
        let blob: Vec<u8> = row.get("pairing_blob");
        let Some(bytes) = decrypt_pairing_row(&state, &stored_udid, &pairing_type, &blob) else {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "配对文件解密失败",
            );
        };
        pairings.push(json!({
            "pairingType": pairing_type,
            "pairingBase64": BASE64_STANDARD.encode(&bytes),
            "fileName": pairing_file_name(&device.udid, &pairing_type),
            "updatedAt": row.get::<Option<i64>, _>("updated_at"),
        }));
    }
    // 老设备可能只有 devices.pairing_blob（rppairing）没有分类型行。
    if pairings.is_empty() && want_type.as_deref().is_none_or(|t| t == "rppairing") {
        if let Ok(bytes) = state.crypto.decrypt_with_context(
            &crypto::ctx_device_pairing(&device.udid),
            &device.pairing_blob,
        ) {
            pairings.push(json!({
                "pairingType": "rppairing",
                "pairingBase64": BASE64_STANDARD.encode(&bytes),
                "fileName": pairing_file_name(&device.udid, "rppairing"),
                "updatedAt": Value::Null,
            }));
        }
    }
    if pairings.is_empty() {
        return api_error(
            StatusCode::NOT_FOUND,
            "pairing_not_found",
            "这台设备还没有可导出的配对文件",
        );
    }
    let primary = pairings
        .iter()
        .find(|p| p["pairingType"] == "rppairing")
        .unwrap_or(&pairings[0])
        .clone();
    tracing::info!(
        "Pairing exported for device {} via helper (password rechecked)",
        auth::mask_tail(&device.udid)
    );
    let mut resp = Json(json!({
        "ok": true,
        "deviceId": device.id,
        "udid": device.udid.to_uppercase(),
        "pairingType": primary["pairingType"].clone(),
        "pairingBase64": primary["pairingBase64"].clone(),
        "fileName": primary["fileName"].clone(),
        "pairings": pairings,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

/// POST /helper/api/admin/devices/{id}/pairing/import — 重新导入配对。
/// 口径与门户 reimport_pairing 一致并扩到 lockdown：结构校验 +
/// 内嵌 UDID 核对；rppairing 再实连设备验归属（lockdown 服务端
/// 无实连通道，只做结构+内嵌 UDID，响应 verifiedLive 明说）。
/// 令牌 + 管理员密码复核；写 device_pairings，rppairing 同步
/// devices.pairing_blob，同一事务。
async fn admin_pairing_import(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: PairingImportRequest = match parse_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_password_recheck(&token_id, &headers, req.admin_password.as_deref()).await {
        return resp;
    }
    let pairing_type = match req.pairing_type.as_deref().map(str::trim) {
        None | Some("") => "rppairing".to_string(),
        Some(t @ ("lockdown" | "rppairing")) => t.to_string(),
        Some(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "pairingType 只能是 lockdown 或 rppairing",
            )
        }
    };
    let Some(pairing_b64) = req.pairing_base64.filter(|s| !s.trim().is_empty()) else {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "缺少 pairingBase64");
    };
    if pairing_b64.len() > 2 * 1024 * 1024 {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "配对文件过大");
    }
    let bytes = match BASE64_STANDARD.decode(pairing_b64.trim()) {
        Ok(b) => b,
        Err(e) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("base64 无效：{e}"),
            )
        }
    };
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "配对文件为空或过大");
    }
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(device)) => device,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    let validated = if pairing_type == "lockdown" {
        sideload::validate_lockdown_pairing_bytes_for_udid(&bytes, &device.udid)
    } else {
        sideload::validate_pairing_bytes(&bytes)
            .and_then(|()| sideload::check_embedded_udid_matches(&bytes, &device.udid))
    };
    if let Err(e) = validated {
        return api_error(
            StatusCode::BAD_REQUEST,
            "pairing_invalid",
            format!("配对文件格式不对：{e}"),
        );
    }
    // rppairing 实连验归属（手动 IP 优先、mDNS 兜底），与门户一致。
    let mut verified_live = false;
    if pairing_type == "rppairing" {
        let fetched = match sideload::fetch_device_identity(&device.ip, sideload::pairing_port(device.port), &bytes).await {
            Ok(v) => Ok(v),
            Err(manual_err) => match device.mdns_ip.as_deref().filter(|ip| *ip != device.ip) {
                Some(ip) => sideload::fetch_device_identity(ip, sideload::pairing_port(device.port), &bytes)
                    .await
                    .map_err(|e| format!("{manual_err}（mDNS 地址也失败：{e}）")),
                None => Err(manual_err.to_string()),
            },
        };
        let (fetched_udid, _name) = match fetched {
            Ok(v) => v,
            Err(e) => {
                return api_error(
                    StatusCode::BAD_GATEWAY,
                    "device_unreachable",
                    format!("无法用新配对文件连接设备验证归属：{e}"),
                )
            }
        };
        if !sideload::udids_match(&fetched_udid, &device.udid) {
            return api_error(
                StatusCode::BAD_REQUEST,
                "pairing_udid_mismatch",
                "配对文件属于另一台设备，已拒绝导入",
            );
        }
        verified_live = true;
    }
    let udid = device.udid.to_uppercase();
    let enc_pairing = state
        .crypto
        .encrypt_with_context(&crypto::ctx_pairing(&udid, &pairing_type), &bytes);
    let enc_device = state
        .crypto
        .encrypt_with_context(&crypto::ctx_device_pairing(&device.udid), &bytes);
    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    // 实连校验慢，事务内再确认设备记录没被删/换。
    let current_udid: Option<String> =
        match sqlx::query_scalar("SELECT udid FROM devices WHERE id = ?")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.rollback().await;
                return internal(e);
            }
        };
    if !current_udid
        .as_deref()
        .is_some_and(|u| sideload::udids_match(u, &device.udid))
    {
        let _ = tx.rollback().await;
        return api_error(
            StatusCode::CONFLICT,
            "device_changed",
            "设备记录已变更，请刷新后重新导入",
        );
    }
    let write_result: Result<(), sqlx::Error> = async {
        // 清大小写变体旧行：其密文绑旧拼写上下文，留着会冒出过期副本。
        sqlx::query(
            "DELETE FROM device_pairings WHERE upper(udid) = ? AND pairing_type = ? AND udid <> ?",
        )
        .bind(&udid)
        .bind(&pairing_type)
        .bind(&udid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO device_pairings (udid, pairing_type, pairing_blob, updated_at) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(udid, pairing_type) DO UPDATE SET \
             pairing_blob = excluded.pairing_blob, updated_at = excluded.updated_at",
        )
        .bind(&udid)
        .bind(&pairing_type)
        .bind(&enc_pairing)
        .bind(auth::now())
        .execute(&mut *tx)
        .await?;
        if pairing_type == "rppairing" {
            sqlx::query("UPDATE devices SET pairing_blob = ? WHERE id = ?")
                .bind(&enc_device)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = write_result {
        let _ = tx.rollback().await;
        return internal(e);
    }
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    tracing::info!(
        "Pairing ({pairing_type}) re-imported for device {} via helper (verified_live={verified_live})",
        auth::mask_tail(&device.udid)
    );
    Json(json!({
        "ok": true,
        "deviceId": device.id,
        "udid": udid,
        "pairingType": pairing_type,
        "verifiedLive": verified_live,
    }))
    .into_response()
}

/// POST /helper/api/admin/devices/{id}/sync — 从设备同步：实连读
/// 已装 bundle 列表，清理服务器上已卸载的应用记录。口径与门户
/// reconcile_apps 一致：列表为空/疑似不完整不删，连续 3 次缺席
/// 且满 24 小时才真删（防一次读漏误删）。
async fn admin_device_sync(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(device)) => device,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    // 助手插 USB 时本地读已装列表上报（source=usb）：服务端在
    // VPS 上够不着家里局域网 IP，不该逼用户手填 IP。没上报才
    // 走服务端按已识别 IP（mDNS/已存）实连。
    let body_json: Option<Value> = serde_json::from_slice(&body).ok();
    let parse_ids = |key: &str| -> Option<std::collections::HashSet<String>> {
        body_json.as_ref().and_then(|v| {
            v.get(key)?.as_array().map(|a| {
                a.iter().filter_map(|x| x.as_str().map(|x| x.to_string()))
                    .filter(|x| !x.is_empty() && x.len() <= 255).collect()
            })
        }).filter(|set: &std::collections::HashSet<String>| !set.is_empty())
    };
    let reported = parse_ids("installedBundleIds");
    // 助手按开发签名筛出的侧载应用（免费名额真值），与手机全部
    // 应用列表分开：同步文案只报侧载数，不把 52 个普通应用算进去。
    let sideload_reported = parse_ids("sideloadBundleIds");
    if let Some(used) = body_json.as_ref()
        .and_then(|v| v.get("freeSlotsUsed")).and_then(|v| v.as_i64())
        .filter(|n| (0..=99).contains(n))
    {
        let sb = body_json.as_ref()
            .and_then(|v| v.get("sbInstalled")).and_then(|v| v.as_bool())
            .unwrap_or(false);
        let _ = ops::record_free_slots(&state.db, &device.udid, used, sb).await;
    }
    let installed = if let Some(set) = reported {
        set
    } else {
    let pairing_bytes = match state.crypto.decrypt_with_context(
        &crypto::ctx_device_pairing(&device.udid),
        &device.pairing_blob,
    ) {
        Ok(b) => b,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "配对文件解密失败",
            )
        }
    };
    match sideload::list_installed_bundle_ids(
        &device.ip,
        device.mdns_ip.as_deref(),
        sideload::pairing_port(device.port),
        &pairing_bytes,
        &device.udid,
    )
    .await
    {
        Ok(set) => set,
        Err(e) => {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "device_unreachable",
                format!("设备不可达：{e}"),
            )
        }
    }
    };
    if installed.is_empty() {
        return api_error(
            StatusCode::BAD_GATEWAY,
            "device_unreachable",
            "设备未返回应用，已跳过同步",
        );
    }
    let rows = match db::list_apps_for_device(&state.db, &device.id).await {
        Ok(rows) => rows,
        Err(e) => return internal(e),
    };
    // 签后 bundle 带团队后缀（com.SideStore.SideStore.<TEAMID>），
    // 只认全等会把已装应用判缺席、installed_at 永远补不上。
    let on_device = |bundle: &str| installed.iter().any(|b| {
        b == bundle || b.strip_prefix(bundle).is_some_and(|r| r.starts_with('.'))
    });
    let known: Vec<_> = rows.iter()
        .filter(|r| r.installed_at.is_some() || r.last_refreshed.is_some() || on_device(&r.bundle_id))
        .collect();
    let missing: Vec<_> = known
        .iter()
        .filter(|r| !on_device(&r.bundle_id))
        .collect();
    let matched_count = rows.iter().filter(|r| on_device(&r.bundle_id)).count();
    if known.len() >= 4 && missing.len() * 2 > known.len() {
        return api_error(
            StatusCode::CONFLICT,
            "sync_incomplete",
            "设备返回的应用列表不完整，已跳过清理以免误删",
        );
    }
    let mut pruned: Vec<String> = Vec::new();
    let mut pending_stale: Vec<String> = Vec::new();
    for app in &rows {
        if app.installed_at.is_none() && app.last_refreshed.is_none() && !on_device(&app.bundle_id) {
            continue;
        }
        if on_device(&app.bundle_id) {
            // USB 同步实证已装：补 installed_at，剩余天数不再未知；
            // SideBridge 补挂已存原包，图标/续签不再报无 IPA。
            let sb_ipa = crate::server::api::sidebridge_ipa_path(&state);
            let sb_ipa = (app.bundle_id == "com.SideStore.SideStore"
                && sb_ipa.is_file())
                .then(|| sb_ipa.to_string_lossy().to_string());
            let _ = sqlx::query(
                "UPDATE apps SET installed_at = COALESCE(installed_at, \
                   COALESCE((SELECT MAX(finished_at) FROM jobs WHERE jobs.app_id = apps.id \
                     AND jobs.status = 'done' AND jobs.finished_at IS NOT NULL), ?)), \
                 last_refreshed = COALESCE(last_refreshed, \
                   COALESCE((SELECT MAX(finished_at) FROM jobs WHERE jobs.app_id = apps.id \
                     AND jobs.status = 'done' AND jobs.finished_at IS NOT NULL), ?)), \
                 ipa_path = COALESCE(ipa_path, ?) WHERE id = ?")
                .bind(auth::now()).bind(auth::now()).bind(&sb_ipa).bind(&app.id)
                .execute(&state.db).await;
            let _ = sqlx::query("UPDATE apps SET stale_count = 0, stale_since = NULL WHERE id = ?")
                .bind(&app.id)
                .execute(&state.db)
                .await;
            continue;
        }
        let stale_row: Option<(i64, Option<i64>)> = sqlx::query_as(
            "UPDATE apps SET stale_count = stale_count + 1, \
             stale_since = COALESCE(stale_since, ?) WHERE id = ? \
             RETURNING stale_count, stale_since",
        )
        .bind(auth::now())
        .bind(&app.id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        let (stale, stale_since) = stale_row.unwrap_or((0, None));
        let stale_long_enough = stale_since.is_some_and(|since| auth::now() - since >= 24 * 3600);
        if stale < 3 || !stale_long_enough {
            pending_stale.push(app.bundle_id.clone());
            continue;
        }
        tracing::info!(
            "Pruning {} ({}) via helper sync: absent in {stale} consecutive syncs",
            app.display_name, app.bundle_id
        );
        if db::delete_app(&state.db, &app.id, &[]).await.is_ok() {
            pruned.push(app.bundle_id.clone());
        }
    }
    let _ = sqlx::query("UPDATE devices SET last_seen = ? WHERE id = ?")
        .bind(auth::now())
        .bind(&device.id)
        .execute(&state.db)
        .await;
    Json(json!({
        "ok": true,
        "deviceId": device.id,
        // installedCount 是侧载数（助手上报优先，否则与服务器
        // 记录对上的数）；手机全部应用数单独给 deviceAppCount，
        // 不再把系统/App Store 应用算进「已装」。
        "installedCount": sideload_reported.as_ref().map(|s| s.len()).unwrap_or(matched_count),
        "deviceAppCount": installed.len(),
        "knownCount": rows.len(),
        "missingCount": missing.len(),
        "prunedCount": pruned.len(),
        "prunedBundleIds": pruned,
        "pendingStaleBundleIds": pending_stale,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallIpaQuery {
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    store: Option<String>,
}

fn valid_bundle_id(bundle: &str) -> bool {
    // 与门户 install_ipa 同口径。
    !bundle.is_empty()
        && bundle.len() <= 255
        && bundle.trim() == bundle
        && !bundle.starts_with(['.', '-'])
        && !bundle.ends_with(['.', '-'])
        && !bundle.contains("..")
        && bundle
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// POST /helper/api/admin/devices/{id}/install-ipa — 任意 IPA 签名
/// 安装（门户 install_ipa 的 helper 版，multipart 流式落盘不占内存）。
/// 表单字段：ipa 文件（必填）、accountId（可选，默认主 ID）、
/// store（可选 true/false，默认 true 存下供续签；false 一次性装完删）。
/// accountId/store 也可放 query。成功 202 {jobId,...}，进度看
/// overview 的 jobs。设备不可达在收文件前先探，失败不白传。
async fn admin_install_ipa(
    state: State<AppState>,
    headers: HeaderMap,
    id: Path<String>,
    q: Query<InstallIpaQuery>,
    multipart: Multipart,
) -> Response {
    admin_install_ipa_inner(state, headers, id, q, multipart, false).await
}

/// POST /helper/api/admin/devices/{id}/sign-ipa — 只签名不网络
/// 安装：助手下载已签包后 USB 安装（设备不可达也照签）。
async fn admin_sign_ipa(
    state: State<AppState>,
    headers: HeaderMap,
    id: Path<String>,
    q: Query<InstallIpaQuery>,
    multipart: Multipart,
) -> Response {
    admin_install_ipa_inner(state, headers, id, q, multipart, true).await
}

/// 设备令牌范围校验（任务）：经 job→app→device 核 UDID。
/// 任务/应用/设备任一缺失都按已签包不存在处理，不泄漏
/// 他人任务是否存在。
async fn require_job_scope(
    state: &AppState,
    caller: &helper::Caller,
    job_id: &str,
) -> Result<(), Response> {
    if caller.device_udid().is_none() {
        return Ok(());
    }
    let not_found_resp = || {
        api_error(
            StatusCode::NOT_FOUND,
            "signed_ipa_not_found",
            "已签安装包不存在（签名还没完成或已过期），确认任务完成后再下载",
        )
    };
    let job = match db::get_job(&state.db, job_id).await {
        Ok(Some(job)) => job,
        Ok(None) => return Err(not_found_resp()),
        Err(e) => return Err(internal(e)),
    };
    let app = match db::get_app(&state.db, &job.app_id).await {
        Ok(Some(app)) => app,
        Ok(None) => return Err(not_found_resp()),
        Err(e) => return Err(internal(e)),
    };
    require_app_scope(state, caller, &app).await
}

/// GET /helper/api/admin/jobs/{job_id}/signed.ipa — 已签包下载
/// （sign-ipa 任务 done 后）：路径由 job_id 推导，只认本服务
/// 生成的 UUID 目录，不接受任意路径。
async fn admin_job_signed_ipa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if uuid::Uuid::parse_str(&job_id).is_err() {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "任务号格式不对");
    }
    if let Err(resp) = require_job_scope(&state, &caller, &job_id).await {
        return resp;
    }
    let path = std::path::PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs")
        .join(&job_id)
        .join("signed.ipa");
    if tokio::fs::metadata(&path).await.is_err() {
        return api_error(
            StatusCode::NOT_FOUND,
            "signed_ipa_not_found",
            "已签安装包不存在（签名还没完成或已过期），确认任务完成后再下载",
        );
    }
    api::stream_file_response(path, "signed.ipa")
        .await
        .unwrap_or_else(|resp| resp)
}

/// POST /helper/api/admin/devices/{id}/sign-sidebridge — SB 快捷：
/// 服务端直接下载 nightly-redo 的 SideBridge-redo.ipa到临时文件夹签名，不绕助手
/// 下载再上传。助手轮询任务（downloading 真实百分比/signing），
/// done 后下载 signed.ipa USB 安装，装完调 DELETE 清理。
async fn admin_sign_sidebridge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(resp) = helper::require_helper_admin(&state, &headers).await {
        return resp;
    }
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(d)) => d,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    let account = match api::primary_account_row(&state).await {
        Some(row) => row,
        None => return api_error(StatusCode::CONFLICT, "not_logged_in",
            "还没有 Apple ID 账号，先在小助手里登录"),
    };
    let disk_reservation = match api::reserve_disk_bytes(
        &state, api::portal_sign_reserve_bytes(64 * 1024 * 1024)).await {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "bad_request", e),
    };
    // 占位 app 行（真实 bundle 下载后校正）；ipa_path 不指向
    // 临时包，删净后不留悬空引用。
    let stored_sb = crate::server::api::sidebridge_ipa_path(&state);
    let stored_sb = stored_sb.is_file()
        .then(|| stored_sb.to_string_lossy().to_string());
    let app_id = match db::upsert_app(&state.db, &uuid::Uuid::new_v4().to_string(),
        &device.id, "com.SideStore.SideStore", "SideBridge", None,
        stored_sb.as_deref(), Some(&account.id)).await {
        Ok(id) => id,
        Err(e) => return internal(e),
    };
    let job_id = uuid::Uuid::new_v4().to_string();
    match db::insert_job(&state.db, &job_id, &app_id, "sign").await {
        Ok(true) => {}
        Ok(false) => return api_error(StatusCode::CONFLICT, "job_in_progress",
            "此应用已有排队/运行中的任务"),
        Err(e) => return internal(e),
    }
    let temp_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs").join(&job_id);
    let req = JobRequest {
        job_id: job_id.clone(), app_id: app_id.clone(),
        device_id: device.id.clone(), account_id: account.id.clone(),
        kind: JobKind::SignSideBridge {
            temp_dir: temp_dir.to_string_lossy().to_string(),
        },
        disk_reservation: Some(disk_reservation),
    };
    if let Err(e) = scheduler::enqueue_job(&state, req).await {
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "server_busy", e);
    }
    (StatusCode::ACCEPTED, Json(json!({
        "ok": true, "jobId": job_id, "appId": app_id,
        "deviceId": device.id, "displayName": "SideBridge",
    }))).into_response()
}

/// DELETE /helper/api/admin/jobs/{job_id}/signed.ipa — 助手 USB
/// 装完（或放弃）后清理：已签包连临时文件夹一起删，不留残留。
async fn admin_job_signed_ipa_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if uuid::Uuid::parse_str(&job_id).is_err() {
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "任务号格式不对");
    }
    if let Err(resp) = require_job_scope(&state, &caller, &job_id).await {
        return resp;
    }
    let dir = std::path::PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs").join(&job_id);
    let _ = tokio::fs::remove_dir_all(&dir).await;
    Json(json!({"ok": true})).into_response()
}

async fn admin_install_ipa_inner(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<InstallIpaQuery>,
    mut multipart: Multipart,
    sign_only: bool,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // 一次只收一个 IPA 上传（与门户同理，防并发打爆磁盘/队列）。
    static UPLOAD_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    let _upload_permit = match UPLOAD_SEM
        .get_or_init(|| tokio::sync::Semaphore::new(1))
        .try_acquire()
    {
        Ok(permit) => permit,
        Err(_) => {
            return api_error(
                StatusCode::CONFLICT,
                "upload_in_progress",
                "已有安装包在上传处理中，稍后再试",
            )
        }
    };
    let device = match db::get_device(&state.db, &id).await {
        Ok(Some(device)) => device,
        Ok(None) => return not_found("设备"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = helper::require_device_scope(&caller, &device.udid) {
        return resp;
    }
    if !sign_only {
        if let Err(e) = sideload::tcp_ping(&device.ip, device.mdns_ip.as_deref(), sideload::pairing_port(device.port)).await {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "device_unreachable",
                format!("设备不可达（{e}）。请确认设备已开机且在同一网络，然后重试。"),
            );
        }
    }

    let mut account_id = q.account_id.filter(|s| !s.trim().is_empty());
    let mut store = q
        .store
        .as_deref()
        .map(|s| matches!(s.trim().to_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(true);

    // 先落 staging（tmp 下隐藏文件），store 定了再挪到最终位置。
    let tmp_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir).join("tmp");
    if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
        return internal(e);
    }
    let file_id = uuid::Uuid::new_v4().to_string();
    let staging_path = tmp_dir.join(format!(".{file_id}.uploading"));
    let cleanup = |path: std::path::PathBuf| async move {
        let _ = tokio::fs::remove_file(&path).await;
    };

    let mut have_ipa = false;
    let mut ipa_len: u64 = 0;
    let mut field_count = 0usize;
    let upload_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20 * 60);
    loop {
        if tokio::time::Instant::now() >= upload_deadline {
            cleanup(staging_path.clone()).await;
            return api_error(
                StatusCode::REQUEST_TIMEOUT,
                "upload_timeout",
                "上传超时，请重试",
            );
        }
        let field =
            match tokio::time::timeout(std::time::Duration::from_secs(120), multipart.next_field())
                .await
            {
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    cleanup(staging_path.clone()).await;
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        format!("multipart 格式不对：{e}"),
                    );
                }
                Err(_) => {
                    cleanup(staging_path.clone()).await;
                    return api_error(
                        StatusCode::REQUEST_TIMEOUT,
                        "upload_timeout",
                        "上传超时，请重试",
                    );
                }
            };
        field_count += 1;
        if field_count > 16 {
            cleanup(staging_path.clone()).await;
            return api_error(StatusCode::BAD_REQUEST, "bad_request", "multipart 字段太多");
        }
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "ipa" | "file" | "app" => {
                if have_ipa {
                    cleanup(staging_path.clone()).await;
                    return api_error(StatusCode::BAD_REQUEST, "bad_request", "ipa 字段重复");
                }
                let mut field = field;
                let mut file = match tokio::fs::File::create(&staging_path).await {
                    Ok(f) => f,
                    Err(e) => {
                        return internal(e)
                    }
                };
                use tokio::io::AsyncWriteExt;
                let mut written: usize = 0;
                let mut head_checked = false;
                loop {
                    if tokio::time::Instant::now() >= upload_deadline {
                        drop(file);
                        cleanup(staging_path.clone()).await;
                        return api_error(
                            StatusCode::REQUEST_TIMEOUT,
                            "upload_timeout",
                            "上传超时，请重试",
                        );
                    }
                    let chunk = match tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        field.chunk(),
                    )
                    .await
                    {
                        Ok(chunk) => chunk,
                        Err(_) => {
                            drop(file);
                            cleanup(staging_path.clone()).await;
                            return api_error(
                                StatusCode::REQUEST_TIMEOUT,
                                "upload_timeout",
                                "上传超时，请重试",
                            );
                        }
                    };
                    match chunk {
                        Ok(Some(chunk)) => {
                            if !head_checked {
                                head_checked = true;
                                if chunk.get(..4) != Some(&[0x50, 0x4B, 0x03, 0x04]) {
                                    drop(file);
                                    cleanup(staging_path.clone()).await;
                                    return api_error(
                                        StatusCode::BAD_REQUEST,
                                        "bad_request",
                                        "文件不是有效的 IPA（文件头不对）",
                                    );
                                }
                            }
                            written += chunk.len();
                            if written > IPA_UPLOAD_LIMIT {
                                drop(file);
                                cleanup(staging_path.clone()).await;
                                return api_error(
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "payload_too_large",
                                    "IPA 文件过大（上限 512MB）",
                                );
                            }
                            if let Err(e) = file.write_all(&chunk).await {
                                drop(file);
                                cleanup(staging_path.clone()).await;
                                return internal(e);
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            drop(file);
                            cleanup(staging_path.clone()).await;
                            return api_error(
                                StatusCode::BAD_REQUEST,
                                "bad_request",
                                format!("上传读取失败：{e}"),
                            );
                        }
                    }
                }
                if written == 0 {
                    cleanup(staging_path.clone()).await;
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "IPA 文件为空，请先选择有效的 .ipa",
                    );
                }
                have_ipa = true;
                ipa_len = written as u64;
            }
            "accountId" | "account_id" => match field.text().await {
                Ok(text) if !text.trim().is_empty() => account_id = Some(text.trim().to_string()),
                Ok(_) => {}
                Err(e) => {
                    cleanup(staging_path.clone()).await;
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        format!("accountId 读取失败：{e}"),
                    );
                }
            },
            "store" => match field.text().await {
                Ok(text) => {
                    store = matches!(text.trim().to_lowercase().as_str(), "true" | "1" | "yes")
                }
                Err(e) => {
                    cleanup(staging_path.clone()).await;
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        format!("store 读取失败：{e}"),
                    );
                }
            },
            _ => {
                // 未知字段排空（上限 1MB），不让它拖住上传。
                let mut field = field;
                let mut drained: usize = 0;
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            drained += chunk.len();
                            if drained > 1024 * 1024 {
                                cleanup(staging_path.clone()).await;
                                return api_error(
                                    StatusCode::BAD_REQUEST,
                                    "bad_request",
                                    "未知 multipart 字段过大",
                                );
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            cleanup(staging_path.clone()).await;
                            return api_error(
                                StatusCode::BAD_REQUEST,
                                "bad_request",
                                format!("上传读取失败：{e}"),
                            );
                        }
                    }
                }
            }
        }
    }
    if !have_ipa {
        cleanup(staging_path.clone()).await;
        return api_error(StatusCode::BAD_REQUEST, "bad_request", "缺少 ipa 文件字段");
    }

    // 账号：指定或主 ID；不存在/没会话都在入队前说清。
    let account = match &account_id {
        Some(id) => match db::list_accounts(&state.db).await {
            Ok(rows) => match rows.into_iter().find(|r| &r.id == id) {
                Some(row) => row,
                None => {
                    cleanup(staging_path.clone()).await;
                    return not_found("账号");
                }
            },
            Err(e) => {
                cleanup(staging_path.clone()).await;
                return internal(e);
            }
        },
        None => match api::primary_account_row(&state).await {
            Some(row) => row,
            None => {
                cleanup(staging_path.clone()).await;
                return api_error(
                    StatusCode::CONFLICT,
                    "not_logged_in",
                    "还没有 Apple ID 账号，先在小助手里登录",
                );
            }
        },
    };

    let info = match sideload::read_ipa_info_file(&staging_path) {
        Ok(info) => info,
        Err(e) => {
            cleanup(staging_path.clone()).await;
            return api_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("无法读取 IPA 信息：{e}"),
            );
        }
    };
    if !valid_bundle_id(&info.bundle_id) {
        cleanup(staging_path.clone()).await;
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("IPA bundle ID 不合法：{}", info.bundle_id),
        );
    }

    // 磁盘预留与门户 install_ipa / 续签入队同口径（REV-07）：
    // 预留失败在挪包/入队前拒绝，不留半成品。
    let disk_reservation = match api::reserve_disk_bytes(
        &state,
        api::portal_sign_reserve_bytes(ipa_len),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            cleanup(staging_path.clone()).await;
            return api_error(StatusCode::BAD_REQUEST, "bad_request", e);
        }
    };

    // 挪到最终位置（apps 存下续签 / tmp 一次性），UUID 文件名，
    // bundle ID 不进文件系统路径；canonical 父目录校验防符号链接。
    let base_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir).join(if store {
        "apps"
    } else {
        "tmp"
    });
    if let Err(e) = tokio::fs::create_dir_all(&base_dir).await {
        cleanup(staging_path.clone()).await;
        return internal(e);
    }
    let final_path = base_dir.join(format!("{file_id}.ipa"));
    if let Err(e) = tokio::fs::rename(&staging_path, &final_path).await {
        cleanup(staging_path.clone()).await;
        return internal(e);
    }
    let canon_ok = match (
        tokio::fs::canonicalize(&base_dir).await,
        tokio::fs::canonicalize(&final_path).await,
    ) {
        (Ok(canon_dir), Ok(canon_file)) => canon_file.parent() == Some(canon_dir.as_path()),
        _ => false,
    };
    if !canon_ok {
        cleanup(final_path.clone()).await;
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "IPA 保存路径校验失败",
        );
    }
    let ipa_path = final_path.to_string_lossy().to_string();

    // 已有同 bundle 应用：先占任务位再换包（门户同口径，防续签
    // 任务在中间读到新包、输家却报失败）。
    let existing_app: Option<String> =
        sqlx::query_scalar("SELECT id FROM apps WHERE device_id = ? AND bundle_id = ?")
            .bind(&device.id)
            .bind(&info.bundle_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let old_ipa_path: Option<String> = match &existing_app {
        Some(existing_id) => sqlx::query_scalar("SELECT ipa_path FROM apps WHERE id = ?")
            .bind(existing_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .flatten(),
        None => None,
    };
    let job_id = uuid::Uuid::new_v4().to_string();
    if let Some(existing_id) = &existing_app {
        match db::insert_job(&state.db, &job_id, existing_id, if sign_only { "sign" } else { "install" }).await {
            Ok(true) => {}
            Ok(false) => {
                cleanup(final_path.clone()).await;
                return api_error(
                    StatusCode::CONFLICT,
                    "job_in_progress",
                    "此应用已有排队/运行中的任务",
                );
            }
            Err(e) => {
                cleanup(final_path.clone()).await;
                return internal(e);
            }
        }
    }
    let app_id = match db::upsert_app(
        &state.db,
        &uuid::Uuid::new_v4().to_string(),
        &device.id,
        &info.bundle_id,
        &info.display_name,
        info.version.as_deref(),
        Some(&ipa_path),
        Some(&account.id),
    )
    .await
    {
        Ok(app_id) => app_id,
        Err(e) => {
            if existing_app.is_some() {
                let _ = db::update_job_status(
                    &state.db,
                    &job_id,
                    "failed",
                    Some("保存应用记录失败，安装未开始"),
                )
                .await;
            }
            cleanup(final_path.clone()).await;
            return internal(e);
        }
    };
    if existing_app.is_none() {
        match db::insert_job(&state.db, &job_id, &app_id, if sign_only { "sign" } else { "install" }).await {
            Ok(true) => {}
            Ok(false) => {
                return api_error(
                    StatusCode::CONFLICT,
                    "job_in_progress",
                    "此应用已有排队/运行中的任务",
                );
            }
            Err(e) => {
                return internal(e);
            }
        }
    }
    if let Some(old_path) = &old_ipa_path {
        if old_path != &ipa_path {
            remove_unshared_ipa_file(&state, old_path).await;
        }
    }
    let req = JobRequest {
        job_id: job_id.clone(),
        app_id: app_id.clone(),
        device_id: device.id.clone(),
        account_id: account.id.clone(),
        kind: if sign_only {
            JobKind::SignOnly {
                ipa_path: ipa_path.clone(),
                out_dir: std::path::PathBuf::from(&state.config.storage.ipa_dir)
                    .join("sign-jobs")
                    .join(&job_id)
                    .to_string_lossy()
                    .to_string(),
            }
        } else {
            JobKind::Install {
                ipa_path: ipa_path.clone(),
            }
        },
        disk_reservation: Some(disk_reservation),
    };
    if let Err(e) = scheduler::enqueue_job(&state, req).await {
        // 入队失败任务已被标 failed；包没人会用，删文件并清引用，
        // 不留 tmp 泄漏/指向不存在文件的 app 行。
        let _ = sqlx::query("UPDATE apps SET ipa_path = NULL WHERE id = ? AND ipa_path = ?")
            .bind(&app_id)
            .bind(&ipa_path)
            .execute(&state.db)
            .await;
        cleanup(final_path.clone()).await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "server_busy", e);
    }
    tracing::info!(
        "Helper {} queued: {} ({}) -> device {}",
        if sign_only { "sign-ipa" } else { "install-ipa" },
        info.display_name,
        info.bundle_id,
        auth::mask_tail(&device.udid)
    );
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "jobId": job_id,
            "appId": app_id,
            "deviceId": device.id,
            "accountId": account.id,
            "bundleId": info.bundle_id,
            "displayName": info.display_name,
            "version": info.version,
            "stored": store,
        })),
    )
        .into_response()
}


/// GET /helper/api/admin/apps/{id}/icon — 从已存 IPA 提取应用
/// 图标（门户没有此功能；小助手 Tauri 端 app_icon 带令牌头取
/// 图转 data URI）。无 IPA / IPA 里没有松散图标文件（如只在
/// Assets.car 里）给 404，前端回退「无图标」占位。
async fn admin_app_icon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let caller = match helper::require_admin_or_device(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let app = match db::get_app(&state.db, &id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found("应用"),
        Err(e) => return internal(e),
    };
    if let Err(resp) = require_app_scope(&state, &caller, &app).await {
        return resp;
    }
    // 存量 SideBridge 记录 ipa_path 为空时回退到服务器存的自家包，
    // 不用重装就有图标。
    let ipa_path = app.ipa_path.clone().or_else(|| {
        (app.bundle_id == "com.SideStore.SideStore")
            .then(|| api::sidebridge_ipa_path(&state).to_string_lossy().to_string())
    });
    let Some(ipa_path) = ipa_path else {
        return api_error(
            StatusCode::NOT_FOUND,
            "icon_not_found",
            "无已存 IPA，没有图标",
        );
    };
    let ipa_dir = state.config.storage.ipa_dir.clone();
    // zip 读取是同步 IO，放 blocking 线程，别堵异步运行时。
    let extracted = tokio::task::spawn_blocking(move || {
        extract_icon_from_ipa(
            std::path::Path::new(&ipa_dir),
            std::path::Path::new(&ipa_path),
        )
    })
    .await;
    match extracted {
        Ok(Some((bytes, content_type))) => (
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "private, no-cache"),
            ],
            bytes,
        )
            .into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            "icon_not_found",
            "这个应用的 IPA 里没有可提取的图标",
        ),
        Err(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("提取图标失败：{e}"),
        ),
    }
}

const MAX_ICON_BYTES: u64 = 4 * 1024 * 1024;

/// 从 IPA 里找图标：先按 Info.plist 声明的图标名
/// （CFBundleIcons/CFBundlePrimaryIcon/CFBundleIconFiles、
/// CFBundleIconFiles、CFBundleIconFile，含 @2x/@3x/~ipad 变体），
/// 没有再扫 Payload/<App>.app/ 下 AppIcon*/Icon*.png。
/// 候选里取文件最大的（一般分辨率最高）。路径须在 ipa_dir 内
/// （与删 IPA 文件同口径，防导入的库把路径指到别处读文件）。
fn extract_icon_from_ipa(
    ipa_dir: &std::path::Path,
    ipa_path: &std::path::Path,
) -> Option<(Vec<u8>, &'static str)> {
    use std::io::Read;
    let canon_dir = std::fs::canonicalize(ipa_dir).ok()?;
    let canon = std::fs::canonicalize(ipa_path).ok()?;
    if !canon.starts_with(&canon_dir) || canon == canon_dir {
        return None;
    }
    let file = std::fs::File::open(&canon).ok()?;
    let mut archive = zip::ZipArchive::new(std::io::BufReader::new(file)).ok()?;
    if archive.len() > 20_000 {
        return None;
    }
    // 主应用目录 Payload/<Something>.app/（与 read_ipa_info 同口径）。
    let mut app_prefix: Option<String> = None;
    let mut entry_names: Vec<(String, u64)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i).ok()?;
        let name = entry.name().to_string();
        if app_prefix.is_none() {
            if let Some(rest) = name.strip_prefix("Payload/") {
                if let Some((app_dir, tail)) = rest.split_once('/') {
                    if app_dir.ends_with(".app") && tail == "Info.plist" {
                        app_prefix = Some(format!("Payload/{app_dir}/"));
                    }
                }
            }
        }
        entry_names.push((name, entry.size()));
    }
    let app_prefix = app_prefix?;

    let read_entry = |archive: &mut zip::ZipArchive<std::io::BufReader<std::fs::File>>,
                      name: &str,
                      cap: u64|
     -> Option<Vec<u8>> {
        let mut entry = archive.by_name(name).ok()?;
        if entry.size() > cap {
            return None;
        }
        // 压缩比护栏同 Info.plist 读取：防 zip 炸弹。
        if entry.compressed_size() > 0
            && entry.size() > 1024 * 1024
            && entry.size() / entry.compressed_size().max(1) > 100
        {
            return None;
        }
        let mut buf = Vec::new();
        entry.by_ref().take(cap + 1).read_to_end(&mut buf).ok()?;
        if buf.len() as u64 > cap {
            return None;
        }
        Some(buf)
    };

    // Info.plist 声明的图标基名。
    let mut bases: Vec<String> = Vec::new();
    if let Some(plist_bytes) = read_entry(
        &mut archive,
        &format!("{app_prefix}Info.plist"),
        4 * 1024 * 1024,
    ) {
        if let Ok(dict) = plist::from_bytes::<plist::Dictionary>(&plist_bytes) {
            fn push_files(bases: &mut Vec<String>, value: Option<&plist::Value>) {
                if let Some(files) = value.and_then(|v| v.as_array()) {
                    for file in files {
                        if let Some(name) = file.as_string() {
                            bases.push(name.to_string());
                        }
                    }
                }
            }
            for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
                if let Some(primary) = dict
                    .get(key)
                    .and_then(|v| v.as_dictionary())
                    .and_then(|d| d.get("CFBundlePrimaryIcon"))
                    .and_then(|v| v.as_dictionary())
                {
                    push_files(&mut bases, primary.get("CFBundleIconFiles"));
                    if let Some(name) = primary.get("CFBundleIconName").and_then(|v| v.as_string())
                    {
                        bases.push(name.to_string());
                    }
                }
            }
            push_files(&mut bases, dict.get("CFBundleIconFiles"));
            if let Some(name) = dict.get("CFBundleIconFile").and_then(|v| v.as_string()) {
                bases.push(name.to_string());
            }
        }
    }

    let size_of = |name: &str| -> Option<u64> {
        entry_names
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, size)| *size)
            .filter(|size| *size > 0 && *size <= MAX_ICON_BYTES)
    };
    let mut candidates: Vec<(u64, String)> = Vec::new();
    for base in &bases {
        // 图标名只许是包内文件名，不许带路径穿越。
        let base = base
            .trim()
            .trim_end_matches(".png")
            .trim_end_matches(".PNG");
        if base.is_empty()
            || base.len() > 128
            || base.contains(['/', '\\'])
            || base.contains("..")
            || base.chars().any(|c| c.is_control())
        {
            continue;
        }
        for variant in [
            format!("{base}@3x.png"),
            format!("{base}@2x.png"),
            format!("{base}~ipad@2x.png"),
            format!("{base}@2x~ipad.png"),
            format!("{base}~ipad.png"),
            format!("{base}.png"),
        ] {
            let full = format!("{app_prefix}{variant}");
            if let Some(size) = size_of(&full) {
                candidates.push((size, full));
            }
        }
    }
    if candidates.is_empty() {
        // 兜底扫主应用目录顶层的图标文件（不进 PlugIns/Watch 等子包）。
        for (name, size) in &entry_names {
            let Some(tail) = name.strip_prefix(&app_prefix) else {
                continue;
            };
            if tail.contains('/') || *size == 0 || *size > MAX_ICON_BYTES {
                continue;
            }
            let lower = tail.to_ascii_lowercase();
            if (lower.starts_with("appicon") || lower.starts_with("icon"))
                && lower.ends_with(".png")
            {
                candidates.push((*size, name.clone()));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    let (_, icon_name) = candidates.into_iter().next()?;
    let bytes = read_entry(&mut archive, &icon_name, MAX_ICON_BYTES)?;
    // 真实 IPA 的图标几乎都是 Apple 优化过的 CgBI PNG（浏览器/
    // WebView 显示不了），还原成标准 PNG 再回；还原不了就原样回。
    let bytes = uncrush_cgbi_png(&bytes).unwrap_or(bytes);
    Some((bytes, "image/png"))
}

/// 把 CgBI 优化 PNG 还原为标准 PNG：去掉 CgBI 块、IDAT 是裸
/// deflate（无 zlib 头）、像素 BGRA 且 alpha 预乘。只处理
/// 8 位 RGB/RGBA 非隔行；不是 CgBI 或处理不了返回 None。
fn uncrush_cgbi_png(bytes: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[..8] != SIGNATURE {
        return None;
    }
    let mut pos = 8usize;
    let mut is_cgbi = false;
    let mut ihdr: Option<&[u8]> = None;
    let mut idat: Vec<u8> = Vec::new();
    while pos + 8 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > bytes.len() {
            return None;
        }
        match kind {
            b"CgBI" => is_cgbi = true,
            b"IHDR" => ihdr = Some(&bytes[data_start..data_end]),
            b"IDAT" => idat.extend_from_slice(&bytes[data_start..data_end]),
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }
    if !is_cgbi {
        return None;
    }
    let ihdr = ihdr?;
    if ihdr.len() != 13 {
        return None;
    }
    let width = u32::from_be_bytes(ihdr[0..4].try_into().ok()?) as usize;
    let height = u32::from_be_bytes(ihdr[4..8].try_into().ok()?) as usize;
    let (bit_depth, color_type, interlace) = (ihdr[8], ihdr[9], ihdr[12]);
    let bpp = match (bit_depth, color_type, interlace) {
        (8, 6, 0) => 4usize, // RGBA
        (8, 2, 0) => 3usize, // RGB
        _ => return None,
    };
    if width == 0 || height == 0 || width > 4096 || height > 4096 {
        return None;
    }
    let stride = width.checked_mul(bpp)?;
    let expected = height.checked_mul(stride + 1)?;
    if expected > 64 * 1024 * 1024 {
        return None;
    }
    let mut raw = Vec::with_capacity(expected);
    flate2::read::DeflateDecoder::new(&idat[..])
        .take(expected as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() != expected {
        return None;
    }
    // 逐行去滤镜（PNG filter 0-4），就地还原像素行。
    let mut pixels = vec![0u8; height * stride];
    for y in 0..height {
        let filter = raw[y * (stride + 1)];
        let row = &raw[y * (stride + 1) + 1..(y + 1) * (stride + 1)];
        let (done, rest) = pixels.split_at_mut(y * stride);
        let out = &mut rest[..stride];
        let prev: &[u8] = if y == 0 {
            &[]
        } else {
            &done[(y - 1) * stride..]
        };
        for x in 0..stride {
            let left = if x >= bpp { out[x - bpp] } else { 0 };
            let up = if y == 0 { 0 } else { prev[x] };
            let up_left = if y == 0 || x < bpp { 0 } else { prev[x - bpp] };
            let predictor = match filter {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((left as u16 + up as u16) / 2) as u8,
                4 => {
                    let p = left as i32 + up as i32 - up_left as i32;
                    let (pa, pb, pc) = (
                        (p - left as i32).abs(),
                        (p - up as i32).abs(),
                        (p - up_left as i32).abs(),
                    );
                    if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        up_left
                    }
                }
                _ => return None,
            };
            out[x] = row[x].wrapping_add(predictor);
        }
    }
    // BGRA -> RGBA，并解除 alpha 预乘。
    for px in pixels.chunks_exact_mut(bpp) {
        px.swap(0, 2);
        if bpp == 4 {
            let alpha = px[3] as u32;
            if alpha > 0 && alpha < 255 {
                for channel in &mut px[..3] {
                    *channel = (((*channel as u32) * 255 + alpha / 2) / alpha).min(255) as u8;
                }
            }
        }
    }
    // 重新编码：每行 filter 0，zlib 压缩 IDAT。
    let mut filtered = Vec::with_capacity(expected);
    for y in 0..height {
        filtered.push(0u8);
        filtered.extend_from_slice(&pixels[y * stride..(y + 1) * stride]);
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    use std::io::Write;
    encoder.write_all(&filtered).ok()?;
    let compressed = encoder.finish().ok()?;

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_data = Vec::with_capacity(4 + data.len());
        crc_data.extend_from_slice(kind);
        crc_data.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
    }
    let mut out = Vec::with_capacity(compressed.len() + 64);
    out.extend_from_slice(SIGNATURE);
    chunk(&mut out, b"IHDR", ihdr);
    chunk(&mut out, b"IDAT", &compressed);
    chunk(&mut out, b"IEND", &[]);
    Some(out)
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

    #[test]
    fn install_ipa_bundle_id_and_icon_helpers() {
        assert!(valid_bundle_id("com.example.app-1_x"));
        assert!(!valid_bundle_id(""));
        assert!(!valid_bundle_id(".com.example"));
        assert!(!valid_bundle_id("com..example"));
        assert!(!valid_bundle_id("com.example/app"));
        // 非 CgBI / 非 PNG 一律不还原（调用方原样回）。
        assert!(uncrush_cgbi_png(b"not a png").is_none());
        assert!(uncrush_cgbi_png(b"\x89PNG\r\n\x1a\n").is_none());
        assert_eq!(
            pairing_file_name("00008110-000A1B2C3D4E5F6A", "rppairing"),
            "pairing-rppairing-…5F6A.plist"
        );
    }

    #[test]
    fn p2_handlers_require_helper_token() {
        // P2 handler 的 async 状态机较大，debug 下直接在 2MB
        // 测试线程栈上 poll 会溢出；生产 axum 把 handler future
        // 装箱、tokio 工作线程栈也更大。测试里用大栈线程跑。
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(p2_handlers_require_helper_token_inner());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    async fn p2_handlers_require_helper_token_inner() {
        // P2 新接口无令牌必须 401（路由存在性 + 鉴权层），
        // 尤其配对导出不能在未鉴权时触到任何配对数据。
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
        let resp = Box::pin(admin_certificates(
            State(state.clone()),
            HeaderMap::new(),
            Query(CertificatesQuery { account_id: None }),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = Box::pin(admin_switch_primary(
            State(state.clone()),
            HeaderMap::new(),
            Path("a1".to_string()),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = Box::pin(admin_pairing_export(
            State(state.clone()),
            HeaderMap::new(),
            Path("d1".to_string()),
            axum::body::Bytes::new(),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = Box::pin(admin_pairing_import(
            State(state.clone()),
            HeaderMap::new(),
            Path("d1".to_string()),
            axum::body::Bytes::new(),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = Box::pin(admin_device_sync(
            State(state.clone()),
            HeaderMap::new(),
            Path("d1".to_string()),
            axum::body::Bytes::new(),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = Box::pin(admin_app_icon(
            State(state),
            HeaderMap::new(),
            Path("app1".to_string()),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
}
