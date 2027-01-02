//! 运维提醒：刷新失败、AppID 用量、备份周期、版本/升级说明。
//! 数据只存 ops_state 键值与 jobs 表；查询失败时降级为空提醒，
//! 绝不让 /status 因提醒计算失败而失败。

use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::server::state::AppState;

pub const BACKUP_REMIND_DAYS_DEFAULT: i64 = 30;
/// X-P2-1 协议版本单一真源：version_info 下发、gate 校验
/// 客户端 X-SideBridge-Api-Version 头共用，改版只改这里。
pub const API_VERSION: i64 = 1;
pub const MIN_CLIENT_API_VERSION: i64 = 1;

/// 客户端协议版本门禁判定：无头（旧客户端/浏览器）不拦，
/// 兼容存量；带头且低于最低 → 升级客户端，高于服务端
/// 协议 → 升级服务端。返回 (错误码, 中文文案)。
pub fn client_api_gate(header: Option<&str>) -> Option<(&'static str, String)> {
    let raw = header?.trim();
    let Ok(v) = raw.parse::<i64>() else {
        return Some(("client_upgrade_required",
            "客户端协议版本头不合法，请升级客户端后再继续".to_string()));
    };
    if v < MIN_CLIENT_API_VERSION {
        return Some(("client_upgrade_required", format!(
            "客户端协议版本 {v} 太旧，服务器要求至少 {MIN_CLIENT_API_VERSION}，请升级 SideBridge/小助手后再继续")));
    }
    if v > API_VERSION {
        return Some(("server_upgrade_required", format!(
            "客户端协议版本 {v} 高于服务器支持的 {API_VERSION}，请升级服务端（保留数据卷）后再继续")));
    }
    None
}
pub const APP_ID_FREE_LIMIT: i64 = 10;
pub const APP_ID_WINDOW_DAYS: i64 = 7;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Backup reminder period: fixed 30 days, server is the source of
/// truth (clients read `backup.remindDays`, no local override).
pub fn backup_remind_days() -> i64 {
    BACKUP_REMIND_DAYS_DEFAULT
}

/// Write an ops value. The table comes from migrations (006/007);
/// no DDL at runtime. Errors are returned, never swallowed —
/// user-facing callers surface them, background recorders log them.
pub async fn ops_set(pool: &SqlitePool, key: &str, value: &str) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO ops_state (key, value, updated_at) VALUES (?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value)
    .bind(now())
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

async fn ops_set_logged(pool: &SqlitePool, key: &str, value: &str) {
    if let Err(e) = ops_set(pool, key, value).await {
        tracing::warn!("ops_set {key} failed: {e}");
    }
}

pub async fn ops_get(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM ops_state WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

/// Monotonic timestamp write: a stale ack/export report can never
/// move the reminder clock backwards.
async fn ops_set_timestamp_monotonic(
    pool: &SqlitePool,
    key: &str,
    at: i64,
) -> Result<(), String> {
    // Single-statement MAX: concurrent ack/export writers cannot
    // lose each other's update or move the clock backwards.
    sqlx::query(
        "INSERT INTO ops_state (key, value, updated_at) VALUES (?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET \
           value = CAST(MAX(CAST(ops_state.value AS INTEGER), \
                            CAST(excluded.value AS INTEGER)) AS TEXT), \
           updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(at.to_string())
    .bind(now())
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub async fn record_backup_export(pool: &SqlitePool) -> Result<(), String> {
    ops_set_timestamp_monotonic(pool, "last_backup_export_at", now()).await
}

/// "我已备份" acknowledgement from a client: counts like an export for
/// the 30-day reminder, recorded server-side so every client agrees.
/// Clients send `{lastBackupAt}` (unix seconds); honour it when sane
/// (not in the future), otherwise stamp receipt time.
pub fn backup_ack_time(body: &[u8]) -> Option<i64> {
    let v: Value = serde_json::from_slice(body).ok()?;
    ["lastBackupAt", "last_backup_at", "lastAckAt"]
        .iter()
        .find_map(|k| {
            v.get(k).and_then(|x| {
                x.as_i64()
                    .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
            })
        })
        .filter(|t| *t > 0)
}

pub async fn record_backup_ack_at(
    pool: &SqlitePool,
    at: Option<i64>,
) -> Result<(), String> {
    // Future timestamps (clock skew / forgery) clamp to now; the
    // stored value only ever moves forward.
    let t = at.filter(|t| *t > 0).map(|t| t.min(now())).unwrap_or_else(now);
    ops_set_timestamp_monotonic(pool, "last_backup_ack_at", t).await
}

pub async fn record_backup_ack(pool: &SqlitePool) -> Result<(), String> {
    record_backup_ack_at(pool, None).await
}

/// 传输模式（小助手下发、手机读 /status 生效）：全局一份存
/// ops_state（下发请求不带设备标识）。取值与客户端约定一致：
/// auto（直连优先失败回退）/ direct（只直连）/ loopback（只回环）；
/// 手机本地枚举名 directOnly/loopbackOnly 也认，统一存短名。
/// 未设置过返回 None，status 回 null，客户端保留本地设置。
pub fn normalize_transport(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some("auto"),
        "direct" | "directonly" | "direct_only" => Some("direct"),
        "loopback" | "loopbackonly" | "loopback_only" => Some("loopback"),
        _ => None,
    }
}

fn transport_key(udid: Option<&str>) -> String {
    match udid.and_then(crate::server::auth::normalize_udid) {
        Some(udid) => format!("transport_mode:{udid}"),
        _ => "transport_mode".to_string(),
    }
}

/// Per-device transport mode, falling back to the global default
/// the helper set without a device. None = never set (client keeps
/// its local setting).
pub async fn transport_mode_for(pool: &SqlitePool, udid: Option<&str>) -> Option<String> {
    if let Some(udid) = udid {
        if let Some(mode) = ops_get(pool, &transport_key(Some(udid)))
            .await
            .and_then(|v| normalize_transport(&v))
        {
            return Some(mode.to_string());
        }
    }
    ops_get(pool, "transport_mode")
        .await
        .and_then(|v| normalize_transport(&v))
        .map(|m| m.to_string())
}

pub async fn transport_mode(pool: &SqlitePool) -> Option<String> {
    transport_mode_for(pool, None).await
}

pub async fn set_transport_mode_for(
    pool: &SqlitePool,
    udid: Option<&str>,
    mode: &str,
) -> Result<(), String> {
    if let Some(raw) = udid {
        if crate::server::auth::normalize_udid(raw).is_none() {
            return Err("设备 UDID 格式不对".into());
        }
    }
    ops_set(pool, &transport_key(udid), mode).await
}

pub async fn set_transport_mode(pool: &SqlitePool, mode: &str) -> Result<(), String> {
    set_transport_mode_for(pool, None, mode).await
}

// ---------------------------------------------------------------------------
// Free-account sideload slots (device-side fact, helper-reported)
// ---------------------------------------------------------------------------

/// One helper-reported free-slot count for one device. The count
/// is collected on the device by BridgeHelper (InstallationProxy:
/// apps signed with a development identity), never derived from
/// server install records or AppID usage.
#[derive(Debug, Clone, PartialEq)]
pub struct FreeSlotsReport {
    pub used: i64,
    pub sb_installed: bool,
    pub reported_at: i64,
}

fn free_slots_key(udid: &str) -> Option<String> {
    crate::server::auth::normalize_udid(udid)
        .map(|u| format!("free_slots:{u}"))
}

/// Store a helper report for one device. `used` is range-checked
/// by the caller; the receipt time is stamped here so a stale or
/// forged client clock cannot make an old count look fresh.
pub async fn record_free_slots(
    pool: &SqlitePool,
    udid: &str,
    used: i64,
    sb_installed: bool,
) -> Result<FreeSlotsReport, String> {
    let key = free_slots_key(udid).ok_or("设备 UDID 格式不对")?;
    let report = FreeSlotsReport { used, sb_installed, reported_at: now() };
    let value = json!({
        "used": report.used,
        "sbInstalled": report.sb_installed,
        "reportedAt": report.reported_at,
        "source": "helper",
    });
    ops_set(pool, &key, &value.to_string()).await?;
    Ok(report)
}

fn parse_free_slots(raw: &str) -> Option<FreeSlotsReport> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let used = v.get("used")?.as_i64().filter(|n| (0..=99).contains(n))?;
    let reported_at = v.get("reportedAt")?.as_i64().filter(|t| *t > 0)?;
    Some(FreeSlotsReport {
        used,
        sb_installed: v.get("sbInstalled").and_then(|b| b.as_bool()).unwrap_or(false),
        reported_at,
    })
}

/// Latest report for one device; None = never reported (unknown,
/// not zero).
pub async fn free_slots_for(pool: &SqlitePool, udid: Option<&str>) -> Option<FreeSlotsReport> {
    let key = free_slots_key(udid?)?;
    parse_free_slots(&ops_get(pool, &key).await?)
}

/// All per-device reports keyed by normalized UDID (helper status
/// lists every device; counts must stay attached to their device).
pub async fn free_slots_all(
    pool: &SqlitePool,
) -> std::collections::HashMap<String, FreeSlotsReport> {
    let rows = sqlx::query(
        "SELECT key, value FROM ops_state WHERE key LIKE 'free_slots:%'",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    rows.iter()
        .filter_map(|row| {
            let key: String = row.get("key");
            let value: String = row.get("value");
            let udid = key.strip_prefix("free_slots:")?.to_string();
            Some((udid, parse_free_slots(&value)?))
        })
        .collect()
}

/// Wire shape shared by /status and /helper/api/status. Unknown
/// stays explicit (used null + known false + reason); a reported
/// count carries its receipt time so clients can show staleness
/// instead of presenting an old count as current.
pub fn free_slots_value(report: Option<&FreeSlotsReport>) -> Value {
    match report {
        Some(r) => json!({
            "used": r.used,
            "known": true,
            "limit": 3,
            "sbInstalled": r.sb_installed,
            "reportedAt": r.reported_at,
            "source": "helper",
        }),
        None => json!({
            "used": Value::Null,
            "known": false,
            "limit": 3,
            "reason": "小助手还没上报这台设备已装的侧载应用数（免费名额是设备侧事实），用数据线连电脑打开小助手检测一次后这里会显示真实值",
        }),
    }
}

/// Client-side refresh (/refresh-profiles) failures create no job row,
/// so record them here or the failure notice would never fire.
pub async fn record_client_refresh_failure(pool: &SqlitePool, message: &str) {
    // BEGIN IMMEDIATE so concurrent failure records serialize instead
    // of read-modify-write losing each other's entry.
    let entry = json!({
        "jobId": "",
        "appName": "",
        "deviceName": "",
        "error": crate::server::auth::redact_sensitive(message),
        "finishedAt": now(),
    });
    let result: Result<(), String> = async {
        // sqlx transaction object, not manual BEGIN on a pooled
        // connection: a failed COMMIT or cancelled future must
        // roll back, never return an in-transaction connection
        // to the pool.
        let mut conn = pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| e.to_string())?;
        let inner: Result<(), String> = async {
        let raw: Option<String> =
            sqlx::query_scalar("SELECT value FROM ops_state WHERE key = ?")
                .bind("client_refresh_failures")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
        let mut items: Vec<Value> = raw
            .and_then(|r| serde_json::from_str(&r).ok())
            .unwrap_or_default();
        items.insert(0, entry);
        items.retain(|i| {
            i.get("finishedAt").and_then(|v| v.as_i64()).unwrap_or(0) > now() - 7 * 86400
        });
        items.truncate(20);
        sqlx::query(
            "INSERT INTO ops_state (key, value, updated_at) VALUES (?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, \
             updated_at = excluded.updated_at",
        )
        .bind("client_refresh_failures")
        .bind(Value::Array(items).to_string())
        .bind(now())
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
        }
        .await;
        match inner {
            Ok(()) => conn.commit().await.map_err(|e| e.to_string()),
            // Dropping the transaction rolls it back.
            Err(e) => Err(e),
        }
    }
    .await;
    if let Err(e) = result {
        tracing::warn!("record_client_refresh_failure failed: {e}");
    }
}

/// 保存最近一次 AppID 用量快照（门户忙/查不到时 /status 用它提醒）。
pub async fn record_app_id_usage(pool: &SqlitePool, used: i64, max: Option<i64>, available: Option<i64>) {
    let v = json!({
        "used": used, "max": max, "available": available, "checkedAt": now(),
    });
    ops_set_logged(pool, "app_id_usage", &v.to_string()).await;
}

/// 最近一次 AppID 用量快照里的上限（判免费团队用，见
/// api::cert_limit_for）。没快照/上限未知回 None，不编数。
pub async fn stored_app_id_max(pool: &SqlitePool) -> Option<u64> {
    let raw = ops_get(pool, "app_id_usage").await?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    v.get("max").and_then(|x| x.as_u64())
}

pub fn app_id_usage_value(used: Option<i64>, max: Option<i64>, available: Option<i64>, checked_at: Option<i64>) -> Value {
    // Unknown max (Apple did not report one, e.g. paid teams) must
    // not be inferred as the free limit: no warning, max reported 0
    // with maxKnown/warningUnknown flags for the client.
    let max_known = max.is_some();
    // Clamp absurd snapshot values so u * 100 below cannot overflow.
    let max_eff = max.unwrap_or(0).clamp(0, 1_000_000);
    let used = used.map(|u| u.clamp(0, 1_000_000));
    let available = available.map(|a| a.clamp(0, 1_000_000));
    let avail_eff = available.or_else(|| {
        if max_known {
            used.map(|u| (max_eff - u).max(0))
        } else {
            None
        }
    });
    let used_eff = used.or_else(|| {
        if max_known {
            avail_eff.map(|a| (max_eff - a).max(0))
        } else {
            None
        }
    });
    // 免费团队 10 个/7 天：剩余 ≤2 或已用 ≥80% 就提醒（仅上限已知时）。
    let warning = max_known
        && match (used_eff, avail_eff) {
            (Some(u), Some(a)) => a <= 2 || (max_eff > 0 && u * 100 >= max_eff * 80),
            (Some(u), None) => max_eff > 0 && u * 100 >= max_eff * 80,
            _ => false,
        };
    let message = if warning {
        // Only a free-sized limit gets free-limit wording; a paid
        // team near its (much larger) cap must not be told it is
        // on the free plan.
        if max_eff <= APP_ID_FREE_LIMIT {
            Some(format!(
                "AppID 用量接近免费上限（{} / {}，7 天内最多 {} 个），剩余 {} 个；新签不同包可能失败，等旧 AppID 过期或删掉不用的。",
                used_eff.unwrap_or(0),
                max_eff,
                APP_ID_FREE_LIMIT,
                avail_eff.unwrap_or(0)
            ))
        } else {
            Some(format!(
                "AppID 用量接近上限（{} / {}），剩余 {} 个；新签不同包可能失败，等旧 AppID 过期或删掉不用的。",
                used_eff.unwrap_or(0),
                max_eff,
                avail_eff.unwrap_or(0)
            ))
        }
    } else {
        None
    };
    // Client contract: used/max/freeLimit/warning/message always
    // present with concrete types (no nulls to fail decoding).
    let stale = checked_at
        .map(|t| now() - t > 7 * 86400)
        .unwrap_or(true);
    json!({
        "used": used_eff.unwrap_or(0),
        "max": max_eff,
        "available": avail_eff.unwrap_or(max_eff),
        "freeLimit": APP_ID_FREE_LIMIT,
        "windowDays": APP_ID_WINDOW_DAYS,
        "warning": warning && !stale,
        "maxKnown": max_known,
        "warningUnknown": !max_known,
        "stale": stale,
        "message": if stale { String::new() } else { message.unwrap_or_default() },
        "checkedAt": checked_at.unwrap_or(0),
    })
}

async fn app_id_snapshot(pool: &SqlitePool) -> Option<Value> {
    let raw = ops_get(pool, "app_id_usage").await?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    Some(app_id_usage_value(
        v.get("used").and_then(|x| x.as_i64()),
        v.get("max").and_then(|x| x.as_i64()),
        v.get("available").and_then(|x| x.as_i64()),
        v.get("checkedAt").and_then(|x| x.as_i64()),
    ))
}

pub fn version_info() -> Value {
    let git_sha = std::env::var("SIGNBRIDGE_GIT_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty() && s != "unknown")
        .or_else(|| option_env!("SIGNBRIDGE_GIT_SHA").map(str::to_string))
        .filter(|s| !s.trim().is_empty() && s != "unknown")
        .or_else(|| option_env!("GIT_COMMIT_SHA").map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    json!({
        "name": "SignBridge",
        "version": env!("CARGO_PKG_VERSION"),
        // Protocol version for client compatibility gates:
        // bump on breaking API changes; clients below
        // minClientApiVersion must upgrade before the wizard.
        "apiVersion": API_VERSION,
        "minClientApiVersion": MIN_CLIENT_API_VERSION,
        "gitSha": git_sha,
        "upgrade": {
            "preserveDataVolume": true,
            "message": "升级只换镜像：保留数据卷和 .env，不要删 data 目录；先备份导出，再拉新镜像重启。",
        },
    })
}

async fn backup_value(pool: &SqlitePool) -> Value {
    let exported: Option<i64> = ops_get(pool, "last_backup_export_at")
        .await
        .and_then(|v| v.trim().parse().ok());
    let acked: Option<i64> = ops_get(pool, "last_backup_ack_at")
        .await
        .and_then(|v| v.trim().parse().ok());
    let last = [exported, acked]
        .into_iter()
        .flatten()
        .map(|t| t.min(now()))
        .max();
    let remind_days = backup_remind_days();
    let due = match last {
        None => true,
        Some(t) => now() - t > remind_days * 86400,
    };
    let message = if due {
        Some(match last {
            None => format!("还没导出过备份（建议每 {remind_days} 天导出一次），请在门户导出备份并保存好。"),
            Some(t) => format!(
                "距上次备份导出已 {} 天（周期 {remind_days} 天），请导出一份新备份。",
                ((now() - t) / 86400).max(0)
            ),
        })
    } else {
        None
    };
    // Client contract: lastExportAt/message always concrete (0 / "").
    json!({
        "lastExportAt": exported.map(|t| t.clamp(0, now())).unwrap_or(0),
        "lastAckAt": acked.map(|t| t.clamp(0, now())).unwrap_or(0),
        "remindDays": remind_days,
        "reminderDue": due,
        "message": message.unwrap_or_default(),
    })
}

async fn refresh_failures(pool: &SqlitePool) -> Value {
    let job_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE kind IN ('refresh', 'sign') AND status = 'failed' \
         AND finished_at > ?",
    )
    .bind(now() - 7 * 86400)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    let rows = sqlx::query(
        "SELECT j.id, j.error, j.finished_at, a.display_name AS app_name, d.name AS device_name \
         FROM jobs j JOIN apps a ON a.id = j.app_id JOIN devices d ON d.id = a.device_id \
         WHERE j.kind IN ('refresh', 'sign') AND j.status = 'failed' AND j.finished_at > ? \
         ORDER BY j.finished_at DESC LIMIT 5",
    )
    .bind(now() - 7 * 86400)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let mut items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "jobId": r.try_get::<String, _>("id").unwrap_or_default(),
                "appName": r.try_get::<String, _>("app_name").unwrap_or_default(),
                "deviceName": r.try_get::<String, _>("device_name").unwrap_or_default(),
                "error": crate::server::auth::redact_sensitive(
                    &r.try_get::<Option<String>, _>("error").unwrap_or_default().unwrap_or_default()),
                "finishedAt": r.try_get::<Option<i64>, _>("finished_at").unwrap_or_default().unwrap_or_default(),
            })
        })
        .collect();
    // Client refresh failures (no job row) recorded via ops_state.
    let mut client_count = 0i64;
    if let Some(raw) = ops_get(pool, "client_refresh_failures").await {
        if let Ok(Value::Array(client_items)) = serde_json::from_str::<Value>(&raw) {
            for item in client_items {
                if item.get("finishedAt").and_then(|v| v.as_i64()).unwrap_or(0) > now() - 7 * 86400 {
                    client_count += 1;
                    items.push(item);
                }
            }
        }
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.get("finishedAt").and_then(|v| v.as_i64()).unwrap_or(0)));
    items.truncate(5);
    // True 7-day total, not the truncated recent list length.
    let count = job_count + client_count;
    json!({
        "failedLast7Days": count,
        "warning": count > 0,
        "message": if count > 0 {
            format!("最近 7 天有 {count} 次续签失败（已自动重试仍失败），请看队列页详情。")
        } else { String::new() },
        "recent": items,
    })
}

/// 现有应用安装/续签时间都空时，用最近一次真装到设备的
/// 成功任务（refresh/install）完成时间补齐，下次到期不再横杠。
/// sign-only 只签名没装机，绝不能拿来冒充已安装/已续签。
pub async fn backfill_installed_from_jobs(pool: &SqlitePool) {
    let _ = sqlx::query(
        "UPDATE apps SET installed_at = COALESCE(installed_at, \
           (SELECT MAX(finished_at) FROM jobs WHERE jobs.app_id = apps.id \
            AND jobs.kind IN ('refresh', 'install') \
            AND jobs.status = 'done' AND jobs.finished_at IS NOT NULL)), \
         last_refreshed = COALESCE(last_refreshed, \
           (SELECT MAX(finished_at) FROM jobs WHERE jobs.app_id = apps.id \
            AND jobs.kind IN ('refresh', 'install') \
            AND jobs.status = 'done' AND jobs.finished_at IS NOT NULL)) \
         WHERE installed_at IS NULL OR last_refreshed IS NULL",
    ).execute(pool).await;
}

/// /status 与小助手 status 共用的提醒块。
/// `live_app_id` 有实时用量时优先，并顺手存快照。
pub async fn notices(state: &AppState, live_app_id: Option<Value>) -> Value {
    let app_id = match live_app_id {
        Some(v) => v,
        None => match app_id_snapshot(&state.db).await {
            Some(v) => v,
            None => {
                // 还没从 Apple 查到快照（快捷签名不走列 AppID 的
                // 路径）：按服务器已记录的不同应用估算，标
                // estimated，别回 0/0 让界面以为没用 AppID。
                let used: i64 = sqlx::query_scalar(
                    "SELECT COUNT(DISTINCT bundle_id) FROM apps",
                )
                .fetch_one(&state.db)
                .await
                .unwrap_or(0);
                let mut v = app_id_usage_value(
                    Some(used), Some(APP_ID_FREE_LIMIT), None, None);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("estimated".into(), json!(true));
                }
                v
            }
        },
    };
    let backup = backup_value(&state.db).await;
    let refresh = refresh_failures(&state.db).await;
    let mut messages: Vec<String> = Vec::new();
    for v in [&app_id, &backup, &refresh] {
        if let Some(m) = v.get("message").and_then(|x| x.as_str()) {
            // Skip empties and de-duplicate repeated notices.
            if !m.is_empty() && !messages.iter().any(|x| x == m) {
                messages.push(m.to_string());
            }
        }
    }
    json!({
        "appIdUsage": app_id,
        "backup": backup,
        "refreshFailures": refresh,
        "messages": messages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_id_warning_threshold() {
        let fresh = Some(now());
        assert_eq!(app_id_usage_value(Some(7), Some(10), Some(3), fresh)["warning"], json!(false));
        assert_eq!(app_id_usage_value(Some(8), Some(10), Some(2), fresh)["warning"], json!(true));
        assert_eq!(app_id_usage_value(Some(10), Some(10), Some(0), fresh)["warning"], json!(true));
        assert_eq!(app_id_usage_value(None, None, None, None)["warning"], json!(false));
        // Stale / timestamp-less snapshots never warn.
        let stale = app_id_usage_value(Some(10), Some(10), Some(0), Some(now() - 8 * 86400));
        assert_eq!(stale["warning"], json!(false));
        assert_eq!(stale["stale"], json!(true));
        assert_eq!(app_id_usage_value(Some(10), Some(10), Some(0), None)["warning"], json!(false));
        // Negative inputs clamp; paid-sized caps get no free wording.
        let neg = app_id_usage_value(Some(-3), Some(10), Some(-1), fresh);
        assert_eq!(neg["used"], json!(0));
        assert_eq!(neg["available"], json!(0));
        let paid = app_id_usage_value(Some(99), Some(100), Some(1), fresh);
        assert_eq!(paid["warning"], json!(true));
        assert!(!paid["message"].as_str().unwrap().contains("免费"));
        // Unknown max never warns as if it were the free limit.
        let unknown = app_id_usage_value(Some(50), None, None, fresh);
        assert_eq!(unknown["warning"], json!(false));
        assert_eq!(unknown["maxKnown"], json!(false));
        assert_eq!(unknown["warningUnknown"], json!(true));
        assert_eq!(unknown["max"], json!(0));
    }

    #[test]
    fn transport_normalizes_client_values() {
        assert_eq!(normalize_transport("auto"), Some("auto"));
        assert_eq!(normalize_transport("direct"), Some("direct"));
        assert_eq!(normalize_transport("loopback"), Some("loopback"));
        assert_eq!(normalize_transport("directOnly"), Some("direct"));
        assert_eq!(normalize_transport(" LoopbackOnly "), Some("loopback"));
        assert_eq!(normalize_transport(""), None);
        assert_eq!(normalize_transport("wifi"), None);
    }

    #[test]
    fn backup_ack_time_reads_client_field() {
        assert_eq!(backup_ack_time(br#"{"lastBackupAt": 123}"#), Some(123));
        assert_eq!(backup_ack_time(br#"{"last_backup_at": "456"}"#), Some(456));
        assert_eq!(backup_ack_time(b""), None);
        assert_eq!(backup_ack_time(br#"{"lastBackupAt": 0}"#), None);
        assert_eq!(backup_ack_time(b"not json"), None);
    }

    #[test]
    fn free_slots_value_known_and_unknown() {
        let unknown = free_slots_value(None);
        assert_eq!(unknown["used"], Value::Null);
        assert_eq!(unknown["known"], json!(false));
        let report = FreeSlotsReport { used: 2, sb_installed: true, reported_at: 123 };
        let known = free_slots_value(Some(&report));
        assert_eq!(known["used"], json!(2));
        assert_eq!(known["known"], json!(true));
        assert_eq!(known["reportedAt"], json!(123));
        // Stored JSON round-trips; dirty rows read as unknown.
        assert_eq!(
            parse_free_slots(r#"{"used":3,"sbInstalled":false,"reportedAt":9}"#),
            Some(FreeSlotsReport { used: 3, sb_installed: false, reported_at: 9 }));
        assert_eq!(parse_free_slots(r#"{"used":-1,"reportedAt":9}"#), None);
        assert_eq!(parse_free_slots("junk"), None);
        assert!(free_slots_key("00008110-000A1B2C3D4E5F60").is_some());
        assert!(free_slots_key("not-a-udid").is_none());
    }

    #[test]
    fn client_api_gate_cases() {
        assert!(client_api_gate(None).is_none());
        assert!(client_api_gate(Some("1")).is_none());
        assert_eq!(client_api_gate(Some("0")).unwrap().0,
                   "client_upgrade_required");
        assert_eq!(client_api_gate(Some("2")).unwrap().0,
                   "server_upgrade_required");
        assert_eq!(client_api_gate(Some("x")).unwrap().0,
                   "client_upgrade_required");
        let v = version_info();
        assert_eq!(v["apiVersion"], json!(API_VERSION));
        assert_eq!(v["minClientApiVersion"],
                   json!(MIN_CLIENT_API_VERSION));
    }

    #[test]
    fn version_has_upgrade_note() {
        let v = version_info();
        assert_eq!(v["upgrade"]["preserveDataVolume"], json!(true));
        assert!(!v["upgrade"]["message"].as_str().unwrap().contains("/var/lib"));
    }
}
