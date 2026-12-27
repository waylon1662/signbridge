//! 运维提醒：刷新失败、AppID 用量、备份周期、版本/升级说明。
//! 数据只存 ops_state 键值与 jobs 表；查询失败时降级为空提醒，
//! 绝不让 /status 因提醒计算失败而失败。

use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::server::state::AppState;

pub const BACKUP_REMIND_DAYS_DEFAULT: i64 = 30;
pub const APP_ID_FREE_LIMIT: i64 = 10;
pub const APP_ID_WINDOW_DAYS: i64 = 7;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn backup_remind_days() -> i64 {
    std::env::var("SIGNBRIDGE_BACKUP_REMIND_DAYS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|d| *d > 0)
        .unwrap_or(BACKUP_REMIND_DAYS_DEFAULT)
}

async fn ensure_ops_table(pool: &SqlitePool) {
    let _ = sqlx::query(
        "CREATE TABLE IF NOT EXISTS ops_state (\
         key TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)",
    )
    .execute(pool)
    .await;
}

pub async fn ops_set(pool: &SqlitePool, key: &str, value: &str) {
    ensure_ops_table(pool).await;
    let _ = sqlx::query(
        "INSERT INTO ops_state (key, value, updated_at) VALUES (?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value)
    .bind(now())
    .execute(pool)
    .await;
}

pub async fn ops_get(pool: &SqlitePool, key: &str) -> Option<String> {
    ensure_ops_table(pool).await;
    sqlx::query_scalar("SELECT value FROM ops_state WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

pub async fn record_backup_export(pool: &SqlitePool) {
    ops_set(pool, "last_backup_export_at", &now().to_string()).await;
}

/// 保存最近一次 AppID 用量快照（门户忙/查不到时 /status 用它提醒）。
pub async fn record_app_id_usage(pool: &SqlitePool, used: i64, max: Option<i64>, available: Option<i64>) {
    let v = json!({
        "used": used, "max": max, "available": available, "checkedAt": now(),
    });
    ops_set(pool, "app_id_usage", &v.to_string()).await;
}

pub fn app_id_usage_value(used: Option<i64>, max: Option<i64>, available: Option<i64>, checked_at: Option<i64>) -> Value {
    let max_eff = max.unwrap_or(APP_ID_FREE_LIMIT);
    let avail_eff = available.or_else(|| used.map(|u| (max_eff - u).max(0)));
    let used_eff = used.or_else(|| avail_eff.map(|a| (max_eff - a).max(0)));
    // 免费团队 10 个/7 天：剩余 ≤2 或已用 ≥80% 就提醒。
    let warning = match (used_eff, avail_eff) {
        (Some(u), Some(a)) => a <= 2 || (max_eff > 0 && u * 100 >= max_eff * 80),
        (Some(u), None) => max_eff > 0 && u * 100 >= max_eff * 80,
        _ => false,
    };
    let message = if warning {
        Some(format!(
            "AppID 用量接近免费上限（{} / {}，7 天内最多 {} 个），剩余 {} 个；新签不同包可能失败，等旧 AppID 过期或删掉不用的。",
            used_eff.unwrap_or(0),
            max_eff,
            APP_ID_FREE_LIMIT,
            avail_eff.unwrap_or(0)
        ))
    } else {
        None
    };
    json!({
        "used": used_eff,
        "max": max,
        "available": avail_eff,
        "freeLimit": APP_ID_FREE_LIMIT,
        "windowDays": APP_ID_WINDOW_DAYS,
        "warning": warning,
        "message": message,
        "checkedAt": checked_at,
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
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| option_env!("SIGNBRIDGE_GIT_SHA").unwrap_or("unknown").to_string());
    json!({
        "name": "SignBridge",
        "version": env!("CARGO_PKG_VERSION"),
        "gitSha": git_sha,
        "upgrade": {
            "preserveDataVolume": true,
            "dataVolume": "/var/lib/jas",
            "message": "升级只换镜像：保留数据卷 /var/lib/jas 和 .env，不要删 data 目录；先备份导出，再改 JAS_IMAGE_TAG 拉新镜像重启。",
        },
    })
}

async fn backup_value(pool: &SqlitePool) -> Value {
    let last: Option<i64> = ops_get(pool, "last_backup_export_at")
        .await
        .and_then(|v| v.trim().parse().ok());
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
    json!({
        "lastExportAt": last,
        "remindDays": remind_days,
        "reminderDue": due,
        "message": message,
    })
}

async fn refresh_failures(pool: &SqlitePool) -> Value {
    // attempts 列由 006 迁移加入；旧库未迁移时查询失败降级为 0。
    let rows = sqlx::query(
        "SELECT j.id, j.error, j.finished_at, a.display_name AS app_name, d.name AS device_name \
         FROM jobs j JOIN apps a ON a.id = j.app_id JOIN devices d ON d.id = a.device_id \
         WHERE j.kind = 'refresh' AND j.status = 'failed' AND j.finished_at > ? \
         ORDER BY j.finished_at DESC LIMIT 5",
    )
    .bind(now() - 7 * 86400)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "jobId": r.try_get::<String, _>("id").unwrap_or_default(),
                "appName": r.try_get::<String, _>("app_name").unwrap_or_default(),
                "deviceName": r.try_get::<String, _>("device_name").unwrap_or_default(),
                "error": r.try_get::<Option<String>, _>("error").unwrap_or_default(),
                "finishedAt": r.try_get::<Option<i64>, _>("finished_at").unwrap_or_default(),
            })
        })
        .collect();
    let count = items.len();
    json!({
        "failedLast7Days": count,
        "warning": count > 0,
        "message": if count > 0 {
            Some(format!("最近 7 天有 {count} 次续签失败（已自动重试仍失败），请看队列页详情。"))
        } else { None },
        "recent": items,
    })
}

/// /status 与小助手 status 共用的提醒块。
/// `live_app_id` 有实时用量时优先，并顺手存快照。
pub async fn notices(state: &AppState, live_app_id: Option<Value>) -> Value {
    let app_id = match live_app_id {
        Some(v) => v,
        None => app_id_snapshot(&state.db).await.unwrap_or_else(|| {
            app_id_usage_value(None, None, None, None)
        }),
    };
    let backup = backup_value(&state.db).await;
    let refresh = refresh_failures(&state.db).await;
    let mut messages: Vec<String> = Vec::new();
    for v in [&app_id, &backup, &refresh] {
        if let Some(m) = v.get("message").and_then(|x| x.as_str()) {
            messages.push(m.to_string());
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
        assert_eq!(app_id_usage_value(Some(7), Some(10), Some(3), None)["warning"], json!(false));
        assert_eq!(app_id_usage_value(Some(8), Some(10), Some(2), None)["warning"], json!(true));
        assert_eq!(app_id_usage_value(Some(10), Some(10), Some(0), None)["warning"], json!(true));
        assert_eq!(app_id_usage_value(None, None, None, None)["warning"], json!(false));
    }

    #[test]
    fn version_has_upgrade_note() {
        let v = version_info();
        assert_eq!(v["upgrade"]["preserveDataVolume"], json!(true));
        assert!(v["upgrade"]["message"].as_str().unwrap().contains("/var/lib/jas"));
    }
}
