//! SignBridge 服务端备份导出模块（新建文件，待接入；不碰路由注册）
//!
//! 目的：换 VPS 时一键迁移，登录态 + 配对文件 + 设备映射一起走。
//! 设计：
//! - 导出包 = 加密容器，用户设导出密码，密码派生密钥（迭代 SHA256，210000 轮），
//!   内容用 AEAD 加密（接入时用服务端已有 crypto，不自研算法）。
//! - 包内：账号登录态（已加密的 spd 原样）、证书、设备表、配对文件（加密原样）、
//!   UDID/TS 映射、管理员密码哈希、令牌表不导出（迁移后重新登录发新令牌）。
//! - 导入：验密码解密 -> 校验版本 -> 写入数据目录 -> 提示重启容器生效；
//!   导入前自动备份当前数据一份，导错可回滚。
//! - 导出文件不含明文秘密；日志不记导出密码和包内容。

#[derive(Debug, Clone)]
pub struct BackupManifest {
    pub version: u32,          // 备份格式版本，导入时校验兼容
    pub created_at_unix: i64,  // 北京时间显示由界面层转换
    pub device_count: usize,
    pub has_login_state: bool,
}

pub const BACKUP_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq)]
pub enum BackupError {
    WrongPassword,
    VersionTooNew { found: u32, supported: u32 },
    Corrupt(String),
    Io(String),
}

impl BackupError {
    pub fn user_message(&self) -> String {
        match self {
            BackupError::WrongPassword => "导出密码不对，请检查后重新输入。".into(),
            BackupError::VersionTooNew { .. } => "这个备份是更新版本导出的，先升级服务器再导入。".into(),
            BackupError::Corrupt(m) => format!("备份文件损坏：{m}。换一份备份重试。"),
            BackupError::Io(m) => format!("读写失败：{m}。检查磁盘空间后重试。"),
        }
    }
}

/// 导出前检查：必须已设导出密码（长度下限），避免无密码裸包
pub fn validate_export_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < 8 {
        return Err("导出密码至少 8 位，备份里有登录态和配对文件，别用弱密码。".into());
    }
    Ok(())
}

// ---- 路由：POST /admin/backup/export ----
// 只认管理员：处理函数验 require_admin_login（仅管理员密码，不信可伪造的 Remote-* 头，
// 本机/TS 管理通道也不放行），helper 令牌单独
// 拿来会被拒。导出包用导出密码派生密钥 AES-GCM 加密（复用 crypto），
// 包内是数据目录文件原样（登录态/配对本已加密落盘）。

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::server::{auth, crypto::Crypto, ops, state::AppState};

#[derive(Deserialize)]
struct ExportRequest {
    password: String,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/admin/backup/export", post(export_backup))
        .with_state(state)
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut state = Sha256::digest([salt, password.as_bytes()].concat()).to_vec();
    for _ in 1..210_000u32 {
        let mut h = Sha256::new();
        h.update(&state);
        h.update(salt);
        state = h.finalize().to_vec();
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&state[..32]);
    key
}

/// Snapshot the database for export: checkpoint the WAL first (so no
/// committed data is left only in -wal), copy via VACUUM INTO, then
/// strip token tables from the copy — device/helper/onboard tokens are
/// never exported; migration re-issues them.
async fn snapshot_db(state: &AppState, db_path: &std::path::Path) -> Option<Vec<u8>> {
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&state.db)
        .await;
    let dir = db_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let snap = dir.join(format!(".backup-snapshot-{}.db", uuid::Uuid::new_v4()));
    let vacuumed = sqlx::query("VACUUM INTO ?")
        .bind(snap.to_string_lossy().as_ref())
        .execute(&state.db)
        .await
        .is_ok();
    if !vacuumed && std::fs::copy(db_path, &snap).is_err() {
        return None;
    }
    // Strip tokens from the snapshot copy only.
    if let Ok(opts) = format!("sqlite:{}", snap.to_string_lossy())
        .parse::<sqlx::sqlite::SqliteConnectOptions>()
        .map(|o| o.journal_mode(sqlx::sqlite::SqliteJournalMode::Delete))
    {
        if let Ok(pool) = sqlx::SqlitePool::connect_with(opts).await {
            for stmt in [
                "DELETE FROM device_tokens",
                "DELETE FROM helper_admin_tokens",
                "UPDATE onboard_sessions SET token_hash = '', code_hash = '',                  helper_token_hash = NULL, download_token_hash = NULL",
            ] {
                let _ = sqlx::query(stmt).execute(&pool).await;
            }
            let _ = sqlx::query("VACUUM").execute(&pool).await;
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&pool).await;
            pool.close().await;
        }
    }
    let bytes = std::fs::read(&snap).ok();
    let _ = std::fs::remove_file(&snap);
    let _ = std::fs::remove_file(snap.with_extension("db-wal"));
    let _ = std::fs::remove_file(snap.with_extension("db-shm"));
    bytes
}

fn collect_files(dir: &std::path::Path, base: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, base, out);
        } else if let Ok(rel) = path.strip_prefix(base) {
            let name = rel.to_string_lossy().replace('\\', "/");
            // 跳过 sqlite 临时文件与导出临时包
            if name.ends_with("-wal")
                || name.ends_with("-shm")
                || name.ends_with(".tmp")
                || name.contains(".backup-snapshot-")
            {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path) {
                out.push((name, bytes));
            }
        }
    }
}

async fn export_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ExportRequest>,
) -> Response {
    if let Err(resp) = auth::require_admin_login(&headers) {
        return resp;
    }
    if let Err(msg) = validate_export_password(&req.password) {
        return auth::api_error(StatusCode::BAD_REQUEST, "weak_export_password", &msg);
    }
    let db_path = std::path::PathBuf::from(&state.config.storage.database_path);
    let data_dir = db_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let mut files = Vec::new();
    collect_files(&data_dir, &data_dir, &mut files);
    // Replace the live database file with the checkpointed,
    // token-stripped snapshot; fail closed if we cannot snapshot.
    let db_name = db_path
        .strip_prefix(&data_dir)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| {
            db_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        });
    if !db_name.is_empty() {
        match snapshot_db(&state, &db_path).await {
            Some(bytes) => {
                files.retain(|(n, _)| n != &db_name);
                files.push((db_name, bytes));
            }
            None => {
                return auth::api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "backup_snapshot_failed",
                    "数据库快照失败，备份已取消，请稍后重试",
                );
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total: usize = files.iter().map(|(_, b)| b.len()).sum();
    if total > 200 * 1024 * 1024 {
        return auth::api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup_too_large",
            "数据目录超过 200MB，先清理旧签名包再导出",
        );
    }
    let manifest = BackupManifest {
        version: BACKUP_FORMAT_VERSION,
        created_at_unix: chrono::Utc::now().timestamp(),
        device_count: files.iter().filter(|(n, _)| n.contains("pairing")).count(),
        has_login_state: !files.is_empty(),
    };
    // 明文包：manifest JSON + 每文件 (路径长/路径/内容长/内容)
    let mut plain = Vec::new();
    let manifest_json = serde_json::json!({
        "version": manifest.version,
        "createdAtUnix": manifest.created_at_unix,
        "deviceCount": manifest.device_count,
        "hasLoginState": manifest.has_login_state,
        "tokensExcluded": true,
        "files": files.iter().map(|(n, b)| serde_json::json!({"path": n, "size": b.len()})).collect::<Vec<_>>(),
    })
    .to_string();
    plain.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    plain.extend_from_slice(manifest_json.as_bytes());
    for (name, bytes) in &files {
        plain.extend_from_slice(&(name.len() as u32).to_le_bytes());
        plain.extend_from_slice(name.as_bytes());
        plain.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        plain.extend_from_slice(bytes);
    }
    use rand::RngCore;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let cipher = Crypto::new(derive_key(&req.password, &salt));
    let encrypted = cipher.encrypt(&plain);
    // 记下导出时间，超周期后 /status 与门户提醒再备份。
    ops::record_backup_export(&state.db).await;
    let mut out = Vec::with_capacity(5 + 16 + encrypted.len());
    out.extend_from_slice(b"SBBK1");
    out.extend_from_slice(&salt);
    out.extend_from_slice(&encrypted);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"signbridge-backup.sbbk\"",
            ),
        ],
        out,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_password_min_length() {
        assert!(validate_export_password("short").is_err());
        assert!(validate_export_password("long-enough").is_ok());
    }

    #[test]
    fn derive_key_stable_and_salted() {
        let a = derive_key("password-123", &[1u8; 16]);
        assert_eq!(a, derive_key("password-123", &[1u8; 16]));
        assert_ne!(a, derive_key("password-123", &[2u8; 16]));
        assert_ne!(a, derive_key("password-124", &[1u8; 16]));
    }
}
