//! SignBridge 服务端备份导出/导入。
//!
//! 导出包（SBBK2）：用户导出密码经 PBKDF2-HMAC-SHA256（600k 轮）
//! 派生主密钥，容器与包内加密字段各用 HMAC 派生的子密钥 AES-GCM
//! 加密。白名单内容：数据库快照（令牌表清空并校验、xcode 令牌
//! 删除、登录态/配对等加密字段换成备份密钥重加密，换服务器不用
//! 同一把 JAS_SECRET_KEY）+ 未签名 SideBridge 包。不导出管理员
//! 密码哈希、jas.toml、.env 等配置。任何一步失败都中止导出
//! （fail-closed），绝不产出带令牌或半成品的包。
//!
//! 导入：管理员密码 + 导出密码，严格校验清单/白名单/大小后暂存
//! 为 import-pending.*，重启时在建连接池前自动备份当前数据再
//! 替换（见 apply_pending_import）。旧版 SBBK1 包仍可导入（其
//! 加密字段未换密钥，须与导出时同一把 JAS_SECRET_KEY）。

use std::path::{Path, PathBuf};

use axum::{
    extract::{DefaultBodyLimit, Multipart, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use base64::prelude::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::server::{
    admin, auth, config::Config, crypto::Crypto, helper, ops, state::AppState,
};

#[derive(Debug, Clone)]
pub struct BackupManifest {
    pub version: u32,
    pub created_at_unix: i64,
    pub device_count: usize,
    pub has_login_state: bool,
}

pub const BACKUP_FORMAT_VERSION: u32 = 2;
/// 100MB cap + single-flight export/import bounds peak memory
/// (in-place crypto keeps it near one copy of the package).
const BACKUP_MAX_BYTES: usize = 100 * 1024 * 1024;

fn backup_semaphore() -> &'static tokio::sync::Semaphore {
    static SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SEM.get_or_init(|| tokio::sync::Semaphore::new(1))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn create_private_empty(path: &Path) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map(|_| ())
}

/// Open `path` only if it is a regular file and not a symlink,
/// returning the open handle. Checking symlink_metadata and then
/// opening by path later is a TOCTOU: the file can be swapped for
/// a symlink in between and the export would read through it.
/// Here the opened inode must match the lstat inode, and reads
/// go through the handle, so a later swap cannot redirect them.
fn open_regular_file(path: &Path) -> std::io::Result<std::fs::File> {
    let link_meta = std::fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file (symlink refused)",
        ));
    }
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "file changed while opening (symlink swap refused)",
            ));
        }
    }
    Ok(file)
}

/// Remove snapshot/staging leftovers from a crashed export/import.
/// Called at startup before the pool opens.
pub fn cleanup_stale_snapshots(config: &Config) {
    let dir = data_dir(config);
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".backup-snapshot-")
                || name.starts_with(".backup-staged-")
                || name.starts_with(".backup-import-")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}
const KDF_ITERATIONS: u32 = 600_000;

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
            BackupError::VersionTooNew { .. } => {
                "这个备份是更新版本导出的，先升级服务器再导入。".into()
            }
            BackupError::Corrupt(m) => format!("备份文件损坏：{m}。换一份备份重试。"),
            BackupError::Io(m) => format!("读写失败：{m}。检查磁盘空间后重试。"),
        }
    }
}

/// 导出密码下限，避免无密码/弱密码裸包（包里有登录态与配对文件）。
pub fn validate_export_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < 12 {
        return Err("导出密码至少 12 位，备份里有登录态和配对文件，别用弱密码。".into());
    }
    Ok(())
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/admin/backup", get(backup_page))
        .route("/admin/backup/export", post(export_backup))
        .route(
            "/admin/backup/import",
            post(import_backup).layer(DefaultBodyLimit::max(BACKUP_MAX_BYTES + 1024 * 1024)),
        )
        // BridgeHelper 通道：门禁只放行 /helper/api/* 带助手令牌的
        // 请求，handler 再验令牌 + 管理员密码复核（与配对导出/
        // 删除类操作同级）。门户 /admin/backup/* 严格登录不变，
        // 不因助手通道放宽。
        .route("/helper/api/admin/backup/export", post(helper_export_backup))
        .route(
            "/helper/api/admin/backup/import",
            post(helper_import_backup)
                .layer(DefaultBodyLimit::max(BACKUP_MAX_BYTES + 1024 * 1024)),
        )
        .with_state(state)
}

/// 助手备份的管理员密码复核：令牌先验（调用方已验并拿到
/// token id），再验请求里的管理员密码；初始密码未改直接
/// 拒绝。与 helper_admin::require_password_recheck 同口径
/// （错误码、限流桶一致），文案换成备份场景。
async fn require_backup_recheck(
    token_id: &str,
    headers: &HeaderMap,
    password: Option<&str>,
) -> Result<(), Response> {
    if admin::must_change_password() {
        return Err(auth::api_error(
            StatusCode::FORBIDDEN,
            "password_change_required",
            "管理员密码还是初始密码：先去服务器门户改密，改完重新登录小助手再做备份导出/导入",
        ));
    }
    let Some(password) = password.filter(|p| !p.is_empty()) else {
        return Err(auth::api_error(
            StatusCode::FORBIDDEN,
            "admin_login_required",
            "备份导出/导入需要输入管理员密码复核后才能继续",
        ));
    };
    if password.len() > 1024 {
        return Err(auth::api_error(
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
        return Err(auth::api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "密码复核尝试太多次，请稍后再试",
        ));
    }
    if !admin::verify_password_async(password).await {
        return Err(auth::api_error(
            StatusCode::UNAUTHORIZED,
            "admin_password_wrong",
            "管理员密码不对，备份未执行",
        ));
    }
    Ok(())
}

fn data_dir(config: &Config) -> PathBuf {
    let db_path = PathBuf::from(&config.storage.database_path);
    db_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn db_file_name(config: &Config) -> String {
    PathBuf::from(&config.storage.database_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "jas.db".to_string())
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

struct BackupKeys {
    container: Crypto,
    blob: Crypto,
}

fn derive_keys_v2(password: &str, salt: &[u8], iterations: u32) -> BackupKeys {
    let master = crate::server::crypto::pbkdf2_hmac_sha256(
        password.as_bytes(),
        salt,
        iterations.clamp(100_000, 2_000_000),
    );
    BackupKeys {
        container: Crypto::new(crate::server::crypto::hmac_sha256(&master, b"sbbk-container")),
        blob: Crypto::new(crate::server::crypto::hmac_sha256(&master, b"sbbk-blob")),
    }
}

/// Legacy SBBK1 derivation (iterated plain SHA256), import only.
fn derive_key_legacy(password: &str, salt: &[u8]) -> [u8; 32] {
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

// ---------------------------------------------------------------------------
// Snapshot preparation (shared by export; import re-checks)
// ---------------------------------------------------------------------------

const BLOB_TABLES: &[(&str, &str, &str, &str)] = &[
    // (table, pk columns, blob column, AAD context SQL expression)
    (
        "apple_accounts",
        "id",
        "session_blob",
        "'apple_accounts.session_blob:' || lower(apple_id)",
    ),
    (
        "devices",
        "id",
        "pairing_blob",
        "'devices.pairing_blob:' || upper(udid)",
    ),
    (
        "device_pairings",
        "udid, pairing_type",
        "pairing_blob",
        "'device_pairings.pairing_blob:' || upper(udid) || ':' || pairing_type",
    ),
    (
        "onboard_sessions",
        "id",
        "pairing_blob",
        "'onboard_sessions.pairing_blob:' || id",
    ),
];

/// Re-encrypt every server-encrypted blob in the snapshot DB from
/// `from` to `to`. Any undecryptable blob aborts (fail-closed):
/// exporting it as-is would produce a backup that cannot restore.
async fn reencrypt_blobs(
    pool: &sqlx::SqlitePool,
    from: &Crypto,
    to: &Crypto,
) -> Result<(), String> {
    for (table, pk, column, ctx_expr) in BLOB_TABLES {
        let rows = sqlx::query(&format!(
            "SELECT {pk}, {column} AS blob, {ctx_expr} AS ctx FROM {table} \
             WHERE {column} IS NOT NULL"
        ))
        .fetch_all(pool)
        .await
        .map_err(|e| format!("读取 {table} 失败：{e}"))?;
        for row in rows {
            let blob: Vec<u8> = row.get("blob");
            if blob.is_empty() {
                continue;
            }
            let ctx: String = row.get("ctx");
            let plain = from
                .decrypt_with_context(&ctx, &blob)
                .map_err(|_| format!("{table}.{column} 解密失败，备份中止"))?;
            let encrypted = to.encrypt_with_context(&ctx, &plain);
            let pk_cols: Vec<&str> = pk.split(',').map(|c| c.trim()).collect();
            let where_clause = pk_cols
                .iter()
                .map(|c| format!("{c} = ?"))
                .collect::<Vec<_>>()
                .join(" AND ");
            let update_sql =
                format!("UPDATE {table} SET {column} = ? WHERE {where_clause}");
            let mut query = sqlx::query(&update_sql).bind(&encrypted);
            for col in &pk_cols {
                query = query.bind(row.get::<String, _>(*col));
            }
            query
                .execute(pool)
                .await
                .map_err(|e| format!("写入 {table} 失败：{e}"))?;
        }
    }
    // sideload_storage enc:v1: values (anisette state, cert/key).
    let rows = sqlx::query("SELECT key, value FROM sideload_storage")
        .fetch_all(pool)
        .await
        .map_err(|e| format!("读取 sideload_storage 失败：{e}"))?;
    for row in rows {
        let key: String = row.get("key");
        if key == "_server/anisette_url" {
            continue;
        }
        let value: String = row.get("value");
        let plain = if let Some(encoded) = value.strip_prefix("enc:v1:") {
            let bytes = BASE64_STANDARD
                .decode(encoded)
                .map_err(|_| "sideload_storage 值损坏，备份中止".to_string())?;
            from.decrypt_with_context(&crate::server::crypto::ctx_storage(&key), &bytes)
                .map_err(|_| "sideload_storage 解密失败，备份中止".to_string())?
        } else {
            value.into_bytes()
        };
        let encrypted = format!(
            "enc:v1:{}",
            BASE64_STANDARD.encode(
                to.encrypt_with_context(&crate::server::crypto::ctx_storage(&key), &plain),
            )
        );
        sqlx::query("UPDATE sideload_storage SET value = ? WHERE key = ?")
            .bind(&encrypted)
            .bind(&key)
            .execute(pool)
            .await
            .map_err(|e| format!("写入 sideload_storage 失败：{e}"))?;
    }
    Ok(())
}

/// Strip every credential that must never leave in a backup, then
/// verify the strip actually happened. Errors abort the export.
async fn strip_tokens(pool: &sqlx::SqlitePool) -> Result<(), String> {
    for stmt in [
        "DELETE FROM device_tokens",
        "DELETE FROM helper_admin_tokens",
        // Wizard sessions are worthless without their tokens, and
        // blanking token_hash/code_hash would collide on the unique
        // indexes (migration 007) with more than one session.
        "DELETE FROM onboard_sessions",
        "DELETE FROM sideload_storage WHERE key LIKE '%xcode_auth_token%'",
    ] {
        sqlx::query(stmt)
            .execute(pool)
            .await
            .map_err(|e| format!("清理令牌失败，备份中止：{e}"))?;
    }
    // Persisted sign jobs reference on-disk packages that are not
    // in the backup; restoring them would resurrect dead jobs.
    // Older backups (pre-migration-010) have no such table.
    let has_sign_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sign_jobs'",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("校验令牌清理失败，备份中止：{e}"))?;
    if has_sign_jobs > 0 {
        sqlx::query("DELETE FROM sign_jobs")
            .execute(pool)
            .await
            .map_err(|e| format!("清理签名任务失败，备份中止：{e}"))?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sign_jobs")
            .fetch_one(pool)
            .await
            .map_err(|e| format!("校验令牌清理失败，备份中止：{e}"))?;
        if count != 0 {
            return Err("sign_jobs 未清理干净，备份中止".to_string());
        }
    }
    // Delete-intent tombstones name jobs that are not in the
    // backup either; strip them with the jobs they refer to.
    let has_tombstones: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sign_job_tombstones'",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("校验令牌清理失败，备份中止：{e}"))?;
    if has_tombstones > 0 {
        sqlx::query("DELETE FROM sign_job_tombstones")
            .execute(pool)
            .await
            .map_err(|e| format!("清理签名任务墓碑失败，备份中止：{e}"))?;
    }
    for (label, stmt) in [
        ("device_tokens", "SELECT COUNT(*) FROM device_tokens"),
        (
            "helper_admin_tokens",
            "SELECT COUNT(*) FROM helper_admin_tokens",
        ),
        (
            "onboard sessions",
            "SELECT COUNT(*) FROM onboard_sessions",
        ),
        (
            "xcode tokens",
            "SELECT COUNT(*) FROM sideload_storage WHERE key LIKE '%xcode_auth_token%'",
        ),
    ] {
        let count: i64 = sqlx::query_scalar(stmt)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("校验令牌清理失败，备份中止：{e}"))?;
        if count != 0 {
            return Err(format!("{label} 未清理干净，备份中止"));
        }
    }
    Ok(())
}

async fn open_snapshot_pool(path: &Path) -> Result<sqlx::SqlitePool, String> {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Delete)
        .foreign_keys(true);
    sqlx::SqlitePool::connect_with(opts)
        .await
        .map_err(|e| e.to_string())
}

/// Checkpoint + VACUUM INTO a snapshot, strip tokens, re-encrypt
/// blobs to the backup key. Fail-closed on every step.
async fn snapshot_db(
    state: &AppState,
    blob_crypto: &Crypto,
) -> Result<(Vec<u8>, usize, bool), String> {
    let dir = data_dir(&state.config);
    let snap = dir.join(format!(".backup-snapshot-{}.db", uuid::Uuid::new_v4()));
    let cleanup = |snap: &PathBuf| {
        let _ = std::fs::remove_file(snap);
        let _ = std::fs::remove_file(snap.with_extension("db-wal"));
        let _ = std::fs::remove_file(snap.with_extension("db-shm"));
    };
    // Pre-create 0600: the snapshot contains token hashes and
    // encrypted pairing/session blobs; a crash must not leave a
    // world-readable copy (startup also sweeps leftovers).
    if let Err(e) = create_private_empty(&snap) {
        return Err(format!("数据库快照失败：{e}"));
    }
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&state.db)
        .await;
    if sqlx::query("VACUUM INTO ?")
        .bind(snap.to_string_lossy().as_ref())
        .execute(&state.db)
        .await
        .is_err()
    {
        cleanup(&snap);
        return Err("数据库快照失败，备份已取消，请稍后重试".into());
    }
    let result = async {
        let pool = open_snapshot_pool(&snap).await?;
        strip_tokens(&pool).await?;
        reencrypt_blobs(&pool, &state.crypto, blob_crypto).await?;
        let device_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT udid FROM devices \
             UNION SELECT udid FROM device_pairings)",
        )
        .fetch_one(&pool)
        .await
        .map_err(|e| e.to_string())?;
        let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apple_accounts")
            .fetch_one(&pool)
            .await
            .map_err(|e| e.to_string())?;
        // VACUUM rebuilds the file so deleted token rows do not
        // survive in freelist pages; failure must abort the export
        // rather than ship a backup still carrying old token pages.
        sqlx::query("VACUUM")
            .execute(&pool)
            .await
            .map_err(|e| format!("清理令牌残留页失败，备份中止：{e}"))?;
        pool.close().await;
        let bytes = std::fs::read(&snap).map_err(|e| e.to_string())?;
        Ok::<_, String>((bytes, device_count as usize, accounts > 0))
    }
    .await;
    cleanup(&snap);
    result
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ExportRequest {
    password: String,
    /// 仅助手通道用：管理员密码复核。门户通道忽略此字段
    /// （门户已走严格管理员登录）。
    #[serde(default, rename = "adminPassword")]
    admin_password: Option<String>,
}

async fn backup_page(headers: HeaderMap) -> Response {
    if !crate::server::admin::admin_logged_in(&headers).await {
        return Redirect::to("/login?next=/admin/backup").into_response();
    }
    Html(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>SignBridge-备份</title>\
         <style>body{font-family:system-ui,sans-serif;max-width:420px;margin:8vh auto;padding:0 16px}\
         input{width:100%;box-sizing:border-box;padding:10px;margin:6px 0 14px}\
         button{width:100%;padding:11px;cursor:pointer}.muted{color:#888;font-size:13px}</style>\
         </head><body><h2>备份导出 / 导入</h2>\
         <p class=\"muted\">导出包含登录态、配对文件与设备映射（令牌不导出，迁移后重新生成）；\
         用导出密码加密，密码至少 12 位，请单独保存。</p>\
         <form method=\"post\" action=\"/admin/backup/export\">\
         <label>导出密码<input type=\"password\" name=\"password\" required></label>\
         <button type=\"submit\">导出备份</button></form>\
         <hr><p class=\"muted\">导入会先自动备份当前数据，重启容器后生效。</p>\
         <form method=\"post\" action=\"/admin/backup/import\" enctype=\"multipart/form-data\">\
         <label>备份文件<input type=\"file\" name=\"file\" required></label>\
         <label>导出密码<input type=\"password\" name=\"password\" required></label>\
         <button type=\"submit\">导入备份</button></form>\
         <p class=\"muted\"><a href=\"/settings\">回设置</a></p></body></html>",
    )
    .into_response()
}

async fn export_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = auth::require_admin_login(&headers).await {
        return resp;
    }
    export_backup_authorized(state, headers, body).await
}

/// 助手导出：助手令牌 + 管理员密码复核，两道都过才导出。
async fn helper_export_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let admin_password = serde_json::from_slice::<ExportRequest>(&body)
        .ok()
        .and_then(|r| r.admin_password);
    if let Err(resp) =
        require_backup_recheck(&token_id, &headers, admin_password.as_deref()).await
    {
        return resp;
    }
    export_backup_authorized(state, headers, body).await
}

async fn export_backup_authorized(
    state: AppState,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let _backup_permit = match backup_semaphore().try_acquire() {
        Ok(p) => p,
        Err(_) => {
            return auth::api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "backup_busy",
                "已有备份导出/导入在进行，稍后再试",
            )
        }
    };
    // JSON (API) or form (portal page).
    let password = serde_json::from_slice::<ExportRequest>(&body)
        .map(|r| r.password)
        .or_else(|_| {
            let text = String::from_utf8_lossy(&body);
            text.split('&')
                .find_map(|pair| pair.strip_prefix("password="))
                .map(|v| {
                    percent_decode(v.replace('+', " ").as_str())
                })
                .ok_or(())
        });
    let password = match password {
        Ok(p) => p,
        Err(_) => {
            return auth::api_error(StatusCode::BAD_REQUEST, "bad_request", "缺少导出密码")
        }
    };
    if password.len() > 1024 {
        return auth::api_error(StatusCode::BAD_REQUEST, "bad_request", "导出密码太长");
    }
    if let Err(msg) = validate_export_password(&password) {
        return auth::api_error(StatusCode::BAD_REQUEST, "weak_export_password", &msg);
    }
    // Quota only for validated requests.
    let bucket = format!("backup-export:{}", auth::client_ip(&headers));
    if !auth::rate_limit_ok(&bucket, 10, 3600) {
        return auth::api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "备份导出太频繁，稍后再试",
        );
    }

    let dir = data_dir(&state.config);
    // Whitelist only: DB snapshot + unsigned SideBridge package.
    // Never the admin hash, jas.toml, .env, sign jobs or caches.
    let mut ipa_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("JAS_SIDEBRIDGE_IPA") {
        if !p.trim().is_empty() {
            ipa_candidates.push(PathBuf::from(p));
        }
    }
    ipa_candidates.push(
        PathBuf::from(&state.config.storage.ipa_dir).join("sidebridge.ipa"),
    );
    ipa_candidates.push(dir.join("ipas").join("sidebridge.ipa"));
    ipa_candidates.push(dir.join("sidebridge.ipa"));
    let ipa_candidate = ipa_candidates.into_iter().find(|p| p.exists());
    // Keep the open handle, not the path: re-opening by path at
    // read time would let a symlink swapped in after the check
    // redirect the export (TOCTOU).
    let mut ipa_entry: Option<(String, std::fs::File, u64)> = None;
    if let Some(path) = ipa_candidate {
        let is_symlink = std::fs::symlink_metadata(&path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            return auth::api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "backup_failed",
                "sidebridge.ipa 是软链接，拒绝导出，请放真实文件",
            );
        }
        // A candidate that exists but cannot be opened (or is not
        // a regular file) aborts the export: silently exporting
        // without the IPA would hand back a backup the user
        // believes is complete.
        match open_regular_file(&path) {
            Ok(file) => {
                let len = match file.metadata() {
                    Ok(m) => m.len(),
                    Err(e) => {
                        return auth::api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "backup_failed",
                            format!("读取 sidebridge.ipa 信息失败，备份中止：{e}"),
                        )
                    }
                };
                ipa_entry = Some(("ipas/sidebridge.ipa".to_string(), file, len));
            }
            Err(e) => {
                return auth::api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "backup_failed",
                    format!("打开 sidebridge.ipa 失败，备份中止：{e}"),
                )
            }
        }
    }
    // Size check from metadata before reading anything into memory.
    let db_size = std::fs::metadata(dir.join(db_file_name(&state.config)))
        .map(|m| m.len())
        .unwrap_or(0);
    let total = db_size + ipa_entry.as_ref().map(|(_, _, len)| *len).unwrap_or(0);
    if total > BACKUP_MAX_BYTES as u64 {
        return auth::api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup_too_large",
            "数据超过 100MB，先清理旧签名包再导出",
        );
    }

    use rand::RngCore;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let keys = {
        let password = password.clone();
        match auth::kdf_blocking(move || derive_keys_v2(&password, &salt, KDF_ITERATIONS))
            .await
        {
            Ok(keys) => keys,
            Err(e) => {
                return auth::api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "backup_failed",
                    e,
                )
            }
        }
    };

    let (db_bytes, device_count, has_login_state) =
        match snapshot_db(&state, &keys.blob).await {
            Ok(v) => v,
            Err(msg) => {
                return auth::api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "backup_snapshot_failed",
                    msg,
                )
            }
        };

    // File table with sizes up front; the IPA is streamed into the
    // plaintext buffer instead of being read into its own Vec.
    enum Source {
        Bytes(Vec<u8>),
        Path(std::fs::File, u64),
    }
    let mut files: Vec<(String, u64, Source)> =
        vec![(db_file_name(&state.config), db_bytes.len() as u64, Source::Bytes(db_bytes))];
    if let Some((name, path, len)) = ipa_entry {
        files.push((name, len, Source::Path(path, len)));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total: u64 = files.iter().map(|(_, len, _)| *len).sum();
    if total > BACKUP_MAX_BYTES as u64 {
        return auth::api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup_too_large",
            "备份超过 100MB，先清理旧签名包再导出",
        );
    }
    let file_count = files.len();

    let manifest = BackupManifest {
        version: BACKUP_FORMAT_VERSION,
        created_at_unix: auth::now(),
        device_count,
        has_login_state,
    };
    let manifest_json = serde_json::json!({
        "version": manifest.version,
        "createdAtUnix": manifest.created_at_unix,
        "deviceCount": manifest.device_count,
        "hasLoginState": manifest.has_login_state,
        "tokensExcluded": true,
        "blobsReencrypted": true,
        "files": files.iter().map(|(n, len, _)| serde_json::json!({"path": n, "size": len})).collect::<Vec<_>>(),
    })
    .to_string();
    let mut plain = Vec::with_capacity(total as usize + manifest_json.len() + 1024);
    plain.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    plain.extend_from_slice(manifest_json.as_bytes());
    for (name, len, source) in files {
        plain.extend_from_slice(&(name.len() as u32).to_le_bytes());
        plain.extend_from_slice(name.as_bytes());
        plain.extend_from_slice(&len.to_le_bytes());
        match source {
            Source::Bytes(bytes) => plain.extend_from_slice(&bytes),
            Source::Path(file, expected) => {
                use std::io::Read;
                // Cap the read at expected+1: a file growing during
                // export must not balloon memory before the size
                // check below rejects it. Reads use the handle
                // opened (and inode-checked) above, never the path.
                let copied = file.take(expected + 1).read_to_end(&mut plain);
                match copied {
                    Ok(n) if n as u64 == expected => {}
                    Ok(_) => {
                        return auth::api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "backup_failed",
                            "sidebridge.ipa 在导出时发生变化，备份中止",
                        )
                    }
                    Err(e) => {
                        return auth::api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "backup_failed",
                            format!("读取 sidebridge.ipa 失败，备份中止：{e}"),
                        )
                    }
                }
            }
        }
    }
    // Encrypt in place: peak memory stays near one package copy.
    keys.container
        .encrypt_in_place_with_context("sbbk-container", &mut plain);
    let mut header = Vec::with_capacity(25);
    header.extend_from_slice(b"SBBK2");
    header.extend_from_slice(&salt);
    header.extend_from_slice(&KDF_ITERATIONS.to_le_bytes());
    plain.splice(0..0, header);
    let out = plain;
    // Record the export time only after the package built cleanly.
    if let Err(e) = ops::record_backup_export(&state.db).await {
        tracing::warn!("record backup export time failed: {e}");
    }
    tracing::info!(
        "Backup exported ({} files, {} devices)",
        file_count,
        device_count
    );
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

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

struct ParsedBackup {
    version: u32,
    /// Decrypted package; file contents are ranges into it (no
    /// per-file copies).
    plain: Vec<u8>,
    files: Vec<(String, std::ops::Range<usize>)>,
    blob_crypto: Option<Crypto>, // None = legacy v1 (blobs untouched)
}

impl ParsedBackup {
    fn file_bytes(&self, range: &std::ops::Range<usize>) -> &[u8] {
        &self.plain[range.clone()]
    }
}

fn parse_backup(mut bytes: Vec<u8>, password: &str) -> Result<ParsedBackup, BackupError> {
    if bytes.len() > BACKUP_MAX_BYTES + 1024 * 1024 {
        return Err(BackupError::Corrupt("文件过大".into()));
    }
    let (container_version, header_len, blob_crypto, container) =
        if bytes.starts_with(b"SBBK2") {
            if bytes.len() < 5 + 16 + 4 + 28 {
                return Err(BackupError::Corrupt("文件太短".into()));
            }
            let salt = bytes[5..21].to_vec();
            let iterations = u32::from_le_bytes(bytes[21..25].try_into().unwrap());
            if !(100_000..=2_000_000).contains(&iterations) {
                return Err(BackupError::Corrupt("KDF 参数不合法".into()));
            }
            let keys = derive_keys_v2(password, &salt, iterations);
            (2u32, 25usize, Some(keys.blob), keys.container)
        } else if bytes.starts_with(b"SBBK1") {
            if bytes.len() < 5 + 16 + 28 {
                return Err(BackupError::Corrupt("文件太短".into()));
            }
            let salt = bytes[5..21].to_vec();
            let cipher = Crypto::new(derive_key_legacy(password, &salt));
            (1u32, 21usize, None, cipher)
        } else {
            return Err(BackupError::Corrupt("不是 SignBridge 备份文件".into()));
        };
    // Decrypt in place inside the owned buffer.
    let plain_range = container
        .decrypt_in_place_with_context("sbbk-container", &mut bytes[header_len..])
        .map_err(|_| BackupError::WrongPassword)?;
    let plain_start = header_len + plain_range.start;
    let plain_end = header_len + plain_range.end;
    let plain = &bytes[plain_start..plain_end];

    let mut cursor = 0usize;
    let take = |cursor: &mut usize, n: usize| -> Result<std::ops::Range<usize>, BackupError> {
        let end = cursor
            .checked_add(n)
            .ok_or_else(|| BackupError::Corrupt("内容大小溢出".into()))?;
        if plain.len() < end {
            return Err(BackupError::Corrupt("内容截断".into()));
        }
        let range = *cursor..end;
        *cursor = end;
        Ok(range)
    };
    let manifest_len_range = take(&mut cursor, 4)?;
    let manifest_len =
        u32::from_le_bytes(plain[manifest_len_range].try_into().unwrap()) as usize;
    if manifest_len > 1024 * 1024 {
        return Err(BackupError::Corrupt("清单过大".into()));
    }
    let manifest_range = take(&mut cursor, manifest_len)?;
    let manifest: serde_json::Value = serde_json::from_slice(&plain[manifest_range])
        .map_err(|_| BackupError::Corrupt("清单不是合法 JSON".into()))?;
    let version = manifest
        .get("version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    if version > BACKUP_FORMAT_VERSION {
        return Err(BackupError::VersionTooNew {
            found: version,
            supported: BACKUP_FORMAT_VERSION,
        });
    }
    if version == 0 {
        return Err(BackupError::Corrupt("清单缺少版本".into()));
    }
    // Manifest version must agree with the container that carried it.
    if version != container_version {
        return Err(BackupError::Corrupt(
            "清单版本与备份容器版本不一致".into(),
        ));
    }
    let manifest_files: Vec<(String, u64)> = match manifest.get("files").and_then(|v| v.as_array())
    {
        Some(arr) => {
            let mut out = Vec::new();
            for f in arr {
                let path = f
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| BackupError::Corrupt("清单文件条目不合法".into()))?;
                let size = f
                    .get("size")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| BackupError::Corrupt("清单文件条目不合法".into()))?;
                out.push((path.to_string(), size));
            }
            out
        }
        None => return Err(BackupError::Corrupt("清单缺少文件列表".into())),
    };

    let mut files: Vec<(String, std::ops::Range<usize>)> = Vec::new();
    let mut total: usize = 0;
    while cursor < plain.len() {
        let name_len_range = take(&mut cursor, 4)?;
        let name_len =
            u32::from_le_bytes(plain[name_len_range].try_into().unwrap()) as usize;
        if name_len == 0 || name_len > 512 {
            return Err(BackupError::Corrupt("文件名不合法".into()));
        }
        let name_range = take(&mut cursor, name_len)?;
        let name = String::from_utf8(plain[name_range].to_vec())
            .map_err(|_| BackupError::Corrupt("文件名不是 UTF-8".into()))?;
        if files.iter().any(|(n, _)| n == &name) {
            return Err(BackupError::Corrupt(format!("备份里有重复文件：{name}")));
        }
        let len_range = take(&mut cursor, 8)?;
        let content_len_u64 = u64::from_le_bytes(plain[len_range].try_into().unwrap());
        let content_len = usize::try_from(content_len_u64)
            .map_err(|_| BackupError::Corrupt("内容大小溢出".into()))?;
        total = total
            .checked_add(content_len)
            .ok_or_else(|| BackupError::Corrupt("内容总大小溢出".into()))?;
        if total > BACKUP_MAX_BYTES {
            return Err(BackupError::Corrupt("内容总大小超限".into()));
        }
        let content = take(&mut cursor, content_len)?;
        files.push((
            name,
            plain_start + content.start..plain_start + content.end,
        ));
    }
    // Manifest must match the actual payload exactly.
    if files.len() != manifest_files.len()
        || files
            .iter()
            .zip(manifest_files.iter())
            .any(|((name, range), (mname, msize))| {
                name != mname || (range.end - range.start) as u64 != *msize
            })
    {
        return Err(BackupError::Corrupt("清单与内容不一致".into()));
    }
    Ok(ParsedBackup {
        version,
        plain: bytes,
        files,
        blob_crypto,
    })
}

/// Validate imported migration records (REV-13): they must form a
/// contiguous prefix `1..=max` of this build's migrations, all
/// successful and checksum-identical. An older backup (max < current)
/// is valid and gets upgraded; a gap, a failed record, an unknown
/// version or a checksum mismatch is not a SignBridge backup this
/// build can safely start from. Returns the recorded max version.
fn validate_migration_prefix(
    rows: &[(i64, i64, Vec<u8>)],
    known: &[(i64, String)],
) -> Result<i64, String> {
    if rows.is_empty() {
        return Err("导入数据库迁移记录不完整，拒绝导入".to_string());
    }
    let mut versions: Vec<i64> = rows.iter().map(|(v, _, _)| *v).collect();
    versions.sort_unstable();
    let max = *versions.last().unwrap();
    if versions != (1..=max).collect::<Vec<_>>() {
        return Err(format!(
            "导入数据库迁移记录不连续（{versions:?}），拒绝导入"
        ));
    }
    for (version, success, checksum) in rows {
        if *success != 1 {
            return Err("导入数据库迁移记录不完整，拒绝导入".to_string());
        }
        match known.iter().find(|(v, _)| v == version) {
            Some((_, expected)) if *expected == hex::encode(checksum) => {}
            _ => {
                return Err(format!(
                    "导入数据库迁移记录与本版本不符（migration {version}），拒绝导入"
                ))
            }
        }
    }
    if max > crate::server::db::KNOWN_MIGRATION_MAX {
        return Err(format!(
            "导入数据库是更新版本（migration {max}）的，先升级服务器再导入"
        ));
    }
    Ok(max)
}

/// Validate + upgrade a staged/pending imported DB to the current
/// schema (REV-13): older backups lack newer tables (ops_state,
/// helper_admin_tokens, sign_jobs, ...), so the required-table and
/// token-strip checks that follow only pass after migration.
/// Triggers/views are dropped first so imported objects cannot
/// execute during the upgrade.
async fn upgrade_imported_db(pool: &sqlx::SqlitePool) -> Result<i64, String> {
    let migration_rows: Vec<(i64, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM _sqlx_migrations",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| "导入数据库缺少迁移记录，不是 SignBridge 备份".to_string())?;
    let known = crate::server::db::known_migrations();
    let max = validate_migration_prefix(&migration_rows, &known)?;
    let objects: Vec<(String, String)> = sqlx::query_as(
        "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    for (kind, name) in objects {
        let quoted = format!("\"{}\"", name.replace('"', "\"\""));
        sqlx::query(&format!("DROP {kind} IF EXISTS {quoted}"))
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
    }
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("导入数据库升级到当前版本失败，拒绝导入：{e}"))?;
    Ok(max)
}

async fn import_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    if let Err(resp) = auth::require_admin_login(&headers).await {
        return resp;
    }
    import_backup_authorized(state, headers, multipart, None).await
}

/// 助手导入：先验助手令牌再读上传；管理员密码复核在读完
/// multipart 字段、解密暂存之前做（见 authorized 内）。
async fn helper_import_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    let token_id = match helper::require_helper_admin(&state, &headers).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    import_backup_authorized(state, headers, multipart, Some(token_id)).await
}

async fn import_backup_authorized(
    state: AppState,
    headers: HeaderMap,
    mut multipart: Multipart,
    helper_token_id: Option<String>,
) -> Response {
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("text/html"))
        .unwrap_or(false);
    let fail = |status: StatusCode, code: &str, message: String| -> Response {
        if wants_html {
            // X-P3-1: the HTML 429 carries Retry-After too
            // (the JSON path gets it from auth::api_error).
            let mut resp = (
                status,
                Html(format!(
                    "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\">\
                     <body style=\"font-family:system-ui;max-width:420px;margin:8vh auto\">\
                     <p>{}</p><p><a href=\"/admin/backup\">返回备份页</a></p></body></html>",
                    message.replace('<', "&lt;")
                )),
            )
                .into_response();
            if status == StatusCode::TOO_MANY_REQUESTS {
                let wait = auth::take_rate_limit_retry_after()
                    .unwrap_or(auth::BUSY_RETRY_AFTER_SECS);
                if let Ok(value) = wait.to_string().parse() {
                    resp.headers_mut().insert(header::RETRY_AFTER, value);
                }
            }
            resp
        } else {
            auth::api_error(status, code, message)
        }
    };

    let _backup_permit = match backup_semaphore().try_acquire() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                StatusCode::TOO_MANY_REQUESTS,
                "backup_busy",
                "已有备份导出/导入在进行，稍后再试".into(),
            )
        }
    };
    let bucket = format!("backup-import:{}", auth::client_ip(&headers));
    if !auth::rate_limit_check(&bucket, 10, 600) {
        return fail(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "导入尝试太频繁，稍后再试".into(),
        );
    }

    // Stream the upload to a temp file with a hard cap.
    let dir = data_dir(&state.config);
    let tmp_path = dir.join(format!(".backup-import-{}.tmp", uuid::Uuid::new_v4()));
    let mut password: Option<String> = None;
    let mut admin_password: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut field_count = 0usize;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return fail(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("上传格式不对：{e}"),
                );
            }
        };
        field_count += 1;
        if field_count > 8 {
            let _ = std::fs::remove_file(&tmp_path);
            return fail(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "上传字段太多".into(),
            );
        }
        match field.name().unwrap_or_default() {
            "password" | "adminPassword" => {
                let is_admin = field.name() == Some("adminPassword");
                if (is_admin && admin_password.is_some())
                    || (!is_admin && password.is_some())
                {
                    return fail(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "导出密码字段重复".into(),
                    );
                }
                let mut field = field;
                let mut buf: Vec<u8> = Vec::new();
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if buf.len() + chunk.len() > 1024 {
                                return fail(
                                    StatusCode::BAD_REQUEST,
                                    "bad_request",
                                    "导出密码太长".into(),
                                );
                            }
                            buf.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            return fail(
                                StatusCode::BAD_REQUEST,
                                "bad_request",
                                "导出密码读取失败".into(),
                            )
                        }
                    }
                }
                match String::from_utf8(buf) {
                    Ok(text) => {
                        if is_admin {
                            admin_password = Some(text);
                        } else {
                            password = Some(text);
                        }
                    }
                    Err(_) => {
                        return fail(
                            StatusCode::BAD_REQUEST,
                            "bad_request",
                            "导出密码读取失败".into(),
                        )
                    }
                }
            }
            "file" => {
                if file_bytes.is_some() {
                    let _ = std::fs::remove_file(&tmp_path);
                    return fail(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "备份文件字段重复".into(),
                    );
                }
                let mut field = field;
                let mut written: usize = 0;
                if create_private_empty(&tmp_path).is_err() {
                    return fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        "暂存上传失败".into(),
                    );
                }
                let mut file = match tokio::fs::OpenOptions::new()
                    .write(true)
                    .open(&tmp_path)
                    .await
                {
                    Ok(f) => f,
                    Err(e) => {
                        return fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            format!("暂存上传失败：{e}"),
                        )
                    }
                };
                use tokio::io::AsyncWriteExt;
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            written += chunk.len();
                            if written > BACKUP_MAX_BYTES + 1024 * 1024 {
                                drop(file);
                                let _ = std::fs::remove_file(&tmp_path);
                                return fail(
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "payload_too_large",
                                    "备份文件过大".into(),
                                );
                            }
                            if file.write_all(&chunk).await.is_err() {
                                drop(file);
                                let _ = std::fs::remove_file(&tmp_path);
                                return fail(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "internal",
                                    "暂存上传失败（磁盘空间？）".into(),
                                );
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            drop(file);
                            let _ = std::fs::remove_file(&tmp_path);
                            return fail(
                                StatusCode::BAD_REQUEST,
                                "bad_request",
                                format!("上传读取失败：{e}"),
                            );
                        }
                    }
                }
                drop(file);
                file_bytes = std::fs::read(&tmp_path).ok();
                let _ = std::fs::remove_file(&tmp_path);
            }
            _ => {
                // Unknown fields: drain in chunks with a hard cap,
                // never whole-field into memory.
                let mut field = field;
                let mut drained: usize = 0;
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            drained += chunk.len();
                            if drained > 64 * 1024 {
                                let _ = std::fs::remove_file(&tmp_path);
                                return fail(
                                    StatusCode::BAD_REQUEST,
                                    "bad_request",
                                    "上传包含过大的未知字段".into(),
                                );
                            }
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
            }
        }
    }
    let (Some(password), Some(bytes)) = (password, file_bytes) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "缺少备份文件或导出密码".into(),
        );
    };
    // 助手通道：解密/暂存前先做管理员密码复核，复核不过
    // 不碰备份内容、不暂存任何东西。
    if let Some(token_id) = &helper_token_id {
        if let Err(resp) =
            require_backup_recheck(token_id, &headers, admin_password.as_deref()).await
        {
            return resp;
        }
    }

    // Reserve the password attempt before the KDF runs so
    // concurrent guesses cannot all pass the check first.
    if !auth::rate_limit_reserve(&bucket, 10, 600) {
        return fail(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "导入尝试太频繁，稍后再试".into(),
        );
    }
    let parsed = match auth::kdf_blocking(move || parse_backup(bytes, &password)).await {
        Ok(Ok(p)) => p,
        Ok(Err(BackupError::WrongPassword)) => {
            return fail(
                StatusCode::UNAUTHORIZED,
                "wrong_export_password",
                BackupError::WrongPassword.user_message(),
            );
        }
        Ok(Err(e)) => {
            return fail(StatusCode::BAD_REQUEST, "backup_invalid", e.user_message())
        }
        Err(e) => {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal", e)
        }
    };
    auth::rate_limit_clear(&bucket);

    // Whitelist paths only; exactly one database file.
    let expected_db = db_file_name(&state.config);
    let mut db_range: Option<std::ops::Range<usize>> = None;
    let mut ipa_range: Option<std::ops::Range<usize>> = None;
    for (name, range) in &parsed.files {
        if name == &expected_db || name.ends_with(".db") && !name.contains('/') {
            if db_range.is_some() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "backup_invalid",
                    "备份里有多个数据库文件".into(),
                );
            }
            db_range = Some(range.clone());
        } else if name == "ipas/sidebridge.ipa" || name == "sidebridge.ipa" {
            if ipa_range.is_some() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "backup_invalid",
                    "备份里有多个 SideBridge 包".into(),
                );
            }
            ipa_range = Some(range.clone());
        } else {
            return fail(
                StatusCode::BAD_REQUEST,
                "backup_invalid",
                format!("备份包含不允许的文件：{name}"),
            );
        }
    }
    let Some(db_range) = db_range else {
        return fail(
            StatusCode::BAD_REQUEST,
            "backup_invalid",
            "备份里没有数据库文件".into(),
        );
    };

    // Stage + validate the imported DB before it can replace live data.
    let staged = dir.join(format!(".backup-staged-{}.db", uuid::Uuid::new_v4()));
    if write_private_file(&staged, parsed.file_bytes(&db_range)).is_err() {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "暂存导入数据库失败（磁盘空间？）".into(),
        );
    }
    let stage_result = async {
        let pool = open_snapshot_pool(&staged).await?;
        let integrity_rows: Vec<String> =
            sqlx::query_scalar("PRAGMA integrity_check")
                .fetch_all(&pool)
                .await
                .map_err(|e| e.to_string())?;
        if integrity_rows.len() != 1 || integrity_rows[0] != "ok" {
            return Err(format!(
                "导入数据库完整性校验失败：{}",
                integrity_rows.join("; ")
            ));
        }
        // Older-schema backups (REV-13): validate the migration
        // prefix and upgrade to the current schema first; only
        // then do the required-table checks below mean anything
        // (pre-006 backups have no ops_state, pre-005 no
        // helper_admin_tokens, pre-003 no device_pairings...).
        upgrade_imported_db(&pool).await?;
        const REQUIRED: &[(&str, &[&str])] = &[
            ("devices", &["id", "udid", "pairing_blob"]),
            ("apple_accounts", &["id", "apple_id", "session_blob"]),
            ("apps", &["id", "device_id", "bundle_id"]),
            ("jobs", &["id", "app_id", "status"]),
            ("device_pairings", &["udid", "pairing_type", "pairing_blob"]),
            ("device_tokens", &["udid", "token_hash"]),
            ("onboard_sessions", &["id", "token_hash", "code_hash"]),
            ("sideload_storage", &["key", "value"]),
            ("ops_state", &["key", "value"]),
        ];
        for (table, columns) in REQUIRED {
            let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
                .fetch_all(&pool)
                .await
                .map_err(|e| e.to_string())?;
            if rows.is_empty() {
                return Err(format!("导入数据库缺少 {table} 表，不是 SignBridge 备份"));
            }
            let present: Vec<String> =
                rows.iter().map(|r| r.get::<String, _>("name")).collect();
            for col in *columns {
                if !present.iter().any(|c| c == col) {
                    return Err(format!(
                        "导入数据库 {table} 表缺少 {col} 列，不是 SignBridge 备份"
                    ));
                }
            }
        }
        let fk_violations = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .map_err(|e| e.to_string())?;
        if !fk_violations.is_empty() {
            return Err(format!(
                "导入数据库外键校验失败（{} 处），拒绝导入",
                fk_violations.len()
            ));
        }
        // Defense in depth: strip tokens again, re-encrypt blobs to
        // this server's secret (v2), fail closed on any error.
        strip_tokens(&pool).await?;
        if let Some(blob_crypto) = &parsed.blob_crypto {
            reencrypt_blobs(&pool, blob_crypto, &state.crypto).await?;
        }
        sqlx::query("VACUUM")
            .execute(&pool)
            .await
            .map_err(|e| format!("清理令牌残留页失败，拒绝导入：{e}"))?;
        pool.close().await;
        Ok::<_, String>(())
    }
    .await;
    if let Err(msg) = stage_result {
        let _ = std::fs::remove_file(&staged);
        return fail(StatusCode::BAD_REQUEST, "backup_invalid", msg);
    }

    // Park as pending; applied on next start before the pool opens,
    // after backing up the current data (apply_pending_import).
    // Order matters: IPA first (or remove a stale pending IPA so a
    // backup without one cannot mix with an older staged package),
    // then DB, then the marker file as the commit point. Any write
    // failure cleans up and reports failure — never success.
    // A previously staged pending import must survive a failed
    // re-stage: prepare every new file under a temp name first,
    // park the old pending set aside, and only then swap. Any
    // failure restores the old set instead of deleting it.
    let stage_pending = || -> std::io::Result<()> {
        let tmp_ipa = dir.join(format!(".backup-staged-{}.ipa", uuid::Uuid::new_v4()));
        let tmp_marker =
            dir.join(format!(".backup-staged-{}.json", uuid::Uuid::new_v4()));
        let prepare = || -> std::io::Result<()> {
            if let Some(range) = &ipa_range {
                write_private_file(&tmp_ipa, parsed.file_bytes(range))?;
            }
            // Hash the staged files into the marker so startup can
            // prove they are byte-identical to what was validated
            // here; anything swapped in between is rejected.
            let marker_json = serde_json::json!({
                "version": parsed.version,
                "stage": "staged",
                "hasIpa": ipa_range.is_some(),
                "stagedAt": auth::now(),
                "dbSha256": file_sha256_hex(&staged)?,
                "ipaSha256": if ipa_range.is_some() {
                    Some(file_sha256_hex(&tmp_ipa)?)
                } else {
                    None
                },
            })
            .to_string();
            write_private_file(&tmp_marker, marker_json.as_bytes())
        };
        if let Err(e) = prepare() {
            let _ = std::fs::remove_file(&tmp_ipa);
            let _ = std::fs::remove_file(&tmp_marker);
            return Err(e);
        }
        let park_id = uuid::Uuid::new_v4().to_string();
        let result = install_pending_set(
            &dir,
            &staged,
            ipa_range.is_some().then_some(tmp_ipa.as_path()),
            &tmp_marker,
            &park_id,
        );
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp_ipa);
            let _ = std::fs::remove_file(&tmp_marker);
        }
        result
    };
    if let Err(e) = stage_pending() {
        // Only the new staged DB is ours to clean; the previous
        // pending import was restored by stage_pending itself.
        let _ = std::fs::remove_file(&staged);
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("暂存导入失败：{e}"),
        );
    }
    tracing::info!("Backup import staged (format v{}); restart to apply", parsed.version);
    let note = if parsed.version == 1 {
        "旧版备份已暂存：重启容器后生效。注意旧版备份的登录态/配对须与导出时同一把 JAS_SECRET_KEY 才能解密；导入前会自动备份当前数据。"
    } else {
        "备份已暂存：重启容器后生效，导入前会自动备份当前数据。令牌未随备份迁移，重启后请重新生成设备令牌。"
    };
    if wants_html {
        Html(format!(
            "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\">\
             <body style=\"font-family:system-ui;max-width:420px;margin:8vh auto\">\
             <p>{note}</p><p><a href=\"/settings\">回设置</a></p></body></html>"
        ))
        .into_response()
    } else {
        Json(serde_json::json!({
            "ok": true,
            "staged": true,
            "restartRequired": true,
            "message": note,
        }))
        .into_response()
    }
}

/// Swap a prepared pending set into place: park the old set
/// (marker first, so it is never applied mid-swap), install the
/// new files (marker last as commit point), drop the parked set.
/// On any failure only files this call actually installed are
/// removed and only files it actually parked are restored: a
/// park failure part-way must not delete the not-yet-parked old
/// pending files, and an install failure must not delete old
/// files that were never parked.
fn install_pending_set(
    dir: &Path,
    staged_db: &Path,
    tmp_ipa: Option<&Path>,
    tmp_marker: &Path,
    park_id: &str,
) -> std::io::Result<()> {
    let pending_db = dir.join("import-pending.db");
    let pending_ipa = dir.join("import-pending-sidebridge.ipa");
    let marker = dir.join("import-pending.json");
    let old_marker = dir.join(format!(".backup-staged-old-{park_id}.json"));
    let old_db = dir.join(format!(".backup-staged-old-{park_id}.db"));
    let old_ipa = dir.join(format!(".backup-staged-old-{park_id}.ipa"));
    let mut parked: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut installed: Vec<PathBuf> = Vec::new();
    let swap = |parked: &mut Vec<(PathBuf, PathBuf)>,
                installed: &mut Vec<PathBuf>|
     -> std::io::Result<()> {
        for (live, old) in [
            (&marker, &old_marker),
            (&pending_db, &old_db),
            (&pending_ipa, &old_ipa),
        ] {
            if live.exists() {
                std::fs::rename(live, old)?;
                parked.push((live.clone(), old.clone()));
            }
        }
        // A backup without an IPA leaves no pending IPA, so it
        // cannot mix with the older staged package.
        if let Some(tmp_ipa) = tmp_ipa {
            std::fs::rename(tmp_ipa, &pending_ipa)?;
            installed.push(pending_ipa.clone());
        }
        std::fs::rename(staged_db, &pending_db)?;
        installed.push(pending_db.clone());
        std::fs::rename(tmp_marker, &marker)?;
        installed.push(marker.clone());
        Ok(())
    };
    match swap(&mut parked, &mut installed) {
        Ok(()) => {
            for (_, old) in &parked {
                let _ = std::fs::remove_file(old);
            }
            Ok(())
        }
        Err(e) => {
            for live in &installed {
                let _ = std::fs::remove_file(live);
            }
            // Restore in reverse park order: marker last, as the
            // commit point, mirroring the install order.
            for (live, old) in parked.iter().rev() {
                let _ = std::fs::rename(old, live);
            }
            Err(e)
        }
    }
}

/// Hashes a valid pending marker must carry. A marker without
/// them (old build, hand-written, tampered) is rejected outright
/// instead of applying the staged files unverified: the staging
/// path always writes both hashes (ipaSha256 null only when the
/// backup has no IPA).
fn marker_hashes(marker: &serde_json::Value, has_ipa: bool) -> Option<(String, Option<String>)> {
    let hash = |key: &str| {
        marker
            .get(key)
            .and_then(|h| h.as_str())
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|h| h.to_string())
    };
    let db = hash("dbSha256")?;
    let ipa = if has_ipa {
        Some(hash("ipaSha256")?)
    } else {
        None
    };
    Some((db, ipa))
}

/// SB-SRV-12 residual: verify_pending_db upgrades an older
/// pending DB in place, changing its bytes after the marker hash
/// was checked. Rewrite the marker with the post-upgrade hash
/// (tmp + rename + dir sync, other fields preserved) before the
/// swap, so a crash after the upgrade — or after the DB rename,
/// where startup proves "applied" by hashing the live DB against
/// the marker — is not misrecorded as a hash-mismatch failure.
/// Returns the updated marker value for the stage-marker write.
fn rewrite_marker_db_hash(
    marker: &Path,
    marker_json: &serde_json::Value,
    new_db_hash: &str,
) -> std::io::Result<serde_json::Value> {
    let mut value = marker_json.clone();
    value["dbSha256"] = serde_json::json!(new_db_hash);
    let tmp = marker.with_extension(format!("json.tmp-{}", uuid::Uuid::new_v4()));
    let result = write_private_file(&tmp, value.to_string().as_bytes())
        .and_then(|()| std::fs::rename(&tmp, marker));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    crate::server::admin::sync_parent_dir(marker);
    Ok(value)
}

fn file_sha256_hex(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Re-validate a staged pending DB at startup: the import handler
/// validated it before staging, but the file sat on disk across a
/// restart, so integrity, migration identity and the token strip
/// are all re-checked before it may replace live data.
async fn verify_pending_db(path: &Path) -> Result<(), String> {
    let pool = open_snapshot_pool(path).await?;
    let result = async {
        let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&pool)
            .await
            .map_err(|e| e.to_string())?;
        if integrity.len() != 1 || integrity[0] != "ok" {
            return Err(format!("integrity_check: {}", integrity.join("; ")));
        }
        // Older pending imports upgrade first (REV-13), then the
        // table/token checks run against the current schema.
        upgrade_imported_db(&pool).await?;
        for table in [
            "devices",
            "apple_accounts",
            "device_pairings",
            "device_tokens",
            "onboard_sessions",
            "sideload_storage",
        ] {
            let present: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
            )
            .bind(table)
            .fetch_one(&pool)
            .await
            .map_err(|e| e.to_string())?;
            if present == 0 {
                return Err(format!("missing table {table}"));
            }
        }
        // Tokens never migrate: a pending DB carrying any was not
        // produced by the validated staging path.
        for (label, stmt) in [
            ("device_tokens", "SELECT COUNT(*) FROM device_tokens"),
            (
                "helper_admin_tokens",
                "SELECT COUNT(*) FROM helper_admin_tokens",
            ),
            ("onboard_sessions", "SELECT COUNT(*) FROM onboard_sessions"),
            (
                "xcode tokens",
                "SELECT COUNT(*) FROM sideload_storage WHERE key LIKE '%xcode_auth_token%'",
            ),
        ] {
            let count: i64 = sqlx::query_scalar(stmt)
                .fetch_one(&pool)
                .await
                .map_err(|e| e.to_string())?;
            if count != 0 {
                return Err(format!("{label} present in pending import"));
            }
        }
        Ok::<_, String>(())
    }
    .await;
    pool.close().await;
    result
}

/// Apply a staged import at startup, before the DB pool opens:
/// back up current data into pre-import-<ts>/, then swap. The
/// marker file (import-pending.json) is the commit point written
/// last by the import handler; a pending DB without a marker is a
/// legacy staged import and is still applied. On any failure the
/// previous data is restored from the pre-import backup, the
/// pending files are renamed aside, and the outcome is recorded in
/// import-result.json.
pub async fn apply_pending_import(config: &Config) {
    let dir = data_dir(config);
    let pending_db = dir.join("import-pending.db");
    let pending_ipa = dir.join("import-pending-sidebridge.ipa");
    let marker = dir.join("import-pending.json");
    let record = |status: &str, detail: &str| {
        let body = serde_json::json!({
            "status": status,
            "detail": detail,
            "at": auth::now(),
        })
        .to_string();
        let _ = write_private_file(&dir.join("import-result.json"), body.as_bytes());
    };
    if !pending_db.exists() {
        if marker.exists() {
            // SB-SRV-12: crash after the DB rename but before the
            // marker cleanup leaves marker-without-pending with
            // the import actually applied. Prove it by hashing
            // the live DB against the marker instead of recording
            // a false failure (mixed state is then detectable).
            let marker_json = std::fs::read_to_string(&marker)
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
            let has_ipa = marker_json
                .as_ref()
                .and_then(|v| v.get("hasIpa").and_then(|h| h.as_bool()))
                .unwrap_or(false);
            let applied = marker_json
                .as_ref()
                .and_then(|v| marker_hashes(v, has_ipa))
                .map(|(expected_db, _)| {
                    file_sha256_hex(&PathBuf::from(&config.storage.database_path))
                        .map(|actual| actual == expected_db)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            let _ = std::fs::remove_file(&marker);
            let _ = std::fs::remove_file(&pending_ipa);
            crate::server::admin::sync_parent_dir(&marker);
            if applied {
                tracing::info!("Backup import had applied before crash; recording applied");
                record("applied", "recovered after crash post-swap");
            } else {
                tracing::error!("Backup import marker without pending DB; discarding");
                record("failed", "marker without pending db");
            }
        }
        return;
    }
    let ts = auth::now();
    // The marker is the commit point: without a valid one the
    // staged files are an interrupted upload, never applied.
    let mut marker_json = std::fs::read_to_string(&marker)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    let has_ipa = marker_json
        .as_ref()
        .and_then(|v| v.get("hasIpa").and_then(|h| h.as_bool()));
    let Some(has_ipa) = has_ipa else {
        tracing::error!("Backup import pending without valid marker; discarding");
        let _ = std::fs::rename(
            &pending_db,
            dir.join(format!("import-failed-{ts}.db")),
        );
        let _ = std::fs::remove_file(&pending_ipa);
        let _ = std::fs::remove_file(&marker);
        record("failed", "pending import without valid marker");
        prune_import_artifacts(&dir);
        return;
    };
    // Re-verify before anything live is touched: staged-file
    // hashes from the marker plus a full DB re-validation. A
    // marker without hashes (old/hand-written) is rejected, not
    // applied unverified. A pending import that fails is
    // discarded, never applied on the earlier check alone.
    let hashes = marker_json
        .as_ref()
        .and_then(|v| marker_hashes(v, has_ipa));
    let verify = async {
        let Some((expected_db, expected_ipa)) = hashes else {
            return Err("pending marker missing staged-file hashes".to_string());
        };
        let actual = file_sha256_hex(&pending_db).map_err(|e| e.to_string())?;
        if actual != expected_db {
            return Err("pending DB hash mismatch".to_string());
        }
        if let Some(expected) = expected_ipa {
            let actual = file_sha256_hex(&pending_ipa).map_err(|e| e.to_string())?;
            if actual != expected {
                return Err("pending IPA hash mismatch".to_string());
            }
        }
        verify_pending_db(&pending_db).await
    }
    .await;
    // SB-SRV-12 residual: verification may have upgraded the
    // pending DB in place; refresh the marker hash to the
    // post-upgrade bytes before touching anything live. Failure
    // here discards the pending import (live data untouched)
    // rather than swapping under a stale marker.
    let verify = verify.and_then(|()| {
        let actual = file_sha256_hex(&pending_db).map_err(|e| e.to_string())?;
        let current = marker_json
            .as_ref()
            .and_then(|v| marker_hashes(v, has_ipa))
            .map(|(db, _)| db);
        if current.as_deref() == Some(actual.as_str()) {
            return Ok(());
        }
        let value = marker_json
            .as_ref()
            .ok_or_else(|| "pending marker vanished".to_string())?;
        marker_json = Some(
            rewrite_marker_db_hash(&marker, value, &actual)
                .map_err(|e| format!("marker hash update after upgrade: {e}"))?,
        );
        Ok(())
    });
    if let Err(e) = verify {
        tracing::error!("Backup import pending re-verification failed: {e}; discarding");
        let _ = std::fs::rename(
            &pending_db,
            dir.join(format!("import-failed-{ts}.db")),
        );
        let _ = std::fs::remove_file(&pending_ipa);
        let _ = std::fs::remove_file(&marker);
        record("failed", &format!("re-verify: {e}"));
        prune_import_artifacts(&dir);
        return;
    }
    let db_path = PathBuf::from(&config.storage.database_path);
    let ipa_path = std::env::var("JAS_SIDEBRIDGE_IPA")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(&config.storage.ipa_dir).join("sidebridge.ipa")
        });
    let backup_dir = dir.join(format!("pre-import-{ts}"));
    let staged_ipa = ipa_path.with_extension(format!("ipa.import-{ts}"));
    // Phase 1: back up current data + stage the IPA. Nothing live
    // is touched here, so a failure (e.g. disk full while copying
    // the backup) must NOT roll back: the old rollback deleted
    // live files whose backup copy never landed.
    let prepare = || -> std::io::Result<()> {
        std::fs::create_dir_all(&backup_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &backup_dir,
                std::fs::Permissions::from_mode(0o700),
            );
        }
        let copy_private = |src: &Path, dst: &Path| -> std::io::Result<()> {
            std::fs::copy(src, dst)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    dst,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
            Ok(())
        };
        for suffix in ["", "-wal", "-shm"] {
            let src = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
            if src.exists() {
                copy_private(
                    &src,
                    &backup_dir.join(format!("{}{suffix}", db_file_name(config))),
                )?;
            }
        }
        if ipa_path.exists() {
            copy_private(&ipa_path, &backup_dir.join("sidebridge.ipa"))?;
        }
        // Stage the IPA next to its target first (same filesystem,
        // size-verified) so the post-DB-swap rename cannot fail
        // cross-device and strand a half-applied import.
        if has_ipa {
            if !pending_ipa.exists() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "pending IPA missing",
                ));
            }
            if let Some(parent) = ipa_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let expected = std::fs::metadata(&pending_ipa)?.len();
            std::fs::copy(&pending_ipa, &staged_ipa)?;
            if std::fs::metadata(&staged_ipa)?.len() != expected {
                let _ = std::fs::remove_file(&staged_ipa);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "staged IPA size mismatch",
                ));
            }
        }
        Ok(())
    };
    if let Err(e) = prepare() {
        tracing::error!(
            "Backup import prepare failed: {e}; live data untouched, discarding staged import"
        );
        let _ = std::fs::remove_file(&staged_ipa);
        let _ = std::fs::rename(
            &pending_db,
            dir.join(format!("import-failed-{ts}.db")),
        );
        let _ = std::fs::remove_file(&pending_ipa);
        let _ = std::fs::remove_file(&marker);
        record("failed", &format!("prepare: {e}"));
        prune_import_artifacts(&dir);
        return;
    }
    // Phase 2: swap. Only failures from here roll back, and the
    // backup is known complete.
    let apply = || -> std::io::Result<()> {
        // Move the old WAL/SHM aside BEFORE the DB swap: deleting
        // them after the rename leaves a crash window where the
        // old WAL (with revoked tokens) replays onto the imported
        // DB and resurrects them. The prepare phase already copied
        // them into backup_dir; these renames are the live removal.
        for suffix in ["-wal", "-shm"] {
            let live = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
            if live.exists() {
                std::fs::rename(
                    &live,
                    backup_dir.join(format!("{}{suffix}.pre-swap", db_file_name(config))),
                )?;
            }
            // A sidecar next to the pending DB is never part of a
            // validated import; drop it so it cannot replay either.
            let _ = std::fs::remove_file(PathBuf::from(format!(
                "{}{suffix}",
                pending_db.to_string_lossy()
            )));
        }
        std::fs::rename(&pending_db, &db_path)?;
        crate::server::admin::sync_parent_dir(&db_path);
        // SB-SRV-12 stage marker: from here a crash leaves
        // marker-without-pending; the stage + hashes let startup
        // prove the swap landed instead of guessing.
        if let Some(mut value) = marker_json.clone() {
            value["stage"] = serde_json::json!("applied_pending_confirm");
            let _ = write_private_file(&marker, value.to_string().as_bytes());
            crate::server::admin::sync_parent_dir(&marker);
        }
        if has_ipa {
            std::fs::rename(&staged_ipa, &ipa_path)?;
            crate::server::admin::sync_parent_dir(&ipa_path);
        }
        let _ = std::fs::remove_file(&pending_ipa);
        Ok(())
    };
    match apply() {
        Ok(()) => {
            let _ = std::fs::remove_file(&marker);
            let _ = std::fs::remove_file(&staged_ipa);
            record("applied", &format!("previous data in {backup_dir:?}"));
            tracing::info!(
                "Backup import applied; previous data backed up to {backup_dir:?}"
            );
        }
        Err(e) => {
            tracing::error!("Backup import apply failed: {e}; restoring previous data");
            for suffix in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(PathBuf::from(format!(
                    "{}{suffix}",
                    db_path.to_string_lossy()
                )));
            }
            for suffix in ["", "-wal", "-shm"] {
                // SB-SRV-12: WAL/SHM moved aside at swap time
                // (.pre-swap) are the exact live sidecars; prefer
                // them over the prepare-phase copies.
                let pre_swap = backup_dir
                    .join(format!("{}{suffix}.pre-swap", db_file_name(config)));
                let saved = if !suffix.is_empty() && pre_swap.exists() {
                    pre_swap
                } else {
                    backup_dir.join(format!("{}{suffix}", db_file_name(config)))
                };
                let target =
                    PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
                if saved.exists() {
                    let _ = std::fs::copy(&saved, &target);
                } else {
                    let _ = std::fs::remove_file(&target);
                }
            }
            let saved_ipa = backup_dir.join("sidebridge.ipa");
            if saved_ipa.exists() {
                if let Some(parent) = ipa_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                let _ = std::fs::copy(&saved_ipa, &ipa_path);
            } else {
                let _ = std::fs::remove_file(&ipa_path);
            }
            let _ = std::fs::remove_file(&staged_ipa);
            let _ = std::fs::rename(
                &pending_db,
                dir.join(format!("import-failed-{ts}.db")),
            );
            let _ = std::fs::remove_file(&pending_ipa);
            let _ = std::fs::remove_file(&marker);
            record("failed", &e.to_string());
        }
    }
    prune_import_artifacts(&dir);
}

/// Keep only the newest 3 pre-import backups and failed DBs.
fn prune_import_artifacts(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut failed: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("pre-import-") {
            dirs.push(entry.path());
        } else if name.starts_with("import-failed-") && name.ends_with(".db") {
            failed.push(entry.path());
        }
    }
    // Names embed unix timestamps; lexical order is chronological
    // for same-width values, mtime breaks ties safely.
    let by_age = |a: &PathBuf, b: &PathBuf| {
        let ma = std::fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = std::fs::metadata(b).and_then(|m| m.modified()).ok();
        ma.cmp(&mb).then_with(|| a.cmp(b))
    };
    dirs.sort_by(by_age);
    failed.sort_by(by_age);
    for old in dirs.iter().take(dirs.len().saturating_sub(3)) {
        let _ = std::fs::remove_dir_all(old);
    }
    for old in failed.iter().take(failed.len().saturating_sub(3)) {
        let _ = std::fs::remove_file(old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sb-backup-test-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn helper_backup_export_requires_helper_token() {
        // 助手备份通道无令牌必须 401，绝不导出任何数据
        // （handler 自验令牌，不靠门禁）。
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
        let resp = Box::pin(helper_export_backup(
            State(state),
            HeaderMap::new(),
            axum::body::Bytes::from(
                r#"{"password":"export-password-123","adminPassword":"x"}"#,
            ),
        ))
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn install_pending_park_failure_keeps_unparked_old_files() {
        let dir = temp_dir("park");
        std::fs::write(dir.join("import-pending.json"), "old-marker").unwrap();
        std::fs::write(dir.join("import-pending.db"), "old-db").unwrap();
        std::fs::write(dir.join("import-pending-sidebridge.ipa"), "old-ipa").unwrap();
        let staged = dir.join("staged.db");
        let tmp_marker = dir.join("tmp.json");
        std::fs::write(&staged, "new-db").unwrap();
        std::fs::write(&tmp_marker, "new-marker").unwrap();
        // Block parking the DB: the park target is a non-empty
        // directory, so rename(file -> it) fails after the marker
        // was already parked.
        let blocked = dir.join(".backup-staged-old-test.db");
        std::fs::create_dir_all(&blocked).unwrap();
        std::fs::write(blocked.join("x"), "x").unwrap();
        let result = install_pending_set(&dir, &staged, None, &tmp_marker, "test");
        assert!(result.is_err());
        // Parked marker restored; unparked old DB/IPA untouched
        // (the old rollback deleted all three).
        assert_eq!(
            std::fs::read_to_string(dir.join("import-pending.json")).unwrap(),
            "old-marker"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("import-pending.db")).unwrap(),
            "old-db"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("import-pending-sidebridge.ipa")).unwrap(),
            "old-ipa"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_pending_install_failure_restores_old_set() {
        let dir = temp_dir("install");
        std::fs::write(dir.join("import-pending.json"), "old-marker").unwrap();
        std::fs::write(dir.join("import-pending.db"), "old-db").unwrap();
        std::fs::write(dir.join("import-pending-sidebridge.ipa"), "old-ipa").unwrap();
        let tmp_ipa = dir.join("tmp.ipa");
        let tmp_marker = dir.join("tmp.json");
        std::fs::write(&tmp_ipa, "new-ipa").unwrap();
        std::fs::write(&tmp_marker, "new-marker").unwrap();
        // Missing staged DB: IPA installs, then the DB rename
        // fails; rollback removes only the installed IPA and
        // restores the whole old set.
        let missing = dir.join("missing.db");
        let result = install_pending_set(
            &dir,
            &missing,
            Some(&tmp_ipa),
            &tmp_marker,
            "test2",
        );
        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("import-pending.json")).unwrap(),
            "old-marker"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("import-pending.db")).unwrap(),
            "old-db"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("import-pending-sidebridge.ipa")).unwrap(),
            "old-ipa"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn marker_without_hashes_rejected() {
        let db_hash = "a".repeat(64);
        let ipa_hash = "b".repeat(64);
        // Old marker: hasIpa but no hashes at all.
        assert!(marker_hashes(&serde_json::json!({"hasIpa": false}), false).is_none());
        assert!(marker_hashes(
            &serde_json::json!({"hasIpa": true, "dbSha256": db_hash}),
            true
        )
        .is_none());
        // Malformed hash rejected too.
        assert!(marker_hashes(
            &serde_json::json!({"hasIpa": false, "dbSha256": "xyz"}),
            false
        )
        .is_none());
        assert_eq!(
            marker_hashes(
                &serde_json::json!({"hasIpa": true, "dbSha256": db_hash, "ipaSha256": ipa_hash}),
                true
            ),
            Some((db_hash, Some(ipa_hash)))
        );
    }

    #[test]
    fn marker_hash_rewrite_after_upgrade_matches_new_db_bytes() {
        // SB-SRV-12 residual: pending DB upgraded in place ->
        // marker must carry the new hash, other fields preserved,
        // and marker_hashes must read back the new value (the
        // crash-recovery "applied" proof hashes live DB vs it).
        let dir = temp_dir("marker-rewrite");
        let pending_db = dir.join("import-pending.db");
        let marker = dir.join("import-pending.json");
        std::fs::write(&pending_db, b"upgraded-db-bytes").unwrap();
        let old_hash = "a".repeat(64);
        let ipa_hash = "b".repeat(64);
        let value = serde_json::json!({
            "hasIpa": true,
            "dbSha256": old_hash,
            "ipaSha256": ipa_hash,
        });
        std::fs::write(&marker, value.to_string()).unwrap();
        let new_hash = file_sha256_hex(&pending_db).unwrap();
        assert_ne!(new_hash, old_hash);
        let updated = rewrite_marker_db_hash(&marker, &value, &new_hash).unwrap();
        assert_eq!(
            marker_hashes(&updated, true),
            Some((new_hash.clone(), Some(ipa_hash.clone())))
        );
        // On-disk marker is the updated one, hasIpa preserved.
        let on_disk: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&marker).unwrap()).unwrap();
        assert_eq!(on_disk["hasIpa"], serde_json::json!(true));
        assert_eq!(
            marker_hashes(&on_disk, true),
            Some((new_hash, Some(ipa_hash)))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_password_min_length() {
        assert!(validate_export_password("short").is_err());
        assert!(validate_export_password("long-enough-password").is_ok());
    }

    #[test]
    fn derive_keys_stable_and_separated() {
        let a = derive_keys_v2("password-12345", &[1u8; 16], 100_000);
        let b = derive_keys_v2("password-12345", &[1u8; 16], 100_000);
        let sealed = a.container.encrypt(b"hello");
        assert_eq!(b.container.decrypt(&sealed).unwrap(), b"hello");
        // Container key must not decrypt blob-key ciphertext.
        let blob_sealed = a.blob.encrypt(b"hello");
        assert!(a.container.decrypt(&blob_sealed).is_err());
        let c = derive_keys_v2("password-12345", &[2u8; 16], 100_000);
        assert!(c.container.decrypt(&sealed).is_err());
    }

    #[test]
    fn parse_rejects_garbage_and_wrong_password() {
        assert!(parse_backup(b"not a backup".to_vec(), "password-12345").is_err());
        // Well-formed header, wrong password -> WrongPassword.
        let keys = derive_keys_v2("right-password-1", &[7u8; 16], 100_000);
        let manifest = serde_json::json!({"version":2,"files":[]}).to_string();
        let mut plain = Vec::new();
        plain.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
        plain.extend_from_slice(manifest.as_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(b"SBBK2");
        out.extend_from_slice(&[7u8; 16]);
        out.extend_from_slice(&100_000u32.to_le_bytes());
        out.extend_from_slice(&keys.container.encrypt(&plain));
        assert!(matches!(
            parse_backup(out.clone(), "wrong-password-1"),
            Err(BackupError::WrongPassword)
        ));
        let parsed = parse_backup(out, "right-password-1").unwrap();
        assert_eq!(parsed.version, 2);
        assert!(parsed.files.is_empty());
    }

    #[test]
    fn parse_rejects_duplicate_files_and_version_mismatch() {
        let keys = derive_keys_v2("right-password-1", &[7u8; 16], 100_000);
        let build = |manifest_version: u32| -> Vec<u8> {
            let manifest = serde_json::json!({
                "version": manifest_version,
                "files": [
                    {"path": "ipas/sidebridge.ipa", "size": 3},
                    {"path": "ipas/sidebridge.ipa", "size": 3},
                ],
            })
            .to_string();
            let mut plain = Vec::new();
            plain.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
            plain.extend_from_slice(manifest.as_bytes());
            for _ in 0..2 {
                let name = "ipas/sidebridge.ipa";
                plain.extend_from_slice(&(name.len() as u32).to_le_bytes());
                plain.extend_from_slice(name.as_bytes());
                plain.extend_from_slice(&3u64.to_le_bytes());
                plain.extend_from_slice(b"ipa");
            }
            let mut out = Vec::new();
            out.extend_from_slice(b"SBBK2");
            out.extend_from_slice(&[7u8; 16]);
            out.extend_from_slice(&100_000u32.to_le_bytes());
            out.extend_from_slice(&keys.container.encrypt(&plain));
            out
        };
        // Duplicate IPA entries rejected.
        assert!(parse_backup(build(2), "right-password-1").is_err());
        // Manifest v1 inside an SBBK2 container rejected.
        assert!(parse_backup(build(1), "right-password-1").is_err());
    }
}

#[cfg(test)]
mod rev13_tests {
    use super::*;

    #[test]
    fn migration_prefix_validation() {
        let known = crate::server::db::known_migrations();
        let row = |v: i64| {
            let checksum = known.iter().find(|(kv, _)| *kv == v).unwrap().1.clone();
            (v, 1i64, hex::decode(checksum).unwrap())
        };
        // Older contiguous prefix is valid.
        assert_eq!(
            validate_migration_prefix(&[row(1), row(2), row(3)], &known).unwrap(),
            3
        );
        // Gap rejected.
        assert!(validate_migration_prefix(&[row(1), row(3)], &known).is_err());
        // Failed record rejected.
        let mut failed = row(1);
        failed.1 = 0;
        assert!(validate_migration_prefix(&[failed], &known).is_err());
        // Checksum mismatch rejected.
        let mut bad = row(1);
        bad.2 = vec![0u8; 32];
        assert!(validate_migration_prefix(&[bad], &known).is_err());
        // Empty rejected.
        assert!(validate_migration_prefix(&[], &known).is_err());
    }

    #[tokio::test]
    async fn old_schema_backup_upgrades_to_current() {
        // Build a migration-001-only DB (no ops_state, no
        // helper_admin_tokens, no device_pairings) with its
        // migration record, then upgrade it as import does.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../../migrations/001_initial.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE _sqlx_migrations (\
             version BIGINT PRIMARY KEY, description TEXT NOT NULL, \
             installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, \
             success BOOLEAN NOT NULL, checksum BLOB NOT NULL, \
             execution_time BIGINT NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let known = crate::server::db::known_migrations();
        let checksum = hex::decode(&known[0].1).unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations \
             (version, description, success, checksum, execution_time) \
             VALUES (1, 'initial', 1, ?, 0)",
        )
        .bind(checksum)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO devices (id, name, udid, ip, pairing_blob) \
             VALUES ('d1', 'phone', '00008110-001A2B3C4D5E6F70', '127.0.0.1', X'01')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let max = upgrade_imported_db(&pool).await.unwrap();
        assert_eq!(max, 1);
        for table in [
            "ops_state",
            "helper_admin_tokens",
            "device_pairings",
            "device_tokens",
            "onboard_sessions",
            "sign_jobs",
        ] {
            let present: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
            )
            .bind(table)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(present, 1, "table {table} after upgrade");
        }
        // Data survives; migration records now reach current max.
        let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(devices, 1);
        let new_max: i64 =
            sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(new_max, crate::server::db::KNOWN_MIGRATION_MAX);
        // Token strip works on the upgraded schema.
        strip_tokens(&pool).await.unwrap();
    }
}
