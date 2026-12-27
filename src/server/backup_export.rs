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

use crate::server::{auth, config::Config, crypto::Crypto, ops, state::AppState};

#[derive(Debug, Clone)]
pub struct BackupManifest {
    pub version: u32,
    pub created_at_unix: i64,
    pub device_count: usize,
    pub has_login_state: bool,
}

pub const BACKUP_FORMAT_VERSION: u32 = 2;
const BACKUP_MAX_BYTES: usize = 200 * 1024 * 1024;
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
        .with_state(state)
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

const BLOB_TABLES: &[(&str, &str, &str)] = &[
    // (table, pk columns, blob column)
    ("apple_accounts", "id", "session_blob"),
    ("devices", "id", "pairing_blob"),
    ("device_pairings", "udid, pairing_type", "pairing_blob"),
    ("onboard_sessions", "id", "pairing_blob"),
];

/// Re-encrypt every server-encrypted blob in the snapshot DB from
/// `from` to `to`. Any undecryptable blob aborts (fail-closed):
/// exporting it as-is would produce a backup that cannot restore.
async fn reencrypt_blobs(
    pool: &sqlx::SqlitePool,
    from: &Crypto,
    to: &Crypto,
) -> Result<(), String> {
    for (table, pk, column) in BLOB_TABLES {
        let rows = sqlx::query(&format!(
            "SELECT {pk}, {column} AS blob FROM {table} WHERE {column} IS NOT NULL"
        ))
        .fetch_all(pool)
        .await
        .map_err(|e| format!("读取 {table} 失败：{e}"))?;
        for row in rows {
            let blob: Vec<u8> = row.get("blob");
            if blob.is_empty() {
                continue;
            }
            let plain = from
                .decrypt(&blob)
                .map_err(|_| format!("{table}.{column} 解密失败，备份中止"))?;
            let encrypted = to.encrypt(&plain);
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
            from.decrypt(&bytes)
                .map_err(|_| "sideload_storage 解密失败，备份中止".to_string())?
        } else {
            value.into_bytes()
        };
        let encrypted = format!(
            "enc:v1:{}",
            BASE64_STANDARD.encode(to.encrypt(&plain))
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
        "UPDATE onboard_sessions SET token_hash = '', code_hash = '', \
         helper_token_hash = NULL, download_token_hash = NULL",
        "DELETE FROM sideload_storage WHERE key LIKE '%xcode_auth_token%'",
    ] {
        sqlx::query(stmt)
            .execute(pool)
            .await
            .map_err(|e| format!("清理令牌失败，备份中止：{e}"))?;
    }
    for (label, stmt) in [
        ("device_tokens", "SELECT COUNT(*) FROM device_tokens"),
        (
            "helper_admin_tokens",
            "SELECT COUNT(*) FROM helper_admin_tokens",
        ),
        (
            "onboard tokens",
            "SELECT COUNT(*) FROM onboard_sessions WHERE token_hash != '' \
             OR code_hash != '' OR helper_token_hash IS NOT NULL \
             OR download_token_hash IS NOT NULL",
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
    let opts = format!("sqlite:{}", path.to_string_lossy())
        .parse::<sqlx::sqlite::SqliteConnectOptions>()
        .map_err(|e| e.to_string())?
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Delete);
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
        let _ = sqlx::query("VACUUM").execute(&pool).await;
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
}

async fn backup_page(headers: HeaderMap) -> Response {
    if !crate::server::admin::admin_logged_in(&headers) {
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
    if let Err(resp) = auth::require_admin_login(&headers) {
        return resp;
    }
    let bucket = format!("backup-export:{}", auth::client_ip(&headers));
    if !auth::rate_limit_ok(&bucket, 10, 3600) {
        return auth::api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "备份导出太频繁，稍后再试",
        );
    }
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
    if let Err(msg) = validate_export_password(&password) {
        return auth::api_error(StatusCode::BAD_REQUEST, "weak_export_password", &msg);
    }

    let dir = data_dir(&state.config);
    // Whitelist only: DB snapshot + unsigned SideBridge package.
    // Never the admin hash, jas.toml, .env, sign jobs or caches.
    let ipa_candidate = [
        PathBuf::from(&state.config.storage.ipa_dir).join("sidebridge.ipa"),
        dir.join("ipas").join("sidebridge.ipa"),
        dir.join("sidebridge.ipa"),
    ]
    .into_iter()
    .find(|p| p.exists());
    let mut ipa_entry: Option<(String, PathBuf, u64)> = None;
    if let Some(path) = ipa_candidate {
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return auth::api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "backup_failed",
                    "sidebridge.ipa 是软链接，拒绝导出，请放真实文件",
                );
            }
            Ok(meta) => {
                ipa_entry = Some((
                    "ipas/sidebridge.ipa".to_string(),
                    path,
                    meta.len(),
                ));
            }
            Err(_) => {}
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
            "数据超过 200MB，先清理旧签名包再导出",
        );
    }

    use rand::RngCore;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let keys = derive_keys_v2(&password, &salt, KDF_ITERATIONS);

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

    let mut files: Vec<(String, Vec<u8>)> = vec![(db_file_name(&state.config), db_bytes)];
    if let Some((name, path, _)) = ipa_entry {
        match std::fs::read(&path) {
            Ok(bytes) => files.push((name, bytes)),
            Err(e) => {
                return auth::api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "backup_failed",
                    format!("读取 sidebridge.ipa 失败，备份中止：{e}"),
                )
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total: usize = files.iter().map(|(_, b)| b.len()).sum();
    if total > BACKUP_MAX_BYTES {
        return auth::api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup_too_large",
            "备份超过 200MB，先清理旧签名包再导出",
        );
    }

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
        "files": files.iter().map(|(n, b)| serde_json::json!({"path": n, "size": b.len()})).collect::<Vec<_>>(),
    })
    .to_string();
    let mut plain = Vec::with_capacity(total + manifest_json.len() + 1024);
    plain.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    plain.extend_from_slice(manifest_json.as_bytes());
    for (name, bytes) in &files {
        plain.extend_from_slice(&(name.len() as u32).to_le_bytes());
        plain.extend_from_slice(name.as_bytes());
        plain.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        plain.extend_from_slice(bytes);
    }
    let encrypted = keys.container.encrypt(&plain);
    let mut out = Vec::with_capacity(5 + 16 + 4 + encrypted.len());
    out.extend_from_slice(b"SBBK2");
    out.extend_from_slice(&salt);
    out.extend_from_slice(&KDF_ITERATIONS.to_le_bytes());
    out.extend_from_slice(&encrypted);
    // Record the export time only after the package built cleanly.
    if let Err(e) = ops::record_backup_export(&state.db).await {
        tracing::warn!("record backup export time failed: {e}");
    }
    tracing::info!(
        "Backup exported ({} files, {} devices)",
        files.len(),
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
    files: Vec<(String, Vec<u8>)>,
    blob_crypto: Option<Crypto>, // None = legacy v1 (blobs untouched)
}

fn parse_backup(bytes: &[u8], password: &str) -> Result<ParsedBackup, BackupError> {
    if bytes.len() > BACKUP_MAX_BYTES + 1024 * 1024 {
        return Err(BackupError::Corrupt("文件过大".into()));
    }
    let (plain, blob_crypto) = if bytes.starts_with(b"SBBK2") {
        if bytes.len() < 5 + 16 + 4 + 28 {
            return Err(BackupError::Corrupt("文件太短".into()));
        }
        let salt = &bytes[5..21];
        let iterations = u32::from_le_bytes(bytes[21..25].try_into().unwrap());
        if !(100_000..=2_000_000).contains(&iterations) {
            return Err(BackupError::Corrupt("KDF 参数不合法".into()));
        }
        let keys = derive_keys_v2(password, salt, iterations);
        let plain = keys
            .container
            .decrypt(&bytes[25..])
            .map_err(|_| BackupError::WrongPassword)?;
        (plain, Some(keys.blob))
    } else if bytes.starts_with(b"SBBK1") {
        if bytes.len() < 5 + 16 + 28 {
            return Err(BackupError::Corrupt("文件太短".into()));
        }
        let salt = &bytes[5..21];
        let cipher = Crypto::new(derive_key_legacy(password, salt));
        let plain = cipher
            .decrypt(&bytes[21..])
            .map_err(|_| BackupError::WrongPassword)?;
        (plain, None)
    } else {
        return Err(BackupError::Corrupt("不是 SignBridge 备份文件".into()));
    };

    let mut cursor = 0usize;
    let take = |cursor: &mut usize, n: usize| -> Result<&[u8], BackupError> {
        if plain.len() < *cursor + n {
            return Err(BackupError::Corrupt("内容截断".into()));
        }
        let slice = &plain[*cursor..*cursor + n];
        *cursor += n;
        Ok(slice)
    };
    let manifest_len =
        u32::from_le_bytes(take(&mut cursor, 4)?.try_into().unwrap()) as usize;
    if manifest_len > 1024 * 1024 {
        return Err(BackupError::Corrupt("清单过大".into()));
    }
    let manifest_bytes = take(&mut cursor, manifest_len)?;
    let manifest: serde_json::Value = serde_json::from_slice(manifest_bytes)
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
    let manifest_files: Vec<(String, u64)> = manifest
        .get("files")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|f| {
                    Some((
                        f.get("path")?.as_str()?.to_string(),
                        f.get("size")?.as_u64()?,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut files = Vec::new();
    let mut total: usize = 0;
    while cursor < plain.len() {
        let name_len = u32::from_le_bytes(take(&mut cursor, 4)?.try_into().unwrap()) as usize;
        if name_len == 0 || name_len > 512 {
            return Err(BackupError::Corrupt("文件名不合法".into()));
        }
        let name = String::from_utf8(take(&mut cursor, name_len)?.to_vec())
            .map_err(|_| BackupError::Corrupt("文件名不是 UTF-8".into()))?;
        let content_len =
            u64::from_le_bytes(take(&mut cursor, 8)?.try_into().unwrap()) as usize;
        total += content_len;
        if total > BACKUP_MAX_BYTES {
            return Err(BackupError::Corrupt("内容总大小超限".into()));
        }
        let content = take(&mut cursor, content_len)?.to_vec();
        files.push((name, content));
    }
    // Manifest must match the actual payload exactly.
    if files.len() != manifest_files.len()
        || files.iter().zip(manifest_files.iter()).any(|((name, bytes), (mname, msize))| {
            name != mname || bytes.len() as u64 != *msize
        })
    {
        return Err(BackupError::Corrupt("清单与内容不一致".into()));
    }
    Ok(ParsedBackup {
        version,
        files,
        blob_crypto,
    })
}

async fn import_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    if let Err(resp) = auth::require_admin_login(&headers) {
        return resp;
    }
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("text/html"))
        .unwrap_or(false);
    let fail = |status: StatusCode, code: &str, message: String| -> Response {
        if wants_html {
            (
                status,
                Html(format!(
                    "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\">\
                     <body style=\"font-family:system-ui;max-width:420px;margin:8vh auto\">\
                     <p>{}</p><p><a href=\"/admin/backup\">返回备份页</a></p></body></html>",
                    message.replace('<', "&lt;")
                )),
            )
                .into_response()
        } else {
            auth::api_error(status, code, message)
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
    let mut file_bytes: Option<Vec<u8>> = None;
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
        match field.name().unwrap_or_default() {
            "password" => match field.text().await {
                Ok(text) => password = Some(text),
                Err(_) => {
                    return fail(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "导出密码读取失败".into(),
                    )
                }
            },
            "file" => {
                let mut field = field;
                let mut written: usize = 0;
                let mut file = match tokio::fs::File::create(&tmp_path).await {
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
                let _ = field.bytes().await;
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

    let parsed = match parse_backup(&bytes, &password) {
        Ok(p) => p,
        Err(BackupError::WrongPassword) => {
            auth::rate_limit_record_failure(&bucket);
            return fail(
                StatusCode::UNAUTHORIZED,
                "wrong_export_password",
                BackupError::WrongPassword.user_message(),
            );
        }
        Err(e) => {
            return fail(StatusCode::BAD_REQUEST, "backup_invalid", e.user_message())
        }
    };
    auth::rate_limit_clear(&bucket);

    // Whitelist paths only; exactly one database file.
    let expected_db = db_file_name(&state.config);
    let mut db_entry: Option<Vec<u8>> = None;
    let mut ipa_entry: Option<Vec<u8>> = None;
    for (name, content) in parsed.files {
        if name == expected_db || name.ends_with(".db") && !name.contains('/') {
            if db_entry.is_some() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "backup_invalid",
                    "备份里有多个数据库文件".into(),
                );
            }
            db_entry = Some(content);
        } else if name == "ipas/sidebridge.ipa" || name == "sidebridge.ipa" {
            ipa_entry = Some(content);
        } else {
            return fail(
                StatusCode::BAD_REQUEST,
                "backup_invalid",
                format!("备份包含不允许的文件：{name}"),
            );
        }
    }
    let Some(db_bytes) = db_entry else {
        return fail(
            StatusCode::BAD_REQUEST,
            "backup_invalid",
            "备份里没有数据库文件".into(),
        );
    };

    // Stage + validate the imported DB before it can replace live data.
    let staged = dir.join(format!(".backup-staged-{}.db", uuid::Uuid::new_v4()));
    if std::fs::write(&staged, &db_bytes).is_err() {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "暂存导入数据库失败（磁盘空间？）".into(),
        );
    }
    let stage_result = async {
        let pool = open_snapshot_pool(&staged).await?;
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&pool)
            .await
            .map_err(|e| e.to_string())?;
        if integrity != "ok" {
            return Err(format!("导入数据库完整性校验失败：{integrity}"));
        }
        for table in ["devices", "apple_accounts", "apps", "jobs"] {
            let found: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            )
            .bind(table)
            .fetch_optional(&pool)
            .await
            .map_err(|e| e.to_string())?;
            if found.is_none() {
                return Err(format!("导入数据库缺少 {table} 表，不是 SignBridge 备份"));
            }
        }
        // Defense in depth: strip tokens again, re-encrypt blobs to
        // this server's secret (v2), fail closed on any error.
        strip_tokens(&pool).await?;
        if let Some(blob_crypto) = &parsed.blob_crypto {
            reencrypt_blobs(&pool, blob_crypto, &state.crypto).await?;
        }
        let _ = sqlx::query("VACUUM").execute(&pool).await;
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
    let pending_db = dir.join("import-pending.db");
    if std::fs::rename(&staged, &pending_db).is_err() {
        let _ = std::fs::remove_file(&staged);
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "暂存导入失败".into(),
        );
    }
    if let Some(ipa) = ipa_entry {
        let _ = std::fs::write(dir.join("import-pending-sidebridge.ipa"), ipa);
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

/// Apply a staged import at startup, before the DB pool opens:
/// back up current data into pre-import-<ts>/, then swap. On any
/// failure the pending file is renamed aside and the old data runs.
pub fn apply_pending_import(config: &Config) {
    let dir = data_dir(config);
    let pending_db = dir.join("import-pending.db");
    if !pending_db.exists() {
        return;
    }
    let db_path = PathBuf::from(&config.storage.database_path);
    let ts = auth::now();
    let backup_dir = dir.join(format!("pre-import-{ts}"));
    let apply = || -> std::io::Result<()> {
        std::fs::create_dir_all(&backup_dir)?;
        for suffix in ["", "-wal", "-shm"] {
            let src = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
            if src.exists() {
                std::fs::copy(
                    &src,
                    backup_dir.join(format!("{}{suffix}", db_file_name(config))),
                )?;
            }
        }
        let ipa_path =
            PathBuf::from(&config.storage.ipa_dir).join("sidebridge.ipa");
        if ipa_path.exists() {
            std::fs::copy(&ipa_path, backup_dir.join("sidebridge.ipa"))?;
        }
        // Swap DB, drop stale WAL/SHM so they cannot replay over it.
        std::fs::rename(&pending_db, &db_path)?;
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(PathBuf::from(format!(
                "{}{suffix}",
                db_path.to_string_lossy()
            )));
        }
        let pending_ipa = dir.join("import-pending-sidebridge.ipa");
        if pending_ipa.exists() {
            if let Some(parent) = ipa_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(&pending_ipa, &ipa_path)?;
        }
        Ok(())
    };
    match apply() {
        Ok(()) => tracing::info!(
            "Backup import applied; previous data backed up to {backup_dir:?}"
        ),
        Err(e) => {
            tracing::error!("Backup import apply failed: {e}; keeping current data");
            let _ = std::fs::rename(
                &pending_db,
                dir.join(format!("import-failed-{ts}.db")),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(parse_backup(b"not a backup", "password-12345").is_err());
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
            parse_backup(&out, "wrong-password-1"),
            Err(BackupError::WrongPassword)
        ));
        let parsed = parse_backup(&out, "right-password-1").unwrap();
        assert_eq!(parsed.version, 2);
        assert!(parsed.files.is_empty());
    }
}
