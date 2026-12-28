use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};

use crate::server::{config::Config, crypto::Crypto};

pub mod storage;

/// Highest migration this build knows; backup import rejects DBs
/// migrated by a newer build.
pub const KNOWN_MIGRATION_MAX: i64 = 11;

/// (version, checksum hex) for every migration this build knows;
/// backup import verifies an imported DB's migration records
/// against these so a lookalike DB cannot brick startup with a
/// checksum mismatch after replacing live data.
pub fn known_migrations() -> Vec<(i64, String)> {
    sqlx::migrate!("./migrations")
        .iter()
        .map(|m| (m.version, hex::encode(&m.checksum)))
        .collect()
}

pub async fn create_pool(cfg: &Config) -> sqlx::Result<SqlitePool> {
    let db_path = &cfg.storage.database_path;
    if let Some(parent) = std::path::Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    // filename() instead of a sqlite: URI, so paths containing ? or #
    // are not parsed as URI parameters.
    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true)
        // Concurrent writers (scheduler, sign jobs, mDNS) must
        // queue briefly instead of failing with SQLITE_BUSY.
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePool::connect_with(opts).await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    // Jobs queued/running when the process died will never resume
    // (the in-memory channel is gone); fail them so they stop
    // blocking the app as "already queued" forever. The scheduler
    // re-enqueues refreshes that are still needed.
    recover_orphaned_jobs(&pool).await;
    match cfg.secret_key_bytes() {
        Ok(bytes) => normalize_apple_accounts(&pool, &Crypto::new(bytes)).await,
        Err(e) => {
            tracing::warn!("Apple account normalization skipped: {e}");
        }
    }

    Ok(pool)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceRow {
    pub id: String,
    pub name: String,
    pub udid: String,
    pub ip: String,
    pub port: i64,
    pub pairing_blob: Vec<u8>,
    pub last_seen: Option<i64>,
    pub discovery: String,
    pub mdns_ip: Option<String>,
    pub mdns_seen_at: Option<i64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountRow {
    pub id: String,
    pub apple_id: String,
    pub team_id: Option<String>,
    pub team_name: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AppRow {
    pub id: String,
    pub device_id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub version: Option<String>,
    pub ipa_path: Option<String>,
    pub account_id: Option<String>,
    pub installed_at: Option<i64>,
    pub last_refreshed: Option<i64>,
    pub refresh_enabled: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct JobRow {
    pub id: String,
    pub app_id: String,
    pub kind: String,
    pub status: String,
    pub error: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub progress: i64,
    pub stage: Option<String>,
    #[serde(default)]
    pub attempts: i64,
}

pub async fn list_devices(pool: &SqlitePool) -> sqlx::Result<Vec<DeviceRow>> {
    sqlx::query_as!(
        DeviceRow,
        r#"SELECT id, name, udid, ip, port, pairing_blob, last_seen, discovery, mdns_ip, mdns_seen_at
           FROM devices ORDER BY name"#
    )
    .fetch_all(pool)
    .await
}

pub async fn get_device(pool: &SqlitePool, id: &str) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as!(
        DeviceRow,
        r#"SELECT id, name, udid, ip, port, pairing_blob, last_seen, discovery, mdns_ip, mdns_seen_at
           FROM devices WHERE id = ?"#,
        id
    )
    .fetch_optional(pool)
    .await
}

pub async fn update_device_mdns_ip(pool: &SqlitePool, id: &str, ip: &str) -> sqlx::Result<()> {
    let now = chrono::Utc::now().timestamp();
    sqlx::query!(
        "UPDATE devices SET mdns_ip = ?, mdns_seen_at = ? WHERE id = ?",
        ip,
        now,
        id
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Insert or update-by-UDID a device, returning the surviving row
/// id. Re-registering a known UDID is an update, not a raw UNIQUE
/// constraint error.
#[allow(clippy::too_many_arguments)]
pub async fn insert_device(
    pool: &SqlitePool,
    id: &str,
    name: &str,
    udid: &str,
    ip: &str,
    port: i64,
    pairing_blob: &[u8],
    discovery: &str,
) -> sqlx::Result<String> {
    let actual: String = sqlx::query_scalar(
        "INSERT INTO devices (id, name, udid, ip, port, pairing_blob, discovery) \
         VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(udid) DO UPDATE SET \
           name = excluded.name, ip = excluded.ip, port = excluded.port, \
           pairing_blob = excluded.pairing_blob, discovery = excluded.discovery, \
           mdns_ip = NULL, mdns_seen_at = NULL \
         RETURNING id",
    )
    .bind(id)
    .bind(name)
    .bind(udid)
    .bind(ip)
    .bind(port)
    .bind(pairing_blob)
    .bind(discovery)
    .fetch_one(pool)
    .await?;
    Ok(actual)
}

pub async fn update_device_ip(pool: &SqlitePool, id: &str, ip: &str) -> sqlx::Result<()> {
    // Manual IP change invalidates any mDNS-discovered address; the
    // manual address takes priority until mDNS re-verifies.
    sqlx::query(
        "UPDATE devices SET ip = ?, mdns_ip = NULL, mdns_seen_at = NULL WHERE id = ?",
    )
    .bind(ip)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn clear_device_mdns(pool: &SqlitePool, id: &str) -> sqlx::Result<()> {
    sqlx::query("UPDATE devices SET mdns_ip = NULL, mdns_seen_at = NULL WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn update_device_pairing(pool: &SqlitePool, id: &str, blob: &[u8]) -> sqlx::Result<()> {
    sqlx::query!("UPDATE devices SET pairing_blob = ? WHERE id = ?", blob, id)
        .execute(pool)
        .await?;
    Ok(())
}

fn active_job_error(what: &str) -> sqlx::Error {
    sqlx::Error::Protocol(format!(
        "{what}还有排队/运行中的任务，等任务结束或失败后再删"
    ))
}

/// Delete a device and everything bound to its UDID: pairings,
/// device token, self-resign record, TS mapping, wizard sessions,
/// ops transport key. Apps/jobs cascade via foreign keys. Refused
/// while a job is active, so a running worker cannot resurrect rows
/// for a deleted device.
pub async fn delete_device(pool: &SqlitePool, id: &str) -> sqlx::Result<()> {
    let udid: Option<String> = sqlx::query_scalar("SELECT udid FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    // IMMEDIATE: the active-job check and the delete must not
    // interleave with a concurrent job insert (deferred tx would
    // only take the write lock at the first DELETE).
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs j JOIN apps a ON a.id = j.app_id \
         WHERE a.device_id = ? AND j.status IN ('queued', 'running')",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if active > 0 {
        return Err(active_job_error("这台设备"));
    }
    if let Some(udid) = &udid {
        for stmt in [
            "DELETE FROM device_pairings WHERE udid = ?",
            "DELETE FROM device_tokens WHERE udid = ?",
            "DELETE FROM sb_resign WHERE udid = ?",
            "DELETE FROM device_ts_map WHERE udid = ?",
            "DELETE FROM onboard_sessions WHERE udid = ?",
        ] {
            sqlx::query(stmt).bind(udid).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM ops_state WHERE key = ?")
            .bind(format!("transport_mode:{udid}"))
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM devices WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn list_accounts(pool: &SqlitePool) -> sqlx::Result<Vec<AccountRow>> {
    sqlx::query_as!(
        AccountRow,
        r#"SELECT id, apple_id, team_id, team_name FROM apple_accounts ORDER BY apple_id"#
    )
    .fetch_all(pool)
    .await
}

/// The explicit primary account (migration 008); falls back to the
/// earliest row if none is flagged.
pub async fn primary_account(pool: &SqlitePool) -> sqlx::Result<Option<AccountRow>> {
    let row = sqlx::query(
        "SELECT id, apple_id, team_id, team_name FROM apple_accounts \
         ORDER BY is_primary DESC, rowid ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| {
        use sqlx::Row;
        AccountRow {
            id: r.get("id"),
            apple_id: r.get("apple_id"),
            team_id: r.get("team_id"),
            team_name: r.get("team_name"),
        }
    }))
}

pub async fn account_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM apple_accounts")
        .fetch_one(pool)
        .await
        .unwrap_or(0)
}

/// Merge case-variant duplicate accounts (Foo@x vs foo@x) created
/// before Apple IDs were lowercased: keep the primary/newest row,
/// repoint apps, drop the rest, lowercase the survivor. Scoped
/// storage keys move to the lowercase prefix.
async fn normalize_apple_accounts(pool: &SqlitePool, crypto: &Crypto) {
    let rows: Vec<(String, String, i64)> = match sqlx::query_as(
        "SELECT id, apple_id, is_primary FROM apple_accounts ORDER BY rowid",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("Apple account normalization skipped: {e}");
            return;
        }
    };
    let mut keepers: std::collections::HashMap<String, (String, String, i64)> =
        std::collections::HashMap::new();
    for row in &rows {
        let key = row.1.trim().to_lowercase();
        let better = match keepers.get(&key) {
            None => true,
            Some(k) => row.2 > k.2 || (row.2 == k.2),
        };
        if better {
            keepers.insert(key, row.clone());
        }
    }
    for row in &rows {
        let lower = row.1.trim().to_lowercase();
        let keeper = &keepers[&lower];
        if keeper.0 != row.0 {
            let _ = sqlx::query(
                "UPDATE apps SET account_id = ? WHERE account_id = ?",
            )
            .bind(&keeper.0)
            .bind(&row.0)
            .execute(pool)
            .await;
            let _ = sqlx::query("DELETE FROM apple_accounts WHERE id = ?")
                .bind(&row.0)
                .execute(pool)
                .await;
            tracing::warn!(
                "Merged duplicate Apple account {} into {}",
                crate::server::auth::mask_email(&row.1),
                crate::server::auth::mask_email(&lower)
            );
        }
        // Move scoped storage from the old-case prefix to lowercase.
        let old_prefix = crate::server::sideload::account_storage_prefix(&row.1);
        let new_prefix = crate::server::sideload::account_storage_prefix(&lower);
        if old_prefix != new_prefix {
            let keys: Vec<String> = sqlx::query_scalar(
                "SELECT key FROM sideload_storage WHERE key LIKE ? ESCAPE '\\'",
            )
            .bind(format!(
                "{}/%",
                old_prefix
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            ))
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            for key in keys {
                let new_key = format!("{new_prefix}{}", &key[old_prefix.len()..]);
                let value: Option<String> =
                    sqlx::query_scalar("SELECT value FROM sideload_storage WHERE key = ?")
                        .bind(&key)
                        .fetch_optional(pool)
                        .await
                        .ok()
                        .flatten();
                let Some(value) = value else { continue };
                // Values are AAD-bound to their storage key: moving
                // the ciphertext verbatim to the new key would make
                // it undecryptable. Decrypt under the old key and
                // re-encrypt under the new one; on any failure keep
                // the old row and warn instead of destroying it.
                let plain = match value.strip_prefix("enc:v1:") {
                    Some(encoded) => {
                        use base64::Engine;
                        base64::engine::general_purpose::STANDARD
                            .decode(encoded)
                            .ok()
                            .and_then(|bytes| {
                                crypto
                                    .decrypt_with_context(
                                        &crate::server::crypto::ctx_storage(&key),
                                        &bytes,
                                    )
                                    .ok()
                            })
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                    }
                    None => Some(value.clone()),
                };
                let Some(plain) = plain else {
                    tracing::warn!(
                        "Storage row {} undecryptable during account normalization; keeping old row",
                        crate::server::auth::mask_tail(&key)
                    );
                    continue;
                };
                let reencrypted = {
                    use base64::Engine;
                    format!(
                        "enc:v1:{}",
                        base64::engine::general_purpose::STANDARD.encode(
                            crypto.encrypt_with_context(
                                &crate::server::crypto::ctx_storage(&new_key),
                                plain.as_bytes(),
                            ),
                        )
                    )
                };
                // Never overwrite an existing new-key row (it may
                // hold the live identity/cert); keep the old row
                // and warn so nothing is silently lost.
                let inserted = sqlx::query(
                    "INSERT OR IGNORE INTO sideload_storage (key, value) VALUES (?, ?)",
                )
                .bind(&new_key)
                .bind(&reencrypted)
                .execute(pool)
                .await;
                match inserted {
                    Ok(r) if r.rows_affected() > 0 => {
                        let _ =
                            sqlx::query("DELETE FROM sideload_storage WHERE key = ?")
                                .bind(&key)
                                .execute(pool)
                                .await;
                    }
                    Ok(_) => {
                        tracing::warn!(
                            "Storage row {} already exists at new key; keeping old row {}",
                            crate::server::auth::mask_tail(&new_key),
                            crate::server::auth::mask_tail(&key)
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Storage row {} move failed ({e}); keeping old row",
                            crate::server::auth::mask_tail(&key)
                        );
                    }
                }
            }
        }
    }
    let _ = sqlx::query("UPDATE apple_accounts SET apple_id = lower(trim(apple_id))")
        .execute(pool)
        .await;
    // Ensure exactly one primary.
    let _ = sqlx::query(
        "UPDATE apple_accounts SET is_primary = 1 WHERE rowid = \
         (SELECT MIN(rowid) FROM apple_accounts) \
         AND NOT EXISTS (SELECT 1 FROM apple_accounts WHERE is_primary = 1)",
    )
    .execute(pool)
    .await;
}

pub async fn get_account_session(
    pool: &SqlitePool,
    id: &str,
    crypto: &Crypto,
) -> sqlx::Result<Option<Vec<u8>>> {
    let row: Option<(String, Vec<u8>)> =
        sqlx::query_as("SELECT apple_id, session_blob FROM apple_accounts WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|(apple_id, blob)| {
        crypto
            .decrypt_with_context(&crate::server::crypto::ctx_account_session(&apple_id), &blob)
            .ok()
    }))
}

pub async fn insert_account(
    pool: &SqlitePool,
    id: &str,
    apple_id: &str,
    session_blob: &[u8],
    team_id: Option<&str>,
    team_name: Option<&str>,
) -> sqlx::Result<()> {
    let apple_id = apple_id.trim().to_lowercase();
    sqlx::query(
        "INSERT INTO apple_accounts (id, apple_id, session_blob, team_id, team_name, is_primary) \
         VALUES (?, ?, ?, ?, ?, \
           CASE WHEN EXISTS (SELECT 1 FROM apple_accounts WHERE is_primary = 1) \
                THEN 0 ELSE 1 END) \
         ON CONFLICT(apple_id) DO UPDATE SET \
           session_blob = excluded.session_blob, \
           team_id = excluded.team_id, \
           team_name = excluded.team_name",
    )
    .bind(id)
    .bind(&apple_id)
    .bind(session_blob)
    .bind(team_id)
    .bind(team_name)
    .execute(pool)
    .await?;
    Ok(())
}

/// Delete an account and its scoped sideload storage (anisette
/// state, cached xcode token, signing certificate/key material).
/// Apps keep their rows with account_id set NULL via foreign key.
pub async fn delete_account(pool: &SqlitePool, id: &str) -> sqlx::Result<()> {
    let apple_id: Option<String> =
        sqlx::query_scalar("SELECT apple_id FROM apple_accounts WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    // IMMEDIATE: the active-job check and the delete must not
    // interleave with a concurrent job insert (deferred tx would
    // only take the write lock at the first DELETE).
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs j JOIN apps a ON a.id = j.app_id \
         WHERE a.account_id = ? AND j.status IN ('queued', 'running')",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if active > 0 {
        return Err(active_job_error("这个账号"));
    }
    if let Some(apple_id) = &apple_id {
        let prefix = crate::server::sideload::account_storage_prefix(apple_id);
        sqlx::query("DELETE FROM sideload_storage WHERE key LIKE ? ESCAPE '\\'")
            .bind(format!("{}/%", prefix.replace('%', "\\%").replace('_', "\\_")))
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM apple_accounts WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // Promote the earliest remaining account if the primary went away.
    sqlx::query(
        "UPDATE apple_accounts SET is_primary = 1 WHERE rowid = \
         (SELECT MIN(rowid) FROM apple_accounts) \
         AND NOT EXISTS (SELECT 1 FROM apple_accounts WHERE is_primary = 1)",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if let Some(apple_id) = &apple_id {
        storage::evict_storage_cache(
            &crate::server::sideload::account_storage_prefix(apple_id),
        );
    }
    Ok(())
}

pub async fn list_apps_for_device(pool: &SqlitePool, device_id: &str) -> sqlx::Result<Vec<AppRow>> {
    sqlx::query_as!(
        AppRow,
        r#"SELECT id, device_id, bundle_id, display_name, version, ipa_path,
                  account_id, installed_at, last_refreshed,
                  refresh_enabled as "refresh_enabled: bool"
           FROM apps WHERE device_id = ? ORDER BY display_name"#,
        device_id
    )
    .fetch_all(pool)
    .await
}

pub async fn get_app(pool: &SqlitePool, id: &str) -> sqlx::Result<Option<AppRow>> {
    sqlx::query_as!(
        AppRow,
        r#"SELECT id, device_id, bundle_id, display_name, version, ipa_path,
                  account_id, installed_at, last_refreshed,
                  refresh_enabled as "refresh_enabled: bool"
           FROM apps WHERE id = ?"#,
        id
    )
    .fetch_optional(pool)
    .await
}

/// Upsert an app record and return the actual row `id` (which may differ from `id`
/// when a conflict occurs and the pre-existing row's id is kept).
/// installed_at isn't updated until confirmed install
#[allow(clippy::too_many_arguments)]
pub async fn upsert_app(
    pool: &SqlitePool,
    id: &str,
    device_id: &str,
    bundle_id: &str,
    display_name: &str,
    version: Option<&str>,
    ipa_path: Option<&str>,
    account_id: Option<&str>,
) -> sqlx::Result<String> {
    let actual_id = sqlx::query_scalar!(
        r#"INSERT INTO apps (id, device_id, bundle_id, display_name, version, ipa_path, account_id)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(device_id, bundle_id) DO UPDATE SET
             display_name = excluded.display_name,
             version = COALESCE(excluded.version, apps.version),
             ipa_path = COALESCE(excluded.ipa_path, apps.ipa_path),
             account_id = COALESCE(excluded.account_id, apps.account_id)
           RETURNING id"#,
        id,
        device_id,
        bundle_id,
        display_name,
        version,
        ipa_path,
        account_id
    )
    .fetch_one(pool)
    .await?;
    Ok(actual_id)
}

/// Mark an app as successfully installed, rewriting `bundle_id` to the value
/// the device actually has (isideload appends the team ID to the original).
///
/// If another row on the same device already has the real bundle ID (e.g. a
/// prior install), the two rows are merged into that existing row and our row
/// is removed. Returns the surviving row's id. That way people can update.
pub async fn mark_app_installed(
    pool: &SqlitePool,
    app_id: &str,
    real_bundle_id: &str,
) -> sqlx::Result<String> {
    let now = chrono::Utc::now().timestamp();
    // One immediate transaction: the read, merge, job move and delete
    // cannot interleave with another install marking the same rows.
    // A sqlx transaction object (not manual BEGIN/COMMIT on a pooled
    // connection): sqlx tracks it, so a failed COMMIT or a cancelled
    // future rolls back instead of returning a connection with an
    // open transaction to the pool.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let id = mark_app_installed_tx(&mut tx, app_id, real_bundle_id, now).await?;
    tx.commit().await?;
    Ok(id)
}

async fn mark_app_installed_tx(
    conn: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    app_id: &str,
    real_bundle_id: &str,
    now: i64,
) -> sqlx::Result<String> {
    let row: Option<(String, String, String, Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as(
            "SELECT device_id, bundle_id, display_name, version, ipa_path, account_id \
             FROM apps WHERE id = ?",
        )
        .bind(app_id)
        .fetch_optional(&mut **conn)
        .await?;
    let Some((device_id, bundle_id, display_name, version, ipa_path, account_id)) = row
    else {
        return Ok(app_id.to_string());
    };
    if bundle_id == real_bundle_id {
        sqlx::query(
            "UPDATE apps SET installed_at = COALESCE(installed_at, ?), \
             last_refreshed = ?, stale_count = 0, stale_since = NULL WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(app_id)
        .execute(&mut **conn)
        .await?;
        return Ok(app_id.to_string());
    }
    let conflict: Option<String> = sqlx::query_scalar(
        "SELECT id FROM apps WHERE device_id = ? AND bundle_id = ? AND id != ?",
    )
    .bind(&device_id)
    .bind(real_bundle_id)
    .bind(app_id)
    .fetch_optional(&mut **conn)
    .await?;
    if let Some(target) = conflict {
        sqlx::query(
            "UPDATE apps SET display_name = ?, \
               version = COALESCE(?, version), \
               ipa_path = COALESCE(?, ipa_path), \
               account_id = COALESCE(?, account_id), \
               installed_at = ?, last_refreshed = ?, \
               stale_count = 0, stale_since = NULL \
             WHERE id = ?",
        )
        .bind(&display_name)
        .bind(&version)
        .bind(&ipa_path)
        .bind(&account_id)
        .bind(now)
        .bind(now)
        .bind(&target)
        .execute(&mut **conn)
        .await?;
        // Conflict policy for the one-active-job index: if the target
        // already has an active job, the source row's active jobs are
        // failed (superseded by this install) before moving history.
        sqlx::query(
            "UPDATE jobs SET status = 'failed', \
               error = '同应用已有更新的任务，本任务被合并清理', finished_at = ? \
             WHERE app_id = ? AND status IN ('queued', 'running') \
               AND EXISTS (SELECT 1 FROM jobs WHERE app_id = ? \
                           AND status IN ('queued', 'running'))",
        )
        .bind(now)
        .bind(app_id)
        .bind(&target)
        .execute(&mut **conn)
        .await?;
        sqlx::query("UPDATE jobs SET app_id = ? WHERE app_id = ?")
            .bind(&target)
            .bind(app_id)
            .execute(&mut **conn)
            .await?;
        sqlx::query("DELETE FROM apps WHERE id = ?")
            .bind(app_id)
            .execute(&mut **conn)
            .await?;
        Ok(target)
    } else {
        sqlx::query(
            "UPDATE apps SET bundle_id = ?, installed_at = COALESCE(installed_at, ?), \
               last_refreshed = ?, stale_count = 0, stale_since = NULL WHERE id = ?",
        )
        .bind(real_bundle_id)
        .bind(now)
        .bind(now)
        .bind(app_id)
        .execute(&mut **conn)
        .await?;
        Ok(app_id.to_string())
    }
}

pub async fn delete_app(pool: &SqlitePool, app_id: &str) -> sqlx::Result<()> {
    // Check + delete in one transaction: a job inserted between
    // them would otherwise be cascade-deleted under its worker.
    // IMMEDIATE: the active-job check and the delete must not
    // interleave with a concurrent job insert (deferred tx would
    // only take the write lock at the first DELETE).
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE app_id = ? \
         AND status IN ('queued', 'running')",
    )
    .bind(app_id)
    .fetch_one(&mut *tx)
    .await?;
    if active > 0 {
        return Err(active_job_error("这个应用"));
    }
    sqlx::query("DELETE FROM apps WHERE id = ?")
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn set_app_refresh(pool: &SqlitePool, app_id: &str, enabled: bool) -> sqlx::Result<()> {
    let v = enabled as i64;
    sqlx::query!(
        "UPDATE apps SET refresh_enabled = ? WHERE id = ?",
        v,
        app_id
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct JobWithContext {
    pub id: String,
    pub app_id: String,
    pub app_name: String,
    pub device_id: String,
    pub device_name: String,
    pub kind: String,
    pub status: String,
    pub error: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub progress: i64,
    pub stage: Option<String>,
    #[serde(default)]
    pub attempts: i64,
}

/// Lists jobs for the queue view, most-recently-created first, with active
/// (running, then queued) jobs surfaced ahead of finished ones.
pub async fn list_jobs(pool: &SqlitePool, limit: i64) -> sqlx::Result<Vec<JobWithContext>> {
    let rows = sqlx::query(
        "SELECT j.id, j.app_id, a.display_name as app_name, a.device_id as device_id, \
                d.name as device_name, j.kind, j.status, j.error, j.started_at, \
                j.finished_at, j.progress, j.stage, j.attempts \
         FROM jobs j \
         JOIN apps a ON a.id = j.app_id \
         JOIN devices d ON d.id = a.device_id \
         ORDER BY CASE j.status WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END, \
                  j.rowid DESC \
         LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| {
            use sqlx::Row;
            JobWithContext {
                id: r.get("id"),
                app_id: r.get("app_id"),
                app_name: r.get("app_name"),
                device_id: r.get("device_id"),
                device_name: r.get("device_name"),
                kind: r.get("kind"),
                status: r.get("status"),
                error: r.get("error"),
                started_at: r.get("started_at"),
                finished_at: r.get("finished_at"),
                progress: r.get("progress"),
                stage: r.get("stage"),
                attempts: r.try_get("attempts").unwrap_or(0),
            }
        })
        .collect())
}

pub async fn get_job(pool: &SqlitePool, id: &str) -> sqlx::Result<Option<JobRow>> {
    let row = sqlx::query(
        "SELECT id, app_id, kind, status, error, started_at, finished_at, progress, stage, attempts \
         FROM jobs WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| {
        use sqlx::Row;
        JobRow {
            id: r.get("id"),
            app_id: r.get("app_id"),
            kind: r.get("kind"),
            status: r.get("status"),
            error: r.get("error"),
            started_at: r.get("started_at"),
            finished_at: r.get("finished_at"),
            progress: r.get("progress"),
            stage: r.get("stage"),
            attempts: r.try_get("attempts").unwrap_or(0),
        }
    }))
}

pub async fn update_job_progress(
    pool: &SqlitePool,
    id: &str,
    progress: i64,
    stage: &str,
) -> sqlx::Result<()> {
    // Monotonic: progress callbacks spawn unordered writes, a late
    // low value must not rewind a job that already advanced.
    sqlx::query(
        "UPDATE jobs SET progress = ?, stage = ? WHERE id = ? AND progress <= ?",
    )
        .bind(progress)
        .bind(stage)
        .bind(id)
        .bind(progress)
        .execute(pool)
        .await?;
    Ok(())
}

/// Insert a queued job. Returns false when the app already has an
/// active job (partial unique index), so callers must not enqueue a
/// worker request for a job row that does not exist.
///
/// The INSERT is conditional on the app still existing with a live
/// account and device, in the same statement: delete_account /
/// delete_device / delete_app refuse while a job is active under
/// BEGIN IMMEDIATE, so either this insert lands first (and the
/// delete is refused) or the delete committed first (account_id
/// nulled / app cascaded away) and no queued job is resurrected
/// for a deleted account from a stale scheduler snapshot.
pub async fn insert_job(
    pool: &SqlitePool,
    id: &str,
    app_id: &str,
    kind: &str,
) -> sqlx::Result<bool> {
    let result = sqlx::query(
        "INSERT INTO jobs (id, app_id, kind, status) \
         SELECT ?, ?, ?, 'queued' \
         WHERE EXISTS (SELECT 1 FROM apps a \
                       JOIN apple_accounts acc ON acc.id = a.account_id \
                       JOIN devices d ON d.id = a.device_id \
                       WHERE a.id = ?) \
         ON CONFLICT(app_id) WHERE status IN ('queued', 'running') DO NOTHING",
    )
    .bind(id)
    .bind(app_id)
    .bind(kind)
    .bind(app_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Fail jobs left queued/running by a previous process. Returns how
/// many were recovered.
pub async fn recover_orphaned_jobs(pool: &SqlitePool) -> u64 {
    let now = chrono::Utc::now().timestamp();
    match sqlx::query(
        "UPDATE jobs SET status = 'failed',          error = '服务器重启，任务中断，请重新发起', finished_at = ?          WHERE status IN ('queued', 'running')",
    )
    .bind(now)
    .execute(pool)
    .await
    {
        Ok(r) => {
            if r.rows_affected() > 0 {
                tracing::warn!(
                    "Recovered {} orphaned job(s) from previous run",
                    r.rows_affected()
                );
            }
            r.rows_affected()
        }
        Err(e) => {
            tracing::error!("Orphaned-job recovery failed: {e}");
            0
        }
    }
}

/// CAS queued -> running; false when the job was already taken,
/// finished, or recovered as an orphan (worker must not run it).
pub async fn claim_job(pool: &SqlitePool, id: &str) -> sqlx::Result<bool> {
    let now = chrono::Utc::now().timestamp();
    let result = sqlx::query(
        "UPDATE jobs SET status = 'running', started_at = ?          WHERE id = ? AND status = 'queued'",
    )
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn update_job_status(
    pool: &SqlitePool,
    id: &str,
    status: &str,
    error: Option<&str>,
) -> sqlx::Result<()> {
    let now = chrono::Utc::now().timestamp();
    if status == "running" {
        sqlx::query!(
            "UPDATE jobs SET status = ?, started_at = ? WHERE id = ?",
            status,
            now,
            id
        )
        .execute(pool)
        .await?;
    } else {
        sqlx::query!(
            "UPDATE jobs SET status = ?, error = ?, finished_at = ? WHERE id = ?",
            status,
            error,
            now,
            id
        )
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub async fn apps_needing_refresh(
    pool: &SqlitePool,
    window_days: i64,
) -> sqlx::Result<Vec<AppRow>> {
    let cert_lifetime_secs: i64 = 7 * 86400;
    let threshold = chrono::Utc::now().timestamp() - (cert_lifetime_secs - window_days * 86400);
    sqlx::query_as!(
        AppRow,
        r#"SELECT id, device_id, bundle_id, display_name, version, ipa_path,
                  account_id, installed_at, last_refreshed,
                  refresh_enabled as "refresh_enabled: bool"
           FROM apps
           WHERE refresh_enabled = 1
             AND ipa_path IS NOT NULL
             AND account_id IS NOT NULL
             AND installed_at IS NOT NULL
             AND COALESCE(last_refreshed, installed_at) < ?"#,
        threshold
    )
    .fetch_all(pool)
    .await
}

/// 已有排队/运行中的同应用任务时返回其 id，避免定时+手动重复入队
/// 把同一包签两遍（签名队列串行也挡不住重复任务本身）。
pub async fn active_job_for_app(pool: &SqlitePool, app_id: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT id FROM jobs WHERE app_id = ? AND status IN ('queued', 'running') \
         ORDER BY started_at DESC LIMIT 1",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}
