use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};

use crate::server::{config::Config, crypto::Crypto};

pub mod storage;

/// Highest migration this build knows; backup import rejects DBs
/// migrated by a newer build.
pub const KNOWN_MIGRATION_MAX: i64 = 14;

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

/// Production pool bounds (SRV-N2, see create_pool).
const POOL_MAX_CONNECTIONS: u32 = 10;
const POOL_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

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

    // SRV-N2: explicit pool bounds instead of sqlx defaults
    // (10 connections / 30s acquire). The connection count keeps
    // the old default — WAL readers plus the single DbStorage
    // worker and short BEGIN IMMEDIATE transactions never need
    // more, and more writers only contend on SQLite's one write
    // lock (busy_timeout above). The acquire timeout is cut to
    // the DbStorage total budget (10s): a waiter that cannot get
    // a connection in that long is behind wedged holders, and
    // failing then beats silently queueing for 30s and blowing
    // every caller's deadline anyway. All in-tree transactions
    // are SQL-only and short, so no legitimate holder keeps a
    // connection anywhere near this long.
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(POOL_MAX_CONNECTIONS)
        .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
        .connect_with(opts)
        .await?;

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

/// In-process deletion claims (REV-06): while a device/app/account
/// deletion is in flight, no new signing work may be admitted for
/// it. The DB active-job checks alone left check-then-act windows
/// (uninstall round-trip, upload still streaming, job insert after
/// the delete's active check) where signing started under a
/// deletion and either resurrected rows or signed for a gone
/// device/account. Claims are refcounted so a handler that claimed
/// before a slow step (uninstall) can nest the db-layer claim.
mod deletion_claims {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    fn registry() -> &'static Mutex<HashMap<String, usize>> {
        static REGISTRY: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub struct DeletionClaim {
        keys: Vec<String>,
    }

    impl DeletionClaim {
        pub fn covers(&self, key: &str) -> bool {
            self.keys.iter().any(|k| k == key)
        }
    }

    impl Drop for DeletionClaim {
        fn drop(&mut self) {
            let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
            for key in &self.keys {
                if let Some(n) = map.get_mut(key) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        map.remove(key);
                    }
                }
            }
        }
    }

    /// Claim every key exclusively: fails (claiming nothing) when
    /// any key is already claimed by another deletion.
    pub fn claim_exclusive(keys: &[String]) -> Option<DeletionClaim> {
        let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
        if keys.iter().any(|k| map.contains_key(k)) {
            return None;
        }
        for key in keys {
            *map.entry(key.clone()).or_insert(0) += 1;
        }
        Some(DeletionClaim {
            keys: keys.to_vec(),
        })
    }

    /// Claim, allowing nesting when the same keys are already held
    /// (handler claim + db-layer claim for one deletion). Only used
    /// where the outer claim already proved exclusivity.
    pub fn claim_nested(keys: &[String]) -> DeletionClaim {
        let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
        for key in keys {
            *map.entry(key.clone()).or_insert(0) += 1;
        }
        DeletionClaim {
            keys: keys.to_vec(),
        }
    }

    pub fn is_claimed(key: &str) -> bool {
        registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(key)
    }

    pub fn any_claimed(keys: &[String]) -> bool {
        let map = registry().lock().unwrap_or_else(|p| p.into_inner());
        keys.iter().any(|k| map.contains_key(k))
    }
}

pub use deletion_claims::DeletionClaim;

pub fn device_claim_keys(device_id: &str, udid: Option<&str>) -> Vec<String> {
    let mut keys = vec![format!("device:{device_id}")];
    if let Some(udid) = udid {
        keys.push(format!("udid:{udid}"));
    }
    keys
}

pub fn app_claim_keys(app_id: &str) -> Vec<String> {
    vec![format!("app:{app_id}")]
}

pub fn account_claim_keys(account_id: &str) -> Vec<String> {
    vec![format!("account:{account_id}")]
}

pub fn claim_deletion_exclusive(keys: &[String]) -> Option<DeletionClaim> {
    deletion_claims::claim_exclusive(keys)
}

/// Acquire the claim for a db-layer delete, honouring an outer
/// handler claim as proof of exclusivity for the keys it covers
/// and claiming any remaining keys exclusively. This is what makes
/// every delete entry point exclusive: a caller without an outer
/// claim (scheduler prune, reconcile) must win the exclusive claim
/// itself, and a handler whose snapshot identifier went stale
/// still has to win the *current* identifier's key before the
/// delete proceeds — `claim_nested` alone let two independent
/// deleters both believe they held the fence.
fn acquire_delete_claim(
    keys: &[String],
    outer: &[DeletionClaim],
) -> Option<Vec<DeletionClaim>> {
    let (covered, missing): (Vec<String>, Vec<String>) = keys
        .iter()
        .cloned()
        .partition(|k| outer.iter().any(|claim| claim.covers(k)));
    // Exclusive first: if another deleter holds a missing key we
    // must claim nothing at all.
    let exclusive = if missing.is_empty() {
        None
    } else {
        Some(deletion_claims::claim_exclusive(&missing)?)
    };
    let mut guards = Vec::new();
    if !covered.is_empty() {
        // Nest the covered keys too, so the fence stays up for the
        // whole transaction even if the handler drops its guard
        // early.
        guards.push(deletion_claims::claim_nested(&covered));
    }
    if let Some(guard) = exclusive {
        guards.push(guard);
    }
    Some(guards)
}

fn delete_claim_busy(what: &str) -> sqlx::Error {
    sqlx::Error::Protocol(format!("{what}正在删除中，请稍后再试"))
}

pub fn deletion_claimed(key: &str) -> bool {
    deletion_claims::is_claimed(key)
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

/// Claim a device deletion against the row's *current* identity
/// (REV-06): claim `device:{id}` first, then read the row and
/// claim its UDID, then re-read and verify the UDID did not change
/// under us. The old handler flow snapshotted the UDID before
/// claiming, so the claim/active-check/purge keys could name a
/// stale UDID while the transaction deleted a different current
/// identity. Returns `None` when another deletion already holds
/// the device (or its current UDID); the returned row is the one
/// the claims cover, for the caller's active-job check and purge.
pub async fn claim_device_deletion(
    pool: &SqlitePool,
    id: &str,
) -> sqlx::Result<Option<(Vec<DeletionClaim>, Option<DeviceRow>)>> {
    let Some(device_claim) =
        claim_deletion_exclusive(&device_claim_keys(id, None))
    else {
        return Ok(None);
    };
    // Bounded re-claim loop for the (rare) identity change between
    // read and UDID claim; each round drops the stale UDID claim
    // before claiming the new one.
    for _ in 0..3 {
        let device = get_device(pool, id).await?;
        let Some(row) = device else {
            return Ok(Some((vec![device_claim], None)));
        };
        let Some(udid_claim) =
            claim_deletion_exclusive(&[format!("udid:{}", row.udid)])
        else {
            return Ok(None);
        };
        let current = get_device(pool, id).await?;
        match current {
            Some(current) if current.udid == row.udid => {
                return Ok(Some((vec![device_claim, udid_claim], Some(current))));
            }
            // Identity changed (or row vanished) between the two
            // reads: drop the stale UDID claim and re-claim
            // against whatever the row holds now.
            _ => drop(udid_claim),
        }
    }
    Err(sqlx::Error::Protocol(
        "设备标识连续变更，请稍后重试删除".to_string(),
    ))
}

pub async fn update_device_mdns_ip(pool: &SqlitePool, id: &str, ip: &str) -> sqlx::Result<()> {
    update_device_mdns_endpoint(pool, id, ip, 49152).await
}

/// Store a handshake-verified mDNS endpoint: address and the
/// pairing port from the announcement SRV record (devices.port).
pub async fn update_device_mdns_endpoint(
    pool: &SqlitePool,
    id: &str,
    ip: &str,
    port: u16,
) -> sqlx::Result<()> {
    let now = chrono::Utc::now().timestamp();
    sqlx::query(
        "UPDATE devices SET mdns_ip = ?, mdns_seen_at = ?, port = ? WHERE id = ?",
    )
    .bind(ip)
    .bind(now)
    .bind(port as i64)
    .bind(id)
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
        "UPDATE devices SET ip = ?, mdns_ip = NULL, mdns_seen_at = NULL, port = 49152 WHERE id = ?",
    )
    .bind(ip)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// 手机自动上报的直连候选地址：主地址写 ip、备选写 mdns_ip
/// （沿用既有 fallback 字段，不加迁移），同时刷新 last_seen。
/// 与管理员手动改 IP 不同，这里不清 mDNS、不重置配对端口；
/// 没有备选时保留原 fallback，避免一次只拿到 Wi-Fi 地址就
/// 把还能用的备选地址抹掉。
pub async fn update_device_reported_endpoint(
    pool: &SqlitePool,
    id: &str,
    ip: &str,
    fallback_ip: Option<&str>,
) -> sqlx::Result<()> {
    let now = chrono::Utc::now().timestamp();
    sqlx::query(
        "UPDATE devices SET ip = ?, \
         mdns_ip = COALESCE(?, mdns_ip), \
         mdns_seen_at = CASE WHEN ? IS NULL THEN mdns_seen_at ELSE ? END, \
         last_seen = ? WHERE id = ?",
    )
    .bind(ip)
    .bind(fallback_ip)
    .bind(fallback_ip)
    .bind(now)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn clear_device_mdns(pool: &SqlitePool, id: &str) -> sqlx::Result<()> {
    sqlx::query("UPDATE devices SET mdns_ip = NULL, mdns_seen_at = NULL, port = 49152 WHERE id = ?")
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
pub async fn delete_device(
    pool: &SqlitePool,
    id: &str,
    outer_claim: &[DeletionClaim],
) -> sqlx::Result<()> {
    // IMMEDIATE: the identifier read (REV-11: it was read before
    // the transaction, so a row replaced in between made the
    // UDID-scoped deletes hit the wrong identity), the active-job
    // check and the delete must not interleave with a concurrent
    // job insert (deferred tx would only take the write lock at
    // the first DELETE).
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let udid: Option<String> = sqlx::query_scalar("SELECT udid FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    // Claim against new signing admissions for the whole delete
    // (REV-06), keyed by the identifier read inside this
    // transaction. The handler's outer claim covers the keys it
    // proved; any current-identity key it does not cover (stale
    // snapshot UDID, or no outer claim at all) must be won
    // exclusively here or the delete refuses.
    let _claim = acquire_delete_claim(
        &device_claim_keys(id, udid.as_deref()),
        outer_claim,
    )
    .ok_or_else(|| delete_claim_busy("这台设备"))?;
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
        let old_prefix =
            crate::server::sideload::account_storage_prefix_raw(&row.1);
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
pub async fn delete_account(
    pool: &SqlitePool,
    id: &str,
    outer_claim: &[DeletionClaim],
) -> sqlx::Result<()> {
    // IMMEDIATE + identifier read inside the transaction (REV-11,
    // see delete_device): the storage-prefix delete must target
    // the identity the row holds at delete time, not a stale read.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let apple_id: Option<String> =
        sqlx::query_scalar("SELECT apple_id FROM apple_accounts WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let _claim = acquire_delete_claim(&account_claim_keys(id), outer_claim)
        .ok_or_else(|| delete_claim_busy("这个账号"))?;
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

pub async fn delete_app(
    pool: &SqlitePool,
    app_id: &str,
    outer_claim: &[DeletionClaim],
) -> sqlx::Result<()> {
    // Check + delete in one transaction: a job inserted between
    // them would otherwise be cascade-deleted under its worker.
    // IMMEDIATE: the active-job check and the delete must not
    // interleave with a concurrent job insert (deferred tx would
    // only take the write lock at the first DELETE).
    // Exclusive claim (REV-06): entry points without a handler
    // claim (scheduler/reconcile prune) must win it themselves
    // instead of nesting under another deleter's fence.
    let _claim = acquire_delete_claim(&app_claim_keys(app_id), outer_claim)
        .ok_or_else(|| delete_claim_busy("这个应用"))?;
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
    // Deletion-claim fence (REV-06): resolve the app's device /
    // account / UDID and refuse while any of them (or the app) is
    // being deleted. Checked before AND after the insert: a claim
    // landing in between either saw this job as active (delete
    // refused) or is seen by the post-check, which removes the
    // just-inserted queued row instead of signing under a delete.
    let claim_keys = job_claim_keys(pool, app_id).await?;
    if deletion_claims::any_claimed(&claim_keys) {
        return Ok(false);
    }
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
    if result.rows_affected() > 0 {
        // Post-insert recheck against freshly resolved keys too:
        // the app may have been repointed at another
        // device/account between the pre-check and the insert,
        // and a claim on the new identity must also revoke this
        // admission.
        let mut keys = claim_keys;
        if let Ok(current) = job_claim_keys(pool, app_id).await {
            for key in current {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        if deletion_claims::any_claimed(&keys) {
            // Revoke the just-inserted row. A cleanup failure is
            // NOT ignorable: leaving the queued row would sign
            // under the deletion, so retry bounded and report the
            // failure to the caller instead of a clean `false`.
            delete_queued_job_row(pool, id).await?;
            return Ok(false);
        }
    }
    Ok(result.rows_affected() > 0)
}

/// Delete a still-queued job row, retrying transient failures.
/// Ok only once the row is confirmed gone (or no longer queued —
/// then it was taken by a worker and the caller must hear about
/// it, which the error path does). Used to revoke an admission a
/// deletion claim landed on top of.
async fn delete_queued_job_row(pool: &SqlitePool, id: &str) -> sqlx::Result<()> {
    let mut last_err: Option<sqlx::Error> = None;
    for attempt in 0..4u32 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(
                50 * u64::from(attempt),
            ))
            .await;
        }
        match sqlx::query("DELETE FROM jobs WHERE id = ? AND status = 'queued'")
            .bind(id)
            .execute(pool)
            .await
        {
            Ok(done) if done.rows_affected() > 0 => return Ok(()),
            Ok(_) => {
                // Nothing deleted: confirm the row is really gone
                // rather than already running under a worker.
                match sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM jobs WHERE id = ?",
                )
                .bind(id)
                .fetch_one(pool)
                .await
                {
                    Ok(0) => return Ok(()),
                    Ok(_) => {
                        return Err(sqlx::Error::Protocol(format!(
                            "任务 {id} 已不在排队状态，无法撤销准入"
                        )));
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        sqlx::Error::Protocol(format!("任务 {id} 撤销删除失败"))
    }))
}

/// Claim keys covering one app's signing identity (app, device,
/// UDID, account) for the deletion fence in `insert_job`.
async fn job_claim_keys(pool: &SqlitePool, app_id: &str) -> sqlx::Result<Vec<String>> {
    let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT a.device_id, a.account_id, d.udid FROM apps a \
         LEFT JOIN devices d ON d.id = a.device_id WHERE a.id = ?",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    let mut keys = app_claim_keys(app_id);
    if let Some((device_id, account_id, udid)) = row {
        keys.extend(device_claim_keys(&device_id, udid.as_deref()));
        if let Some(account_id) = account_id {
            keys.extend(account_claim_keys(&account_id));
        }
    }
    Ok(keys)
}

/// Prune terminal scheduler jobs (REV-14): the jobs table grew
/// forever (one row per install/refresh, error text included).
/// Terminal rows older than 30 days are deleted; queued/running
/// rows are never touched. The queue page shows the newest 20 and
/// refresh-failure reporting looks back 7 days, so 30 days keeps
/// both intact. Returns rows deleted.
pub async fn prune_terminal_jobs(pool: &SqlitePool, now_ts: i64) -> sqlx::Result<u64> {
    let cutoff = now_ts - 30 * 86400;
    let result = sqlx::query(
        "DELETE FROM jobs WHERE status IN ('done', 'failed', 'cancelled') \
         AND COALESCE(finished_at, started_at, 0) < ? \
         AND COALESCE(finished_at, started_at, 0) > 0",
    )
    .bind(cutoff)
    .execute(pool)
    .await?;
    // Terminal rows with no timestamps at all (legacy/imported)
    // would otherwise live forever; bound the table by count too,
    // keeping the newest 1000 terminal rows.
    let result2 = sqlx::query(
        "DELETE FROM jobs WHERE status IN ('done', 'failed', 'cancelled') \
         AND id NOT IN (SELECT id FROM jobs \
                        WHERE status IN ('done', 'failed', 'cancelled') \
                        ORDER BY rowid DESC LIMIT 1000)",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected() + result2.rows_affected())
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

/// Cancel a queued job (CAS queued -> cancelled). Returns the
/// job's status after the attempt: "cancelled" when this call
/// cancelled it, "running" when a worker owns it (caller flags
/// the in-process cancel registry; the worker stops at its next
/// checkpoint), the terminal status when already finished, or
/// None when no such job exists.
pub async fn cancel_queued_job(
    pool: &SqlitePool,
    id: &str,
) -> sqlx::Result<Option<String>> {
    let now = chrono::Utc::now().timestamp();
    let result = sqlx::query(
        "UPDATE jobs SET status = 'cancelled', error = '用户取消', finished_at = ? \
         WHERE id = ? AND status = 'queued'",
    )
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    if result.rows_affected() > 0 {
        return Ok(Some("cancelled".to_string()));
    }
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(status)
}

/// Delete a terminal job row. Active jobs are never deleted.
pub async fn delete_terminal_job(pool: &SqlitePool, id: &str) -> sqlx::Result<bool> {
    let result = sqlx::query(
        "DELETE FROM jobs WHERE id = ? AND status IN ('done', 'failed', 'cancelled')",
    )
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
        // Terminal writes only land on a non-terminal row: a job
        // already done/failed (stuck-reclaim, panic supervisor,
        // enqueue failure racing completion) must not be
        // overwritten by a late writer. Dynamic query, not
        // query!, so the .sqlx offline metadata stays valid.
        sqlx::query(
            "UPDATE jobs SET status = ?, error = ?, finished_at = ? \
             WHERE id = ? AND status IN ('queued', 'running')",
        )
        .bind(status)
        .bind(error)
        .bind(now)
        .bind(id)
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

#[cfg(test)]
mod tests {
    use super::*;

    async fn migrated_pool() -> SqlitePool {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    async fn seed_app(pool: &SqlitePool, suffix: &str) -> (String, String, String) {
        let device_id = format!("dev-{suffix}");
        let account_id = format!("acc-{suffix}");
        let app_id = format!("app-{suffix}");
        sqlx::query(
            "INSERT INTO devices (id, name, udid, ip, pairing_blob) \
             VALUES (?, 'd', ?, '127.0.0.1', X'01')",
        )
        .bind(&device_id)
        .bind(format!("00008110-001A2B3C4D5E6F{suffix}"))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO apple_accounts (id, apple_id, session_blob) \
             VALUES (?, ?, X'01')",
        )
        .bind(&account_id)
        .bind(format!("user{suffix}@example.com"))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO apps (id, device_id, bundle_id, display_name, account_id) \
             VALUES (?, ?, 'com.example.app', 'App', ?)",
        )
        .bind(&app_id)
        .bind(&device_id)
        .bind(&account_id)
        .execute(pool)
        .await
        .unwrap();
        (device_id, account_id, app_id)
    }

    #[tokio::test]
    async fn cancel_and_delete_job_lifecycle() {
        let pool = migrated_pool().await;
        let (_d, _a, app_id) = seed_app(&pool, "cancel").await;
        assert!(insert_job(&pool, "job-q", &app_id, "refresh")
            .await
            .unwrap());
        // Queued: cancel lands, claim then refuses, delete works.
        assert_eq!(
            cancel_queued_job(&pool, "job-q").await.unwrap().as_deref(),
            Some("cancelled")
        );
        assert!(!claim_job(&pool, "job-q").await.unwrap());
        assert!(delete_terminal_job(&pool, "job-q").await.unwrap());
        assert_eq!(cancel_queued_job(&pool, "job-q").await.unwrap(), None);
        // Running: cancel reports running (registry path), delete
        // refuses while active.
        assert!(insert_job(&pool, "job-r", &app_id, "refresh")
            .await
            .unwrap());
        assert!(claim_job(&pool, "job-r").await.unwrap());
        assert_eq!(
            cancel_queued_job(&pool, "job-r").await.unwrap().as_deref(),
            Some("running")
        );
        assert!(!delete_terminal_job(&pool, "job-r").await.unwrap());
        update_job_status(&pool, "job-r", "cancelled", Some("用户取消"))
            .await
            .unwrap();
        assert!(delete_terminal_job(&pool, "job-r").await.unwrap());
    }

    #[test]
    fn production_pool_bounds_are_explicit_and_bounded() {
        // SRV-N2 regression: the pool must not silently fall back
        // to sqlx defaults (30s acquire) again. Acquire stays at
        // or under the DbStorage 10s total budget; connections
        // stay bounded but enough for WAL readers + worker.
        assert!(POOL_ACQUIRE_TIMEOUT <= std::time::Duration::from_secs(10));
        assert!((4..=16).contains(&POOL_MAX_CONNECTIONS));
    }

    #[tokio::test]
    async fn terminal_job_status_is_not_overwritten() {
        // Late writers (stuck reclaim / panic supervisor) must
        // not resurrect or flip an already-terminal job.
        let pool = migrated_pool().await;
        let (_d, _a, app_id) = seed_app(&pool, "term").await;
        sqlx::query(
            "INSERT INTO jobs (id, app_id, kind, status) \
             VALUES ('job-term', ?, 'refresh', 'running')",
        )
        .bind(&app_id)
        .execute(&pool)
        .await
        .unwrap();
        update_job_status(&pool, "job-term", "done", None)
            .await
            .unwrap();
        update_job_status(&pool, "job-term", "failed", Some("late"))
            .await
            .unwrap();
        let status: String =
            sqlx::query_scalar("SELECT status FROM jobs WHERE id = 'job-term'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "done");
    }

    #[tokio::test]
    async fn insert_job_refused_under_deletion_claim() {
        let pool = migrated_pool().await;
        let (device_id, _account_id, app_id) = seed_app(&pool, "01").await;
        // Claim the device (as delete_device's handler does):
        // job admission for its app must refuse and write nothing.
        let claim = claim_deletion_exclusive(&device_claim_keys(&device_id, None))
            .expect("exclusive claim");
        assert!(claim_deletion_exclusive(&device_claim_keys(&device_id, None)).is_none());
        assert!(!insert_job(&pool, "job-1", &app_id, "refresh").await.unwrap());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        drop(claim);
        // After the claim releases, admission works again.
        assert!(insert_job(&pool, "job-2", &app_id, "refresh").await.unwrap());
    }

    #[tokio::test]
    async fn prune_terminal_jobs_bounds_table() {
        let pool = migrated_pool().await;
        let (_d, _a, app_id) = seed_app(&pool, "02").await;
        // One active job per app (unique index): running uses a
        // second app.
        let (_d2, _a2, app2_id) = seed_app(&pool, "02b").await;
        let now = 1_800_000_000i64;
        for (id, app, status, finished) in [
            ("old-done", &app_id, "done", now - 31 * 86400),
            ("recent-done", &app_id, "done", now - 86400),
            ("old-failed", &app_id, "failed", now - 40 * 86400),
            ("queued", &app_id, "queued", now - 90 * 86400),
            ("running", &app2_id, "running", now - 90 * 86400),
        ] {
            sqlx::query(
                "INSERT INTO jobs (id, app_id, kind, status, finished_at) \
                 VALUES (?, ?, 'refresh', ?, ?)",
            )
            .bind(id)
            .bind(app)
            .bind(status)
            .bind(finished)
            .execute(&pool)
            .await
            .unwrap();
        }
        let pruned = prune_terminal_jobs(&pool, now).await.unwrap();
        assert_eq!(pruned, 2);
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT id FROM jobs ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec!["queued", "recent-done", "running"]);
    }

    #[tokio::test]
    async fn prune_terminal_jobs_count_cap_keeps_newest_1000() {
        // REV-14 cap path: >1000 recent terminal rows (none old
        // enough for the age prune) still bound the table.
        let pool = migrated_pool().await;
        let (_d, _a, app_id) = seed_app(&pool, "06").await;
        let now = 1_800_000_000i64;
        for i in 0..1005 {
            sqlx::query(
                "INSERT INTO jobs (id, app_id, kind, status, finished_at) \
                 VALUES (?, ?, 'refresh', 'done', ?)",
            )
            .bind(format!("cap-{i:04}"))
            .bind(&app_id)
            .bind(now - 60)
            .execute(&pool)
            .await
            .unwrap();
        }
        let pruned = prune_terminal_jobs(&pool, now).await.unwrap();
        assert_eq!(pruned, 5);
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT id FROM jobs ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining.len(), 1000);
        assert_eq!(remaining.first().map(|s| s.as_str()), Some("cap-0005"));
        assert_eq!(remaining.last().map(|s| s.as_str()), Some("cap-1004"));
    }

    #[tokio::test]
    async fn delete_account_uses_current_identifier() {
        // REV-11 account path: storage cleanup targets the
        // account identity at delete time; another account's
        // scoped rows survive.
        let pool = migrated_pool().await;
        let (_d, account_id, _app) = seed_app(&pool, "07").await;
        let apple_id: String =
            sqlx::query_scalar("SELECT apple_id FROM apple_accounts WHERE id = ?")
                .bind(&account_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let mine = format!(
            "{}/cert",
            crate::server::sideload::account_storage_prefix(&apple_id)
        );
        let other = format!(
            "{}/cert",
            crate::server::sideload::account_storage_prefix("other@example.com")
        );
        for key in [&mine, &other] {
            sqlx::query("INSERT INTO sideload_storage (key, value) VALUES (?, 'v')")
                .bind(key)
                .execute(&pool)
                .await
                .unwrap();
        }
        delete_account(&pool, &account_id, &[]).await.unwrap();
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT key FROM sideload_storage")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec![other]);
    }

    #[tokio::test]
    async fn delete_device_uses_current_identifier() {
        // REV-11: UDID-scoped cleanup must target the row's
        // identifier at delete time. Seed pairings for the current
        // UDID and for a different UDID; only the current one goes.
        let pool = migrated_pool().await;
        let (device_id, _a, _app) = seed_app(&pool, "03").await;
        let udid: String = sqlx::query_scalar("SELECT udid FROM devices WHERE id = ?")
            .bind(&device_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        for u in [&udid, "00008110-001A2B3C4D5E6F99"] {
            sqlx::query(
                "INSERT INTO device_pairings (udid, pairing_type, pairing_blob, updated_at) \
                 VALUES (?, 'lockdown', X'01', 1)",
            )
            .bind(u)
            .execute(&pool)
            .await
            .unwrap();
        }
        delete_device(&pool, &device_id, &[]).await.unwrap();
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT udid FROM device_pairings")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec!["00008110-001A2B3C4D5E6F99"]);
    }

    #[tokio::test]
    async fn delete_entry_points_are_exclusive_without_outer_claim() {
        // REV-06: scheduler/reconcile deletes carry no handler
        // claim; they must win the exclusive claim themselves
        // instead of nesting under another deleter's fence.
        let pool = migrated_pool().await;
        let (device_id, account_id, app_id) = seed_app(&pool, "04").await;
        let udid: String = sqlx::query_scalar("SELECT udid FROM devices WHERE id = ?")
            .bind(&device_id)
            .fetch_one(&pool)
            .await
            .unwrap();

        let app_claim = claim_deletion_exclusive(&app_claim_keys(&app_id)).unwrap();
        assert!(delete_app(&pool, &app_id, &[]).await.is_err());
        // The same delete with the covering outer claim proceeds.
        delete_app(&pool, &app_id, std::slice::from_ref(&app_claim))
            .await
            .unwrap();
        drop(app_claim);

        let account_claim =
            claim_deletion_exclusive(&account_claim_keys(&account_id)).unwrap();
        assert!(delete_account(&pool, &account_id, &[]).await.is_err());
        drop(account_claim);

        // A claim on the current UDID alone (stale-snapshot
        // handler) blocks a no-outer-claim device delete.
        let udid_claim =
            claim_deletion_exclusive(&[format!("udid:{udid}")]).unwrap();
        assert!(delete_device(&pool, &device_id, &[]).await.is_err());
        drop(udid_claim);
        delete_device(&pool, &device_id, &[]).await.unwrap();
    }

    #[tokio::test]
    async fn claim_device_deletion_covers_current_udid() {
        let pool = migrated_pool().await;
        let (device_id, _a, _app) = seed_app(&pool, "05").await;
        let (claims, row) = claim_device_deletion(&pool, &device_id)
            .await
            .unwrap()
            .expect("first claim wins");
        let row = row.expect("row present");
        // Both keys fenced: admission checks see the claim, and a
        // second deletion attempt is refused while held.
        assert!(deletion_claimed(&format!("device:{device_id}")));
        assert!(deletion_claimed(&format!("udid:{}", row.udid)));
        assert!(claim_device_deletion(&pool, &device_id)
            .await
            .unwrap()
            .is_none());
        // The covered delete proceeds under these claims.
        delete_device(&pool, &device_id, &claims).await.unwrap();
        drop(claims);
        assert!(!deletion_claimed(&format!("udid:{}", row.udid)));
        // Missing row: claims still returned, row is None.
        let (_claims, row) = claim_device_deletion(&pool, &device_id)
            .await
            .unwrap()
            .expect("claim after delete");
        assert!(row.is_none());
    }

    #[tokio::test]
    async fn insert_job_cleanup_delete_failure_is_reported() {
        // The revoke-cleanup must not swallow failures: against a
        // pool missing the jobs table it reports Err after its
        // bounded retries instead of a clean Ok.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        assert!(delete_queued_job_row(&pool, "job-x").await.is_err());
        // With the table present: queued row removed, missing row
        // is Ok (already gone), running row is an explicit error.
        sqlx::query("CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO jobs VALUES ('q', 'queued'), ('r', 'running')")
            .execute(&pool)
            .await
            .unwrap();
        delete_queued_job_row(&pool, "q").await.unwrap();
        delete_queued_job_row(&pool, "absent").await.unwrap();
        assert!(delete_queued_job_row(&pool, "r").await.is_err());
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT id FROM jobs ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec!["r"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_insert_job_and_delete_app_never_orphans_job() {
        // Race admission against deletion repeatedly: either the
        // job lands first (delete refused as active) or the delete
        // lands first (admission refused/revoked). A queued job
        // row for a deleted app must never survive.
        for round in 0..10 {
            let path = std::env::temp_dir().join(format!(
                "sb-db-race-{}-{round}.db",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(4)
                .connect(&format!("sqlite://{}?mode=rwc", path.display()))
                .await
                .unwrap();
            sqlx::migrate!("./migrations").run(&pool).await.unwrap();
            let (_d, _a, app_id) = seed_app(&pool, &format!("r{round}")).await;
            let insert_pool = pool.clone();
            let insert_app = app_id.clone();
            let insert = tokio::spawn(async move {
                insert_job(&insert_pool, "job-race", &insert_app, "refresh").await
            });
            let delete_pool = pool.clone();
            let delete_app_id = app_id.clone();
            let delete = tokio::spawn(async move {
                delete_app(&delete_pool, &delete_app_id, &[]).await
            });
            let inserted = insert.await.unwrap().unwrap();
            let deleted = delete.await.unwrap().is_ok();
            let app_left: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE id = ?")
                    .bind(&app_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let job_left: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE id = 'job-race'")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert!(
                !(deleted && job_left > 0),
                "round {round}: deleted app left a queued job"
            );
            assert!(
                !(inserted && app_left == 0 && job_left > 0),
                "round {round}: admitted job orphaned"
            );
            pool.close().await;
            let _ = std::fs::remove_file(&path);
        }
    }
}
