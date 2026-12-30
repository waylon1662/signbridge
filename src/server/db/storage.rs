use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use base64::prelude::*;
use isideload::util::storage::SideloadingStorage;
use sqlx::SqlitePool;

use crate::server::crypto::{ctx_storage, Crypto};

/// Sideload storage backed by SQLite, scoped per account prefix.
/// Values (anisette state, cached xcode token, signing certificate
/// and private key material) are AES-GCM encrypted at rest with the
/// server secret (AAD-bound to the storage key), stored as
/// `enc:v1:<base64>`. Legacy plaintext / no-AAD rows are read as-is
/// and re-encrypted on next write.
///
/// The cache is shared process-wide per prefix: two DbStorage
/// instances for the same account can no longer hold divergent
/// snapshots and write stale values back over each other.
pub struct DbStorage {
    prefix: String,
    pool: SqlitePool,
    crypto: Crypto,
    cache: Arc<Mutex<SharedCache>>,
}

/// Shared cache with per-key versions and a generation counter.
/// A write that times out may still run later on the blocking
/// worker; it must not resurrect a value a newer delete/store
/// already replaced, so every mutation bumps the key version
/// first and the queued job re-checks it before touching SQL.
#[derive(Default)]
struct SharedCache {
    values: HashMap<String, String>,
    versions: HashMap<String, u64>,
    generation: u64,
    /// N1 revoked-key quarantine, keyed by scoped key. The value
    /// is the SHA-256 hex of the quarantined plaintext, or None
    /// when the plaintext could not be determined (undecodable
    /// row) and therefore every value under the key is blocked.
    /// A hash-bound entry blocks exactly the revoked key material
    /// while letting a freshly issued key (different plaintext)
    /// be stored and served under the same scoped key.
    quarantined: HashMap<String, Option<String>>,
}

impl SharedCache {
    fn bump(&mut self, key: &str) -> (u64, u64) {
        let v = self.versions.entry(key.to_string()).or_insert(0);
        *v += 1;
        (*v, self.generation)
    }
    fn version_of(&self, key: &str) -> u64 {
        self.versions.get(key).copied().unwrap_or(0)
    }
    /// True when `plain` under `scoped_key` is quarantined
    /// revoked material and must never be served or re-stored.
    fn quarantine_blocks(&self, scoped_key: &str, plain: &str) -> bool {
        match self.quarantined.get(scoped_key) {
            None => false,
            Some(None) => true,
            Some(Some(digest)) => *digest == value_digest(plain),
        }
    }
}

/// SHA-256 hex of a storage plaintext; binds a quarantine marker
/// to one exact key value without storing the value itself.
fn value_digest(plain: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(plain.as_bytes()))
}

const ENC_PREFIX: &str = "enc:v1:";

/// SRV-N3: the registry holds Weak references, so a prefix's
/// cache (values + versions + quarantine) is freed once the last
/// DbStorage instance / queued write job / background retry
/// holding it drops, instead of accumulating one entry per
/// account ever seen for the process life. This cannot split
/// the cache: while any holder is alive, upgrade() returns that
/// same object to every caller (registration happens under the
/// registry lock), and everything that must observe a mutation
/// holds an Arc — write jobs and delete retries capture a clone,
/// load() holds one across its query. State that must outlive
/// all instances is durable anyway: values and revoked-key
/// quarantine markers live in sideload_storage and load()
/// re-derives both. Dead entries are pruned opportunistically
/// on each lookup (account count is tiny).
fn shared_cache_registry() -> &'static Mutex<HashMap<String, Weak<Mutex<SharedCache>>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Weak<Mutex<SharedCache>>>>> =
        OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn shared_cache(prefix: &str) -> Arc<Mutex<SharedCache>> {
    let mut map = shared_cache_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(cache) = map.get(prefix).and_then(|weak| weak.upgrade()) {
        return cache;
    }
    let cache = Arc::new(Mutex::new(SharedCache::default()));
    map.insert(prefix.to_string(), Arc::downgrade(&cache));
    cache
}

/// The live cache for `prefix`, if any instance currently holds
/// one. Eviction paths use this instead of shared_cache() so
/// evicting an account nobody has loaded does not resurrect a
/// registry entry just to clear it; with no live holder there
/// is nothing serving stale values, and the next load() reads
/// the post-deletion DB truth.
fn shared_cache_existing(prefix: &str) -> Option<Arc<Mutex<SharedCache>>> {
    let mut map = shared_cache_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    map.get(prefix).and_then(|weak| weak.upgrade())
}

/// Drop the shared cache for a prefix (account deleted) so no
/// instance keeps serving removed values. Quarantine entries go
/// too: the account's rows (marker included) were deleted in the
/// same transaction, and an unknown-digest entry must not block
/// a future account reusing this prefix forever.
pub fn evict_storage_cache(prefix: &str) {
    // No live holder: nothing can serve the removed values and
    // the next load() re-reads the DB; do not create an entry
    // just to clear it (SRV-N3). A load in flight holds an Arc,
    // so it is found here and its generation check discards the
    // pre-deletion snapshot.
    if let Some(cache) = shared_cache_existing(prefix) {
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.generation += 1;
        guard.values.clear();
        guard.quarantined.clear();
    }
}

/// Remove one scoped key from the shared cache (DB row already
/// deleted by the caller).
pub fn evict_storage_key(scoped_key: &str) {
    if let Some((prefix, _)) = scoped_key.split_once('/') {
        if let Some(cache) = shared_cache_existing(prefix) {
            let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.bump(scoped_key);
            guard.values.remove(scoped_key);
        }
    }
}

fn decode_value(crypto: &Crypto, key: &str, value: &str) -> Option<String> {
    match value.strip_prefix(ENC_PREFIX) {
        Some(encoded) => BASE64_STANDARD
            .decode(encoded)
            .ok()
            .and_then(|bytes| crypto.decrypt_with_context(&ctx_storage(key), &bytes).ok())
            .and_then(|plain| String::from_utf8(plain).ok()),
        None => Some(value.to_string()),
    }
}

fn encode_value(crypto: &Crypto, key: &str, value: &str) -> String {
    format!(
        "{ENC_PREFIX}{}",
        BASE64_STANDARD.encode(crypto.encrypt_with_context(&ctx_storage(key), value.as_bytes()))
    )
}

// ---------------------------------------------------------------------------
// N1: revoked certificate private-key quarantine.
//
// Revoking a certificate remotely and deleting the local private
// key are two systems with no shared transaction. The old code
// deleted the key row with the SQL error swallowed (`let _ =`),
// so a transient DB failure left the revoked key row in place
// and the next retrieve re-read and served it again.
//
// Fail-closed protocol, mirroring the sign-job tombstone
// (REV-15) but without a schema change: the marker is a row in
// sideload_storage itself, next to the key it quarantines.
//
// 1. prepare (BEFORE any remote revocation): read the current
//    key value, quarantine it in the shared cache, and persist
//    a marker row bound to the value's digest. If the marker
//    cannot be persisted, the caller must abort before revoking
//    anything remotely — there is then no state in which a
//    revoked key can be served, in-process or after a restart
//    (load() re-derives the quarantine from the marker row).
// 2. delete (a revocation landed): delete the key row and
//    verify it is gone; errors are reported, never swallowed,
//    and a background retry keeps deleting while the quarantine
//    keeps the value unservable. A digest-bound marker is left
//    in place as a denylist entry for that exact key material;
//    a fresh key under the same scoped key has a different
//    digest and works normally.
// 3. rollback (every revocation definitively failed): remove
//    or restore the marker and lift the quarantine, so the
//    still-valid key keeps working. If that cleanup fails the
//    quarantine stays (fail-closed) and retries in background.
// ---------------------------------------------------------------------------

const REVOKED_MARKER_SUFFIX: &str = ".revoked";
const REVOKED_MARKER_PREFIX: &str = "revoked:v1:";

fn revoked_marker_key(scoped_key: &str) -> String {
    format!("{scoped_key}{REVOKED_MARKER_SUFFIX}")
}

fn is_revoked_marker_key(scoped_key: &str) -> bool {
    scoped_key.ends_with(REVOKED_MARKER_SUFFIX)
}

/// Marker plaintext -> quarantine digest. Outer None = malformed
/// marker (callers treat it as block-everything, fail-closed);
/// inner None = digest unknown at prepare time.
fn parse_revoked_marker(plain: &str) -> Option<Option<String>> {
    let rest = plain.strip_prefix(REVOKED_MARKER_PREFIX)?;
    if rest == "unknown" {
        return Some(None);
    }
    if rest.len() == 64 && rest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(Some(rest.to_ascii_lowercase()));
    }
    None
}

fn revoked_marker_plain(digest: &Option<String>) -> String {
    match digest {
        Some(digest) => format!("{REVOKED_MARKER_PREFIX}{digest}"),
        None => format!("{REVOKED_MARKER_PREFIX}unknown"),
    }
}

/// One prepared quarantine (see protocol above). Opaque to the
/// caller except for `pre_existing`: a marker for this exact key
/// value was already persisted before this run, i.e. an earlier
/// revocation run was interrupted after preparing — the key must
/// be treated as already-revoked material, never rolled back.
#[derive(Clone)]
pub struct RevokedKeyQuarantine {
    scoped_key: String,
    marker_key: String,
    /// Encoded marker row this run wrote; conditional cleanup
    /// compares against it so a newer prepare's marker is never
    /// removed or restored over by an older run's retry.
    marker_encoded: String,
    digest: Option<String>,
    pre_existing: bool,
    /// Marker row present before this run (stale denylist entry
    /// for an older key value), restored on rollback.
    previous_marker_encoded: Option<String>,
    previous_digest: Option<Option<String>>,
}

impl RevokedKeyQuarantine {
    pub fn pre_existing(&self) -> bool {
        self.pre_existing
    }
}

fn quarantine_cache(scoped_key: &str) -> Option<Arc<Mutex<SharedCache>>> {
    scoped_key
        .split_once('/')
        .map(|(prefix, _)| shared_cache(prefix))
}

/// Step 1: quarantine the current value of `scoped_key` in the
/// shared cache and persist its marker row. On error the caller
/// must not revoke anything remotely; the in-memory quarantine
/// is rolled back here when possible, and stays (fail-closed)
/// when even the rollback cannot be persisted.
pub async fn prepare_revoked_key_quarantine(
    pool: &SqlitePool,
    crypto: &Crypto,
    scoped_key: &str,
) -> Result<RevokedKeyQuarantine, String> {
    let marker_key = revoked_marker_key(scoped_key);
    let cache = quarantine_cache(scoped_key)
        .ok_or_else(|| "私钥存储键格式不对".to_string())?;

    let read_row = |key: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT value FROM sideload_storage WHERE key = ?",
            )
            .bind(&key)
            .fetch_optional(&pool)
            .await
            .map_err(|e| format!("读取私钥存储失败：{e}"))
        }
    };
    let current_row = read_row(scoped_key.to_string()).await?;
    let previous_marker_encoded = read_row(marker_key.clone()).await?;
    // A previous marker that cannot be decoded/parsed is
    // block-everything (inner None), matching load().
    let previous_digest = previous_marker_encoded.as_deref().map(|encoded| {
        decode_value(crypto, &marker_key, encoded)
            .and_then(|plain| parse_revoked_marker(&plain))
            .unwrap_or(None)
    });

    // Digest of the value being quarantined: DB row first, then
    // the shared cache (a value can be cached while its row is
    // already gone; retrieve would still serve it from cache).
    let cached_plain = {
        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.values.get(scoped_key).cloned()
    };
    let digest = match &current_row {
        Some(encoded) => decode_value(crypto, scoped_key, encoded)
            .map(|plain| value_digest(&plain)),
        None => cached_plain.as_deref().map(value_digest),
    };
    let pre_existing = match (&previous_digest, &digest) {
        (Some(previous), Some(current)) => previous.as_ref() == Some(current),
        (Some(None), None) => true,
        _ => false,
    };

    let marker_encoded = encode_value(crypto, &marker_key, &revoked_marker_plain(&digest));
    let prepared = RevokedKeyQuarantine {
        scoped_key: scoped_key.to_string(),
        marker_key: marker_key.clone(),
        marker_encoded: marker_encoded.clone(),
        digest: digest.clone(),
        pre_existing,
        previous_marker_encoded,
        previous_digest,
    };

    // In-memory quarantine first (immediate, in-process), with
    // version bumps so in-flight stores/loads of the old value
    // are superseded and cannot resurrect it.
    {
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.bump(scoped_key);
        guard.bump(&marker_key);
        guard.values.remove(scoped_key);
        guard
            .quarantined
            .insert(scoped_key.to_string(), digest.clone());
    }

    let persisted = sqlx::query(
        "INSERT INTO sideload_storage (key, value) VALUES (?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(&marker_key)
    .bind(&marker_encoded)
    .execute(pool)
    .await;
    if let Err(e) = persisted {
        // No durable marker: revoking remotely now could leave a
        // revoked key servable after a restart. Roll the
        // in-memory quarantine back (nothing was revoked yet)
        // and make the caller abort. If the rollback itself
        // fails, the quarantine stays and retries in background.
        return match rollback_revoked_key_quarantine(pool, &prepared).await {
            Ok(()) => Err(format!(
                "隔离标记写入失败，已中止吊销（私钥未被吊销）：{e}"
            )),
            Err(rollback_err) => Err(format!(
                "隔离标记写入失败，已中止吊销（私钥未被吊销）；隔离回滚也失败，私钥保持隔离状态并后台重试：{e}；{rollback_err}"
            )),
        };
    }
    Ok(prepared)
}

/// One delete attempt for step 2. Success means the quarantined
/// value is provably no longer the row: absent, or replaced by
/// different-digest material. Anything else is an error the
/// caller reports while the quarantine keeps blocking service.
async fn delete_quarantined_revoked_key_once(
    pool: &SqlitePool,
    crypto: &Crypto,
    prepared: &RevokedKeyQuarantine,
) -> Result<(), String> {
    let row: Option<String> = sqlx::query_scalar(
        "SELECT value FROM sideload_storage WHERE key = ?",
    )
    .bind(&prepared.scoped_key)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("读取已吊销私钥行失败：{e}"))?;
    if let Some(encoded) = row {
        let replaced = match (&prepared.digest, decode_value(crypto, &prepared.scoped_key, &encoded)) {
            (Some(digest), Some(plain)) => value_digest(&plain) != *digest,
            _ => false,
        };
        if !replaced {
            // Conditional on the exact row read above: a fresh
            // key stored in between is never deleted here; the
            // verify read below re-checks the end state.
            sqlx::query("DELETE FROM sideload_storage WHERE key = ? AND value = ?")
                .bind(&prepared.scoped_key)
                .bind(&encoded)
                .execute(pool)
                .await
                .map_err(|e| format!("删除已吊销私钥失败：{e}"))?;
            let after: Option<String> = sqlx::query_scalar(
                "SELECT value FROM sideload_storage WHERE key = ?",
            )
            .bind(&prepared.scoped_key)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("核对已吊销私钥删除结果失败：{e}"))?;
            if let Some(after) = after {
                let replaced_after = match (
                    &prepared.digest,
                    decode_value(crypto, &prepared.scoped_key, &after),
                ) {
                    (Some(digest), Some(plain)) => value_digest(&plain) != *digest,
                    _ => false,
                };
                if !replaced_after {
                    return Err("已吊销私钥行删除后仍存在".to_string());
                }
            }
        }
    }
    if let Some(cache) = quarantine_cache(&prepared.scoped_key) {
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.bump(&prepared.scoped_key);
        if let Some(cached) = guard.values.get(&prepared.scoped_key).cloned() {
            if guard.quarantine_blocks(&prepared.scoped_key, &cached) {
                guard.values.remove(&prepared.scoped_key);
            }
        }
    }
    if prepared.digest.is_none() {
        // Unknown-digest marker blocks every future value, so it
        // must go once the row is provably deleted. A known
        // digest marker stays as a denylist entry for exactly
        // the revoked material.
        sqlx::query("DELETE FROM sideload_storage WHERE key = ? AND value = ?")
            .bind(&prepared.marker_key)
            .bind(&prepared.marker_encoded)
            .execute(pool)
            .await
            .map_err(|e| format!("清理私钥隔离标记失败：{e}"))?;
        if let Some(cache) = quarantine_cache(&prepared.scoped_key) {
            let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            if guard.quarantined.get(&prepared.scoped_key) == Some(&None) {
                guard.quarantined.remove(&prepared.scoped_key);
            }
        }
    }
    Ok(())
}

/// Step 2: delete the quarantined key row after a revocation
/// landed. Errors are returned (never swallowed) and a
/// background retry keeps attempting the delete; the quarantine
/// blocks serving in the meantime, across restarts via the
/// persisted marker.
pub async fn delete_quarantined_revoked_key(
    pool: &SqlitePool,
    crypto: &Crypto,
    prepared: &RevokedKeyQuarantine,
) -> Result<(), String> {
    match delete_quarantined_revoked_key_once(pool, crypto, prepared).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let scheduled =
                schedule_revoked_key_cleanup(pool.clone(), crypto.clone(), prepared.clone());
            Err(format!(
                "{e}；已吊销私钥保持隔离、不会被供出{}",
                if scheduled {
                    "，后台将重试删除"
                } else {
                    "，但后台重试线程启动失败，需重新执行吊销清理"
                }
            ))
        }
    }
}

/// One rollback attempt for step 3: restore/remove the marker
/// row (conditional on this run's marker still being current)
/// and lift/restore the in-memory quarantine to match.
async fn rollback_revoked_key_quarantine_once(
    pool: &SqlitePool,
    prepared: &RevokedKeyQuarantine,
) -> Result<(), String> {
    let affected = match &prepared.previous_marker_encoded {
        Some(previous) => {
            sqlx::query(
                "UPDATE sideload_storage SET value = ? WHERE key = ? AND value = ?",
            )
            .bind(previous)
            .bind(&prepared.marker_key)
            .bind(&prepared.marker_encoded)
            .execute(pool)
            .await
        }
        None => {
            sqlx::query("DELETE FROM sideload_storage WHERE key = ? AND value = ?")
                .bind(&prepared.marker_key)
                .bind(&prepared.marker_encoded)
                .execute(pool)
                .await
        }
    }
    .map_err(|e| format!("回滚私钥隔离标记失败：{e}"))?
    .rows_affected();
    if affected == 0 {
        // A newer prepare owns the marker now; its quarantine
        // must not be lifted by this older run. Check whether
        // the marker row is simply already gone (rollback goal
        // reached) or was replaced (leave everything alone).
        let current: Option<String> = sqlx::query_scalar(
            "SELECT value FROM sideload_storage WHERE key = ?",
        )
        .bind(&prepared.marker_key)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("核对私钥隔离标记失败：{e}"))?;
        if current.is_some() {
            return Ok(());
        }
    }
    if let Some(cache) = quarantine_cache(&prepared.scoped_key) {
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        // Only touch the entry if it is still this run's; a
        // newer quarantine (different digest) stays in force.
        if guard.quarantined.get(&prepared.scoped_key) == Some(&prepared.digest) {
            match &prepared.previous_digest {
                Some(previous) => {
                    guard
                        .quarantined
                        .insert(prepared.scoped_key.clone(), previous.clone());
                }
                None => {
                    guard.quarantined.remove(&prepared.scoped_key);
                }
            }
        }
        guard.bump(&prepared.scoped_key);
        guard.bump(&prepared.marker_key);
    }
    Ok(())
}

/// Step 3: every revocation definitively failed, so the key is
/// still valid — lift the quarantine. Cleanup errors are
/// returned and retried in background; until they succeed the
/// key stays quarantined (fail-closed, availability only).
pub async fn rollback_revoked_key_quarantine(
    pool: &SqlitePool,
    prepared: &RevokedKeyQuarantine,
) -> Result<(), String> {
    match rollback_revoked_key_quarantine_once(pool, prepared).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let scheduled = schedule_revoked_key_rollback(pool.clone(), prepared.clone());
            Err(format!(
                "{e}；私钥保持隔离状态{}",
                if scheduled {
                    "，后台将重试回滚"
                } else {
                    "，但后台重试线程启动失败"
                }
            ))
        }
    }
}

/// Background delete retry for a quarantined revoked key whose
/// foreground delete failed. Bounded like the other storage
/// background cleanups (~10 minutes); the persisted marker keeps
/// the value unservable even if this gives up or the process
/// restarts first. Returns false when the thread cannot spawn.
fn schedule_revoked_key_cleanup(
    pool: SqlitePool,
    crypto: Crypto,
    prepared: RevokedKeyQuarantine,
) -> bool {
    let spawned = std::thread::Builder::new()
        .name("sb-revoked-key-cleanup".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!("revoked-key cleanup runtime failed: {e}");
                    return;
                }
            };
            rt.block_on(async move {
                for attempt in 0..300u32 {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    if delete_quarantined_revoked_key_once(&pool, &crypto, &prepared)
                        .await
                        .is_ok()
                    {
                        return;
                    }
                }
                tracing::error!(
                    "revoked-key cleanup for {} gave up; quarantine marker remains, value stays unservable",
                    crate::server::auth::mask_tail(&prepared.scoped_key)
                );
            });
        });
    if let Err(e) = &spawned {
        tracing::error!("revoked-key cleanup thread spawn failed: {e}");
    }
    spawned.is_ok()
}

/// Background rollback retry; same bounds and honesty rules as
/// the cleanup retry. Conditional marker handling inside
/// `rollback_revoked_key_quarantine_once` keeps an older run's
/// retry from lifting a newer run's quarantine.
fn schedule_revoked_key_rollback(
    pool: SqlitePool,
    prepared: RevokedKeyQuarantine,
) -> bool {
    let spawned = std::thread::Builder::new()
        .name("sb-revoked-key-rollback".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!("revoked-key rollback runtime failed: {e}");
                    return;
                }
            };
            rt.block_on(async move {
                for attempt in 0..300u32 {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    if rollback_revoked_key_quarantine_once(&pool, &prepared)
                        .await
                        .is_ok()
                    {
                        return;
                    }
                }
                tracing::error!(
                    "revoked-key rollback for {} gave up; key stays quarantined",
                    crate::server::auth::mask_tail(&prepared.scoped_key)
                );
            });
        });
    if let Err(e) = &spawned {
        tracing::error!("revoked-key rollback thread spawn failed: {e}");
    }
    spawned.is_ok()
}

impl DbStorage {
    pub async fn load(pool: SqlitePool, prefix: &str, crypto: &Crypto) -> sqlx::Result<Self> {
        // Prefix is a hex digest; still escape LIKE wildcards and
        // anchor on the '/' separator so one account's rows can
        // never bleed into another's cache.
        let pattern = format!(
            "{}/%",
            prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
        );
        let cache = shared_cache(prefix);
        // Snapshot versions before the query: keys mutated while
        // the load is in flight keep their newer cache value.
        let (snap_versions, snap_generation) = {
            let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            (guard.versions.clone(), guard.generation)
        };
        let rows = sqlx::query(
            "SELECT key, value FROM sideload_storage WHERE key LIKE ? ESCAPE '\\'",
        )
        .bind(&pattern)
        .fetch_all(&pool)
        .await?;

        {
            let mut cache = cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.generation == snap_generation {
                let unchanged = |cache: &SharedCache, key: &str| {
                    cache.version_of(key)
                        == snap_versions.get(key).copied().unwrap_or(0)
                };
                let rows: Vec<(String, String)> = rows
                    .into_iter()
                    .map(|row| {
                        use sqlx::Row;
                        (row.get("key"), row.get("value"))
                    })
                    .collect();
                let mut seen = std::collections::HashSet::new();
                // N1 marker pass first: re-derive revoked-key
                // quarantine from persisted markers before any
                // value is cached, so a restart cannot resurrect
                // a revoked private key whose row delete failed.
                // Version-guarded like values: a prepare that
                // landed while this load was in flight owns the
                // newer in-memory entry.
                for (key, value) in &rows {
                    seen.insert(key.clone());
                    let Some(target) = key.strip_suffix(REVOKED_MARKER_SUFFIX) else {
                        continue;
                    };
                    if !unchanged(&cache, key) || !unchanged(&cache, target) {
                        continue;
                    }
                    let digest = decode_value(crypto, key, value)
                        .and_then(|plain| parse_revoked_marker(&plain))
                        .unwrap_or(None);
                    // Block-everything (unknown) is stricter than
                    // a digest entry and is never downgraded by a
                    // stale marker read.
                    if cache.quarantined.get(target) != Some(&None) {
                        cache.quarantined.insert(target.to_string(), digest);
                    }
                    if let Some(cached) = cache.values.get(target).cloned() {
                        if cache.quarantine_blocks(target, &cached) {
                            cache.values.remove(target);
                        }
                    }
                }
                for (key, value) in rows {
                    if is_revoked_marker_key(&key) {
                        continue;
                    }
                    if !unchanged(&cache, &key) {
                        continue;
                    }
                    match decode_value(crypto, &key, &value) {
                        Some(plain) => {
                            if cache.quarantine_blocks(&key, &plain) {
                                cache.values.remove(&key);
                            } else {
                                cache.values.insert(key, plain);
                            }
                        }
                        None => {
                            cache.values.remove(&key);
                            tracing::warn!(
                                "sideload_storage row {} undecryptable; treating as missing",
                                crate::server::auth::mask_tail(&key)
                            );
                        }
                    }
                }
                let versions = cache.versions.clone();
                cache.values.retain(|k, _| {
                    seen.contains(k)
                        || versions.get(k).copied().unwrap_or(0)
                            != snap_versions.get(k).copied().unwrap_or(0)
                });
            }
        }

        Ok(Self {
            prefix: prefix.to_string(),
            pool,
            crypto: crypto.clone(),
            cache,
        })
    }

    fn scoped_key(&self, key: &str) -> String {
        format!("{}/{}", self.prefix, key)
    }

    /// N1: if no in-memory quarantine entry exists for `scoped`,
    /// check the persisted marker row and adopt it. load()
    /// normally does this, but a load that skipped applying rows
    /// (generation moved mid-load) must not leave retrieve/store
    /// able to serve or re-store revoked material. Returns the
    /// adopted quarantine when a marker row was read, so the
    /// caller can schedule cleanup of a surviving key row.
    /// Marker read failure is an error: fail closed, never serve
    /// or store on an unchecked key.
    fn refresh_quarantine_from_marker(
        &self,
        scoped: &str,
        budget: Duration,
    ) -> Result<Option<RevokedKeyQuarantine>, rootcause::Report> {
        {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.quarantined.contains_key(scoped) {
                return Ok(None);
            }
        }
        let marker_key = revoked_marker_key(scoped);
        let Some(marker_encoded) = self.read_raw_within(&marker_key, budget)? else {
            return Ok(None);
        };
        let digest = decode_value(&self.crypto, &marker_key, &marker_encoded)
            .and_then(|plain| parse_revoked_marker(&plain))
            .unwrap_or(None);
        {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            // A prepare may have landed while the marker read was
            // in flight; its in-memory entry is newer and wins.
            cache
                .quarantined
                .entry(scoped.to_string())
                .or_insert_with(|| digest.clone());
            if let Some(cached) = cache.values.get(scoped).cloned() {
                if cache.quarantine_blocks(scoped, &cached) {
                    cache.values.remove(scoped);
                }
            }
        }
        Ok(Some(RevokedKeyQuarantine {
            scoped_key: scoped.to_string(),
            marker_key,
            marker_encoded,
            digest,
            pre_existing: true,
            previous_marker_encoded: None,
            previous_digest: None,
        }))
    }

    fn store_inner(
        &self,
        key: &str,
        value: &str,
        timeout: Duration,
    ) -> Result<(), rootcause::Report> {
        // Values are certs/keys/tokens/anisette state (KBs).
        // An unbounded value would bloat the DB, the shared
        // cache and every load() snapshot; cap it well above
        // any legit payload.
        if value.len() > MAX_STORAGE_VALUE_BYTES {
            return Err(rootcause::report!(
                "DbStorage store refused: value too large ({} bytes)",
                value.len()
            ));
        }
        let started = std::time::Instant::now();
        let scoped = self.scoped_key(key);
        if is_revoked_marker_key(&scoped) {
            return Err(rootcause::report!(
                "DbStorage store refused: revoked-key marker keys are internal"
            ));
        }
        // N1: revoked material must not be re-stored under its
        // key (e.g. a stale writer holding the old private key).
        // The marker read shares this operation's total budget
        // (P2-7): it must not add a second full timeout, and a
        // wedged worker fails the store closed instead of
        // letting it queue past its deadline.
        let adopted = self.refresh_quarantine_from_marker(
            &scoped,
            timeout.saturating_sub(started.elapsed()),
        )?;
        {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.quarantine_blocks(&scoped, value) {
                drop(cache);
                if let Some(prepared) = adopted {
                    schedule_revoked_key_cleanup(
                        self.pool.clone(),
                        self.crypto.clone(),
                        prepared,
                    );
                }
                return Err(rootcause::report!(
                    "DbStorage store refused: value is quarantined revoked material"
                ));
            }
        }
        // Write through first: a failed DB write must not leave the
        // cache claiming a value that was never persisted. The
        // write phase gets the budget remaining after the marker
        // read, keeping the caller's total bound intact.
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(rootcause::report!(
                "DbStorage store timed out before write phase"
            ));
        }
        let result = self.write_through(&scoped, Some(value), remaining)?;
        match result.outcome {
            WriteOutcome::Applied(true) => {}
            WriteOutcome::Applied(false) | WriteOutcome::Skipped => {
                // Superseded/evicted while queued or executing: the
                // value was NOT persisted (or was undone). Reporting
                // success would let provisioning continue on state a
                // delete already removed.
                return Err(rootcause::report!(
                    "DbStorage store superseded by a newer delete/evict"
                ));
            }
        }
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        // N1: a quarantine prepare may have landed while this
        // write was in flight. The row may now hold the revoked
        // value again, but it is unservable (retrieve checks the
        // quarantine) and the prepare's delete/background cleanup
        // removes it; reporting success would be a lie.
        if cache.quarantine_blocks(&scoped, value) {
            cache.values.remove(&scoped);
            return Err(rootcause::report!(
                "DbStorage store refused: value is quarantined revoked material"
            ));
        }
        if cache.version_of(&scoped) == result.version
            && cache.generation == result.generation
        {
            cache.values.insert(scoped, value.to_string());
            return Ok(());
        }
        // Version/generation moved after the write's post-check
        // (e.g. account deletion evicted + direct-SQL-deleted the
        // row while this store was finishing). Success is only
        // truthful if the row still holds exactly this write.
        drop(cache);
        match self.read_raw_within(&scoped, timeout.saturating_sub(started.elapsed())) {
            Ok(raw) if raw.as_deref() == result.encoded.as_deref() => {
                let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                if cache.quarantine_blocks(&scoped, value) {
                    Err(rootcause::report!(
                        "DbStorage store refused: value is quarantined revoked material"
                    ))
                } else {
                    Ok(())
                }
            }
            _ => Err(rootcause::report!(
                "DbStorage store superseded by a newer delete/evict"
            )),
        }
    }

    fn delete_inner(
        &self,
        key: &str,
        timeout: Duration,
    ) -> Result<bool, rootcause::Report> {
        let started = std::time::Instant::now();
        let scoped = self.scoped_key(key);
        if is_revoked_marker_key(&scoped) {
            return Err(rootcause::report!(
                "DbStorage delete refused: revoked-key marker keys are internal"
            ));
        }
        let cache_had = {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            cache.values.contains_key(&scoped)
        };
        let result = self.write_through(&scoped, None, timeout)?;
        let existed = match result.outcome {
            WriteOutcome::Applied(existed) => existed || cache_had,
            WriteOutcome::Skipped => {
                // Superseded before executing: success only if the
                // row is actually gone (the newer mutation removed
                // it); a surviving row means this delete did NOT
                // happen and must not report Ok(false) as if the
                // secret were gone.
                match self
                    .read_raw_within(&scoped, timeout.saturating_sub(started.elapsed()))
                {
                    Ok(None) => return Ok(true),
                    _ => {
                        return Err(rootcause::report!(
                            "DbStorage delete superseded; value still present"
                        ))
                    }
                }
            }
        };
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.version_of(&scoped) == result.version
            && cache.generation == result.generation
        {
            cache.values.remove(&scoped);
            return Ok(existed);
        }
        // Moved after the post-check: verify the end state before
        // claiming the delete happened.
        drop(cache);
        match self.read_raw_within(&scoped, timeout.saturating_sub(started.elapsed())) {
            Ok(None) => Ok(existed),
            _ => Err(rootcause::report!(
                "DbStorage delete superseded; value still present"
            )),
        }
    }

    /// Synchronous DB write via the shared blocking pool, bounded
    /// by a timeout instead of an unbounded thread join.
    ///
    /// Timeout semantics (the caller must never be told "failed"
    /// while the value sits readable in the DB, nor "ok" for a
    /// write that never landed): on timeout the write is
    /// invalidated if it still owns the key (a still-queued job
    /// will skip; a job mid-SQL undoes itself at its post-check),
    /// then reconcile waits for the job's terminal phase and
    /// reads the DB truth directly, off the worker queue. If
    /// the write did land (reply
    /// lost after the post-check), the caller gets success with
    /// the cache backfilled; if it did not, the caller gets the
    /// error and no readable residue remains. Only if reconcile
    /// itself cannot run in time does this fall back to a
    /// background conditional cleanup (store) / delete retry,
    /// with the error saying the outcome was unknown.
    fn write_through(
        &self,
        key: &str,
        value: Option<&str>,
        timeout: Duration,
    ) -> Result<WriteResult, rootcause::Report> {
        let encoded = value.map(|v| encode_value(&self.crypto, key, v));
        // Bump first: any older queued job for this key is now
        // stale and will skip its SQL when it finally runs.
        let (version, generation) = {
            let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.bump(key)
        };
        // Phase flag shared with the write job: terminal on
        // every exit (committed / not-landed / undo-failed),
        // so a lost-reply reconcile can tell "landed for good"
        // from "landed but about to be undone" from "never
        // landed" without guessing from a row read.
        let phase = Arc::new(AtomicU8::new(PHASE_PENDING));
        let outcome = run_blocking(
            self.pool.clone(),
            key.to_string(),
            encoded.clone(),
            self.cache.clone(),
            version,
            generation,
            write_phase_timeout(timeout),
            phase.clone(),
        );
        match outcome {
            Ok(outcome) => Ok(WriteResult {
                outcome,
                version,
                generation,
                encoded,
            }),
            Err(BlockingError::NotQueued) => {
                // The job never queued, so nothing can land later.
                // Conditional: a newer write may already own the
                // key and must not be invalidated by our failure.
                invalidate_if_current(&self.cache, key, version, generation);
                Err(rootcause::report!(
                    "DbStorage blocking pool unavailable or full"
                ))
            }
            Err(BlockingError::Failed(message)) => {
                invalidate_if_current(&self.cache, key, version, generation);
                if message.starts_with(UNDO_FAILED_MARKER) {
                    // The superseded store's undo exhausted its
                    // retries; schedule the conditional cleanup in
                    // the background so no readable residue stays.
                    if let Some(enc) = &encoded {
                        schedule_conditional_undo(
                            self.pool.clone(),
                            key.to_string(),
                            enc.clone(),
                        );
                    }
                    return Err(rootcause::report!(
                        "DbStorage store superseded and undo failed; background cleanup scheduled"
                    ));
                }
                Err(rootcause::report!("DbStorage operation failed: {message}"))
            }
            Err(BlockingError::TimedOut) => {
                // Invalidate first IF we still own the key:
                // queued job skips, mid-SQL job undoes at
                // post-check, cache evicted so retrieve re-reads
                // DB truth meanwhile. If a newer write already
                // claimed the key, bumping here would kill THAT
                // write instead; its claim already supersedes
                // this job at its pre/post check.
                let (eff_version, eff_generation) =
                    invalidate_if_current(&self.cache, key, version, generation);
                // Reconcile off the single FIFO worker: a
                // lost-reply write job (SQL + post-check done,
                // reply delayed) still occupies the worker, so a
                // queued reconcile would time out behind it and
                // misreport a landed write as unknown (then undo
                // it). The terminal phase decides; the DB is
                // read directly, once, after the phase settles.
                let reconcile = reconcile_direct(
                    self.pool.clone(),
                    key,
                    &encoded,
                    &phase,
                    reconcile_phase_timeout(timeout),
                );
                match reconcile {
                    ReconcileOutcome::Landed(true) => {
                        if let Some(plain) = value {
                            let mut guard =
                                self.cache.lock().unwrap_or_else(|p| p.into_inner());
                            if guard.version_of(key) == eff_version
                                && guard.generation == eff_generation
                            {
                                guard
                                    .values
                                    .insert(key.to_string(), plain.to_string());
                            }
                        }
                        Ok(WriteResult {
                            outcome: WriteOutcome::Applied(true),
                            version: eff_version,
                            generation: eff_generation,
                            encoded,
                        })
                    }
                    ReconcileOutcome::Landed(false) => Err(rootcause::report!(
                        "DbStorage operation timed out and did not persist"
                    )),
                    ReconcileOutcome::Residue => {
                        // Undo failed and our exact value is
                        // still readable: conditional cleanup in
                        // the background, honest error now. This
                        // also covers the lost-reply case, where
                        // the job's undo-failed reply never
                        // reaches a caller that already timed out.
                        if let Some(enc) = &encoded {
                            schedule_conditional_undo(
                                self.pool.clone(),
                                key.to_string(),
                                enc.clone(),
                            );
                        }
                        Err(rootcause::report!(
                            "DbStorage store superseded and undo failed; background cleanup scheduled"
                        ))
                    }
                    ReconcileOutcome::Unknown => {
                        // Worker wedged past both waits: hand the
                        // end-state enforcement to a background
                        // retry and report the unknown outcome
                        // explicitly instead of a clean failure.
                        // The delete retry is guarded by the
                        // version/generation snapshot taken NOW:
                        // any mutation after this point owns the
                        // row and the retry must not delete it.
                        match &encoded {
                            Some(enc) => schedule_conditional_undo(
                                self.pool.clone(),
                                key.to_string(),
                                enc.clone(),
                            ),
                            None => {
                                let (snap_version, snap_generation) = {
                                    let guard = self
                                        .cache
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    (guard.version_of(key), guard.generation)
                                };
                                schedule_delete_retry(
                                    self.pool.clone(),
                                    key.to_string(),
                                    self.cache.clone(),
                                    snap_version,
                                    snap_generation,
                                );
                            }
                        }
                        Err(rootcause::report!(
                            "DbStorage operation timed out; outcome unknown, background reconciliation scheduled"
                        ))
                    }
                }
            }
        }
    }

    /// read_raw bounded by the caller's remaining total budget
    /// (P2-7): the post-write verification read must not add a
    /// second full BLOCKING_TIMEOUT on top of the write phase.
    fn read_raw_within(
        &self,
        key: &str,
        budget: Duration,
    ) -> Result<Option<String>, rootcause::Report> {
        if budget.is_zero() {
            return Err(rootcause::report!("DbStorage read budget exhausted"));
        }
        let key_owned = key.to_string();
        run_blocking_query(self.pool.clone(), budget, move |pool| async move {
            sqlx::query_scalar::<_, String>(
                "SELECT value FROM sideload_storage WHERE key = ?",
            )
            .bind(&key_owned)
            .fetch_optional(&pool)
            .await
            .map_err(|e| format!("sqlx: {e}"))
        })
        .map_err(|e| rootcause::report!("DbStorage read failed: {}", e.describe()))
    }

}

/// Total budget for one synchronous storage operation as seen by
/// the (possibly async) caller (P2-7): the trait is sync, so the
/// caller thread blocks — bound the whole operation, not each
/// phase. Write phase gets 60%, reconcile the remainder.
const BLOCKING_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STORAGE_VALUE_BYTES: usize = 4 * 1024 * 1024;
fn write_phase_timeout(total: Duration) -> Duration {
    total.mul_f64(0.6)
}
fn reconcile_phase_timeout(total: Duration) -> Duration {
    total.mul_f64(0.4)
}
const UNDO_FAILED_MARKER: &str = "sb-undo-failed:";

/// Write-job phase shared with a timed-out caller. Every job
/// exit path stores a terminal phase (except a panic, which
/// leaves PENDING and is therefore reported unknown): without
/// terminal states a skipped/undone/failed job was
/// indistinguishable from a still-running one, so reconcile
/// burned its whole budget and misreported a definitively
/// not-persisted write as "outcome unknown".
const PHASE_PENDING: u8 = 0;
const PHASE_COMMITTED: u8 = 1;
const PHASE_NOT_LANDED: u8 = 2;
const PHASE_UNDO_FAILED: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconcileOutcome {
    /// Definitive: the write did (true) or did not (false)
    /// persist as the current row state.
    Landed(bool),
    /// A superseded store's undo failed and its exact encoded
    /// value is still the row: background conditional cleanup
    /// must run, and the caller must not be told a clean
    /// "did not persist".
    Residue,
    /// Still undecided at the deadline (job queued/wedged/
    /// panicked): background end-state enforcement + explicit
    /// unknown-outcome error.
    Unknown,
}

/// Pure phase+row decision, split out for table tests. `raw`
/// is a fresh read taken AFTER the terminal phase was
/// observed, so it cannot predate the commit it judges.
fn phase_outcome(
    phase: u8,
    raw: Option<&str>,
    encoded: &Option<String>,
) -> ReconcileOutcome {
    match phase {
        PHASE_COMMITTED | PHASE_NOT_LANDED => {
            let landed = match encoded {
                Some(enc) => raw == Some(enc.as_str()),
                None => raw.is_none(),
            };
            // A not-landed store whose exact encoded value is
            // nevertheless the row is residue, not success.
            if phase == PHASE_NOT_LANDED && encoded.is_some() && landed {
                ReconcileOutcome::Residue
            } else {
                ReconcileOutcome::Landed(landed)
            }
        }
        PHASE_UNDO_FAILED => match encoded {
            Some(enc) if raw == Some(enc.as_str()) => ReconcileOutcome::Residue,
            // Overwritten/gone meanwhile: nothing of ours remains.
            _ => ReconcileOutcome::Landed(false),
        },
        _ => ReconcileOutcome::Unknown,
    }
}

/// Invalidate a timed-out/failed write ONLY if it still owns
/// the key. An unconditional bump also invalidated a newer
/// concurrent write that had already claimed the key (its job
/// then skipped/undid itself and its cache entry was evicted),
/// turning one caller's timeout into another's failure.
/// Returns the (version, generation) the caller should report
/// in its WriteResult: the bumped pair when invalidated, else
/// the write's own pair (so the caller's final version check
/// still observes the newer mutation).
fn invalidate_if_current(
    cache: &Mutex<SharedCache>,
    key: &str,
    version: u64,
    generation: u64,
) -> (u64, u64) {
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    if guard.version_of(key) == version && guard.generation == generation {
        let bumped = guard.bump(key);
        guard.values.remove(key);
        bumped
    } else {
        (version, generation)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteOutcome {
    /// SQL executed; payload is rows-affected > 0 (store: written,
    /// delete: a row existed).
    Applied(bool),
    /// Superseded/evicted before or during execution; a store was
    /// skipped or undone, a delete was skipped.
    Skipped,
}

struct WriteResult {
    outcome: WriteOutcome,
    version: u64,
    generation: u64,
    encoded: Option<String>,
}

#[derive(Debug)]
enum BlockingError {
    /// Queue full/unavailable: the job definitely never ran.
    NotQueued,
    /// No reply within the timeout: the job may still run or may
    /// have landed; caller must reconcile.
    TimedOut,
    /// The job ran and reported a definite failure.
    Failed(String),
}

impl BlockingError {
    fn describe(&self) -> String {
        match self {
            BlockingError::NotQueued => "blocking pool unavailable or full".into(),
            BlockingError::TimedOut => "operation timed out".into(),
            BlockingError::Failed(m) => m.clone(),
        }
    }
}

/// Background conditional cleanup of one exact encoded value
/// (delete only while the row still holds it, so a newer value is
/// never removed). Retries enqueue + SQL bounded; logs if it
/// ultimately cannot run.
fn schedule_conditional_undo(pool: SqlitePool, key: String, encoded: String) {
    // Builder::spawn, not thread::spawn: a spawn failure must
    // log, not panic the caller that is already reporting an
    // error. Retries span ~10 minutes of queue-full/wedged
    // worker; an attempt that enqueues but times out waiting
    // for its reply still executes later on the FIFO worker,
    // so giving up the wait does not give up the cleanup.
    let spawned = std::thread::Builder::new()
        .name("sb-storage-undo".to_string())
        .spawn(move || {
            for attempt in 0..300u32 {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_secs(2));
                }
                let key = key.clone();
                let encoded = encoded.clone();
                let result = run_blocking_query(pool.clone(), BLOCKING_TIMEOUT, move |pool| async move {
                    sqlx::query(
                        "DELETE FROM sideload_storage WHERE key = ? AND value = ?",
                    )
                    .bind(&key)
                    .bind(&encoded)
                    .execute(&pool)
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("sqlx: {e}"))
                });
                if result.is_ok() {
                    return;
                }
            }
            tracing::error!(
                "DbStorage background undo for {} gave up; a superseded value may remain",
                crate::server::auth::mask_tail(&key)
            );
        });
    if let Err(e) = spawned {
        tracing::error!("DbStorage background undo thread spawn failed: {e}");
    }
}

/// Background delete retry for a delete whose outcome timed out
/// twice: reaching the deleted end state late is the fail-safe
/// direction for secret material, and the caller was told the
/// outcome was unknown.
fn schedule_delete_retry(
    pool: SqlitePool,
    key: String,
    cache: Arc<Mutex<SharedCache>>,
    version: u64,
    generation: u64,
) {
    let spawned = std::thread::Builder::new()
        .name("sb-storage-delete-retry".to_string())
        .spawn(move || {
            for attempt in 0..300u32 {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_secs(2));
                }
                let key = key.clone();
                let cache = cache.clone();
                // The version/generation guard is re-checked
                // INSIDE the worker job, at execution time, not
                // only before enqueue: checking before enqueue
                // left the whole queue wait unguarded, and the
                // unconditional DELETE then removed whatever
                // row was current when it finally ran. Inside
                // the job: a newer mutation that claimed the
                // key before this job runs aborts the retry; a
                // mutation claiming it after the check queues
                // its own job behind this one (single FIFO
                // worker) and therefore wins. The delete itself
                // is conditional on the exact value read in the
                // same job, so a direct-SQL writer interleaving
                // between read and delete is not clobbered.
                let result = run_blocking_query(pool.clone(), BLOCKING_TIMEOUT, move |pool| async move {
                    {
                        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                        if guard.version_of(&key) != version
                            || guard.generation != generation
                        {
                            return Ok(());
                        }
                    }
                    let raw: Option<String> = sqlx::query_scalar(
                        "SELECT value FROM sideload_storage WHERE key = ?",
                    )
                    .bind(&key)
                    .fetch_optional(&pool)
                    .await
                    .map_err(|e| format!("sqlx: {e}"))?;
                    if let Some(raw) = raw {
                        sqlx::query(
                            "DELETE FROM sideload_storage WHERE key = ? AND value = ?",
                        )
                        .bind(&key)
                        .bind(&raw)
                        .execute(&pool)
                        .await
                        .map_err(|e| format!("sqlx: {e}"))?;
                    }
                    Ok(())
                });
                if result.is_ok() {
                    return;
                }
            }
            tracing::error!(
                "DbStorage background delete for {} gave up",
                crate::server::auth::mask_tail(&key)
            );
        });
    if let Err(e) = spawned {
        tracing::error!("DbStorage background delete thread spawn failed: {e}");
    }
}

type BlockingJob =
    std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

fn spawn_storage_worker() -> tokio::sync::mpsc::Sender<BlockingJob> {
    // Bounded: a stuck worker must not accumulate an unbounded
    // queue of jobs holding secret values.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<BlockingJob>(64);
    // One worker: FIFO order means a later delete always runs
    // after (and beats) an earlier store. The worker runtime
    // drives the loop itself: sqlx spawns connection-return
    // tasks on the runtime that checked the connection out, and
    // those tasks must run between jobs or the pool exhausts.
    let spawned = std::thread::Builder::new()
        .name("sb-storage-0".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    // Channel closes with rx: blocking_sender()
                    // respawns on next use (SB-SRV-17).
                    tracing::error!("storage worker runtime failed: {e}");
                    return;
                }
            };
            rt.block_on(async move {
                while let Some(job) = rx.recv().await {
                    if futures_util::FutureExt::catch_unwind(
                        std::panic::AssertUnwindSafe(job),
                    )
                    .await
                    .is_err()
                    {
                        tracing::error!(
                            "storage worker job panicked; worker continues"
                        );
                    }
                }
            });
        });
    if let Err(e) = spawned {
        tracing::error!("spawn storage worker failed: {e}");
    }
    tx
}

/// SB-SRV-17: if the sole worker thread died (runtime build
/// failure, thread spawn failure), its channel is closed and the
/// next caller respawns a fresh worker instead of failing every
/// storage operation for the life of the process. Jobs queued to
/// the dead worker are lost; their callers already timed out and
/// reconciled via version guards.
fn blocking_sender() -> tokio::sync::mpsc::Sender<BlockingJob> {
    static SENDER: OnceLock<Mutex<Option<tokio::sync::mpsc::Sender<BlockingJob>>>> =
        OnceLock::new();
    let cell = SENDER.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap_or_else(|p| p.into_inner());
    let alive = guard.as_ref().map(|tx| !tx.is_closed()).unwrap_or(false);
    if !alive {
        *guard = Some(spawn_storage_worker());
    }
    guard.as_ref().unwrap().clone()
}


/// Reconcile a timed-out write off the storage worker queue
/// (see write_through). Waits for the job's terminal phase,
/// then reads the DB directly ONCE: reading before the phase
/// settles can return the pre-commit row and then pair it
/// with a just-committed phase, misreporting a landed write
/// as not persisted (and leaving it readable with no cleanup
/// scheduled). Polling only the atomic phase also avoids
/// spawning a thread + runtime + pool connection per poll
/// iteration against a possibly locked DB.
fn reconcile_direct(
    pool: SqlitePool,
    key: &str,
    encoded: &Option<String>,
    phase: &Arc<AtomicU8>,
    budget: Duration,
) -> ReconcileOutcome {
    let deadline = std::time::Instant::now() + budget;
    let settled = loop {
        let current = phase.load(Ordering::SeqCst);
        if current != PHASE_PENDING {
            break current;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return ReconcileOutcome::Unknown;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    };
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        // Phase settled but no budget left to read the row:
        // decide from the phase alone (store_inner/delete_inner
        // still re-verify against the DB when the version has
        // moved since).
        return match settled {
            PHASE_COMMITTED => ReconcileOutcome::Landed(true),
            PHASE_UNDO_FAILED => ReconcileOutcome::Residue,
            _ => ReconcileOutcome::Landed(false),
        };
    }
    match read_raw_direct(pool, key, remaining) {
        Ok(raw) => phase_outcome(settled, raw.as_deref(), encoded),
        Err(_) => match settled {
            // Read failed (locked/pool-starved) but the phase is
            // definitive about the job itself. Committed must
            // NOT fall into background conditional undo, which
            // would delete a landed value.
            PHASE_COMMITTED => ReconcileOutcome::Landed(true),
            PHASE_UNDO_FAILED => ReconcileOutcome::Residue,
            _ => ReconcileOutcome::Landed(false),
        },
    }
}

/// One direct DB read on a throwaway thread/runtime, bounded
/// by `budget` including pool acquisition: the thread must
/// not linger holding (or waiting for) a pool connection long
/// past the caller's deadline.
fn read_raw_direct(
    pool: SqlitePool,
    key: &str,
    budget: Duration,
) -> Result<Option<String>, BlockingError> {
    let (reply_tx, reply_rx) =
        std::sync::mpsc::channel::<Result<Option<String>, String>>();
    let key_owned = key.to_string();
    let spawned = std::thread::Builder::new()
        .name("sb-storage-reconcile".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = reply_tx.send(Err(format!("runtime: {e}")));
                    return;
                }
            };
            let result = rt.block_on(async move {
                let mut conn = tokio::time::timeout(budget, pool.acquire())
                    .await
                    .map_err(|_| "pool acquire timed out".to_string())?
                    .map_err(|e| format!("sqlx: {e}"))?;
                tokio::time::timeout(
                    budget,
                    sqlx::query_scalar::<_, String>(
                        "SELECT value FROM sideload_storage WHERE key = ?",
                    )
                    .bind(&key_owned)
                    .fetch_optional(&mut *conn),
                )
                .await
                .map_err(|_| "read timed out".to_string())?
                .map_err(|e| format!("sqlx: {e}"))
            });
            let _ = reply_tx.send(result);
        });
    if spawned.is_err() {
        return Err(BlockingError::TimedOut);
    }
    match reply_rx.recv_timeout(budget) {
        Ok(Ok(raw)) => Ok(raw),
        Ok(Err(e)) => Err(BlockingError::Failed(e)),
        Err(_) => Err(BlockingError::TimedOut),
    }
}

fn run_blocking_query<T, F, Fut>(
    pool: SqlitePool,
    timeout: Duration,
    f: F,
) -> Result<T, BlockingError>
where
    T: Send + 'static,
    F: FnOnce(SqlitePool) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    let (reply_tx, reply_rx) = std::sync::mpsc::channel::<Result<T, String>>();
    let job: BlockingJob = Box::pin(async move {
        let result = f(pool).await;
        let _ = reply_tx.send(result);
    });
    blocking_sender()
        .try_send(job)
        .map_err(|_| BlockingError::NotQueued)?;
    match reply_rx.recv_timeout(timeout) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(BlockingError::Failed(e)),
        Err(_) => Err(BlockingError::TimedOut),
    }
}

/// Test-only fault injection: deterministic delay points inside
/// the write job and forced undo failures, so timeout/supersede
/// windows are exercised without flaky sleeps racing real SQL.
#[cfg(test)]
mod test_hooks {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DelayPoint {
        /// After the write SQL, before the post-write recheck.
        AfterSql,
        /// After the post-write recheck passes, before replying.
        AfterPostCheck,
    }

    static DELAY: Mutex<Option<(DelayPoint, Duration)>> = Mutex::new(None);
    static UNDO_FAILURES: AtomicUsize = AtomicUsize::new(0);
    /// Serializes hook-using tests: hooks are process-global and
    /// the storage worker is shared.
    pub static HOOK_LOCK: Mutex<()> = Mutex::new(());

    pub fn set_delay(point: DelayPoint, delay: Duration) {
        *DELAY.lock().unwrap_or_else(|p| p.into_inner()) = Some((point, delay));
    }

    pub fn maybe_delay(point: DelayPoint) {
        let delay = {
            let mut guard = DELAY.lock().unwrap_or_else(|p| p.into_inner());
            match *guard {
                Some((p, d)) if p == point => {
                    *guard = None;
                    Some(d)
                }
                _ => None,
            }
        };
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
    }

    pub fn set_undo_failures(n: usize) {
        UNDO_FAILURES.store(n, Ordering::SeqCst);
    }

    pub fn undo_should_fail() -> bool {
        UNDO_FAILURES
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                if n > 0 {
                    Some(n - 1)
                } else {
                    None
                }
            })
            .is_ok()
    }

    pub fn clear() {
        *DELAY.lock().unwrap_or_else(|p| p.into_inner()) = None;
        UNDO_FAILURES.store(0, Ordering::SeqCst);
    }
}

fn run_blocking(
    pool: SqlitePool,
    key: String,
    value: Option<String>,
    cache: Arc<Mutex<SharedCache>>,
    version: u64,
    generation: u64,
    timeout: Duration,
    phase: Arc<AtomicU8>,
) -> Result<WriteOutcome, BlockingError> {
    run_blocking_query(pool, timeout, move |pool| async move {
        {
            let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            if guard.generation != generation || guard.version_of(&key) != version {
                // Superseded (or evicted) while queued: skip SQL
                // so a timed-out store cannot resurrect a token
                // a newer delete already removed.
                phase.store(PHASE_NOT_LANDED, Ordering::SeqCst);
                return Ok(WriteOutcome::Skipped);
            }
        }
        let written_value = value.clone();
        let result = if let Some(v) = value {
            sqlx::query(
                "INSERT INTO sideload_storage (key, value) VALUES (?, ?) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )
            .bind(&key)
            .bind(&v)
            .execute(&pool)
            .await
            .map(|r| r.rows_affected() > 0)
        } else {
            sqlx::query("DELETE FROM sideload_storage WHERE key = ?")
                .bind(&key)
                .execute(&pool)
                .await
                .map(|r| r.rows_affected() > 0)
        }
        .map_err(|e| format!("sqlx: {e}"));
        let result = match result {
            Ok(rows) => rows,
            Err(e) => {
                // Single-statement autocommit: an execute error
                // means the statement was not applied. Terminal
                // phase, so a timed-out caller's reconcile reports
                // "did not persist" instead of burning its budget
                // on a job that already failed.
                phase.store(PHASE_NOT_LANDED, Ordering::SeqCst);
                return Err(e);
            }
        };
        #[cfg(test)]
        test_hooks::maybe_delay(test_hooks::DelayPoint::AfterSql);
        // Post-write recheck: the pre-write check and the SQL are
        // not atomic against a direct-SQL delete + cache evict
        // (account deletion) or a timeout invalidation landing in
        // between. If this write was superseded while executing,
        // undo a store conditionally on the exact value written,
        // so a newer value is never removed. (A superseded delete
        // needs no undo: the newer mutation queued behind it on
        // the single FIFO worker wins.)
        let superseded = {
            let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.generation != generation || guard.version_of(&key) != version
        };
        if superseded {
            if let Some(v) = written_value {
                // Undo with bounded retries; failure is reported
                // (marker) so the caller schedules background
                // conditional cleanup instead of the residue being
                // silently ignored.
                let mut last_err = String::new();
                let mut undone = false;
                for attempt in 0..3u32 {
                    if attempt > 0 {
                        std::thread::sleep(Duration::from_millis(
                            50 * u64::from(attempt),
                        ));
                    }
                    #[cfg(test)]
                    if test_hooks::undo_should_fail() {
                        last_err = "injected undo failure".to_string();
                        continue;
                    }
                    match sqlx::query(
                        "DELETE FROM sideload_storage WHERE key = ? AND value = ?",
                    )
                    .bind(&key)
                    .bind(&v)
                    .execute(&pool)
                    .await
                    {
                        Ok(_) => {
                            undone = true;
                            break;
                        }
                        Err(e) => last_err = e.to_string(),
                    }
                }
                if !undone {
                    phase.store(PHASE_UNDO_FAILED, Ordering::SeqCst);
                    return Err(format!("{UNDO_FAILED_MARKER}{last_err}"));
                }
            }
            phase.store(PHASE_NOT_LANDED, Ordering::SeqCst);
            return Ok(WriteOutcome::Skipped);
        }
        phase.store(PHASE_COMMITTED, Ordering::SeqCst);
        #[cfg(test)]
        test_hooks::maybe_delay(test_hooks::DelayPoint::AfterPostCheck);
        Ok(WriteOutcome::Applied(result))
    })
}

impl SideloadingStorage for DbStorage {
    fn store(&self, key: &str, value: &str) -> Result<(), rootcause::Report> {
        self.store_inner(key, value, BLOCKING_TIMEOUT)
    }

    fn retrieve(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let scoped = self.scoped_key(key);
        if is_revoked_marker_key(&scoped) {
            return Ok(None);
        }
        {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(v) = cache.values.get(&scoped).cloned() {
                // N1: quarantined revoked material is never
                // served, cache hit or not.
                if cache.quarantine_blocks(&scoped, &v) {
                    cache.values.remove(&scoped);
                    return Ok(None);
                }
                return Ok(Some(v));
            }
        }
        // Cache miss: adopt any persisted quarantine marker
        // first (fail closed on marker read error), then verify
        // against the DB (another writer may have stored it
        // after this instance loaded) before answering. Both
        // blocking reads share ONE total budget: this sync
        // trait runs on an async worker thread (isideload
        // calls it inside sign_app), so the worst-case worker
        // stall is BLOCKING_TIMEOUT, not one timeout per phase.
        let started = std::time::Instant::now();
        let adopted = self.refresh_quarantine_from_marker(
            &scoped,
            BLOCKING_TIMEOUT.saturating_sub(started.elapsed()),
        )?;
        let (version_before, generation_before) = {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            (cache.version_of(&scoped), cache.generation)
        };
        let remaining = BLOCKING_TIMEOUT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(rootcause::report!(
                "DbStorage retrieve budget exhausted"
            ));
        }
        let raw = self.read_raw_within(&scoped, remaining)?;
        let decoded = raw.and_then(|v| decode_value(&self.crypto, &scoped, &v));
        match decoded {
            Some(v) => {
                let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                if cache.quarantine_blocks(&scoped, &v) {
                    cache.values.remove(&scoped);
                    drop(cache);
                    if let Some(prepared) = adopted {
                        schedule_revoked_key_cleanup(
                            self.pool.clone(),
                            self.crypto.clone(),
                            prepared,
                        );
                    }
                    return Ok(None);
                }
                // Only backfill if nobody mutated the key while
                // the read was in flight.
                if cache.version_of(&scoped) == version_before
                    && cache.generation == generation_before
                {
                    cache.values.insert(scoped, v.clone());
                }
                Ok(Some(v))
            }
            None => Ok(None),
        }
    }

    fn delete(&self, key: &str) -> Result<bool, rootcause::Report> {
        self.delete_inner(key, BLOCKING_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_storage(prefix: &str) -> (SqlitePool, DbStorage) {
        // File DB (not :memory: with one connection): store()
        // blocks the test thread while the storage worker runs
        // SQL on its own runtime, so the pool needs a connection
        // the worker can actually acquire.
        let path = std::env::temp_dir().join(format!(
            "sb-storage-test-{}-{}.db",
            std::process::id(),
            prefix
        ));
        let _ = std::fs::remove_file(&path);
        // WAL + busy timeout like the production pool
        // (db::create_pool): concurrent store/delete/evict must
        // queue briefly, not wedge on journal-mode locking.
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts.clone())
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE sideload_storage (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let crypto = Crypto::new([9u8; 32]);
        // Storage gets its own pool: its worker runs SQL on a
        // separate runtime, and connections checked out there are
        // not promptly reusable by this runtime's pool.
        let storage_pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(3))
            .connect_with(opts)
            .await
            .unwrap();
        let storage = DbStorage::load(storage_pool, prefix, &crypto)
            .await
            .unwrap();
        (pool, storage)
    }

    // Multi-thread: store() blocks the calling thread while the
    // pool's connection tasks run on the test runtime (as on the
    // multi-thread server runtime); a current-thread runtime
    // would deadlock against itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_rejects_oversize_value() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("oversize");
        let (_pool, storage) = test_storage(&prefix).await;
        let big = "x".repeat(MAX_STORAGE_VALUE_BYTES + 1);
        assert!(storage.store("k", &big).is_err());
        assert_eq!(storage.retrieve("k").unwrap(), None);
        // Normal values still round-trip.
        storage.store("k", "small").unwrap();
        assert_eq!(storage.retrieve("k").unwrap().as_deref(), Some("small"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_write_semantics() {
        // Serialize with hook tests: the shared worker + global
        // fault-injection hooks must not leak across tests.
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = format!("testprefix{}", std::process::id());
        let (pool, storage) = test_storage(&prefix).await;
        // Store is write-through: DB holds ciphertext, retrieve
        // returns plaintext, a fresh instance loads it from DB.
        storage.store("ani_state", "secret-state").unwrap();
        let raw: String =
            sqlx::query_scalar("SELECT value FROM sideload_storage WHERE key = ?")
                .bind(format!("{prefix}/ani_state"))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(raw.starts_with(ENC_PREFIX));
        assert!(!raw.contains("secret-state"));
        assert_eq!(
            storage.retrieve("ani_state").unwrap().as_deref(),
            Some("secret-state")
        );
        // Overwrite wins; delete removes DB row and cache.
        storage.store("ani_state", "newer").unwrap();
        assert_eq!(storage.retrieve("ani_state").unwrap().as_deref(), Some("newer"));
        assert!(storage.delete("ani_state").unwrap());
        assert_eq!(storage.retrieve("ani_state").unwrap(), None);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sideload_storage")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        // Direct-SQL delete + evict (account deletion path): a
        // later retrieve must not serve the cached secret.
        storage.store("xcode", "token").unwrap();
        sqlx::query("DELETE FROM sideload_storage WHERE key LIKE ?")
            .bind(format!("{prefix}/%"))
            .execute(&pool)
            .await
            .unwrap();
        evict_storage_cache(&prefix);
        assert_eq!(storage.retrieve("xcode").unwrap(), None);
    }

    fn unique_prefix(tag: &str) -> String {
        format!("{tag}{}", uuid::Uuid::new_v4().simple())
    }

    async fn db_count(pool: &SqlitePool, prefix: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM sideload_storage WHERE key LIKE ?")
            .bind(format!("{prefix}/%"))
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// Occupy the single storage worker until released, so the
    /// next job deterministically stays queued.
    fn occupy_worker() -> tokio::sync::oneshot::Sender<()> {
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        blocking_sender()
            .try_send(Box::pin(async move {
                let _ = started_tx.send(());
                let _ = release_rx.await;
            }))
            .unwrap();
        started_rx.recv().unwrap();
        release_tx
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_queued_store_timeout_leaves_no_residue() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("qtimeout");
        let (pool, storage) = test_storage(&prefix).await;
        let release = occupy_worker();
        // Store queues behind the occupied worker and times out;
        // reconcile cannot settle while the worker is occupied.
        // Releasing the worker lets the store observe its
        // invalidation and skip; background cleanup confirms
        // nothing persisted.
        let storage2 = DbStorage {
            prefix: storage.prefix.clone(),
            pool: storage.pool.clone(),
            crypto: storage.crypto.clone(),
            cache: storage.cache.clone(),
        };
        let handle = std::thread::spawn(move || {
            storage2.store_inner("k", "secret", Duration::from_millis(300))
        });
        std::thread::sleep(Duration::from_millis(600));
        drop(release);
        let result = handle.join().unwrap();
        assert!(result.is_err(), "timed-out queued store must fail");
        assert_eq!(db_count(&pool, &prefix).await, 0, "no readable residue");
        assert_eq!(storage.retrieve("k").unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_postcheck_timeout_undoes_write() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("postcheck");
        let (pool, storage) = test_storage(&prefix).await;
        // SQL lands, then the job pauses before its post-check;
        // the caller times out and invalidates, so the post-check
        // must undo the landed write.
        // The write phase receives 60% of the total timeout and
        // reconciliation receives the remaining 40%. Keep the
        // injected delay beyond the write-phase deadline but within
        // the combined budget, with enough reconciliation slack to
        // observe the undo even on a busy CI runner.
        test_hooks::set_delay(
            test_hooks::DelayPoint::AfterSql,
            Duration::from_millis(650),
        );
        let result = storage.store_inner("k", "secret", Duration::from_millis(1_000));
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("did not persist") && !err.contains("unknown"),
            "undone write is definitively not persisted, not unknown: {err}"
        );
        // Undo (in-job or background) removes the residue.
        for _ in 0..50 {
            if db_count(&pool, &prefix).await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(db_count(&pool, &prefix).await, 0, "no readable residue");
        assert_eq!(storage.retrieve("k").unwrap(), None);
        test_hooks::clear();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_lost_reply_reports_persisted() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("lostreply");
        let (pool, storage) = test_storage(&prefix).await;
        // Write + post-check complete, reply delayed past the
        // caller timeout: reconcile must report the truth —
        // persisted — instead of a false failure with a readable
        // value left behind.
        test_hooks::set_delay(
            test_hooks::DelayPoint::AfterPostCheck,
            Duration::from_millis(500),
        );
        let result = storage.store_inner("k", "secret", Duration::from_millis(400));
        assert!(result.is_ok(), "landed write reports success: {result:?}");
        assert_eq!(db_count(&pool, &prefix).await, 1);
        assert_eq!(storage.retrieve("k").unwrap().as_deref(), Some("secret"));
        test_hooks::clear();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_undo_retries_then_background_cleanup() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("undoretry");
        let (pool, storage) = test_storage(&prefix).await;
        // Undo fails twice, succeeds on the in-job retry.
        test_hooks::set_undo_failures(2);
        test_hooks::set_delay(
            test_hooks::DelayPoint::AfterSql,
            Duration::from_millis(650),
        );
        // Leave enough time for all three undo attempts (including their
        // bounded backoff) after the write-phase timeout, while keeping
        // the injected pause inside the overall reconciliation budget.
        let result = storage.store_inner("k", "secret", Duration::from_millis(1_000));
        assert!(result.is_err());
        for _ in 0..50 {
            if db_count(&pool, &prefix).await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(db_count(&pool, &prefix).await, 0, "undo retry cleaned up");

        // Undo fails past all in-job retries: the failure is
        // reported (not ignored) and background conditional
        // cleanup removes the residue.
        test_hooks::set_undo_failures(10);
        test_hooks::set_delay(
            test_hooks::DelayPoint::AfterSql,
            Duration::from_millis(650),
        );
        let result = storage.store_inner("k2", "secret2", Duration::from_millis(1_000));
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("undo failed") && !err.contains("unknown"),
            "undo-failed residue is named, not unknown: {err}"
        );
        for _ in 0..80 {
            if db_count(&pool, &prefix).await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            db_count(&pool, &prefix).await,
            0,
            "background cleanup removed residue"
        );
        test_hooks::clear();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_evict_after_write_is_not_false_success() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("evictafter");
        let (pool, storage) = test_storage(&prefix).await;
        // Store passes its post-check, then account deletion
        // evicts + direct-SQL-deletes before store() returns:
        // reporting Ok would be a false success.
        test_hooks::set_delay(
            test_hooks::DelayPoint::AfterPostCheck,
            Duration::from_millis(600),
        );
        let storage2 = DbStorage {
            prefix: storage.prefix.clone(),
            pool: storage.pool.clone(),
            crypto: storage.crypto.clone(),
            cache: storage.cache.clone(),
        };
        let handle = std::thread::spawn(move || {
            storage2.store_inner("k", "secret", Duration::from_secs(5))
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        sqlx::query("DELETE FROM sideload_storage WHERE key LIKE ?")
            .bind(format!("{prefix}/%"))
            .execute(&pool)
            .await
            .unwrap();
        evict_storage_cache(&prefix);
        let result = handle.join().unwrap();
        assert!(result.is_err(), "evicted store must not report success");
        assert_eq!(storage.retrieve("k").unwrap(), None);
        test_hooks::clear();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_superseded_delete_reports_error_row_intact() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("delsuper");
        let (pool, storage) = test_storage(&prefix).await;
        storage.store("k", "secret").unwrap();
        // Queue the delete behind an occupied worker, supersede it
        // via evict (version bump), then release: the delete job
        // skips its SQL, and delete() must report the failure
        // instead of Ok(false) while the secret remains.
        let release = occupy_worker();
        let storage2 = DbStorage {
            prefix: storage.prefix.clone(),
            pool: storage.pool.clone(),
            crypto: storage.crypto.clone(),
            cache: storage.cache.clone(),
        };
        let handle = std::thread::spawn(move || {
            storage2.delete_inner("k", Duration::from_secs(5))
        });
        std::thread::sleep(Duration::from_millis(200));
        evict_storage_key(&format!("{prefix}/k"));
        drop(release);
        let result = handle.join().unwrap();
        assert!(result.is_err(), "superseded delete must not report success");
        assert_eq!(db_count(&pool, &prefix).await, 1, "row intact");
        // A fresh delete now really removes it.
        assert!(storage.delete("k").unwrap());
        assert_eq!(db_count(&pool, &prefix).await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_many_sequential_stores() {
        // Serialize with hook tests: the shared worker + global
        // fault-injection hooks must not leak across tests.
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("seqmany");
        let (_pool, storage) = test_storage(&prefix).await;
        for i in 0..40 {
            storage.store("k", &format!("v{i}")).unwrap();
        }
        assert_eq!(storage.retrieve("k").unwrap().as_deref(), Some("v39"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_concurrent_store_delete_evict_consistent() {
        // Serialize with hook tests: the shared worker + global
        // fault-injection hooks must not leak across tests.
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("conc");
        let (pool, storage) = test_storage(&prefix).await;
        let storage = Arc::new(storage);
        let mut handles = Vec::new();
        for t in 0..4 {
            let storage = storage.clone();
            let prefix = prefix.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..15 {
                    match (t + i) % 3 {
                        0 => {
                            let _ = storage.store("k", &format!("v{t}-{i}"));
                        }
                        1 => {
                            let _ = storage.delete("k");
                        }
                        _ => evict_storage_cache(&prefix),
                    }
                }
            }));
        }
        // Join off-runtime: blocking a runtime worker starves the
        // sqlx pool tasks the storage worker's cross-runtime
        // connection returns depend on.
        tokio::task::spawn_blocking(move || {
            for h in handles {
                h.join().unwrap();
            }
        })
        .await
        .unwrap();
        // Final state is consistent: cache/retrieve agree with DB.
        let retrieved = storage.retrieve("k").unwrap();
        let count = db_count(&pool, &prefix).await;
        assert_eq!(
            retrieved.is_some(),
            count == 1,
            "retrieve {retrieved:?} vs db count {count}"
        );
        if let Some(value) = retrieved {
            assert!(value.starts_with('v'));
        }
    }
    #[test]
    fn phase_outcome_table() {
        let enc = Some("enc:v1:aaa".to_string());
        // Committed store: row match decides (a newer overwrite
        // or delete after commit reports not-persisted).
        assert_eq!(
            phase_outcome(PHASE_COMMITTED, Some("enc:v1:aaa"), &enc),
            ReconcileOutcome::Landed(true)
        );
        assert_eq!(
            phase_outcome(PHASE_COMMITTED, Some("enc:v1:bbb"), &enc),
            ReconcileOutcome::Landed(false)
        );
        assert_eq!(
            phase_outcome(PHASE_COMMITTED, None, &enc),
            ReconcileOutcome::Landed(false)
        );
        // Not-landed store: absent/overwritten is a clean
        // failure; our exact value still present is residue.
        assert_eq!(
            phase_outcome(PHASE_NOT_LANDED, None, &enc),
            ReconcileOutcome::Landed(false)
        );
        assert_eq!(
            phase_outcome(PHASE_NOT_LANDED, Some("enc:v1:aaa"), &enc),
            ReconcileOutcome::Residue
        );
        // Undo failed: residue only while our value remains.
        assert_eq!(
            phase_outcome(PHASE_UNDO_FAILED, Some("enc:v1:aaa"), &enc),
            ReconcileOutcome::Residue
        );
        assert_eq!(
            phase_outcome(PHASE_UNDO_FAILED, None, &enc),
            ReconcileOutcome::Landed(false)
        );
        // Delete outcomes.
        assert_eq!(
            phase_outcome(PHASE_COMMITTED, None, &None),
            ReconcileOutcome::Landed(true)
        );
        assert_eq!(
            phase_outcome(PHASE_NOT_LANDED, Some("enc:v1:aaa"), &None),
            ReconcileOutcome::Landed(false)
        );
        assert_eq!(
            phase_outcome(PHASE_NOT_LANDED, None, &None),
            ReconcileOutcome::Landed(true)
        );
        assert_eq!(
            phase_outcome(PHASE_PENDING, None, &enc),
            ReconcileOutcome::Unknown
        );
    }

    #[test]
    fn invalidate_if_current_spares_newer_write() {
        let cache = Mutex::new(SharedCache::default());
        let (v1, g1) = cache.lock().unwrap().bump("p/k");
        cache
            .lock()
            .unwrap()
            .values
            .insert("p/k".to_string(), "old".to_string());
        // Newer write claims the key.
        let (v2, g2) = cache.lock().unwrap().bump("p/k");
        cache
            .lock()
            .unwrap()
            .values
            .insert("p/k".to_string(), "new".to_string());
        // The older write's timeout must not bump or evict.
        assert_eq!(invalidate_if_current(&cache, "p/k", v1, g1), (v1, g1));
        let guard = cache.lock().unwrap();
        assert_eq!(guard.version_of("p/k"), v2);
        assert_eq!(guard.values.get("p/k").map(String::as_str), Some("new"));
        drop(guard);
        // The current owner's invalidation still bumps+evicts.
        let (v3, _) = invalidate_if_current(&cache, "p/k", v2, g2);
        assert_eq!(v3, v2 + 1);
        assert!(!cache.lock().unwrap().values.contains_key("p/k"));
    }

    #[test]
    fn shared_cache_registry_is_weak_and_prunes_dead_prefixes() {
        // SRV-N3: while a holder lives, every lookup returns the
        // same object (no split cache); once the last holder
        // drops, the entry is pruned instead of accumulating for
        // the process life, and eviction of an unloaded prefix
        // creates nothing.
        let prefix = unique_prefix("weakreg");
        let first = shared_cache(&prefix);
        let second = shared_cache(&prefix);
        assert!(Arc::ptr_eq(&first, &second));
        assert!(shared_cache_existing(&prefix).is_some());
        drop(first);
        drop(second);
        assert!(shared_cache_existing(&prefix).is_none());
        evict_storage_cache(&prefix);
        assert!(shared_cache_existing(&prefix).is_none());
        // A fresh lookup after pruning starts clean (generation
        // reset is safe: durable state is re-read by load()).
        let fresh = shared_cache(&prefix);
        assert_eq!(fresh.lock().unwrap().generation, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_timeout_does_not_kill_concurrent_newer_store() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("newerwins");
        let (_pool, storage) = test_storage(&prefix).await;
        let release = occupy_worker();
        let mk = |storage: &DbStorage| DbStorage {
            prefix: storage.prefix.clone(),
            pool: storage.pool.clone(),
            crypto: storage.crypto.clone(),
            cache: storage.cache.clone(),
        };
        let a = mk(&storage);
        let handle_a = std::thread::spawn(move || {
            a.store_inner("k", "value-a", Duration::from_millis(300))
        });
        // B claims the key (version bump) before A's timeout
        // invalidation runs; A's timeout must not kill B.
        std::thread::sleep(Duration::from_millis(100));
        let b = mk(&storage);
        let handle_b = std::thread::spawn(move || {
            b.store_inner("k", "value-b", Duration::from_secs(5))
        });
        std::thread::sleep(Duration::from_millis(600));
        drop(release);
        assert!(handle_a.join().unwrap().is_err(), "A timed out");
        let result_b = handle_b.join().unwrap();
        assert!(result_b.is_ok(), "newer store survives A's timeout: {result_b:?}");
        assert_eq!(storage.retrieve("k").unwrap().as_deref(), Some("value-b"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn db_storage_delete_retry_spares_newer_value() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("delretry");
        let (pool, storage) = test_storage(&prefix).await;
        storage.store("k", "old").unwrap();
        let scoped = format!("{prefix}/k");
        let (snap_version, snap_generation) = {
            let guard = storage.cache.lock().unwrap();
            (guard.version_of(&scoped), guard.generation)
        };
        // A newer store lands after the retry was scheduled
        // with the old snapshot: the retry must not delete it.
        storage.store("k", "newer").unwrap();
        schedule_delete_retry(
            storage.pool.clone(),
            scoped,
            storage.cache.clone(),
            snap_version,
            snap_generation,
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(db_count(&pool, &prefix).await, 1, "newer row intact");
        assert_eq!(storage.retrieve("k").unwrap().as_deref(), Some("newer"));
    }

    #[test]
    fn revoked_marker_parse_shapes() {
        let digest = "a".repeat(64);
        assert_eq!(
            parse_revoked_marker(&format!("revoked:v1:{digest}")),
            Some(Some(digest))
        );
        assert_eq!(parse_revoked_marker("revoked:v1:unknown"), Some(None));
        // Malformed markers parse to None; callers treat that as
        // block-everything, never as "no quarantine".
        assert_eq!(parse_revoked_marker("revoked:v1:xyz"), None);
        assert_eq!(parse_revoked_marker("something-else"), None);
    }

    async fn scoped_row_count(pool: &SqlitePool, scoped: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM sideload_storage WHERE key = ?")
            .bind(scoped)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// N1 regression: the key row delete failing (injected SQL
    /// error, the old swallowed-error path) must neither be
    /// reported as success nor leave the revoked key servable —
    /// in-process, after a fresh load (restart), or via re-store
    /// of the same material. Background retry eventually deletes
    /// the row; a fresh key under the same scoped key then works.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoked_key_quarantine_blocks_service_until_deleted() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("revokequar");
        let (pool, storage) = test_storage(&prefix).await;
        let crypto = Crypto::new([9u8; 32]);
        let inner = "abc/key";
        let scoped = format!("{prefix}/{inner}");
        storage.store(inner, "revoked-private-key").unwrap();

        let prepared = prepare_revoked_key_quarantine(&pool, &crypto, &scoped)
            .await
            .unwrap();
        assert!(!prepared.pre_existing());
        // Row still present, but never served again.
        assert_eq!(scoped_row_count(&pool, &scoped).await, 1);
        assert_eq!(storage.retrieve(inner).unwrap(), None);
        // Fresh load (restart) re-derives quarantine from marker.
        let reloaded = DbStorage::load(storage.pool.clone(), &prefix, &crypto)
            .await
            .unwrap();
        assert_eq!(reloaded.retrieve(inner).unwrap(), None);
        // Re-storing the same revoked material is refused.
        assert!(storage.store(inner, "revoked-private-key").is_err());
        assert_eq!(storage.retrieve(inner).unwrap(), None);

        // Inject the DB failure the old code swallowed.
        sqlx::query(&format!(
            "CREATE TRIGGER sb_fail_key_delete BEFORE DELETE ON sideload_storage \
             WHEN OLD.key = '{scoped}' \
             BEGIN SELECT RAISE(ABORT, 'injected delete failure'); END"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let err = delete_quarantined_revoked_key(&pool, &crypto, &prepared)
            .await
            .unwrap_err();
        assert!(err.contains("隔离"), "delete failure is reported: {err}");
        assert_eq!(scoped_row_count(&pool, &scoped).await, 1, "row survived");
        assert_eq!(
            storage.retrieve(inner).unwrap(),
            None,
            "surviving revoked key still not served"
        );

        // Background retry deletes once the failure clears.
        sqlx::query("DROP TRIGGER sb_fail_key_delete")
            .execute(&pool)
            .await
            .unwrap();
        for _ in 0..80 {
            if scoped_row_count(&pool, &scoped).await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(scoped_row_count(&pool, &scoped).await, 0, "row deleted");

        // Fresh key material under the same scoped key works;
        // the revoked material stays refused and cannot clobber it.
        storage.store(inner, "fresh-private-key").unwrap();
        assert_eq!(
            storage.retrieve(inner).unwrap().as_deref(),
            Some("fresh-private-key")
        );
        assert!(storage.store(inner, "revoked-private-key").is_err());
        assert_eq!(
            storage.retrieve(inner).unwrap().as_deref(),
            Some("fresh-private-key")
        );
    }

    /// N1: every revocation definitively failed -> rollback
    /// restores service; an interrupted run (marker already
    /// persisted for the same value) is reported pre-existing
    /// and its key stays quarantined until deleted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoked_key_quarantine_rollback_and_pre_existing() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("revokeroll");
        let (pool, storage) = test_storage(&prefix).await;
        let crypto = Crypto::new([9u8; 32]);
        let inner = "abc/key";
        let scoped = format!("{prefix}/{inner}");
        storage.store(inner, "still-valid-key").unwrap();

        let prepared = prepare_revoked_key_quarantine(&pool, &crypto, &scoped)
            .await
            .unwrap();
        assert_eq!(storage.retrieve(inner).unwrap(), None);
        rollback_revoked_key_quarantine(&pool, &prepared)
            .await
            .unwrap();
        assert_eq!(
            storage.retrieve(inner).unwrap().as_deref(),
            Some("still-valid-key"),
            "rollback restores the still-valid key"
        );
        assert_eq!(
            scoped_row_count(&pool, &revoked_marker_key(&scoped)).await,
            0,
            "marker removed on rollback"
        );

        // Interrupted run: prepare, then prepare again without
        // resolution — the second run must see pre-existing.
        let first = prepare_revoked_key_quarantine(&pool, &crypto, &scoped)
            .await
            .unwrap();
        assert!(!first.pre_existing());
        let second = prepare_revoked_key_quarantine(&pool, &crypto, &scoped)
            .await
            .unwrap();
        assert!(second.pre_existing(), "interrupted run detected");
        assert_eq!(storage.retrieve(inner).unwrap(), None);
        delete_quarantined_revoked_key(&pool, &crypto, &second)
            .await
            .unwrap();
        assert_eq!(scoped_row_count(&pool, &scoped).await, 0);
        assert_eq!(storage.retrieve(inner).unwrap(), None);
        storage.store(inner, "fresh-private-key").unwrap();
        assert_eq!(
            storage.retrieve(inner).unwrap().as_deref(),
            Some("fresh-private-key")
        );
    }

    /// N1 unknown-digest path: an undecodable key row quarantines
    /// block-everything; after the row is deleted the marker is
    /// cleaned up so a fresh key is not blocked forever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoked_key_quarantine_unknown_digest_cleans_up() {
        let _hook = test_hooks::HOOK_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        test_hooks::clear();
        let prefix = unique_prefix("revokeunk");
        let (pool, storage) = test_storage(&prefix).await;
        let crypto = Crypto::new([9u8; 32]);
        let inner = "abc/key";
        let scoped = format!("{prefix}/{inner}");
        sqlx::query("INSERT INTO sideload_storage (key, value) VALUES (?, ?)")
            .bind(&scoped)
            .bind("enc:v1:not-base64!!")
            .execute(&pool)
            .await
            .unwrap();

        let prepared = prepare_revoked_key_quarantine(&pool, &crypto, &scoped)
            .await
            .unwrap();
        assert_eq!(storage.retrieve(inner).unwrap(), None);
        assert!(
            storage.store(inner, "fresh-private-key").is_err(),
            "unknown-digest quarantine blocks every value"
        );
        delete_quarantined_revoked_key(&pool, &crypto, &prepared)
            .await
            .unwrap();
        assert_eq!(scoped_row_count(&pool, &scoped).await, 0);
        assert_eq!(
            scoped_row_count(&pool, &revoked_marker_key(&scoped)).await,
            0,
            "unknown-digest marker cleaned up after delete"
        );
        storage.store(inner, "fresh-private-key").unwrap();
        assert_eq!(
            storage.retrieve(inner).unwrap().as_deref(),
            Some("fresh-private-key")
        );
    }

}
