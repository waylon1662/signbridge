use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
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
}

const ENC_PREFIX: &str = "enc:v1:";

fn shared_cache(prefix: &str) -> Arc<Mutex<SharedCache>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<Mutex<SharedCache>>>>> =
        OnceLock::new();
    let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = registry.lock().unwrap_or_else(|p| p.into_inner());
    map.entry(prefix.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(SharedCache::default())))
        .clone()
}

/// Drop the shared cache for a prefix (account deleted, certs
/// revoked) so no instance keeps serving removed values.
pub fn evict_storage_cache(prefix: &str) {
    let cache = shared_cache(prefix);
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    guard.generation += 1;
    guard.values.clear();
}

/// Remove one scoped key from the shared cache (DB row already
/// deleted by the caller).
pub fn evict_storage_key(scoped_key: &str) {
    if let Some((prefix, _)) = scoped_key.split_once('/') {
        let cache = shared_cache(prefix);
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.bump(scoped_key);
        guard.values.remove(scoped_key);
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
                let mut seen = std::collections::HashSet::new();
                for row in rows {
                    use sqlx::Row;
                    let key: String = row.get("key");
                    let value: String = row.get("value");
                    seen.insert(key.clone());
                    if !unchanged(&cache, &key) {
                        continue;
                    }
                    match decode_value(crypto, &key, &value) {
                        Some(plain) => {
                            cache.values.insert(key, plain);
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

    /// Synchronous DB write via the shared blocking pool, bounded by
    /// a timeout instead of an unbounded thread join.
    fn write_through(
        &self,
        key: &str,
        value: Option<&str>,
    ) -> Result<(bool, u64, u64), rootcause::Report> {
        let encoded = value.map(|v| encode_value(&self.crypto, key, v));
        // Bump first: any older queued job for this key is now
        // stale and will skip its SQL when it finally runs.
        let (version, generation) = {
            let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.bump(key)
        };
        let done = match run_blocking(
            self.pool.clone(),
            key.to_string(),
            encoded,
            self.cache.clone(),
            version,
            generation,
        ) {
            Ok(done) => done,
            Err(e) => {
                // Uncertain outcome (timeout / queue full): the
                // queued job may not have run yet. Bump the version
                // so it can never land after this error was
                // reported, and evict the cached value so the next
                // retrieve re-reads the DB truth instead of serving
                // a value whose persistence is unknown. A job
                // already executing its SQL cannot be cancelled;
                // its post-write recheck (run_blocking) undoes it
                // when it observes this version bump.
                let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                guard.bump(key);
                guard.values.remove(key);
                return Err(e);
            }
        };
        Ok((done, version, generation))
    }

    fn read_through(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let pool = self.pool.clone();
        let key_owned = key.to_string();
        let raw = run_blocking_query(pool, move |pool| async move {
            sqlx::query_scalar::<_, String>(
                "SELECT value FROM sideload_storage WHERE key = ?",
            )
            .bind(&key_owned)
            .fetch_optional(&pool)
            .await
            .map_err(|e| format!("sqlx: {e}"))
        })?;
        Ok(raw.and_then(|v| decode_value(&self.crypto, key, &v)))
    }
}

type BlockingJob = Box<dyn FnOnce() + Send>;

fn blocking_sender() -> &'static std::sync::mpsc::SyncSender<BlockingJob> {
    static SENDER: OnceLock<std::sync::mpsc::SyncSender<BlockingJob>> = OnceLock::new();
    SENDER.get_or_init(|| {
        // Bounded: a stuck worker must not accumulate an
        // unbounded queue of jobs holding secret values.
        let (tx, rx) = std::sync::mpsc::sync_channel::<BlockingJob>(64);
        let rx = Arc::new(Mutex::new(rx));
        // One worker: FIFO order means a later delete always
        // runs after (and beats) an earlier store.
        for i in 0..1 {
            let rx = rx.clone();
            std::thread::Builder::new()
                .name(format!("sb-storage-{i}"))
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            tracing::error!("storage worker runtime failed: {e}");
                            return;
                        }
                    };
                    loop {
                        let job = {
                            let guard = rx.lock().unwrap_or_else(|p| p.into_inner());
                            guard.recv()
                        };
                        match job {
                            Ok(job) => {
                                // Jobs block_on internally via the
                                // runtime handle passed through TLS.
                                RUNTIME.with(|cell| {
                                    *cell.borrow_mut() = Some(rt.handle().clone())
                                });
                                job();
                            }
                            Err(_) => break,
                        }
                    }
                })
                .expect("spawn storage worker");
        }
        tx
    })
}

thread_local! {
    static RUNTIME: std::cell::RefCell<Option<tokio::runtime::Handle>> =
        const { std::cell::RefCell::new(None) };
}

fn run_blocking_query<T, F, Fut>(pool: SqlitePool, f: F) -> Result<T, rootcause::Report>
where
    T: Send + 'static,
    F: FnOnce(SqlitePool) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    let (reply_tx, reply_rx) = std::sync::mpsc::channel::<Result<T, String>>();
    let job: BlockingJob = Box::new(move || {
        let handle = RUNTIME.with(|cell| cell.borrow().clone());
        let result = match handle {
            Some(handle) => handle.block_on(f(pool)),
            None => Err("storage worker has no runtime".to_string()),
        };
        let _ = reply_tx.send(result);
    });
    blocking_sender()
        .try_send(job)
        .map_err(|_| rootcause::report!("DbStorage blocking pool unavailable or full"))?;
    match reply_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(rootcause::report!("DbStorage operation failed: {e}")),
        Err(_) => Err(rootcause::report!("DbStorage operation timed out")),
    }
}

fn run_blocking(
    pool: SqlitePool,
    key: String,
    value: Option<String>,
    cache: Arc<Mutex<SharedCache>>,
    version: u64,
    generation: u64,
) -> Result<bool, rootcause::Report> {
    run_blocking_query(pool, move |pool| async move {
        {
            let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            if guard.generation != generation || guard.version_of(&key) != version {
                // Superseded (or evicted) while queued: skip SQL
                // so a timed-out store cannot resurrect a token
                // a newer delete already removed.
                return Ok(false);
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
        .map_err(|e| format!("sqlx: {e}"))?;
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
                let _ = sqlx::query(
                    "DELETE FROM sideload_storage WHERE key = ? AND value = ?",
                )
                .bind(&key)
                .bind(&v)
                .execute(&pool)
                .await;
            }
            return Ok(false);
        }
        Ok(result)
    })
}

impl SideloadingStorage for DbStorage {
    fn store(&self, key: &str, value: &str) -> Result<(), rootcause::Report> {
        let scoped = self.scoped_key(key);
        // Write through first: a failed DB write must not leave the
        // cache claiming a value that was never persisted.
        let (done, version, generation) = self.write_through(&scoped, Some(value))?;
        if !done {
            // Superseded/evicted while queued or executing: the
            // value was NOT persisted (or was undone). Reporting
            // success would let provisioning continue on state a
            // delete already removed.
            return Err(rootcause::report!(
                "DbStorage store superseded by a newer delete/evict"
            ));
        }
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        // Generation too: an evict during the write must not be
        // undone by this cache backfill.
        if cache.version_of(&scoped) == version && cache.generation == generation {
            cache.values.insert(scoped, value.to_string());
        }
        Ok(())
    }

    fn retrieve(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let scoped = self.scoped_key(key);
        {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(v) = cache.values.get(&scoped) {
                return Ok(Some(v.clone()));
            }
        }
        // Cache miss: verify against the DB (another writer may have
        // stored it after this instance loaded) before answering.
        let (version_before, generation_before) = {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            (cache.version_of(&scoped), cache.generation)
        };
        match self.read_through(&scoped)? {
            Some(v) => {
                let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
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
        let scoped = self.scoped_key(key);
        let (existed_in_db, version, generation) = self.write_through(&scoped, None)?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let removed = if cache.version_of(&scoped) == version && cache.generation == generation {
            cache.values.remove(&scoped).is_some()
        } else {
            false
        };
        Ok(removed || existed_in_db)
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
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect(&url)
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
            .connect(&url)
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
    async fn db_storage_write_semantics() {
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
}
