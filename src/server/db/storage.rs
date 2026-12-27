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
    cache: Arc<Mutex<HashMap<String, String>>>,
}

const ENC_PREFIX: &str = "enc:v1:";

fn shared_cache(prefix: &str) -> Arc<Mutex<HashMap<String, String>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<Mutex<HashMap<String, String>>>>>> =
        OnceLock::new();
    let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = registry.lock().unwrap_or_else(|p| p.into_inner());
    map.entry(prefix.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())))
        .clone()
}

/// Drop the shared cache for a prefix (account deleted, certs
/// revoked) so no instance keeps serving removed values.
pub fn evict_storage_cache(prefix: &str) {
    let cache = shared_cache(prefix);
    cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// Remove one scoped key from the shared cache (DB row already
/// deleted by the caller).
pub fn evict_storage_key(scoped_key: &str) {
    if let Some((prefix, _)) = scoped_key.split_once('/') {
        let cache = shared_cache(prefix);
        cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(scoped_key);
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
        let rows = sqlx::query(
            "SELECT key, value FROM sideload_storage WHERE key LIKE ? ESCAPE '\\'",
        )
        .bind(&pattern)
        .fetch_all(&pool)
        .await?;

        let cache = shared_cache(prefix);
        {
            let mut cache = cache.lock().unwrap_or_else(|p| p.into_inner());
            // DB is authoritative on load: refresh every row, and drop
            // cached keys the DB no longer has under this prefix.
            let mut seen = std::collections::HashSet::new();
            for row in rows {
                use sqlx::Row;
                let key: String = row.get("key");
                let value: String = row.get("value");
                seen.insert(key.clone());
                match decode_value(crypto, &key, &value) {
                    Some(plain) => {
                        cache.insert(key, plain);
                    }
                    None => {
                        cache.remove(&key);
                        tracing::warn!(
                            "sideload_storage row {} undecryptable; treating as missing",
                            crate::server::auth::mask_tail(&key)
                        );
                    }
                }
            }
            cache.retain(|k, _| seen.contains(k));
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
    fn write_through(&self, key: &str, value: Option<&str>) -> Result<bool, rootcause::Report> {
        let encoded = value.map(|v| encode_value(&self.crypto, key, v));
        run_blocking(self.pool.clone(), key.to_string(), encoded)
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

fn blocking_sender() -> &'static std::sync::mpsc::Sender<BlockingJob> {
    static SENDER: OnceLock<std::sync::mpsc::Sender<BlockingJob>> = OnceLock::new();
    SENDER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<BlockingJob>();
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..2 {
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
        .send(job)
        .map_err(|_| rootcause::report!("DbStorage blocking pool unavailable"))?;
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
) -> Result<bool, rootcause::Report> {
    run_blocking_query(pool, move |pool| async move {
        if let Some(v) = value {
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
        .map_err(|e| format!("sqlx: {e}"))
    })
}

impl SideloadingStorage for DbStorage {
    fn store(&self, key: &str, value: &str) -> Result<(), rootcause::Report> {
        let scoped = self.scoped_key(key);
        // Write through first: a failed DB write must not leave the
        // cache claiming a value that was never persisted.
        self.write_through(&scoped, Some(value))?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.insert(scoped, value.to_string());
        Ok(())
    }

    fn retrieve(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let scoped = self.scoped_key(key);
        {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(v) = cache.get(&scoped) {
                return Ok(Some(v.clone()));
            }
        }
        // Cache miss: verify against the DB (another writer may have
        // stored it after this instance loaded) before answering.
        match self.read_through(&scoped)? {
            Some(v) => {
                let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                cache.insert(scoped, v.clone());
                Ok(Some(v))
            }
            None => Ok(None),
        }
    }

    fn delete(&self, key: &str) -> Result<bool, rootcause::Report> {
        let scoped = self.scoped_key(key);
        let existed_in_db = self.write_through(&scoped, None)?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        Ok(cache.remove(&scoped).is_some() || existed_in_db)
    }
}
