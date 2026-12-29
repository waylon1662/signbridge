use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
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

    fn store_inner(
        &self,
        key: &str,
        value: &str,
        timeout: Duration,
    ) -> Result<(), rootcause::Report> {
        let scoped = self.scoped_key(key);
        // Write through first: a failed DB write must not leave the
        // cache claiming a value that was never persisted.
        let result = self.write_through(&scoped, Some(value), timeout)?;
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
        match self.read_raw(&scoped) {
            Ok(raw) if raw.as_deref() == result.encoded.as_deref() => Ok(()),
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
        let scoped = self.scoped_key(key);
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
                match self.read_raw(&scoped) {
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
        match self.read_raw(&scoped) {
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
    /// write that never landed): on timeout the version is bumped
    /// (a still-queued job will skip; a job mid-SQL undoes itself
    /// at its post-check), then a reconcile job queued FIFO behind
    /// the write reads the DB truth. If the write did land (reply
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
        // Phase flag shared with the write job: 1 once its
        // post-check passed (it will no longer undo itself), so
        // a lost-reply reconcile can tell "landed for good" from
        // "landed but about to be undone".
        let phase = Arc::new(AtomicU8::new(0));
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
                let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                guard.bump(key);
                guard.values.remove(key);
                Err(rootcause::report!(
                    "DbStorage blocking pool unavailable or full"
                ))
            }
            Err(BlockingError::Failed(message)) => {
                let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                guard.bump(key);
                guard.values.remove(key);
                drop(guard);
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
                // Invalidate first: queued job skips, mid-SQL job
                // undoes at post-check. Evict cache so retrieve
                // re-reads DB truth meanwhile.
                let (bumped_version, bumped_generation) = {
                    let mut guard =
                        self.cache.lock().unwrap_or_else(|p| p.into_inner());
                    let bumped = guard.bump(key);
                    guard.values.remove(key);
                    bumped
                };
                // Reconcile by reading the DB directly, NOT via
                // the single FIFO worker: a lost-reply write job
                // (SQL + post-check done, reply delayed) still
                // occupies the worker, so a queued reconcile
                // would time out behind it and misreport a
                // landed write as unknown (then undo it). The
                // phase flag distinguishes landed-for-good
                // (post-check passed) from landed-but-will-undo.
                let reconcile = reconcile_direct(
                    self.pool.clone(),
                    key,
                    &encoded,
                    &phase,
                    reconcile_phase_timeout(timeout),
                );
                match reconcile {
                    Ok(landed) => {
                        if landed {
                            if let Some(plain) = value {
                                let mut guard = self
                                    .cache
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner());
                                if guard.version_of(key) == bumped_version
                                    && guard.generation == bumped_generation
                                {
                                    guard
                                        .values
                                        .insert(key.to_string(), plain.to_string());
                                }
                            }
                            Ok(WriteResult {
                                outcome: WriteOutcome::Applied(true),
                                version: bumped_version,
                                generation: bumped_generation,
                                encoded,
                            })
                        } else {
                            Err(rootcause::report!(
                                "DbStorage operation timed out and did not persist"
                            ))
                        }
                    }
                    Err(_) => {
                        // Worker wedged past both waits: hand the
                        // end-state enforcement to a background
                        // retry and report the unknown outcome
                        // explicitly instead of a clean failure.
                        match &encoded {
                            Some(enc) => schedule_conditional_undo(
                                self.pool.clone(),
                                key.to_string(),
                                enc.clone(),
                            ),
                            None => schedule_delete_retry(
                                self.pool.clone(),
                                key.to_string(),
                                self.cache.clone(),
                                bumped_version,
                                bumped_generation,
                            ),
                        }
                        Err(rootcause::report!(
                            "DbStorage operation timed out; outcome unknown, background reconciliation scheduled"
                        ))
                    }
                }
            }
        }
    }

    fn read_raw(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let key_owned = key.to_string();
        run_blocking_query(self.pool.clone(), BLOCKING_TIMEOUT, move |pool| async move {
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

    fn read_through(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let raw = self.read_raw(key)?;
        Ok(raw.and_then(|v| decode_value(&self.crypto, key, &v)))
    }
}

/// Total budget for one synchronous storage operation as seen by
/// the (possibly async) caller (P2-7): the trait is sync, so the
/// caller thread blocks — bound the whole operation, not each
/// phase. Write phase gets 60%, reconcile the remainder.
const BLOCKING_TIMEOUT: Duration = Duration::from_secs(10);
fn write_phase_timeout(total: Duration) -> Duration {
    total.mul_f64(0.6)
}
fn reconcile_phase_timeout(total: Duration) -> Duration {
    total.mul_f64(0.4)
}
const UNDO_FAILED_MARKER: &str = "sb-undo-failed:";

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
    std::thread::spawn(move || {
        for attempt in 0..30u32 {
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
    std::thread::spawn(move || {
        for attempt in 0..30u32 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(2));
            }
            // P2-6: only delete while no newer mutation has
            // claimed the key. A version/generation move means a
            // newer store/delete owns the row now; deleting
            // unconditionally would remove the new value.
            {
                let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                if guard.version_of(&key) != version
                    || guard.generation != generation
                {
                    return;
                }
            }
            let key = key.clone();
            let result = run_blocking_query(pool.clone(), BLOCKING_TIMEOUT, move |pool| async move {
                sqlx::query("DELETE FROM sideload_storage WHERE key = ?")
                    .bind(&key)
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
            "DbStorage background delete for {} gave up",
            crate::server::auth::mask_tail(&key)
        );
    });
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


/// Direct DB read for reconcile, bypassing the storage worker
/// queue (see write_through). Returns Ok(true) when the write
/// landed for good, Ok(false) when it definitively did not,
/// Err when still undecided at the deadline.
fn reconcile_direct(
    pool: SqlitePool,
    key: &str,
    encoded: &Option<String>,
    phase: &Arc<AtomicU8>,
    budget: Duration,
) -> Result<bool, BlockingError> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(BlockingError::TimedOut);
        }
        let (reply_tx, reply_rx) =
            std::sync::mpsc::channel::<Result<Option<String>, String>>();
        let pool = pool.clone();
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
                    sqlx::query_scalar::<_, String>(
                        "SELECT value FROM sideload_storage WHERE key = ?",
                    )
                    .bind(&key_owned)
                    .fetch_optional(&pool)
                    .await
                    .map_err(|e| format!("sqlx: {e}"))
                });
                let _ = reply_tx.send(result);
            });
        if spawned.is_err() {
            return Err(BlockingError::TimedOut);
        }
        let raw = match reply_rx.recv_timeout(remaining) {
            Ok(Ok(raw)) => raw,
            Ok(Err(e)) => return Err(BlockingError::Failed(e)),
            Err(_) => return Err(BlockingError::TimedOut),
        };
        let landed = match encoded {
            Some(enc) => raw.as_deref() == Some(enc.as_str()),
            None => raw.is_none(),
        };
        if phase.load(Ordering::SeqCst) == 1 {
            // Post-check passed: the job will not undo itself,
            // so the row state is the final truth.
            return Ok(landed);
        }
        if std::time::Instant::now() >= deadline {
            return Err(BlockingError::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(10));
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
        .map_err(|e| format!("sqlx: {e}"))?;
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
                    return Err(format!("{UNDO_FAILED_MARKER}{last_err}"));
                }
            }
            return Ok(WriteOutcome::Skipped);
        }
        phase.store(1, Ordering::SeqCst);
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
        // reconcile queues behind the store. Releasing the worker
        // lets the store observe its invalidation and skip, then
        // reconcile confirms nothing persisted.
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
        test_hooks::set_delay(
            test_hooks::DelayPoint::AfterSql,
            Duration::from_millis(700),
        );
        let result = storage.store_inner("k", "secret", Duration::from_millis(250));
        assert!(result.is_err(), "caller was told it failed");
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
            Duration::from_millis(700),
        );
        let result = storage.store_inner("k", "secret", Duration::from_millis(250));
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
            Duration::from_millis(700),
        );
        let result = storage.store_inner("k2", "secret2", Duration::from_millis(250));
        assert!(result.is_err());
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
}
