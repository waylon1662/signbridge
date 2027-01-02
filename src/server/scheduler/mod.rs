use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::server::{
    db,
    state::{AppState, JobKind, JobRequest},
};

/// Jobs currently executing (including retry backoff). The
/// shutdown path waits for this to drain instead of exiting
/// mid-sign; queued-but-not-started jobs stay queued in the DB
/// and are failed as orphans on next start, as before.
static ACTIVE_JOBS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// In-process cancel requests for running jobs. Queued jobs are
/// cancelled in the DB (claim CAS then refuses them); a running
/// job stops at its next checkpoint — before an attempt, during
/// retry backoff, or instead of retrying after a failure. A sign
/// already inside Apple portal calls is not aborted mid-flight
/// (remote state would be unknown); if it succeeds the job is
/// done, if it fails it lands as cancelled, never retried.
fn cancel_requests(
) -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static REQ: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<String>>,
    > = std::sync::OnceLock::new();
    REQ.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

pub fn request_job_cancel(job_id: &str) {
    cancel_requests()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(job_id.to_string());
}

fn job_cancel_requested(job_id: &str) -> bool {
    cancel_requests()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(job_id)
}

fn clear_job_cancel(job_id: &str) {
    cancel_requests()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(job_id);
}

pub fn active_jobs() -> usize {
    ACTIVE_JOBS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Live job ids (refcounted), authoritative for the stuck-job
/// reclaim below: single-instance lock means every 'running'
/// row is owned by this process, so a job whose execute_job is
/// still alive — in an attempt, in retry backoff, or waiting to
/// re-acquire a worker permit — must never be reclaimed as
/// stuck, however old last_attempt_at looks. The 65-minute
/// heuristic alone could mislabel exactly that job (60-minute
/// attempt timeout + backoff + permit queue > 5-minute margin).
fn live_jobs() -> &'static std::sync::Mutex<std::collections::HashMap<String, usize>> {
    static LIVE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, usize>>,
    > = std::sync::OnceLock::new();
    LIVE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn job_is_live(job_id: &str) -> bool {
    live_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains_key(job_id)
}

struct ActiveJobGuard {
    job_id: String,
}

impl ActiveJobGuard {
    fn new(job_id: &str) -> Self {
        ACTIVE_JOBS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *live_jobs()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(job_id.to_string())
            .or_insert(0) += 1;
        Self {
            job_id: job_id.to_string(),
        }
    }
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        ACTIVE_JOBS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let mut map = live_jobs().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = map.get_mut(&self.job_id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.job_id);
            }
        }
    }
}

/// Reclaim 'running' jobs with no live worker past the
/// per-attempt ceiling. Candidates are re-checked per row
/// (status + age + not live) at update time, so a job that
/// started a new attempt or finished meanwhile is untouched.
async fn reclaim_stuck_jobs(state: &AppState) {
    let cutoff = chrono::Utc::now().timestamp() - 65 * 60;
    let candidates: Vec<String> = match sqlx::query_scalar(
        "SELECT id FROM jobs WHERE status = 'running' \
           AND COALESCE(last_attempt_at, started_at, 0) < ?",
    )
    .bind(cutoff)
    .fetch_all(&state.db)
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            warn!("Scheduler: stuck-job reclaim failed: {e}");
            return;
        }
    };
    let mut reclaimed = 0u64;
    for job_id in candidates {
        if job_is_live(&job_id) {
            continue;
        }
        match sqlx::query(
            "UPDATE jobs SET status = 'failed', \
             error = '任务超时未结束（进程内监督回收），请重试' \
             WHERE id = ? AND status = 'running' \
               AND COALESCE(last_attempt_at, started_at, 0) < ?",
        )
        .bind(&job_id)
        .bind(cutoff)
        .execute(&state.db)
        .await
        {
            Ok(r) => reclaimed += r.rows_affected(),
            Err(e) => warn!("Scheduler: stuck-job reclaim failed: {e}"),
        }
    }
    if reclaimed > 0 {
        warn!("Scheduler: reclaimed {reclaimed} stuck running job(s)");
    }
}

pub async fn run_scheduler(state: AppState) {
    let interval_secs = state.config.scheduler.interval_hours * 3600;
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    // A long check (device unreachable etc.) must not burst catch-up
    // ticks back to back.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    info!(
        "Refresh scheduler started, checking every {} hours",
        state.config.scheduler.interval_hours
    );

    loop {
        ticker.tick().await;
        check_and_enqueue(&state).await;
    }
}

async fn check_and_enqueue(state: &AppState) {
    // REV-14: bound the jobs table (terminal rows >30 days, cap
    // 1000) on every scheduler round; failure only logs.
    match db::prune_terminal_jobs(&state.db, chrono::Utc::now().timestamp()).await {
        Ok(n) if n > 0 => info!("Scheduler: pruned {n} old terminal job(s)"),
        Ok(_) => {}
        Err(e) => warn!("Scheduler: terminal job prune failed: {e}"),
    }
    // SB-SRV-16: a job stuck 'running' past the per-attempt
    // ceiling (60min + margin) with no live worker (panic /
    // terminal-write failure) is failed in-process instead of
    // waiting for a restart. Live execute_job ids are exempt
    // (see live_jobs), so the time heuristic can no longer
    // mislabel a job in retry backoff / permit queue.
    reclaim_stuck_jobs(state).await;
    let window = state.config.scheduler.refresh_window_days;
    let apps = match db::apps_needing_refresh(&state.db, window).await {
        Ok(a) => a,
        Err(e) => {
            error!("Scheduler: failed to query apps: {e}");
            return;
        }
    };

    if apps.is_empty() {
        info!("Scheduler: no apps need refresh");
        return;
    }

    info!(
        "Scheduler: {} app(s) need refresh, verifying device state",
        apps.len()
    );

    // Group by device so we only open one instproxy connection per device.
    let mut apps_by_device: std::collections::HashMap<String, Vec<db::AppRow>> =
        std::collections::HashMap::new();
    for app in apps {
        apps_by_device
            .entry(app.device_id.clone())
            .or_default()
            .push(app);
    }

    let mut verified_apps = Vec::new();
    for (device_id, device_apps) in apps_by_device {
        let device = match db::get_device(&state.db, &device_id).await {
            Ok(Some(d)) => d,
            Ok(None) => {
                warn!("Scheduler: device {device_id} not found");
                continue;
            }
            Err(e) => {
                error!("Scheduler: failed to get device {device_id}: {e}");
                continue;
            }
        };

        let pairing_bytes = match state.crypto.decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(&device.udid),
            &device.pairing_blob,
        ) {
            Ok(b) => b,
            Err(e) => {
                warn!("Scheduler: failed to decrypt pairing for device {device_id}: {e}");
                continue;
            }
        };

        let installed = match crate::server::sideload::list_installed_bundle_ids(
            &device.ip,
            device.mdns_ip.as_deref(),
            crate::server::sideload::pairing_port(device.port),
            &pairing_bytes,
            &device.udid,
        )
        .await
        {
            Ok(ids) => ids,
            Err(e) => {
                warn!("Scheduler: device {device_id} unreachable, skipping: {e}");
                continue;
            }
        };

        if installed.is_empty() {
            warn!("Scheduler: device {device_id} returned no apps, skipping prune");
            verified_apps.extend(device_apps);
            continue;
        }

        // An installed list missing most known apps is incomplete
        // (partial instproxy answer), not a mass uninstall: present
        // apps still refresh, missing ones are not even stale-marked.
        // SB-SRV-07: known-apps query failure is not "no known
        // apps" — skip stale-marking for this device entirely
        // (present apps still refresh next round).
        let known: Vec<String> = match sqlx::query_scalar(
            "SELECT bundle_id FROM apps WHERE device_id = ? AND installed_at IS NOT NULL",
        )
        .bind(&device_id)
        .fetch_all(&state.db)
        .await
        {
            Ok(k) => k,
            Err(e) => {
                warn!(
                    "Scheduler: known-apps query for device {device_id} failed ({e}); skipping stale-marking"
                );
                verified_apps.extend(
                    device_apps
                        .into_iter()
                        .filter(|a| installed.contains(&a.bundle_id)),
                );
                continue;
            }
        };
        let missing_known = known.iter().filter(|b| !installed.contains(*b)).count();
        let incomplete = known.len() >= 4 && missing_known * 2 > known.len();
        if incomplete {
            warn!(
                "Scheduler: device {device_id} installed list looks incomplete \
                 ({missing_known}/{} known apps missing); not stale-marking",
                known.len()
            );
        }

        for app in device_apps {
            if installed.contains(&app.bundle_id) {
                let _ = sqlx::query(
                    "UPDATE apps SET stale_count = 0, stale_since = NULL WHERE id = ?",
                )
                .bind(&app.id)
                .execute(&state.db)
                .await;
                verified_apps.push(app);
            } else if incomplete {
                // Unverified either way; skip this round.
                continue;
            } else {
                // Mark stale; delete only after 3 consecutive
                // confirmations across scheduler rounds.
                let now_ts = chrono::Utc::now().timestamp();
                let stale_row: Option<(i64, Option<i64>)> = sqlx::query_as(
                    "UPDATE apps SET stale_count = stale_count + 1, \
                     stale_since = COALESCE(stale_since, ?) WHERE id = ? \
                     RETURNING stale_count, stale_since",
                )
                .bind(now_ts)
                .bind(&app.id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
                let (stale_count, stale_since) =
                    stale_row.unwrap_or((1, Some(now_ts)));
                // Count alone is schedule-interval-dependent (three
                // manual runs in a minute must not delete): also
                // require the app to have been missing for 24h.
                let stale_long_enough = stale_since
                    .map(|since| now_ts - since >= 24 * 3600)
                    .unwrap_or(false);
                if stale_count >= 3 && stale_long_enough {
                    info!(
                        "Scheduler: {} missing in {stale_count} consecutive checks, removing",
                        app.bundle_id
                    );
                    match db::delete_app(&state.db, &app.id, &[]).await {
                        Ok(()) => remove_unshared_ipa(state, &app).await,
                        Err(e) => {
                            error!("Scheduler: failed to delete stale app {}: {e}", app.id)
                        }
                    }
                } else {
                    info!(
                        "Scheduler: {} not found on device (stale {stale_count}/3, 24h gate {})",
                        app.bundle_id,
                        if stale_long_enough { "met" } else { "pending" }
                    );
                }
            }
        }
    }

    if verified_apps.is_empty() {
        info!("Scheduler: no apps verified for refresh");
        return;
    }

    info!(
        "Scheduler: {} app(s) verified for refresh",
        verified_apps.len()
    );

    for app in verified_apps {
        let account_id = match app.account_id {
            Some(ref id) => id.clone(),
            None => {
                warn!("Scheduler: no account for app {}", app.id);
                continue;
            }
        };

        // The snapshot is stale by now (device verification can
        // take minutes): if refresh was disabled, or the app was
        // re-pointed at another account/device, do not enqueue.
        // Deletion itself is also fenced atomically in
        // db::insert_job; this covers the disable/re-point cases
        // a conditional insert cannot see.
        match db::get_app(&state.db, &app.id).await {
            Ok(Some(current))
                if current.refresh_enabled
                    && current.account_id.as_deref() == Some(account_id.as_str())
                    && current.device_id == app.device_id => {}
            Ok(_) => {
                info!(
                    "Scheduler: app {} changed or refresh disabled during verification, skipping",
                    app.id
                );
                continue;
            }
            Err(e) => {
                error!("Scheduler: failed to re-check app {}: {e}", app.id);
                continue;
            }
        }
        if let Some(existing) = db::active_job_for_app(&state.db, &app.id).await {
            info!("Scheduler: refresh already queued for app {} ({existing}), skipping", app.id);
            continue;
        }
        // Disk reservation before admission (REV-07): scheduler
        // signing shares the /sign waterline accounting. On
        // rejection skip this round; the next round retries.
        let ipa_len = match &app.ipa_path {
            Some(path) => tokio::fs::metadata(path).await.map(|m| m.len()).unwrap_or(0),
            None => 0,
        };
        let disk_reservation = match crate::server::api::reserve_disk_bytes(
            state,
            crate::server::api::portal_sign_reserve_bytes(ipa_len),
        )
        .await
        {
            Ok(r) => Some(r),
            Err(e) => {
                warn!("Scheduler: refresh for app {} deferred: {e}", app.id);
                continue;
            }
        };
        let job_id = uuid::Uuid::new_v4().to_string();
        match db::insert_job(&state.db, &job_id, &app.id, "refresh").await {
            Ok(true) => {}
            Ok(false) => {
                info!("Scheduler: refresh already active for app {}, skipping", app.id);
                continue;
            }
            Err(e) => {
                error!("Scheduler: failed to insert job: {e}");
                continue;
            }
        }

        let req = JobRequest {
            job_id: job_id.clone(),
            app_id: app.id.clone(),
            device_id: app.device_id.clone(),
            account_id,
            kind: JobKind::Refresh,
            disk_reservation,
        };

        if let Err(e) = enqueue_job(state, req).await {
            error!("Scheduler: failed to enqueue job {job_id}: {e}");
        } else {
            info!(
                "Scheduler: enqueued refresh job {job_id} for app {}",
                app.id
            );
        }
    }
}

/// Bounded enqueue: never blocks on a full queue. On failure the
/// job row is immediately failed so it cannot sit 'queued' forever
/// holding the one-active-job slot.
pub async fn enqueue_job(state: &AppState, req: JobRequest) -> Result<(), String> {
    let job_id = req.job_id.clone();
    match state.job_tx.try_send(req) {
        Ok(()) => Ok(()),
        Err(e) => {
            let msg = format!("任务队列已满或已关闭，未能入队：{e}");
            if let Err(db_err) =
                db::update_job_status(&state.db, &job_id, "failed", Some(&msg)).await
            {
                error!("Job {job_id}: enqueue failed and marking failed also failed: {db_err}");
            }
            Err(msg)
        }
    }
}

async fn remove_unshared_ipa(state: &AppState, app: &db::AppRow) {
    let Some(path) = &app.ipa_path else { return };
    if std::path::Path::new(path) == crate::server::api::sidebridge_ipa_path(state) {
        return;
    }
    let refs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE ipa_path = ?")
        .bind(path)
        .fetch_one(&state.db)
        .await
        .unwrap_or(1);
    if refs > 0 {
        return;
    }
    let ipa_dir = std::path::Path::new(&state.config.storage.ipa_dir);
    let candidate = std::path::Path::new(path);
    if candidate
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        let _ = tokio::fs::remove_file(candidate).await;
        return;
    }
    if let (Ok(dir), Ok(file)) = (ipa_dir.canonicalize(), candidate.canonicalize()) {
        if file.starts_with(&dir) {
            let _ = tokio::fs::remove_file(&file).await;
        }
    }
}

pub async fn run_workers(state: AppState, mut rx: mpsc::Receiver<JobRequest>) {
    let workers = state.config.scheduler.worker_threads;
    info!("Job worker pool started with {workers} workers");

    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(workers));

    loop {
        // Permit first: a request is only taken off the bounded
        // channel when a worker slot is actually free.
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let Some(req) = rx.recv().await else { break };
        let state = state.clone();
        let semaphore = semaphore.clone();
        // SB-SRV-16: supervise the worker task; a panic must mark
        // the job failed (with retries), not leave it 'running'.
        tokio::spawn(async move {
            let job_id = req.job_id.clone();
            let db = state.db.clone();
            let handle = tokio::spawn(execute_job(state, req, permit, semaphore));
            if let Err(e) = handle.await {
                error!("Job {job_id} worker panicked: {e}");
                for attempt in 0..3 {
                    if db::update_job_status(
                        &db,
                        &job_id,
                        "failed",
                        Some("任务执行异常中断（worker panic），请重试"),
                    )
                    .await
                    .is_ok()
                    {
                        break;
                    }
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        });
    }
}

async fn execute_job(
    state: AppState,
    req: JobRequest,
    mut permit: tokio::sync::OwnedSemaphorePermit,
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
) {
    let _active_guard = ActiveJobGuard::new(&req.job_id);
    // Hold the disk reservation for the whole execution
    // (including retry backoff); released when this returns.
    let _disk_reservation = req.disk_reservation.clone();
    let job_id = &req.job_id;
    info!(
        "Running job {job_id} ({:?})",
        match &req.kind {
            JobKind::Install { .. } => "install",
            JobKind::SignOnly { .. } | JobKind::SignSideBridge { .. } => "sign",
            JobKind::Refresh => "refresh",
        }
    );

    // CAS queued -> running: a job recovered as orphan, already
    // claimed, or never inserted (unique-index conflict) must not run.
    match db::claim_job(&state.db, job_id).await {
        Ok(true) => {}
        Ok(false) => {
            warn!("Job {job_id}: not queued anymore, skipping");
            // Cancelled while queued: drop the one-shot install
            // IPA now instead of leaving it for orphan cleanup.
            if let JobKind::Install { ipa_path } | JobKind::SignOnly { ipa_path, .. } = &req.kind {
                let path = std::path::Path::new(ipa_path);
                if path
                    .parent()
                    .and_then(|p| p.file_name())
                    .map(|n| n == "tmp")
                    .unwrap_or(false)
                {
                    let _ = tokio::fs::remove_file(path).await;
                    let _ = sqlx::query(
                        "UPDATE apps SET ipa_path = NULL WHERE ipa_path = ?",
                    )
                    .bind(ipa_path)
                    .execute(&state.db)
                    .await;
                }
            }
            if let JobKind::SignSideBridge { temp_dir } = &req.kind {
                let _ = tokio::fs::remove_dir_all(temp_dir).await;
            }
            clear_job_cancel(job_id);
            return;
        }
        Err(e) => {
            error!("Job {job_id}: failed to claim: {e}");
            let _ = db::update_job_status(
                &state.db,
                job_id,
                "failed",
                Some(&format!("任务认领失败：{e}")),
            )
            .await;
            return;
        }
    }

    // 续签（定时/手动都走这里）失败自动重试：最多 3 次，
    // 间隔 20s/60s；每次都记 attempts，队列页与 /status 可查。
    // 安装任务不重试（用户在场，失败直接报）。
    let max_attempts: u32 = match &req.kind {
        JobKind::Refresh => 3,
        JobKind::Install { .. } | JobKind::SignOnly { .. } | JobKind::SignSideBridge { .. } => 1,
    };
    let mut attempt: u32 = 0;
    let result = loop {
        if job_cancel_requested(job_id) {
            break Err(anyhow::anyhow!("用户取消"));
        }
        attempt += 1;
        if let Err(e) = sqlx::query(
            "UPDATE jobs SET attempts = ?, last_attempt_at = ? WHERE id = ?",
        )
        .bind(attempt as i64)
        .bind(chrono::Utc::now().timestamp())
        .bind(job_id)
        .execute(&state.db)
        .await
        {
            warn!("Job {job_id}: attempts update failed: {e}");
        }
        // Total per-attempt ceiling: a hung portal/device call
        // must not hold a worker slot forever.
        let attempt_result = tokio::time::timeout(
            Duration::from_secs(60 * 60),
            run_job(&state, &req),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!("任务超时（60 分钟），已中止"))
        });
        match attempt_result {
            Ok(v) => break Ok(v),
            Err(e) if attempt < max_attempts
                && !job_cancel_requested(job_id)
                && crate::server::api::is_transient_portal_error(&e.to_string()) =>
            {
                warn!(
                    "Job {job_id} attempt {attempt}/{max_attempts} failed: {e}; retrying"
                );
                // Direct reset: update_job_progress is monotonic
                // and would refuse to rewind to 0 for the retry.
                let _ = sqlx::query(
                    "UPDATE jobs SET progress = 0, stage = ? WHERE id = ?",
                )
                .bind(format!("refresh_retry_{attempt}_of_{max_attempts}"))
                .bind(job_id)
                .execute(&state.db)
                .await;
                let delay = if attempt == 1 { 20 } else { 60 };
                // Release the worker slot while backing off.
                drop(permit);
                // Backoff is cancellable in 500ms slices.
                let deadline =
                    tokio::time::Instant::now() + Duration::from_secs(delay);
                while tokio::time::Instant::now() < deadline
                    && !job_cancel_requested(job_id)
                {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                permit = match semaphore.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break Err(anyhow::anyhow!("worker pool closed during retry")),
                };
            }
            Err(e) => break Err(e),
        }
    };

    // A one-shot install IPA under ipa_dir/tmp is deleted once the
    // job ends, and app rows pointing at it are unlinked.
    if let JobKind::Install { ipa_path } | JobKind::SignOnly { ipa_path, .. } = &req.kind {
        let path = std::path::Path::new(ipa_path);
        if path.parent().and_then(|p| p.file_name()).map(|n| n == "tmp").unwrap_or(false) {
            let _ = tokio::fs::remove_file(path).await;
            let _ = sqlx::query("UPDATE apps SET ipa_path = NULL WHERE ipa_path = ?")
                .bind(ipa_path)
                .execute(&state.db)
                .await;
        }
    }

    if result.is_err() {
        if let JobKind::SignSideBridge { temp_dir } = &req.kind {
            // 失败/取消：临时文件夹连原包/半成品一起删，不留残留。
            let _ = tokio::fs::remove_dir_all(temp_dir).await;
        }
    }
    match result {
        Ok(real_bundle_id) => {
            if matches!(req.kind, JobKind::SignOnly { .. } | JobKind::SignSideBridge { .. }) {
                // 只签名：还没装到手机，不标已安装；助手 USB
                // 装完后同步设备记录。任务 done = 已签包可下载。
                let _ = db::update_job_progress(&state.db, job_id, 100, "signed").await;
                let mut done_err = None;
                for attempt in 0..3 {
                    match db::update_job_status(&state.db, job_id, "done", None).await {
                        Ok(()) => { done_err = None; break; }
                        Err(e) => {
                            done_err = Some(e);
                            if attempt < 2 {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                            }
                        }
                    }
                }
                if let Some(e) = done_err {
                    error!("Job {job_id}: marking done failed after retries: {e}");
                }
                info!("Job {job_id} sign-only complete (bundle id: {real_bundle_id})");
                clear_job_cancel(job_id);
                return;
            }
            // Mark installed first (with retries); a job is only
            // 'done' when the DB actually recorded the install.
            let mut mark_err: Option<String> = None;
            for i in 0..3 {
                match db::mark_app_installed(&state.db, &req.app_id, &real_bundle_id).await {
                    Ok(_) => {
                        mark_err = None;
                        break;
                    }
                    Err(e) => {
                        mark_err = Some(e.to_string());
                        if i < 2 {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            if let Some(e) = mark_err {
                error!("Job {job_id}: installed but DB update failed: {e}");
                let _ = db::update_job_status(
                    &state.db,
                    job_id,
                    "failed",
                    Some(&format!("已安装但记录失败，请刷新核对：{e}")),
                )
                .await;
                return;
            }
            // SB-SRV-16: terminal writes retry; a single DB hiccup
            // must not strand the job in 'running'.
            let mut done_err = None;
            for attempt in 0..3 {
                match db::update_job_status(&state.db, job_id, "done", None).await {
                    Ok(()) => { done_err = None; break; }
                    Err(e) => {
                        done_err = Some(e);
                        if attempt < 2 {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            if let Some(e) = done_err {
                error!("Job {job_id}: marking done failed after retries: {e}");
            }
            info!("Job {job_id} complete (bundle id: {real_bundle_id})");
        }
        Err(e) if job_cancel_requested(job_id) => {
            let _ = db::update_job_status(
                &state.db,
                job_id,
                "cancelled",
                Some("用户取消"),
            )
            .await;
            info!("Job {job_id} cancelled");
        }
        Err(e) => {
            let msg = if attempt > 1 {
                format!("续签失败（已自动重试 {attempt} 次）：{e}")
            } else {
                e.to_string()
            };
            error!("Job {job_id} failed: {msg}");
            let mut fail_err = None;
            for attempt in 0..3 {
                match db::update_job_status(&state.db, job_id, "failed", Some(&msg)).await {
                    Ok(()) => { fail_err = None; break; }
                    Err(e) => {
                        fail_err = Some(e);
                        if attempt < 2 {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            if let Some(db_err) = fail_err {
                error!("Job {job_id}: marking failed also failed after retries: {db_err}");
            }
        }
    }
    clear_job_cancel(job_id);
}

async fn run_job(state: &AppState, req: &JobRequest) -> anyhow::Result<String> {
    // P2-3 queued drift: the app may have been reassigned to a
    // different account/device while this job waited; signing
    // under the stale account would use the wrong team/certs.
    if let Some(app) = db::get_app(&state.db, &req.app_id).await? {
        if app.device_id != req.device_id
            || app.account_id.as_deref() != Some(req.account_id.as_str())
        {
            return Err(anyhow::anyhow!(
                "排队期间应用的账号/设备已变化，已取消本次任务，请重新触发刷新"
            ));
        }
    }
    let device = db::get_device(&state.db, &req.device_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Device {} not found", req.device_id))?;

    let account_row = {
        use sqlx::Row;
        let row = sqlx::query(
            "SELECT apple_id, session_blob, team_id FROM apple_accounts WHERE id = ?",
        )
        .bind(&req.account_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Account {} not found", req.account_id))?;
        (
            row.get::<String, _>("apple_id"),
            row.get::<Vec<u8>, _>("session_blob"),
            row.get::<Option<String>, _>("team_id"),
        )
    };
    let (account_apple_id, account_session_blob, account_team_id) = &account_row;

    let anisette_url = state.anisette_url.read().await.clone();

    if let JobKind::Refresh = req.kind {
        let app = db::get_app(&state.db, &req.app_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("App {} not found", req.app_id))?;

        let job_id = req.job_id.clone();
        let _ = db::update_job_progress(&state.db, &job_id, 0, "refreshing").await;

        match crate::server::sideload::refresh_provisioning_profile(
            &state.db,
            &state.crypto,
            &req.account_id,
            account_apple_id,
            account_session_blob,
            &device.ip,
            device.mdns_ip.as_deref(),
            crate::server::sideload::pairing_port(device.port),
            &device.udid,
            &device.pairing_blob,
            &app.bundle_id,
            &anisette_url,
            account_team_id.as_deref(),
        )
        .await
        {
            Ok(()) => {
                let _ = db::update_job_progress(&state.db, &job_id, 100, "refreshing").await;
                return Ok(app.bundle_id);
            }
            Err(e) if e.to_string().contains("portal_busy") => {
                // Queue was busy; a full install would just queue
                // again. Fail this run, the next schedule retries.
                return Err(e);
            }
            Err(e) => {
                warn!("Job {job_id}: profile refresh failed, falling back to full install: {e}");
            }
        }
    }

    if let JobKind::SignSideBridge { temp_dir } = &req.kind {
        return sign_sidebridge(state, req, &device, temp_dir).await;
    }

    if let JobKind::SignOnly { ipa_path, out_dir } = &req.kind {
        let _ = db::update_job_progress(&state.db, &req.job_id, 0, "signing").await;
        let dir = std::path::PathBuf::from(out_dir);
        tokio::fs::create_dir_all(&dir).await?;
        let bundle_id = crate::server::api::sign_ipa_guarded(
            state,
            &std::path::PathBuf::from(ipa_path),
            &dir,
            false,
            true,
            None,
            None,
            None,
            None,
            Some(&device.udid),
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
        return Ok(bundle_id);
    }

    let ipa_path = match &req.kind {
        JobKind::Install { ipa_path } => ipa_path.clone(),
        JobKind::SignOnly { .. } | JobKind::SignSideBridge { .. } => unreachable!("handled above"),
        JobKind::Refresh => {
            let app = db::get_app(&state.db, &req.app_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("App {} not found", req.app_id))?;
            match app.ipa_path {
                Some(path) => path,
                // SideBridge 存量记录没挂包路径：用服务器存的自家包续签。
                None if app.bundle_id == "com.SideStore.SideStore" => {
                    crate::server::api::sidebridge_ipa_path(state)
                        .to_string_lossy()
                        .to_string()
                }
                None => return Err(anyhow::anyhow!("App has no stored IPA")),
            }
        }
    };

    let db = state.db.clone();
    let job_id = req.job_id.clone();
    // Progress callbacks spawn unordered writes; only forward
    // monotonic progress so a late low value cannot rewind the UI.
    let last_progress = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(-1));
    crate::server::sideload::install_ipa(
        &state.db,
        &state.crypto,
        &req.account_id,
        account_apple_id,
        account_session_blob,
        &device.ip,
        device.mdns_ip.as_deref(),
        crate::server::sideload::pairing_port(device.port),
        &device.name,
        &device.udid,
        &device.pairing_blob,
        &ipa_path,
        &anisette_url,
        // Scheduled installs/refreshes never revoke a certificate.
        false,
        account_team_id.as_deref(),
        move |progress, stage| {
            let progress_i = progress as i64;
            let prev = last_progress.fetch_max(
                progress_i,
                std::sync::atomic::Ordering::SeqCst,
            );
            if progress_i < prev {
                return;
            }
            let db = db.clone();
            let job_id = job_id.clone();
            tokio::spawn(async move {
                let _ =
                    crate::server::db::update_job_progress(&db, &job_id, progress as i64, stage)
                        .await;
            });
        },
    )
    .await
}

/// SB 快捷包来源写死：重做版 nightly-redo 发布里的
/// SideBridge-redo.ipa（旧 bundle com.SideStore.SideStore 真覆盖）。
/// 不按后缀挑第一个 .ipa，防同发布里串到别的包。
const SIDEBRIDGE_RELEASE_URL: &str =
    "https://api.github.com/repos/waylon1662/sidebridge/releases/tags/nightly-redo";
const SIDEBRIDGE_ASSET_NAME: &str = "SideBridge-redo.ipa";

fn pick_sidebridge_asset(release: &serde_json::Value) -> Option<&serde_json::Value> {
    release.get("assets")?.as_array()?.iter().find(|a| {
        a.get("name").and_then(|n| n.as_str()) == Some(SIDEBRIDGE_ASSET_NAME)
    })
}

/// SB 快捷服务端直下：查 nightly-redo 的 SideBridge-redo.ipa -> 下载到独立临时
/// 文件夹 -> 签名（signed.ipa 同文件夹）-> 原包立即删。
/// 任一步失败由 execute_job 整文件夹删；成功只留 signed.ipa，
/// 助手下载+USB 装完调 DELETE signed.ipa 连文件夹删，
/// 助手没调到则 sign-jobs 过期清理（24h）兜底。
async fn sign_sidebridge(
    state: &AppState,
    req: &JobRequest,
    device: &db::DeviceRow,
    temp_dir: &str,
) -> anyhow::Result<String> {
    use tokio::io::AsyncWriteExt;
    let dir = std::path::PathBuf::from(temp_dir);
    tokio::fs::create_dir_all(&dir).await?;
    let _ = db::update_job_progress(&state.db, &req.job_id, 0, "downloading").await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20 * 60))
        .user_agent("SignBridge")
        .build()?;
    let release: serde_json::Value = client
        .get(SIDEBRIDGE_RELEASE_URL)
        .header("Accept", "application/vnd.github+json")
        .send().await
        .map_err(|e| anyhow::anyhow!("查最新 SideBridge 包失败：{e}"))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("查最新 SideBridge 包失败：{e}"))?
        .bytes().await
        .map_err(|e| anyhow::anyhow!("查最新 SideBridge 包失败：{e}"))
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("解析 GitHub 响应失败：{e}")))?;
    let asset = pick_sidebridge_asset(&release)
        .ok_or_else(|| anyhow::anyhow!(
            "nightly-redo 发布里没有 {SIDEBRIDGE_ASSET_NAME}"))?;
    let url = asset.get("browser_download_url").and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("SB 包没有下载地址"))?.to_string();
    // 只认本仓库 GitHub 下载地址，不跟任意 URL。
    if !url.starts_with("https://github.com/waylon1662/sidebridge/releases/download/") {
        return Err(anyhow::anyhow!("SB 包下载地址不合法"));
    }
    let expect_size = asset.get("size").and_then(|v| v.as_u64());
    // GitHub 资产 digest（sha256:<hex>）有就必须验，防下载串包/损坏；
    // 没有 digest 时退回大小+PK 头+IPA 信息校验，不假装验过。
    let expect_sha256 = asset.get("digest").and_then(|v| v.as_str())
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|h| h.to_ascii_lowercase());
    let mut resp = client.get(&url).send().await
        .map_err(|e| anyhow::anyhow!("下载 SideBridge 包失败：{e}"))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("下载 SideBridge 包失败：{e}"))?;
    let total = resp.content_length().or(expect_size);
    let orig = dir.join("original.ipa");
    let mut file = tokio::fs::File::create(&orig).await?;
    let mut done: u64 = 0;
    let mut last_pct: i64 = -1;
    let mut head_ok = false;
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    loop {
        if job_cancel_requested(&req.job_id) {
            return Err(anyhow::anyhow!("用户取消"));
        }
        let chunk = resp.chunk().await
            .map_err(|e| anyhow::anyhow!("下载 SideBridge 包中断：{e}"))?;
        let Some(chunk) = chunk else { break };
        if !head_ok {
            head_ok = true;
            if chunk.get(..2) != Some(b"PK") {
                return Err(anyhow::anyhow!("下载到的不是安装包"));
            }
        }
        hasher.update(&chunk);
        done += chunk.len() as u64;
        if done > 512 * 1024 * 1024 {
            return Err(anyhow::anyhow!("SideBridge 包超过 512MB，已拒绝"));
        }
        file.write_all(&chunk).await?;
        if let Some(t) = total.filter(|t| *t > 0) {
            let pct = (done as f64 * 100.0 / t as f64) as i64;
            if pct != last_pct {
                last_pct = pct;
                let _ = db::update_job_progress(&state.db, &req.job_id, pct, "downloading").await;
            }
        }
    }
    file.flush().await.ok();
    drop(file);
    if done < 1024 {
        return Err(anyhow::anyhow!("下载到的 SideBridge 包不完整（{done} 字节）"));
    }
    if let Some(t) = total.filter(|t| *t > 0) {
        if done != t {
            return Err(anyhow::anyhow!("SideBridge 包没下完整（{done}/{t} 字节），重试一次"));
        }
    }
    if let Some(expect) = &expect_sha256 {
        let got = hex::encode(hasher.finalize());
        if &got != expect {
            return Err(anyhow::anyhow!(
                "SideBridge 包校验和对不上（期望 {expect}，实际 {got}），已拒绝"));
        }
    }
    let info = crate::server::sideload::read_ipa_info_file(&orig)
        .map_err(|e| anyhow::anyhow!("无法读取 IPA 信息：{e}"))?;
    // 占位 app 行按真实包信息校正（bundle/display/version）。
    let _ = sqlx::query(
        "UPDATE apps SET bundle_id = ?, display_name = ?, version = COALESCE(?, version) WHERE id = ?",
    ).bind(&info.bundle_id).bind(&info.display_name).bind(&info.version).bind(&req.app_id)
    .execute(&state.db).await;
    // 下载到的原包存为服务器自家包并挂到应用记录：图标提取、
    // 自续签都认这份包，不再出现无图标/无 IPA。存失败不挡签名，
    // 图标接口还有兜底路径。
    let stored = crate::server::api::sidebridge_ipa_path(state);
    if let Some(parent) = stored.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let staging = stored.with_extension("ipa.tmp");
    if tokio::fs::copy(&orig, &staging).await.is_ok()
        && tokio::fs::rename(&staging, &stored).await.is_ok()
    {
        let _ = sqlx::query("UPDATE apps SET ipa_path = ? WHERE id = ?")
            .bind(stored.to_string_lossy().to_string())
            .bind(&req.app_id)
            .execute(&state.db)
            .await;
    } else {
        let _ = tokio::fs::remove_file(&staging).await;
    }
    let _ = db::update_job_progress(&state.db, &req.job_id, 0, "signing").await;
    let bundle_id = crate::server::api::sign_ipa_guarded(
        state, &orig, &dir, false, true, None, None, None, None,
        Some(&device.udid),
    ).await.map_err(|e| anyhow::anyhow!(e))?;
    // 原包用完即删，临时文件夹只留 signed.ipa 等助手下载。
    let _ = tokio::fs::remove_file(&orig).await;
    Ok(bundle_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebridge_asset_pinned_to_redo_name() {
        let release = serde_json::json!({"assets":[
            {"name":"SideStore.ipa","size":1},
            {"name":"SideBridge-redo.ipa","size":476482},
            {"name":"other.ipa","size":2}]});
        let a = pick_sidebridge_asset(&release).unwrap();
        assert_eq!(a["name"], "SideBridge-redo.ipa");
        assert!(SIDEBRIDGE_RELEASE_URL.ends_with("/tags/nightly-redo"));
        let none = serde_json::json!({"assets":[{"name":"SideStore.ipa"}]});
        assert!(pick_sidebridge_asset(&none).is_none());
    }

    #[test]
    fn live_job_guard_registers_and_releases() {
        // Stuck reclaim must exempt a job whose execute_job is
        // alive (attempt / backoff / permit queue), however old
        // last_attempt_at looks.
        let id = format!("live-test-{}", std::process::id());
        assert!(!job_is_live(&id));
        let guard = ActiveJobGuard::new(&id);
        assert!(job_is_live(&id));
        let guard2 = ActiveJobGuard::new(&id);
        drop(guard);
        assert!(job_is_live(&id), "refcounted: second holder remains");
        drop(guard2);
        assert!(!job_is_live(&id));
    }
}
