//! Apple ID login core, shared by the portal account page (Leptos
//! server functions in `crate::app`) and the desktop-helper API
//! (`crate::server::helper`). Extracted from `src/app/mod.rs` so both
//! callers drive the exact same login / 2FA state machine.
//!
//! A login runs on a dedicated thread (the 2FA callback blocks waiting
//! for the user's answer); callers poll with [`poll_login`] and answer
//! prompts with [`submit_two_factor`]. Passwords and 2FA codes are
//! used in memory only — never stored, never logged.

use crate::app::{LoginProgress, LoginStep, TwoFactorAction, TwoFactorPrompt};

/// Last finished login (success, failure or abort), so status polls
/// after the pending entry is gone still report a terminal state with
/// progress instead of "in progress" forever.
#[derive(Clone)]
pub struct TerminalLogin {
    pub key: String,
    pub progress: LoginProgress,
    pub error: Option<String>,
    pub done: bool,
}

/// Terminal states keyed by loginKey (bounded, 1-hour TTL): polling
/// an old key after a newer login started still returns that
/// login's own terminal state, not "in progress" or the new
/// login's result.
fn terminal_logins(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (i64, TerminalLogin)>> {
    static TERMINAL: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (i64, TerminalLogin)>>,
    > = std::sync::OnceLock::new();
    TERMINAL.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn record_terminal(key: &str, progress: LoginProgress, error: Option<String>, done: bool) {
    let mut map = terminal_logins().lock().unwrap_or_else(|p| p.into_inner());
    let cutoff = crate::server::auth::now() - 3600;
    map.retain(|_, (at, _)| *at > cutoff);
    if map.len() >= 16 && !map.contains_key(key) {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, (at, _))| *at)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(
        key.to_string(),
        (
            crate::server::auth::now(),
            TerminalLogin {
                key: key.to_string(),
                progress,
                error: error.map(|e| crate::server::auth::redact_sensitive(&e)),
                done,
            },
        ),
    );
}

pub fn login_terminal(session_key: &str) -> Option<TerminalLogin> {
    let mut map = terminal_logins().lock().unwrap_or_else(|p| p.into_inner());
    let cutoff = crate::server::auth::now() - 3600;
    map.retain(|_, (at, _)| *at > cutoff);
    map.get(session_key).map(|(_, t)| t.clone())
}

pub fn latest_terminal() -> Option<TerminalLogin> {
    let mut map = terminal_logins().lock().unwrap_or_else(|p| p.into_inner());
    let cutoff = crate::server::auth::now() - 3600;
    map.retain(|_, (at, _)| *at > cutoff);
    map.values()
        .max_by_key(|(at, _)| *at)
        .map(|(_, t)| t.clone())
}

/// Monotonic login generation. Every begin_login bumps it; writes
/// from an older generation (identity, xcode token, account row)
/// are refused.
fn login_generation() -> &'static std::sync::atomic::AtomicU64 {
    static GEN: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    GEN.get_or_init(|| std::sync::atomic::AtomicU64::new(0))
}

fn generation_current(generation: u64) -> bool {
    login_generation().load(std::sync::atomic::Ordering::SeqCst) == generation
}

/// SB-SRV-06: serializes every login-state write (identity save,
/// anisette reset, cached-token delete, account finalize) with
/// its generation check. Check-then-write across an await let a
/// superseded login land its write after its successor's: the
/// successor's write now waits for the older one and overwrites
/// it, so the final state is always the newest generation's.
fn login_write_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn login_write_allowed(cancelled: bool, generation: u64, current: u64) -> bool {
    !cancelled && generation == current
}

/// Login-thread executor cap: a superseded login may still be
/// unwinding, but unbounded threads must never pile up.
fn active_login_threads() -> &'static std::sync::atomic::AtomicUsize {
    static ACTIVE: std::sync::OnceLock<std::sync::atomic::AtomicUsize> =
        std::sync::OnceLock::new();
    ACTIVE.get_or_init(|| std::sync::atomic::AtomicUsize::new(0))
}

const MAX_LOGIN_THREADS: usize = 2;
const TWO_FACTOR_WAIT_SECS: u64 = 180;
const MAX_TWO_FACTOR_ACTIONS: usize = 10;

pub const LOGIN_RETRY_MESSAGE: &str = "服务器正在自动重试，请稍等，不要反复点登录";

/// How a failed login attempt is handled. Pure classification so
/// the whole login chain can be simulated in tests without Apple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFailure {
    /// -29004 / -22410: Apple refuses this anisette identity
    /// (device-id / client_info mismatch; -22410 observed
    /// 2027-01-01 after 2FA with a Mac OS X;27.2.1 identity,
    /// upstream iloader #1648); discard the anisette state and
    /// offer a fresh identity after a slow backoff, within the
    /// unified LOGIN_MAX_ATTEMPTS (10) total budget.
    IdentityRefused,
    /// -45061: identity not provisioned for this server; reset
    /// once and retry.
    IdentityNotProvisioned,
    /// -20101/-22406, or -20970 after the initial request:
    /// credentials. Stop at once — more attempts with the same
    /// password risk a lock.
    Credentials,
    /// -20970 during the *initial* GrandSlam request: Apple
    /// rejects before the password is ever verified (observed
    /// 2027-01-01: valid account, existing anisette state,
    /// instant -20970). That is an identity/environment screen,
    /// not a credential verdict, so discard the anisette state
    /// and retry with a fresh identity, capped like the other
    /// environment failures. If every fresh identity still gets
    /// -20970 the account name itself is likely wrong.
    AccountInitialRefused,
    /// 429 / locked account: stop at once.
    RateLimited,
    /// -80045/-80046/-23782: Apple refuses the client
    /// environment (anisette identity / reported OS), not the
    /// credentials. Fresh identity, but capped below the
    /// -29004 budget: -80046 fires after 2FA, so every retry
    /// re-asks for a code.
    IdentityEnvironment,
    /// Transport failure before/without an Apple verdict
    /// (error sending request, reset, DNS, TLS, 502/503/504
    /// edge). Transient; capped retries with slow backoff.
    Network,
    /// Anything else: fail immediately.
    Other,
}

/// Per-class retry caps (failures of that class, including the
/// current one). Unified with the total budget (Nolan
/// 2027-01-01): every retryable class may use the full
/// LOGIN_MAX_ATTEMPTS (10) tries — the helper displays one
/// number, 第 X/10 次, synced from the server attempt, so a
/// hidden lower per-class cap would contradict the display.
/// Credentials/rate-limit still stop at once.
pub const LOGIN_ENV_MAX_FAILURES: u32 = 10;
pub const LOGIN_NETWORK_MAX_FAILURES: u32 = 10;
pub const LOGIN_ACCOUNT_INITIAL_MAX_FAILURES: u32 = 10;

/// Whole-token match: "429" inside a longer number/identifier
/// (14290, 4290, abc429) is not an HTTP 429.
fn contains_token(msg: &str, token: &str) -> bool {
    let bytes = msg.as_bytes();
    let needle = token.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    bytes.windows(needle.len()).enumerate().any(|(i, w)| {
        w == needle
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && (i + needle.len() == bytes.len()
                || !bytes[i + needle.len()].is_ascii_alphanumeric())
    })
}

pub fn classify_login_failure(msg: &str) -> LoginFailure {
    // Our own portal deadline: the request may already have
    // been accepted remotely — never auto-retry it.
    if msg.contains(crate::server::auth::PORTAL_EXTERNAL_TIMEOUT_CODE) {
        return LoginFailure::Other;
    }
    if msg.contains("-29004") || msg.contains("-22410") {
        LoginFailure::IdentityRefused
    } else if msg.contains("-45061") {
        LoginFailure::IdentityNotProvisioned
    } else if msg.contains("-20970") && msg.contains("initial login request") {
        LoginFailure::AccountInitialRefused
    } else if msg.contains("-20970") || msg.contains("-20101") || msg.contains("-22406") {
        LoginFailure::Credentials
    } else if contains_token(msg, "429") || msg.contains("-20209") {
        LoginFailure::RateLimited
    } else if msg.contains("-80045") || msg.contains("-80046") || msg.contains("-23782") {
        LoginFailure::IdentityEnvironment
    } else if is_network_failure(msg) {
        LoginFailure::Network
    } else {
        LoginFailure::Other
    }
}

/// Transport-level failure text from reqwest/hyper/rustls, as
/// surfaced through isideload's error chain. No Apple verdict
/// was reached, so a slow retry cannot lock the account the
/// way repeated credential submissions can.
fn is_network_failure(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "error sending request",
        "error decoding response body",
        "connection reset",
        "connection closed",
        "connection refused",
        "connection aborted",
        "broken pipe",
        "timed out",
        "timeout",
        "failed to lookup",
        "dns error",
        "tls handshake",
        "handshake failure",
        "unexpected eof",
    ];
    NEEDLES.iter().any(|n| lower.contains(n))
        || contains_token(msg, "502")
        || contains_token(msg, "503")
        || contains_token(msg, "504")
}

/// Slow retry spacing between identity offers: 4s growing to a
/// 20s cap. Fast retries trip Apple's sign-in limiting; each
/// offer itself takes a few seconds, so a full 10-identity run
/// stays bounded (~5 minutes worst case) and cancellable between
/// attempts.
pub fn login_retry_backoff(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs((4 + attempt as u64).min(20))
}

pub fn login_should_retry(
    failure: LoginFailure,
    attempt: u32,
    max_attempts: u32,
    reset_45061_done: bool,
    class_failures: u32,
) -> bool {
    attempt < max_attempts
        && match failure {
            LoginFailure::IdentityRefused => true,
            LoginFailure::IdentityNotProvisioned => !reset_45061_done,
            LoginFailure::IdentityEnvironment => {
                class_failures < LOGIN_ENV_MAX_FAILURES
            }
            LoginFailure::Network => {
                class_failures < LOGIN_NETWORK_MAX_FAILURES
            }
            LoginFailure::AccountInitialRefused => {
                class_failures < LOGIN_ACCOUNT_INITIAL_MAX_FAILURES
            }
            LoginFailure::Credentials
            | LoginFailure::RateLimited
            | LoginFailure::Other => false,
        }
}
use crate::server::state::AppState;

/// Begin an Apple ID login. Returns (session_key, first step).
/// The password is used in memory only: never stored, never logged.
pub async fn begin_login(
    state: &AppState,
    apple_id: String,
    password: String,
) -> Result<(String, LoginStep), String> {
    use crate::server::sideload;
    use crate::server::state::{LoginData, PendingLogin};
    use isideload::{
        auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
        dev::{developer_session::DeveloperSession, teams::TeamsApi},
    };
    use std::sync::Arc;

    let apple_id = apple_id.trim().to_lowercase();
    if apple_id.is_empty() || apple_id.len() > 254 {
        return Err("Apple ID 不合法".to_string());
    }
    if password.is_empty() || password.len() > 1024 {
        return Err("密码不合法（为空或太长）".to_string());
    }
    // CAS-reserve a thread slot up front: check-then-add let racing
    // begins overshoot the cap.
    let reserved = active_login_threads().try_update(
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
        |n| {
            if n >= MAX_LOGIN_THREADS {
                None
            } else {
                Some(n + 1)
            }
        },
    );
    if reserved.is_err() {
        return Err("已有登录正在进行，请等它结束或先取消再重试".to_string());
    }
    struct SlotGuard(bool);
    impl Drop for SlotGuard {
        fn drop(&mut self) {
            if self.0 {
                active_login_threads()
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
    let mut slot = SlotGuard(true);
    // Serialize check-success -> bump generation -> drain/insert:
    // two racing begins must supersede in generation order, or the
    // lower-generation login can drain/cancel the newer one and
    // then fail its own generation checks (deleting the newer
    // login's cached token on the way out).
    fn begin_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
            std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }
    let begin_guard = begin_lock().lock().await;
    // An uncollected successful login must not be superseded into
    // oblivion: its account row is only written on collection.
    {
        let logins = state.pending_logins.lock().await;
        for old in logins.values() {
            if matches!(&*old.result.lock().await, Some(Ok(_))) {
                return Err(
                    "上一次登录已成功但还没确认，请先查看登录状态再重试".to_string()
                );
            }
        }
    }
    let generation = login_generation()
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    let session_key = uuid::Uuid::new_v4().to_string();

    // Carries the user's chosen action to the login thread blocked in the 2FA callback.
    let (action_tx, action_rx) = std::sync::mpsc::sync_channel::<TwoFactorAction>(1);
    let result_cell: Arc<tokio::sync::Mutex<Option<Result<LoginData, String>>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let pending = Arc::new(PendingLogin {
        started_at: std::time::Instant::now(),
        action_sender: action_tx,
        prompt: std::sync::Mutex::new(None),
        progress: std::sync::Mutex::new(LoginProgress {
            attempt: 0,
            max_attempts: sideload::LOGIN_MAX_ATTEMPTS,
            retrying: false,
            message: "正在登录…".to_string(),
            identities: Vec::new(),
        }),
        result: result_cell.clone(),
        finalized: std::sync::atomic::AtomicBool::new(false),
        cancelled: std::sync::atomic::AtomicBool::new(false),
        finalize_lock: tokio::sync::Mutex::new(()),
        two_factor_actions: std::sync::atomic::AtomicUsize::new(0),
        generation,
        apple_id: apple_id.clone(),
    });

    let superseded: Vec<std::sync::Arc<PendingLogin>> = {
        let mut logins = state.pending_logins.lock().await;
        // A new login supersedes any old one: abort it (2FA callback
        // wakes with Abort; otherwise the cancelled flag stops it
        // between attempts / before finalizing) instead of letting
        // two logins race the same identity.
        let mut old_logins = Vec::new();
        for (old_key, old) in logins.drain() {
            old.cancelled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = old.action_sender.try_send(TwoFactorAction::Abort);
            let mut progress = old.progress.lock().unwrap().clone();
            progress.retrying = false;
            progress.message = "已取消登录（已开始新的登录）".to_string();
            record_terminal(&old_key, progress, Some("已取消登录（已开始新的登录）".to_string()), false);
            old_logins.push(old);
        }
        logins.insert(session_key.clone(), pending.clone());
        old_logins
    };
    // begin_guard is held until the login thread is spawned
    // below: dropping it here let a second begin bump the
    // generation and drain this pending login during the
    // unwind wait, after which this call still spawned a stale
    // thread for a superseded generation.
    // Serialize against the superseded thread for the same Apple ID:
    // give it a bounded window to unwind (its generation is already
    // stale, so any late write is refused even if it outlives this).
    if superseded.iter().any(|o| o.apple_id == apple_id) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let mut all_done = true;
            for old in &superseded {
                if old.result.lock().await.is_none() {
                    all_done = false;
                }
            }
            if all_done {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    let apple_id_clone = apple_id.clone();
    let password_clone = password.clone();
    let state_clone = state.clone();
    let result_clone = result_cell.clone();
    let pending_clone = pending.clone();

    // Spawn a thread with its own runtime so the sync 2FA callback doesn't block tokio threads.
    let spawn_result = std::thread::Builder::new()
        .name("apple-login".to_string())
        .spawn(move || {
        struct ThreadGuard;
        impl Drop for ThreadGuard {
            fn drop(&mut self) {
                active_login_threads()
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _thread_guard = ThreadGuard;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        // Catch panics so the UI gets an error instead of polling forever.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rt.block_on(async move {
                // Login takes the same serial portal lock as signing:
                // concurrent login/sign must not race the identity.
                {
                    let mut prog = pending_clone.progress.lock().unwrap();
                    prog.message = "排队等待其他签名/登录任务…".to_string();
                }
                // The portal lock is held only while actually talking
                // to Apple: it is released during the 2FA wait and
                // retry backoff so signing/refresh are not blocked
                // for minutes behind a user typing a code. Queue
                // waits are bounded (no indefinite hang).
                type GuardSlot = std::sync::Arc<
                    std::sync::Mutex<
                        Option<tokio::sync::MutexGuard<'static, ()>>,
                    >,
                >;
                let guard_slot: GuardSlot =
                    std::sync::Arc::new(std::sync::Mutex::new(None));
                match crate::server::auth::acquire_portal_lock_timeout(
                    std::time::Duration::from_secs(60),
                )
                .await
                {
                    Ok(guard) => {
                        *guard_slot.lock().unwrap() = Some(guard);
                    }
                    Err(_) => {
                        return Err(
                            "服务器正忙：其他签名/登录任务排队中，请稍后重试".to_string()
                        );
                    }
                }
                if pending_clone
                    .cancelled
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Err("已取消登录".to_string());
                }
                let anisette_url = state_clone.anisette_url.read().await.clone();

                // Apple permanently rejects most newly provisioned anisette
                // identities with GrandSlam -29004; discard the identity and
                // retry with a fresh one (up to 10 attempts). -45061 means
                // the identity is not provisioned for this server; reset it
                // once and retry. Other errors fail immediately.
                let action_rx = Arc::new(std::sync::Mutex::new(action_rx));
                let saved_identity =
                    sideload::load_saved_login_identity(&state_clone.db, &apple_id_clone, &state_clone.crypto).await;
                let mut attempt: u32 = 0;
                let mut reset_45061_done = false;
                let mut env_failures: u32 = 0;
                let mut network_failures: u32 = 0;
                let mut account_initial_failures: u32 = 0;
                // One failed attempt (anisette init, account init
                // or the login itself): classify, log the redacted
                // error chain, then either return the terminal
                // failure or reset/backoff/reacquire and continue
                // the attempt loop. Init failures used to return
                // immediately, bypassing classification entirely.
                macro_rules! login_attempt_failed {
                    ($msg:expr, $attempt:ident, $reset:ident, $env:ident,
                     $net:ident, $pending:ident, $guard:ident,
                     $state:ident, $apple:ident) => {{
                        let msg: String = $msg;
                        let failure = classify_login_failure(&msg);
                        let class_failures = match failure {
                            LoginFailure::IdentityEnvironment => {
                                $env += 1;
                                $env
                            }
                            LoginFailure::Network => {
                                $net += 1;
                                $net
                            }
                            LoginFailure::AccountInitialRefused => {
                                account_initial_failures += 1;
                                account_initial_failures
                            }
                            _ => 0,
                        };
                        let retry = login_should_retry(
                            failure,
                            $attempt,
                            sideload::LOGIN_MAX_ATTEMPTS,
                            $reset,
                            class_failures,
                        );
                        if !retry {
                            tracing::warn!(
                                "Apple login failed terminally after {} attempt(s), class {:?}: {}",
                                $attempt,
                                failure,
                                crate::server::auth::redact_sensitive(&msg)
                            );
                            drop($guard.lock().unwrap().take());
                            let identities = $pending
                                .progress
                                .lock()
                                .unwrap()
                                .identities
                                .iter()
                                .map(|i| {
                                    format!(
                                        "第{}次 {} / {}",
                                        i.attempt,
                                        i.client_info_masked,
                                        i.user_agent_masked
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("；");
                            return Err(format!(
                                "登录失败（已尝试 {} 次）：{msg}。已换身份（脱敏）：{identities}",
                                $attempt
                            ));
                        }
                        if failure == LoginFailure::IdentityNotProvisioned {
                            $reset = true;
                        }
                        tracing::warn!(
                            "Login attempt {} failed, class {:?} ({}); retrying after backoff",
                            $attempt,
                            failure,
                            crate::server::auth::redact_sensitive(&msg)
                        );
                        {
                            let mut prog = $pending.progress.lock().unwrap();
                            prog.retrying = true;
                            prog.message = format!(
                                "{LOGIN_RETRY_MESSAGE}（第 {} 次失败，正在换身份重试）",
                                $attempt
                            );
                        }
                        // Identity-class failures discard the
                        // anisette state; a pure transport failure
                        // keeps it (re-provisioning would just add
                        // another network round-trip).
                        // SB-SRV-06: check + reset under the write
                        // lock so a successor's save cannot land
                        // between them and then be deleted.
                        if failure != LoginFailure::Network {
                            let _write_guard = login_write_lock().lock().await;
                            if !login_write_allowed(
                                $pending
                                    .cancelled
                                    .load(std::sync::atomic::Ordering::SeqCst),
                                $pending.generation,
                                login_generation()
                                    .load(std::sync::atomic::Ordering::SeqCst),
                            ) {
                                return Err("已取消登录".to_string());
                            }
                            *$pending.prompt.lock().unwrap() = None;
                            sideload::reset_anisette_identity(
                                &$state.db,
                                &$apple,
                                &$state.crypto,
                            )
                            .await
                            .map_err(|e| {
                                format!("Anisette 身份重置失败：{e}")
                            })?;
                        }
                        // Slow spacing, portal lock released,
                        // cancellable in 500ms slices.
                        drop($guard.lock().unwrap().take());
                        let backoff = login_retry_backoff($attempt);
                        let deadline = std::time::Instant::now() + backoff;
                        while std::time::Instant::now() < deadline {
                            if $pending
                                .cancelled
                                .load(std::sync::atomic::Ordering::SeqCst)
                            {
                                return Err("已取消登录".to_string());
                            }
                            tokio::time::sleep(
                                std::time::Duration::from_millis(500),
                            )
                            .await;
                        }
                        if $pending
                            .cancelled
                            .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return Err("已取消登录".to_string());
                        }
                        match crate::server::auth::acquire_portal_lock_timeout(
                            std::time::Duration::from_secs(120),
                        )
                        .await
                        {
                            Ok(guard) => {
                                *$guard.lock().unwrap() = Some(guard);
                            }
                            Err(_) => {
                                return Err(
                                    "服务器正忙：其他签名/登录任务排队中，请稍后重试"
                                        .to_string(),
                                );
                            }
                        }
                        continue;
                    }};
                }
                let mut account = loop {
                    if pending_clone
                        .cancelled
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        return Err("已取消登录".to_string());
                    }
                    attempt += 1;
                    // 每次尝试一套身份（client_info + user_agent 一起换）；
                    // 第 1 次用上次成功保存的身份。
                    let mut identity = sideload::login_identity_for_attempt(
                        attempt,
                        saved_identity.as_ref(),
                    );
                    // BariStore-style fallback: identities carry a
                    // serial for the first two attempts; after two
                    // rejections the remaining attempts send no
                    // serial header/cpd at all.
                    if attempt > 2 {
                        identity.serial_number = None;
                    }
                    {
                        let mut prog = pending_clone.progress.lock().unwrap();
                        prog.attempt = attempt;
                        prog.max_attempts = sideload::LOGIN_MAX_ATTEMPTS;
                        prog.retrying = attempt > 1;
                        prog.message = if attempt > 1 {
                            format!(
                                "{LOGIN_RETRY_MESSAGE}（第 {attempt}/{} 次，已换身份）",
                                sideload::LOGIN_MAX_ATTEMPTS
                            )
                        } else {
                            format!(
                                "正在登录…（第 {attempt}/{} 次）",
                                sideload::LOGIN_MAX_ATTEMPTS
                            )
                        };
                        prog.identities
                            .push(sideload::mask_login_identity(attempt, &identity));
                    }
                    // SB-SRV-03: every network segment under the
                    // portal lock has a total deadline (isideload
                    // clients have none). A deadline expiry returns
                    // immediately — never fed into the identity-retry
                    // loop, because the remote side may already have
                    // accepted the request.
                    let provider = match crate::server::auth::with_portal_timeout(
                        "Anisette 初始化",
                        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                        sideload::build_anisette_provider_with_identity(
                            &state_clone.db,
                            &apple_id_clone,
                            &anisette_url,
                            Some(&identity),
                            &state_clone.crypto,
                        ),
                    )
                    .await
                    {
                        Ok(provider) => provider,
                        Err(e) => login_attempt_failed!(
                            format!("Anisette 初始化失败：{e}"),
                            attempt,
                            reset_45061_done,
                            env_failures,
                            network_failures,
                            pending_clone,
                            guard_slot,
                            state_clone,
                            apple_id_clone
                        ),
                    };

                    let anisette_generator =
                        isideload::anisette::AnisetteDataGenerator::new(Arc::new(
                            tokio::sync::RwLock::new(provider),
                        ));

                    let mut account = match crate::server::auth::with_portal_timeout(
                        "Apple 账号初始化（Anisette/GrandSlam）",
                        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                        AppleAccount::new(
                            &apple_id_clone,
                            anisette_generator,
                            false,
                            None,
                            None,
                        ),
                    )
                    .await
                    {
                        Ok(account) => account,
                        Err(e) => login_attempt_failed!(
                            format!("账号初始化失败：{e}"),
                            attempt,
                            reset_45061_done,
                            env_failures,
                            network_failures,
                            pending_clone,
                            guard_slot,
                            state_clone,
                            apple_id_clone
                        ),
                    };

                    // The callback is re-entered for every 2FA round trip (wrong code, a
                    // resend, switching methods), so the receiver lives behind a mutex to
                    // satisfy the `Sync` bound on the callback type.
                    let action_rx_cb = action_rx.clone();
                    let pending_cb = pending_clone.clone();
                    let guard_cb = guard_slot.clone();
                    // Pause-aware network deadline for this login
                    // attempt (SB-SRV-03): `account.login` chains
                    // several Apple/Anisette round-trips and the 2FA
                    // callback in between. The deadline bounds only
                    // time actually spent talking to Apple while
                    // holding the portal lock: the callback clears
                    // it while waiting for the user (lock released,
                    // separately bounded by TWO_FACTOR_WAIT_SECS)
                    // and re-arms a fresh segment after re-acquiring
                    // the lock, so a slow typist is never killed by
                    // the network deadline and a silent peer never
                    // holds the lock past one segment.
                    let network_deadline: std::sync::Arc<
                        std::sync::Mutex<Option<std::time::Instant>>,
                    > = std::sync::Arc::new(std::sync::Mutex::new(Some(
                        std::time::Instant::now()
                            + crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                    )));
                    let deadline_cb = network_deadline.clone();
                    // Scope the login future so it is fully dropped
                    // before `account` can be moved out of the attempt
                    // loop on success. The future borrows `account`
                    // mutably; it has either completed (Ok/Err result
                    // below) or is dropped on the cancel/timeout return
                    // paths inside this block, so no borrow outlives it.
                    let login_result = {
                    let login_fut = account
                        .login(&password_clone, move |params: TwoFactorCallbackParams| {
                            let action_rx = action_rx_cb.clone();
                            let pending_clone = pending_cb.clone();
                            let guard_slot = guard_cb.clone();
                            let network_deadline = deadline_cb.clone();
                            async move {
                                // Publish what Apple wants so the UI can render the right options.
                                *pending_clone.prompt.lock().unwrap() =
                                    Some(TwoFactorPrompt::from(params));

                                // Release the portal lock while waiting
                                // for the user; other portal work runs.
                                // Pause the network deadline with it.
                                *network_deadline.lock().unwrap() = None;
                                drop(guard_slot.lock().unwrap().take());
                                // Block until the UI answers (bounded).
                                // This runs on the dedicated login
                                // thread, so blocking here is fine.
                                let action = action_rx.lock().ok().and_then(|rx| {
                                    rx.recv_timeout(std::time::Duration::from_secs(
                                        TWO_FACTOR_WAIT_SECS,
                                    ))
                                    .ok()
                                });
                                // Abort preempts any queued answer.
                                let action = if pending_clone
                                    .cancelled
                                    .load(std::sync::atomic::Ordering::SeqCst)
                                {
                                    Some(TwoFactorAction::Abort)
                                } else {
                                    action
                                };
                                if matches!(
                                    action,
                                    Some(TwoFactorAction::Abort) | None
                                ) {
                                    // No stale prompt after timeout/abort.
                                    *pending_clone.prompt.lock().unwrap() = None;
                                }
                                if !matches!(action, Some(TwoFactorAction::Abort) | None) {
                                    // Re-acquire before talking to Apple
                                    // again; bounded queue wait.
                                    match crate::server::auth::acquire_portal_lock_timeout(
                                        std::time::Duration::from_secs(120),
                                    )
                                    .await
                                    {
                                        Ok(guard) => {
                                            *guard_slot.lock().unwrap() = Some(guard);
                                            // Fresh network segment for
                                            // the post-2FA round-trips.
                                            *network_deadline.lock().unwrap() =
                                                Some(
                                                    std::time::Instant::now()
                                                        + crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                                                );
                                        }
                                        Err(_) => {
                                            return Ok(
                                                TwoFactorCallbackResponse::Abort,
                                            );
                                        }
                                    }
                                }

                                Ok(match action {
                                    Some(TwoFactorAction::SubmitCode(code)) => {
                                        TwoFactorCallbackResponse::SubmitCode(code)
                                    }
                                    Some(TwoFactorAction::SendSms(id)) => {
                                        TwoFactorCallbackResponse::SendSms(id)
                                    }
                                    Some(TwoFactorAction::SendToDevices) => {
                                        TwoFactorCallbackResponse::SendToDevices
                                    }
                                    Some(TwoFactorAction::ResendCode) => {
                                        TwoFactorCallbackResponse::ResendCode
                                    }
                                    // Explicit cancel, or the user walked away.
                                    Some(TwoFactorAction::Abort) | None => {
                                        TwoFactorCallbackResponse::Abort
                                    }
                                })
                            }
                        });
                    tokio::pin!(login_fut);
                    loop {
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(1),
                            &mut login_fut,
                        )
                        .await
                        {
                            Ok(result) => break result,
                            Err(_) => {
                                if pending_clone
                                    .cancelled
                                    .load(std::sync::atomic::Ordering::SeqCst)
                                {
                                    drop(guard_slot.lock().unwrap().take());
                                    return Err("已取消登录".to_string());
                                }
                                let expired = network_deadline
                                    .lock()
                                    .unwrap()
                                    .map(|deadline| {
                                        std::time::Instant::now() >= deadline
                                    })
                                    .unwrap_or(false);
                                if expired {
                                    // Drop the login future (end of
                                    // this scope) and the portal
                                    // guard now; do not retry with a
                                    // fresh identity — Apple may
                                    // already have accepted this
                                    // attempt.
                                    drop(guard_slot.lock().unwrap().take());
                                    return Err(format!(
                                        "{}: Apple 登录网络段超过 {} 秒未返回，已放弃并释放门户锁；远端可能已经受理，请稍后手动重试，不要反复点登录",
                                        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT_CODE,
                                        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT
                                            .as_secs()
                                    ));
                                }
                            }
                        }
                    }
                    };

                    match login_result {
                        Ok(()) => {
                            // 保存这次成功的身份，后续会话沿用同一套。
                            // A superseded/aborted login must not
                            // overwrite its successor's identity.
                            {
                                let _write_guard = login_write_lock().lock().await;
                                if login_write_allowed(
                                    pending_clone
                                        .cancelled
                                        .load(std::sync::atomic::Ordering::SeqCst),
                                    pending_clone.generation,
                                    login_generation()
                                        .load(std::sync::atomic::Ordering::SeqCst),
                                ) {
                                    let _ = sideload::save_login_identity(
                                        &state_clone.db,
                                        &apple_id_clone,
                                        &identity,
                                        &state_clone.crypto,
                                    )
                                    .await;
                                }
                            }
                            {
                                let mut prog = pending_clone.progress.lock().unwrap();
                                prog.retrying = false;
                                prog.message = format!("登录成功（共尝试 {attempt} 次）");
                            }
                            break account;
                        }
                        Err(e) => login_attempt_failed!(
                            format!("{e:#}"),
                            attempt,
                            reset_45061_done,
                            env_failures,
                            network_failures,
                            pending_clone,
                            guard_slot,
                            state_clone,
                            apple_id_clone
                        ),
                    }
                };

                if pending_clone
                    .cancelled
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Err("已取消登录".to_string());
                }
                // Serialize session.
                let spd = account
                    .spd
                    .clone()
                    .ok_or_else(|| "登录后无会话".to_string())?;
                let mut spd_bytes = Vec::new();
                plist::to_writer_xml(&mut spd_bytes, &spd)
                    .map_err(|e| format!("序列化会话失败：{e}"))?;

                if pending_clone
                    .cancelled
                    .load(std::sync::atomic::Ordering::SeqCst)
                    || !generation_current(pending_clone.generation)
                {
                    // Already superseded before minting: touch
                    // neither the token cache nor its deletion —
                    // whatever is cached now belongs to the newer
                    // login.
                    return Err("已取消登录".to_string());
                }
                let xcode_token =
                    crate::server::auth::with_portal_timeout(
                        "铸造 xcode 令牌",
                        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                        sideload::cache_xcode_token_from_account(
                            &state_clone.db,
                            &mut account,
                            &state_clone.crypto,
                        ),
                    )
                    .await
                    .map_err(|e| format!("缓存 xcode 令牌失败：{e}"))?;
                if pending_clone
                    .cancelled
                    .load(std::sync::atomic::Ordering::SeqCst)
                    || !generation_current(pending_clone.generation)
                {
                    // Aborted/superseded while minting: remove the
                    // token just cached so it cannot clobber the
                    // successor login's cache.
                    // Conditional delete: only the token this
                    // login minted, never a successor's.
                    let _ = sideload::delete_cached_xcode_token_if_matches(
                        &state_clone.db,
                        &apple_id_clone,
                        &xcode_token.token,
                        &state_clone.crypto,
                    )
                    .await;
                    return Err("已取消登录".to_string());
                }
                let adsid =
                    sideload::adsid_from_spd(&spd).map_err(|e| format!("读取 adsid 失败：{e}"))?;

                // Build developer session directly from the freshly-minted token.
                let mut dev_session = DeveloperSession::new(
                    xcode_token,
                    adsid,
                    account.grandslam_client.clone(),
                    account.anisette_generator.clone(),
                );

                let teams = crate::server::auth::with_portal_timeout(
                    "获取开发者团队",
                    crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                    dev_session.list_teams(),
                )
                .await
                .map_err(|e| format!("获取团队失败：{e}"))?;
                // Re-login keeps the previously stored team when it
                // still exists (unified selection, see sideload::pick_team).
                let preferred_team: Option<String> = sqlx::query_scalar(
                    "SELECT team_id FROM apple_accounts WHERE apple_id = ?",
                )
                .bind(&apple_id_clone)
                .fetch_optional(&state_clone.db)
                .await
                .ok()
                .flatten()
                .flatten();
                let first_team =
                    sideload::pick_team(teams, preferred_team.as_deref());

                Ok(LoginData {
                    apple_id: apple_id_clone,
                    session_plist: spd_bytes,
                    team_id: first_team.as_ref().map(|t| t.team_id.clone()),
                    team_name: first_team.as_ref().and_then(|t| t.name.clone()),
                })
            })
        }));
        let outcome: Result<LoginData, String> = outcome.unwrap_or_else(|panic| {
            let msg = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "未知崩溃".to_string());
            Err(format!("登录崩溃：{msg}"))
        });

        // Write result back. The session stays in the pending map until a caller
        // observes this result, otherwise a successful login could be dropped.
        rt.block_on(async {
            *result_clone.lock().await = Some(outcome);
        });
        });
    drop(begin_guard);
    if let Err(e) = spawn_result {
        state.pending_logins.lock().await.remove(&session_key);
        return Err(format!("登录线程启动失败：{e}"));
    }
    // Thread owns the reserved slot now (its ThreadGuard releases).
    slot.0 = false;

    // Wait to see if it resolves without 2FA, or asks for a code.
    let step = await_login_step(state, &session_key, &pending).await?;
    Ok((session_key, step))
}

/// Polls a login for its next step, returning [`LoginStep::Pending`] if it is
/// still working after `WAIT`. Finalizes (and cleans up) a login that finished.
async fn await_login_step(
    state: &crate::server::state::AppState,
    session_key: &str,
    pending: &std::sync::Arc<crate::server::state::PendingLogin>,
) -> Result<LoginStep, String> {
    use std::sync::atomic::Ordering;

    // 短等待：状态接口要实时显示重试次数/身份，轮询别堵 10 秒。
    const WAIT: std::time::Duration = std::time::Duration::from_secs(2);
    const TICK: std::time::Duration = std::time::Duration::from_millis(150);

    let deadline = std::time::Instant::now() + WAIT;

    loop {
        let outcome = pending.result.lock().await.clone();
        if let Some(outcome) = outcome {
            // Record the terminal state BEFORE dropping the pending
            // entry, so a poll racing this collection always finds
            // one or the other (never not-found).
            let data = match outcome {
                Ok(data) => data,
                Err(message) => {
                    // Terminal login failures must be visible in
                    // the container log (redacted), not only in
                    // the helper popup.
                    tracing::warn!(
                        "Apple login terminal failure: {}",
                        crate::server::auth::redact_sensitive(&message)
                    );
                    let mut progress = pending.progress.lock().unwrap().clone();
                    progress.retrying = false;
                    progress.message =
                        crate::server::auth::redact_sensitive(&message);
                    record_terminal(
                        session_key,
                        progress.clone(),
                        Some(message.clone()),
                        false,
                    );
                    state.pending_logins.lock().await.remove(session_key);
                    return Ok(LoginStep::Failed {
                        message: crate::server::auth::redact_sensitive(&message),
                        progress,
                    });
                }
            };
            // Finalize vs abort: whoever takes the lock first wins.
            // Abort sets `cancelled` before trying, so a finalize
            // that starts after an abort observes it and inserts
            // nothing.
            let _finalize_guard = pending.finalize_lock.lock().await;
            // SB-SRV-06: generation check + account insert under
            // the global write lock; a successor finalize waits
            // and overwrites, never the other way round.
            let _write_guard = login_write_lock().lock().await;
            if pending.cancelled.load(Ordering::SeqCst)
                || !generation_current(pending.generation)
            {
                let progress = pending.progress.lock().unwrap().clone();
                record_terminal(
                    session_key,
                    progress.clone(),
                    Some("已取消登录".to_string()),
                    false,
                );
                state.pending_logins.lock().await.remove(session_key);
                return Ok(LoginStep::Failed {
                    message: "已取消登录".to_string(),
                    progress,
                });
            }
            // Guard against two in-flight pollers both inserting the account.
            if !pending.finalized.swap(true, Ordering::SeqCst) {
                if let Err(message) = finalize_login(state, &data).await {
                    // Saving failed but the Apple login itself
                    // succeeded: keep the pending entry so the next
                    // poll retries the save instead of losing the
                    // login forever.
                    pending.finalized.store(false, Ordering::SeqCst);
                    let mut progress = pending.progress.lock().unwrap().clone();
                    progress.message = format!(
                        "登录成功但保存失败，稍后自动重试：{}",
                        crate::server::auth::redact_sensitive(&message)
                    );
                    *pending.progress.lock().unwrap() = progress.clone();
                    return Ok(LoginStep::Pending { progress });
                }
                // New session/team: cached profiles, packages and
                // status snapshots from the old login are stale.
                crate::server::api::clear_portal_caches(state);
            }
            let progress = pending.progress.lock().unwrap().clone();
            record_terminal(session_key, progress.clone(), None, true);
            state.pending_logins.lock().await.remove(session_key);
            return Ok(LoginStep::Complete { progress });
        }

        let prompt = pending.prompt.lock().unwrap().clone();
        if let Some(prompt) = prompt {
            let progress = pending.progress.lock().unwrap().clone();
            return Ok(LoginStep::TwoFactor { prompt, progress });
        }

        if std::time::Instant::now() >= deadline {
            let progress = pending.progress.lock().unwrap().clone();
            return Ok(LoginStep::Pending { progress });
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn finalize_login(
    state: &crate::server::state::AppState,
    data: &crate::server::state::LoginData,
) -> Result<(), String> {
    use crate::server::db;

    let encrypted = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_account_session(&data.apple_id),
        &data.session_plist,
    );
    let id = uuid::Uuid::new_v4().to_string();

    db::insert_account(
        &state.db,
        &id,
        &data.apple_id,
        &encrypted,
        data.team_id.as_deref(),
        data.team_name.as_deref(),
    )
    .await
    .map_err(|e| e.to_string())?;
    // The account just logged in is the one the user means to use:
    // make it primary (insert_account only flags the first-ever
    // account, so a second Apple ID would otherwise stay invisible
    // behind the old primary in status/signing).
    sqlx::query(
        "UPDATE apple_accounts SET is_primary = \
         CASE WHEN apple_id = ? THEN 1 ELSE 0 END",
    )
    .bind(data.apple_id.trim().to_lowercase())
    .execute(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Check on a login that reported [`LoginStep::Pending`].
pub async fn poll_login(
    state: &AppState,
    session_key: String,
) -> Result<LoginStep, String> {
    let pending = {
        let logins = state.pending_logins.lock().await;
        logins.get(&session_key).cloned()
    };
    match pending {
        Some(pending) => await_login_step(state, &session_key, &pending).await,
        // Already finished and collected: return its terminal state
        // (by key) instead of an opaque not-found error.
        None => match login_terminal(&session_key) {
            Some(t) if t.done => Ok(LoginStep::Complete { progress: t.progress }),
            Some(t) => Ok(LoginStep::Failed {
                message: t.error.unwrap_or_else(|| "登录失败".to_string()),
                progress: t.progress,
            }),
            None => Err("会话未找到或已过期".to_string()),
        },
    }
}

/// Answer the outstanding [`TwoFactorPrompt`] and wait for whatever comes next.
pub async fn submit_two_factor(
    state: &AppState,
    session_key: String,
    action: TwoFactorAction,
) -> Result<LoginStep, String> {

    let pending = {
        let logins = state.pending_logins.lock().await;
        match logins.get(&session_key).cloned() {
            Some(p) => p,
            None => {
                // Already terminal: answering again returns the
                // terminal state, not a confusing not-found.
                return match login_terminal(&session_key) {
                    Some(t) if t.done => {
                        Ok(LoginStep::Complete { progress: t.progress })
                    }
                    Some(t) => Ok(LoginStep::Failed {
                        message: t.error.unwrap_or_else(|| "登录失败".to_string()),
                        progress: t.progress,
                    }),
                    None => Err("会话未找到或已过期".to_string()),
                };
            }
        }
    };

    let aborting = action == TwoFactorAction::Abort;
    if aborting {
        // Abort preempts: flag first (the callback and finalize
        // both check it), then wake the callback if parked. If
        // finalization already completed, report that honestly.
        pending
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = pending.prompt.lock().unwrap().take();
        let _ = pending.action_sender.try_send(TwoFactorAction::Abort);
        let already_finalized = {
            let _guard = pending.finalize_lock.lock().await;
            pending
                .finalized
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        let mut progress = pending.progress.lock().unwrap().clone();
        progress.retrying = false;
        if already_finalized {
            progress.message = "登录已完成，无法取消".to_string();
            record_terminal(&session_key, progress.clone(), None, true);
            state.pending_logins.lock().await.remove(&session_key);
            return Ok(LoginStep::Complete { progress });
        }
        progress.message = "已取消登录".to_string();
        record_terminal(
            &session_key,
            progress.clone(),
            Some("已取消登录".to_string()),
            false,
        );
        state.pending_logins.lock().await.remove(&session_key);
        return Ok(LoginStep::Failed {
            message: "已取消登录".to_string(),
            progress,
        });
    }

    if pending
        .cancelled
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Err("登录已取消".to_string());
    }
    // Taking the prompt both clears it and proves a callback is actually waiting,
    // so a double submit can't leave a stale action buffered for the next round.
    // Count only actions that actually consume a prompt: a stray
    // click with nothing pending must not burn the cap.
    let prompt = pending.prompt.lock().unwrap().take();
    let Some(prompt) = prompt else {
        return Err("无待处理的双重认证请求".to_string());
    };
    // Validate before consuming an action: a malformed code or an
    // SMS number Apple never offered must not burn the cap or
    // reach the login thread.
    let action = match &action {
        TwoFactorAction::SubmitCode(code) => {
            let code = code.trim();
            if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                *pending.prompt.lock().unwrap() = Some(prompt);
                return Err("验证码是 6 位数字，请核对后重新输入".to_string());
            }
            TwoFactorAction::SubmitCode(code.to_string())
        }
        TwoFactorAction::SendSms(number_id) => {
            if !prompt.numbers.iter().any(|n| n.id == *number_id) {
                *pending.prompt.lock().unwrap() = Some(prompt);
                return Err("这个号码不在可信号码列表里，请重新选择".to_string());
            }
            action.clone()
        }
        _ => action.clone(),
    };
    let actions = pending
        .two_factor_actions
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    if actions > MAX_TWO_FACTOR_ACTIONS {
        *pending.prompt.lock().unwrap() = Some(prompt);
        return Err("双重认证尝试太多次，请取消后重新登录".to_string());
    }

    // try_send, never blocking send: this runs on an async worker
    // and the sync_channel(1) may already hold an action.
    if pending.action_sender.try_send(action).is_err() {
        // Restore the prompt so the state stays truthful, and refund
        // the action count.
        pending
            .two_factor_actions
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        *pending.prompt.lock().unwrap() = Some(prompt);
        return Err("登录会话已关闭".to_string());
    }

    await_login_step(state, &session_key, &pending).await
}


/// 实时登录进度（状态接口用）：不等待、不推进登录，直接读当前
/// 第几次与已换身份列表（脱敏）。会话不存在返回 None。
/// Shared login-progress JSON shape (helper API + /status).
/// camelCase and snake_case keys are both emitted so phone/helper
/// decoders written against either convention work; identity
/// strings are the masked forms only, message is redacted.
pub(crate) fn login_progress_json(progress: &LoginProgress) -> serde_json::Value {
    serde_json::json!({
        "attempt": progress.attempt,
        "maxAttempts": progress.max_attempts,
        "max_attempts": progress.max_attempts,
        "retrying": progress.retrying,
        "message": crate::server::auth::redact_sensitive(&progress.message),
        "identities": progress.identities.iter().map(|i| serde_json::json!({
            "attempt": i.attempt,
            "clientInfo": i.client_info_masked,
            "client_info": i.client_info_masked,
            "clientInfoMasked": i.client_info_masked,
            "client_info_masked": i.client_info_masked,
            "userAgent": i.user_agent_masked,
            "user_agent": i.user_agent_masked,
            "userAgentMasked": i.user_agent_masked,
            "user_agent_masked": i.user_agent_masked,
        })).collect::<Vec<_>>(),
    })
}

pub async fn login_progress(state: &AppState, session_key: &str) -> Option<LoginProgress> {
    let logins = state.pending_logins.lock().await;
    logins
        .get(session_key)
        .map(|p| p.progress.lock().unwrap().clone())
}

/// 最近一次登录的快照：进行中返回实时进度；已结束（成功/失败/取消）
/// 返回终局 done/error + 进度，调用方不会永远等“进行中”。
pub struct LatestLogin {
    pub key: String,
    pub progress: LoginProgress,
    pub prompt: Option<TwoFactorPrompt>,
    pub done: bool,
    pub error: Option<String>,
}

pub async fn latest_login(state: &AppState) -> Option<LatestLogin> {
    let latest = {
        let logins = state.pending_logins.lock().await;
        logins
            .iter()
            .max_by_key(|(_, p)| p.started_at)
            .map(|(key, p)| (key.clone(), p.clone()))
    };
    if let Some((key, pending)) = latest {
        // Read-only snapshot: never finalize/collect here. A
        // finished-but-uncollected login reports as still pending
        // (done=false) until an explicit poll/submit collects it;
        // reporting Complete before the account row is saved
        // would lie, and /status must not write to the DB.
        let _ = &pending.result;
        return Some(LatestLogin {
            key,
            progress: pending.progress.lock().unwrap().clone(),
            prompt: pending.prompt.lock().unwrap().clone(),
            done: false,
            error: None,
        });
    }
    latest_terminal().map(|t| LatestLogin {
        key: t.key,
        progress: t.progress,
        prompt: None,
        done: t.done,
        error: t.error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv06_login_write_allowed_only_current_generation() {
        assert!(login_write_allowed(false, 3, 3));
        assert!(!login_write_allowed(false, 2, 3));
        assert!(!login_write_allowed(true, 3, 3));
    }

    /// Simulated login chain: a scripted sequence of Apple answers
    /// driven through the same classify/retry/backoff policy the
    /// real loop uses. No network, no Apple.
    #[derive(Debug, PartialEq)]
    enum Outcome {
        LoggedIn { attempts: u32 },
        Failed { attempts: u32, failure: LoginFailure },
        Cancelled { attempts: u32 },
    }

    fn simulate(answers: &[&str], cancel_after: Option<u32>) -> (Outcome, Vec<u64>) {
        let mut backoffs = Vec::new();
        let mut reset_done = false;
        let mut env_failures = 0;
        let mut network_failures = 0;
        let mut account_initial_failures = 0;
        let mut attempt = 0;
        loop {
            attempt += 1;
            if cancel_after == Some(attempt) {
                return (Outcome::Cancelled { attempts: attempt }, backoffs);
            }
            let answer = answers.get((attempt - 1) as usize).copied().unwrap_or("ok");
            if answer == "ok" {
                return (Outcome::LoggedIn { attempts: attempt }, backoffs);
            }
            // 2FA is not a failure: the callback answers the code
            // and the same attempt continues to success.
            if answer == "2fa" {
                return (Outcome::LoggedIn { attempts: attempt }, backoffs);
            }
            let failure = classify_login_failure(answer);
            let class_failures = match failure {
                LoginFailure::IdentityEnvironment => {
                    env_failures += 1;
                    env_failures
                }
                LoginFailure::Network => {
                    network_failures += 1;
                    network_failures
                }
                LoginFailure::AccountInitialRefused => {
                    account_initial_failures += 1;
                    account_initial_failures
                }
                _ => 0,
            };
            if !login_should_retry(failure, attempt, crate::server::sideload::LOGIN_MAX_ATTEMPTS, reset_done, class_failures) {
                return (Outcome::Failed { attempts: attempt, failure }, backoffs);
            }
            if failure == LoginFailure::IdentityNotProvisioned {
                reset_done = true;
            }
            backoffs.push(login_retry_backoff(attempt).as_secs());
        }
    }

    #[test]
    fn success_first_try() {
        let (o, b) = simulate(&["ok"], None);
        assert_eq!(o, Outcome::LoggedIn { attempts: 1 });
        assert!(b.is_empty());
    }

    #[test]
    fn mismatch_identities_then_success_slowly() {
        let (o, b) = simulate(
            &["-29004 Possible environment mismatch", "-29004", "-29004", "ok"],
            None,
        );
        assert_eq!(o, Outcome::LoggedIn { attempts: 4 });
        assert_eq!(b, vec![5, 6, 7]); // slow, growing spacing
    }

    #[test]
    fn mismatch_exhausts_ten_identities() {
        let answers = vec!["-29004"; 30];
        let (o, b) = simulate(&answers, None);
        assert_eq!(
            o,
            Outcome::Failed { attempts: crate::server::sideload::LOGIN_MAX_ATTEMPTS, failure: LoginFailure::IdentityRefused }
        );
        assert_eq!(b.len(), 9);
        assert!(b.iter().all(|s| (5..=20).contains(s)));
    }

    #[test]
    fn identity_mismatch_22410_retries_fresh_identity() {
        // Real chain tail (2027-01-01): GrandSlam after 2FA,
        // CFNetwork in the chain must not make it "network".
        let msg = "Failed to login again: GrandSlam initial: Auth error -22410 (akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0)";
        assert_eq!(classify_login_failure(msg), LoginFailure::IdentityRefused);
        let (o, _) = simulate(&[msg, "ok"], None);
        assert_eq!(o, Outcome::LoggedIn { attempts: 2 });
        let answers = vec![msg; 30];
        let (o, b) = simulate(&answers, None);
        assert_eq!(
            o,
            Outcome::Failed { attempts: crate::server::sideload::LOGIN_MAX_ATTEMPTS, failure: LoginFailure::IdentityRefused }
        );
        assert_eq!(b.len(), 9);
    }

    #[test]
    fn unknown_account_20970_stops_at_once() {
        let (o, b) = simulate(&["-20970 Your account information was entered incorrectly"], None);
        assert_eq!(
            o,
            Outcome::Failed { attempts: 1, failure: LoginFailure::Credentials }
        );
        assert!(b.is_empty());
    }

    #[test]
    fn initial_20970_retries_fresh_identity_capped() {
        let msg = "GrandSlam error during initial login request: Auth error -20970: Your account information was entered incorrectly.";
        assert_eq!(classify_login_failure(msg), LoginFailure::AccountInitialRefused);
        let (o, _) = simulate(&[msg, msg, "ok"], None);
        assert_eq!(o, Outcome::LoggedIn { attempts: 3 });
        let answers = vec![msg; 10];
        let (o, _) = simulate(&answers, None);
        assert_eq!(o, Outcome::Failed { attempts: LOGIN_ACCOUNT_INITIAL_MAX_FAILURES, failure: LoginFailure::AccountInitialRefused });
    }

    #[test]
    fn wrong_password_and_lock_stop_at_once() {
        for msg in ["-20101", "-22406", "-20209 locked", "HTTP 429"] {
            let (o, _) = simulate(&[msg, "ok"], None);
            assert!(matches!(o, Outcome::Failed { attempts: 1, .. }), "{msg}");
        }
    }

    #[test]
    fn rate_limited_429_needs_token_boundary() {
        for msg in ["HTTP 429", "429 Too Many Requests", "(429)", "status:429"] {
            assert_eq!(
                classify_login_failure(msg),
                LoginFailure::RateLimited,
                "{msg}"
            );
        }
        for msg in ["error 14290", "code 4290", "id abc429", "429abc"] {
            assert_eq!(classify_login_failure(msg), LoginFailure::Other, "{msg}");
        }
    }

    #[test]
    fn not_provisioned_resets_once_only() {
        let (o, _) = simulate(&["-45061", "ok"], None);
        assert_eq!(o, Outcome::LoggedIn { attempts: 2 });
        let (o, _) = simulate(&["-45061", "-45061", "ok"], None);
        assert_eq!(
            o,
            Outcome::Failed { attempts: 2, failure: LoginFailure::IdentityNotProvisioned }
        );
    }

    #[test]
    fn two_factor_continues_same_attempt() {
        let (o, b) = simulate(&["-29004", "2fa"], None);
        assert_eq!(o, Outcome::LoggedIn { attempts: 2 });
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn environment_codes_retry_capped() {
        for msg in ["-80045", "-80046", "-23782"] {
            assert_eq!(
                classify_login_failure(msg),
                LoginFailure::IdentityEnvironment,
                "{msg}"
            );
        }
        let (o, _) = simulate(&["-80045", "-80045", "ok"], None);
        assert_eq!(o, Outcome::LoggedIn { attempts: 3 });
        let answers = vec!["-80046"; 10];
        let (o, _) = simulate(&answers, None);
        assert_eq!(
            o,
            Outcome::Failed {
                attempts: LOGIN_ENV_MAX_FAILURES,
                failure: LoginFailure::IdentityEnvironment
            }
        );
    }

    #[test]
    fn network_failures_retry_capped() {
        for msg in [
            "error sending request for url (https://gsa.apple.com/grandslam/GsService2)",
            "error decoding response body: ConnectionReset",
            "HTTP 503 Service Temporarily Unavailable",
            "dns error: failed to lookup address information",
        ] {
            assert_eq!(classify_login_failure(msg), LoginFailure::Network, "{msg}");
        }
        let (o, _) = simulate(
            &["error sending request for url (https://gsa.apple.com/)", "ok"],
            None,
        );
        assert_eq!(o, Outcome::LoggedIn { attempts: 2 });
        let answers = vec!["error sending request"; 10];
        let (o, _) = simulate(&answers, None);
        assert_eq!(
            o,
            Outcome::Failed {
                attempts: LOGIN_NETWORK_MAX_FAILURES,
                failure: LoginFailure::Network
            }
        );
        // Our own portal deadline is never auto-retried, and a
        // 503 inside a longer number is not an edge 503.
        assert_eq!(
            classify_login_failure("portal_external_timeout: 超过 120 秒未返回"),
            LoginFailure::Other
        );
        assert_eq!(classify_login_failure("code 5030"), LoginFailure::Other);
    }

    #[test]
    fn cancel_between_attempts() {
        let (o, _) = simulate(&["-29004", "-29004", "ok"], Some(3));
        assert_eq!(o, Outcome::Cancelled { attempts: 3 });
    }
}
