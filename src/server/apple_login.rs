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

fn terminal_login() -> &'static std::sync::Mutex<Option<TerminalLogin>> {
    static TERMINAL: std::sync::OnceLock<std::sync::Mutex<Option<TerminalLogin>>> =
        std::sync::OnceLock::new();
    TERMINAL.get_or_init(|| std::sync::Mutex::new(None))
}

fn record_terminal(key: &str, progress: LoginProgress, error: Option<String>, done: bool) {
    *terminal_login().lock().unwrap_or_else(|p| p.into_inner()) = Some(TerminalLogin {
        key: key.to_string(),
        progress,
        error: error.map(|e| crate::server::auth::redact_sensitive(&e)),
        done,
    });
}

pub fn login_terminal(session_key: &str) -> Option<TerminalLogin> {
    terminal_login()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .filter(|t| t.key == session_key)
}

pub fn latest_terminal() -> Option<TerminalLogin> {
    terminal_login().lock().unwrap_or_else(|p| p.into_inner()).clone()
}

pub const LOGIN_RETRY_MESSAGE: &str = "服务器正在自动重试，请稍等，不要反复点登录";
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
    });

    {
        let mut logins = state.pending_logins.lock().await;
        // A new login supersedes any old one: abort it (2FA callback
        // wakes with Abort; otherwise the cancelled flag stops it
        // between attempts / before finalizing) instead of letting
        // two logins race the same identity.
        for (old_key, old) in logins.drain() {
            old.cancelled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = old.action_sender.try_send(TwoFactorAction::Abort);
            let mut progress = old.progress.lock().unwrap().clone();
            progress.retrying = false;
            progress.message = "已取消登录（已开始新的登录）".to_string();
            record_terminal(&old_key, progress, Some("已取消登录（已开始新的登录）".to_string()), false);
        }
        logins.insert(session_key.clone(), pending.clone());
    }

    let apple_id_clone = apple_id.clone();
    let password_clone = password.clone();
    let state_clone = state.clone();
    let result_clone = result_cell.clone();
    let pending_clone = pending.clone();

    // Spawn a thread with its own runtime so the sync 2FA callback doesn't block tokio threads.
    std::thread::spawn(move || {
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
                let _portal_guard = crate::server::auth::portal_lock().lock().await;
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
                    sideload::load_saved_login_identity(&state_clone.db, &apple_id_clone).await;
                let mut attempt: u32 = 0;
                let mut reset_45061_done = false;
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
                    let identity = sideload::login_identity_for_attempt(
                        attempt,
                        saved_identity.as_ref(),
                    );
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
                            "正在登录…".to_string()
                        };
                        prog.identities
                            .push(sideload::mask_login_identity(attempt, &identity));
                    }
                    let provider = sideload::build_anisette_provider_with_identity(
                        &state_clone.db,
                        &apple_id_clone,
                        &anisette_url,
                        Some(&identity),
                    )
                    .await
                    .map_err(|e| format!("Anisette 初始化失败：{e}"))?;

                    let anisette_generator =
                        isideload::anisette::AnisetteDataGenerator::new(Arc::new(
                            tokio::sync::RwLock::new(provider),
                        ));

                    let mut account = AppleAccount::new(
                        &apple_id_clone,
                        anisette_generator,
                        false,
                        None,
                        None,
                    )
                    .await
                    .map_err(|e| format!("账号初始化失败：{e}"))?;

                    // The callback is re-entered for every 2FA round trip (wrong code, a
                    // resend, switching methods), so the receiver lives behind a mutex to
                    // satisfy the `Sync` bound on the callback type.
                    let action_rx_cb = action_rx.clone();
                    let pending_cb = pending_clone.clone();
                    let login_result = account
                        .login(&password_clone, move |params: TwoFactorCallbackParams| {
                            let action_rx = action_rx_cb.clone();
                            let pending_clone = pending_cb.clone();
                            async move {
                                // Publish what Apple wants so the UI can render the right options.
                                *pending_clone.prompt.lock().unwrap() =
                                    Some(TwoFactorPrompt::from(params));

                                // Block until the web UI answers (5-minute timeout). This runs on
                                // the dedicated login thread's runtime, so blocking here is fine.
                                let action = action_rx.lock().ok().and_then(|rx| {
                                    rx.recv_timeout(std::time::Duration::from_secs(300)).ok()
                                });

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
                        })
                        .await;

                    match login_result {
                        Ok(()) => {
                            // 保存这次成功的身份，后续会话沿用同一套。
                            let _ = sideload::save_login_identity(
                                &state_clone.db,
                                &apple_id_clone,
                                &identity,
                            )
                            .await;
                            {
                                let mut prog = pending_clone.progress.lock().unwrap();
                                prog.retrying = false;
                                prog.message = format!("登录成功（共尝试 {attempt} 次）");
                            }
                            break account;
                        }
                        Err(e) => {
                            let msg = format!("{e}");
                            let is_29004 = msg.contains("-29004");
                            let is_45061 = msg.contains("-45061");
                            let retry = attempt < sideload::LOGIN_MAX_ATTEMPTS
                                && (is_29004 || (is_45061 && !reset_45061_done));
                            if !retry {
                                let identities = pending_clone
                                    .progress
                                    .lock()
                                    .unwrap()
                                    .identities
                                    .iter()
                                    .map(|i| {
                                        format!(
                                            "第{}次 {} / {}",
                                            i.attempt, i.client_info_masked, i.user_agent_masked
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("；");
                                return Err(format!(
                                    "登录失败（已尝试 {attempt} 次）：{msg}。已换身份（脱敏）：{identities}"
                                ));
                            }
                            if is_45061 {
                                reset_45061_done = true;
                            }
                            tracing::warn!(
                                "Login attempt {attempt} failed ({msg}); resetting anisette identity and retrying"
                            );
                            {
                                let mut prog = pending_clone.progress.lock().unwrap();
                                prog.retrying = true;
                                prog.message = format!(
                                    "{LOGIN_RETRY_MESSAGE}（第 {attempt} 次失败，正在换身份重试）"
                                );
                            }
                            *pending_clone.prompt.lock().unwrap() = None;
                            sideload::reset_anisette_identity(
                                &state_clone.db,
                                &apple_id_clone,
                            )
                            .await
                            .map_err(|e| format!("Anisette 身份重置失败：{e}"))?;
                            // 有限间隔退避，避免连打 Apple 限流。
                            let backoff = std::time::Duration::from_secs(
                                (2 * attempt as u64).min(15),
                            );
                            tokio::time::sleep(backoff).await;
                        }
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

                let xcode_token =
                    sideload::cache_xcode_token_from_account(&state_clone.db, &mut account)
                        .await
                        .map_err(|e| format!("缓存 xcode 令牌失败：{e}"))?;
                let adsid =
                    sideload::adsid_from_spd(&spd).map_err(|e| format!("读取 adsid 失败：{e}"))?;

                // Build developer session directly from the freshly-minted token.
                let mut dev_session = DeveloperSession::new(
                    xcode_token,
                    adsid,
                    account.grandslam_client.clone(),
                    account.anisette_generator.clone(),
                );

                let teams = dev_session
                    .list_teams()
                    .await
                    .map_err(|e| format!("获取团队失败：{e}"))?;
                let first_team = teams.into_iter().next();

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
            state.pending_logins.lock().await.remove(session_key);
            let data = match outcome {
                Ok(data) => data,
                Err(message) => {
                    let mut progress = pending.progress.lock().unwrap().clone();
                    progress.retrying = false;
                    progress.message = message.clone();
                    record_terminal(session_key, progress, Some(message.clone()), false);
                    return Err(crate::server::auth::redact_sensitive(&message));
                }
            };
            if pending.cancelled.load(Ordering::SeqCst) {
                let progress = pending.progress.lock().unwrap().clone();
                record_terminal(session_key, progress, Some("已取消登录".to_string()), false);
                return Err("已取消登录".to_string());
            }
            // Guard against two in-flight pollers both inserting the account.
            if !pending.finalized.swap(true, Ordering::SeqCst) {
                finalize_login(state, &data).await?;
            }
            let progress = pending.progress.lock().unwrap().clone();
            record_terminal(session_key, progress.clone(), None, true);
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

fn lookup_login(
    logins: &std::collections::HashMap<
        String,
        std::sync::Arc<crate::server::state::PendingLogin>,
    >,
    session_key: &str,
) -> Result<std::sync::Arc<crate::server::state::PendingLogin>, String> {
    logins
        .get(session_key)
        .cloned()
        .ok_or_else(|| "会话未找到或已过期".to_string())
}

async fn finalize_login(
    state: &crate::server::state::AppState,
    data: &crate::server::state::LoginData,
) -> Result<(), String> {
    use crate::server::db;

    let encrypted = state.crypto.encrypt(&data.session_plist);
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
    .map_err(|e| e.to_string())
}

/// Check on a login that reported [`LoginStep::Pending`].
pub async fn poll_login(
    state: &AppState,
    session_key: String,
) -> Result<LoginStep, String> {

    let pending = {
        let logins = state.pending_logins.lock().await;
        lookup_login(&logins, &session_key)?
    };

    await_login_step(state, &session_key, &pending).await
}

/// Answer the outstanding [`TwoFactorPrompt`] and wait for whatever comes next.
pub async fn submit_two_factor(
    state: &AppState,
    session_key: String,
    action: TwoFactorAction,
) -> Result<LoginStep, String> {

    let pending = {
        let logins = state.pending_logins.lock().await;
        lookup_login(&logins, &session_key)?
    };

    let aborting = action == TwoFactorAction::Abort;
    if aborting {
        // Abort works whether or not a 2FA prompt is outstanding:
        // flag it, wake the callback if parked, drop the session.
        pending
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = pending.prompt.lock().unwrap().take();
        let _ = pending.action_sender.try_send(TwoFactorAction::Abort);
        let mut progress = pending.progress.lock().unwrap().clone();
        progress.retrying = false;
        progress.message = "已取消登录".to_string();
        record_terminal(&session_key, progress.clone(), Some("已取消登录".to_string()), false);
        state.pending_logins.lock().await.remove(&session_key);
        return Ok(LoginStep::Pending { progress });
    }

    // Taking the prompt both clears it and proves a callback is actually waiting,
    // so a double submit can't leave a stale action buffered for the next round.
    let waiting = pending.prompt.lock().unwrap().take().is_some();
    if !waiting {
        return Err("无待处理的双重认证请求".to_string());
    }

    pending
        .action_sender
        .send(action)
        .map_err(|_| "登录会话已关闭".to_string())?;

    await_login_step(state, &session_key, &pending).await
}


/// 实时登录进度（状态接口用）：不等待、不推进登录，直接读当前
/// 第几次与已换身份列表（脱敏）。会话不存在返回 None。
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
        let finished = pending
            .result
            .try_lock()
            .map(|r| r.is_some())
            .unwrap_or(false);
        if finished {
            // Collect it (finalizes a success, records the terminal).
            return match await_login_step(state, &key, &pending).await {
                Ok(step) => Some(LatestLogin {
                    key,
                    progress: step.progress().clone(),
                    prompt: None,
                    done: matches!(step, LoginStep::Complete { .. }),
                    error: None,
                }),
                Err(message) => Some(LatestLogin {
                    progress: login_terminal(&key)
                        .map(|t| t.progress)
                        .unwrap_or_else(|| pending.progress.lock().unwrap().clone()),
                    key,
                    prompt: None,
                    done: false,
                    error: Some(message),
                }),
            };
        }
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
