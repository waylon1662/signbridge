pub mod components;
pub mod pages;

use leptos::prelude::*;
use leptos_meta::{provide_meta_context, MetaTags, Stylesheet, Title};
use leptos_router::{
    components::{Route, Router, Routes, A},
    path, StaticSegment,
};


/// 门户语言选择：只中文和英文，localStorage sb-lang 记住选择（与向导共用）。
/// 中文为原文；选英文时按字典替换界面文案，动态内容靠 MutationObserver 跟上。
const PORTAL_I18N_JS: &str = r#"
(function () {
  var dict = {
    "SignBridge-签名门户": "SignBridge - Signing Portal", "浅色": "Light", "深色": "Dark",
    "概览": "Overview", "设备": "Devices", "账号": "Accounts",
    "队列": "Queue", "设置": "Settings", "页面未找到。": "Page not found.",
    "自动续签，省心省力": "Auto-refresh, worry-free",
    "续签": "Refresh", "打包中": "Packaging", "上传中": "Uploading",
    "安装中": "Installing", "续签中": "Refreshing",
    "无状态": "No status", "未找到设备": "Device not found", "加载中…": "Loading…",
    "错误：": "Error: ", "已过期": "Expired", "操作": "Actions", "安装": "Install",
    "名称": "Name", "剩余有效期": "Time left", "取消": "Cancel", "保存": "Save",
    "应用": "Apps", "删除": "Delete", "全部续签": "Refresh all", "安装 IPA": "Install IPA",
    "尚未注册设备。": "No devices registered yet.", "无需续签。": "No refresh needed.",
    "排队中…": "Queued…", "排队中": "Queued", "设备加载中…": "Loading devices…",
    "文件已加载。": "File loaded.", "续签错误：": "Refresh error: ",
    "天": "d", "小时": "h", "分钟": "m", "秒": "s"
  };
  var lang = localStorage.getItem("sb-lang") || ((navigator.language || "").indexOf("zh") === 0 ? "zh" : "en");
  function translate() {
    if (lang !== "en") return;
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    var texts = [];
    while (walker.nextNode()) texts.push(walker.currentNode);
    texts.forEach(function (t) {
      var v = t.nodeValue;
      Object.keys(dict).forEach(function (zh) { v = v.split(zh).join(dict[zh]); });
      if (v !== t.nodeValue) t.nodeValue = v;
    });
    document.documentElement.lang = "en";
  }
  function bind() {
    document.title = lang === "en" ? "SignBridge - Signing Portal" : "SignBridge-签名门户";
    var btn = document.getElementById("btn-lang");
    if (btn) {
      btn.textContent = lang === "en" ? "中文" : "English";
      btn.onclick = function () {
        localStorage.setItem("sb-lang", lang === "en" ? "zh" : "en");
        location.reload();
      };
    }
    translate();
    new MutationObserver(translate).observe(document.body, { childList: true, subtree: true, characterData: true });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", bind);
  else bind();
})();
"#;

/// 门户浅色/深色切换：localStorage sb-theme 记住选择（与向导共用），
/// 没选过跟系统 prefers-color-scheme。head 里先跑一遍防闪烁。
const THEME_INIT_JS: &str = r#"
(function () {
  var t = localStorage.getItem("sb-theme");
  if (t !== "light" && t !== "dark")
    t = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
})();
"#;

const THEME_JS: &str = r#"
(function () {
  function cur() { return document.documentElement.getAttribute("data-theme") || "dark"; }
  function bind() {
    var btn = document.getElementById("btn-theme");
    if (!btn) return;
    function label() { btn.textContent = cur() === "dark" ? "浅色" : "深色"; }
    label();
    btn.onclick = function () {
      var next = cur() === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("sb-theme", next);
      label();
    };
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", bind);
  else bind();
})();
"#;

pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
                <script inner_html=THEME_INIT_JS></script>
                <AutoReload options=options.clone() />
                <HydrationScripts options />
                <MetaTags />
            </head>
            <body>
                <App />
                <script inner_html=PORTAL_I18N_JS></script>
                <script inner_html=THEME_JS></script>
            </body>
        </html>
    }
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();

    view! {
        <Stylesheet id="leptos" href="/pkg/jas.css" />
        <Title text="SignBridge-签名门户" />

        <Router>
            <nav class="nav">
                <span class="nav-brand">"SignBridge"</span>
                <A href="/" attr:class="nav-link">
                    "概览"
                </A>
                <A href="/devices" attr:class="nav-link">
                    "设备"
                </A>
                <A href="/accounts" attr:class="nav-link">
                    "账号"
                </A>
                <A href="/queue" attr:class="nav-link">
                    "队列"
                </A>
                <A href="/settings" attr:class="nav-link">
                    "设置"
                </A>
                <button id="btn-lang" class="nav-link" type="button">"English"</button>
                <button id="btn-theme" class="nav-link" type="button">"浅色"</button>
            </nav>
            <main class="main-content">
                <Routes fallback=|| view! { <p class="error">"页面未找到。"</p> }>
                    <Route path=StaticSegment("") view=pages::dashboard::Dashboard />
                    <Route path=StaticSegment("devices") view=pages::devices::Devices />
                    <Route path=path!("/devices/:id") view=pages::device_detail::DeviceDetail />
                    <Route path=StaticSegment("accounts") view=pages::accounts::Accounts />
                    <Route path=StaticSegment("queue") view=pages::queue::Queue />
                    <Route path=StaticSegment("settings") view=pages::settings::Settings />
                </Routes>
            </main>
            <footer class="footer">"自动续签，省心省力"</footer>
        </Router>
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub udid: String,
    pub ip: String,
    pub port: i64,
    pub last_seen: Option<i64>,
    pub discovery: String,
    pub mdns_ip: Option<String>,
    pub mdns_seen_at: Option<i64>,
}

/// Per-device summary used by the Dashboard
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceSummary {
    pub device: DeviceInfo,
    pub app_count: usize,
    pub expiring_soon_count: usize,
    pub expired_count: usize,
    pub next_expires_at: Option<i64>,
    pub expiring_soon_threshold_secs: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountInfo {
    pub id: String,
    pub apple_id: String,
    pub team_id: Option<String>,
    pub team_name: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LcCertExport {
    pub p12_b64: String,
    pub serial: String,
    pub password: String,
}

/// A trusted phone number Apple offers as an SMS destination.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TrustedNumberInfo {
    pub id: u32,
    /// Masked number as Apple formats it, e.g. "+1 (•••) •••-••89".
    pub number: String,
    pub last_two_digits: String,
}

/// What Apple is currently asking the user for during two-factor auth.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TwoFactorPrompt {
    /// The last method failed and Apple won't say which one to use; the user
    /// has to pick a different one rather than enter a code.
    pub unknown: bool,
    /// True when the pending code was sent by SMS rather than to trusted devices.
    pub sms: bool,
    pub numbers: Vec<TrustedNumberInfo>,
    /// Which number the pending SMS went to, when `sms` is set.
    pub selected_number_id: Option<u32>,
}

/// The user's answer to a [`TwoFactorPrompt`].
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum TwoFactorAction {
    SubmitCode(String),
    /// Text a fresh code to the trusted number with this id.
    SendSms(u32),
    /// Push a fresh code to the account's trusted devices.
    SendToDevices,
    /// Re-send using whichever method is already in flight.
    ResendCode,
    Abort,
}

/// Where a login attempt currently stands.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum LoginStep {
    /// Still talking to Apple; poll again.
    Pending,
    /// Blocked on the user, who should be shown `prompt`.
    TwoFactor { prompt: TwoFactorPrompt },
    /// Logged in and the account has been saved.
    Complete,
}

#[cfg(feature = "ssr")]
impl From<isideload::auth::apple_account::TwoFactorCallbackParams> for TwoFactorPrompt {
    fn from(p: isideload::auth::apple_account::TwoFactorCallbackParams) -> Self {
        Self {
            unknown: p.unknown,
            sms: p.sms,
            numbers: p
                .numbers
                .into_iter()
                .map(|n| TrustedNumberInfo {
                    id: n.id,
                    number: n.number_with_dial_code,
                    last_two_digits: n.last_two_digits,
                })
                .collect(),
            selected_number_id: p.selected_number_id,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AppIdEntry {
    pub name: String,
    pub identifier: String,
    /// Unix timestamp (seconds) the App ID's certificate expires at.
    pub expiration_date: Option<i64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AppIdsResult {
    pub entries: Vec<AppIdEntry>,
    pub max_quantity: Option<u64>,
    pub available_quantity: Option<i64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AppInfo {
    pub id: String,
    pub device_id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub version: Option<String>,
    pub has_ipa: bool,
    pub installed_at: Option<i64>,
    pub last_refreshed: Option<i64>,
    pub refresh_enabled: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct JobInfo {
    pub id: String,
    pub app_id: String,
    pub kind: String,
    pub status: String,
    pub error: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub progress: i64,
    pub stage: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QueueEntry {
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
}

#[server]
pub async fn list_devices() -> Result<Vec<DeviceInfo>, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let rows = db::list_devices(&state.db)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| DeviceInfo {
            id: r.id,
            name: r.name,
            udid: r.udid,
            ip: r.ip,
            port: r.port,
            last_seen: r.last_seen,
            discovery: r.discovery,
            mdns_ip: r.mdns_ip,
            mdns_seen_at: r.mdns_seen_at,
        })
        .collect())
}

#[server]
pub async fn dashboard_summary() -> Result<Vec<DeviceSummary>, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let devices = db::list_devices(&state.db)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    const CERT_LIFETIME_SECS: i64 = 7 * 86400;
    let window_secs = state.config.scheduler.refresh_window_days * 86400;
    let now = chrono::Utc::now().timestamp();

    let mut out = Vec::with_capacity(devices.len());
    for d in devices {
        let apps = db::list_apps_for_device(&state.db, &d.id)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;

        let mut app_count = 0usize;
        let mut expiring_soon = 0usize;
        let mut expired = 0usize;
        let mut next_expires_at: Option<i64> = None;

        for app in apps {
            let Some(installed) = app.installed_at else {
                continue;
            };
            app_count += 1;

            let last_event = app.last_refreshed.unwrap_or(installed).max(installed);
            let expires_at = last_event + CERT_LIFETIME_SECS;
            let remaining = expires_at - now;

            if remaining <= 0 {
                expired += 1;
            } else {
                if remaining <= window_secs {
                    expiring_soon += 1;
                }
                next_expires_at = Some(match next_expires_at {
                    Some(prev) => prev.min(expires_at),
                    None => expires_at,
                });
            }
        }

        out.push(DeviceSummary {
            device: DeviceInfo {
                id: d.id,
                name: d.name,
                udid: d.udid,
                ip: d.ip,
                port: d.port,
                last_seen: d.last_seen,
                discovery: d.discovery,
                mdns_ip: d.mdns_ip,
                mdns_seen_at: d.mdns_seen_at,
            },
            app_count,
            expiring_soon_count: expiring_soon,
            expired_count: expired,
            next_expires_at,
            expiring_soon_threshold_secs: window_secs,
        });
    }

    Ok(out)
}

#[server]
pub async fn register_device(
    ip: String,
    pairing_blob_b64: String,
) -> Result<String, ServerFnError> {
    use crate::server::{db, sideload, state::AppState};
    use base64::Engine;
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let pairing_bytes = base64::engine::general_purpose::STANDARD
        .decode(&pairing_blob_b64)
        .map_err(|e| ServerFnError::new(format!("base64 无效：{e}")))?;

    // Connect to the device, verify the pairing file, and auto-fetch its identity.
    let (udid, name) = sideload::fetch_device_identity(&ip, &pairing_bytes)
        .await
        .map_err(|e| ServerFnError::new(format!("设备连接失败：{e}")))?;

    let encrypted = state.crypto.encrypt(&pairing_bytes);

    let id = uuid::Uuid::new_v4().to_string();
    db::insert_device(
        &state.db, &id, &name, &udid, &ip, 49152, &encrypted, "static",
    )
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?;

    Ok(id)
}

#[server]
pub async fn delete_device(id: String) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    db::delete_device(&state.db, &id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn list_accounts() -> Result<Vec<AccountInfo>, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let rows = db::list_accounts(&state.db)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| AccountInfo {
            id: r.id,
            apple_id: r.apple_id,
            team_id: r.team_id,
            team_name: r.team_name,
        })
        .collect())
}

/// Begin an Apple ID login. Returns (session_key, needs_2fa).
#[server]
pub async fn begin_login(
    apple_id: String,
    password: String,
) -> Result<(String, LoginStep), ServerFnError> {
    use crate::server::sideload;
    use crate::server::state::{AppState, LoginData, PendingLogin};
    use isideload::{
        auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
        dev::{developer_session::DeveloperSession, teams::TeamsApi},
    };
    use leptos::prelude::use_context;
    use std::sync::Arc;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let session_key = uuid::Uuid::new_v4().to_string();

    // Carries the user's chosen action to the login thread blocked in the 2FA callback.
    let (action_tx, action_rx) = std::sync::mpsc::sync_channel::<TwoFactorAction>(1);
    let result_cell: Arc<tokio::sync::Mutex<Option<Result<LoginData, String>>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let pending = Arc::new(PendingLogin {
        action_sender: action_tx,
        prompt: std::sync::Mutex::new(None),
        result: result_cell.clone(),
        finalized: std::sync::atomic::AtomicBool::new(false),
    });

    {
        let mut logins = state.pending_logins.lock().await;
        // Drop sessions that already reached a result but were never collected
        // (the user closed the tab mid-2FA), so the map can't grow without bound.
        logins.retain(|_, p| p.result.try_lock().map(|r| r.is_none()).unwrap_or(true));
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
                let anisette_url = state_clone.anisette_url.read().await.clone();

                // Apple permanently rejects most newly provisioned anisette
                // identities with GrandSlam -29004; discard the identity and
                // retry with a fresh one (up to 10 attempts). -45061 means
                // the identity is not provisioned for this server; reset it
                // once and retry. Other errors fail immediately.
                let action_rx = Arc::new(std::sync::Mutex::new(action_rx));
                let mut attempt: u32 = 0;
                let mut reset_45061_done = false;
                let mut account = loop {
                    attempt += 1;
                    let provider = sideload::build_anisette_provider(
                        &state_clone.db,
                        &apple_id_clone,
                        &anisette_url,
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
                        Ok(()) => break account,
                        Err(e) => {
                            let msg = format!("{e}");
                            let is_29004 = msg.contains("-29004");
                            let is_45061 = msg.contains("-45061");
                            let retry = (is_29004 && attempt < 10)
                                || (is_45061 && !reset_45061_done);
                            if !retry {
                                return Err(format!(
                                    "登录失败（已尝试 {attempt} 次）：{msg}"
                                ));
                            }
                            if is_45061 {
                                reset_45061_done = true;
                            }
                            tracing::warn!(
                                "Login attempt {attempt} failed ({msg}); resetting anisette identity and retrying"
                            );
                            *pending_clone.prompt.lock().unwrap() = None;
                            sideload::reset_anisette_identity(
                                &state_clone.db,
                                &apple_id_clone,
                            )
                            .await
                            .map_err(|e| format!("Anisette 身份重置失败：{e}"))?;
                        }
                    }
                };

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
    let step = await_login_step(&state, &session_key, &pending).await?;
    Ok((session_key, step))
}

/// Polls a login for its next step, returning [`LoginStep::Pending`] if it is
/// still working after `WAIT`. Finalizes (and cleans up) a login that finished.
#[cfg(feature = "ssr")]
async fn await_login_step(
    state: &crate::server::state::AppState,
    session_key: &str,
    pending: &std::sync::Arc<crate::server::state::PendingLogin>,
) -> Result<LoginStep, ServerFnError> {
    use std::sync::atomic::Ordering;

    const WAIT: std::time::Duration = std::time::Duration::from_secs(10);
    const TICK: std::time::Duration = std::time::Duration::from_millis(150);

    let deadline = std::time::Instant::now() + WAIT;

    loop {
        let outcome = pending.result.lock().await.clone();
        if let Some(outcome) = outcome {
            state.pending_logins.lock().await.remove(session_key);
            let data = outcome.map_err(ServerFnError::new)?;
            // Guard against two in-flight pollers both inserting the account.
            if !pending.finalized.swap(true, Ordering::SeqCst) {
                finalize_login(state, &data).await?;
            }
            return Ok(LoginStep::Complete);
        }

        let prompt = pending.prompt.lock().unwrap().clone();
        if let Some(prompt) = prompt {
            return Ok(LoginStep::TwoFactor { prompt });
        }

        if std::time::Instant::now() >= deadline {
            return Ok(LoginStep::Pending);
        }
        tokio::time::sleep(TICK).await;
    }
}

#[cfg(feature = "ssr")]
fn lookup_login(
    logins: &std::collections::HashMap<
        String,
        std::sync::Arc<crate::server::state::PendingLogin>,
    >,
    session_key: &str,
) -> Result<std::sync::Arc<crate::server::state::PendingLogin>, ServerFnError> {
    logins
        .get(session_key)
        .cloned()
        .ok_or_else(|| ServerFnError::new("会话未找到或已过期"))
}

#[cfg(feature = "ssr")]
async fn finalize_login(
    state: &crate::server::state::AppState,
    data: &crate::server::state::LoginData,
) -> Result<(), ServerFnError> {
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
    .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Check on a login that reported [`LoginStep::Pending`].
#[server]
pub async fn poll_login(session_key: String) -> Result<LoginStep, ServerFnError> {
    use crate::server::state::AppState;
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let pending = {
        let logins = state.pending_logins.lock().await;
        lookup_login(&logins, &session_key)?
    };

    await_login_step(&state, &session_key, &pending).await
}

/// Answer the outstanding [`TwoFactorPrompt`] and wait for whatever comes next.
#[server]
pub async fn submit_two_factor(
    session_key: String,
    action: TwoFactorAction,
) -> Result<LoginStep, ServerFnError> {
    use crate::server::state::AppState;
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let pending = {
        let logins = state.pending_logins.lock().await;
        lookup_login(&logins, &session_key)?
    };

    // Taking the prompt both clears it and proves a callback is actually waiting,
    // so a double submit can't leave a stale action buffered for the next round.
    let waiting = pending.prompt.lock().unwrap().take().is_some();
    if !waiting {
        return Err(ServerFnError::new("无待处理的双重认证请求"));
    }

    let aborting = action == TwoFactorAction::Abort;

    pending
        .action_sender
        .send(action)
        .map_err(|_| ServerFnError::new("登录会话已关闭"))?;

    // Nothing more to wait for: the login thread will unwind on its own.
    if aborting {
        state.pending_logins.lock().await.remove(&session_key);
        return Ok(LoginStep::Pending);
    }

    await_login_step(&state, &session_key, &pending).await
}

#[server]
pub async fn delete_account(id: String) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    db::delete_account(&state.db, &id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn export_livecontainer_cert(
    account_id: String,
) -> Result<LcCertExport, ServerFnError> {
    // Signing keys stay on the server: p12 export is disabled, so the
    // certificate is never handed out to a browser or phone.
    let _ = account_id;
    Err(ServerFnError::new(
        "p12 导出已禁用：签名私钥只留在服务器上",
    ))
}

#[server]
pub async fn list_account_app_ids(account_id: String) -> Result<AppIdsResult, ServerFnError> {
    use crate::server::{db, sideload, state::AppState};
    use isideload::dev::{app_ids::AppIdsApi, teams::TeamsApi};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let _portal_guard = crate::server::auth::acquire_portal_lock()
        .await
        .map_err(|_| {
            ServerFnError::new(crate::server::auth::PORTAL_BUSY_MESSAGE)
        })?;

    let row = db::list_accounts(&state.db)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .into_iter()
        .find(|r| r.id == account_id)
        .ok_or_else(|| ServerFnError::new("未找到账号"))?;

    let encrypted_spd = sqlx::query_scalar!(
        "SELECT session_blob FROM apple_accounts WHERE id = ?",
        account_id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?
    .ok_or_else(|| ServerFnError::new("未找到账号会话"))?;

    let anisette_url = state.anisette_url.read().await.clone();
    let mut dev_session =
        sideload::get_dev_session(
            &state.db,
            &row.apple_id,
            &encrypted_spd,
            &state.crypto,
            &anisette_url,
        )
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;

    let teams = dev_session
        .list_teams()
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    let team = teams
        .into_iter()
        .next()
        .ok_or_else(|| ServerFnError::new("此账号无开发者团队"))?;

    let resp = dev_session
        .list_app_ids(&team, None)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let max_quantity = resp.max_quantity;
    let available_quantity = resp.available_quantity;
    let entries = resp
        .app_ids
        .into_iter()
        .map(|a| {
            let expiration_date = a.expiration_date.map(|d| {
                let st: std::time::SystemTime = d.into();
                let dt: chrono::DateTime<chrono::Utc> = st.into();
                dt.timestamp()
            });
            AppIdEntry {
                name: a.name,
                identifier: a.identifier,
                expiration_date,
            }
        })
        .collect();

    Ok(AppIdsResult {
        entries,
        max_quantity,
        available_quantity,
    })
}

#[server]
pub async fn list_apps(device_id: String) -> Result<Vec<AppInfo>, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let rows = db::list_apps_for_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| AppInfo {
            id: r.id,
            device_id: r.device_id,
            bundle_id: r.bundle_id,
            display_name: r.display_name,
            version: r.version,
            has_ipa: r.ipa_path.is_some(),
            installed_at: r.installed_at,
            last_refreshed: r.last_refreshed,
            refresh_enabled: r.refresh_enabled,
        })
        .collect())
}

/// Connect to the device, query instproxy, and remove any confirmed-installed
/// app rows whose bundle ID is no longer present. Returns the number of rows
/// pruned.
#[server]
pub async fn reconcile_apps(device_id: String) -> Result<usize, ServerFnError> {
    use crate::server::{db, sideload, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let device = db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    let pairing_bytes = state
        .crypto
        .decrypt(&device.pairing_blob)
        .map_err(|_| ServerFnError::new("配对文件解密失败"))?;

    let installed =
        sideload::list_installed_bundle_ids(&device.ip, device.mdns_ip.as_deref(), &pairing_bytes)
            .await
            .map_err(|e| ServerFnError::new(format!("设备不可达：{e}")))?;

    if installed.is_empty() {
        return Err(ServerFnError::new("设备未返回应用"));
    }

    let rows = db::list_apps_for_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let mut pruned = 0usize;
    for r in rows {
        if r.installed_at.is_some() && !installed.contains(&r.bundle_id) {
            tracing::info!(
                "Pruning {} ({}): not present on device",
                r.display_name,
                r.bundle_id
            );
            db::delete_app(&state.db, &r.id)
                .await
                .map_err(|e| ServerFnError::new(e.to_string()))?;
            pruned += 1;
        }
    }
    Ok(pruned)
}

#[server]
pub async fn install_ipa(
    device_id: String,
    account_id: String,
    ipa_bytes_b64: String,
    store: bool,
) -> Result<String, ServerFnError> {
    use crate::server::{
        db, sideload,
        state::{AppState, JobKind, JobRequest},
    };
    use base64::Engine;
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    if device_id.is_empty() {
        return Err(ServerFnError::new(
            "device_id is empty, form submission bug",
        ));
    }
    if account_id.is_empty() {
        return Err(ServerFnError::new("account_id is empty, select an account"));
    }

    // Verify the device exists and is reachable before doing any work. A quick
    // TCP probe here means a disconnected device fails fast with a clear error
    // instead of ~10s into a sign+install.
    let device = db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new(format!("数据库中未找到设备 '{device_id}'")))?;

    sideload::tcp_ping(&device.ip, device.mdns_ip.as_deref())
        .await
        .map_err(|e| {
            ServerFnError::new(format!(
                "设备不可达（{e}）。请确认设备已开机且在同一网络，然后重试。"
            ))
        })?;

    let account_exists = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM apple_accounts WHERE id = ?",
        account_id
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?;
    if account_exists == 0 {
        return Err(ServerFnError::new(format!(
            "Account '{account_id}' not found in DB"
        )));
    }

    let ipa_bytes = base64::engine::general_purpose::STANDARD
        .decode(&ipa_bytes_b64)
        .map_err(|e| ServerFnError::new(format!("IPA 数据无效：{e}")))?;

    if ipa_bytes.is_empty() {
        return Err(ServerFnError::new(
            "IPA 文件为空，请先选择有效的 .ipa",
        ));
    }
    if ipa_bytes.get(..4) != Some(&[0x50, 0x4B, 0x03, 0x04]) {
        return Err(ServerFnError::new(
            "文件不是有效的 IPA（文件头不对）",
        ));
    }

    let info = sideload::read_ipa_info(&ipa_bytes)
        .map_err(|e| ServerFnError::new(format!("无法读取 IPA 信息：{e}")))?;

    // Optionally persist the IPA.
    let ipa_path = if store {
        let dir = &state.config.storage.ipa_dir;
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;
        let filename = format!("{dir}/{}.ipa", info.bundle_id);
        tokio::fs::write(&filename, &ipa_bytes)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;
        Some(filename)
    } else {
        let tmp = format!("/tmp/jas_{}.ipa", uuid::Uuid::new_v4());
        tokio::fs::write(&tmp, &ipa_bytes)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;
        Some(tmp)
    };

    let proposed_app_id = uuid::Uuid::new_v4().to_string();
    let app_id = db::upsert_app(
        &state.db,
        &proposed_app_id,
        &device_id,
        &info.bundle_id,
        &info.display_name,
        info.version.as_deref(),
        ipa_path.as_deref(),
        Some(&account_id),
    )
    .await
    .map_err(|e| ServerFnError::new(format!("保存应用记录失败：{e}")))?;

    let job_id = uuid::Uuid::new_v4().to_string();
    db::insert_job(&state.db, &job_id, &app_id, "install")
        .await
        .map_err(|e| ServerFnError::new(format!("创建任务失败 (app_id={app_id})：{e}")))?;

    let ipa_for_job = ipa_path.unwrap_or_default();
    let req = JobRequest {
        job_id: job_id.clone(),
        app_id,
        device_id: device_id.clone(),
        account_id,
        kind: JobKind::Install {
            ipa_path: ipa_for_job,
        },
    };

    state
        .job_tx
        .send(req)
        .await
        .map_err(|_| ServerFnError::new("任务队列已满"))?;

    Ok(job_id)
}

#[server]
pub async fn refresh_app(app_id: String) -> Result<String, ServerFnError> {
    use crate::server::{
        db,
        state::{AppState, JobKind, JobRequest},
    };
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let app = db::get_app(&state.db, &app_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到应用"))?;

    if app.ipa_path.is_none() {
        return Err(ServerFnError::new("无已存 IPA，无法续签"));
    }

    let account_id = app
        .account_id
        .ok_or_else(|| ServerFnError::new("此应用未关联账号"))?;

    let job_id = uuid::Uuid::new_v4().to_string();
    db::insert_job(&state.db, &job_id, &app_id, "refresh")
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    state
        .job_tx
        .send(JobRequest {
            job_id: job_id.clone(),
            app_id,
            device_id: app.device_id,
            account_id,
            kind: JobKind::Refresh,
        })
        .await
        .map_err(|_| ServerFnError::new("任务队列已满"))?;

    Ok(job_id)
}

/// Enqueue a refresh job for every refresh-enabled, IPA-backed app on this
/// device that has an Apple account linked. Returns the number of jobs queued.
#[server]
pub async fn refresh_device(device_id: String) -> Result<usize, ServerFnError> {
    use crate::server::{
        db,
        state::{AppState, JobKind, JobRequest},
    };
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let apps = db::list_apps_for_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let mut queued = 0usize;
    for app in apps {
        if !app.refresh_enabled || app.ipa_path.is_none() || app.installed_at.is_none() {
            continue;
        }
        let Some(account_id) = app.account_id.clone() else {
            continue;
        };

        let job_id = uuid::Uuid::new_v4().to_string();
        if let Err(e) = db::insert_job(&state.db, &job_id, &app.id, "refresh").await {
            tracing::warn!("refresh_device: insert_job for {} failed: {e}", app.id);
            continue;
        }

        let req = JobRequest {
            job_id,
            app_id: app.id.clone(),
            device_id: app.device_id.clone(),
            account_id,
            kind: JobKind::Refresh,
        };

        match state.job_tx.send(req).await {
            Ok(()) => queued += 1,
            Err(_) => return Err(ServerFnError::new("任务队列已满")),
        }
    }

    Ok(queued)
}

#[server]
pub async fn list_jobs() -> Result<Vec<QueueEntry>, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let rows = db::list_jobs(&state.db, 20)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| QueueEntry {
            id: r.id,
            app_id: r.app_id,
            app_name: r.app_name,
            device_id: r.device_id,
            device_name: r.device_name,
            kind: r.kind,
            status: r.status,
            error: r.error,
            started_at: r.started_at,
            finished_at: r.finished_at,
            progress: r.progress,
            stage: r.stage,
        })
        .collect())
}

#[server]
pub async fn job_status(job_id: String) -> Result<JobInfo, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let row = db::get_job(&state.db, &job_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到任务"))?;

    Ok(JobInfo {
        id: row.id,
        app_id: row.app_id,
        kind: row.kind,
        status: row.status,
        error: row.error,
        started_at: row.started_at,
        finished_at: row.finished_at,
        progress: row.progress,
        stage: row.stage,
    })
}

#[server]
pub async fn set_refresh_enabled(app_id: String, enabled: bool) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    db::set_app_refresh(&state.db, &app_id, enabled)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[server]
pub async fn delete_app(app_id: String) -> Result<(), ServerFnError> {
    use crate::server::{db, sideload, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let app = db::get_app(&state.db, &app_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到应用"))?;

    // Skip the device round-trip when the install never finished. There's
    // nothing on the device to remove, so just drop the DB row.
    if app.installed_at.is_some() {
        let device = db::get_device(&state.db, &app.device_id)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?
            .ok_or_else(|| ServerFnError::new("未找到设备"))?;

        let pairing_bytes = state
            .crypto
            .decrypt(&device.pairing_blob)
            .map_err(|_| ServerFnError::new("配对文件解密失败"))?;

        sideload::uninstall_app(
            &device.ip,
            device.mdns_ip.as_deref(),
            &pairing_bytes,
            &app.bundle_id,
        )
        .await
        .map_err(|e| ServerFnError::new(format!("卸载失败：{e}")))?;
    }

    db::delete_app(&state.db, &app_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Return the decrypted pairing plist as base64 so the client can download it.
#[server]
pub async fn export_pairing(device_id: String) -> Result<String, ServerFnError> {
    use base64::prelude::*;
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let device = db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    let bytes = state
        .crypto
        .decrypt(&device.pairing_blob)
        .map_err(|_| ServerFnError::new("配对文件解密失败"))?;

    Ok(BASE64_STANDARD.encode(&bytes))
}

/// Replace a device's pairing file after validating the new plist.
#[server]
pub async fn reimport_pairing(
    device_id: String,
    pairing_blob_b64: String,
) -> Result<(), ServerFnError> {
    use base64::prelude::*;
    use crate::server::{db, sideload, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    let bytes = BASE64_STANDARD
        .decode(&pairing_blob_b64)
        .map_err(|e| ServerFnError::new(format!("base64 无效：{e}")))?;

    sideload::validate_pairing_bytes(&bytes).map_err(|e| ServerFnError::new(e.to_string()))?;

    let encrypted = state.crypto.encrypt(&bytes);
    db::update_device_pairing(&state.db, &device_id, &encrypted)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Update the static IP stored for a device.
#[server]
pub async fn change_device_ip(device_id: String, ip: String) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let ip = ip.trim().to_string();
    if ip.is_empty() {
        return Err(ServerFnError::new("IP 不能为空"));
    }
    db::update_device_ip(&state.db, &device_id, &ip)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

/// Revoke all iOS development certificates for an account.
/// Returns the number of certs revoked.
#[server]
pub async fn revoke_all_certs(account_id: String) -> Result<usize, ServerFnError> {
    use crate::server::{db, sideload, state::AppState};
    use isideload::dev::{certificates::CertificatesApi, teams::TeamsApi};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let _portal_guard = crate::server::auth::acquire_portal_lock()
        .await
        .map_err(|_| {
            ServerFnError::new(crate::server::auth::PORTAL_BUSY_MESSAGE)
        })?;

    let row = db::list_accounts(&state.db)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .into_iter()
        .find(|r| r.id == account_id)
        .ok_or_else(|| ServerFnError::new("未找到账号"))?;

    let encrypted_spd = sqlx::query_scalar!(
        "SELECT session_blob FROM apple_accounts WHERE id = ?",
        account_id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?
    .ok_or_else(|| ServerFnError::new("未找到账号会话"))?;

    let anisette_url = state.anisette_url.read().await.clone();
    let mut dev_session =
        sideload::get_dev_session(
            &state.db,
            &row.apple_id,
            &encrypted_spd,
            &state.crypto,
            &anisette_url,
        )
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;

    let teams = dev_session
        .list_teams()
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let team = teams
        .into_iter()
        .next()
        .ok_or_else(|| ServerFnError::new("此账号无开发者团队"))?;

    let certs = dev_session
        .list_ios_certs(&team)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let total = certs.len();
    let mut revoked = 0usize;

    for cert in certs {
        if let Some(serial) = cert.serial_number {
            if let Err(e) = dev_session
                .revoke_development_cert(&team, &serial, None)
                .await
            {
                tracing::warn!("吊销证书 {serial} 失败：{e}");
            } else {
                revoked += 1;
            }
        }
    }

    if revoked > 0 {
        // Cached profiles name the revoked certificates and cached
        // packages were signed with them; both are dead now.
        crate::server::api::clear_portal_caches(&state);
    }
    tracing::info!(
        "已吊销 {} 的 {revoked}/{total} 张 iOS 开发证书",
        row.apple_id
    );
    Ok(revoked)
}

#[server]
pub async fn get_device_info(id: String) -> Result<DeviceInfo, ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let row = db::get_device(&state.db, &id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    Ok(DeviceInfo {
        id: row.id,
        name: row.name,
        udid: row.udid,
        ip: row.ip,
        port: row.port,
        last_seen: row.last_seen,
        discovery: row.discovery,
        mdns_ip: row.mdns_ip,
        mdns_seen_at: row.mdns_seen_at,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceProbe {
    /// Round-trip time in ms if a live TCP probe to the device succeeded just now.
    pub reachable_ms: Option<u64>,
    pub mdns_seen_at: Option<i64>,
}

/// Actively TCP-probes the device (preferring its mDNS LAN IP, falling back
/// to the manual IP) so the UI can show real-time reachability instead of
/// relying solely on the last mDNS sighting, which never fires for
/// VPN-only devices.
#[server]
pub async fn probe_device(device_id: String) -> Result<DeviceProbe, ServerFnError> {
    use crate::server::{db, sideload, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let device = db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    let reachable_ms = sideload::tcp_ping(&device.ip, device.mdns_ip.as_deref())
        .await
        .ok();

    Ok(DeviceProbe {
        reachable_ms,
        mdns_seen_at: device.mdns_seen_at,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ServerConfigInfo {
    pub bind: String,
    pub log_level: String,
    pub anisette_url: String,
    pub database_path: String,
    pub ipa_dir: String,
    pub interval_hours: u64,
    pub refresh_window_days: i64,
    pub worker_threads: usize,
    pub mdns_enabled: bool,
    pub mdns_interface: String,
}

#[server]
pub async fn get_server_config() -> Result<ServerConfigInfo, ServerFnError> {
    use crate::server::state::AppState;
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let cfg = &state.config;
    let anisette_url = state.anisette_url.read().await.clone();
    Ok(ServerConfigInfo {
        bind: cfg.server.bind.clone(),
        log_level: cfg.server.log_level.clone(),
        anisette_url,
        database_path: cfg.storage.database_path.clone(),
        ipa_dir: cfg.storage.ipa_dir.clone(),
        interval_hours: cfg.scheduler.interval_hours,
        refresh_window_days: cfg.scheduler.refresh_window_days,
        worker_threads: cfg.scheduler.worker_threads,
        mdns_enabled: cfg.discovery.mdns_enabled,
        mdns_interface: cfg.discovery.mdns_interface.clone(),
    })
}

#[server]
pub async fn set_anisette_url(url: String) -> Result<(), ServerFnError> {
    use crate::server::state::AppState;
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;

    let url = url.trim().to_string();
    if url.is_empty() {
        return Err(ServerFnError::new("URL 不能为空"));
    }

    sqlx::query!(
        "INSERT INTO sideload_storage (key, value) VALUES ('_server/anisette_url', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        url
    )
    .execute(&state.db)
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?;

    *state.anisette_url.write().await = url;
    Ok(())
}
