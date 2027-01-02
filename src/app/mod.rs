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

/// 一次登录尝试用的身份（脱敏）：只给型号/系统版本，完整
/// client_info / user_agent 串里的标识绝不外露。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, Default)]
pub struct LoginIdentityInfo {
    pub attempt: u32,
    /// 脱敏 client_info，如 `<MacBookPro18,3> <Mac OS X;27.2.1;…> <…AuthKit/1…>`
    pub client_info_masked: String,
    /// 脱敏 user_agent，如 `akd/1.0 CFNetwork/… Darwin/27.2.0`
    pub user_agent_masked: String,
}

/// 登录实时进度：当前第几次、已换身份列表（脱敏）、提示文案。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, Default)]
pub struct LoginProgress {
    pub attempt: u32,
    pub max_attempts: u32,
    pub retrying: bool,
    pub message: String,
    pub identities: Vec<LoginIdentityInfo>,
}

/// Where a login attempt currently stands.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum LoginStep {
    /// Still talking to Apple; poll again. Progress is live
    /// (attempt count + masked identities tried so far).
    Pending { progress: LoginProgress },
    /// Blocked on the user, who should be shown `prompt`.
    TwoFactor {
        prompt: TwoFactorPrompt,
        progress: LoginProgress,
    },
    /// Logged in and the account has been saved.
    Complete { progress: LoginProgress },
    /// Terminal failure/abort, with the final progress. Polling a
    /// finished login returns this instead of an opaque error, so
    /// callers always reach a terminal state.
    Failed {
        message: String,
        progress: LoginProgress,
    },
}

impl LoginStep {
    pub fn progress(&self) -> &LoginProgress {
        match self {
            LoginStep::Pending { progress }
            | LoginStep::TwoFactor { progress, .. }
            | LoginStep::Complete { progress }
            | LoginStep::Failed { progress, .. } => progress,
        }
    }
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
    #[serde(default)]
    pub attempts: i64,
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
    #[serde(default)]
    pub attempts: i64,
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

#[cfg(feature = "ssr")]
fn valid_bundle_id(bundle: &str) -> bool {
    !bundle.is_empty()
        && bundle.len() <= 255
        && bundle.trim() == bundle
        && !bundle.starts_with(['.', '-'])
        && !bundle.ends_with(['.', '-'])
        && !bundle.contains("..")
        && bundle
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

#[cfg(feature = "ssr")]
async fn remove_unshared_ipa_file(
    state: &crate::server::state::AppState,
    path: &str,
) {
    // 服务器存的 SideBridge 自家包是共享资产，删应用/设备不删它。
    if std::path::Path::new(path) == crate::server::api::sidebridge_ipa_path(state) {
        return;
    }
    let shared: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE ipa_path = ?")
        .bind(path)
        .fetch_one(&state.db)
        .await
        .unwrap_or(1);
    if shared != 0 {
        return;
    }
    let ipa_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir);
    let target = std::path::PathBuf::from(path);
    // Symlink: unlink only, never follow. Regular file: canonical
    // parent must be inside canonical ipa_dir.
    match tokio::fs::symlink_metadata(&target).await {
        Ok(md) if md.file_type().is_symlink() => {
            if target.starts_with(&ipa_dir) {
                let _ = tokio::fs::remove_file(&target).await;
            }
        }
        Ok(_) => {
            if let (Ok(canon_dir), Ok(canon)) = (
                tokio::fs::canonicalize(&ipa_dir).await,
                tokio::fs::canonicalize(&target).await,
            ) {
                if canon.starts_with(&canon_dir) && canon != canon_dir {
                    let _ = tokio::fs::remove_file(&canon).await;
                }
            }
        }
        Err(_) => {}
    }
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

    // Literal-IP only, no metadata/link-local (SSRF guard).
    let ip = crate::server::auth::validate_device_ip(&ip)
        .map_err(ServerFnError::new)?
        .to_string();
    if pairing_blob_b64.len() > 2 * 1024 * 1024 {
        return Err(ServerFnError::new("配对文件过大"));
    }
    let pairing_bytes = base64::engine::general_purpose::STANDARD
        .decode(&pairing_blob_b64)
        .map_err(|e| ServerFnError::new(format!("base64 无效：{e}")))?;

    // Connect to the device, verify the pairing file, and auto-fetch its identity.
    let (udid, name) = sideload::fetch_device_identity(&ip, sideload::DEFAULT_PAIRING_PORT, &pairing_bytes)
        .await
        .map_err(|e| ServerFnError::new(format!("设备连接失败：{e}")))?;

    let udid = crate::server::auth::normalize_udid(&udid)
        .ok_or_else(|| ServerFnError::new("设备返回的 UDID 格式不对"))?;
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let encrypted = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_device_pairing(&udid),
        &pairing_bytes,
    );

    let proposed_id = uuid::Uuid::new_v4().to_string();
    let id = db::insert_device(
        &state.db, &proposed_id, &name, &udid, &ip, 49152, &encrypted, "static",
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
    // Deletion claim (REV-06) against the row's current identity:
    // claim device id first, then the UDID the row holds now, and
    // re-verify — a pre-claim snapshot could name a stale UDID
    // while the transaction deletes a different identity, leaving
    // claim/active/purge keys pointing at the wrong device. From
    // here no new sign/scheduler job may be admitted for this
    // device/UDID. Portal lock try-acquire refuses while a
    // refresh/sign segment is using the account/device.
    let (claims, device) = db::claim_device_deletion(&state.db, &id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("这台设备正在删除中，请稍后再试"))?;
    let _portal_guard = crate::server::auth::try_acquire_portal_lock()
        .ok_or_else(|| ServerFnError::new("正在签名/刷新，等任务结束再删除"))?;
    // An in-memory sign job for this UDID must finish first;
    // deleting under it would orphan the job and its package.
    if let Some(device) = &device {
        if crate::server::api::active_sign_job_for_udid(&device.udid) {
            return Err(ServerFnError::new(
                "这台设备正在签名，等签名结束再删除",
            ));
        }
    }
    let ipa_paths: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT ipa_path FROM apps WHERE device_id = ? AND ipa_path IS NOT NULL",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    db::delete_device(&state.db, &id, &claims)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    if let Some(device) = device {
        // A sign job may have started during the delete; never
        // purge a running job's directory under it.
        if !crate::server::api::active_sign_job_for_udid(&device.udid) {
            crate::server::api::purge_sign_jobs_for_udid(&device.udid).await;
        }
    }
    for path in &ipa_paths {
        remove_unshared_ipa_file(&state, path).await;
    }
    crate::server::api::clear_portal_caches(&state);
    Ok(())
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
            // Display only; never hand the full Apple ID to clients.
            apple_id: crate::server::auth::mask_email(&r.apple_id),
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
    use crate::server::{apple_login, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    // Apple ID trimmed; password exact (never trimmed).
    apple_login::begin_login(&state, apple_id.trim().to_lowercase(), password)
        .await
        .map_err(ServerFnError::new)
}

/// Check on a login that reported [`LoginStep::Pending`].
#[server]
pub async fn poll_login(session_key: String) -> Result<LoginStep, ServerFnError> {
    use crate::server::{apple_login, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    apple_login::poll_login(&state, session_key)
        .await
        .map_err(ServerFnError::new)
}

/// Answer the outstanding [`TwoFactorPrompt`] and wait for whatever comes next.
#[server]
pub async fn submit_two_factor(
    session_key: String,
    action: TwoFactorAction,
) -> Result<LoginStep, ServerFnError> {
    use crate::server::{apple_login, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    apple_login::submit_two_factor(&state, session_key, action)
        .await
        .map_err(ServerFnError::new)
}

#[server]
pub async fn delete_account(id: String) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let claim = db::claim_deletion_exclusive(&db::account_claim_keys(&id))
        .ok_or_else(|| ServerFnError::new("这个账号正在删除中，请稍后再试"))?;
    let _portal_guard = crate::server::auth::try_acquire_portal_lock()
        .ok_or_else(|| ServerFnError::new("正在签名/刷新，等任务结束再删除"))?;
    if crate::server::api::active_sign_jobs() > 0 {
        return Err(ServerFnError::new("正在签名，等签名结束再删除账号"));
    }
    db::delete_account(&state.db, &id, std::slice::from_ref(&claim))
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    crate::server::api::clear_portal_caches(&state);
    Ok(())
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

    let teams = crate::server::auth::with_portal_timeout("获取开发者团队", crate::server::auth::PORTAL_EXTERNAL_TIMEOUT, dev_session.list_teams())
        .await
        .map_err(ServerFnError::new)?;
    let team = crate::server::sideload::pick_team_checked(teams, row.team_id.as_deref())
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let resp = crate::server::auth::with_portal_timeout(
        "列出 App ID",
        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
        dev_session.list_app_ids(
            &team,
            isideload::dev::device_type::DeveloperDeviceType::Ios,
        ),
    )
    .await
    .map_err(ServerFnError::new)?;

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
        .decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(&device.udid),
            &device.pairing_blob,
        )
        .map_err(|_| ServerFnError::new("配对文件解密失败"))?;

    let installed =
        sideload::list_installed_bundle_ids(&device.ip, device.mdns_ip.as_deref(), sideload::pairing_port(device.port), &pairing_bytes, &device.udid)
            .await
            .map_err(|e| ServerFnError::new(format!("设备不可达：{e}")))?;

    if installed.is_empty() {
        return Err(ServerFnError::new("设备未返回应用"));
    }

    let rows = db::list_apps_for_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    // Incomplete installed list guard: if most known apps are
    // missing, the list is untrustworthy — prune nothing.
    let known: Vec<_> = rows.iter().filter(|r| r.installed_at.is_some()).collect();
    let missing = known
        .iter()
        .filter(|r| !installed.contains(&r.bundle_id))
        .count();
    if known.len() >= 4 && missing * 2 > known.len() {
        return Err(ServerFnError::new(
            "设备返回的应用列表不完整，已跳过清理以免误删",
        ));
    }
    let mut pruned = 0usize;
    for r in rows {
        if r.installed_at.is_some() && !installed.contains(&r.bundle_id) {
            // Same stale confirmation as the scheduler: only delete
            // after 3 consecutive absences.
            let stale_row: Option<(i64, Option<i64>)> = sqlx::query_as(
                "UPDATE apps SET stale_count = stale_count + 1, \
                 stale_since = COALESCE(stale_since, ?) WHERE id = ? \
                 RETURNING stale_count, stale_since",
            )
            .bind(crate::server::auth::now())
            .bind(&r.id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let (stale, stale_since) = stale_row.unwrap_or((0, None));
            // Same 24h gate as the scheduler: three manual clicks
            // in a minute must not delete the app row.
            let stale_long_enough = stale_since
                .map(|since| crate::server::auth::now() - since >= 24 * 3600)
                .unwrap_or(false);
            if stale < 3 || !stale_long_enough {
                continue;
            }
            tracing::info!(
                "Pruning {} ({}): absent in {stale} consecutive reconciles",
                r.display_name,
                r.bundle_id
            );
            let ipa_path = r.ipa_path.clone();
            db::delete_app(&state.db, &r.id, &[])
                .await
                .map_err(|e| ServerFnError::new(e.to_string()))?;
            if let Some(path) = ipa_path {
                remove_unshared_ipa_file(&state, &path).await;
            }
            pruned += 1;
        } else if installed.contains(&r.bundle_id) {
            let _ = sqlx::query(
                "UPDATE apps SET stale_count = 0, stale_since = NULL WHERE id = ?",
            )
            .bind(&r.id)
            .execute(&state.db)
            .await;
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

    // The IPA arrives base64 in memory (up to ~700MB encoded +
    // 512MB decoded): one portal upload at a time, or concurrent
    // uploads OOM the 2g container.
    static UPLOAD_SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
        std::sync::OnceLock::new();
    let _upload_permit = UPLOAD_SEM
        .get_or_init(|| tokio::sync::Semaphore::new(1))
        .try_acquire()
        .map_err(|_| ServerFnError::new("已有安装包在上传处理中，稍后再试"))?;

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

    sideload::tcp_ping(&device.ip, device.mdns_ip.as_deref(), sideload::pairing_port(device.port))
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

    // 512MB cap checked on the encoded length before decoding.
    if ipa_bytes_b64.len() > 700 * 1024 * 1024 {
        return Err(ServerFnError::new("IPA 文件过大（上限 512MB）"));
    }
    let ipa_bytes = base64::engine::general_purpose::STANDARD
        .decode(&ipa_bytes_b64)
        .map_err(|e| ServerFnError::new(format!("IPA 数据无效：{e}")))?;
    if ipa_bytes.len() > 512 * 1024 * 1024 {
        return Err(ServerFnError::new("IPA 文件过大（上限 512MB）"));
    }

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
    if !valid_bundle_id(&info.bundle_id) {
        return Err(ServerFnError::new(format!(
            "IPA bundle ID 不合法：{}",
            info.bundle_id
        )));
    }
    // Active-job conflict check before writing anything.
    let existing_app: Option<String> = sqlx::query_scalar(
        "SELECT id FROM apps WHERE device_id = ? AND bundle_id = ?",
    )
    .bind(&device_id)
    .bind(&info.bundle_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?;
    if let Some(existing_id) = &existing_app {
        if db::active_job_for_app(&state.db, existing_id).await.is_some() {
            return Err(ServerFnError::new("此应用已有排队/运行中的任务"));
        }
    }

    // Disk reservation (REV-07) before writing anything: portal
    // install shares the /sign waterline accounting, held by the
    // queued job until it finishes.
    if db::deletion_claimed(&format!("device:{device_id}"))
        || db::deletion_claimed(&format!("account:{account_id}"))
    {
        return Err(ServerFnError::new("设备/账号正在删除中，请稍后再试"));
    }
    let disk_reservation = crate::server::api::reserve_disk_bytes(
        &state,
        crate::server::api::portal_sign_reserve_bytes(ipa_bytes.len() as u64),
    )
    .await
    .map_err(ServerFnError::new)?;

    // UUID filename under ipa_dir/apps (stored) or ipa_dir/tmp
    // (one-shot; scheduler deletes after the job). Bundle IDs never
    // touch the filesystem path. Write-then-rename.
    let base_dir = std::path::PathBuf::from(&state.config.storage.ipa_dir)
        .join(if store { "apps" } else { "tmp" });
    tokio::fs::create_dir_all(&base_dir)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    let file_id = uuid::Uuid::new_v4().to_string();
    let final_path = base_dir.join(format!("{file_id}.ipa"));
    let staging_path = base_dir.join(format!(".{file_id}.uploading"));
    tokio::fs::write(&staging_path, &ipa_bytes)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    if let Err(e) = tokio::fs::rename(&staging_path, &final_path).await {
        let _ = tokio::fs::remove_file(&staging_path).await;
        return Err(ServerFnError::new(e.to_string()));
    }
    // Canonical parent check (symlinked ipa_dir components).
    let canon_dir = tokio::fs::canonicalize(&base_dir)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    let canon_file = tokio::fs::canonicalize(&final_path)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    if canon_file.parent() != Some(canon_dir.as_path()) {
        let _ = tokio::fs::remove_file(&final_path).await;
        return Err(ServerFnError::new("IPA 保存路径校验失败"));
    }
    let ipa_path = Some(final_path.to_string_lossy().to_string());

    // Previous stored IPA for this app (replaced below): delete
    // it after the upsert or every reinstall leaks a package.
    let old_ipa_path: Option<String> = match &existing_app {
        Some(existing_id) => sqlx::query_scalar(
            "SELECT ipa_path FROM apps WHERE id = ?",
        )
        .bind(existing_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .flatten(),
        None => None,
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
    let inserted = db::insert_job(&state.db, &job_id, &app_id, "install")
        .await
        .map_err(|e| ServerFnError::new(format!("创建任务失败 (app_id={app_id})：{e}")))?;
    if !inserted {
        // Keep the app row/file for a later retry; only report.
        return Err(ServerFnError::new("此应用已有排队/运行中的任务"));
    }

    if let Some(old_path) = &old_ipa_path {
        if Some(old_path.as_str()) != ipa_path.as_deref() {
            remove_unshared_ipa_file(&state, old_path).await;
        }
    }
    let ipa_for_job = ipa_path.unwrap_or_default();
    let req = JobRequest {
        job_id: job_id.clone(),
        app_id,
        device_id: device_id.clone(),
        account_id,
        kind: JobKind::Install {
            ipa_path: ipa_for_job,
        },
        disk_reservation: Some(disk_reservation),
    };

    crate::server::scheduler::enqueue_job(&state, req)
        .await
        .map_err(ServerFnError::new)?;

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

    if let Some(existing) = db::active_job_for_app(&state.db, &app_id).await {
        return Ok(existing);
    }
    let ipa_len = match &app.ipa_path {
        Some(path) => tokio::fs::metadata(path).await.map(|m| m.len()).unwrap_or(0),
        None => 0,
    };
    let disk_reservation = crate::server::api::reserve_disk_bytes(
        &state,
        crate::server::api::portal_sign_reserve_bytes(ipa_len),
    )
    .await
    .map_err(ServerFnError::new)?;
    let job_id = uuid::Uuid::new_v4().to_string();
    let inserted = db::insert_job(&state.db, &job_id, &app_id, "refresh")
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    if !inserted {
        if let Some(existing) = db::active_job_for_app(&state.db, &app_id).await {
            return Ok(existing);
        }
        return Err(ServerFnError::new("此应用已有排队/运行中的任务"));
    }

    crate::server::scheduler::enqueue_job(
        &state,
        JobRequest {
            job_id: job_id.clone(),
            app_id,
            device_id: app.device_id,
            account_id,
            kind: JobKind::Refresh,
            disk_reservation: Some(disk_reservation),
        },
    )
    .await
    .map_err(ServerFnError::new)?;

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
        if db::active_job_for_app(&state.db, &app.id).await.is_some() {
            continue;
        }
        let ipa_len = match &app.ipa_path {
            Some(path) => tokio::fs::metadata(path).await.map(|m| m.len()).unwrap_or(0),
            None => 0,
        };
        let disk_reservation = match crate::server::api::reserve_disk_bytes(
            &state,
            crate::server::api::portal_sign_reserve_bytes(ipa_len),
        )
        .await
        {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::warn!("refresh_device: disk reservation failed: {e}");
                continue;
            }
        };
        let job_id = uuid::Uuid::new_v4().to_string();
        match db::insert_job(&state.db, &job_id, &app.id, "refresh").await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                tracing::warn!("refresh_device: insert_job for {} failed: {e}", app.id);
                continue;
            }
        }

        let req = JobRequest {
            job_id,
            app_id: app.id.clone(),
            device_id: app.device_id.clone(),
            account_id,
            kind: JobKind::Refresh,
            disk_reservation,
        };

        match crate::server::scheduler::enqueue_job(&state, req).await {
            Ok(()) => queued += 1,
            Err(e) => {
                // Report what did queue; only a total failure is
                // an error.
                tracing::warn!("refresh_device: enqueue failed after {queued} queued: {e}");
                if queued == 0 {
                    return Err(ServerFnError::new(e));
                }
                break;
            }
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
            attempts: r.attempts,
        })
        .collect())
}

#[server]
pub async fn cancel_job(job_id: String) -> Result<String, ServerFnError> {
    use crate::server::{db, scheduler, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    match db::cancel_queued_job(&state.db, &job_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
    {
        Some(status) if status == "running" => {
            scheduler::request_job_cancel(&job_id);
            Ok("running".to_string())
        }
        Some(status) => Ok(status),
        None => Err(ServerFnError::new("未找到任务")),
    }
}

#[server]
pub async fn delete_job(job_id: String) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    if db::delete_terminal_job(&state.db, &job_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
    {
        Ok(())
    } else {
        Err(ServerFnError::new("任务还在排队/运行，先取消再删除"))
    }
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
        attempts: row.attempts,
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

    // Deletion claim BEFORE uninstalling (REV-06): the uninstall
    // round-trip used to leave a window where a refresh job could
    // be admitted and reinstall under the deletion.
    let claim = db::claim_deletion_exclusive(&db::app_claim_keys(&app_id))
        .ok_or_else(|| ServerFnError::new("这个应用正在删除中，请稍后再试"))?;
    // P2-2: snapshot above predates the claim; re-read under it
    // and refuse if the app was re-pointed (device/bundle/account
    // changed) — uninstalling the stale bundle from the stale
    // device would delete the wrong thing.
    let app = db::get_app(&state.db, &app_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到应用"))?;
    // P3-3: portal lock only for the active-job check; holding it
    // across the device uninstall round-trip blocked all signing
    // for its duration. The deletion claim fences new admissions.
    {
        let _portal_guard = crate::server::auth::try_acquire_portal_lock()
            .ok_or_else(|| ServerFnError::new("正在签名/刷新，等任务结束再删除"))?;
        if db::active_job_for_app(&state.db, &app_id).await.is_some() {
            return Err(ServerFnError::new(
                "这个应用正在签名/刷新，等任务结束再删除",
            ));
        }
    }
    // Skip the device round-trip when the install never finished. There's
    // nothing on the device to remove, so just drop the DB row.
    if app.installed_at.is_some() {
        let device = db::get_device(&state.db, &app.device_id)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?
            .ok_or_else(|| ServerFnError::new("未找到设备"))?;

        let pairing_bytes = state
            .crypto
            .decrypt_with_context(
                &crate::server::crypto::ctx_device_pairing(&device.udid),
                &device.pairing_blob,
            )
            .map_err(|_| ServerFnError::new("配对文件解密失败"))?;

        sideload::uninstall_app(
            &device.ip,
            device.mdns_ip.as_deref(),
            sideload::pairing_port(device.port),
            &pairing_bytes,
            &app.bundle_id,
            &device.udid,
        )
        .await
        .map_err(|e| ServerFnError::new(format!("卸载失败：{e}")))?;
    }

    let ipa_path = app.ipa_path.clone();
    db::delete_app(&state.db, &app_id, std::slice::from_ref(&claim))
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    if let Some(path) = ipa_path {
        remove_unshared_ipa_file(&state, &path).await;
    }
    Ok(())
}

/// Return the decrypted pairing plist as base64 so the client can download it.
#[server]
pub async fn export_pairing(device_id: String) -> Result<String, ServerFnError> {
    use base64::prelude::*;
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    // Pairing export is strict-admin only: the management channel
    // alone (which can call server functions) is not enough.
    let headers = leptos_axum::extract::<axum::http::HeaderMap>()
        .await
        .map_err(|_| ServerFnError::new("无法读取请求头"))?;
    if !crate::server::admin::admin_logged_in(&headers).await {
        return Err(ServerFnError::new(
            "导出配对文件需要先用管理员密码登录",
        ));
    }
    let device = db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    let bytes = state
        .crypto
        .decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(&device.udid),
            &device.pairing_blob,
        )
        .map_err(|_| ServerFnError::new("配对文件解密失败"))?;

    tracing::info!(
        "Pairing exported for device {} (strict admin)",
        crate::server::auth::mask_tail(&device.udid)
    );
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

    let device = db::get_device(&state.db, &device_id)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?
        .ok_or_else(|| ServerFnError::new("未找到设备"))?;

    if pairing_blob_b64.len() > 2 * 1024 * 1024 {
        return Err(ServerFnError::new("配对文件过大"));
    }
    let bytes = BASE64_STANDARD
        .decode(&pairing_blob_b64)
        .map_err(|e| ServerFnError::new(format!("base64 无效：{e}")))?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(ServerFnError::new("配对文件为空或过大"));
    }

    // Same structural bar as the onboard upload path (incl. the
    // dual-protocol rejection), plus the embedded-UDID cross-check
    // when the file carries a UDID key.
    sideload::validate_pairing_bytes(&bytes).map_err(|e| ServerFnError::new(e.to_string()))?;
    sideload::check_embedded_udid_matches(&bytes, &device.udid)
        .map_err(|_| ServerFnError::new("配对文件属于另一台设备，已拒绝导入"))?;

    // Ownership: the pairing must actually talk to this device and
    // report the same UDID; otherwise refuse (wrong-device file or
    // unreachable device both fail closed).
    // Manual IP first, mDNS address as fallback (onboard-created
    // devices may have no manual IP at all).
    let fetched = match sideload::fetch_device_identity(&device.ip, sideload::pairing_port(device.port), &bytes).await {
        Ok(v) => Ok(v),
        Err(manual_err) => match device.mdns_ip.as_deref().filter(|ip| *ip != device.ip) {
            Some(ip) => sideload::fetch_device_identity(ip, sideload::pairing_port(device.port), &bytes).await.map_err(|e| {
                format!("{manual_err}（mDNS 地址也失败：{e}）")
            }),
            None => Err(manual_err.to_string()),
        },
    };
    let (fetched_udid, _name) = fetched
        .map_err(|e| ServerFnError::new(format!("无法用新配对文件连接设备验证归属：{e}")))?;
    if !sideload::udids_match(&fetched_udid, &device.udid) {
        return Err(ServerFnError::new(
            "配对文件属于另一台设备，已拒绝导入",
        ));
    }

    let encrypted = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_device_pairing(&device.udid),
        &bytes,
    );
    let enc_pairing = state.crypto.encrypt_with_context(
        &crate::server::crypto::ctx_pairing(&device.udid, "rppairing"),
        &bytes,
    );
    // All three writes in one immediate transaction, re-checking
    // inside it that the device row still is the device ownership
    // was verified against (the live check above is slow; the row
    // may have been deleted/replaced meanwhile). Any failure rolls
    // back instead of leaving devices/device_pairings disagreeing,
    // and no write error is swallowed.
    let mut tx = state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    let current_udid: Option<String> =
        sqlx::query_scalar("SELECT udid FROM devices WHERE id = ?")
            .bind(&device_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ServerFnError::new(e.to_string()))?;
    match current_udid {
        Some(udid) if sideload::udids_match(&udid, &device.udid) => {}
        _ => {
            let _ = tx.rollback().await;
            return Err(ServerFnError::new(
                "设备记录已变更，请刷新页面后重新导入",
            ));
        }
    }
    let write_result: Result<(), sqlx::Error> = async {
        sqlx::query("UPDATE devices SET pairing_blob = ? WHERE id = ?")
            .bind(&encrypted)
            .bind(&device_id)
            .execute(&mut *tx)
            .await?;
        // Manual admin re-import verifies ownership live above, so
        // the stored pairing is trusted/verified (SB-X-01: this
        // path is retained alongside Helper recovery).
        sqlx::query(
            "INSERT INTO device_pairings (udid, pairing_type, pairing_blob, updated_at, verified, session_id) \
             VALUES (?, 'rppairing', ?, ?, 1, NULL) \
             ON CONFLICT(udid, pairing_type) DO UPDATE SET \
             pairing_blob = excluded.pairing_blob, updated_at = excluded.updated_at, \
             verified = 1, session_id = NULL",
        )
        .bind(&device.udid)
        .bind(&enc_pairing)
        .bind(crate::server::auth::now())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO pairing_audit_events \
             (id, created_at, event, udid, pairing_type, actor_kind, actor_id, session_id, detail) \
             VALUES (?, ?, 'pairing_admin_reimport', ?, 'rppairing', 'portal_admin', NULL, NULL, \
                     'manual re-import with live ownership verification')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(crate::server::auth::now())
        .bind(&device.udid)
        .execute(&mut *tx)
        .await?;
        // mDNS address kept: replacing the pairing does not
        // invalidate the device address; clearing it broke
        // scheduled refresh until rediscovery.
        Ok(())
    }
    .await;
    if let Err(e) = write_result {
        let _ = tx.rollback().await;
        return Err(ServerFnError::new(e.to_string()));
    }
    tx.commit()
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;
    Ok(())
}

/// Update the static IP stored for a device.
#[server]
pub async fn change_device_ip(device_id: String, ip: String) -> Result<(), ServerFnError> {
    use crate::server::{db, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let ip = crate::server::auth::validate_device_ip(&ip)
        .map_err(ServerFnError::new)?
        .to_string();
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

    let teams = crate::server::auth::with_portal_timeout("获取开发者团队", crate::server::auth::PORTAL_EXTERNAL_TIMEOUT, dev_session.list_teams())
        .await
        .map_err(ServerFnError::new)?;

    let team = crate::server::sideload::pick_team_checked(teams, row.team_id.as_deref())
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let certs = crate::server::auth::with_portal_timeout("列出证书", crate::server::auth::PORTAL_EXTERNAL_TIMEOUT, dev_session.list_ios_certs(&team))
        .await
        .map_err(ServerFnError::new)?;

    let total = certs.len();
    let mut revoked = 0usize;
    let mut failures: Vec<String> = Vec::new();
    // N1: quarantine the local cert private key (both email-case
    // spellings isideload may have stored it under) and persist
    // the marker BEFORE any remote revocation. If the marker
    // cannot be persisted, abort with nothing revoked: deleting
    // the key row after the fact with the SQL error swallowed
    // used to leave a revoked key servable on the next retrieve.
    let quarantines = {
        use sha2::Digest;
        let prefix = crate::server::sideload::account_storage_prefix(&row.apple_id);
        let mut keys: Vec<String> = Vec::new();
        for email in [row.apple_id.clone(), row.apple_id.to_lowercase()] {
            let hash = hex::encode(sha2::Sha256::digest(email.as_bytes()));
            let key = format!("{prefix}/{hash}/key");
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let mut prepared = Vec::new();
        for key in &keys {
            match crate::server::db::storage::prepare_revoked_key_quarantine(
                &state.db,
                &state.crypto,
                key,
            )
            .await
            {
                Ok(quarantine) => prepared.push(quarantine),
                Err(e) => {
                    // Nothing revoked remotely yet: roll back
                    // the quarantines already prepared so the
                    // still-valid key keeps working.
                    let mut rollback_notes = Vec::new();
                    for quarantine in &prepared {
                        if let Err(rollback_err) =
                            crate::server::db::storage::rollback_revoked_key_quarantine(
                                &state.db,
                                quarantine,
                            )
                            .await
                        {
                            rollback_notes.push(rollback_err);
                        }
                    }
                    crate::server::api::clear_portal_caches(&state);
                    return Err(ServerFnError::new(format!(
                        "吊销已中止（尚未吊销任何证书）：{e}{}",
                        if rollback_notes.is_empty() {
                            String::new()
                        } else {
                            format!("；隔离回滚失败：{}", rollback_notes.join("；"))
                        }
                    )));
                }
            }
        }
        prepared
    };
    let quarantine_pre_existing = quarantines.iter().any(|q| q.pre_existing());
    // A revocation whose outcome is unknown (timeout) or a run
    // stopped before processing every cert: the key may already
    // belong to a revoked cert, so its quarantine must stay.
    let mut revoke_unknown = false;

    // SB-SRV-03: each revocation is deadline-bounded, and the
    // whole loop has a total cap. A deadline expiry stops the
    // loop: that certificate may already be revoked remotely, so
    // it is reported as unknown-state (never auto-retried) and
    // the remaining certificates are left for a fresh, informed
    // run after re-listing.
    let revoke_deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(10 * 60);
    let mut certs = certs.into_iter().peekable();
    while let Some(cert) = certs.next() {
        if tokio::time::Instant::now() >= revoke_deadline {
            revoke_unknown = true;
            failures.push(format!(
                "吊销总时长超过 10 分钟，已停止；还有 {} 张未处理，请刷新证书列表核对后再操作",
                certs.count() + 1
            ));
            break;
        }
        match cert.serial_number {
            Some(serial) => {
                match crate::server::auth::with_portal_timeout(
                    "吊销证书",
                    crate::server::auth::PORTAL_EXTERNAL_TIMEOUT,
                    dev_session.revoke_development_cert(&team, &serial, None),
                )
                .await
                {
                    Ok(()) => revoked += 1,
                    Err(e) => {
                        let masked = crate::server::auth::mask_tail(&serial);
                        tracing::warn!("吊销证书 {masked} 失败：{e}");
                        let timed_out =
                            crate::server::auth::is_portal_external_timeout(&e);
                        failures.push(format!("证书 {masked}: {e}"));
                        if timed_out {
                            revoke_unknown = true;
                            let remaining = certs.count();
                            if remaining > 0 {
                                failures.push(format!(
                                    "已停止继续吊销：还有 {remaining} 张未处理，请刷新证书列表核对远端状态后再操作"
                                ));
                            }
                            break;
                        }
                    }
                }
            }
            None => failures.push("一张证书没有序列号，无法吊销".to_string()),
        }
    }

    // N1 quarantine resolution. Local cert private key is dead
    // weight once a revocation actually landed — delete it and
    // report any delete failure (the quarantine keeps it
    // unservable meanwhile). If every revoke definitively failed
    // the key may still be the only working identity: roll the
    // quarantine back. Unknown outcome / interrupted earlier
    // run (pre-existing marker): keep the quarantine, never
    // resurrect possibly-revoked material. A pre-existing marker
    // with no certs left means an earlier run already revoked
    // them: finish deleting the key.
    let delete_key = revoked > 0 || (total == 0 && quarantine_pre_existing);
    if delete_key {
        for quarantine in &quarantines {
            if let Err(e) = crate::server::db::storage::delete_quarantined_revoked_key(
                &state.db,
                &state.crypto,
                quarantine,
            )
            .await
            {
                tracing::warn!("删除已吊销证书私钥失败：{e}");
                failures.push(format!("本地私钥清理失败：{e}"));
            }
        }
    } else if revoke_unknown || quarantine_pre_existing {
        failures.push(
            "本地私钥保持隔离状态（吊销结果未确认或上次吊销被中断），不会被供出；请刷新证书列表核对后重新执行吊销"
                .to_string(),
        );
    } else {
        for quarantine in &quarantines {
            if let Err(e) = crate::server::db::storage::rollback_revoked_key_quarantine(
                &state.db,
                quarantine,
            )
            .await
            {
                tracing::warn!("回滚私钥隔离失败：{e}");
                failures.push(format!("本地私钥隔离回滚失败：{e}"));
            }
        }
    }
    crate::server::api::clear_portal_caches(&state);
    tracing::info!(
        "已吊销 {} 的 {revoked}/{total} 张 iOS 开发证书",
        crate::server::auth::mask_email(&row.apple_id)
    );
    if !failures.is_empty() {
        return Err(ServerFnError::new(format!(
            "吊销了 {revoked}/{total} 张，失败 {} 项：{}",
            failures.len(),
            failures.join("；")
        )));
    }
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

    let reachable_ms = sideload::tcp_ping(&device.ip, device.mdns_ip.as_deref(), sideload::pairing_port(device.port))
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

    let url = crate::server::auth::validate_anisette_url_resolved(&url)
        .await
        .map_err(ServerFnError::new)?;

    sqlx::query!(
        "INSERT INTO sideload_storage (key, value) VALUES ('_server/anisette_url', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        url
    )
    .execute(&state.db)
    .await
    .map_err(|e| ServerFnError::new(e.to_string()))?;

    *state.anisette_url.write().await = url;
    // Provider identity changed: cached portal data and validated
    // Xcode tokens were minted under the old anisette source.
    crate::server::api::clear_portal_caches(&state);
    crate::server::sideload::clear_validated_xcode_tokens();
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct PortalNotices {
    pub messages: Vec<String>,
    pub version_label: String,
}

/// 门户概览页提醒：续签失败 / AppID 用量 / 备份周期 + 版本信息。
#[server]
pub async fn ops_notices() -> Result<PortalNotices, ServerFnError> {
    use crate::server::{ops, state::AppState};
    use leptos::prelude::use_context;

    let state = use_context::<AppState>().ok_or_else(|| ServerFnError::new("无状态"))?;
    let notices = ops::notices(&state, None).await;
    let messages = notices["messages"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let version = ops::version_info();
    let sha = version["gitSha"].as_str().unwrap_or("unknown");
    let sha_short: String = sha.chars().take(7).collect();
    Ok(PortalNotices {
        messages,
        version_label: format!(
            "SignBridge {} ({}) · {}",
            version["version"].as_str().unwrap_or(""),
            sha_short,
            version["upgrade"]["message"].as_str().unwrap_or("")
        ),
    })
}
