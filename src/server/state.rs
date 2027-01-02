use std::{collections::HashMap, sync::atomic::AtomicBool, sync::Arc};
use tokio::sync::{Mutex, RwLock, mpsc};
use sqlx::SqlitePool;

use crate::server::{config::Config, crypto::Crypto};

/// A login in flight, possibly parked waiting on the user for two-factor auth.
pub struct PendingLogin {
    /// When this login began; lets the status endpoint report the most
    /// recent login when the caller doesn't have a loginKey yet.
    pub started_at: std::time::Instant,
    /// Delivers the user's answer to the login thread blocked in the 2FA callback.
    pub action_sender: std::sync::mpsc::SyncSender<crate::app::TwoFactorAction>,
    /// What Apple is currently asking for. Set by the login thread before it
    /// blocks; taken by whoever answers it.
    pub prompt: std::sync::Mutex<Option<crate::app::TwoFactorPrompt>>,
    /// 实时登录进度（第几次、已换身份脱敏列表），状态接口直接读。
    pub progress: std::sync::Mutex<crate::app::LoginProgress>,
    pub result: Arc<Mutex<Option<Result<LoginData, String>>>>,
    /// Set once the account has been written to the database, so concurrent
    /// pollers can't insert it twice.
    pub finalized: AtomicBool,
    /// Set on abort / superseded by a new login; the login thread
    /// checks it between attempts, in the 2FA callback (abort wins
    /// over a queued answer), and before finalizing.
    pub cancelled: AtomicBool,
    /// Serializes finalization against abort so an abort that lands
    /// first cannot be overwritten by a late account insert.
    pub finalize_lock: Mutex<()>,
    /// 2FA actions submitted (rate limit against Apple spam).
    pub two_factor_actions: std::sync::atomic::AtomicUsize,
    /// Login generation: a superseded login thread must not write
    /// identity/token/account state over its successor.
    pub generation: u64,
    pub apple_id: String,
}

#[derive(Clone)]
pub struct LoginData {
    pub apple_id: String,
    pub session_plist: Vec<u8>,
    pub team_id: Option<String>,
    pub team_name: Option<String>,
}

/// Background job request.
pub struct JobRequest {
    pub job_id: String,
    pub app_id: String,
    pub device_id: String,
    pub account_id: String,
    pub kind: JobKind,
    /// Disk byte reservation (REV-07) held from admission until
    /// the worker finishes the job; dropping the request (queue
    /// full, shutdown) releases it. Portal/scheduler signing must
    /// reserve in the same accounting as /sign or concurrent
    /// admissions overshoot the disk waterline together.
    pub disk_reservation: Option<crate::server::api::DiskReservation>,
}

pub enum JobKind {
    Install { ipa_path: String },
    /// 只签名不网络安装：已签包写到 out_dir/signed.ipa，
    /// 助手下载后 USB 安装（USB-only 设备走这条）。
    SignOnly { ipa_path: String, out_dir: String },
    /// SB 快捷：服务端自己下载 nightly-redo 的 SideBridge-redo.ipa到 temp_dir
    /// （sign-jobs/<job_id> 独立临时文件夹）签名；原包签完即删，
    /// 已签包等助手下载+USB 装完调清理接口连文件夹一起删，
    /// 失败/取消整文件夹删，过期清理兜底。不绕助手下载再上传。
    SignSideBridge { temp_dir: String },
    Refresh,
}

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<Config>,
    pub crypto: Crypto,
    pub job_tx: mpsc::Sender<JobRequest>,
    pub pending_logins: Arc<Mutex<HashMap<String, Arc<PendingLogin>>>>,
    pub anisette_url: Arc<RwLock<String>>,
}

impl AppState {
    pub fn new(
        db: SqlitePool,
        config: Config,
        key: [u8; 32],
        job_tx: mpsc::Sender<JobRequest>,
        anisette_url: String,
    ) -> Self {
        Self {
            db,
            config: Arc::new(config),
            crypto: Crypto::new(key),
            job_tx,
            pending_logins: Arc::new(Mutex::new(HashMap::new())),
            anisette_url: Arc::new(RwLock::new(anisette_url)),
        }
    }
}
