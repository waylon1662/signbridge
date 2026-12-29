use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub scheduler: SchedulerConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub bind: String,
    pub log_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub database_path: String,
    pub ipa_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SchedulerConfig {
    pub interval_hours: u64,
    pub refresh_window_days: i64,
    pub worker_threads: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub secret_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoveryConfig {
    pub mdns_enabled: bool,
    pub mdns_interface: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:3000".into(),
            log_level: "info".into(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            database_path: "jas.db".into(),
            ipa_dir: "ipas".into(),
        }
    }
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            interval_hours: 2,
            refresh_window_days: 3,
            worker_threads: 2,
        }
    }
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            mdns_enabled: true,
            mdns_interface: String::new(),
        }
    }
}

/// Single-instance lock over the data directory (SB-SRV-02).
///
/// SignBridge is a single-instance deployment: portal queue,
/// rate limits, pending logins, sign jobs and startup recovery
/// (orphaned-job failure, pending backup import, admin-password
/// generation) all assume this process is the only one using the
/// data directory. A second process pointed at the same directory
/// must therefore be refused *before* any of those startup side
/// effects run — previously it executed all of them and only then
/// failed to bind the listen port (or, with a different port,
/// ran concurrently and corrupted shared state).
///
/// The lock is an OS advisory file lock (`std::fs::File::try_lock`,
/// stable since Rust 1.89; flock on Unix, LockFileEx on Windows —
/// no new dependency), held by keeping the returned `File` alive
/// for the whole process lifetime. It is deliberately not a
/// PID/existence lock file: the kernel releases it when the
/// holder exits or crashes, so a crash never leaves a stale lock
/// blocking the next start, and the lock file itself may remain
/// on disk harmlessly (it must not be deleted while running —
/// unlinking would let a second process lock a fresh inode).
///
/// The lock file lives next to the database (`database_path`'s
/// directory, the same data-directory definition as the admin
/// password file and backup staging), canonicalized so path
/// aliases lock the same inode; `storage.ipa_dir` is locked too,
/// so a shared IPA directory excludes a second instance even
/// with a different database directory.
/// Advisory locking is unreliable on some network filesystems:
/// keep the data directory on a local disk.
pub struct InstanceLock {
    _files: Vec<std::fs::File>,
}

fn lock_one_dir(dir: &std::path::Path) -> Result<std::fs::File, String> {
    use std::io::Write;
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("无法创建数据目录 {dir:?}：{e}"))?;
    // Canonicalize so symlink / `.` / `..` / relative-vs-absolute
    // aliases of one directory all lock the same inode.
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("无法解析数据目录 {dir:?}：{e}"))?;
    let lock_path = dir.join("signbridge.lock");
    // A symlinked lock file would lock a different inode than the
    // real one in this directory, silently defeating exclusion.
    if lock_path
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "单实例锁文件 {lock_path:?} 是符号链接，拒绝启动：请删除该链接后重启"
        ));
    }
    // P3-1: a hard-linked lock file shares its inode with a file
    // elsewhere; locking it does not exclude an instance using
    // the other name's directory. Refuse multi-link lock files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = lock_path.metadata() {
            if meta.nlink() > 1 {
                return Err(format!(
                    "单实例锁文件 {lock_path:?} 有 {} 个硬链接，拒绝启动：请删除多余链接后重启",
                    meta.nlink()
                ));
            }
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("无法打开单实例锁文件 {lock_path:?}：{e}"))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(format!(
                "已有 SignBridge 实例在使用数据目录 {dir:?}（锁文件 {lock_path:?}），\
                 本进程拒绝启动：SignBridge 只支持单实例，不要双开同一数据目录；\
                 升级请先停旧容器再起新容器（recreate），不要新旧并行"
            ));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(format!(
                "无法锁定数据目录 {dir:?}（{lock_path:?}）：{e}；\
                 数据目录须放在本地磁盘，网络文件系统上的文件锁不可靠"
            ));
        }
    }
    // Best-effort holder identification for operators; the lock,
    // not this content, is the exclusion mechanism.
    let _ = file.set_len(0);
    let _ = writeln!(file, "pid={}", std::process::id());
    Ok(file)
}

pub fn acquire_instance_lock(cfg: &Config) -> Result<InstanceLock, String> {
    let db_path = PathBuf::from(&cfg.storage.database_path);
    // If the DB file itself is a symlink into another directory,
    // the lock belongs next to the real file: two configs naming
    // the same DB through different parent directories must still
    // exclude each other.
    // P3-1 dangling symlink: canonicalize fails, but the lock
    // still belongs next to the link target (which will be
    // created there), not next to the link.
    let db_real = db_path.canonicalize().ok().or_else(|| {
        let target = std::fs::read_link(&db_path).ok()?;
        let joined = if target.is_absolute() {
            target
        } else {
            db_path.parent()?.join(target)
        };
        Some(joined)
    });
    let db_dir = db_real
        .and_then(|real| real.parent().map(|d| d.to_path_buf()))
        .or_else(|| {
            db_path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| d.to_path_buf())
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let mut dirs = vec![db_dir];
    // Also lock the IPA directory: two instances with different
    // databases but one shared ipa_dir would corrupt sign jobs /
    // cache / stored packages exactly like a shared data dir.
    let ipa_dir = PathBuf::from(&cfg.storage.ipa_dir);
    let ipa_canon = {
        let _ = std::fs::create_dir_all(&ipa_dir);
        ipa_dir.canonicalize().unwrap_or(ipa_dir)
    };
    let db_canon = dirs[0].canonicalize().unwrap_or_else(|_| dirs[0].clone());
    if ipa_canon != db_canon {
        dirs.push(ipa_canon);
    }
    let mut files = Vec::new();
    for dir in &dirs {
        files.push(lock_one_dir(dir)?);
    }
    Ok(InstanceLock { _files: files })
}

impl Config {
    /// Load and validate. Any parse or validation failure is fatal:
    /// silently falling back to defaults once meant a typo'd config
    /// ran with a zero secret key and default paths.
    pub fn load() -> Result<Self, String> {
        let path = std::env::var("JAS_CONFIG").unwrap_or_else(|_| "jas.toml".into());
        let path = PathBuf::from(&path);

        let cfg = if !path.exists() {
            // eprintln, not tracing: logging is not initialized
            // yet when config loads, a tracing warning would vanish.
            eprintln!("Config file not found at {path:?}, using defaults");
            Self::default()
        } else {
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("读取配置文件 {path:?} 失败：{e}"))?;
            toml::from_str(&content)
                .map_err(|e| format!("解析配置文件 {path:?} 失败：{e}"))?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.server
            .bind
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("server.bind {:?} 不是合法监听地址：{e}", self.server.bind))?;
        if tracing_subscriber::EnvFilter::try_new(&self.server.log_level).is_err() {
            return Err(format!("server.log_level {:?} 不合法", self.server.log_level));
        }
        if self.storage.database_path.trim().is_empty() {
            return Err("storage.database_path 不能为空".into());
        }
        if self.storage.ipa_dir.trim().is_empty() {
            return Err("storage.ipa_dir 不能为空".into());
        }
        if !(1..=720).contains(&self.scheduler.interval_hours) {
            return Err("scheduler.interval_hours 须在 1..=720".into());
        }
        // SB-SRV-19: free certificates live ~7 days; a window
        // >= 7 makes every scheduler round refresh everything.
        if !(0..=6).contains(&self.scheduler.refresh_window_days) {
            return Err(
                "scheduler.refresh_window_days 须在 0..=6（证书寿命约 7 天，窗口过大将每轮全量刷新）"
                    .into(),
            );
        }
        if !(1..=32).contains(&self.scheduler.worker_threads) {
            return Err("scheduler.worker_threads 须在 1..=32".into());
        }
        Ok(())
    }

    /// The 32-byte server secret. Missing, malformed, short, or
    /// all-zero keys are fatal (no insecure default): every stored
    /// pairing/session/token derivation depends on it.
    pub fn secret_key_bytes(&self) -> Result<[u8; 32], String> {
        let key_str = match std::env::var("JAS_SECRET_KEY") {
            Ok(env_key) if !env_key.trim().is_empty() => env_key,
            _ => self.security.secret_key.clone(),
        };
        let key_str = key_str.trim();
        if key_str.is_empty() {
            return Err(
                "未设置 JAS_SECRET_KEY（或 jas.toml 的 security.secret_key）：                 请用 `openssl rand -hex 32` 生成后填入 .env 再启动"
                    .into(),
            );
        }
        let bytes = hex::decode(key_str)
            .map_err(|e| format!("JAS_SECRET_KEY 不是合法 hex：{e}"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "JAS_SECRET_KEY 须是 32 字节（64 位 hex，`openssl rand -hex 32`），现在是 {} 字节",
                bytes.len()
            ));
        }
        if bytes.iter().all(|b| *b == 0) {
            return Err("JAS_SECRET_KEY 不能是全零".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<Config>("bogus = 1").is_err());
        assert!(toml::from_str::<Config>("[server]\nbogus = 1").is_err());
        // Partial sections fall back to struct defaults.
        let cfg: Config = toml::from_str("[server]\nbind = \"127.0.0.1:4000\"").unwrap();
        assert_eq!(cfg.server.bind, "127.0.0.1:4000");
        assert_eq!(cfg.server.log_level, "info");
    }

    #[test]
    fn instance_lock_is_exclusive_and_released_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "signbridge-lock-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::default();
        cfg.storage.database_path = dir.join("jas.db").to_string_lossy().to_string();
        cfg.storage.ipa_dir = dir.join("ipas").to_string_lossy().to_string();
        let first = acquire_instance_lock(&cfg).expect("first lock");
        // A second holder for the same data directory is refused
        // even inside one process (separate open file description).
        assert!(acquire_instance_lock(&cfg).is_err());
        drop(first);
        // Released with the handle: a later start is not blocked
        // by the leftover lock file.
        let _second = acquire_instance_lock(&cfg).expect("lock after drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn instance_lock_path_aliases_still_exclude() {
        let base = std::env::temp_dir().join(format!(
            "signbridge-lock-alias-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("jas.db"), b"db").unwrap();
        let mut cfg = Config::default();
        cfg.storage.database_path = real.join("jas.db").to_string_lossy().to_string();
        cfg.storage.ipa_dir = real.join("ipas").to_string_lossy().to_string();
        let first = acquire_instance_lock(&cfg).expect("first lock");

        // Symlinked directory alias of the same data dir.
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut alias = Config::default();
        alias.storage.database_path = link.join("jas.db").to_string_lossy().to_string();
        alias.storage.ipa_dir = link.join("ipas").to_string_lossy().to_string();
        assert!(acquire_instance_lock(&alias).is_err());

        // DB file symlinked from a different parent directory.
        let other = base.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(real.join("jas.db"), other.join("jas.db")).unwrap();
        let mut db_alias = Config::default();
        db_alias.storage.database_path =
            other.join("jas.db").to_string_lossy().to_string();
        db_alias.storage.ipa_dir = other.join("ipas").to_string_lossy().to_string();
        assert!(acquire_instance_lock(&db_alias).is_err());

        // Different DB directory but shared ipa_dir.
        let third = base.join("third");
        std::fs::create_dir_all(&third).unwrap();
        let mut shared_ipa = Config::default();
        shared_ipa.storage.database_path =
            third.join("jas.db").to_string_lossy().to_string();
        shared_ipa.storage.ipa_dir = real.join("ipas").to_string_lossy().to_string();
        assert!(acquire_instance_lock(&shared_ipa).is_err());

        drop(first);
        // After release the alias can lock; a symlinked lock file
        // is refused outright.
        let _second = acquire_instance_lock(&alias).expect("alias lock after drop");
        drop(_second);
        std::fs::remove_file(real.join("signbridge.lock")).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere.lock"), real.join("signbridge.lock"))
            .unwrap();
        assert!(acquire_instance_lock(&cfg).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn secret_key_rejects_zero_and_short() {
        let mut cfg = Config::default();
        cfg.security.secret_key = "00".repeat(32);
        // Env may override in CI; only assert when env is unset/empty.
        if std::env::var("JAS_SECRET_KEY").map(|v| v.trim().is_empty()).unwrap_or(true) {
            assert!(cfg.secret_key_bytes().is_err());
            cfg.security.secret_key = "abcd".into();
            assert!(cfg.secret_key_bytes().is_err());
            cfg.security.secret_key = "11".repeat(32);
            assert!(cfg.secret_key_bytes().is_ok());
        }
    }
}
