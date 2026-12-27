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
        if !(0..=30).contains(&self.scheduler.refresh_window_days) {
            return Err("scheduler.refresh_window_days 须在 0..=30".into());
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
