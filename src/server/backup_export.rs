//! SignBridge 服务端备份导出模块（新建文件，待接入；不碰路由注册）
//!
//! 目的：换 VPS 时一键迁移，登录态 + 配对文件 + 设备映射一起走。
//! 设计：
//! - 导出包 = 加密容器，用户设导出密码，密码派生密钥（argon2），
//!   内容用 AEAD 加密（接入时用服务端已有 crypto，不自研算法）。
//! - 包内：账号登录态（已加密的 spd 原样）、证书、设备表、配对文件（加密原样）、
//!   UDID/TS 映射、管理员密码哈希、令牌表不导出（迁移后重新登录发新令牌）。
//! - 导入：验密码解密 -> 校验版本 -> 写入数据目录 -> 提示重启容器生效；
//!   导入前自动备份当前数据一份，导错可回滚。
//! - 导出文件不含明文秘密；日志不记导出密码和包内容。

#[derive(Debug, Clone)]
pub struct BackupManifest {
    pub version: u32,          // 备份格式版本，导入时校验兼容
    pub created_at_unix: i64,  // 北京时间显示由界面层转换
    pub device_count: usize,
    pub has_login_state: bool,
}

pub const BACKUP_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq)]
pub enum BackupError {
    WrongPassword,
    VersionTooNew { found: u32, supported: u32 },
    Corrupt(String),
    Io(String),
}

impl BackupError {
    pub fn user_message(&self) -> String {
        match self {
            BackupError::WrongPassword => "导出密码不对，请检查后重新输入。".into(),
            BackupError::VersionTooNew { .. } => "这个备份是更新版本导出的，先升级服务器再导入。".into(),
            BackupError::Corrupt(m) => format!("备份文件损坏：{m}。换一份备份重试。"),
            BackupError::Io(m) => format!("读写失败：{m}。检查磁盘空间后重试。"),
        }
    }
}

/// 导出前检查：必须已设导出密码（长度下限），避免无密码裸包
pub fn validate_export_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < 8 {
        return Err("导出密码至少 8 位，备份里有登录态和配对文件，别用弱密码。".into());
    }
    Ok(())
}
