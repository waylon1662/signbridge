use sqlx::SqlitePool;
use std::path::{Path, PathBuf};
use tracing::info;

use idevice::{
    afc::opcode::AfcFopenMode,
    afc::AfcClient,
    installation_proxy::InstallationProxyClient,
    misagent::MisagentClient,
    remote_pairing::{
        connect_tls_psk_tunnel_native, RemotePairingClient, RpPairingFile, RpPairingSocket,
    },
    rsd::RsdHandshake,
    services::lockdown::LockdownClient,
    tcp, RsdService,
};
use isideload::{
    anisette::{remote_v3::RemoteV3AnisetteProvider, AnisetteDataGenerator},
    auth::{
        apple_account::{AppToken, AppleAccount},
        grandslam::GrandSlam,
    },
    dev::{
        app_ids::AppIdsApi, developer_session::DeveloperSession, devices::DevicesApi,
        teams::TeamsApi,
    },
    sideload::{
        builder::MaxCertsBehavior, sideloader::Sideloader, SideloaderBuilder, TeamSelection,
    },
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        storage::SideloadingStorage,
    },
};
use std::io::Write;

use crate::server::{
    auth::{acquire_portal_lock, mask_tail},
    crypto::Crypto,
    db::storage::DbStorage,
};

async fn open_cdtunnel(
    device_ip: &str,
    pairing_bytes: &[u8],
) -> anyhow::Result<(tcp::handle::AdapterHandle, RsdHandshake)> {
    let mut rpf = RpPairingFile::from_bytes(pairing_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid pairing file: {e:?}"))?;

    crate::server::auth::validate_device_ip(device_ip)
        .map_err(|e| anyhow::anyhow!(e))?;
    info!("Connecting to RPPairing at {}:49152", mask_tail(device_ip));
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect((device_ip, 49152u16)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP connect to {}:49152 timed out", mask_tail(device_ip)))?
    .map_err(|e| anyhow::anyhow!("TCP connect to {}:49152 failed: {e}", mask_tail(device_ip)))?;

    let socket = RpPairingSocket::new(stream);
    let mut rpc = RemotePairingClient::new(socket, "jas");

    rpc.attempt_pair_verify()
        .await
        .map_err(|e| anyhow::anyhow!("RPPairing handshake failed: {e:?}"))?;
    rpc.validate_pairing(&mut rpf).await.map_err(|e| {
        anyhow::anyhow!("RPPairing verification failed (wrong pairing file?): {e:?}")
    })?;

    let tunnel_port = rpc
        .create_tcp_listener()
        .await
        .map_err(|e| anyhow::anyhow!("create_tcp_listener failed: {e:?}"))?;
    info!("CDTunnel listener on {}:{tunnel_port}", mask_tail(device_ip));

    let tunnel_stream = tokio::net::TcpStream::connect((device_ip, tunnel_port))
        .await
        .map_err(|e| anyhow::anyhow!("CDTunnel TCP connect to port {tunnel_port} failed: {e}"))?;

    let tunnel = connect_tls_psk_tunnel_native(tunnel_stream, rpc.encryption_key())
        .await
        .map_err(|e| anyhow::anyhow!("TLS-PSK tunnel failed: {e:?}"))?;

    let client_ip: std::net::IpAddr = tunnel
        .info
        .client_address
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid tunnel client IP: {e}"))?;
    let server_ip: std::net::IpAddr = tunnel
        .info
        .server_address
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid tunnel server IP: {e}"))?;
    let mtu = tunnel.info.mtu;
    let rsd_port = tunnel.info.server_rsd_port;
    info!("CDTunnel up: client={} server={} rsd={rsd_port} mtu={mtu}", mask_tail(&client_ip.to_string()), mask_tail(&server_ip.to_string()));

    let raw = tunnel.into_inner();
    let mut adapter = tcp::adapter::Adapter::new(Box::new(raw), client_ip, server_ip);
    adapter.set_mss((mtu as usize).saturating_sub(60));
    let mut handle: tcp::handle::AdapterHandle = adapter.to_async_handle();

    let rsd_stream = handle
        .connect(rsd_port)
        .await
        .map_err(|e| anyhow::anyhow!("RSD connect failed: {e:?}"))?;
    let handshake = RsdHandshake::new(rsd_stream)
        .await
        .map_err(|e| anyhow::anyhow!("RSD handshake failed: {e:?}"))?;

    Ok((handle, handshake))
}

async fn open_cdtunnel_preferring_mdns(
    manual_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
) -> anyhow::Result<(tcp::handle::AdapterHandle, RsdHandshake)> {
    if let Some(ip) = mdns_ip {
        if ip != manual_ip {
            match open_cdtunnel(ip, pairing_bytes).await {
                Ok(out) => return Ok(out),
                Err(_e) => {
                    info!("mDNS IP {} failed; falling back to manual IP {}", mask_tail(ip), mask_tail(manual_ip));
                }
            }
        }
    }
    open_cdtunnel(manual_ip, pairing_bytes).await
}

pub async fn list_installed_bundle_ids(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
) -> anyhow::Result<std::collections::HashSet<String>> {
    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_bytes).await?;

    let mut instproxy = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake)
        .await
        .map_err(|e| anyhow::anyhow!("InstallationProxy connect failed: {e:?}"))?;

    let entries = instproxy
        .browse(None)
        .await
        .map_err(|e| anyhow::anyhow!("browse failed: {e:?}"))?;

    let mut ids = std::collections::HashSet::new();
    for entry in entries {
        if let plist::Value::Dictionary(dict) = entry {
            if let Some(plist::Value::String(bid)) = dict.get("CFBundleIdentifier") {
                ids.insert(bid.clone());
            }
        }
    }

    info!("Device {} reports {} installed apps", mask_tail(device_ip), ids.len());
    Ok(ids)
}

pub async fn uninstall_app(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
    bundle_id: &str,
) -> anyhow::Result<()> {
    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_bytes).await?;

    let mut instproxy = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake)
        .await
        .map_err(|e| anyhow::anyhow!("InstallationProxy connect failed: {e:?}"))?;

    info!("Uninstalling {bundle_id} from {}", mask_tail(device_ip));
    instproxy
        .uninstall(bundle_id, None)
        .await
        .map_err(|e| anyhow::anyhow!("instproxy uninstall failed: {e:?}"))?;

    info!("Uninstall complete: {bundle_id}");
    Ok(())
}

/// Connect to a device, verify the pairing file, and return its UDID and name via lockdown
pub async fn fetch_device_identity(
    device_ip: &str,
    pairing_bytes: &[u8],
) -> anyhow::Result<(String, String)> {
    let (mut handle, mut handshake) = open_cdtunnel(device_ip, pairing_bytes).await?;

    let mut lockdown = handshake
        .connect::<LockdownClient>(&mut handle)
        .await
        .map_err(|e| anyhow::anyhow!("Lockdown connect via RSD failed: {e:?}"))?;

    let udid = lockdown
        .get_value(Some("UniqueDeviceID"), None::<&str>)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to read UDID from lockdown: {e:?}"))?
        .as_string()
        .ok_or_else(|| anyhow::anyhow!("UniqueDeviceID is not a string"))?
        .to_string();

    let name = lockdown
        .get_value(Some("DeviceName"), None::<&str>)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to read DeviceName from lockdown: {e:?}"))?
        .as_string()
        .ok_or_else(|| anyhow::anyhow!("DeviceName is not a string"))?
        .to_string();

    Ok((udid, name))
}

/// TCP-level reachability check on port 49152 against a single address.
/// Returns round-trip ms.
async fn tcp_ping_one(ip: &str) -> anyhow::Result<u64> {
    crate::server::auth::validate_device_ip(ip).map_err(|e| anyhow::anyhow!(e))?;
    let start = std::time::Instant::now();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect((ip, 49152u16)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP connect to {}:49152 timed out", mask_tail(ip)))?
    .map_err(|e| anyhow::anyhow!("TCP connect to {}:49152 failed: {e}", mask_tail(ip)))?;
    Ok(start.elapsed().as_millis() as u64)
}

/// TCP-level reachability check on port 49152, preferring the mDNS-discovered
/// LAN IP and falling back to the manually configured IP when that fails. This
/// mirrors `open_cdtunnel_preferring_mdns` so a stale mDNS address never blocks
/// an operation that would have succeeded over the manual IP.
pub async fn tcp_ping(device_ip: &str, mdns_ip: Option<&str>) -> anyhow::Result<u64> {
    if let Some(ip) = mdns_ip.filter(|&m| m != device_ip) {
        match tcp_ping_one(ip).await {
            Ok(ms) => return Ok(ms),
            Err(e) => {
                info!("mDNS IP {} unreachable; falling back to manual IP {}", mask_tail(ip), mask_tail(device_ip));
                return tcp_ping_one(device_ip).await.map_err(|manual_err| {
                    anyhow::anyhow!("{manual_err} (mDNS IP also unreachable: {e})")
                });
            }
        }
    }
    tcp_ping_one(device_ip).await
}

/// Parse an RPPairing plist to confirm it is structurally valid.
pub fn validate_pairing_bytes(bytes: &[u8]) -> anyhow::Result<()> {
    RpPairingFile::from_bytes(bytes)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("Invalid pairing file: {e:?}"))
}

/// Parse a lockdown pairing plist (direct mode) and require the keys a
/// real pair record carries, so junk uploads are rejected up front.
pub fn validate_lockdown_pairing_bytes(bytes: &[u8]) -> anyhow::Result<()> {
    let dict: plist::Dictionary = plist::from_bytes(bytes)
        .map_err(|e| anyhow::anyhow!("Invalid lockdown pairing file: {e}"))?;
    let has = |k: &str| dict.contains_key(k);
    let identity = has("HostID") || has("SystemBUID");
    let credential = has("DeviceCertificate")
        || has("HostCertificate")
        || has("RootCertificate")
        || has("HostPrivateKey");
    if identity && credential {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "Invalid lockdown pairing file: missing HostID/SystemBUID or certificate keys"
        ))
    }
}

/// Storage prefix used to scope anisette state (and other sideload storage)
/// to a single Apple ID. Stable across runs so the persisted anisette identity
/// matches the one the cached SPD/GsIdmsToken was minted against.
/// Unified team selection everywhere (API, wizard, scheduler,
/// portal): the account's stored team when it still exists, else
/// the first team. Never a bare `teams.next()` at call sites.
pub fn pick_team(
    teams: Vec<isideload::dev::teams::DeveloperTeam>,
    preferred_id: Option<&str>,
) -> Option<isideload::dev::teams::DeveloperTeam> {
    if let Some(id) = preferred_id {
        if let Some(team) = teams.iter().find(|t| t.team_id == id) {
            return Some(team.clone());
        }
    }
    teams.into_iter().next()
}

pub fn account_storage_prefix(apple_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(apple_id.as_bytes());
    hex::encode(h.finalize())
}

/// 登录身份 = client_info + user_agent。-29004 时每重试一次换一套，
/// 并同时重置 anisette 状态（新身份重新 provision）。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LoginIdentity {
    pub client_info: String,
    pub user_agent: String,
}

const LOGIN_IDENTITIES: &[(&str, &str, &str, &str)] = &[
    // (型号, macOS版本;构建号, CFNetwork, Darwin)
    ("MacBookPro17,1", "27.2.1;26B131", "3896.200.61", "27.2.0"),
    ("MacBookPro18,3", "27.2.1;26B131", "3896.200.62", "27.2.0"),
    ("MacBookPro18,4", "27.2.0;26B100", "3896.200.41", "27.2.0"),
    ("MacBookAir10,1", "27.1.1;26A343", "3896.100.51", "27.1.0"),
    ("Macmini9,1", "27.1.0;26A335", "3896.100.31", "27.1.0"),
    ("iMac21,1", "27.0.1;26A434", "3896.60.41", "27.0.0"),
    ("MacBookPro16,2", "26.2.0;25C56", "3860.200.71", "25.2.0"),
    ("MacBookAir9,1", "26.1.0;25B78", "3860.100.51", "25.1.0"),
    ("Macmini8,1", "26.0.1;25A362", "3860.60.41", "25.0.0"),
    ("iMac20,1", "25.7.0;24G84", "3826.600.41", "24.6.0"),
];

pub const LOGIN_MAX_ATTEMPTS: u32 = 10;
const CLIENT_IDENTITY_KEY: &str = "client_identity_v1";

fn identity_from_tuple(t: &(&str, &str, &str, &str)) -> LoginIdentity {
    LoginIdentity {
        client_info: format!(
            "<{}> <Mac OS X;{}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            t.0, t.1
        ),
        user_agent: format!("akd/1.0 CFNetwork/{} Darwin/{}", t.2, t.3),
    }
}

/// 第 attempt 次（1 起）用的身份。第 1 次优先用上次登录成功保存的
/// 身份；之后按表轮换，保证每次 client_info 与 user_agent 都换。
pub fn login_identity_for_attempt(attempt: u32, saved: Option<&LoginIdentity>) -> LoginIdentity {
    if attempt <= 1 {
        if let Some(s) = saved {
            return s.clone();
        }
        return identity_from_tuple(&LOGIN_IDENTITIES[0]);
    }
    // 从第一套的下一套起依次轮换、跳过 saved，保证相邻两次必换。
    let first_idx = saved
        .and_then(|s| {
            LOGIN_IDENTITIES
                .iter()
                .position(|t| &identity_from_tuple(t) == s)
        })
        .unwrap_or(0);
    let mut idx = first_idx;
    let mut cand = identity_from_tuple(&LOGIN_IDENTITIES[idx]);
    for _ in 1..attempt {
        loop {
            idx = (idx + 1) % LOGIN_IDENTITIES.len();
            cand = identity_from_tuple(&LOGIN_IDENTITIES[idx]);
            if Some(&cand) != saved {
                break;
            }
        }
    }
    cand
}

/// 脱敏：client_info 只留型号与系统版本，构建号掩码；
/// user_agent 只留 akd 与 Darwin 版本，CFNetwork 细节掩码。
pub fn mask_login_identity(attempt: u32, id: &LoginIdentity) -> crate::app::LoginIdentityInfo {
    let model = id
        .client_info
        .split('>')
        .next()
        .unwrap_or("")
        .trim_start_matches('<');
    let os_ver = id
        .client_info
        .split("Mac OS X;")
        .nth(1)
        .and_then(|s| s.split(';').next())
        .unwrap_or("");
    let darwin = id
        .user_agent
        .split("Darwin/")
        .nth(1)
        .unwrap_or("")
        .trim();
    crate::app::LoginIdentityInfo {
        attempt,
        client_info_masked: format!("<{model}> <Mac OS X;{os_ver};…> <com.apple.AuthKit/1 (…)>"),
        user_agent_masked: format!("akd/1.0 CFNetwork/… Darwin/{darwin}"),
    }
}

pub async fn load_saved_login_identity(
    pool: &SqlitePool,
    apple_id: &str,
    crypto: &Crypto,
) -> Option<LoginIdentity> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .ok()?;
    let raw = storage.retrieve(CLIENT_IDENTITY_KEY).ok()??;
    serde_json::from_str(&raw).ok()
}

pub async fn save_login_identity(
    pool: &SqlitePool,
    apple_id: &str,
    identity: &LoginIdentity,
    crypto: &Crypto,
) -> anyhow::Result<()> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;
    let raw = serde_json::to_string(identity)?;
    storage
        .store(CLIENT_IDENTITY_KEY, &raw)
        .map_err(|e| anyhow::anyhow!("Save client identity failed: {e}"))?;
    Ok(())
}

/// Build an anisette provider that persists its state in our SQLite DB,
/// scoped to `apple_id`. Uses the identity saved at last successful
/// login when there is one, so later sessions match the login.
pub async fn build_anisette_provider(
    pool: &SqlitePool,
    apple_id: &str,
    anisette_url: &str,
    crypto: &Crypto,
) -> anyhow::Result<RemoteV3AnisetteProvider> {
    let saved = load_saved_login_identity(pool, apple_id, crypto).await;
    build_anisette_provider_with_identity(pool, apple_id, anisette_url, saved.as_ref(), crypto)
        .await
}

pub async fn build_anisette_provider_with_identity(
    pool: &SqlitePool,
    apple_id: &str,
    anisette_url: &str,
    identity: Option<&LoginIdentity>,
    crypto: &Crypto,
) -> anyhow::Result<RemoteV3AnisetteProvider> {
    let prefix = account_storage_prefix(apple_id);
    let storage = DbStorage::load(pool.clone(), &prefix, crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Anisette storage load failed: {e}"))?;

    let provider = RemoteV3AnisetteProvider::new(anisette_url, Box::new(storage), "0".to_string())
        .map_err(|e| anyhow::anyhow!("Anisette init failed: {e}"))?;
    Ok(match identity {
        Some(id) => provider.set_client_info_override(Some(
            isideload::anisette::AnisetteClientInfo {
                client_info: id.client_info.clone(),
                user_agent: id.user_agent.clone(),
            },
        )),
        None => provider,
    })
}

/// Discard the persisted anisette identity for `apple_id` so the next login
/// provisions a fresh one. Apple permanently rejects most newly provisioned
/// identities with GrandSlam -29004, so login retries with a new identity.
pub async fn reset_anisette_identity(
    pool: &SqlitePool,
    apple_id: &str,
    crypto: &Crypto,
) -> anyhow::Result<()> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;
    storage
        .delete(isideload::anisette::remote_v3::ANISETTE_STATE_KEY)
        .map_err(|e| anyhow::anyhow!("Anisette state delete failed: {e}"))?;
    Ok(())
}

pub async fn restore_account(
    pool: &SqlitePool,
    apple_id: &str,
    encrypted_spd: &[u8],
    crypto: &Crypto,
    anisette_url: &str,
) -> anyhow::Result<AppleAccount> {
    let spd_bytes = crypto
        .decrypt(encrypted_spd)
        .map_err(|_| anyhow::anyhow!("Failed to decrypt account session"))?;

    let provider = build_anisette_provider(pool, apple_id, anisette_url, crypto).await?;

    let anisette_generator = isideload::anisette::AnisetteDataGenerator::new(std::sync::Arc::new(
        tokio::sync::RwLock::new(provider),
    ));

    let mut account = AppleAccount::new(apple_id, anisette_generator, false, None, None)
        .await
        .map_err(|e| anyhow::anyhow!("AppleAccount init failed: {e}"))?;

    let spd: plist::Dictionary = plist::from_bytes(&spd_bytes)
        .map_err(|e| anyhow::anyhow!("Failed to parse SPD plist: {e}"))?;
    account.spd = Some(spd);

    Ok(account)
}

const XCODE_TOKEN_KEY: &str = "xcode_auth_token_v1";

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedXcodeToken {
    token: String,
    adsid: String,
    expiry: u64,
    duration: u64,
}

impl CachedXcodeToken {
    fn is_fresh(&self) -> bool {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(u64::MAX);
        self.expiry > now_ms.saturating_add(60_000)
    }
}

async fn cache_xcode_token(
    pool: &SqlitePool,
    apple_id: &str,
    token: &AppToken,
    adsid: &str,
    crypto: &Crypto,
) -> anyhow::Result<()> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;
    let cached = CachedXcodeToken {
        token: token.token.clone(),
        adsid: adsid.to_string(),
        expiry: token.expiry,
        duration: token.duration,
    };
    let json = serde_json::to_vec(&cached)?;
    storage
        .store_data(XCODE_TOKEN_KEY, &json)
        .map_err(|e| anyhow::anyhow!("Failed to cache xcode token: {e}"))?;
    Ok(())
}

pub fn adsid_from_spd(spd: &plist::Dictionary) -> anyhow::Result<String> {
    spd.get("adsid")
        .and_then(|v| v.as_string())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("adsid missing from SPD"))
}

pub async fn cache_xcode_token_from_account(
    pool: &SqlitePool,
    account: &mut AppleAccount,
    crypto: &Crypto,
) -> anyhow::Result<AppToken> {
    let token = account
        .get_app_token("xcode.auth")
        .await
        .map_err(|e| anyhow::anyhow!("get_app_token(xcode.auth) failed: {e}"))?;
    let adsid = account
        .spd
        .as_ref()
        .map(adsid_from_spd)
        .transpose()?
        .ok_or_else(|| anyhow::anyhow!("SPD not loaded on account"))?;
    cache_xcode_token(pool, &account.email, &token, &adsid, crypto).await?;
    Ok(token)
}

fn is_auth_error(message: &str) -> bool {
    let m = message.to_lowercase();
    m.contains("401")
        || m.contains("unauthorized")
        || m.contains("authentication")
        || m.contains("session expired")
        || m.contains("invalid token")
        || m.contains("-29004")
}

fn validated_xcode_tokens(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, i64>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, i64>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn xcode_token_recently_validated(token: &str) -> bool {
    let key = crate::server::auth::hash_hex(token);
    validated_xcode_tokens()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .map(|at| crate::server::auth::now() - at < 300)
        .unwrap_or(false)
}

fn mark_xcode_token_validated(token: &str) {
    let key = crate::server::auth::hash_hex(token);
    let mut cache = validated_xcode_tokens()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    cache.retain(|_, at| crate::server::auth::now() - *at < 300);
    cache.insert(key, crate::server::auth::now());
}

pub async fn get_dev_session(
    pool: &SqlitePool,
    apple_id: &str,
    encrypted_spd: &[u8],
    crypto: &Crypto,
    anisette_url: &str,
) -> anyhow::Result<DeveloperSession> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;

    let provider = build_anisette_provider(pool, apple_id, anisette_url, crypto).await?;
    let anisette_generator =
        AnisetteDataGenerator::new(std::sync::Arc::new(tokio::sync::RwLock::new(provider)));

    if let Ok(Some(blob)) = storage.retrieve_data(XCODE_TOKEN_KEY) {
        match serde_json::from_slice::<CachedXcodeToken>(&blob) {
            Ok(cached) if cached.is_fresh() => {
                let client_info = anisette_generator
                    .get_client_info()
                    .await
                    .map_err(|e| anyhow::anyhow!("Anisette get_client_info failed: {e}"))?;
                let grandslam = std::sync::Arc::new(
                    GrandSlam::new(client_info, false, None)
                        .await
                        .map_err(|e| anyhow::anyhow!("GrandSlam init failed: {e}"))?,
                );
                let adsid = cached.adsid.clone();
                let cached_token_value = cached.token.clone();
                let token = AppToken {
                    token: cached.token,
                    duration: cached.duration,
                    expiry: cached.expiry,
                };
                let mut session =
                    DeveloperSession::new(token, adsid, grandslam, anisette_generator);
                // A cached token can be revoked/expired server-side
                // before its stated expiry; validate it (at most
                // once per 5 minutes per token) and re-mint via the
                // SPD on an auth failure instead of handing callers
                // a dead session. Transient network errors keep the
                // cached session.
                if xcode_token_recently_validated(&cached_token_value) {
                    return Ok(session);
                }
                match tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    session.list_teams(),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        mark_xcode_token_validated(&cached_token_value);
                        info!("Using cached xcode.auth token for {}", mask_tail(apple_id));
                        return Ok(session);
                    }
                    Ok(Err(e)) if is_auth_error(&e.to_string()) => {
                        tracing::warn!(
                            "Cached xcode.auth token rejected ({e}); re-minting via SPD"
                        );
                        let _ = storage.delete(XCODE_TOKEN_KEY);
                    }
                    Ok(Err(e)) => {
                        tracing::warn!("Cached xcode token probe failed transiently: {e}");
                        return Ok(session);
                    }
                    Err(_) => {
                        tracing::warn!("Cached xcode token probe timed out; keeping session");
                        return Ok(session);
                    }
                }
            }
            Ok(_) => info!("Cached xcode.auth token expired, re-minting via SPD"),
            Err(e) => tracing::warn!("Cached xcode token unparseable, re-minting: {e}"),
        }
    }

    // if failure, remint xcode token
    let mut account = restore_account(pool, apple_id, encrypted_spd, crypto, anisette_url).await?;
    let token = match cache_xcode_token_from_account(pool, &mut account, crypto).await {
        Ok(t) => t,
        Err(e) => return Err(e),
    };
    let adsid = adsid_from_spd(
        account
            .spd
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("SPD not loaded"))?,
    )?;
    Ok(DeveloperSession::new(
        token,
        adsid,
        account.grandslam_client.clone(),
        account.anisette_generator.clone(),
    ))
}

pub fn create_ipa(app_path: &Path) -> anyhow::Result<Vec<u8>> {
    let app_name = app_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("app_path has no filename"))?
        .to_string_lossy();
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    add_to_zip(&mut zip, app_path, &format!("Payload/{}", app_name))?;
    let cursor = zip
        .finish()
        .map_err(|e| anyhow::anyhow!("Failed to finalize IPA zip: {e}"))?;
    Ok(cursor.into_inner())
}

fn add_to_zip(
    zip: &mut zip::ZipWriter<std::io::Cursor<Vec<u8>>>,
    dir: &Path,
    prefix: &str,
) -> anyhow::Result<()> {
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // Never follow symlinks out of the signed app bundle.
        if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy();
        let zip_path = format!("{}/{}", prefix, name);

        if path.is_dir() {
            zip.add_directory(&zip_path, options)
                .map_err(|e| anyhow::anyhow!("Failed to add directory to IPA zip: {e}"))?;
            add_to_zip(zip, &path, &zip_path)?;
        } else {
            zip.start_file(&zip_path, options)
                .map_err(|e| anyhow::anyhow!("Failed to start file in IPA zip: {e}"))?;
            let bytes = std::fs::read(&path)?;
            zip.write_all(&bytes)?;
        }
    }
    Ok(())
}

pub struct IpaInfo {
    pub bundle_id: String,
    pub display_name: String,
    pub version: Option<String>,
}

pub fn read_ipa_info(ipa_bytes: &[u8]) -> anyhow::Result<IpaInfo> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(ipa_bytes))
        .map_err(|e| anyhow::anyhow!("IPA is not a valid zip: {e}"))?;

    // Find Payload/<Something>.app/Info.plist (only the top-level one).
    let info_name = {
        let mut found = None;
        for i in 0..archive.len() {
            let name = archive
                .by_index(i)
                .map_err(|e| anyhow::anyhow!("zip entry {i}: {e}"))?
                .name()
                .to_string();
            if let Some(rest) = name.strip_prefix("Payload/") {
                if let Some((app_dir, tail)) = rest.split_once('/') {
                    if app_dir.ends_with(".app") && tail == "Info.plist" {
                        found = Some(name);
                        break;
                    }
                }
            }
        }
        found.ok_or_else(|| anyhow::anyhow!("Info.plist not found in IPA"))?
    };

    let mut buf = Vec::new();
    archive
        .by_name(&info_name)
        .map_err(|e| anyhow::anyhow!("open {info_name}: {e}"))?
        .read_to_end(&mut buf)?;

    let dict: plist::Dictionary =
        plist::from_bytes(&buf).map_err(|e| anyhow::anyhow!("parse Info.plist: {e}"))?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .ok_or_else(|| anyhow::anyhow!("CFBundleIdentifier missing"))?
        .to_string();

    let display_name = dict
        .get("CFBundleDisplayName")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleName").and_then(|v| v.as_string()))
        .unwrap_or(&bundle_id)
        .to_string();

    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleVersion").and_then(|v| v.as_string()))
        .map(|s| s.to_string());

    Ok(IpaInfo {
        bundle_id,
        display_name,
        version,
    })
}

fn read_bundle_id_from_app(app_path: &Path) -> anyhow::Result<String> {
    let info_path = app_path.join("Info.plist");
    let bytes = std::fs::read(&info_path)
        .map_err(|e| anyhow::anyhow!("read {}: {e}", info_path.display()))?;
    let dict: plist::Dictionary =
        plist::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("parse Info.plist: {e}"))?;
    dict.get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("CFBundleIdentifier missing from Info.plist"))
}

#[allow(clippy::too_many_arguments)]
pub async fn install_ipa(
    pool: &SqlitePool,
    crypto: &Crypto,
    apple_id: &str,
    encrypted_spd: &[u8],
    device_ip: &str,
    mdns_ip: Option<&str>,
    device_name: &str,
    device_udid: &str,
    encrypted_pairing: &[u8],
    ipa_path: &str,
    anisette_url: &str,
    confirm_cert_risk: bool,
    preferred_team_id: Option<&str>,
    progress_cb: impl Fn(u64, &'static str) + Send + 'static,
) -> anyhow::Result<String> {
    // One portal operation at a time (signing included). Queue wait
    // is capped (portal_busy, retry later); the install itself is not.
    let _portal_guard = acquire_portal_lock().await?;
    let db_storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;

    let dev_session = get_dev_session(pool, apple_id, encrypted_spd, crypto, anisette_url).await?;

    let mut sideloader: Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox> =
        SideloaderBuilder::new(dev_session, apple_id.to_string())
            .team_selection(TeamSelection::First)
            .max_certs_behavior(if confirm_cert_risk {
                MaxCertsBehavior::Revoke
            } else {
                MaxCertsBehavior::Error
            })
            .storage(Box::new(db_storage))
            .machine_name("jas".to_string())
            .build();

    let pairing_bytes = crypto
        .decrypt(encrypted_pairing)
        .map_err(|_| anyhow::anyhow!("Failed to decrypt pairing file"))?;

    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, &pairing_bytes).await?;

    let teams = sideloader
        .get_dev_session()
        .list_teams()
        .await
        .map_err(|e| anyhow::anyhow!("list_teams failed: {e}"))?;
    let team = pick_team(teams, preferred_team_id)
        .ok_or_else(|| anyhow::anyhow!("No developer team available"))?;
    sideloader
        .get_dev_session()
        .ensure_device_registered(&team, device_name, device_udid, None)
        .await
        .map_err(|e| anyhow::anyhow!("ensure_device_registered failed: {e}"))?;

    info!("Signing {ipa_path}");
    let (signed_path, _special) = sideloader
        .sign_app(
            PathBuf::from(ipa_path),
            Some(team),
            None::<fn(f32) -> std::future::Ready<()>>,
            None,
            None,
        )
        .await
        .map_err(|e| anyhow::anyhow!("sign_app failed: {e}"))?;

    let real_bundle_id = {
        let p = signed_path.clone();
        tokio::task::spawn_blocking(move || read_bundle_id_from_app(&p))
            .await
            .map_err(|e| anyhow::anyhow!("Info.plist read panicked: {e}"))??
    };
    info!("Signed bundle id: {real_bundle_id}");

    let app_name = signed_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("signed_path has no filename"))?
        .to_string_lossy();
    let ipa_name = format!("{}.ipa", app_name.trim_end_matches(".app"));
    let afc_path = format!("PublicStaging/{}", ipa_name);

    info!("Zipping {} into {}", app_name, ipa_name);
    progress_cb(0, "zipping");
    let ipa_bytes = tokio::task::spawn_blocking({
        let signed_path = signed_path.clone();
        move || create_ipa(&signed_path)
    })
    .await
    .map_err(|e| anyhow::anyhow!("zip task panicked: {e}"))??;
    info!("IPA size: {} B", ipa_bytes.len());

    info!("Connecting AFC");
    let mut afc = AfcClient::connect_rsd(&mut handle, &mut handshake)
        .await
        .map_err(|e| anyhow::anyhow!("AFC connect failed: {e:?}"))?;

    afc.mk_dir("PublicStaging")
        .await
        .map_err(|e| anyhow::anyhow!("AFC create public staging failed: {e:?}"))?;

    let mut fh = afc
        .open(afc_path.as_str(), AfcFopenMode::WrOnly)
        .await
        .map_err(|e| anyhow::anyhow!("AFC open {afc_path} failed: {e:?}"))?;

    {
        use tokio::io::AsyncWriteExt;
        let total = ipa_bytes.len();
        let chunk_size = (total / 20).max(256 * 1024);
        let mut written = 0usize;
        let mut last_pct = 0u64;
        for chunk in ipa_bytes.chunks(chunk_size) {
            fh.write_all(chunk)
                .await
                .map_err(|e| anyhow::anyhow!("AFC write {afc_path} failed: {e}"))?;
            written += chunk.len();
            let pct = (written * 90 / total) as u64;
            if pct > last_pct {
                info!("AFC upload: {}%", pct);
                progress_cb(pct, "uploading");
                last_pct = pct;
            }
        }
    }

    fh.close()
        .await
        .map_err(|e| anyhow::anyhow!("AFC close {afc_path} failed: {e:?}"))?;
    drop(afc);

    info!("Connecting InstallationProxy");
    let mut instproxy = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake)
        .await
        .map_err(|e| anyhow::anyhow!("InstallationProxy connect failed: {e:?}"))?;

    let mut opts = plist::Dictionary::new();
    opts.insert(
        "PackageType".to_string(),
        plist::Value::String("Developer".to_string()),
    );

    let progress_cb = std::sync::Arc::new(progress_cb);
    info!("Installing {}", afc_path);
    instproxy
        .install_with_callback(
            afc_path,
            Some(plist::Value::Dictionary(opts)),
            {
                let progress_cb = progress_cb.clone();
                move |(pct, _): (u64, ())| {
                    let cb = progress_cb.clone();
                    async move {
                        info!("Install: {}%", pct);
                        cb(90 + pct * 10 / 100, "installing");
                    }
                }
            },
            (),
        )
        .await
        .map_err(|e| anyhow::anyhow!("instproxy install failed: {e:?}"))?;

    info!("Install complete");
    Ok(real_bundle_id)
}

#[allow(clippy::too_many_arguments)]
pub async fn refresh_provisioning_profile(
    pool: &SqlitePool,
    crypto: &Crypto,
    apple_id: &str,
    encrypted_spd: &[u8],
    device_ip: &str,
    mdns_ip: Option<&str>,
    encrypted_pairing: &[u8],
    bundle_id: &str,
    anisette_url: &str,
    preferred_team_id: Option<&str>,
) -> anyhow::Result<()> {
    let _portal_guard = acquire_portal_lock().await?;
    let mut dev_session = get_dev_session(pool, apple_id, encrypted_spd, crypto, anisette_url).await?;

    let teams = dev_session
        .list_teams()
        .await
        .map_err(|e| anyhow::anyhow!("list_teams failed: {e}"))?;
    let team = pick_team(teams, preferred_team_id)
        .ok_or_else(|| anyhow::anyhow!("No developer team available"))?;

    let app_ids = dev_session
        .list_app_ids(&team, None)
        .await
        .map_err(|e| anyhow::anyhow!("list_app_ids failed: {e}"))?;

    let app_id = app_ids
        .app_ids
        .into_iter()
        .find(|a| a.identifier == bundle_id)
        .ok_or_else(|| {
            anyhow::anyhow!("No App ID matching {bundle_id} on team {}", team.team_id)
        })?;

    info!("Fetching fresh provisioning profile for {bundle_id}");
    let profile = dev_session
        .download_team_provisioning_profile(&team, &app_id, None)
        .await
        .map_err(|e| anyhow::anyhow!("download_team_provisioning_profile failed: {e}"))?;

    let pairing_bytes = crypto
        .decrypt(encrypted_pairing)
        .map_err(|_| anyhow::anyhow!("Failed to decrypt pairing file"))?;

    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, &pairing_bytes).await?;

    info!("Connecting Misagent");
    let mut misagent = MisagentClient::connect_rsd(&mut handle, &mut handshake)
        .await
        .map_err(|e| anyhow::anyhow!("Misagent connect failed: {e:?}"))?;

    let profile_bytes: Vec<u8> = profile.encoded_profile.as_ref().to_vec();
    info!(
        "Installing provisioning profile {} ({} bytes)",
        profile.uuid,
        profile_bytes.len()
    );
    misagent
        .install(profile_bytes)
        .await
        .map_err(|e| anyhow::anyhow!("Misagent install failed: {e:?}"))?;

    info!("Refresh complete");
    Ok(())
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn each_retry_changes_both_strings() {
        for saved_idx in [None, Some(0), Some(2), Some(9)] {
            let saved = saved_idx.map(|i| identity_from_tuple(&LOGIN_IDENTITIES[i]));
            let mut prev: Option<LoginIdentity> = None;
            for attempt in 1..=LOGIN_MAX_ATTEMPTS {
                let id = login_identity_for_attempt(attempt, saved.as_ref());
                if let Some(p) = &prev {
                    assert_ne!(p.client_info, id.client_info, "attempt {attempt}");
                    assert_ne!(p.user_agent, id.user_agent, "attempt {attempt}");
                }
                prev = Some(id);
            }
        }
    }

    #[test]
    fn masked_identity_hides_build_and_cfnetwork_detail() {
        let id = login_identity_for_attempt(1, None);
        let masked = mask_login_identity(1, &id);
        assert!(masked.client_info_masked.contains("MacBookPro17,1"));
        assert!(!masked.client_info_masked.contains("26B131"));
        assert!(!masked.user_agent_masked.contains("3896"));
        assert!(masked.user_agent_masked.contains("Darwin/27.2.0"));
    }
}
