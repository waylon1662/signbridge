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
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        sideloader::Sideloader,
        SideloaderBuilder, TeamSelection,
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

/// Per-stage timeout so a hung device handshake/install can never
/// hold the portal lock (or a worker) forever.
async fn stage<T>(
    secs: u64,
    what: &str,
    fut: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::time::timeout(std::time::Duration::from_secs(secs), fut)
        .await
        .map_err(|_| anyhow::anyhow!("{what} timed out after {secs}s"))?
}

/// Default remotepairing port; mDNS announcements may carry a
/// different one, which is stored in devices.port after a
/// verified handshake and used for every later connection.
pub const DEFAULT_PAIRING_PORT: u16 = 49152;

pub fn pairing_port(stored: i64) -> u16 {
    u16::try_from(stored)
        .ok()
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_PAIRING_PORT)
}

async fn open_cdtunnel(
    device_ip: &str,
    pairing_port: u16,
    pairing_bytes: &[u8],
) -> anyhow::Result<(tcp::handle::AdapterHandle, RsdHandshake)> {
    stage(
        45,
        "CDTunnel setup",
        open_cdtunnel_inner(device_ip, pairing_port, pairing_bytes),
    )
    .await
}

/// Open a tunnel and prove the device at the other end is the
/// expected one: pairing handshake alone only proves the file
/// matches *some* device at that IP, so a stale/wrong IP could
/// silently operate on another device. Every operation on a
/// known device goes through here.
async fn open_cdtunnel_verified(
    device_ip: &str,
    pairing_port: u16,
    pairing_bytes: &[u8],
    expected_udid: &str,
) -> anyhow::Result<(tcp::handle::AdapterHandle, RsdHandshake)> {
    let (mut handle, mut handshake) =
        open_cdtunnel(device_ip, pairing_port, pairing_bytes).await?;
    let actual = stage(15, "verify device UDID", async {
        let mut lockdown = handshake
            .connect::<LockdownClient>(&mut handle)
            .await
            .map_err(|e| anyhow::anyhow!("Lockdown connect via RSD failed: {e:?}"))?;
        lockdown
            .get_value(Some("UniqueDeviceID"), None::<&str>)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read UDID from lockdown: {e:?}"))?
            .as_string()
            .map(|v| v.to_string())
            .ok_or_else(|| anyhow::anyhow!("UniqueDeviceID is not a string"))
    })
    .await?;
    // Case/hyphen-insensitive: lockdown may spell the UDID
    // without the hyphen the stored record carries.
    if !udids_match(&actual, expected_udid) {
        return Err(anyhow::anyhow!(
            "device at {} is {}…, not the expected {}…; refusing to operate on the wrong device",
            mask_tail(device_ip),
            mask_tail(&actual),
            mask_tail(expected_udid)
        ));
    }
    Ok((handle, handshake))
}

/// Handshake + identity verification (mDNS changed-address check).
pub async fn verify_pairing_at(
    device_ip: &str,
    pairing_port: u16,
    pairing_bytes: &[u8],
    expected_udid: &str,
) -> Result<(), String> {
    open_cdtunnel_verified(device_ip, pairing_port, pairing_bytes, expected_udid)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn open_cdtunnel_inner(
    device_ip: &str,
    pairing_port: u16,
    pairing_bytes: &[u8],
) -> anyhow::Result<(tcp::handle::AdapterHandle, RsdHandshake)> {
    let mut rpf = RpPairingFile::from_bytes(pairing_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid pairing file: {e:?}"))?;

    crate::server::auth::validate_device_ip(device_ip)
        .map_err(|e| anyhow::anyhow!(e))?;
    info!("Connecting to RPPairing at {}:{pairing_port}", mask_tail(device_ip));
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect((device_ip, pairing_port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP connect to {}:{pairing_port} timed out", mask_tail(device_ip)))?
    .map_err(|e| anyhow::anyhow!("TCP connect to {}:{pairing_port} failed: {e}", mask_tail(device_ip)))?;

    let socket = RpPairingSocket::new(stream);
    let mut rpc = RemotePairingClient::new(socket, "jas");

    stage(10, "RPPairing handshake", async {
        rpc.attempt_pair_verify()
            .await
            .map_err(|e| anyhow::anyhow!("RPPairing handshake failed: {e:?}"))
    })
    .await?;
    stage(10, "RPPairing verification", async {
        rpc.validate_pairing(&mut rpf).await.map_err(|e| {
            anyhow::anyhow!("RPPairing verification failed (wrong pairing file?): {e:?}")
        })
    })
    .await?;

    let tunnel_port = stage(10, "create_tcp_listener", async {
        rpc.create_tcp_listener()
            .await
            .map_err(|e| anyhow::anyhow!("create_tcp_listener failed: {e:?}"))
    })
    .await?;
    // The device names this port; never connect to a privileged
    // service port on it at its say-so.
    if tunnel_port < 1024 {
        return Err(anyhow::anyhow!(
            "CDTunnel listener port {tunnel_port} is privileged, refusing"
        ));
    }
    info!("CDTunnel listener on {}:{tunnel_port}", mask_tail(device_ip));

    let tunnel_stream = stage(10, "CDTunnel TCP connect", async {
        tokio::net::TcpStream::connect((device_ip, tunnel_port)).await.map_err(|e| {
            anyhow::anyhow!("CDTunnel TCP connect to port {tunnel_port} failed: {e}")
        })
    })
    .await?;

    let tunnel = stage(10, "TLS-PSK tunnel", async {
        connect_tls_psk_tunnel_native(tunnel_stream, rpc.encryption_key())
            .await
            .map_err(|e| anyhow::anyhow!("TLS-PSK tunnel failed: {e:?}"))
    })
    .await?;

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
    if !(576..=9000).contains(&mtu) {
        return Err(anyhow::anyhow!("CDTunnel MTU {mtu} out of range"));
    }
    let rsd_port = tunnel.info.server_rsd_port;
    info!("CDTunnel up: client={} server={} rsd={rsd_port} mtu={mtu}", mask_tail(&client_ip.to_string()), mask_tail(&server_ip.to_string()));

    let raw = tunnel.into_inner();
    let mut adapter = tcp::adapter::Adapter::new(Box::new(raw), client_ip, server_ip);
    adapter.set_mss((mtu as usize).saturating_sub(60));
    let mut handle: tcp::handle::AdapterHandle = adapter.to_async_handle();

    let rsd_stream = stage(10, "RSD connect", async {
        handle
            .connect(rsd_port)
            .await
            .map_err(|e| anyhow::anyhow!("RSD connect failed: {e:?}"))
    })
    .await?;
    let handshake = stage(10, "RSD handshake", async {
        RsdHandshake::new(rsd_stream)
            .await
            .map_err(|e| anyhow::anyhow!("RSD handshake failed: {e:?}"))
    })
    .await?;

    Ok((handle, handshake))
}

/// 可用的设备直连候选：主地址在前、fallback 在后，空值和
/// 格式不对的直接跳过。手机自动上报前 ip 可能为空、只有
/// mDNS/fallback 地址，这时不能先拿空字符串去校验而报
/// 「IP 格式不对」把续签打死；两个都没有才给明确中文原因，
/// 告诉用户打开 SideBridge 自动上报，不用手填。
pub fn device_address_candidates<'a>(
    manual_ip: &'a str,
    fallback_ip: Option<&'a str>,
) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for candidate in [Some(manual_ip), fallback_ip].into_iter().flatten() {
        let candidate = candidate.trim();
        if candidate.is_empty() || out.contains(&candidate) {
            continue;
        }
        if crate::server::auth::validate_device_ip(candidate).is_ok() {
            out.push(candidate);
        }
    }
    out
}

pub fn ensure_device_address(
    manual_ip: &str,
    fallback_ip: Option<&str>,
) -> anyhow::Result<()> {
    if device_address_candidates(manual_ip, fallback_ip).is_empty() {
        return Err(anyhow::anyhow!(
            "还没有拿到这台设备的直连 IP：请在手机上打开 SideBridge、连同一 Wi-Fi 后再点续签，应用会自动上报 IP，不用手填"
        ));
    }
    Ok(())
}

/// 主地址优先，fallback（mDNS 或手机上报的备选地址）兜底；
/// 空/无效主地址直接跳过，不再误报 IP 格式不对。
async fn open_cdtunnel_preferring_mdns(
    manual_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
    pairing_bytes: &[u8],
    expected_udid: &str,
) -> anyhow::Result<(tcp::handle::AdapterHandle, RsdHandshake)> {
    let candidates = device_address_candidates(manual_ip, mdns_ip);
    ensure_device_address(manual_ip, mdns_ip)?;
    let mut last_err: Option<anyhow::Error> = None;
    for (index, ip) in candidates.iter().enumerate() {
        match open_cdtunnel_verified(ip, pairing_port, pairing_bytes, expected_udid).await {
            Ok(out) => return Ok(out),
            Err(e) => {
                if index + 1 < candidates.len() {
                    info!(
                        "Device address {} failed; trying fallback {}",
                        mask_tail(ip),
                        mask_tail(candidates[index + 1])
                    );
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err.expect("candidates checked non-empty"))
}

pub async fn list_installed_bundle_ids(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
    pairing_bytes: &[u8],
    expected_udid: &str,
) -> anyhow::Result<std::collections::HashSet<String>> {
    stage(
        90,
        "list installed apps",
        list_installed_bundle_ids_inner(device_ip, mdns_ip, pairing_port, pairing_bytes, expected_udid),
    )
    .await
}

async fn list_installed_bundle_ids_inner(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
    pairing_bytes: &[u8],
    expected_udid: &str,
) -> anyhow::Result<std::collections::HashSet<String>> {
    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_port, pairing_bytes, expected_udid).await?;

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
    pairing_port: u16,
    pairing_bytes: &[u8],
    bundle_id: &str,
    expected_udid: &str,
) -> anyhow::Result<()> {
    stage(
        120,
        "uninstall app",
        uninstall_app_inner(device_ip, mdns_ip, pairing_port, pairing_bytes, bundle_id, expected_udid),
    )
    .await
}

async fn uninstall_app_inner(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
    pairing_bytes: &[u8],
    bundle_id: &str,
    expected_udid: &str,
) -> anyhow::Result<()> {
    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_port, pairing_bytes, expected_udid).await?;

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
    pairing_port: u16,
    pairing_bytes: &[u8],
) -> anyhow::Result<(String, String)> {
    stage(
        60,
        "fetch device identity",
        fetch_device_identity_inner(device_ip, pairing_port, pairing_bytes),
    )
    .await
}

async fn fetch_device_identity_inner(
    device_ip: &str,
    pairing_port: u16,
    pairing_bytes: &[u8],
) -> anyhow::Result<(String, String)> {
    let (mut handle, mut handshake) =
        open_cdtunnel(device_ip, pairing_port, pairing_bytes).await?;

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

/// TCP-level reachability check on the pairing port against a single address.
/// Returns round-trip ms.
async fn tcp_ping_one(ip: &str, pairing_port: u16) -> anyhow::Result<u64> {
    crate::server::auth::validate_device_ip(ip).map_err(|e| anyhow::anyhow!(e))?;
    let start = std::time::Instant::now();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect((ip, pairing_port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP connect to {}:{pairing_port} timed out", mask_tail(ip)))?
    .map_err(|e| anyhow::anyhow!("TCP connect to {}:{pairing_port} failed: {e}", mask_tail(ip)))?;
    Ok(start.elapsed().as_millis() as u64)
}

/// TCP-level reachability check on the pairing port: manual IP first,
/// mDNS address as fallback (mirrors the tunnel order).
pub async fn tcp_ping(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
) -> anyhow::Result<u64> {
    let candidates = device_address_candidates(device_ip, mdns_ip);
    ensure_device_address(device_ip, mdns_ip)?;
    let mut last_err: Option<anyhow::Error> = None;
    for ip in candidates {
        match tcp_ping_one(ip, pairing_port).await {
            Ok(ms) => return Ok(ms),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.expect("candidates checked non-empty"))
}

/// Pairing-file key requirements, modelled on minimuxer's upstream
/// rules (idea only, no code copied): each protocol has a fixed set
/// of required keys, and a file satisfying both protocols is
/// ambiguous and rejected rather than stored under whichever type
/// was declared. Stored bytes are deliberately NOT filtered down to
/// the required keys: RemotePairing files legitimately carry
/// `alt_irk`, which mDNS discovery reads back from the stored blob
/// (see mdns.rs), and the lockdown blob's consumer is the client
/// direct mode, whose key needs are not this server's to prune;
/// re-serialising would also rewrite the plist format for no gain,
/// since extra keys are inert for both parsers here.
///
/// RemotePairing required keys. `RpPairingFile::from_bytes` already
/// enforces all three (private_key/public_key as 32-byte Data,
/// identifier as String); the explicit check exists for the
/// cross-protocol ambiguity test below.
const RP_REQUIRED_KEYS: [&str; 3] = ["private_key", "public_key", "identifier"];

/// Lockdown pair-record keys. Only the certificates and the host
/// private key are required: without real-device evidence that
/// every helper-produced record carries WiFiMACAddress /
/// SystemBUID / HostID / RootPrivateKey (EscrowBag and UDID are
/// already known-optional — idevice models both as Option,
/// EscrowBag absent on Apple Watch), requiring them risks
/// rejecting legitimate helper output. Optional keys, when
/// present, must still be well-typed and non-empty; certificates
/// are always checked.
const LOCKDOWN_OPTIONAL_STRING_KEYS: [&str; 3] = ["WiFiMACAddress", "SystemBUID", "HostID"];
const LOCKDOWN_REQUIRED_CERT_KEYS: [&str; 3] =
    ["RootCertificate", "HostCertificate", "DeviceCertificate"];
const LOCKDOWN_REQUIRED_PRIVATE_KEY_KEYS: [&str; 1] = ["HostPrivateKey"];
const LOCKDOWN_OPTIONAL_PRIVATE_KEY_KEYS: [&str; 1] = ["RootPrivateKey"];

fn pairing_dict(bytes: &[u8]) -> Option<plist::Dictionary> {
    plist::from_bytes(bytes).ok()
}

fn non_empty_string(dict: &plist::Dictionary, key: &str) -> bool {
    dict.get(key)
        .and_then(|v| v.as_string())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

fn data_len(dict: &plist::Dictionary, key: &str) -> Option<usize> {
    match dict.get(key) {
        Some(plist::Value::Data(d)) => Some(d.len()),
        _ => None,
    }
}

/// Certificate/private-key values must be non-empty Data (or PEM
/// string) that at least looks like a certificate/key, not junk
/// of the wrong type parked under the right key name.
fn looks_like_pem_or_der(v: &plist::Value, marker: &str) -> bool {
    let bytes: Vec<u8> = match v {
        plist::Value::Data(d) => d.clone(),
        plist::Value::String(s) => s.as_bytes().to_vec(),
        _ => return false,
    };
    if bytes.len() < 64 {
        return false;
    }
    let text = String::from_utf8_lossy(&bytes);
    text.contains(marker) || bytes.first() == Some(&0x30)
}

fn rp_keys_satisfied(dict: &plist::Dictionary) -> bool {
    data_len(dict, "private_key") == Some(32)
        && data_len(dict, "public_key") == Some(32)
        && non_empty_string(dict, "identifier")
}

/// Required lockdown keys that are missing or ill-typed, plus
/// optional keys that are present but ill-typed.
fn lockdown_bad_keys(dict: &plist::Dictionary) -> Vec<&'static str> {
    let mut bad = Vec::new();
    for key in LOCKDOWN_OPTIONAL_STRING_KEYS {
        if dict.get(key).is_some() && !non_empty_string(dict, key) {
            bad.push(key);
        }
    }
    for key in LOCKDOWN_REQUIRED_CERT_KEYS {
        let ok = dict
            .get(key)
            .map(|v| looks_like_pem_or_der(v, "BEGIN CERTIFICATE"))
            .unwrap_or(false);
        if !ok {
            bad.push(key);
        }
    }
    for key in LOCKDOWN_REQUIRED_PRIVATE_KEY_KEYS {
        let ok = dict
            .get(key)
            .map(|v| looks_like_pem_or_der(v, "PRIVATE KEY"))
            .unwrap_or(false);
        if !ok {
            bad.push(key);
        }
    }
    for key in LOCKDOWN_OPTIONAL_PRIVATE_KEY_KEYS {
        if let Some(v) = dict.get(key) {
            if !looks_like_pem_or_der(v, "PRIVATE KEY") {
                bad.push(key);
            }
        }
    }
    if let Some(v) = dict.get("EscrowBag") {
        let ok = match v {
            plist::Value::Data(d) => !d.is_empty(),
            plist::Value::String(s) => !s.trim().is_empty(),
            _ => false,
        };
        if !ok {
            bad.push("EscrowBag");
        }
    }
    if dict.get("UDID").is_some() && !non_empty_string(dict, "UDID") {
        bad.push("UDID");
    }
    // The lowercase spelling is checked too (SB-HIST-01): a pair
    // record whose `udid` names another device must not slip past
    // just because consumers differ on which key they read.
    if dict.get("udid").is_some() && !non_empty_string(dict, "udid") {
        bad.push("udid");
    }
    bad
}

fn lockdown_keys_satisfied(dict: &plist::Dictionary) -> bool {
    lockdown_bad_keys(dict).is_empty()
}

/// UDID equality ignoring case and hyphens: the same device is
/// spelled `00008110-001A…` in one place and `00008110001a…` in
/// another, and neither spelling should fail an ownership check.
pub fn udids_match(a: &str, b: &str) -> bool {
    fn normalized(s: &str) -> String {
        s.trim()
            .chars()
            .filter(|c| *c != '-')
            .collect::<String>()
            .to_uppercase()
    }
    let (a, b) = (normalized(a), normalized(b));
    !a.is_empty() && a == b
}

/// Cross-check a pairing file's embedded `UDID` key (lockdown pair
/// records carry one; RemotePairing files normally do not) against
/// the declared/target UDID. A present-but-mismatched UDID means
/// the file belongs to another device and is rejected; a file
/// without the key is not penalised (the key is optional — see
/// LOCKDOWN_REQUIRED_* above). Values are never echoed in errors.
pub fn check_embedded_udid_matches(bytes: &[u8], expected_udid: &str) -> anyhow::Result<()> {
    let Some(dict) = pairing_dict(bytes) else {
        // Unparseable as a plist dict: structural validation of the
        // declared type reports that; nothing to cross-check here.
        return Ok(());
    };
    check_embedded_udid_in_dict(&dict, expected_udid)
}

fn check_embedded_udid_in_dict(
    dict: &plist::Dictionary,
    expected_udid: &str,
) -> anyhow::Result<()> {
    // Both spellings are cross-checked when present (SB-HIST-01):
    // Helper already rejects a mismatched lowercase `udid`, and a
    // consumer reading that key must not receive a file this
    // server waved through on the uppercase key alone.
    for key in ["UDID", "udid"] {
        let Some(value) = dict.get(key) else {
            continue;
        };
        let Some(embedded) = value.as_string().filter(|s| !s.trim().is_empty()) else {
            return Err(anyhow::anyhow!(
                "Invalid pairing file: {key} key is present but not a non-empty string"
            ));
        };
        if !udids_match(embedded, expected_udid) {
            return Err(anyhow::anyhow!(
                "Pairing file UDID does not match the declared device UDID; \
                 refusing to store another device's pairing file"
            ));
        }
    }
    Ok(())
}

/// Parse an RPPairing plist to confirm it is structurally valid.
/// A file that also satisfies the lockdown requirements is
/// ambiguous (a real pairing file never satisfies both) and is
/// rejected even though the declared type is rppairing.
pub fn validate_pairing_bytes(bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(dict) = pairing_dict(bytes) {
        if lockdown_keys_satisfied(&dict) {
            return Err(anyhow::anyhow!(
                "Invalid pairing file: also satisfies the lockdown pairing \
                 requirements (ambiguous or wrong type); refusing to store it \
                 as rppairing"
            ));
        }
    }
    RpPairingFile::from_bytes(bytes)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("Invalid pairing file: {e:?}"))
}

/// Parse a lockdown pairing plist (direct mode) and require the keys
/// a real pair record carries, so junk uploads are rejected up
/// front. A file that also satisfies the RemotePairing requirements
/// is ambiguous and rejected even though the declared type is
/// lockdown.
pub fn validate_lockdown_pairing_bytes(bytes: &[u8]) -> anyhow::Result<()> {
    validate_lockdown_pairing_inner(bytes, None)
}

/// As above, plus: when the pair record carries a `UDID` key it
/// must name `expected_udid` (case/hyphen-insensitive), so a
/// lockdown file for another device cannot be stored under this
/// device's UDID on the strength of the declared UDID alone.
pub fn validate_lockdown_pairing_bytes_for_udid(
    bytes: &[u8],
    expected_udid: &str,
) -> anyhow::Result<()> {
    validate_lockdown_pairing_inner(bytes, Some(expected_udid))
}

fn validate_lockdown_pairing_inner(
    bytes: &[u8],
    expected_udid: Option<&str>,
) -> anyhow::Result<()> {
    let dict: plist::Dictionary = plist::from_bytes(bytes)
        .map_err(|e| anyhow::anyhow!("Invalid lockdown pairing file: {e}"))?;
    let bad = lockdown_bad_keys(&dict);
    if !bad.is_empty() {
        return Err(anyhow::anyhow!(
            "Invalid lockdown pairing file: missing or invalid keys: {}",
            bad.join(", ")
        ));
    }
    if rp_keys_satisfied(&dict) {
        return Err(anyhow::anyhow!(
            "Invalid lockdown pairing file: also satisfies the RemotePairing \
             requirements ({}) (ambiguous or wrong type); refusing to store \
             it as lockdown",
            RP_REQUIRED_KEYS.join(", ")
        ));
    }
    if let Some(expected) = expected_udid {
        check_embedded_udid_in_dict(&dict, expected)?;
    }
    Ok(())
}

/// Storage prefix used to scope anisette state (and other sideload storage)
/// to a single Apple ID. Stable across runs so the persisted anisette identity
/// matches the one the cached SPD/GsIdmsToken was minted against.
/// Login-time team selection ONLY: re-login may legitimately fall
/// back to the first team when the stored one vanished, and the
/// result is persisted as the new selection. Every operational
/// path must use pick_team_checked (SB-SRV-13).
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

/// SB-SRV-13: a stored preferred team that is no longer on the
/// account is an error, never a silent fall-back to the first
/// team (install/refresh/revoke must not act on a team the
/// account did not select). Only no-preference picks the first.
pub fn pick_team_checked(
    teams: Vec<isideload::dev::teams::DeveloperTeam>,
    preferred_id: Option<&str>,
) -> anyhow::Result<isideload::dev::teams::DeveloperTeam> {
    if let Some(id) = preferred_id {
        if !teams.iter().any(|t| t.team_id == id) {
            return Err(anyhow::anyhow!(
                "保存的团队已不在该 Apple ID 下，请重新登录选择团队"
            ));
        }
    }
    pick_team(teams, preferred_id)
        .ok_or_else(|| anyhow::anyhow!("No developer team available"))
}

/// SB-SRV-20/SRV-09: isideload extracts to a deterministic
/// `<name>_extracted` dir under temp_dir and never cleans it;
/// same-name signs also share that dir. Rename the extracted
/// root to a unique sibling before zipping so this job owns it,
/// then the caller deletes the returned root after packaging
/// (success or failure). Returns (app path to zip, cleanup root).
/// If no `_extracted` ancestor exists or rename fails, returns
/// the original path with no cleanup root (never deletes a dir
/// we did not isolate).
pub fn isolate_extracted_app(
    signed_path: &Path,
) -> (PathBuf, Option<PathBuf>) {
    let Some(root) = signed_path.ancestors().find(|a| {
        a.file_name()
            .map(|n| n.to_string_lossy().ends_with("_extracted"))
            .unwrap_or(false)
    }) else {
        return (signed_path.to_path_buf(), None);
    };
    let Some(parent) = root.parent() else {
        return (signed_path.to_path_buf(), None);
    };
    let unique = parent.join(format!(
        "{}.sb-{}",
        root.file_name().unwrap_or_default().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    if std::fs::rename(root, &unique).is_err() {
        return (signed_path.to_path_buf(), None);
    }
    let suffix = signed_path.strip_prefix(root).unwrap_or(signed_path);
    (unique.join(suffix), Some(unique))
}

pub fn account_storage_prefix(apple_id: &str) -> String {
    // Apple IDs are case-insensitive; one account, one prefix.
    account_storage_prefix_raw(&apple_id.trim().to_lowercase())
}

/// REV-12: prefix of the exact (non-normalized) spelling, for the
/// account-normalization migration that moves rows stored under a
/// pre-lowercase prefix. Using the normalized prefix for both
/// sides made that move branch dead code.
pub fn account_storage_prefix_raw(apple_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(apple_id.trim().as_bytes());
    hex::encode(h.finalize())
}

/// 登录身份 = client_info + user_agent。-29004 时每重试一次换一套，
/// 并同时重置 anisette 状态（新身份重新 provision）。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LoginIdentity {
    pub client_info: String,
    pub user_agent: String,
    /// Per-identity fake-Mac serial (X-Apple-I-SRL-NO), persisted
    /// with the identity so provisioning, SRP cpd and later
    /// sessions present the same serial. None = no serial header
    /// (fallback after two serial-bearing rejections; also the
    /// shape of identities saved before this field existed).
    #[serde(default)]
    pub serial_number: Option<String>,
}

const LOGIN_IDENTITIES: &[(&str, &str, &str, &str, &str)] = &[
    // (型号, macOS版本;构建号, CFNetwork, Darwin, 序列号)
    // 26.2.2;25C56 first: upstream (iloader #1648) reports it
    // passes GrandSlam, while Mac OS X;27.2.1 identities get
    // -22410 identity/device-id mismatch (observed 2027-01-01
    // after 2FA). 27.x entries stay only as last-resort rotation.
    ("MacBookPro17,1", "26.2.2;25C56", "3860.200.71", "25.2.0", "C02000010001"),
    ("MacBookPro18,3", "26.2.2;25C56", "3860.200.72", "25.2.0", "C02000010002"),
    ("MacBookPro16,2", "26.2.0;25C56", "3860.200.71", "25.2.0", "C02000010007"),
    ("MacBookAir9,1", "26.1.0;25B78", "3860.100.51", "25.1.0", "C02000010008"),
    ("Macmini8,1", "26.0.1;25A362", "3860.60.41", "25.0.0", "C02000010009"),
    ("iMac20,1", "25.7.0;24G84", "3826.600.41", "24.6.0", "C02000010010"),
    ("MacBookPro18,4", "27.2.0;26B100", "3896.200.41", "27.2.0", "C02000010003"),
    ("MacBookAir10,1", "27.1.1;26A343", "3896.100.51", "27.1.0", "C02000010004"),
    ("Macmini9,1", "27.1.0;26A335", "3896.100.31", "27.1.0", "C02000010005"),
    ("iMac21,1", "27.0.1;26A434", "3896.60.41", "27.0.0", "C02000010006"),
];

/// Identity offers per login. Apple refuses most new anisette
/// identities (-29004) permanently, each fresh one a new chance;
/// Unified total budget (Nolan 2027-01-01): one login tries at
/// most 10 times in total, whatever the failure class; the helper
/// shows the server's attempt as 第 X/10 次. Attempts are spaced
/// by the slow backoff in apple_login, never fired back-to-back.
pub const LOGIN_MAX_ATTEMPTS: u32 = 10;
const CLIENT_IDENTITY_KEY: &str = "client_identity_v1";

fn identity_from_tuple(t: &(&str, &str, &str, &str, &str)) -> LoginIdentity {
    LoginIdentity {
        client_info: format!(
            "<{}> <Mac OS X;{}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            t.0, t.1
        ),
        user_agent: format!("akd/1.0 CFNetwork/{} Darwin/{}", t.2, t.3),
        serial_number: Some(t.4.to_string()),
    }
}

/// 第 attempt 次（1 起）用的身份。第 1 次优先用上次登录成功保存的
/// 身份；之后按表轮换，保证每次 client_info 与 user_agent 都换。
pub fn login_identity_for_attempt(attempt: u32, saved: Option<&LoginIdentity>) -> LoginIdentity {
    if attempt <= 1 {
        if let Some(s) = saved {
            let mut identity = s.clone();
            if identity.serial_number.is_none() {
                // Identity saved before serials existed: adopt the
                // matching table serial (or the first) so the
                // identity gains a stable serial from now on and
                // is persisted with it on next successful login.
                identity.serial_number = Some(
                    LOGIN_IDENTITIES
                        .iter()
                        .find(|t| {
                            let cand = identity_from_tuple(t);
                            cand.client_info == identity.client_info
                                && cand.user_agent == identity.user_agent
                        })
                        .map(|t| t.4.to_string())
                        .unwrap_or_else(|| LOGIN_IDENTITIES[0].4.to_string()),
                );
            }
            return identity;
        }
        return identity_from_tuple(&LOGIN_IDENTITIES[0]);
    }
    // 从第一套的下一套起依次轮换、跳过 saved，保证相邻两次必换。
    let first_idx = saved
        .and_then(|s| {
            LOGIN_IDENTITIES
                .iter()
                .position(|t| {
                let cand = identity_from_tuple(t);
                cand.client_info == s.client_info && cand.user_agent == s.user_agent
            })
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

/// Decrypted pairing bytes for a registered device UDID, for
/// embedding into special apps at sign time. None when the
/// device is unknown or the blob does not decrypt.
pub async fn pairing_bytes_for_udid(
    pool: &SqlitePool,
    crypto: &Crypto,
    udid: &str,
) -> Option<Vec<u8>> {
    let devices = crate::server::db::list_devices(pool).await.ok()?;
    let device = devices.into_iter().find(|d| d.udid == udid)?;
    crypto
        .decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(&device.udid),
            &device.pairing_blob,
        )
        .ok()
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
    // Point the provider at our loopback redirect-guard proxy
    // instead of the upstream directly: isideload's client follows
    // redirects by default, so a malicious/compromised anisette
    // server could bounce /v3/get_headers (adi_pb included) into
    // internal services. The proxy validates the URL, refuses
    // redirects, and re-validates DNS at connect time.
    let proxied_url = crate::server::anisette_proxy::proxied_anisette_url(anisette_url)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    let prefix = account_storage_prefix(apple_id);
    let storage = DbStorage::load(pool.clone(), &prefix, crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Anisette storage load failed: {e}"))?;

    let provider = RemoteV3AnisetteProvider::new(
        &proxied_url,
        Box::new(storage),
        // Identity serial; empty string = send no serial header
        // (fork semantics). No identity at all keeps the legacy
        // default serial ("0") previous builds always sent.
        match identity {
            Some(id) => id.serial_number.clone().unwrap_or_default(),
            None => "0".to_string(),
        },
    )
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
        .decrypt_with_context(
            &crate::server::crypto::ctx_account_session(apple_id),
            encrypted_spd,
        )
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

/// Serializes cached-token writes with conditional deletes so a
/// superseded login cannot delete its successor's token
/// (SB-SRV-06).
fn xcode_token_cache_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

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
    let _guard = xcode_token_cache_lock().lock().await;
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

pub fn clear_validated_xcode_tokens() {
    validated_xcode_tokens()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
}

pub async fn delete_cached_xcode_token(
    pool: &SqlitePool,
    apple_id: &str,
    crypto: &Crypto,
) -> anyhow::Result<()> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;
    storage
        .delete(XCODE_TOKEN_KEY)
        .map_err(|e| anyhow::anyhow!("Delete cached xcode token failed: {e}"))?;
    Ok(())
}

/// Delete the cached token only if it is still exactly the one
/// this login minted. Returns whether a deletion happened.
pub async fn delete_cached_xcode_token_if_matches(
    pool: &SqlitePool,
    apple_id: &str,
    expected_token: &str,
    crypto: &Crypto,
) -> anyhow::Result<bool> {
    let storage = DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
        .await
        .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;
    let _guard = xcode_token_cache_lock().lock().await;
    let matches = match storage.retrieve_data(XCODE_TOKEN_KEY) {
        Ok(Some(blob)) => serde_json::from_slice::<CachedXcodeToken>(&blob)
            .map(|cached| cached.token == expected_token)
            .unwrap_or(false),
        _ => false,
    };
    if !matches {
        return Ok(false);
    }
    storage
        .delete(XCODE_TOKEN_KEY)
        .map_err(|e| anyhow::anyhow!("Delete cached xcode token failed: {e}"))?;
    Ok(true)
}

/// Developer-session construction under a hard total deadline
/// (SB-SRV-03). Every caller holds the portal lock, and the inner
/// path chains Anisette client-info, GrandSlam init, a cached-token
/// probe and possibly an xcode-token re-mint — all through
/// isideload clients with no internal timeout. Without this bound
/// one silent Apple/Anisette peer held the serial portal queue
/// indefinitely. On expiry the error carries the
/// `portal_external_timeout` marker: the re-mint may already have
/// been accepted remotely, so callers must not blindly retry.
pub async fn get_dev_session(
    pool: &SqlitePool,
    apple_id: &str,
    encrypted_spd: &[u8],
    crypto: &Crypto,
    anisette_url: &str,
) -> anyhow::Result<DeveloperSession> {
    crate::server::auth::with_portal_timeout(
        "构建开发者会话（Anisette/GrandSlam）",
        // Several chained round-trips, but far below the sign
        // stage bound: session construction is seconds normally.
        std::time::Duration::from_secs(180),
        get_dev_session_inner(pool, apple_id, encrypted_spd, crypto, anisette_url),
    )
    .await
    .map_err(|e| anyhow::anyhow!(e))
}

async fn get_dev_session_inner(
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

    // The cached token must belong to the account the SPD describes;
    // a token transplanted from another account (or left over from a
    // re-login as someone else) is deleted and re-minted.
    let spd_adsid = crypto
        .decrypt_with_context(
            &crate::server::crypto::ctx_account_session(apple_id),
            encrypted_spd,
        )
        .ok()
        .and_then(|bytes| plist::from_bytes::<plist::Dictionary>(&bytes).ok())
        .and_then(|spd| adsid_from_spd(&spd).ok());
    if let Ok(Some(blob)) = storage.retrieve_data(XCODE_TOKEN_KEY) {
        match serde_json::from_slice::<CachedXcodeToken>(&blob) {
            Ok(cached) if cached.is_fresh() && spd_adsid.as_deref() != Some(cached.adsid.as_str()) => {
                tracing::warn!(
                    "Cached xcode token adsid does not match SPD adsid; deleting and re-minting"
                );
                let _ = storage.delete(XCODE_TOKEN_KEY);
            }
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
    let mut cursor = std::io::Cursor::new(Vec::new());
    write_ipa_zip(app_path, &mut cursor)?;
    Ok(cursor.into_inner())
}

/// Stream the IPA zip straight to a file (no whole-package Vec).
pub fn create_ipa_file(app_path: &Path, out_path: &Path) -> anyhow::Result<u64> {
    // Temp + rename: a failed zip must not truncate a previously
    // signed package sitting at out_path.
    let tmp = out_path.with_extension(format!("ipa.tmp-{}", uuid::Uuid::new_v4()));
    let result = (|| -> anyhow::Result<u64> {
        let file = std::fs::File::create(&tmp)?;
        let mut writer = std::io::BufWriter::new(file);
        write_ipa_zip(app_path, &mut writer)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        drop(writer);
        let len = std::fs::metadata(&tmp)?.len();
        std::fs::rename(&tmp, out_path)?;
        Ok(len)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_ipa_zip<W: Write + std::io::Seek>(app_path: &Path, out: W) -> anyhow::Result<()> {
    let app_name = app_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("app_path has no filename"))?
        .to_string_lossy();
    let root = app_path
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("canonicalize app bundle: {e}"))?;
    let mut zip = zip::ZipWriter::new(out);
    add_to_zip(&mut zip, app_path, &format!("Payload/{}", app_name), &root)?;
    zip.finish()
        .map_err(|e| anyhow::anyhow!("Failed to finalize IPA zip: {e}"))?;
    Ok(())
}

/// Total uncompressed byte budget for one IPA, enforced on
/// both sides: reading (declared zip sizes, before isideload
/// extracts anything) and writing (bytes actually copied
/// into the signed package). Input IPAs are capped at
/// 512MB; a legit app bundle decompresses well under this,
/// a zip bomb does not.
pub const IPA_TOTAL_UNCOMPRESSED_MAX: u64 = 1536 * 1024 * 1024;
const IPA_ENTRY_UNCOMPRESSED_MAX: u64 = 1024 * 1024 * 1024;

fn add_to_zip<W: Write + std::io::Seek>(
    zip: &mut zip::ZipWriter<W>,
    dir: &Path,
    prefix: &str,
    root: &Path,
) -> anyhow::Result<()> {
    add_to_zip_inner(zip, dir, prefix, root, 0, &mut 0usize, &mut 0u64)
}

fn add_to_zip_inner<W: Write + std::io::Seek>(
    zip: &mut zip::ZipWriter<W>,
    dir: &Path,
    prefix: &str,
    root: &Path,
    depth: usize,
    count: &mut usize,
    total_bytes: &mut u64,
) -> anyhow::Result<()> {
    if depth > 32 {
        return Err(anyhow::anyhow!("app bundle nesting too deep"));
    }
    for entry in std::fs::read_dir(dir)? {
        *count += 1;
        if *count > 20_000 {
            return Err(anyhow::anyhow!("app bundle has too many files"));
        }
        let entry = entry?;
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy();
        let zip_path = format!("{}/{}", prefix, name);
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            // Preserve bundle-internal relative symlinks (frameworks
            // rely on them); refuse links escaping the bundle.
            let target = std::fs::read_link(&path)?;
            if target.is_absolute() {
                return Err(anyhow::anyhow!(
                    "Refusing absolute symlink in app bundle: {zip_path}"
                ));
            }
            let resolved = path
                .parent()
                .unwrap_or(dir)
                .join(&target)
                .canonicalize()
                .map_err(|e| anyhow::anyhow!("symlink {zip_path} target unreadable: {e}"))?;
            if !resolved.starts_with(root) {
                return Err(anyhow::anyhow!(
                    "Refusing symlink escaping app bundle: {zip_path}"
                ));
            }
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zip.add_symlink(&zip_path, target.to_string_lossy(), options)
                .map_err(|e| anyhow::anyhow!("Failed to add symlink to IPA zip: {e}"))?;
            continue;
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            entry
                .metadata()
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644)
        };
        #[cfg(not(unix))]
        let mode = 0o644;
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(mode);
        if !file_type.is_dir() && !file_type.is_file() {
            // FIFO/socket/device node: opening it could block the
            // zip forever; a real bundle never contains one.
            return Err(anyhow::anyhow!(
                "Refusing non-regular file in app bundle: {zip_path}"
            ));
        }
        if file_type.is_dir() {
            zip.add_directory(&zip_path, options)
                .map_err(|e| anyhow::anyhow!("Failed to add directory to IPA zip: {e}"))?;
            add_to_zip_inner(zip, &path, &zip_path, root, depth + 1, count, total_bytes)?;
        } else {
            zip.start_file(&zip_path, options)
                .map_err(|e| anyhow::anyhow!("Failed to start file in IPA zip: {e}"))?;
            let mut file = std::fs::File::open(&path)?;
            // Hard total budget while copying: a bundle that
            // decompressed past the cap (or grew on disk since
            // validation) must not fill the disk via the
            // signed-package write either.
            let remaining = IPA_TOTAL_UNCOMPRESSED_MAX
                .saturating_sub(*total_bytes);
            let copied = std::io::copy(
                &mut std::io::Read::take(&mut file, remaining + 1),
                zip,
            )?;
            *total_bytes = total_bytes.saturating_add(copied);
            if *total_bytes > IPA_TOTAL_UNCOMPRESSED_MAX {
                return Err(anyhow::anyhow!(
                    "app bundle total size exceeds {} bytes budget",
                    IPA_TOTAL_UNCOMPRESSED_MAX
                ));
            }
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
    read_ipa_info_from(std::io::Cursor::new(ipa_bytes))
}

/// Validate only the zip byte budget (entry count, per-entry
/// and total declared uncompressed size, overall ratio)
/// without requiring an Info.plist. Sign paths call this
/// before handing the package to isideload extraction, so a
/// stored/re-signed IPA that never went through
/// `read_ipa_info` is still budget-checked. Blocking file IO:
/// call from spawn_blocking.
pub fn validate_ipa_zip_budget_file(path: &Path) -> anyhow::Result<()> {
    let file = std::fs::File::open(path)?;
    let mut archive = zip::ZipArchive::new(std::io::BufReader::new(file))
        .map_err(|e| anyhow::anyhow!("IPA is not a valid zip: {e}"))?;
    validate_zip_budget(&mut archive)
}

fn validate_zip_budget<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> anyhow::Result<()> {
    const MAX_ENTRIES: usize = 20_000;
    if archive.len() > MAX_ENTRIES {
        return Err(anyhow::anyhow!(
            "IPA has too many entries ({} > {MAX_ENTRIES})",
            archive.len()
        ));
    }
    let mut total_uncompressed: u64 = 0;
    let mut total_compressed: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| anyhow::anyhow!("zip entry {i}: {e}"))?;
        if entry.size() > IPA_ENTRY_UNCOMPRESSED_MAX {
            return Err(anyhow::anyhow!(
                "IPA entry {} too large ({} bytes)",
                entry.name(),
                entry.size()
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        total_compressed =
            total_compressed.saturating_add(entry.compressed_size());
        if total_uncompressed > IPA_TOTAL_UNCOMPRESSED_MAX {
            return Err(anyhow::anyhow!(
                "IPA total uncompressed size exceeds {} bytes budget",
                IPA_TOTAL_UNCOMPRESSED_MAX
            ));
        }
    }
    if total_uncompressed > 64 * 1024 * 1024
        && total_uncompressed
            > total_compressed.saturating_mul(100).max(64 * 1024 * 1024)
    {
        return Err(anyhow::anyhow!(
            "IPA compression ratio looks like a zip bomb"
        ));
    }
    Ok(())
}

pub fn read_ipa_info_file(path: &Path) -> anyhow::Result<IpaInfo> {
    let file = std::fs::File::open(path)?;
    read_ipa_info_from(std::io::BufReader::new(file))
}

fn read_ipa_info_from<R: std::io::Read + std::io::Seek>(reader: R) -> anyhow::Result<IpaInfo> {
    use std::io::Read;
    const MAX_INFO_PLIST: u64 = 4 * 1024 * 1024;
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| anyhow::anyhow!("IPA is not a valid zip: {e}"))?;

    // Total/entry byte budget before anything extracts the
    // package (zip-bomb guard), then find the top-level
    // Payload/<Something>.app/Info.plist.
    validate_zip_budget(&mut archive)?;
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

    let mut entry = archive
        .by_name(&info_name)
        .map_err(|e| anyhow::anyhow!("open {info_name}: {e}"))?;
    // Zip-bomb guards: declared size, compression ratio, and a hard
    // read cap regardless of what the header claims.
    if entry.size() > MAX_INFO_PLIST {
        return Err(anyhow::anyhow!("Info.plist too large ({} bytes)", entry.size()));
    }
    if entry.compressed_size() > 0
        && entry.size() > 1024 * 1024
        && entry.size() / entry.compressed_size().max(1) > 100
    {
        return Err(anyhow::anyhow!("Info.plist compression ratio looks like a zip bomb"));
    }
    let mut buf = Vec::new();
    entry
        .by_ref()
        .take(MAX_INFO_PLIST + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_INFO_PLIST {
        return Err(anyhow::anyhow!("Info.plist too large"));
    }

    let dict: plist::Dictionary =
        plist::from_bytes(&buf).map_err(|e| anyhow::anyhow!("parse Info.plist: {e}"))?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .ok_or_else(|| anyhow::anyhow!("CFBundleIdentifier missing"))?
        .to_string();
    if bundle_id.is_empty()
        || bundle_id.len() > 255
        || bundle_id.chars().any(|c| c.is_control())
    {
        return Err(anyhow::anyhow!("CFBundleIdentifier invalid"));
    }

    let display_name = dict
        .get("CFBundleDisplayName")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleName").and_then(|v| v.as_string()))
        .unwrap_or(&bundle_id)
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();

    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleVersion").and_then(|v| v.as_string()))
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());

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

/// SB-SRV-10 (scheduler path): pure snapshot comparison for the
/// under-lock account recheck.
fn scheduler_account_unchanged(
    snapshot_apple_id: &str,
    snapshot_team: Option<&str>,
    fresh_apple_id: &str,
    fresh_team: Option<&str>,
) -> bool {
    snapshot_apple_id == fresh_apple_id && snapshot_team == fresh_team
}

/// Reload the job's account by id after the queue/tunnel wait and
/// refuse to register/sign/refresh under a deleted or replaced
/// account. Returns the fresh session blob. Call only while
/// holding the portal lock, so the check and the Apple work that
/// follows are serialized against account deletion/switching
/// paths that take the same lock.
async fn reload_scheduler_account(
    pool: &SqlitePool,
    account_id: &str,
    snapshot_apple_id: &str,
    snapshot_team: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT apple_id, session_blob, team_id FROM apple_accounts WHERE id = ?",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| anyhow::anyhow!("account recheck failed: {e}"))?;
    let Some(row) = row else {
        return Err(anyhow::anyhow!(
            "account_changed: 排队期间 Apple 账号已删除，请重新触发刷新"
        ));
    };
    let fresh_apple_id: String = row.get("apple_id");
    let fresh_team: Option<String> = row.get("team_id");
    if !scheduler_account_unchanged(
        snapshot_apple_id,
        snapshot_team,
        &fresh_apple_id,
        fresh_team.as_deref(),
    ) {
        return Err(anyhow::anyhow!(
            "account_changed: 排队期间 Apple 账号已变化，请重新触发刷新"
        ));
    }
    Ok(row.get::<Vec<u8>, _>("session_blob"))
}

#[allow(clippy::too_many_arguments)]
pub async fn install_ipa(
    pool: &SqlitePool,
    crypto: &Crypto,
    account_id: &str,
    apple_id: &str,
    // Snapshot session blob, superseded by the under-lock reload
    // (SB-SRV-10); kept in the signature for call-site symmetry.
    _encrypted_spd: &[u8],
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
    device_name: &str,
    device_udid: &str,
    encrypted_pairing: &[u8],
    ipa_path: &str,
    anisette_url: &str,
    confirm_cert_risk: bool,
    preferred_team_id: Option<&str>,
    progress_cb: impl Fn(u64, &'static str) + Send + 'static,
) -> anyhow::Result<String> {
    // Device tunnel first (no portal lock): an unreachable device
    // must not queue behind / block Apple-portal operations.
    // Zip total-byte budget before extraction/signing.
    {
        let path = PathBuf::from(ipa_path);
        tokio::task::spawn_blocking(move || validate_ipa_zip_budget_file(&path))
            .await
            .map_err(|e| anyhow::anyhow!("zip budget task panicked: {e}"))??;
    }
    ensure_device_address(device_ip, mdns_ip)?;
    progress_cb(5, "connecting");
    let pairing_bytes = crypto
        .decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(device_udid),
            encrypted_pairing,
        )
        .map_err(|_| anyhow::anyhow!("Failed to decrypt pairing file"))?;
    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_port, &pairing_bytes, device_udid).await?;
    progress_cb(15, "signing");

    // Portal segment only: session, team, device registration,
    // signing. The lock is dropped before zipping/upload/install.
    // SB-SRV-03: the whole segment (incl. every Apple call inside
    // sign_app, which has no dependency-level timeout) is bounded
    // by this 20-minute stage deadline; on expiry the future is
    // dropped and the guard released. A timed-out sign may already
    // have revoked/created a certificate remotely — the scheduler
    // must surface the failure, not immediately re-sign blindly.
    let isolated = {
        let _portal_guard = acquire_portal_lock().await?;
        // SB-SRV-10: snapshot predates the device-tunnel + portal
        // queue waits; recheck under the lock and sign with the
        // fresh session blob, never a deleted/replaced account.
        let fresh_spd =
            reload_scheduler_account(pool, account_id, apple_id, preferred_team_id).await?;
        let encrypted_spd = &fresh_spd;
        stage(20 * 60, "sign app", async {
            let db_storage =
                DbStorage::load(pool.clone(), &account_storage_prefix(apple_id), crypto)
                    .await
                    .map_err(|e| anyhow::anyhow!("Storage load failed: {e}"))?;
            let dev_session =
                get_dev_session(pool, apple_id, encrypted_spd, crypto, anisette_url).await?;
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
                    // Extensions reuse the main App ID/profile
                    // (AltStore useMainProfile style): no extra
                    // App IDs burned on appex bundles.
                    .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
                        ExtensionsBehavior::ReuseMain,
                    ))
                    .build();
            let teams = sideloader
                .get_dev_session()
                .list_teams()
                .await
                .map_err(|e| anyhow::anyhow!("list_teams failed: {e}"))?;
            let team = pick_team_checked(teams, preferred_team_id)?;
            sideloader
                .get_dev_session()
                .ensure_device_registered(
                    &team,
                    device_name,
                    device_udid,
                    isideload::dev::device_type::DeveloperDeviceType::Ios,
                )
                .await
                .map_err(|e| anyhow::anyhow!("ensure_device_registered failed: {e}"))?;
            info!("Signing {ipa_path}");
            let (signed_path, _special) = sideloader
                .sign_app(
                    PathBuf::from(ipa_path),
                    Some(team),
                    None::<fn(f32) -> std::future::Ready<()>>,
                    // Embedded pairing (AltStore-style): special
                    // apps get the pairing file + UDID baked in.
                    Some(&pairing_bytes),
                    Some(device_udid),
                )
                .await
                .map_err(|e| anyhow::anyhow!("sign_app failed: {e}"))?;
            // Isolate BEFORE the portal guard drops: extraction
            // uses a deterministic same-name dir, so the rename
            // must be atomic with sign_app under the portal lock.
            // Isolating after releasing it let a concurrent
            // same-name sign extract over (or rename away) this
            // job's tree in the gap.
            Ok::<_, anyhow::Error>(isolate_extracted_app(&signed_path))
        })
        .await?
    };

    let (signed_path, extracted_root) = isolated;
    let result = install_signed_app(
        &signed_path, &mut handle, &mut handshake, progress_cb,
    )
    .await;
    if let Some(root) = extracted_root {
        let _ = tokio::fs::remove_dir_all(root).await;
    }
    result
}

async fn install_signed_app(
    signed_path: &Path,
    handle: &mut tcp::handle::AdapterHandle,
    handshake: &mut RsdHandshake,
    progress_cb: impl Fn(u64, &'static str) + Send + 'static,
) -> anyhow::Result<String> {
    let signed_path = signed_path.to_path_buf();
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
        .to_string_lossy()
        .to_string();
    let ipa_name = format!("{}.ipa", app_name.trim_end_matches(".app"));
    let afc_path = format!("PublicStaging/{}", ipa_name);

    info!("Zipping {} into {}", app_name, ipa_name);
    progress_cb(70, "zipping");
    // Next to the signed bundle (data volume), not env temp_dir:
    // in the container /tmp is a 512MB tmpfs and a large IPA zip
    // would eat RAM / fail outright.
    let tmp_ipa = signed_path
        .parent()
        .map(|p| p.join(format!("sb-install-{}.ipa", uuid::Uuid::new_v4())))
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("sb-install-{}.ipa", uuid::Uuid::new_v4()))
        });
    let ipa_size = match tokio::task::spawn_blocking({
        let signed_path = signed_path.clone();
        let tmp_ipa = tmp_ipa.clone();
        move || create_ipa_file(&signed_path, &tmp_ipa)
    })
    .await
    .map_err(|e| anyhow::anyhow!("zip task panicked: {e}"))
    .and_then(|r| r)
    {
        Ok(size) => size,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_ipa).await;
            return Err(e);
        }
    };
    info!("IPA size: {} B", ipa_size);

    let upload_result = stage(15 * 60, "AFC upload + install", async {
        info!("Connecting AFC");
        let mut afc = AfcClient::connect_rsd(handle, handshake)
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
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut file = tokio::fs::File::open(&tmp_ipa).await?;
            let total = ipa_size.max(1);
            let mut buf = vec![0u8; 1024 * 1024];
            let mut written = 0u64;
            let mut last_pct = 0u64;
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                fh.write_all(&buf[..n])
                    .await
                    .map_err(|e| anyhow::anyhow!("AFC write {afc_path} failed: {e}"))?;
                written += n as u64;
                let pct = written * 90 / total;
                if pct > last_pct {
                    info!("AFC upload: {}%", pct);
                    // 总进度口径：连接/签名占前 70，上传 70-90，安装 90-100。
                    progress_cb(70 + pct * 20 / 90, "uploading");
                    last_pct = pct;
                }
            }
        }
        fh.close()
            .await
            .map_err(|e| anyhow::anyhow!("AFC close {afc_path} failed: {e:?}"))?;
        drop(afc);

        info!("Connecting InstallationProxy");
        let mut instproxy = InstallationProxyClient::connect_rsd(handle, handshake)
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
                afc_path.clone(),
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
        Ok::<_, anyhow::Error>(())
    })
    .await;
    let _ = tokio::fs::remove_file(&tmp_ipa).await;
    upload_result?;

    info!("Install complete");
    Ok(real_bundle_id)
}

#[allow(clippy::too_many_arguments)]
pub async fn refresh_provisioning_profile(
    pool: &SqlitePool,
    crypto: &Crypto,
    account_id: &str,
    apple_id: &str,
    // Snapshot session blob, superseded by the under-lock reload
    // (SB-SRV-10); kept in the signature for call-site symmetry.
    _encrypted_spd: &[u8],
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_port: u16,
    device_udid: &str,
    encrypted_pairing: &[u8],
    bundle_id: &str,
    anisette_url: &str,
    preferred_team_id: Option<&str>,
) -> anyhow::Result<()> {
    // 没地址先说清，不先跑一遍 Apple 门户再因空 IP 失败。
    ensure_device_address(device_ip, mdns_ip)?;
    // Portal segment under the lock; device segment after dropping it.
    // SB-SRV-03: explicit 5-minute total for the Apple segment.
    let profile = {
        let _portal_guard = acquire_portal_lock().await?;
        // SB-SRV-10: same under-lock recheck as install_ipa.
        let fresh_spd =
            reload_scheduler_account(pool, account_id, apple_id, preferred_team_id).await?;
        let encrypted_spd = &fresh_spd;
        stage(5 * 60, "download provisioning profile", async {
            let mut dev_session =
                get_dev_session(pool, apple_id, encrypted_spd, crypto, anisette_url).await?;
            let teams = dev_session
                .list_teams()
                .await
                .map_err(|e| anyhow::anyhow!("list_teams failed: {e}"))?;
            let team = pick_team_checked(teams, preferred_team_id)?;
            let app_ids = dev_session
                .list_app_ids(
                    &team,
                    isideload::dev::device_type::DeveloperDeviceType::Ios,
                )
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
            dev_session
                .download_team_provisioning_profile(
                    &team,
                    &app_id,
                    isideload::dev::device_type::DeveloperDeviceType::Ios,
                )
                .await
                .map_err(|e| anyhow::anyhow!("download_team_provisioning_profile failed: {e}"))
        })
        .await?
    };

    let pairing_bytes = crypto
        .decrypt_with_context(
            &crate::server::crypto::ctx_device_pairing(device_udid),
            encrypted_pairing,
        )
        .map_err(|_| anyhow::anyhow!("Failed to decrypt pairing file"))?;

    stage(5 * 60, "install provisioning profile", async {
        let (mut handle, mut handshake) =
            open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_port, &pairing_bytes, device_udid).await?;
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
        Ok::<_, anyhow::Error>(())
    })
    .await?;

    info!("Refresh complete");
    Ok(())
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn empty_manual_ip_falls_back_without_format_error() {
        assert_eq!(
            device_address_candidates("", Some("192.168.1.50")),
            vec!["192.168.1.50"]
        );
        assert_eq!(
            device_address_candidates("not-an-ip", Some("100.64.1.2")),
            vec!["100.64.1.2"]
        );
        assert!(ensure_device_address("", Some("192.168.1.50")).is_ok());
        let err = ensure_device_address("", None).unwrap_err().to_string();
        assert!(err.contains("自动上报"), "{err}");
        assert!(!err.contains("格式不对"), "{err}");
    }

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
    fn isolate_extracted_app_renames_and_maps_suffix() {
        let base = std::env::temp_dir().join(format!(
            "sb-isolate-test-{}",
            uuid::Uuid::new_v4()
        ));
        let app = base.join("Foo_extracted/Payload/Foo.app");
        std::fs::create_dir_all(&app).unwrap();
        let (isolated, root) = isolate_extracted_app(&app);
        let root = root.expect("cleanup root");
        assert!(isolated.ends_with("Payload/Foo.app"));
        assert!(isolated.is_dir());
        assert!(!base.join("Foo_extracted").exists());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        // No _extracted ancestor: untouched, no cleanup root.
        let plain = base.join("Payload/Foo.app");
        let (same, none) = isolate_extracted_app(&plain);
        assert_eq!(same, plain);
        assert!(none.is_none());
    }

    #[test]
    fn identities_carry_distinct_nonzero_serials() {
        let mut seen = std::collections::HashSet::new();
        for attempt in 1..=LOGIN_MAX_ATTEMPTS {
            let id = login_identity_for_attempt(attempt, None);
            let serial = id.serial_number.expect("serial present");
            assert!(serial.chars().any(|c| c != '0'));
            assert!(seen.insert(serial), "serial reused at attempt {attempt}");
        }
        // Saved identity without a serial (pre-serial shape)
        // adopts a stable one; old JSON still deserializes.
        let old: LoginIdentity = serde_json::from_str(
            r#"{"client_info":"<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>","user_agent":"akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0"}"#,
        )
        .unwrap();
        assert!(old.serial_number.is_none());
        let adopted = login_identity_for_attempt(1, Some(&old));
        assert_eq!(adopted.serial_number.as_deref(), Some("C02000010001"));
        assert_eq!(pairing_port(49152), 49152);
        assert_eq!(pairing_port(62078), 62078);
        assert_eq!(pairing_port(0), DEFAULT_PAIRING_PORT);
        assert_eq!(pairing_port(-1), DEFAULT_PAIRING_PORT);
        assert_eq!(pairing_port(70000), DEFAULT_PAIRING_PORT);
    }

    #[test]
    fn masked_identity_hides_build_and_cfnetwork_detail() {
        let id = login_identity_for_attempt(1, None);
        let masked = mask_login_identity(1, &id);
        assert!(masked.client_info_masked.contains("MacBookPro17,1"));
        assert!(!masked.client_info_masked.contains("25C56"));
        assert!(!masked.user_agent_masked.contains("3860"));
        assert!(masked.user_agent_masked.contains("Darwin/25.2.0"));
    }
}

#[cfg(test)]
mod pairing_validation_tests {
    use super::*;

    fn plist_xml(entries: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>{entries}</dict></plist>"#
        )
        .into_bytes()
    }

    fn cert_entry(key: &str) -> String {
        format!(
            "<key>{key}</key><string>-----BEGIN CERTIFICATE-----{}-----END CERTIFICATE-----</string>",
            "A".repeat(80)
        )
    }

    fn private_key_entry(key: &str) -> String {
        format!(
            "<key>{key}</key><string>-----BEGIN PRIVATE KEY-----{}-----END PRIVATE KEY-----</string>",
            "B".repeat(80)
        )
    }

    /// All ten lockdown keys; `omit` drops one entry by key name.
    fn lockdown_entries(omit: Option<&str>) -> String {
        let entries = [
            "<key>WiFiMACAddress</key><string>aa:bb:cc:dd:ee:ff</string>".to_string(),
            "<key>SystemBUID</key><string>11111111-2222-3333-4444-555555555555</string>"
                .to_string(),
            "<key>HostID</key><string>66666666-7777-8888-9999-000000000000</string>".to_string(),
            cert_entry("RootCertificate"),
            cert_entry("HostCertificate"),
            cert_entry("DeviceCertificate"),
            private_key_entry("RootPrivateKey"),
            private_key_entry("HostPrivateKey"),
            "<key>EscrowBag</key><data>ZXNjcm93LWJhZy1ieXRlcw==</data>".to_string(),
            "<key>UDID</key><string>00008110-001A2B3C4D5E6F70</string>".to_string(),
        ];
        entries
            .iter()
            .filter(|e| omit.map(|k| !e.starts_with(&format!("<key>{k}</key>"))).unwrap_or(true))
            .cloned()
            .collect()
    }

    /// RemotePairing three required keys plus the legitimate extra
    /// alt_irk. private_key is 32 bytes of 0x02; public_key is the
    /// ed25519 basepoint (a valid verifying key).
    fn rp_entries(omit: Option<&str>) -> String {
        let entries = [
            "<key>private_key</key><data>AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=</data>"
                .to_string(),
            "<key>public_key</key><data>WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY=</data>"
                .to_string(),
            "<key>identifier</key><string>12345678-1234-1234-1234-1234567890AB</string>"
                .to_string(),
            "<key>alt_irk</key><data>BwcHBwcHBwcHBwcHBwcHBw==</data>".to_string(),
        ];
        entries
            .iter()
            .filter(|e| omit.map(|k| !e.starts_with(&format!("<key>{k}</key>"))).unwrap_or(true))
            .cloned()
            .collect()
    }

    #[test]
    fn lockdown_full_ten_keys_passes() {
        let bytes = plist_xml(&lockdown_entries(None));
        assert!(validate_lockdown_pairing_bytes(&bytes).is_ok());
    }

    #[test]
    fn lockdown_without_escrow_bag_and_udid_passes() {
        // idevice models both as Option (EscrowBag absent on Apple
        // Watch); requiring them would reject legitimate files.
        let entries = lockdown_entries(Some("EscrowBag"));
        let bytes = plist_xml(&entries.replace(
            "<key>UDID</key><string>00008110-001A2B3C4D5E6F70</string>",
            "",
        ));
        assert!(validate_lockdown_pairing_bytes(&bytes).is_ok());
    }

    #[test]
    fn lockdown_missing_required_key_rejected() {
        for key in [
            "RootCertificate",
            "HostCertificate",
            "DeviceCertificate",
            "HostPrivateKey",
        ] {
            let bytes = plist_xml(&lockdown_entries(Some(key)));
            let err = validate_lockdown_pairing_bytes(&bytes)
                .expect_err(&format!("missing {key} must be rejected"));
            assert!(
                err.to_string().contains(key),
                "error for missing {key} should name it: {err}"
            );
        }
    }

    #[test]
    fn lockdown_without_optional_keys_passes() {
        // No real-device evidence every helper record carries
        // these; absence must not reject the upload.
        for key in ["WiFiMACAddress", "SystemBUID", "HostID", "RootPrivateKey"] {
            let bytes = plist_xml(&lockdown_entries(Some(key)));
            assert!(
                validate_lockdown_pairing_bytes(&bytes).is_ok(),
                "missing optional {key} must pass"
            );
        }
        // All four absent at once (minimal helper record: certs +
        // host key only, plus EscrowBag/UDID dropped too).
        let mut entries = lockdown_entries(None);
        for key in [
            "WiFiMACAddress",
            "SystemBUID",
            "HostID",
            "RootPrivateKey",
            "EscrowBag",
            "UDID",
        ] {
            let bytes = plist_xml(&lockdown_entries(Some(key)));
            assert!(validate_lockdown_pairing_bytes(&bytes).is_ok());
            entries = entries.replace(
                &format!("<key>{key}</key>"),
                &format!("<key>Absent{key}</key>"),
            );
        }
        // Renamed-away optional keys are just extra keys; the
        // required certs/host key still carry the file. (The
        // renamed RootPrivateKey value is inert extra data.)
        assert!(validate_lockdown_pairing_bytes(&plist_xml(&entries)).is_ok());
    }

    #[test]
    fn lockdown_ill_typed_optional_key_rejected() {
        // Present-but-ill-typed optional keys still fail.
        for (key, bad) in [
            ("WiFiMACAddress", "<key>WiFiMACAddress</key><integer>7</integer>"),
            ("SystemBUID", "<key>SystemBUID</key><string> </string>"),
            ("HostID", "<key>HostID</key><integer>7</integer>"),
            (
                "RootPrivateKey",
                "<key>RootPrivateKey</key><string>junk</string>",
            ),
        ] {
            let entries = lockdown_entries(Some(key)) + bad;
            let bytes = plist_xml(&entries);
            assert!(
                validate_lockdown_pairing_bytes(&bytes).is_err(),
                "ill-typed optional {key} must be rejected"
            );
        }
        let entries = lockdown_entries(Some("EscrowBag"))
            + "<key>EscrowBag</key><integer>7</integer>";
        let bytes = plist_xml(&entries);
        assert!(validate_lockdown_pairing_bytes(&bytes).is_err());
    }

    #[test]
    fn rp_three_keys_plus_alt_irk_passes() {
        let bytes = plist_xml(&rp_entries(None));
        assert!(validate_pairing_bytes(&bytes).is_ok());
    }

    #[test]
    fn rp_missing_required_key_rejected() {
        for key in RP_REQUIRED_KEYS {
            let bytes = plist_xml(&rp_entries(Some(key)));
            assert!(
                validate_pairing_bytes(&bytes).is_err(),
                "missing {key} must be rejected"
            );
        }
    }

    #[test]
    fn dual_protocol_file_rejected_both_ways() {
        let bytes = plist_xml(&(lockdown_entries(None) + &rp_entries(None)));
        let err = validate_lockdown_pairing_bytes(&bytes)
            .expect_err("dual-protocol file must be rejected as lockdown");
        assert!(err.to_string().contains("ambiguous"), "{err}");
        let err = validate_pairing_bytes(&bytes)
            .expect_err("dual-protocol file must be rejected as rppairing");
        assert!(err.to_string().contains("ambiguous"), "{err}");
    }

    #[test]
    fn wrong_declared_type_rejected() {
        let lockdown = plist_xml(&lockdown_entries(None));
        assert!(validate_pairing_bytes(&lockdown).is_err());
        let rp = plist_xml(&rp_entries(None));
        assert!(validate_lockdown_pairing_bytes(&rp).is_err());
    }

    // Fixture UDID embedded by lockdown_entries.
    const FIXTURE_UDID: &str = "00008110-001A2B3C4D5E6F70";

    #[test]
    fn lockdown_embedded_udid_matching_declared_passes() {
        let bytes = plist_xml(&lockdown_entries(None));
        assert!(validate_lockdown_pairing_bytes_for_udid(&bytes, FIXTURE_UDID).is_ok());
        // Case and hyphen spelling differences are the same device.
        assert!(
            validate_lockdown_pairing_bytes_for_udid(&bytes, "00008110001a2b3c4d5e6f70")
                .is_ok()
        );
        assert!(check_embedded_udid_matches(&bytes, " 00008110-001a2b3c4d5e6f70 ").is_ok());
    }

    #[test]
    fn lockdown_embedded_udid_mismatch_rejected() {
        let bytes = plist_xml(&lockdown_entries(None));
        let err = validate_lockdown_pairing_bytes_for_udid(&bytes, "00008110-001A2B3C4D5E6F71")
            .expect_err("another device's lockdown file must be rejected");
        assert!(err.to_string().contains("does not match"), "{err}");
        // Error must not echo either UDID.
        assert!(!err.to_string().contains(FIXTURE_UDID), "{err}");
        assert!(check_embedded_udid_matches(&bytes, "00008110-001A2B3C4D5E6F71").is_err());
    }

    #[test]
    fn lockdown_without_udid_key_not_rejected_by_cross_check() {
        let bytes = plist_xml(&lockdown_entries(Some("UDID")));
        assert!(validate_lockdown_pairing_bytes_for_udid(&bytes, FIXTURE_UDID).is_ok());
        assert!(check_embedded_udid_matches(&bytes, FIXTURE_UDID).is_ok());
        // RemotePairing files carry no UDID key either.
        let rp = plist_xml(&rp_entries(None));
        assert!(check_embedded_udid_matches(&rp, FIXTURE_UDID).is_ok());
    }

    #[test]
    fn embedded_udid_ill_typed_rejected() {
        let entries = lockdown_entries(Some("UDID")) + "<key>UDID</key><integer>7</integer>";
        let bytes = plist_xml(&entries);
        assert!(validate_lockdown_pairing_bytes_for_udid(&bytes, FIXTURE_UDID).is_err());
        assert!(check_embedded_udid_matches(&bytes, FIXTURE_UDID).is_err());
    }

    fn make_zip(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        use std::io::Write as _;
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                zip.start_file(*name, options).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn zip_budget_rejects_ratio_bomb_and_declared_oversize() {
        // 80MB of zeros deflates to almost nothing: ratio bomb.
        let bomb = make_zip(&[("Payload/X.app/big", vec![0u8; 80 * 1024 * 1024])]);
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(bomb)).unwrap();
        let err = validate_zip_budget(&mut archive).unwrap_err();
        assert!(err.to_string().contains("zip bomb"), "{err}");

        // Declared total over budget (central-directory sizes
        // patched, as a crafted package would present them;
        // each entry stays under the per-entry cap so the
        // total budget is what fires).
        let mut bytes = make_zip(&[
            ("Payload/X.app/a", b"hello".to_vec()),
            ("Payload/X.app/b", b"world".to_vec()),
        ]);
        let declared = (IPA_TOTAL_UNCOMPRESSED_MAX / 2 + 1) as u32;
        let mut patched = 0;
        let mut from = 0;
        while let Some(rel) = bytes[from..]
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
        {
            let cd = from + rel;
            bytes[cd + 24..cd + 28]
                .copy_from_slice(&declared.to_le_bytes());
            patched += 1;
            from = cd + 4;
        }
        assert_eq!(patched, 2);
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        let err = validate_zip_budget(&mut archive).unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");

        // A normal small package passes.
        let ok = make_zip(&[("Payload/X.app/a", b"hello".to_vec())]);
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(ok)).unwrap();
        assert!(validate_zip_budget(&mut archive).is_ok());
    }

    #[test]
    fn udids_match_normalizes_case_and_hyphens_only() {
        assert!(udids_match(FIXTURE_UDID, "00008110001a2b3c4d5e6f70"));
        assert!(!udids_match(FIXTURE_UDID, "00008110-001A2B3C4D5E6F71"));
        assert!(!udids_match("", ""));
        assert!(!udids_match(FIXTURE_UDID, ""));
    }
}

#[cfg(test)]
mod srv10_scheduler_account_tests {
    use super::scheduler_account_unchanged;

    #[test]
    fn unchanged_only_for_same_apple_and_team() {
        assert!(scheduler_account_unchanged(
            "me@example.com",
            Some("TEAM1"),
            "me@example.com",
            Some("TEAM1")
        ));
        assert!(!scheduler_account_unchanged(
            "me@example.com",
            Some("TEAM1"),
            "other@example.com",
            Some("TEAM1")
        ));
        assert!(!scheduler_account_unchanged(
            "me@example.com",
            Some("TEAM1"),
            "me@example.com",
            Some("TEAM2")
        ));
        assert!(!scheduler_account_unchanged(
            "me@example.com",
            Some("TEAM1"),
            "me@example.com",
            None
        ));
        assert!(scheduler_account_unchanged(
            "me@example.com",
            None,
            "me@example.com",
            None
        ));
    }
}
