//! mDNS discovery for `_remotepairing._tcp.local.`
//!
//! This task keeps a `ServiceDaemon` browsing in the background and writes
//! the LAN-resolved IP back to `devices.mdns_ip` whenever a match is found.

use std::net::IpAddr;

use idevice::remote_pairing::{PeerDevice, RpPairingFile};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use tracing::{debug, info, warn};

use crate::server::{auth, crypto, db, sideload, state::AppState};

const SERVICE_TYPE: &str = "_remotepairing._tcp.local.";

pub async fn run_mdns(state: AppState) {
    if !state.config.discovery.mdns_enabled {
        info!("mDNS discovery disabled in config");
        return;
    }
    // Restart on failure: a daemon that failed to start, a browse
    // error, or a closed event channel must not silently end
    // discovery for the life of the process. Backoff keeps a
    // permanently broken interface from spinning.
    loop {
        run_mdns_once(&state).await;
        warn!("mDNS: discovery stopped, restarting in 30s");
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

async fn run_mdns_once(state: &AppState) {
    let daemon = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            warn!("mDNS: failed to start ServiceDaemon: {e}");
            return;
        }
    };

    let iface = state.config.discovery.mdns_interface.trim();
    if !iface.is_empty() {
        // SB-SRV-18: a configured interface that cannot be
        // enabled must not silently widen discovery to every
        // interface. Fail this round; run_mdns restarts with
        // backoff and the operator sees the error. Note
        // enable_interface only adds an interface in mdns-sd;
        // it does not disable others — README documents that
        // mdns_interface is a hint, not a restriction.
        if let Err(e) = daemon.enable_interface(iface) {
            warn!("mDNS: enable_interface({iface}) failed: {e}; not browsing unrestricted");
            return;
        }
    }

    let receiver = match daemon.browse(SERVICE_TYPE) {
        Ok(r) => r,
        Err(e) => {
            warn!("mDNS: browse({SERVICE_TYPE}) failed: {e}");
            return;
        }
    };

    info!("mDNS: browsing {SERVICE_TYPE}");

    while let Ok(event) = receiver.recv_async().await {
        match event {
            ServiceEvent::ServiceResolved(info) => {
                handle_resolved(state, &info).await;
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                // The device stopped announcing: drop its stored
                // mDNS IP so refresh does not chase a stale address.
                let device_id = fullname_devices()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&fullname);
                if let Some(device_id) = device_id {
                    if let Err(e) =
                        db::clear_device_mdns(&state.db, &device_id).await
                    {
                        warn!("mDNS: clear for {device_id} failed: {e}");
                    }
                }
            }
            ServiceEvent::SearchStarted(_)
            | ServiceEvent::ServiceFound(_, _)
            | ServiceEvent::SearchStopped(_) => {}
        }
    }

    warn!("mDNS: event channel closed, discovery task exiting");
}

/// fullname -> device id for ServiceRemoved cleanup.
fn fullname_devices(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
    static MAP: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, String>>,
    > = std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Decrypted pairing + alt_irk per device, invalidated when the
/// stored pairing blob changes (hash-keyed). Announcement floods
/// must not re-decrypt every device's pairing each time.
struct CachedPairing {
    blob_hash: [u8; 32],
    pairing_bytes: Vec<u8>,
    alt_irk: Option<Vec<u8>>,
}

fn pairing_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, CachedPairing>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, CachedPairing>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Recent (identifier, authTag, ip) announcements, for flood dedupe.
fn recent_announcements(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static RECENT: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    RECENT.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

async fn handle_resolved(state: &AppState, info: &mdns_sd::ServiceInfo) {
    let identifier = match info.get_property_val_str("identifier") {
        Some(s) if !s.is_empty() && s.len() <= 256 => s,
        _ => return,
    };
    let auth_tag = match info.get_property_val_str("authTag") {
        Some(s) if !s.is_empty() && s.len() <= 256 => s,
        _ => return,
    };

    // Pairing port from the SRV record; announcements without a
    // usable port fall back to the default.
    let port = match info.get_port() {
        0 => sideload::DEFAULT_PAIRING_PORT,
        p => p,
    };
    let ip = match pick_ip(info) {
        Some(ip) => ip,
        None => {
            debug!("mDNS: {} has no usable address", info.get_fullname());
            return;
        }
    };

    // Flood dedupe: the same announcement repeated within 30s is
    // processed once.
    {
        let key = format!("{identifier}|{auth_tag}|{ip}|{port}");
        let now = std::time::Instant::now();
        let mut recent = recent_announcements()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        recent.retain(|_, at| now.duration_since(*at).as_secs() < 30);
        if recent.contains_key(&key) {
            return;
        }
        if recent.len() >= 512 {
            // Full: drop this announcement instead of evicting the
            // oldest entry. Eviction let a flood of junk keys push
            // out real ones and then replay them past dedupe (each
            // replay costs a device-list query + authTag checks);
            // dropping caps processing at 512 announcements per
            // 30s window and real devices re-announce, so a
            // legitimate new address is picked up next window.
            return;
        }
        recent.insert(key, now);
    }

    let devices = match db::list_devices(&state.db).await {
        Ok(d) => d,
        Err(e) => {
            warn!("mDNS: failed to list devices: {e}");
            return;
        }
    };

    // Drop cached plaintext pairing for deleted devices.
    {
        let live: std::collections::HashSet<&str> =
            devices.iter().map(|d| d.id.as_str()).collect();
        pairing_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|id, _| live.contains(id.as_str()));
        fullname_devices()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, id| live.contains(id.as_str()));
    }
    for device in devices {
        use sha2::Digest;
        let blob_hash: [u8; 32] =
            sha2::Sha256::digest(&device.pairing_blob).into();
        let cached = {
            let cache = pairing_cache().lock().unwrap_or_else(|p| p.into_inner());
            cache.get(&device.id).and_then(|c| {
                if c.blob_hash == blob_hash {
                    Some((c.pairing_bytes.clone(), c.alt_irk.clone()))
                } else {
                    None
                }
            })
        };
        let (pairing_bytes, alt_irk) = match cached {
            Some(v) => v,
            None => {
                let pairing_bytes = match state.crypto.decrypt_with_context(
                    &crypto::ctx_device_pairing(&device.udid),
                    &device.pairing_blob,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        debug!("mDNS: decrypt pairing for {} failed: {e}", device.id);
                        continue;
                    }
                };
                let alt_irk = match RpPairingFile::from_bytes(&pairing_bytes) {
                    Ok(rpf) => rpf.alt_irk().map(|k| k.to_vec()),
                    Err(e) => {
                        debug!("mDNS: parse pairing for {} failed: {e:?}", device.id);
                        None
                    }
                };
                pairing_cache()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(
                        device.id.clone(),
                        CachedPairing {
                            blob_hash,
                            pairing_bytes: pairing_bytes.clone(),
                            alt_irk: alt_irk.clone(),
                        },
                    );
                (pairing_bytes, alt_irk)
            }
        };

        let Some(alt_irk) = alt_irk.as_deref() else {
            continue;
        };

        if !PeerDevice::validate_auth_tag(alt_irk, identifier, auth_tag) {
            continue;
        }
        {
            // Fullname is announcer-controlled: a replayed valid
            // authTag under endless fullnames/IPs must not grow
            // this map without bound. Real devices are a handful.
            let mut map = fullname_devices()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if map.len() < 256 || map.contains_key(info.get_fullname()) {
                map.insert(info.get_fullname().to_string(), device.id.clone());
            }
        }

        let ip_str = ip.to_string();
        if device.mdns_ip.as_deref() == Some(ip_str.as_str())
            && sideload::pairing_port(device.port) == port
            && same_ip_recently_verified(device.mdns_seen_at, auth::now())
        {
            // Same IP, recently handshake-verified: nothing to do.
            // SB-SRV-18: mdns_seen_at is the *verified* time and
            // must NOT be bumped by an announcement — authTag is
            // replayable, so bumping it let a replay at least
            // hourly keep a stale address "recently verified"
            // forever and the handshake re-verification below
            // never ran. Announcement time and verified time are
            // separate; only verify_and_store refreshes the
            // stored timestamp.
            debug!("mDNS: {} still at {ip_str} (verified recently)", device.name);
        } else {
            // authTag is replayable: anyone who saw one announcement
            // can re-announce it from another address. A *changed*
            // IP is only persisted after a real remotepairing
            // handshake with the stored pairing succeeds at it.
            info!(
                "mDNS: matched {} ({}) at {}, verifying handshake before storing",
                device.name,
                auth::mask_tail(&device.udid),
                ip_str
            );
            verify_and_store(state.clone(), device.id.clone(), device.udid.clone(), ip, port, pairing_bytes);
        }
        return;
    }

    debug!("mDNS: no registered device matches identifier {identifier}");
}

/// Same-IP announcement may skip handshake re-verification only
/// while the stored address was handshake-verified within the
/// last hour. `seen_at` is written only by verify_and_store.
fn same_ip_recently_verified(seen_at: Option<i64>, now: i64) -> bool {
    seen_at.map(|seen| now - seen < 3600).unwrap_or(false)
}

fn pick_ip(info: &mdns_sd::ServiceInfo) -> Option<IpAddr> {
    let addrs: Vec<IpAddr> = info
        .get_addresses()
        .iter()
        .map(|a| auth::normalize_ip(*a))
        .collect();
    pick_ip_from(&addrs)
}

/// Only private IPv4, CGNAT/tailnet, and ULA IPv6 are usable for
/// a stored device address. Loopback and public addresses from an
/// announcement are never stored (spoofable / wrong interface).
fn pick_ip_from(addrs: &[IpAddr]) -> Option<IpAddr> {
    fn rank(ip: &IpAddr) -> Option<u8> {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                {
                    None
                } else if v4.is_private() {
                    Some(0)
                } else if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) {
                    Some(1)
                } else {
                    None
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unicast_link_local() || v6.is_multicast() || v6.is_unspecified() {
                    None
                } else if (v6.segments()[0] & 0xfe00) == 0xfc00 {
                    Some(2)
                } else {
                    None
                }
            }
        }
    }
    addrs
        .iter()
        .filter_map(|ip| rank(ip).map(|r| (r, *ip)))
        .min_by_key(|(r, _)| *r)
        .map(|(_, ip)| ip)
}

/// Handshake-verify a changed mDNS address in the background
/// (single-flight per device) and persist only on success.
fn verify_and_store(
    state: AppState,
    device_id: String,
    udid: String,
    ip: IpAddr,
    port: u16,
    pairing: Vec<u8>,
) {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    // SB-SRV-18 single-flight keeps the LATEST pending address:
    // dropping it meant a device that moved twice during one
    // verification kept the first (already stale) address.
    static INFLIGHT: OnceLock<Mutex<HashMap<String, Option<(IpAddr, u16, Vec<u8>)>>>> =
        OnceLock::new();
    let inflight = INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let mut map = inflight.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pending) = map.get_mut(&device_id) {
            *pending = Some((ip, port, pairing));
            return;
        }
        map.insert(device_id.clone(), None);
    }
    tokio::spawn(async move {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            sideload::verify_pairing_at(&ip.to_string(), port, &pairing, &udid),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                if let Err(e) =
                    db::update_device_mdns_endpoint(&state.db, &device_id, &ip.to_string(), port).await
                {
                    warn!("mDNS: verified update for {device_id} failed: {e}");
                } else {
                    info!("mDNS: handshake verified {device_id} at {ip}, stored");
                }
            }
            Ok(Err(e)) => {
                warn!(
                    "mDNS: handshake at {ip} for {device_id} failed, not storing: {}",
                    auth::redact_sensitive(&e)
                );
            }
            Err(_) => warn!("mDNS: handshake at {ip} for {device_id} timed out, not storing"),
        }
        let pending = inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&device_id)
            .flatten();
        if let Some((next_ip, next_port, next_pairing)) = pending {
            if next_ip != ip || next_port != port {
                verify_and_store(state, device_id, udid, next_ip, next_port, next_pairing);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv18_same_ip_skip_only_within_verified_hour() {
        assert!(same_ip_recently_verified(Some(10_000), 10_000 + 3599));
        assert!(!same_ip_recently_verified(Some(10_000), 10_000 + 3600));
        assert!(!same_ip_recently_verified(None, 10_000));
    }

    #[test]
    fn pick_ip_prefers_private_and_filters_link_local() {
        let public: IpAddr = "203.0.113.9".parse().unwrap();
        let private: IpAddr = "192.168.1.50".parse().unwrap();
        let link: IpAddr = "169.254.1.2".parse().unwrap();
        assert_eq!(pick_ip_from(&[public, private]), Some(private));
        assert_eq!(pick_ip_from(&[link, public]), None);
        assert_eq!(pick_ip_from(&[link]), None);
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(pick_ip_from(&[loopback]), None);
        assert_eq!(pick_ip_from(&[public]), None);
        let ula: IpAddr = "fd00::1".parse().unwrap();
        assert_eq!(pick_ip_from(&[public, ula]), Some(ula));
    }
}
