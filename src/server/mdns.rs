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

    let daemon = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            warn!("mDNS: failed to start ServiceDaemon: {e}");
            return;
        }
    };

    let iface = state.config.discovery.mdns_interface.trim();
    if !iface.is_empty() {
        if let Err(e) = daemon.enable_interface(iface) {
            warn!("mDNS: enable_interface({iface}) failed: {e}");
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
                handle_resolved(&state, &info).await;
            }
            ServiceEvent::SearchStarted(_)
            | ServiceEvent::ServiceFound(_, _)
            | ServiceEvent::ServiceRemoved(_, _)
            | ServiceEvent::SearchStopped(_) => {}
        }
    }

    warn!("mDNS: event channel closed, discovery task exiting");
}

async fn handle_resolved(state: &AppState, info: &mdns_sd::ServiceInfo) {
    let identifier = match info.get_property_val_str("identifier") {
        Some(s) => s,
        None => return,
    };
    let auth_tag = match info.get_property_val_str("authTag") {
        Some(s) => s,
        None => return,
    };

    let ip = match pick_ip(info) {
        Some(ip) => ip,
        None => {
            debug!("mDNS: {} has no usable address", info.get_fullname());
            return;
        }
    };

    let devices = match db::list_devices(&state.db).await {
        Ok(d) => d,
        Err(e) => {
            warn!("mDNS: failed to list devices: {e}");
            return;
        }
    };

    for device in devices {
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

        let rpf = match RpPairingFile::from_bytes(&pairing_bytes) {
            Ok(f) => f,
            Err(e) => {
                debug!("mDNS: parse pairing for {} failed: {e:?}", device.id);
                continue;
            }
        };

        let Some(alt_irk) = rpf.alt_irk() else {
            continue;
        };

        if !PeerDevice::validate_auth_tag(alt_irk, identifier, auth_tag) {
            continue;
        }

        let ip_str = ip.to_string();
        if device.mdns_ip.as_deref() == Some(ip_str.as_str()) {
            // Same IP as last time (already handshake-verified when
            // first stored); just bump mdns_seen_at.
            if let Err(e) = db::update_device_mdns_ip(&state.db, &device.id, &ip_str).await {
                warn!("mDNS: update for {} failed: {e}", device.id);
            }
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
            verify_and_store(state.clone(), device.id.clone(), ip, pairing_bytes);
        }
        return;
    }

    debug!("mDNS: no registered device matches identifier {identifier}");
}

fn pick_ip(info: &mdns_sd::ServiceInfo) -> Option<IpAddr> {
    let addrs: Vec<IpAddr> = info
        .get_addresses()
        .iter()
        .map(|a| auth::normalize_ip(*a))
        .collect();
    pick_ip_from(&addrs)
}

/// Prefer private IPv4, then CGNAT/tailnet, then ULA IPv6, then
/// public; link-local/multicast/unspecified are never usable for a
/// stored device address.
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
                } else if v4.is_private() || v4.is_loopback() {
                    Some(0)
                } else if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) {
                    Some(1)
                } else {
                    Some(3)
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unicast_link_local() || v6.is_multicast() || v6.is_unspecified() {
                    None
                } else if (v6.segments()[0] & 0xfe00) == 0xfc00 || v6.is_loopback() {
                    Some(2)
                } else {
                    Some(4)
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
fn verify_and_store(state: AppState, device_id: String, ip: IpAddr, pairing: Vec<u8>) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static INFLIGHT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let inflight = INFLIGHT.get_or_init(|| Mutex::new(HashSet::new()));
    {
        let mut set = inflight.lock().unwrap_or_else(|p| p.into_inner());
        if !set.insert(device_id.clone()) {
            return;
        }
    }
    tokio::spawn(async move {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            sideload::verify_pairing_at(&ip.to_string(), &pairing),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                if let Err(e) =
                    db::update_device_mdns_ip(&state.db, &device_id, &ip.to_string()).await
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
        inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&device_id);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_ip_prefers_private_and_filters_link_local() {
        let public: IpAddr = "203.0.113.9".parse().unwrap();
        let private: IpAddr = "192.168.1.50".parse().unwrap();
        let link: IpAddr = "169.254.1.2".parse().unwrap();
        assert_eq!(pick_ip_from(&[public, private]), Some(private));
        assert_eq!(pick_ip_from(&[link, public]), Some(public));
        assert_eq!(pick_ip_from(&[link]), None);
        let ula: IpAddr = "fd00::1".parse().unwrap();
        assert_eq!(pick_ip_from(&[public, ula]), Some(ula));
    }
}
