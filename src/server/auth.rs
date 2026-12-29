//! Device-token authentication for the SideBridge client API, plus the
//! request-channel classification every auth decision rests on.
//!
//! Channel model (H1 fix): the `Host` header never decides trust — a
//! public client can forge `Host: localhost`. Trust comes from the
//! TCP peer address, classified once in the gate middleware
//! (`normalize_channel`):
//!   - Peer is a trusted proxy (default: loopback; extend with
//!     `SIGNBRIDGE_TRUSTED_PROXIES` CIDRs): its X-Forwarded-* /
//!     Remote-* headers may be believed. The channel is "management"
//!     only when the forwarded client IP is in a management CIDR
//!     (loopback / tailnet by default, `SIGNBRIDGE_MANAGEMENT_CIDRS`)
//!     — that is Tailscale Serve. A public reverse proxy forwards a
//!     public client IP, so the channel is "public" and the portal
//!     login (admin password or proxy Remote-* identity) is required.
//!   - Peer is itself a management address (direct tailnet/loopback
//!     connection, no forwarded headers): "management".
//!   - Anything else, or forwarded headers from an untrusted peer:
//!     "public"; all identity/forwarded headers are stripped so a
//!     forged Remote-User can never reach a handler.
//! Handlers only ever see the middleware's `x-sb-channel` /
//! `x-sb-client-ip` stamps (client-supplied copies are stripped).
//!
//! Device tokens: issued by the onboarding wizard (bound to a UDID,
//! shown once, stored hashed, 365-day expiry, revocable; re-issuing
//! rotates). Required on every channel for the client API.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, OnceLock},
};

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::info;

use crate::server::state::AppState;

pub fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": redact_sensitive(&message.into()) } })),
    )
        .into_response()
}

/// Mask an email / Apple ID for client-facing payloads: `a***@example.com`.
/// Very short local parts reveal nothing at all.
pub fn mask_email(value: &str) -> String {
    match value.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
            if local.chars().count() <= 2 {
                format!("***@{domain}")
            } else {
                let first: String = local.chars().take(1).collect();
                format!("{first}***@{domain}")
            }
        }
        _ => mask_tail(value),
    }
}

/// Redact secrets from text that leaves the server (errors, diagnostics):
/// emails, bearer/password assignments, and token-like runs including
/// punctuation-joined tokens (`abc-def.ghi_jkl...`). Short codes
/// (e.g. -29004) survive; short secrets after Bearer/Basic or a
/// key= assignment do not.
pub fn redact_sensitive(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_was_auth_scheme = false;
    let mut prev_was_secret_key = false;
    for token in text.split_inclusive(|c: char| c.is_whitespace()) {
        let (word, ws) = match token.strip_suffix(|c: char| c.is_whitespace()) {
            Some(w) => (w, &token[w.len()..]),
            None => (token, ""),
        };
        if prev_was_auth_scheme && !word.is_empty() {
            // Even a short bearer/basic credential is a credential.
            let trail: String = word
                .chars()
                .rev()
                .take_while(|c| matches!(c, ',' | ';' | ')' | ']' | '}'))
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            out.push_str("***");
            out.push_str(&trail);
        } else if prev_was_secret_key && !word.is_empty() {
            // JSON value after `"password":` / `'token':`.
            let lead: String = word.chars().take_while(|c| matches!(c, '"' | '\'')).collect();
            let trail: String = word
                .chars()
                .rev()
                .take_while(|c| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}'))
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            out.push_str(&lead);
            out.push_str("***");
            out.push_str(&trail);
        } else {
            out.push_str(&redact_word(word));
        }
        out.push_str(ws);
        prev_was_auth_scheme = matches!(
            word.trim_end_matches(|c: char| !c.is_ascii_alphabetic())
                .to_ascii_lowercase()
                .as_str(),
            "bearer" | "basic"
        );
        prev_was_secret_key = is_secret_key_token(word);
    }
    out
}

/// True for a bare secret key token ending in `:`/`=`, quoted or not:
/// `"password":`, `'api_key':`, `token=`.
fn is_secret_key_token(word: &str) -> bool {
    let w = word.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '[' | '('));
    let Some(key) = w.strip_suffix([':', '=']) else {
        return false;
    };
    let key = key.trim_matches(|c| matches!(c, '"' | '\'')).to_ascii_lowercase();
    matches!(
        key.as_str(),
        "password" | "passwd" | "token" | "secret" | "authorization" | "cookie"
            | "api_key" | "apikey" | "access_token" | "refresh_token"
    )
}

fn redact_word(word: &str) -> String {
    // key=value / "key":"value" secrets, whatever the value looks like.
    let lower = word.to_lowercase();
    for key in ["password", "passwd", "token", "secret", "authorization", "cookie", "api_key", "apikey", "access_token", "refresh_token"] {
        for prefix in [key.to_string(), format!("\"{key}\""), format!("'{key}'")] {
            // Key may sit inside a JSON object token: {"password":"x"}
            let found = lower.find(&prefix).filter(|&at| {
                at == 0
                    || !lower[..at]
                        .chars()
                        .last()
                        .map(|c| c.is_ascii_alphanumeric() || c == '_')
                        .unwrap_or(false)
            });
            if let Some(at) = found {
                if let Some(pos) = word[at + prefix.len()..].find(|c| c == '=' || c == ':') {
                    let pos = at + prefix.len() + pos;
                    if pos <= at + prefix.len() + 2 {
                        // Keep a closing quote after the redaction.
                        let trail = if word.ends_with('"') || word.ends_with('\'') {
                            &word[word.len() - 1..]
                        } else {
                            ""
                        };
                        return format!("{}***{trail}", &word[..=pos]);
                    }
                }
            }
        }
    }
    // Trim surrounding punctuation for the checks, keep it in output.
    let start = word.find(|c: char| c.is_alphanumeric()).unwrap_or(word.len());
    let end = word.rfind(|c: char| c.is_alphanumeric()).map(|i| i + word[i..].chars().next().unwrap().len_utf8()).unwrap_or(start);
    if start >= end {
        return word.to_string();
    }
    let core = &word[start..end];
    if core.contains('@') && core.split('@').all(|p| !p.is_empty()) {
        return format!("{}{}{}", &word[..start], mask_email(core), &word[end..]);
    }
    let token_like = core.len() >= 12
        && core.chars().all(|c| c.is_ascii_alphanumeric() || "._~+/=-".contains(c))
        && core.chars().any(|c| c.is_ascii_digit())
        && core.chars().any(|c| c.is_ascii_alphabetic());
    if token_like {
        return format!("{}***{}", &word[..start], &word[end..]);
    }
    word.to_string()
}

pub fn hash_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Log-safe identifier: only the last four characters survive, and
/// short values (which the tail would reveal whole) reveal nothing.
pub fn mask_tail(value: &str) -> String {
    if value.chars().count() <= 8 {
        return "…".to_string();
    }
    let tail: String = value.chars().rev().take(4).collect();
    format!("…{}", tail.chars().rev().collect::<String>())
}

// ---------------------------------------------------------------------------
// Channel classification (peer-IP based; Host is never trusted)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(raw: &str) -> Option<Cidr> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let (addr, prefix) = match raw.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, p.parse::<u8>().ok()?),
            None => {
                let addr = raw.parse::<IpAddr>().ok()?;
                let prefix = if addr.is_ipv4() { 32 } else { 128 };
                (addr, prefix)
            }
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        Some(Cidr { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        let (a, b) = match (normalize_ip(self.addr), ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b)),
            // IPv4-mapped IPv6 peer against an IPv4 CIDR.
            (IpAddr::V4(a), IpAddr::V6(b)) => match b.to_ipv4_mapped() {
                Some(b4) => (u32::from(a) as u128, u32::from(b4) as u128),
                None => return false,
            },
            _ => return false,
        };
        let bits = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == 0 {
            return true;
        }
        let shift = bits - self.prefix as u32;
        (a >> shift) == (b >> shift)
    }
}

fn parse_cidr_list(env: &str, defaults: &[&str]) -> Vec<Cidr> {
    match std::env::var(env) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split(',')
            .map(|entry| {
                Cidr::parse(entry).unwrap_or_else(|| {
                    // Fail fast: silently dropping a typo'd CIDR would
                    // quietly change who counts as management/proxy.
                    panic!("{env} 含不合法 CIDR {entry:?}，请修正后重启")
                })
            })
            .collect(),
        _ => defaults.iter().filter_map(|d| Cidr::parse(d)).collect(),
    }
}

/// Force CIDR env parsing at startup so an invalid value fails the
/// boot instead of the first request.
pub fn validate_env_cidrs() {
    let _ = trusted_proxies();
    let _ = management_cidrs();
}

/// IPv4-mapped IPv6 (`::ffff:169.254.169.254`) is the same address as
/// its IPv4 form everywhere a trust/SSRF decision is made.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Strict device UDID: modern `8hex-16hex` or legacy 40 hex,
/// normalized to uppercase. Shared by onboard/helper/ops.
pub fn normalize_udid(raw: &str) -> Option<String> {
    let udid = raw.trim().to_uppercase();
    let modern = udid.len() == 25
        && udid.as_bytes()[8] == b'-'
        && udid
            .chars()
            .enumerate()
            .all(|(i, c)| i == 8 || c.is_ascii_hexdigit());
    let legacy = udid.len() == 40 && udid.chars().all(|c| c.is_ascii_hexdigit());
    (modern || legacy).then_some(udid)
}

fn trusted_proxies() -> &'static Vec<Cidr> {
    static LIST: OnceLock<Vec<Cidr>> = OnceLock::new();
    LIST.get_or_init(|| parse_cidr_list("SIGNBRIDGE_TRUSTED_PROXIES", &["127.0.0.0/8", "::1/128"]))
}

fn management_cidrs() -> &'static Vec<Cidr> {
    static LIST: OnceLock<Vec<Cidr>> = OnceLock::new();
    LIST.get_or_init(|| {
        parse_cidr_list(
            "SIGNBRIDGE_MANAGEMENT_CIDRS",
            &["127.0.0.0/8", "::1/128", "100.64.0.0/10", "fd7a:115c:a1e0::/48"],
        )
    })
}

fn in_any(list: &[Cidr], ip: IpAddr) -> bool {
    list.iter().any(|c| c.contains(ip))
}

const IDENTITY_HEADERS: &[&str] = &[
    "remote-user",
    "remote-email",
    "remote-name",
    "remote-groups",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-auth-request-user",
    "x-auth-request-email",
    "x-auth-request-groups",
    "tailscale-user-login",
    "tailscale-user-name",
    "tailscale-user-profile-pic",
];

const FORWARDED_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-server",
    "forwarded",
];

/// A hostname safe to put in a URL we hand out (manifest/install link).
pub fn valid_host(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    fn valid_port(port: &str) -> bool {
        !port.is_empty()
            && port.len() <= 5
            && port.chars().all(|c| c.is_ascii_digit())
            && !(port.len() > 1 && port.starts_with('0'))
            && port.parse::<u32>().map(|p| (1..=65535).contains(&p)).unwrap_or(false)
    }
    // Optional :port, or [v6]:port.
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inside, tail)) => {
                if !(tail.is_empty()
                    || tail.strip_prefix(':').map(valid_port).unwrap_or(false))
                {
                    return false;
                }
                return inside
                    .parse::<std::net::Ipv6Addr>()
                    .map(|ip| normalize_ip(IpAddr::V6(ip)).is_ipv6())
                    .unwrap_or(false);
            }
            None => return false,
        }
    } else if host.matches(':').count() == 1 {
        let (name, port) = host.split_once(':').unwrap();
        if !valid_port(port) {
            return false;
        }
        name
    } else if host.contains(':') {
        return false;
    } else {
        host
    };
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    // A literal IPv4 must actually parse (999.1.1.1 is not a host).
    if name.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return name.parse::<std::net::Ipv4Addr>().is_ok();
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Classify the request channel from the TCP peer and (only when the
/// peer is a trusted proxy) its forwarded headers, then stamp the
/// result into `x-sb-*` headers and strip everything forgeable.
/// Called once by the gate middleware for every request.
pub fn normalize_channel(headers: &mut HeaderMap, peer: Option<IpAddr>) {
    let peer = peer.map(normalize_ip);
    // Capture forwarded values before stripping anything.
    // Append-style proxies (Caddy) add the real client as the LAST
    // hop; earlier hops are client-supplied and forgeable. Taking
    // the first hop would let a public client claim a tailnet IP.
    // Single-value forwarders (Tailscale Serve) are unaffected.
    // Last header instance wins: an append-style proxy may add its
    // own X-Forwarded-* header after a client-supplied one instead
    // of merging, and HeaderMap::get would return the forged first.
    fn last_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .last()
    }
    let xff_client = last_header(headers, "x-forwarded-for")
        .and_then(|v| v.rsplit(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(normalize_ip);
    let forwarded_host = last_header(headers, "x-forwarded-host")
        .map(|s| s.trim().to_string())
        .filter(|s| valid_host(s));
    let forwarded_proto = last_header(headers, "x-forwarded-proto")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https");
    let forwarded_present = FORWARDED_HEADERS.iter().any(|h| headers.contains_key(*h))
        || IDENTITY_HEADERS.iter().any(|h| headers.contains_key(*h));

    let peer_trusted_proxy = peer.map(|ip| in_any(trusted_proxies(), ip)).unwrap_or(false);
    let peer_management = peer.map(|ip| in_any(management_cidrs(), ip)).unwrap_or(false);

    let (management, client_ip) = if peer_trusted_proxy {
        match xff_client {
            // Behind the trusted proxy: the forwarded client decides.
            // Tailscale Serve forwards a tailnet IP (management);
            // the public proxy forwards a public IP (public).
            Some(client) => (in_any(management_cidrs(), client), client),
            // No forwarded client: a direct local connection, unless
            // other forwarded headers claim a proxy hop we cannot
            // attribute — then fail closed to public.
            None => (
                !forwarded_present,
                peer.unwrap_or(IpAddr::from([127, 0, 0, 1])),
            ),
        }
    } else if peer_management && !forwarded_present {
        (true, peer.unwrap())
    } else {
        (false, peer.unwrap_or(IpAddr::from([0, 0, 0, 0])))
    };

    // Strip forgeable headers. Identity headers survive only from a
    // trusted proxy on the public channel (Authelia via Caddy).
    for name in FORWARDED_HEADERS {
        headers.remove(*name);
    }
    if !(peer_trusted_proxy && !management) {
        for name in IDENTITY_HEADERS {
            headers.remove(*name);
        }
    }
    for name in [
        "x-sb-channel",
        "x-sb-client-ip",
        "x-sb-forwarded-host",
        "x-sb-forwarded-proto",
    ] {
        headers.remove(name);
    }
    if let Ok(v) = (if management { "management" } else { "public" }).parse() {
        headers.insert("x-sb-channel", v);
    }
    if let Ok(v) = client_ip.to_string().parse() {
        headers.insert("x-sb-client-ip", v);
    }
    if peer_trusted_proxy {
        if let Some(host) = forwarded_host {
            if let Ok(v) = host.parse() {
                headers.insert("x-sb-forwarded-host", v);
            }
        }
        if let Some(proto) = forwarded_proto {
            if let Ok(v) = proto.parse() {
                headers.insert("x-sb-forwarded-proto", v);
            }
        }
    }
}

/// True on the management channel (loopback / tailnet peer, or
/// Tailscale Serve through the trusted local proxy). Absent stamp
/// (middleware not run) fails closed to public.
pub fn is_management_channel(headers: &HeaderMap) -> bool {
    headers
        .get("x-sb-channel")
        .and_then(|v| v.to_str().ok())
        == Some("management")
}

pub fn is_public_request(headers: &HeaderMap) -> bool {
    !is_management_channel(headers)
}

/// Rate-limit identity: the middleware-stamped client IP (forwarded
/// headers are only believed from a trusted proxy, so this cannot be
/// forged to dodge or poison another client's bucket).
pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-sb-client-ip")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// True only when the trusted proxy explicitly forwarded
/// `X-Forwarded-Proto: https`. Inferring HTTPS from the host name set
/// `Secure` cookies on plain-HTTP deployments, which browsers then
/// never sent back. Drives the cookie Secure flag.
pub fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-sb-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        == Some("https")
}

/// Portal-login check: the management channel is authenticated by
/// the channel itself (peer-IP based, see module docs); on the
/// public channel the built-in admin login or a trusted-proxy
/// identity header (Authelia Remote-*, stripped unless injected by
/// the trusted proxy) is required.
pub async fn portal_logged_in(headers: &HeaderMap) -> bool {
    if is_management_channel(headers) {
        return true;
    }
    if crate::server::admin::admin_logged_in(headers).await {
        return true;
    }
    [
        "remote-user",
        "remote-email",
        "remote-name",
        "x-forwarded-user",
        "x-auth-request-user",
        "x-auth-request-email",
    ]
    .iter()
    .any(|name| {
        headers
            .get(*name)
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    })
}

pub async fn require_portal_login(headers: &HeaderMap) -> Result<(), Response> {
    if portal_logged_in(headers).await {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "portal_login_required",
            "请先登录门户再继续这一步",
        ))
    }
}

/// Strict admin check with NO management-channel bypass and NO trust
/// in proxy identity headers: only the built-in admin login
/// (cookie/Basic/header) counts. For sensitive routes (backup
/// export/import) where a forged Remote-User must never pass.
pub async fn require_admin_login(headers: &HeaderMap) -> Result<(), Response> {
    if crate::server::admin::admin_logged_in(headers).await {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "admin_login_required",
            "请先用管理员密码登录再继续",
        ))
    }
}

// ---------------------------------------------------------------------------
// SSRF guards for operator-supplied URLs / device addresses
// ---------------------------------------------------------------------------

const METADATA_IPS: &[&str] = &["169.254.169.254", "100.100.100.200", "fd00:ec2::254"];

/// Validate an anisette server URL: http(s) only, no credentials or
/// fragment, https unless loopback, never a cloud-metadata address.
pub fn validate_anisette_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.len() > 2048 {
        return Err("Anisette 地址太长".into());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "Anisette 地址须以 https:// 开头".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err("Anisette 地址只能是 http/https".into());
    }
    if rest.contains('#') || rest.contains(char::is_whitespace) {
        return Err("Anisette 地址格式不对".into());
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("Anisette 地址不能带账号密码".into());
    }
    // Bracketed IPv6 authority: validate the optional :port too
    // (valid_host only runs for non-IP hosts below).
    if let Some(rest) = authority.strip_prefix('[') {
        let tail = rest.split_once(']').map(|(_, t)| t).unwrap_or("?");
        let port_ok = tail.is_empty()
            || tail
                .strip_prefix(':')
                .map(|p| {
                    !p.is_empty()
                        && p.len() <= 5
                        && p.chars().all(|c| c.is_ascii_digit())
                        && p.parse::<u32>()
                            .map(|n| (1..=65535).contains(&n))
                            .unwrap_or(false)
                })
                .unwrap_or(false);
        if !port_ok {
            return Err("Anisette 地址端口不合法".into());
        }
    }
    let host = authority
        .strip_prefix('[')
        .and_then(|r| r.split(']').next())
        .unwrap_or_else(|| authority.split(':').next().unwrap_or_default())
        .to_ascii_lowercase();
    if host.is_empty() || host == "metadata.google.internal" {
        return Err("Anisette 地址不合法".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = normalize_ip(ip);
        if METADATA_IPS
            .iter()
            .any(|m| m.parse::<IpAddr>().map(normalize_ip).ok() == Some(ip))
        {
            return Err("Anisette 地址不合法".into());
        }
        if ip_is_blocked(ip) {
            return Err("Anisette 地址不能是链路本地/组播地址".into());
        }
    } else if !valid_host(authority) {
        return Err("Anisette 地址主机名不合法".into());
    }
    let loopback = host == "localhost"
        || host
            .parse::<IpAddr>()
            .map(|ip| normalize_ip(ip).is_loopback())
            .unwrap_or(false);
    if scheme == "http" && !loopback {
        return Err("Anisette 地址须用 https（本机地址可用 http）".into());
    }
    Ok(url.trim_end_matches('/').to_string())
}

/// Validate a device address the server will TCP-connect to: a
/// literal IP (no DNS names to rebind), never metadata/link-local/
/// multicast/unspecified. LAN and tailnet addresses are the point.
pub fn validate_device_ip(raw: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = raw
        .trim()
        .parse()
        .map_err(|_| "设备 IP 格式不对（须是 IP 地址）".to_string())?;
    let ip = normalize_ip(ip);
    if METADATA_IPS
        .iter()
        .any(|m| m.parse::<IpAddr>().map(normalize_ip).ok() == Some(ip))
    {
        return Err("设备 IP 不合法".into());
    }
    let bad = match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_multicast() || v4.is_link_local() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local(),
    };
    if bad {
        return Err("设备 IP 不合法".into());
    }
    Ok(ip)
}

/// Addresses a server-side fetch must never reach, whatever name
/// resolved to them.
fn ip_is_blocked(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local()
        }
    }
}

/// Full anisette validation including DNS: a hostname must resolve
/// (all A/AAAA answers) to public addresses only — a name pointing at
/// loopback/private/metadata space is DNS-rebinding SSRF, even though
/// a literal private IP typed by the operator is allowed. Checked
/// when the URL is set, at startup, and before each provider build;
/// the HTTP client still resolves again, so this narrows but cannot
/// fully pin the answer (documented in README).
pub async fn validate_anisette_url_resolved(raw: &str) -> Result<String, String> {
    let url = validate_anisette_url(raw)?;
    let (scheme, rest) = url.split_once("://").unwrap();
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (inside, tail) = r.split_once(']').unwrap_or((r, ""));
        (
            inside.to_string(),
            tail.strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok()),
        )
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok())
    } else {
        (authority.to_string(), None)
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost" || host.parse::<IpAddr>().is_ok() {
        return Ok(url);
    }
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    let addrs: Vec<IpAddr> = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| "Anisette 地址域名解析超时".to_string())?
    .map_err(|e| format!("Anisette 地址域名解析失败：{e}"))?
    .map(|sa| normalize_ip(sa.ip()))
    .collect();
    if addrs.is_empty() {
        return Err("Anisette 地址域名无解析结果".into());
    }
    for ip in &addrs {
        let private = match ip {
            // is_private() misses CGNAT 100.64.0.0/10 — the
            // tailnet range — so a hostname resolving there
            // reached tailnet devices despite the SSRF guard.
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_loopback()
                    || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
            }
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        };
        if private
            || ip_is_blocked(*ip)
            || METADATA_IPS
                .iter()
                .any(|m| m.parse::<IpAddr>().map(normalize_ip).ok() == Some(*ip))
        {
            return Err(format!(
                "Anisette 地址域名解析到内网/元数据地址（{ip}），拒绝使用"
            ));
        }
    }
    Ok(url)
}

// ---------------------------------------------------------------------------
// Portal serial queue
// ---------------------------------------------------------------------------

/// Serial queue for Apple-portal operations: one at a time across the
/// API, wizard, scheduler and portal pages, so concurrent requests do
/// not collide with each other or with Apple's rate limits.
pub fn portal_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// How long a portal operation may wait in the serial queue before it
/// gives up with 503 `portal_busy` instead of hanging (e.g. past the
/// ~27s Shortcut window).
pub const PORTAL_QUEUE_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Maximum operations allowed to queue; beyond this, new work is
/// rejected immediately with portal_busy instead of piling up.
pub const PORTAL_QUEUE_MAX_WAITERS: usize = 8;

pub const PORTAL_BUSY_CODE: &str = "portal_busy";
pub const PORTAL_BUSY_MESSAGE: &str =
    "服务器正忙：其他签名/刷新任务排队中，请稍后重试";

/// Queue wait exceeded the budget (or the queue is full); the
/// operation never started, so retrying later is always safe.
#[derive(Debug)]
pub struct PortalBusy;

impl std::fmt::Display for PortalBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PORTAL_BUSY_CODE}: {PORTAL_BUSY_MESSAGE}")
    }
}

impl std::error::Error for PortalBusy {}

fn portal_waiters() -> &'static std::sync::atomic::AtomicUsize {
    static WAITERS: OnceLock<std::sync::atomic::AtomicUsize> = OnceLock::new();
    WAITERS.get_or_init(|| std::sync::atomic::AtomicUsize::new(0))
}

/// Acquire the portal serial queue, waiting at most
/// `PORTAL_QUEUE_WAIT` and only while fewer than
/// `PORTAL_QUEUE_MAX_WAITERS` operations are already queued.
pub async fn acquire_portal_lock(
) -> Result<tokio::sync::MutexGuard<'static, ()>, PortalBusy> {
    acquire_portal_lock_timeout(PORTAL_QUEUE_WAIT).await
}

/// Non-queueing acquire for status probes: never jumps ahead of
/// queued waiters.
pub fn try_acquire_portal_lock() -> Option<tokio::sync::MutexGuard<'static, ()>> {
    if portal_waiters().load(std::sync::atomic::Ordering::SeqCst) > 0 {
        return None;
    }
    portal_lock().try_lock().ok()
}

/// RAII return of one portal-queue waiter slot (SB-SRV-01).
///
/// The counter must be returned on *every* exit from the queue
/// wait: lock acquired, queue timeout, the waiting future being
/// dropped (client disconnect, an outer timeout discarding the
/// handler, task abort), or a panic unwinding through the wait.
/// A manual `fetch_sub` after the `.await` only runs on the first
/// two paths; each leaked increment permanently made status
/// probes report busy, and `PORTAL_QUEUE_MAX_WAITERS` leaks wedged
/// the queue until restart. Constructed exactly once, immediately
/// after the successful `fetch_add`, and never cloned/moved into a
/// spawned task separately from the wait it accounts for, so the
/// count can neither leak nor underflow.
struct PortalWaiterGuard;

impl Drop for PortalWaiterGuard {
    fn drop(&mut self) {
        portal_waiters().fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

pub async fn acquire_portal_lock_timeout(
    wait: std::time::Duration,
) -> Result<tokio::sync::MutexGuard<'static, ()>, PortalBusy> {
    use std::sync::atomic::Ordering;
    // Fast path only when nobody is queued: a try_lock race against a
    // waking waiter would otherwise starve the queue indefinitely.
    if portal_waiters().load(Ordering::SeqCst) == 0 {
        if let Ok(guard) = portal_lock().try_lock() {
            // A waiter may have registered between the check and the
            // try_lock; if so, hand the lock back and queue fairly.
            if portal_waiters().load(Ordering::SeqCst) == 0 {
                return Ok(guard);
            }
            drop(guard);
        }
    }
    let waiters = portal_waiters();
    if waiters.fetch_add(1, Ordering::SeqCst) >= PORTAL_QUEUE_MAX_WAITERS {
        waiters.fetch_sub(1, Ordering::SeqCst);
        return Err(PortalBusy);
    }
    // From here the guard owns the increment: dropping this future
    // at any await point (cancellation) returns the slot.
    let _waiter_guard = PortalWaiterGuard;
    tokio::time::timeout(wait, portal_lock().lock())
        .await
        .map_err(|_| PortalBusy)
}

/// Total deadline for one Apple/Anisette network segment executed
/// while holding the portal lock (SB-SRV-03).
///
/// The locked `isideload` revision builds its GrandSlam and
/// Anisette reqwest clients without connect/read/total timeouts,
/// and its provisioning websocket read loop waits indefinitely
/// after connecting (only the connect itself is bounded). This
/// process therefore cannot rely on the dependency to ever return:
/// every external call made under the portal lock is wrapped in an
/// explicit deadline here, so a silent peer releases the serial
/// queue instead of wedging signing/refresh/login until restart.
/// Re-verify this assumption whenever the isideload rev changes;
/// if the dependency gains its own timeouts, keep this outer bound
/// as the lock-holding guarantee anyway.
pub const PORTAL_EXTERNAL_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(120);

/// Longer bound for composite segments that legitimately chain
/// several Apple round-trips (developer-session construction,
/// signing). Still a hard total: the portal lock is never held
/// past it by one segment.
pub const PORTAL_EXTERNAL_TIMEOUT_LONG: std::time::Duration =
    std::time::Duration::from_secs(15 * 60);

pub const PORTAL_EXTERNAL_TIMEOUT_CODE: &str = "portal_external_timeout";

/// True when `message` is one of our portal external-call
/// deadlines firing. Such a failure is *not* known-transient: the
/// request may already have been accepted by Apple (certificate
/// revoked, App ID created, device registered), so callers must
/// not blindly retry the same remote side effect.
pub fn is_portal_external_timeout(message: &str) -> bool {
    message.contains(PORTAL_EXTERNAL_TIMEOUT_CODE)
}

/// Run one external (Apple/Anisette) future under a total
/// deadline. On expiry the future is dropped — which also drops
/// any portal guard the caller scoped to this segment as soon as
/// the caller returns — and a marked error is returned so retry
/// logic can tell "deadline, remote state unknown" apart from an
/// ordinary transient failure.
pub async fn with_portal_timeout<T, E>(
    what: &str,
    limit: std::time::Duration,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, String>
where
    E: std::fmt::Display,
{
    match tokio::time::timeout(limit, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!(
            "{PORTAL_EXTERNAL_TIMEOUT_CODE}: {what} 超过 {} 秒未返回，已放弃本次调用并释放门户锁；             远端可能已经受理该请求，请先核对状态，不要盲目重试",
            limit.as_secs()
        )),
    }
}

/// 503 response for a queue-wait timeout.
pub fn portal_busy_response() -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        PORTAL_BUSY_CODE,
        PORTAL_BUSY_MESSAGE,
    )
}

// ---------------------------------------------------------------------------
// Device tokens
// ---------------------------------------------------------------------------

pub const DEVICE_TOKEN_TTL_SECS: i64 = 365 * 24 * 3600;

/// Issue (or rotate) the device token for a UDID. Plaintext is returned
/// exactly once; only its hash is stored.
pub async fn device_token_issued(state: &AppState, udid: &str) -> Result<bool, String> {
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM device_tokens WHERE udid = ? AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(udid)
    .bind(now())
    .fetch_optional(&state.db)
    .await
    .map(|row| row.is_some())
    .map_err(|e| e.to_string())
}

pub async fn issue_device_token(
    state: &AppState,
    udid: &str,
    confirm_rotate: bool,
) -> Result<Option<String>, String> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let issued_at = now();
    let expires_at = issued_at + DEVICE_TOKEN_TTL_SECS;

    // The no-confirm path is a single atomic SQLite UPSERT. If another
    // process issued a live token after the caller's status check, the
    // conflict WHERE clause leaves that token untouched and reports no row.
    let sql = if confirm_rotate {
        "INSERT INTO device_tokens (udid, token_hash, created_at, last_used_at, revoked_at, expires_at) \
         VALUES (?, ?, ?, NULL, NULL, ?) \
         ON CONFLICT(udid) DO UPDATE SET token_hash = excluded.token_hash, \
         created_at = excluded.created_at, last_used_at = NULL, revoked_at = NULL, \
         expires_at = excluded.expires_at"
    } else {
        "INSERT INTO device_tokens (udid, token_hash, created_at, last_used_at, revoked_at, expires_at) \
         VALUES (?, ?, ?, NULL, NULL, ?) \
         ON CONFLICT(udid) DO UPDATE SET token_hash = excluded.token_hash, \
         created_at = excluded.created_at, last_used_at = NULL, revoked_at = NULL, \
         expires_at = excluded.expires_at \
         WHERE device_tokens.revoked_at IS NOT NULL \
            OR (device_tokens.expires_at IS NOT NULL AND device_tokens.expires_at <= ?)"
    };
    let mut query = sqlx::query(sql)
        .bind(udid)
        .bind(hash_hex(&token))
        .bind(issued_at)
        .bind(expires_at);
    if !confirm_rotate {
        query = query.bind(issued_at);
    }
    let result = query
        .execute(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    if result.rows_affected() == 0 {
        return Ok(None);
    }

    info!("Device token issued for UDID {}", mask_tail(udid));
    Ok(Some(token))
}
pub async fn verify_device_token(state: &AppState, token: &str) -> Option<String> {
    let udid: Option<String> = sqlx::query_scalar(
        "SELECT udid FROM device_tokens WHERE token_hash = ? AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(hash_hex(token.trim()))
    .bind(now())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if let Some(udid) = &udid {
        // Throttled last-used stamp: polling must not write per call.
        let _ = sqlx::query(
            "UPDATE device_tokens SET last_used_at = ? WHERE udid = ? \
             AND (last_used_at IS NULL OR last_used_at < ?)",
        )
        .bind(now())
        .bind(udid)
        .bind(now() - 60)
        .execute(&state.db)
        .await;
    }
    udid
}

/// Revoke a device's token (self-service or helper-driven). Returns
/// true when a live token was revoked.
pub async fn revoke_device_token(state: &AppState, udid: &str) -> Result<bool, String> {
    let result = sqlx::query(
        "UPDATE device_tokens SET revoked_at = ? WHERE udid = ? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(udid)
    .execute(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    Ok(result.rows_affected() > 0)
}

/// Gate for client API routes. Returns the token's UDID.
pub async fn require_device_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<String>, Response> {
    let presented = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match presented {
        Some(token) => match verify_device_token(state, &token).await {
            Some(udid) => Ok(Some(udid)),
            None => Err(api_error(
                StatusCode::UNAUTHORIZED,
                "device_token_invalid",
                "设备令牌不对、已过期或已被更换，请在向导页重新生成并填进 SideBridge",
            )),
        },
        // Device token is required on every channel, management included.
        None => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "device_token_required",
            "需要设备令牌（X-Device-Token），请先在向导页生成并填进 SideBridge",
        )),
    }
}

// ---------------------------------------------------------------------------
// Rate limiting (in-memory). Credential guessing is throttled on
// failures only — a successful login must not burn the budget —
// keyed by the unforgeable client IP or by session/token identity.
// ---------------------------------------------------------------------------

const RATE_LIMIT_SHARDS: usize = 16;
const RATE_LIMIT_MAX_KEYS_PER_SHARD: usize = 1024;

fn attempts() -> &'static [Mutex<HashMap<String, Vec<i64>>>; RATE_LIMIT_SHARDS] {
    static ATTEMPTS: OnceLock<[Mutex<HashMap<String, Vec<i64>>>; RATE_LIMIT_SHARDS]> =
        OnceLock::new();
    ATTEMPTS.get_or_init(|| std::array::from_fn(|_| Mutex::new(HashMap::new())))
}

fn shard_for(key: &str) -> (usize, &'static Mutex<HashMap<String, Vec<i64>>>) {
    // FNV-1a; only spreads keys across shards, not a security hash.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let idx = (hash as usize) % RATE_LIMIT_SHARDS;
    (idx, &attempts()[idx])
}

/// Amortized per-shard cleanup: full prune at most once a minute per
/// shard (plus whenever the shard is at capacity), never on every
/// call, so key-spraying cannot force O(n) work per request or evict
/// live buckets — a full shard refuses *new* keys instead.
fn maybe_prune(shard_idx: usize, map: &mut HashMap<String, Vec<i64>>, cutoff: i64) {
    static LAST_PRUNE: OnceLock<[std::sync::atomic::AtomicI64; RATE_LIMIT_SHARDS]> =
        OnceLock::new();
    let last = LAST_PRUNE
        .get_or_init(|| std::array::from_fn(|_| std::sync::atomic::AtomicI64::new(0)));
    let idx = shard_idx.min(RATE_LIMIT_SHARDS - 1);
    let now = now();
    let due = now - last[idx].load(std::sync::atomic::Ordering::Relaxed) >= 60;
    if due || map.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD {
        last[idx].store(now, std::sync::atomic::Ordering::Relaxed);
        // Never prune tighter than the longest quota window
        // (7 days, AppID creation): a short-window caller's prune
        // must not erase another bucket's older entries and reset
        // its quota early.
        let cutoff = cutoff.min(now - 7 * 86400);
        map.retain(|_, v| {
            v.retain(|t| *t > cutoff);
            !v.is_empty()
        });
    }
}

/// Record an attempt under `key`; false when the budget is exhausted.
/// For quotas where every call counts (session creation, Apple-login
/// starts). Credential checks use the failure-only trio below.
pub fn rate_limit_ok(key: &str, max: usize, window_secs: i64) -> bool {
    let (idx, shard) = shard_for(key);
    let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
    maybe_prune(idx, &mut map, now() - window_secs.max(3600));
    if !map.contains_key(key) && map.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD {
        return false;
    }
    let cutoff = now() - window_secs;
    let entry = map.entry(key.to_string()).or_default();
    entry.retain(|t| *t > cutoff);
    if entry.len() >= max {
        return false;
    }
    entry.push(now());
    true
}

/// Count one attempt against `count_key`'s budget only the first
/// time `once_key` is seen within the window; repeats of the same
/// `once_key` are admitted without counting again. For multi-step
/// flows that legitimately present several requests for one
/// logical operation (known-device recovery uploads two pairing
/// files in one wizard session): the operation must consume one
/// budget slot, and a retry of the second step inside the same
/// session must not be locked out by the first step's count.
/// Distinct `once_key`s (new sessions) still each count, so
/// repeated fresh attempts remain rate-limited. Both buckets are
/// updated under their shard locks (acquired in shard order) so
/// concurrent first presentations of one `once_key` count once.
pub fn rate_limit_ok_once_per(
    count_key: &str,
    once_key: &str,
    max: usize,
    window_secs: i64,
) -> bool {
    let (count_idx, count_shard) = shard_for(count_key);
    let (once_idx, once_shard) = shard_for(once_key);
    // Lock in shard-index order to avoid deadlock when the two
    // keys land on different shards.
    let (mut first, mut second) = if count_idx <= once_idx {
        let a = count_shard.lock().unwrap_or_else(|p| p.into_inner());
        let b = if once_idx == count_idx {
            None
        } else {
            Some(once_shard.lock().unwrap_or_else(|p| p.into_inner()))
        };
        (a, b)
    } else {
        let b = once_shard.lock().unwrap_or_else(|p| p.into_inner());
        let a = count_shard.lock().unwrap_or_else(|p| p.into_inner());
        (a, Some(b))
    };
    // `first` is always the count shard's map; `second`, when
    // present, is the once shard's map. When both keys share a
    // shard, both live in `first`.
    let cutoff = now() - window_secs;
    let already_counted = {
        let map = second.as_deref_mut().unwrap_or(&mut first);
        match map.get_mut(once_key) {
            Some(entry) => {
                entry.retain(|t| *t > cutoff);
                !entry.is_empty()
            }
            None => false,
        }
    };
    if already_counted {
        return true;
    }
    if !first.contains_key(count_key) && first.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD {
        return false;
    }
    {
        let entry = first.entry(count_key.to_string()).or_default();
        entry.retain(|t| *t > cutoff);
        if entry.len() >= max {
            return false;
        }
        entry.push(now());
    }
    let map = second.as_deref_mut().unwrap_or(&mut first);
    if map.contains_key(once_key) || map.len() < RATE_LIMIT_MAX_KEYS_PER_SHARD {
        map.entry(once_key.to_string()).or_default().push(now());
    }
    true
}

/// Failure-only limiting: peek before verifying a credential…
pub fn rate_limit_check(key: &str, max: usize, window_secs: i64) -> bool {
    let (idx, shard) = shard_for(key);
    let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
    maybe_prune(idx, &mut map, now() - window_secs.max(3600));
    let cutoff = now() - window_secs;
    match map.get_mut(key) {
        Some(entry) => {
            entry.retain(|t| *t > cutoff);
            entry.len() < max
        }
        // Unknown key on a saturated shard: fail closed rather than
        // evicting someone else's failure bucket.
        None => map.len() < RATE_LIMIT_MAX_KEYS_PER_SHARD,
    }
}

/// Reserve one attempt up front (counts immediately). Credential
/// checks must reserve before running an expensive KDF / lookup:
/// check-then-record lets unlimited concurrent guesses all pass the
/// check before any failure is recorded. On success the caller
/// clears the bucket (except shared IP buckets for pairing codes,
/// where clearing would let an attacker reset their own budget).
pub fn rate_limit_reserve(key: &str, max: usize, window_secs: i64) -> bool {
    rate_limit_ok(key, max, window_secs)
}

/// Record one attempt after the fact (quota consumed only once the
/// operation actually happens, e.g. an AppID was really created).
pub fn rate_limit_record(key: &str) {
    rate_limit_record_failure(key);
}

static KDF_INFLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct KdfInflightGuard;

impl Drop for KdfInflightGuard {
    fn drop(&mut self) {
        KDF_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Bounded KDF execution: at most 2 password derivations run at
/// once, always on a blocking thread, never on an async worker.
pub async fn kdf_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    static SEM: OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let sem = SEM.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(2)));
    // Bounded queue, in count as well as time: a timeout alone
    // still lets unlimited futures (each holding a password copy)
    // pile up behind two running derivations for 15s. Excess
    // callers fail closed immediately instead of queueing.
    if KDF_INFLIGHT.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 10 {
        KDF_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err("kdf queue full".to_string());
    }
    let inflight = KdfInflightGuard;
    let permit = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        sem.clone().acquire_owned(),
    )
    .await
    .map_err(|_| "kdf queue timeout".to_string())?
    .map_err(|_| "kdf semaphore closed".to_string())?;
    // Permit + inflight guard move INTO the blocking task: if
    // the caller is cancelled while awaiting, the derivation
    // keeps running on its thread and must keep holding its
    // slot, or cancelled callers would let unbounded KDFs run
    // past the cap of 2.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _inflight = inflight;
        f()
    })
    .await
    .map_err(|e| format!("kdf task failed: {e}"))
}

/// …record only when verification actually failed…
pub fn rate_limit_record_failure(key: &str) {
    let (idx, shard) = shard_for(key);
    let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
    maybe_prune(idx, &mut map, now() - 3600);
    if !map.contains_key(key) && map.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD {
        return;
    }
    let entry = map.entry(key.to_string()).or_default();
    // Longest quota window is 7 days (AppID creation); never let a
    // single bucket grow without bound between prunes.
    let cutoff = now() - 7 * 86400;
    entry.retain(|t| *t > cutoff);
    if entry.len() < 10_000 {
        entry.push(now());
    }
}

/// …and refund the reservation on success. Only the caller's
/// own (most recent) entry is removed, never the whole bucket:
/// buckets are keyed by client IP, so clearing everything let a
/// successful login from a shared NAT/tailnet address wipe an
/// attacker's recorded failures from the same address and reset
/// their guessing budget. Prior failures stay until they age out.
pub fn rate_limit_clear(key: &str) {
    let mut map = shard_for(key)
        .1
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(entry) = map.get_mut(key) {
        entry.pop();
        if entry.is_empty() {
            map.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn host_forgery_does_not_grant_management() {
        // Public peer claiming Host: localhost.
        let mut h = headers(&[("host", "localhost")]);
        normalize_channel(&mut h, Some("203.0.113.9".parse().unwrap()));
        assert!(is_public_request(&h));
        assert_eq!(client_ip(&h), "203.0.113.9");
        // Public proxy forwarding a public client, Host forged local.
        let mut h = headers(&[
            ("host", "localhost"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-host", "localhost"),
            ("remote-user", "attacker"),
        ]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_public_request(&h));
        // Remote-* from the trusted proxy survives (Authelia), but the
        // channel is public so portal login still applies.
        assert!(h.contains_key("remote-user"));
    }

    #[test]
    fn serve_and_direct_tailnet_are_management() {
        // Tailscale Serve via loopback proxy, tailnet client.
        let mut h = headers(&[
            ("host", "box.tail1234.ts.net:8443"),
            ("x-forwarded-for", "100.101.102.103"),
            ("x-forwarded-host", "box.tail1234.ts.net:8443"),
            ("x-forwarded-proto", "https"),
        ]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_management_channel(&h));
        assert_eq!(client_ip(&h), "100.101.102.103");
        assert!(is_https_request(&h));
        // Direct tailnet peer, no forwarded headers.
        let mut h = headers(&[("host", "100.101.102.103:3000")]);
        normalize_channel(&mut h, Some("100.101.102.103".parse().unwrap()));
        assert!(is_management_channel(&h));
        // Direct loopback.
        let mut h = headers(&[("host", "localhost:3000")]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_management_channel(&h));
    }

    #[test]
    fn forged_xff_first_hop_does_not_grant_management() {
        // Client pre-seeds a tailnet IP; the trusted append-style
        // proxy appends the real public client as the last hop.
        let mut h = headers(&[
            ("host", "sr.example.com"),
            ("x-forwarded-for", "100.101.102.103, 203.0.113.9"),
            ("x-forwarded-host", "sr.example.com"),
            ("x-forwarded-proto", "https"),
        ]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_public_request(&h));
        assert_eq!(client_ip(&h), "203.0.113.9");
    }

    #[test]
    fn forged_identity_from_untrusted_peer_is_stripped() {
        let mut h = headers(&[
            ("host", "sr.example.com"),
            ("remote-user", "admin"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-sb-channel", "management"),
        ]);
        normalize_channel(&mut h, Some("203.0.113.9".parse().unwrap()));
        assert!(is_public_request(&h));
        assert!(!h.contains_key("remote-user"));
        assert_eq!(client_ip(&h), "203.0.113.9");
    }

    #[test]
    fn redact_punctuated_token_and_email() {
        let out = redact_sensitive("fail user@example.com token=abc-def.ghi_jkl0123456789 Bearer xyz-0123456789.abcdef_ghi code -29004");
        assert!(!out.contains("user@example.com"), "{out}");
        assert!(!out.contains("abc-def"), "{out}");
        assert!(!out.contains("xyz-0123"), "{out}");
        assert!(out.contains("-29004"), "{out}");
        assert_eq!(mask_email("user@example.com"), "u***@example.com");
        assert_eq!(mask_email("ab@example.com"), "***@example.com");
        assert_eq!(mask_tail("abc"), "…");
        assert_eq!(mask_tail("0123456789abcdef"), "…cdef");
        // Short bearer secret is redacted too.
        assert!(!redact_sensitive("Bearer abc123").contains("abc123"));
        assert!(!redact_sensitive("Bearer x1y").contains("x1y"));
        // JSON password values, spaced or not.
        assert!(!redact_sensitive(r#"{"password": "hunter2secret"}"#).contains("hunter2"));
        assert!(!redact_sensitive(r#"{"password":"hunter2secret"}"#).contains("hunter2"));
        assert!(!redact_sensitive("'token': 'abc123secret'").contains("abc123secret"));
    }

    #[tokio::test]
    async fn kdf_cancelled_caller_keeps_slot_until_blocking_done() {
        let baseline = KDF_INFLIGHT.load(std::sync::atomic::Ordering::SeqCst);
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let task = tokio::spawn(kdf_blocking(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            42
        }));
        // Wait until the derivation is actually running.
        tokio::task::spawn_blocking(move || started_rx.recv())
            .await
            .unwrap()
            .unwrap();
        task.abort();
        let _ = task.await;
        // Caller gone, blocking work still running: its slot
        // (inflight count + semaphore permit) must still be held.
        assert!(
            KDF_INFLIGHT.load(std::sync::atomic::Ordering::SeqCst) > baseline,
            "cancelled KDF released its slot early"
        );
        let _ = release_tx.send(());
        for _ in 0..100 {
            if KDF_INFLIGHT.load(std::sync::atomic::Ordering::SeqCst) <= baseline {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("KDF slot never released after blocking work finished");
    }

    #[tokio::test]
    async fn portal_waiter_count_returned_on_cancellation() {
        use std::sync::atomic::Ordering;
        let baseline = portal_waiters().load(Ordering::SeqCst);
        let holder = acquire_portal_lock_timeout(std::time::Duration::from_secs(5))
            .await
            .expect("holder acquires portal lock");
        // Queue a waiter, then cancel it mid-wait (client
        // disconnect): the RAII guard must return its slot.
        let waiter = tokio::spawn(acquire_portal_lock_timeout(
            std::time::Duration::from_secs(30),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(portal_waiters().load(Ordering::SeqCst), baseline + 1);
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(portal_waiters().load(Ordering::SeqCst), baseline);
        // Queue-timeout path also returns the slot.
        let timed_out = acquire_portal_lock_timeout(std::time::Duration::from_millis(20)).await;
        assert!(timed_out.is_err());
        assert_eq!(portal_waiters().load(Ordering::SeqCst), baseline);
        drop(holder);
        assert!(try_acquire_portal_lock().is_some());
    }

    #[test]
    fn ssrf_guards() {
        assert!(validate_anisette_url("https://ani.example.com").is_ok());
        assert!(validate_anisette_url("http://ani.example.com").is_err());
        assert!(validate_anisette_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_anisette_url("https://169.254.169.254/latest").is_err());
        assert!(validate_anisette_url("https://user:pass@ani.example.com").is_err());
        assert!(validate_device_ip("192.168.1.50").is_ok());
        assert!(validate_device_ip("100.101.1.2").is_ok());
        assert!(validate_device_ip("169.254.169.254").is_err());
        assert!(validate_device_ip("evil.example.com").is_err());
        // IPv4-mapped IPv6 must not bypass metadata/link-local checks.
        assert!(validate_device_ip("::ffff:169.254.169.254").is_err());
        assert!(validate_anisette_url("https://[::ffff:169.254.169.254]/").is_err());
        assert!(validate_anisette_url("https://[2606:4700::1]:99999/").is_err());
        assert!(validate_anisette_url("https://[2606:4700::1]:8443/").is_ok());
        assert_eq!(
            validate_device_ip("::ffff:192.168.1.50").unwrap().to_string(),
            "192.168.1.50"
        );
        // Host validation: ports and labels.
        assert!(valid_host("example.com:8443"));
        assert!(!valid_host("example.com:99999"));
        assert!(!valid_host("example.com:0"));
        assert!(!valid_host("-bad.example.com"));
        assert!(!valid_host("bad-.example.com"));
        assert!(!valid_host("999.1.1.1"));
        assert!(valid_host("192.168.1.1:3000"));
        // UDID shapes.
        assert_eq!(normalize_udid("00008140-001a2b3c4d5e6f70").unwrap(), "00008140-001A2B3C4D5E6F70");
        assert!(normalize_udid("a".repeat(40).as_str()).is_some());
        assert!(normalize_udid("00008140-001A2B3C").is_none());
        assert!(normalize_udid("../../etc/passwd").is_none());
    }

    #[test]
    fn rate_limit_once_per_counts_one_session_once() {
        // Unique keys: the buckets are process-global.
        let uniq = format!("test-once-{}", std::process::id());
        let count = format!("{uniq}:count");
        let session_a = format!("{uniq}:session-a");
        let session_b = format!("{uniq}:session-b");
        // Budget of 1: first presentation counts…
        assert!(rate_limit_ok_once_per(&count, &session_a, 1, 3600));
        // …the second pairing file / retry in the same session is
        // admitted without counting again (no half-recovery lockout).
        assert!(rate_limit_ok_once_per(&count, &session_a, 1, 3600));
        assert!(rate_limit_ok_once_per(&count, &session_a, 1, 3600));
        // A fresh session is a new attempt and is still limited.
        assert!(!rate_limit_ok_once_per(&count, &session_b, 1, 3600));
    }

    #[test]
    fn rate_limit_once_per_distinct_sessions_each_count() {
        let uniq = format!("test-once2-{}", std::process::id());
        let count = format!("{uniq}:count");
        assert!(rate_limit_ok_once_per(&count, &format!("{uniq}:s1"), 2, 3600));
        assert!(rate_limit_ok_once_per(&count, &format!("{uniq}:s2"), 2, 3600));
        // Third distinct session exceeds the budget of 2…
        assert!(!rate_limit_ok_once_per(&count, &format!("{uniq}:s3"), 2, 3600));
        // …while retries inside an already-counted session still pass.
        assert!(rate_limit_ok_once_per(&count, &format!("{uniq}:s1"), 2, 3600));
    }
}
