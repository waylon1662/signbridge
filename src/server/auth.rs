//! Device-token authentication for the SideBridge client API, plus the
//! request-channel classification every auth decision rests on.
//!
//! Channel model (H1 fix): the `Host` header never decides trust — a
//! public client can forge `Host: localhost`. Trust comes from the
//! TCP peer address, classified once in the gate middleware
//! (`normalize_channel`):
//!   - Peer is a trusted proxy only when explicitly listed in
//!     `SIGNBRIDGE_TRUSTED_PROXIES`: its forwarded client IP is
//!     required and decides the channel. Missing/invalid X-Forwarded-For
//!     fails closed to "public". A public reverse proxy forwards a
//!     public client IP, so portal login is required.
//!   - Peer is itself a management address (direct tailnet/loopback
//!     connection, no forwarded headers): "management".
//!   - Anything else, or forwarded headers from an untrusted peer:
//!     "public"; all identity/forwarded headers are stripped so a
//!     forged Remote-User can never reach a handler.
//! Handlers only ever see the middleware's `x-sb-channel` /
//! `x-sb-client-ip` stamps (client-supplied copies are stripped).
//!
//! Device tokens: issued by the onboarding wizard (bound to a UDID,
//! shown once, stored hashed, 30-day sliding expiry (every successful
//! verification renews it, so an active phone never re-pairs),
//! revocable; re-issuing
//! rotates). Required on every channel for the client API.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, OnceLock},
};

use axum::{
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::server::state::AppState;

/// X-P3-1: the rate-limit layer records the remaining wait of
/// its most recent rejection on this thread; `api_error` is the
/// single outlet that turns a 429 into a `Retry-After` header
/// (plus `retryAfterSecs` in the body for clients that do not
/// read headers). Thread-local is sound here because every
/// rejection path builds its 429 response synchronously, with
/// no await between the limit check and `api_error`; the gate
/// clears any stale note at request entry, and notes older
/// than a few seconds are ignored.
thread_local! {
    static RATE_LIMIT_RETRY_AFTER: std::cell::Cell<Option<(std::time::Instant, u64)>> =
        const { std::cell::Cell::new(None) };
}

pub fn note_rate_limit_rejection(wait_secs: u64) {
    RATE_LIMIT_RETRY_AFTER.with(|cell| {
        cell.set(Some((std::time::Instant::now(), wait_secs.max(1))));
    });
}

pub fn clear_rate_limit_rejection() {
    RATE_LIMIT_RETRY_AFTER.with(|cell| cell.set(None));
}

/// Consume the fresh rejection wait, if any.
pub fn take_rate_limit_retry_after() -> Option<u64> {
    RATE_LIMIT_RETRY_AFTER.with(|cell| {
        let (at, wait) = cell.take()?;
        (at.elapsed() <= std::time::Duration::from_secs(5)).then_some(wait)
    })
}

/// Default hint for 429s that are not window rate limits
/// (concurrency/queue-full): no exact wait is known.
pub const BUSY_RETRY_AFTER_SECS: u64 = 30;

pub fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let message = redact_sensitive(&message.into());
    if status == StatusCode::TOO_MANY_REQUESTS {
        let wait = take_rate_limit_retry_after().unwrap_or(BUSY_RETRY_AFTER_SECS);
        let mut resp = (
            status,
            Json(json!({ "error": {
                "code": code,
                "message": message,
                "retryAfterSecs": wait,
            } })),
        )
            .into_response();
        if let Ok(value) = wait.to_string().parse() {
            resp.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return resp;
    }
    (
        status,
        Json(json!({ "error": { "code": code, "message": message } })),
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
        } else if prev_was_secret_key && (word == "=" || word == ":") {
            // `password = hunter2`: the separator is its own token;
            // the value is the next one (flag kept below).
            out.push_str(word);
        } else if prev_was_secret_key && !word.is_empty() && !is_prose_word(word) {
            // Value after `"password":`, `'token':`, or a bare
            // space-separated key (`password hunter2`).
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
        prev_was_secret_key = (prev_was_secret_key && (word == "=" || word == ":"))
            || is_secret_key_token(word);
    }
    out
}

/// True for a secret key token, quoted or not, with an optional
/// trailing `:`/`=`: `"password":`, `'api_key':`, `token=`, or the
/// bare key of a space-separated pair (`password hunter2`).
fn is_secret_key_token(word: &str) -> bool {
    let w = word.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '[' | '('));
    let key = w.strip_suffix([':', '=']).unwrap_or(w);
    let key = key.trim_matches(|c| matches!(c, '"' | '\'')).to_ascii_lowercase();
    matches!(
        key.as_str(),
        "password" | "passwd" | "token" | "secret" | "authorization" | "cookie"
            | "api_key" | "apikey" | "access_token" | "refresh_token"
    )
}

/// Ordinary prose that may follow a bare secret key in a diagnostic
/// sentence (`token expired`, `password mismatch`): not a value, so
/// keep it readable. Anything else after the key is treated as the
/// secret value and redacted.
fn is_prose_word(word: &str) -> bool {
    let w = word
        .trim_matches(|c: char| !c.is_ascii_alphabetic())
        .to_ascii_lowercase();
    matches!(
        w.as_str(),
        "is" | "was" | "are" | "not" | "no" | "expired" | "invalid" | "required"
            | "mismatch" | "wrong" | "failed" | "failure" | "missing" | "issued"
            | "changed" | "reset" | "rejected" | "verification" | "authentication"
            | "login" | "error" | "check" | "attempt" | "attempts" | "please"
            | "again" | "for" | "the" | "a" | "an" | "to" | "of" | "in" | "on"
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
    hash_hex_bytes(input.as_bytes())
}

pub fn hash_hex_bytes(input: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(input);
    hex::encode(h.finalize())
}

/// Streaming SHA-256 of a file (large IPAs never enter memory).
pub async fn hash_hex_file(path: &std::path::Path) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await.ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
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

/// Parse a comma-separated CIDR env value. Empty entries (a
/// trailing comma, `a,,b`) are skipped — they are operator
/// punctuation, not a trust decision. A non-empty invalid entry is
/// an error, never a panic and never silently dropped (dropping a
/// typo'd CIDR would quietly change who counts as
/// management/proxy): startup validation surfaces it as a clear
/// config error, and the lazy getters fail closed on it.
fn parse_cidr_entries(env: &str, raw: &str) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        if entry.trim().is_empty() {
            continue;
        }
        match Cidr::parse(entry) {
            Some(cidr) => out.push(cidr),
            None => return Err(format!("{env} 含不合法 CIDR {entry:?}，请修正后重启")),
        }
    }
    Ok(out)
}

fn parse_cidr_list(env: &str, defaults: &[&str]) -> Vec<Cidr> {
    match std::env::var(env) {
        // P3-2: a value of only separators (",,,") is punctuation,
        // not a trust decision: treat as unset (defaults), exactly
        // like an empty value. Previously it parsed to an empty
        // list and silently trusted nobody.
        Ok(raw) if raw.split(',').any(|e| !e.trim().is_empty()) => {
            match parse_cidr_entries(env, &raw) {
            Ok(list) => list,
            Err(e) => {
                // Startup validation normally rejects this before
                // serving; if reached lazily, fail closed (trust
                // nobody) instead of panicking mid-request or
                // falling back to defaults the operator replaced.
                tracing::error!("{e}；已按不信任任何地址处理");
                Vec::new()
            }
            }
        }
        _ => defaults.iter().filter_map(|d| Cidr::parse(d)).collect(),
    }
}

/// Parse `SIGNBRIDGE_ALLOWED_HOSTS`: empty entries skipped (see
/// `parse_cidr_entries`), invalid non-empty entries are an error.
fn parse_allowed_hosts(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let host = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        let bare = host.strip_prefix("*.").unwrap_or(&host);
        if bare.is_empty()
            || host.contains(':')
            || host.contains(char::is_whitespace)
            || !valid_host(bare)
        {
            return Err(format!(
                "SIGNBRIDGE_ALLOWED_HOSTS 含不合法主机名 {entry:?}，请修正后重启"
            ));
        }
        out.push(host);
    }
    Ok(out)
}

/// Validate the trust-related env lists at startup so an invalid
/// value is a clear boot-time config error instead of a panic or a
/// surprise on the first request. Empty entries are fine.
pub fn validate_env_cidrs() -> Result<(), String> {
    for env in ["SIGNBRIDGE_TRUSTED_PROXIES", "SIGNBRIDGE_MANAGEMENT_CIDRS"] {
        if let Ok(raw) = std::env::var(env) {
            if !raw.trim().is_empty() {
                parse_cidr_entries(env, &raw)?;
            }
        }
    }
    if let Ok(raw) = std::env::var("SIGNBRIDGE_ALLOWED_HOSTS") {
        if !raw.trim().is_empty() {
            parse_allowed_hosts(&raw)?;
        }
    }
    // Prime the lazy lists so first-request behaviour matches.
    let _ = trusted_proxies();
    let _ = management_cidrs();
    let _ = allowed_management_hosts();
    Ok(())
}

/// Additional host names allowed to use the ambient management
/// channel. Exact names or `*.suffix` wildcards, comma-separated in
/// `SIGNBRIDGE_ALLOWED_HOSTS` (no ports). No broad mDNS/Tailscale
/// suffix is trusted implicitly.
///
/// This is the DNS-rebinding fence: a public name that rebinds to
/// loopback/a tailnet address arrives with a management peer IP and
/// `Origin == Host == attacker-name`, so the CSRF origin check alone
/// cannot distinguish it from a legitimate custom domain. Such a
/// request is downgraded to the public channel (admin login /
/// own-credential token still work) unless the operator explicitly
/// allowlists the name here.
fn allowed_management_hosts() -> &'static Vec<String> {
    static LIST: OnceLock<Vec<String>> = OnceLock::new();
    LIST.get_or_init(|| match std::env::var("SIGNBRIDGE_ALLOWED_HOSTS") {
        Ok(raw) if !raw.trim().is_empty() => match parse_allowed_hosts(&raw) {
            Ok(list) => list,
            Err(e) => {
                // Startup validation normally rejects this before
                // serving; lazily, fail closed (allow no extra
                // host) instead of panicking mid-request.
                tracing::error!("{e}；已按不放行任何额外主机名处理");
                Vec::new()
            }
        },
        _ => Vec::new(),
    })
}

/// Strip an optional `:port` / brackets and normalize a Host value
/// for comparison. Returns None for a malformed host.
fn normalized_host_name(host: &str) -> Option<String> {
    let host = host.trim();
    if !valid_host(host) {
        return None;
    }
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if host.matches(':').count() == 1 {
        host.split_once(':')?.0
    } else {
        host
    };
    Some(name.trim_end_matches('.').to_ascii_lowercase())
}

fn management_host_allowed(host: Option<&str>) -> bool {
    // No Host header: fail closed. Ambient management trust needs
    // a management-shaped Host; a Host-less request (HTTP/1.0,
    // health checks) is classified public and must use the portal
    // login or its own credential. Exempt public endpoints such
    // as /version (the container health check) are unaffected.
    let Some(host) = host else { return false };
    let Some(name) = normalized_host_name(host) else {
        return false;
    };
    // Ambient management trust is deliberately narrow. Do not trust
    // arbitrary .local or .ts.net suffixes: an attacker-controlled
    // mDNS/Tailscale-shaped name must not inherit the local bypass.
    // Operators can explicitly allow their exact management hostname
    // (or a deliberate wildcard) through SIGNBRIDGE_ALLOWED_HOSTS.
    if name.parse::<IpAddr>().is_ok()
        || name == "localhost"
        || name.ends_with(".localhost")
    {
        return true;
    }
    allowed_management_hosts().iter().any(|allowed| {
        if let Some(suffix) = allowed.strip_prefix("*.") {
            name.len() > suffix.len() + 1 && name.ends_with(&format!(".{suffix}"))
        } else {
            name == *allowed
        }
    })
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
    // Empty by default: operators must explicitly declare proxy CIDRs.
    // Tests retain loopback as a trusted proxy so proxy-header cases can
    // exercise the trusted-proxy branch without mutating process env.
    const TEST_DEFAULTS: &[&str] = &["127.0.0.0/8", "::1/128"];
    let defaults = if cfg!(test) { TEST_DEFAULTS } else { &[] };
    LIST.get_or_init(|| parse_cidr_list("SIGNBRIDGE_TRUSTED_PROXIES", defaults))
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
            // A peer explicitly configured as a proxy must provide
            // a parseable X-Forwarded-For client address. Without it,
            // fail closed to public. Direct local clients are handled
            // by the peer_management branch below when loopback is not
            // configured as a trusted proxy.
            None => (
                false,
                peer.unwrap_or(IpAddr::from([127, 0, 0, 1])),
            ),
        }
    } else if peer_management && !forwarded_present {
        (true, peer.unwrap())
    } else {
        (false, peer.unwrap_or(IpAddr::from([0, 0, 0, 0])))
    };
    // DNS-rebinding fence (see allowed_management_hosts): ambient
    // management trust requires a management-shaped Host name (or an
    // operator-allowlisted one). The effective host is the trusted
    // proxy's forwarded host when present, else the Host header.
    let (management, client_ip) = if management {
        let effective_host = if peer_trusted_proxy {
            forwarded_host.as_deref().or_else(|| {
                headers.get(header::HOST).and_then(|v| v.to_str().ok())
            })
        } else {
            headers.get(header::HOST).and_then(|v| v.to_str().ok())
        };
        (management_host_allowed(effective_host), client_ip)
    } else {
        (management, client_ip)
    };

    // P1-1 DNS-rebinding identity forgery: a browser on an
    // attacker name rebound to loopback arrives as a loopback
    // (trusted-proxy) peer carrying forged Remote-User. Identity
    // headers therefore survive only when a real proxy hop is
    // attributable (X-Forwarded-For present from the trusted
    // proxy) AND the effective host is management-shaped or
    // operator-allowlisted (SIGNBRIDGE_ALLOWED_HOSTS — public
    // Authelia/Caddy deployments must list their portal host).
    // Direct loopback with identity headers but no XFF is forged
    // or rebound and is stripped.
    let effective_host = if peer_trusted_proxy {
        forwarded_host.as_deref().or_else(|| {
            headers.get(header::HOST).and_then(|v| v.to_str().ok())
        })
    } else {
        headers.get(header::HOST).and_then(|v| v.to_str().ok())
    };
    let identity_trusted = peer_trusted_proxy
        && !management
        && xff_client.is_some()
        && effective_host.map(|h| management_host_allowed(Some(h))).unwrap_or(false);
    // Strip forgeable headers. Identity headers survive only from a
    // trusted proxy on the public channel (Authelia via Caddy).
    for name in FORWARDED_HEADERS {
        headers.remove(*name);
    }
    if !identity_trusted {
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
    if peer_trusted_proxy && xff_client.is_some() {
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

/// Validate an anisette server URL: http(s) only, no credentials,
/// fragment or query string, https unless loopback, never a
/// cloud-metadata address. The query rejection lives here, at
/// set/startup validation time (N6): the proxy appends `/v3/…`
/// to this base, so a query could never work — accepting it here
/// only deferred the failure to provider build time.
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
    if rest.contains('?') {
        return Err("Anisette 地址不能带查询参数".into());
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("Anisette 地址不能带账号密码".into());
    }
    // Validate the optional :port for every authority shape.
    // valid_host only runs for non-IP hosts below, so without this
    // an IPv4 authority skipped port validation entirely
    // (`https://1.2.3.4:99999`, `:0`, `:abc`, extra colons).
    fn valid_port(port: &str) -> bool {
        !port.is_empty()
            && port.len() <= 5
            && port.chars().all(|c| c.is_ascii_digit())
            && !(port.len() > 1 && port.starts_with('0'))
            && port
                .parse::<u32>()
                .map(|n| (1..=65535).contains(&n))
                .unwrap_or(false)
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6 authority.
        let Some((inside, tail)) = rest.split_once(']') else {
            return Err("Anisette 地址不合法".into());
        };
        if !(tail.is_empty() || tail.strip_prefix(':').map(valid_port).unwrap_or(false)) {
            return Err("Anisette 地址端口不合法".into());
        }
        inside.to_ascii_lowercase()
    } else if let Some((host, port)) = authority.split_once(':') {
        // A second colon lands in `port` and fails the digit check.
        if !valid_port(port) {
            return Err("Anisette 地址端口不合法".into());
        }
        host.to_ascii_lowercase()
    } else {
        authority.to_ascii_lowercase()
    };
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
/// True when a DNS answer for an anisette hostname points at
/// private/loopback/CGNAT/ULA/metadata/blocked space (rebinding
/// SSRF). Shared by URL validation and the anisette proxy's
/// connect-time resolver, so the address checked is the address
/// dialed.
pub(crate) fn anisette_resolved_ip_forbidden(ip: IpAddr) -> bool {
    let ip = normalize_ip(ip);
    let private = match ip {
        // is_private() misses CGNAT 100.64.0.0/10 — the tailnet
        // range — so a hostname resolving there reached tailnet
        // devices despite the SSRF guard.
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    private
        || ip_is_blocked(ip)
        || METADATA_IPS
            .iter()
            .any(|m| m.parse::<IpAddr>().map(normalize_ip).ok() == Some(ip))
}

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
    if host.parse::<IpAddr>().is_ok() {
        return Ok(url);
    }
    if host == "localhost" {
        // P2-4: localhost must answer loopback ONLY; a mixed
        // answer (loopback + public/LAN) is a rebinding shape.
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
        if addrs.is_empty() || !addrs.iter().all(|ip| ip.is_loopback()) {
            return Err("Anisette localhost 解析结果不全是回环地址，拒绝使用".into());
        }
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
        if anisette_resolved_ip_forbidden(*ip) {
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
    use std::sync::atomic::Ordering;
    if portal_waiters().load(Ordering::SeqCst) > 0 {
        return None;
    }
    let guard = portal_lock().try_lock().ok()?;
    // A waiter may have registered between the check and the
    // try_lock (e.g. while the previous holder was releasing):
    // hand the lock back instead of jumping the queue. A waiter
    // registering after this recheck queues behind us fairly.
    if portal_waiters().load(Ordering::SeqCst) > 0 {
        drop(guard);
        return None;
    }
    Some(guard)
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
        // Alternate Display keeps the anyhow error chain
        // (URL, transport source) for classification/logging.
        Ok(Err(e)) => Err(format!("{e:#}")),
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

/// 设备令牌有效期 30 天，滑动续期：每次验证成功时若剩余
/// 不在 [29天, 30天] 内就把 expires_at 推到 now+30天
/// （节流到约每天至多写一次）。活跃设备无感永续；旧
/// 365 天令牌下次验证后收敛到 30 天滑动；连续 30 天
/// 不用的令牌自然过期，须经小助手重新签发。
pub const DEVICE_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;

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
/// Verify a device token, distinguishing a database failure
/// (`Err`) from an invalid/expired/revoked token (`Ok(None)`):
/// callers must not tell the user their token is wrong — or, worse,
/// treat the request as unauthenticated-but-fine — when the lookup
/// itself failed.
pub async fn verify_device_token_result(
    state: &AppState,
    token: &str,
) -> Result<Option<String>, String> {
    let token_hash = hash_hex(token.trim());
    let now_ts = now();
    let row: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT udid, expires_at FROM device_tokens WHERE token_hash = ? \
         AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(&token_hash)
    .bind(now_ts)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    let Some((udid, expires_at)) = row else {
        return Ok(None);
    };
    // 滑动续期：剩余不在 [29天, 30天] 内（快过期、旧 365
    // 天长令牌、或无过期时间）就推到 now+30天，顺带刷
    // last_used_at；窗口内只做节流的 last_used_at 打点，
    // 轮询不每请求写库。更新带 token_hash+未吊销守卫，
    // 并发轮换/吊销后不复活旧令牌。续期写失败不推翻
    // 本次验证（令牌此刻仍有效），只记日志。
    let renew = match expires_at {
        None => true,
        Some(exp) => {
            exp < now_ts + DEVICE_TOKEN_TTL_SECS - 24 * 3600
                || exp > now_ts + DEVICE_TOKEN_TTL_SECS
        }
    };
    let result = if renew {
        sqlx::query(
            "UPDATE device_tokens SET expires_at = ?, last_used_at = ? \
             WHERE udid = ? AND token_hash = ? AND revoked_at IS NULL \
             AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(now_ts + DEVICE_TOKEN_TTL_SECS)
        .bind(now_ts)
        .bind(&udid)
        .bind(&token_hash)
        .bind(now_ts)
        .execute(&state.db)
        .await
    } else {
        sqlx::query(
            "UPDATE device_tokens SET last_used_at = ? WHERE udid = ? \
             AND token_hash = ? AND revoked_at IS NULL \
             AND (last_used_at IS NULL OR last_used_at < ?)",
        )
        .bind(now_ts)
        .bind(&udid)
        .bind(&token_hash)
        .bind(now_ts - 60)
        .execute(&state.db)
        .await
    };
    if let Err(e) = result {
        warn!(
            "device token sliding-renewal update failed: {}",
            redact_sensitive(&e.to_string())
        );
    }
    Ok(Some(udid))
}

/// Compatibility wrapper for callers that only need valid/invalid.
/// A database error still fails closed (`None`) but is logged, so
/// it is never indistinguishable from a bad token in the logs.
/// Prefer `verify_device_token_result` in new code.
pub async fn verify_device_token(state: &AppState, token: &str) -> Option<String> {
    match verify_device_token_result(state, token).await {
        Ok(udid) => udid,
        Err(e) => {
            warn!("device token verification DB error (failing closed): {}", redact_sensitive(&e));
            None
        }
    }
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
        Some(token) => match verify_device_token_result(state, &token).await {
            Ok(Some(udid)) => Ok(Some(udid)),
            Ok(None) => Err(api_error(
                StatusCode::UNAUTHORIZED,
                "device_token_invalid",
                "设备令牌不对、已过期或已被更换，请在向导页重新生成并填进 SideBridge",
            )),
            Err(e) => {
                warn!("device token verification DB error: {}", redact_sensitive(&e));
                Err(api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "device_token_check_failed",
                    "服务器暂时无法校验设备令牌，请稍后重试",
                ))
            }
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
/// Longest quota window in use (7 days, AppID creation). Buckets
/// carry their own window, so this is only the default retention
/// for `rate_limit_record`, not a global prune floor.
const RATE_LIMIT_LONGEST_WINDOW_SECS: i64 = 7 * 86400;

/// One rate-limit bucket. The bucket carries its own window: a
/// short-window caller's cleanup must never erase a 7-day quota
/// bucket's older entries and reset its quota early, and a
/// short-window bucket must not linger for 7 days occupying shard
/// capacity. `bound_count_key` is set on `rate_limit_ok_once_per`
/// once-buckets so a once-key counted under one count-key cannot
/// be replayed as "already counted" under another. `reservations`
/// holds (timestamp, expiry) of outstanding `rate_limit_reserve`
/// calls so `rate_limit_clear` refunds the caller's own entry
/// instead of whichever stamp happens to be newest.
struct Bucket {
    window_secs: i64,
    stamps: Vec<i64>,
    bound_count_key: Option<String>,
    reservations: std::collections::VecDeque<(i64, i64)>,
}

impl Bucket {
    fn new(window_secs: i64) -> Self {
        Bucket {
            window_secs: window_secs.max(1),
            stamps: Vec::new(),
            bound_count_key: None,
            reservations: std::collections::VecDeque::new(),
        }
    }
}

type ShardMap = HashMap<String, Bucket>;

fn attempts() -> &'static [Mutex<ShardMap>; RATE_LIMIT_SHARDS] {
    static ATTEMPTS: OnceLock<[Mutex<ShardMap>; RATE_LIMIT_SHARDS]> = OnceLock::new();
    ATTEMPTS.get_or_init(|| std::array::from_fn(|_| Mutex::new(HashMap::new())))
}

fn shard_for(key: &str) -> (usize, &'static Mutex<ShardMap>) {
    let idx = shard_index(key);
    (idx, &attempts()[idx])
}

/// Stamps still inside `window_secs` (the caller's window, which
/// may be shorter than the bucket's own retention window).
fn live_count(bucket: &Bucket, now_ts: i64, window_secs: i64) -> usize {
    let cutoff = now_ts.saturating_sub(window_secs);
    bucket.stamps.iter().filter(|t| **t > cutoff).count()
}

/// Seconds until this bucket admits another attempt: the
/// (count - max + 1)-th oldest live stamp must age out of the
/// window. None when the bucket is under budget. Pure, so the
/// wait math is table-testable.
fn retry_after_from_stamps(
    stamps: &[i64],
    max: usize,
    window_secs: i64,
    now_ts: i64,
) -> Option<u64> {
    if max == 0 || window_secs <= 0 {
        return None;
    }
    let cutoff = now_ts.saturating_sub(window_secs);
    let mut live: Vec<i64> = stamps.iter().copied().filter(|t| *t > cutoff).collect();
    if live.len() < max {
        return None;
    }
    live.sort_unstable();
    let target = live[live.len() - max];
    let wait = target
        .saturating_add(window_secs)
        .saturating_sub(now_ts)
        .clamp(1, window_secs);
    Some(wait as u64)
}

/// Record the remaining wait for a rejection on `key` so the
/// 429 outlet can emit Retry-After (X-P3-1). A rejection with
/// no full bucket behind it (shard capacity) gets a bounded
/// generic hint instead of the whole window.
fn rejection_wait_for(
    key: &str,
    max: usize,
    window_secs: i64,
    now_ts: i64,
) -> Option<u64> {
    let (_, shard) = shard_for(key);
    let map = shard.lock().unwrap_or_else(|p| p.into_inner());
    map.get(key).and_then(|bucket| {
        retry_after_from_stamps(&bucket.stamps, max, window_secs, now_ts)
    })
}

fn note_rejection_for(key: &str, max: usize, window_secs: i64, now_ts: i64) {
    let wait = rejection_wait_for(key, max, window_secs, now_ts);
    note_rate_limit_rejection(
        wait.unwrap_or_else(|| (window_secs.max(1) as u64).min(BUSY_RETRY_AFTER_SECS)),
    );
}

/// Drop stamps/reservations past this bucket's own window.
fn prune_bucket(bucket: &mut Bucket, now_ts: i64) {
    let cutoff = now_ts.saturating_sub(bucket.window_secs.max(1));
    bucket.stamps.retain(|t| *t > cutoff);
    bucket.reservations.retain(|(_, expiry)| *expiry > now_ts);
}

/// Window-aware cleanup of every bucket in a shard: each bucket
/// keeps stamps inside its own window (a 7-day AppID bucket keeps
/// 7 days; a 10-minute failure bucket keeps 10 minutes), and
/// buckets left empty are removed so expired keys never occupy
/// capacity forever.
fn prune_shard(map: &mut ShardMap, now_ts: i64) {
    map.retain(|_, bucket| {
        prune_bucket(bucket, now_ts);
        !bucket.stamps.is_empty() || !bucket.reservations.is_empty()
    });
}

/// Amortized per-shard cleanup: full prune at most once a minute
/// per shard, and at capacity at most once every 5 seconds, so
/// key-spraying cannot force an O(n) scan per request against a
/// full shard or evict live buckets — a full shard refuses *new*
/// keys instead (fail closed, no eviction of the oldest).
fn maybe_prune(shard_idx: usize, map: &mut ShardMap, now_ts: i64) {
    static LAST_PRUNE: OnceLock<[std::sync::atomic::AtomicI64; RATE_LIMIT_SHARDS]> =
        OnceLock::new();
    let last = LAST_PRUNE
        .get_or_init(|| std::array::from_fn(|_| std::sync::atomic::AtomicI64::new(0)));
    let idx = shard_idx.min(RATE_LIMIT_SHARDS - 1);
    let elapsed = now_ts - last[idx].load(std::sync::atomic::Ordering::Relaxed);
    if elapsed >= 60 || (map.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD && elapsed >= 5) {
        last[idx].store(now_ts, std::sync::atomic::Ordering::Relaxed);
        prune_shard(map, now_ts);
    }
}

/// Degenerate parameters fail closed instead of silently becoming
/// "unlimited" (max == 0 used to reject everything only by
/// accident of `len >= 0`; window <= 0 made every stamp instantly
/// expire and disabled the limit).
fn rate_params_ok(max: usize, window_secs: i64) -> bool {
    max > 0 && window_secs > 0
}

/// Record an attempt under `key`; false when the budget is exhausted.
/// For quotas where every call counts (session creation, Apple-login
/// starts). Credential checks use the failure-only trio below.
pub fn rate_limit_ok(key: &str, max: usize, window_secs: i64) -> bool {
    rate_limit_ok_at(key, max, window_secs, now(), false)
}

fn rate_limit_ok_at(
    key: &str,
    max: usize,
    window_secs: i64,
    now_ts: i64,
    record_reservation: bool,
) -> bool {
    if !rate_params_ok(max, window_secs) {
        return false;
    }
    let (idx, shard) = shard_for(key);
    let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
    maybe_prune(idx, &mut map, now_ts);
    // Read-only verdict first: a rejected attempt writes nothing
    // (no fresh empty bucket occupying capacity).
    match map.get(key) {
        Some(bucket) if live_count(bucket, now_ts, window_secs) >= max => {
            let wait = retry_after_from_stamps(
                &bucket.stamps,
                max,
                window_secs,
                now_ts,
            )
            .unwrap_or(BUSY_RETRY_AFTER_SECS);
            drop(map);
            note_rate_limit_rejection(wait);
            return false;
        }
        None if map.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD => {
            drop(map);
            note_rate_limit_rejection(BUSY_RETRY_AFTER_SECS);
            return false;
        }
        _ => {}
    }
    let bucket = map.entry(key.to_string()).or_insert_with(|| Bucket::new(window_secs));
    bucket.window_secs = bucket.window_secs.max(window_secs);
    prune_bucket(bucket, now_ts);
    bucket.stamps.push(now_ts);
    if record_reservation && bucket.reservations.len() < RATE_LIMIT_MAX_KEYS_PER_SHARD {
        bucket
            .reservations
            .push_back((now_ts, now_ts.saturating_add(window_secs)));
    }
    true
}

fn shard_index(key: &str) -> usize {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % RATE_LIMIT_SHARDS
}

/// Lock every rate-limit shard in index order. Only the multi-bucket
/// atomic operations below do this; they are credential/recovery
/// gates (already rate-limited, short critical sections), and
/// holding all shards is what makes their verdicts atomic across
/// buckets that may live in any shard combination.
fn lock_all_rate_shards(
    now_ts: i64,
) -> Vec<std::sync::MutexGuard<'static, ShardMap>> {
    attempts()
        .iter()
        .enumerate()
        .map(|(idx, shard)| {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            maybe_prune(idx, &mut map, now_ts);
            map
        })
        .collect()
}


/// Capacity precheck for a set of possibly-new buckets: distinct
/// new keys sharing a shard each need a slot, all checked before
/// any write so a full shard rejects with zero consumption.


/// Atomically reserve one attempt against BOTH buckets (REV-18):
/// the old sequential `reserve(a) || reserve(b)` consumed `a` even
/// when `b` rejected, so a caller already over the session budget
/// kept burning the shared IP budget (and vice versa) on requests
/// that never proceeded. Here both verdicts and both capacity
/// prechecks happen before either stamp commits; rejection writes
/// nothing. Reservations are recorded for both, so
/// `rate_limit_clear` can refund either bucket as before.
pub fn rate_limit_reserve_pair(
    key_a: &str,
    max_a: usize,
    window_a: i64,
    key_b: &str,
    max_b: usize,
    window_b: i64,
) -> bool {
    if !rate_params_ok(max_a, window_a) || !rate_params_ok(max_b, window_b) {
        return false;
    }
    if key_a == key_b {
        // One bucket, one stamp; the stricter budget governs.
        return rate_limit_ok_at(
            key_a,
            max_a.min(max_b),
            window_a.max(window_b),
            now(),
            true,
        );
    }
    let now_ts = now();
    let admitted = {
        let mut guards = lock_all_rate_shards(now_ts);
        let mut maps: Vec<&mut ShardMap> =
            guards.iter_mut().map(|g| &mut **g).collect();
        rate_limit_reserve_pair_in(
            &mut maps,
            key_a,
            max_a,
            window_a,
            key_b,
            max_b,
            window_b,
            now_ts,
            RATE_LIMIT_MAX_KEYS_PER_SHARD,
        )
    };
    if !admitted {
        // The wait is whichever rejecting bucket frees last;
        // a bucket that did not reject contributes nothing.
        let wait = [
            rejection_wait_for(key_a, max_a, window_a, now_ts),
            rejection_wait_for(key_b, max_b, window_b, now_ts),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(BUSY_RETRY_AFTER_SECS);
        note_rate_limit_rejection(wait);
    }
    admitted
}

#[allow(clippy::too_many_arguments)]
fn rate_limit_reserve_pair_in(
    maps: &mut [&mut ShardMap],
    key_a: &str,
    max_a: usize,
    window_a: i64,
    key_b: &str,
    max_b: usize,
    window_b: i64,
    now_ts: i64,
    capacity: usize,
) -> bool {
    // Reborrow as plain slices for the read-only helpers.
    let read_maps: Vec<&ShardMap> = maps.iter().map(|m| &**m).collect();
    let admits = |key: &str, max: usize, window: i64| match read_maps[shard_index(key)].get(key) {
        Some(bucket) => live_count(bucket, now_ts, window) < max,
        None => true,
    };
    if !admits(key_a, max_a, window_a) || !admits(key_b, max_b, window_b) {
        return false;
    }
    let mut needed = [0usize; RATE_LIMIT_SHARDS];
    for key in [key_a, key_b] {
        let idx = shard_index(key);
        if !read_maps[idx].contains_key(key) {
            needed[idx] += 1;
        }
    }
    if needed
        .iter()
        .enumerate()
        .any(|(idx, need)| read_maps[idx].len() + need > capacity)
    {
        return false;
    }
    drop(read_maps);
    for (key, window) in [(key_a, window_a), (key_b, window_b)] {
        let idx = shard_index(key);
        let bucket = maps[idx]
            .entry(key.to_string())
            .or_insert_with(|| Bucket::new(window));
        bucket.window_secs = bucket.window_secs.max(window);
        prune_bucket(bucket, now_ts);
        bucket.stamps.push(now_ts);
        if bucket.reservations.len() < RATE_LIMIT_MAX_KEYS_PER_SHARD {
            bucket
                .reservations
                .push_back((now_ts, now_ts.saturating_add(window)));
        }
    }
    true
}

/// Atomically count a per-session attempt cap AND a once-per-session
/// recovery budget (REV-18): the old sequential pair consumed the
/// attempt cap when the recovery budget rejected (and would have
/// consumed the recovery budget when the attempt cap rejected if
/// reordered). All verdicts/capacity checks precede all writes.
/// An already-counted `once_key` still counts against the attempt
/// cap (retries are bounded) but not the recovery budget again.
pub fn rate_limit_ok_attempt_and_once_per(
    attempt_key: &str,
    attempt_max: usize,
    count_key: &str,
    once_key: &str,
    once_max: usize,
    window_secs: i64,
) -> bool {
    if !rate_params_ok(attempt_max, window_secs) || !rate_params_ok(once_max, window_secs) {
        return false;
    }
    let now_ts = now();
    let admitted = {
        let mut guards = lock_all_rate_shards(now_ts);
        let mut maps: Vec<&mut ShardMap> =
            guards.iter_mut().map(|g| &mut **g).collect();
        rate_limit_attempt_and_once_in(
            &mut maps,
            attempt_key,
            attempt_max,
            count_key,
            once_key,
            once_max,
            window_secs,
            now_ts,
            RATE_LIMIT_MAX_KEYS_PER_SHARD,
        )
    };
    if !admitted {
        let wait = [
            rejection_wait_for(attempt_key, attempt_max, window_secs, now_ts),
            rejection_wait_for(count_key, once_max, window_secs, now_ts),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(BUSY_RETRY_AFTER_SECS);
        note_rate_limit_rejection(wait);
    }
    admitted
}

#[allow(clippy::too_many_arguments)]
fn rate_limit_attempt_and_once_in(
    maps: &mut [&mut ShardMap],
    attempt_key: &str,
    attempt_max: usize,
    count_key: &str,
    once_key: &str,
    once_max: usize,
    window_secs: i64,
    now_ts: i64,
    capacity: usize,
) -> bool {
    let already_counted = maps[shard_index(once_key)].get(once_key)
        .map(|bucket| {
            bucket.bound_count_key.as_deref() == Some(count_key)
                && live_count(bucket, now_ts, window_secs) > 0
        })
        .unwrap_or(false);
    // Read-only verdicts first: no partial consumption.
    if let Some(bucket) = maps[shard_index(attempt_key)].get(attempt_key) {
        if live_count(bucket, now_ts, window_secs) >= attempt_max {
            return false;
        }
    }
    if !already_counted {
        if let Some(bucket) = maps[shard_index(count_key)].get(count_key) {
            if live_count(bucket, now_ts, window_secs) >= once_max {
                return false;
            }
        }
    }
    let mut needed = [0usize; RATE_LIMIT_SHARDS];
    let mut seen: Vec<&str> = Vec::new();
    for key in [attempt_key, count_key, once_key] {
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        // Already-counted once/count buckets need no new slot.
        if already_counted && (key == count_key || key == once_key) {
            continue;
        }
        let idx = shard_index(key);
        if !maps[idx].contains_key(key) {
            needed[idx] += 1;
        }
    }
    if needed
        .iter()
        .enumerate()
        .any(|(idx, need)| maps[idx].len() + need > capacity)
    {
        return false;
    }
    // Commit: attempt always; count+once only on first presentation.
    let commit = |maps: &mut [&mut ShardMap], key: &str, bound: Option<Option<String>>| {
        let idx = shard_index(key);
        let bucket = maps[idx]
            .entry(key.to_string())
            .or_insert_with(|| Bucket::new(window_secs));
        bucket.window_secs = bucket.window_secs.max(window_secs);
        prune_bucket(bucket, now_ts);
        if let Some(bound) = bound {
            bucket.bound_count_key = bound;
        }
        bucket.stamps.push(now_ts);
    };
    commit(maps, attempt_key, None);
    if !already_counted {
        if count_key != attempt_key {
            commit(maps, count_key, Some(None));
        }
        if once_key != attempt_key && once_key != count_key {
            commit(maps, once_key, Some(Some(count_key.to_string())));
        } else if once_key == count_key {
            let idx = shard_index(once_key);
            if let Some(bucket) = maps[idx].get_mut(once_key) {
                bucket.bound_count_key = Some(count_key.to_string());
            }
        }
    }
    true
}

/// Count one attempt against `count_key`'s budget only the first
/// time `once_key` is seen within the window; repeats of the same
/// `once_key` (bound to the same `count_key`) are admitted without
/// counting again. For multi-step flows that legitimately present
/// several requests for one logical operation (known-device
/// recovery uploads two pairing files in one wizard session): the
/// operation must consume one budget slot, and a retry of the
/// second step inside the same session must not be locked out by
/// the first step's count. Distinct `once_key`s (new sessions)
/// still each count, so repeated fresh attempts remain
/// rate-limited.
///
/// Atomicity: both shard locks are held for the whole decision
/// (acquired in ascending shard-index order; one lock when both
/// keys share a shard), the budget verdict and the capacity
/// precheck for *both* buckets happen before any write, and both
/// stamps commit with the same timestamp. A full shard therefore
/// rejects with zero writes — never a count stamp without its
/// once stamp (which would double-count the retry) or vice versa
/// (which would admit the operation for free) — and concurrent
/// first presentations of one `once_key` count exactly once.
pub fn rate_limit_ok_once_per(
    count_key: &str,
    once_key: &str,
    max: usize,
    window_secs: i64,
) -> bool {
    if !rate_params_ok(max, window_secs) {
        return false;
    }
    let (count_idx, count_shard) = shard_for(count_key);
    let (once_idx, once_shard) = shard_for(once_key);
    let now_ts = now();
    let admitted = if count_idx == once_idx {
        let mut map = count_shard.lock().unwrap_or_else(|p| p.into_inner());
        maybe_prune(count_idx, &mut map, now_ts);
        rate_limit_ok_once_per_in(
            &mut map,
            None,
            count_key,
            once_key,
            max,
            window_secs,
            now_ts,
            RATE_LIMIT_MAX_KEYS_PER_SHARD,
        )
    } else if count_idx < once_idx {
        let mut count_map = count_shard.lock().unwrap_or_else(|p| p.into_inner());
        let mut once_map = once_shard.lock().unwrap_or_else(|p| p.into_inner());
        maybe_prune(count_idx, &mut count_map, now_ts);
        maybe_prune(once_idx, &mut once_map, now_ts);
        rate_limit_ok_once_per_in(
            &mut count_map,
            Some(&mut once_map),
            count_key,
            once_key,
            max,
            window_secs,
            now_ts,
            RATE_LIMIT_MAX_KEYS_PER_SHARD,
        )
    } else {
        // Ascending shard order regardless of which key is which.
        let mut once_map = once_shard.lock().unwrap_or_else(|p| p.into_inner());
        let mut count_map = count_shard.lock().unwrap_or_else(|p| p.into_inner());
        maybe_prune(once_idx, &mut once_map, now_ts);
        maybe_prune(count_idx, &mut count_map, now_ts);
        rate_limit_ok_once_per_in(
            &mut count_map,
            Some(&mut once_map),
            count_key,
            once_key,
            max,
            window_secs,
            now_ts,
            RATE_LIMIT_MAX_KEYS_PER_SHARD,
        )
    };
    if !admitted {
        note_rejection_for(count_key, max, window_secs, now_ts);
    }
    admitted
}

/// Core of `rate_limit_ok_once_per` over already-locked maps.
/// `once_map == None` means both keys live in `count_map` (same
/// shard) and capacity must cover both new buckets at once.
fn rate_limit_ok_once_per_in(
    count_map: &mut ShardMap,
    once_map: Option<&mut ShardMap>,
    count_key: &str,
    once_key: &str,
    max: usize,
    window_secs: i64,
    now_ts: i64,
    capacity: usize,
) -> bool {
    if !rate_params_ok(max, window_secs) {
        return false;
    }
    if count_key == once_key {
        // Degenerate single-bucket case: one slot, one stamp.
        match count_map.get(count_key) {
            Some(bucket) => {
                if bucket.bound_count_key.as_deref() == Some(count_key)
                    && live_count(bucket, now_ts, window_secs) > 0
                {
                    return true;
                }
                if live_count(bucket, now_ts, window_secs) >= max {
                    return false;
                }
            }
            None if count_map.len() >= capacity => return false,
            None => {}
        }
        let bucket = count_map
            .entry(count_key.to_string())
            .or_insert_with(|| Bucket::new(window_secs));
        bucket.window_secs = bucket.window_secs.max(window_secs);
        prune_bucket(bucket, now_ts);
        bucket.bound_count_key = Some(count_key.to_string());
        bucket.stamps.push(now_ts);
        return true;
    }
    // Phase 1 (read-only): already counted under this count_key?
    // The binding check stops a once-key counted under a cheap
    // count-key from being replayed as pre-counted under another.
    let once_ref: &ShardMap = match once_map.as_deref() {
        Some(map) => map,
        None => count_map,
    };
    if let Some(bucket) = once_ref.get(once_key) {
        if bucket.bound_count_key.as_deref() == Some(count_key)
            && live_count(bucket, now_ts, window_secs) > 0
        {
            return true;
        }
    }
    // Phase 2 (read-only): budget verdict.
    if let Some(bucket) = count_map.get(count_key) {
        if live_count(bucket, now_ts, window_secs) >= max {
            return false;
        }
    }
    // Phase 3 (read-only): capacity precheck for both buckets
    // before writing either. Same shard needs both slots at once.
    let need_count = usize::from(!count_map.contains_key(count_key));
    let need_once = usize::from(!once_ref.contains_key(once_key));
    let fits = match &once_map {
        None => count_map.len() + need_count + need_once <= capacity,
        Some(map) => {
            count_map.len() + need_count <= capacity && map.len() + need_once <= capacity
        }
    };
    if !fits {
        return false;
    }
    // Phase 4: commit both stamps with the same timestamp. From
    // here nothing can fail, so the pair is never half-written.
    {
        let bucket = count_map
            .entry(count_key.to_string())
            .or_insert_with(|| Bucket::new(window_secs));
        bucket.window_secs = bucket.window_secs.max(window_secs);
        prune_bucket(bucket, now_ts);
        // A count bucket is not a once bucket: if this key was
        // previously (mis)used as a once-key, drop the stale
        // binding so it cannot later claim "already counted".
        bucket.bound_count_key = None;
        bucket.stamps.push(now_ts);
    }
    let once_map: &mut ShardMap = match once_map {
        Some(map) => map,
        None => count_map,
    };
    {
        let bucket = once_map
            .entry(once_key.to_string())
            .or_insert_with(|| Bucket::new(window_secs));
        bucket.window_secs = bucket.window_secs.max(window_secs);
        prune_bucket(bucket, now_ts);
        bucket.bound_count_key = Some(count_key.to_string());
        bucket.stamps.push(now_ts);
    }
    true
}

/// Failure-only limiting: peek before verifying a credential…
pub fn rate_limit_check(key: &str, max: usize, window_secs: i64) -> bool {
    if !rate_params_ok(max, window_secs) {
        return false;
    }
    let now_ts = now();
    let (idx, shard) = shard_for(key);
    let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
    maybe_prune(idx, &mut map, now_ts);
    let admitted = match map.get(key) {
        Some(bucket) => live_count(bucket, now_ts, window_secs) < max,
        // Unknown key on a saturated shard: fail closed rather than
        // evicting someone else's failure bucket.
        None => map.len() < RATE_LIMIT_MAX_KEYS_PER_SHARD,
    };
    if !admitted {
        let wait = map
            .get(key)
            .and_then(|bucket| {
                retry_after_from_stamps(&bucket.stamps, max, window_secs, now_ts)
            })
            .unwrap_or(BUSY_RETRY_AFTER_SECS);
        drop(map);
        note_rate_limit_rejection(wait);
    }
    admitted
}

/// Reserve one attempt up front (counts immediately). Credential
/// checks must reserve before running an expensive KDF / lookup:
/// check-then-record lets unlimited concurrent guesses all pass the
/// check before any failure is recorded. On success the caller
/// clears the bucket (except shared IP buckets for pairing codes,
/// where clearing would let an attacker reset their own budget).
/// The reservation is remembered so `rate_limit_clear` refunds
/// this caller's own stamp.
pub fn rate_limit_reserve(key: &str, max: usize, window_secs: i64) -> bool {
    rate_limit_ok_at(key, max, window_secs, now(), true)
}

/// Record one attempt after the fact (quota consumed only once the
/// operation actually happens, e.g. an AppID was really created).
/// Retained for the longest quota window (7 days).
pub fn rate_limit_record(key: &str) {
    rate_limit_record_at(key, RATE_LIMIT_LONGEST_WINDOW_SECS, now());
}

/// Record one attempt retained for `window_secs` (SB-SRV-05 global
/// pairing-code failure budget: check with rate_limit_check, record
/// failures only, never clear on success).
pub fn rate_limit_record_window(key: &str, window_secs: i64) {
    rate_limit_record_at(key, window_secs, now());
}

fn rate_limit_record_at(key: &str, window_secs: i64, now_ts: i64) {
    if window_secs <= 0 {
        return;
    }
    let (idx, shard) = shard_for(key);
    let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
    maybe_prune(idx, &mut map, now_ts);
    if !map.contains_key(key) && map.len() >= RATE_LIMIT_MAX_KEYS_PER_SHARD {
        return;
    }
    let bucket = map.entry(key.to_string()).or_insert_with(|| Bucket::new(window_secs));
    bucket.window_secs = bucket.window_secs.max(window_secs);
    prune_bucket(bucket, now_ts);
    // Never let a single bucket grow without bound between prunes.
    if bucket.stamps.len() < 10_000 {
        bucket.stamps.push(now_ts);
    }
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
    rate_limit_record_at(key, 3600, now());
}

/// …and refund the reservation on success. Only the caller's own
/// reserved stamp is removed, never the whole bucket and never
/// whichever stamp is newest: buckets are keyed by client IP, so
/// clearing everything (or popping the newest stamp, which may be
/// a co-located attacker's just-recorded failure) would refund
/// the attacker and reset their guessing budget. Reservations are
/// refunded FIFO; a clear with no outstanding reservation removes
/// the oldest stamp. Prior failures stay until they age out.
pub fn rate_limit_clear(key: &str) {
    rate_limit_clear_at(key, now());
}

fn rate_limit_clear_at(key: &str, now_ts: i64) {
    let mut map = shard_for(key)
        .1
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let Some(bucket) = map.get_mut(key) else {
        return;
    };
    prune_bucket(bucket, now_ts);
    match bucket.reservations.pop_front() {
        Some((reserved_at, _)) => {
            if let Some(pos) = bucket.stamps.iter().position(|t| *t == reserved_at) {
                bucket.stamps.remove(pos);
            }
        }
        None => {
            if let Some((pos, _)) = bucket.stamps.iter().enumerate().min_by_key(|(_, t)| *t) {
                bucket.stamps.remove(pos);
            }
        }
    }
    if bucket.stamps.is_empty() && bucket.reservations.is_empty() {
        map.remove(key);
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

    #[tokio::test]
    async fn dns_rebinding_identity_forgery_is_not_logged_in() {
        // P1-1: loopback peer (rebound attacker name) + forged
        // Remote-User, no proxy hop: identity stripped, public,
        // portal not logged in.
        let mut h = headers(&[
            ("host", "attacker.example.com"),
            ("remote-user", "admin"),
            ("x-forwarded-proto", "https"),
        ]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_public_request(&h));
        assert!(!h.contains_key("remote-user"));
        assert!(!portal_logged_in(&h).await);
        // Even with a forwarded public client, a non-allowlisted
        // public host does not keep identity headers.
        let mut h = headers(&[
            ("host", "attacker.example.com"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-host", "attacker.example.com"),
            ("remote-user", "admin"),
        ]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_public_request(&h));
        assert!(!h.contains_key("remote-user"));
        assert!(!portal_logged_in(&h).await);
    }

    #[test]
    fn cidr_env_only_separators_means_defaults() {
        // P3-2 parse level: all-empty entries yield no entries;
        // parse_cidr_list treats that as unset (defaults).
        assert!(parse_cidr_entries("X", ",,,").unwrap().is_empty());
        assert_eq!(parse_cidr_entries("X", "127.0.0.0/8,,").unwrap().len(), 1);
    }

    #[test]
    fn serve_and_direct_tailnet_are_management() {
        // Tailscale Serve via loopback proxy, tailnet client.
        let mut h = headers(&[
            ("host", "100.101.102.103:8443"),
            ("x-forwarded-for", "100.101.102.103"),
            ("x-forwarded-host", "100.101.102.103:8443"),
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
        // A loopback peer explicitly treated as a proxy but lacking
        // X-Forwarded-For must fail closed rather than inherit the
        // direct-local management bypass.
        let mut h = headers(&[("host", "localhost:3000")]);
        normalize_channel(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert!(is_public_request(&h));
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
    fn anisette_url_query_rejected_at_validation() {
        // N6 regression: a query string used to pass validation
        // (set/startup succeeded) and only fail when the proxy
        // parsed the upstream at provider build time. Every
        // query shape must now be refused by validate itself,
        // with the same message parse_upstream uses.
        for url in [
            "https://ani.example.com?x=1",
            "https://ani.example.com/?x=1",
            "https://ani.example.com/ani?x=1",
            "https://ani.example.com/?",
            "http://127.0.0.1:8080?x=1",
            "https://[2606:4700::1]:8443/ani?x=1",
        ] {
            let err = validate_anisette_url(url).unwrap_err();
            assert!(err.contains("查询参数"), "{url}: {err}");
        }
        // Query-free bases (incl. path prefix / trailing slash)
        // stay accepted.
        assert!(validate_anisette_url("https://ani.example.com/ani").is_ok());
        assert!(validate_anisette_url("https://ani.example.com/ani/").is_ok());
        assert!(validate_anisette_url("http://127.0.0.1:8080/ani").is_ok());
    }

    #[tokio::test]
    async fn anisette_url_query_rejected_before_dns_at_set_time() {
        // set_anisette_url / startup call the resolved variant:
        // the query must be refused there too, before any DNS.
        let err = validate_anisette_url_resolved("http://127.0.0.1:8080?x=1")
            .await
            .unwrap_err();
        assert!(err.contains("查询参数"), "{err}");
    }

    #[test]
    fn retry_after_wait_math() {
        // Under budget: no wait.
        assert_eq!(retry_after_from_stamps(&[100], 2, 600, 200), None);
        // Full: oldest stamp (100) leaves the 600s window at
        // 700, so at 200 the wait is 500.
        assert_eq!(
            retry_after_from_stamps(&[100, 150], 2, 600, 200),
            Some(500)
        );
        // Over-full (recorded failures): count-max+1 stamps
        // must age out; the second-oldest governs.
        assert_eq!(
            retry_after_from_stamps(&[100, 150, 190], 2, 600, 200),
            Some(550)
        );
        // Expired stamps do not count.
        assert_eq!(
            retry_after_from_stamps(&[0, 150, 190], 2, 600, 800),
            None
        );
        // Degenerate parameters never produce a wait.
        assert_eq!(retry_after_from_stamps(&[100], 0, 600, 200), None);
        assert_eq!(retry_after_from_stamps(&[100], 1, 0, 200), None);
    }

    #[tokio::test]
    async fn rate_limited_429_carries_retry_after_header_and_body() {
        let uniq = format!("test-retry-after-{}", std::process::id());
        clear_rate_limit_rejection();
        assert!(rate_limit_ok(&uniq, 1, 600));
        assert!(!rate_limit_ok(&uniq, 1, 600));
        let resp = api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "太频繁",
        );
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let header_wait: u64 = resp
            .headers()
            .get(header::RETRY_AFTER)
            .expect("429 must carry Retry-After")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        // One stamp in a 600s window: wait is (just under) 600.
        assert!((590..=600).contains(&header_wait), "{header_wait}");
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value["error"]["retryAfterSecs"].as_u64(),
            Some(header_wait)
        );
        // Consumed: a second unrelated 429 falls back to the
        // busy hint, and non-429 errors carry no header.
        let resp = api_error(StatusCode::TOO_MANY_REQUESTS, "upload_busy", "忙");
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .unwrap()
                .to_str()
                .unwrap(),
            BUSY_RETRY_AFTER_SECS.to_string()
        );
        let resp = api_error(StatusCode::BAD_REQUEST, "bad_request", "x");
        assert!(resp.headers().get(header::RETRY_AFTER).is_none());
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
    #[test]
    fn rate_limit_once_per_same_and_different_shard() {
        // Find one key pair sharing a shard and one pair split
        // across shards; both must count a session exactly once.
        let uniq = format!("test-shard-{}-{}", std::process::id(), now());
        let count = format!("{uniq}:count");
        let count_idx = shard_for(&count).0;
        let mut same = None;
        let mut different = None;
        for i in 0..10_000 {
            let candidate = format!("{uniq}:session-{i}");
            if shard_for(&candidate).0 == count_idx {
                same.get_or_insert(candidate);
            } else {
                different.get_or_insert(candidate);
            }
            if same.is_some() && different.is_some() {
                break;
            }
        }
        let same = same.expect("same-shard session key");
        let different = different.expect("different-shard session key");
        assert!(rate_limit_ok_once_per(&count, &same, 2, 3600));
        assert!(rate_limit_ok_once_per(&count, &same, 2, 3600));
        assert!(rate_limit_ok_once_per(&count, &different, 2, 3600));
        assert!(rate_limit_ok_once_per(&count, &different, 2, 3600));
        // Budget of 2 is now exactly consumed by the two sessions.
        assert!(!rate_limit_ok_once_per(&count, &format!("{uniq}:session-new"), 2, 3600));
    }

    #[test]
    fn rate_limit_once_per_binds_once_key_to_count_key() {
        let uniq = format!("test-bind-{}-{}", std::process::id(), now());
        let count_a = format!("{uniq}:count-a");
        let count_b = format!("{uniq}:count-b");
        let session = format!("{uniq}:session");
        assert!(rate_limit_ok_once_per(&count_a, &session, 1, 3600));
        assert!(rate_limit_ok_once_per(&count_a, &session, 1, 3600));
        // The same once-key under a different count-key is not
        // "already counted" there: it counts against B too.
        assert!(rate_limit_ok_once_per(&count_b, &session, 1, 3600));
        assert!(rate_limit_ok_once_per(&count_b, &session, 1, 3600));
        // Rebound to B, so presenting it under A again counts
        // against A — whose budget of 1 is already spent.
        assert!(!rate_limit_ok_once_per(&count_a, &session, 1, 3600));
    }

    #[test]
    fn rate_limit_once_per_capacity_full_writes_nothing() {
        let now_ts = 1_700_000_000;
        let filler = |map: &mut ShardMap, keys: &[&str]| {
            for key in keys {
                let mut bucket = Bucket::new(3600);
                bucket.stamps.push(now_ts);
                map.insert(key.to_string(), bucket);
            }
        };
        // Count shard full, once shard empty: reject, and the
        // once bucket must not be written on its own.
        let mut count_map = ShardMap::new();
        let mut once_map = ShardMap::new();
        filler(&mut count_map, &["f1", "f2"]);
        assert!(!rate_limit_ok_once_per_in(
            &mut count_map, Some(&mut once_map), "count", "once", 5, 3600, now_ts, 2
        ));
        assert_eq!(count_map.len(), 2);
        assert!(!count_map.contains_key("count"));
        assert!(once_map.is_empty());
        // Once shard full, count shard empty: reject, and the
        // count stamp must not be written on its own (the old
        // half-completion double-counted the retry).
        let mut count_map = ShardMap::new();
        let mut once_map = ShardMap::new();
        filler(&mut once_map, &["f1", "f2"]);
        assert!(!rate_limit_ok_once_per_in(
            &mut count_map, Some(&mut once_map), "count", "once", 5, 3600, now_ts, 2
        ));
        assert!(count_map.is_empty());
        assert_eq!(once_map.len(), 2);
        assert!(!once_map.contains_key("once"));
        // Same shard with only one free slot but two new buckets
        // needed: reject with zero writes.
        let mut map = ShardMap::new();
        filler(&mut map, &["f1"]);
        assert!(!rate_limit_ok_once_per_in(
            &mut map, None, "count", "once", 5, 3600, now_ts, 2
        ));
        assert_eq!(map.len(), 1);
        assert!(!map.contains_key("count") && !map.contains_key("once"));
        // Same shard with both slots free: both stamps commit
        // with the same timestamp.
        let mut map = ShardMap::new();
        assert!(rate_limit_ok_once_per_in(
            &mut map, None, "count", "once", 5, 3600, now_ts, 2
        ));
        assert_eq!(map["count"].stamps, vec![now_ts]);
        assert_eq!(map["once"].stamps, vec![now_ts]);
        assert_eq!(map["once"].bound_count_key.as_deref(), Some("count"));
    }

    #[test]
    fn rate_limit_prune_keeps_seven_day_bucket() {
        let now_ts = 1_700_000_000;
        let mut map = ShardMap::new();
        // 7-day AppID quota bucket: a 6-day-old stamp is still
        // inside its window and must survive cleanup driven by
        // short-window traffic.
        let mut appid = Bucket::new(7 * 86400);
        appid.stamps = vec![now_ts - 6 * 86400, now_ts - 3600];
        map.insert("appid-new:device".to_string(), appid);
        // Expired short-window bucket: removed, freeing capacity.
        let mut stale = Bucket::new(600);
        stale.stamps = vec![now_ts - 3600];
        map.insert("code:1.2.3.4".to_string(), stale);
        // Live short-window bucket: kept.
        let mut live = Bucket::new(600);
        live.stamps = vec![now_ts - 10];
        map.insert("code:5.6.7.8".to_string(), live);
        prune_shard(&mut map, now_ts);
        assert_eq!(
            map["appid-new:device"].stamps,
            vec![now_ts - 6 * 86400, now_ts - 3600]
        );
        assert!(!map.contains_key("code:1.2.3.4"));
        assert_eq!(map["code:5.6.7.8"].stamps, vec![now_ts - 10]);
    }

    #[test]
    fn rate_limit_once_per_concurrent_duplicates_count_once() {
        let uniq = format!("test-conc-{}-{}", std::process::id(), now());
        let count = format!("{uniq}:count");
        let session = format!("{uniq}:session");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let count = count.clone();
                let session = session.clone();
                std::thread::spawn(move || {
                    rate_limit_ok_once_per(&count, &session, 2, 3600)
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().unwrap());
        }
        // Exactly one of the budget of 2 was consumed: one more
        // distinct session fits, a third does not.
        assert!(rate_limit_ok_once_per(&count, &format!("{uniq}:s2"), 2, 3600));
        assert!(!rate_limit_ok_once_per(&count, &format!("{uniq}:s3"), 2, 3600));
    }

    #[test]
    fn rate_limit_clear_refunds_own_reservation_only() {
        let uniq = format!("test-clear-{}-{}", std::process::id(), now());
        let key = format!("{uniq}:bucket");
        let t0 = now();
        // Own reservation at t0, then a co-located failure at t0+5.
        assert!(rate_limit_ok_at(&key, 10, 600, t0, true));
        rate_limit_record_at(&key, 600, t0 + 5);
        rate_limit_clear_at(&key, t0 + 10);
        let (_, shard) = shard_for(&key);
        let map = shard.lock().unwrap_or_else(|p| p.into_inner());
        // The failure stamp survives; only our reservation is gone.
        assert_eq!(map[&key].stamps, vec![t0 + 5]);
        drop(map);
        // Cleanup so the global shard is left as found.
        shard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
    }

    #[test]
    fn rate_limit_degenerate_params_fail_closed() {
        let uniq = format!("test-params-{}-{}", std::process::id(), now());
        let key = format!("{uniq}:bucket");
        assert!(!rate_limit_ok(&key, 0, 3600));
        assert!(!rate_limit_ok(&key, 5, 0));
        assert!(!rate_limit_ok(&key, 5, -60));
        assert!(!rate_limit_check(&key, 0, 3600));
        assert!(!rate_limit_check(&key, 5, 0));
        assert!(!rate_limit_ok_once_per(&key, &format!("{uniq}:once"), 0, 3600));
        assert!(!rate_limit_ok_once_per(&key, &format!("{uniq}:once"), 5, -1));
        // Nothing was written for the rejected calls.
        let (_, shard) = shard_for(&key);
        assert!(!shard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&key));
    }

    #[test]
    fn rate_limit_reserve_pair_rejection_consumes_neither() {
        let uniq = format!("test-pair-{}-{}", std::process::id(), now());
        let a = format!("{uniq}:a");
        let b = format!("{uniq}:b");
        // Exhaust b alone first.
        assert!(rate_limit_reserve(&b, 1, 600));
        // Pair rejection (b full) must not consume a.
        assert!(!rate_limit_reserve_pair(&a, 1, 600, &b, 1, 600));
        assert!(rate_limit_check(&a, 1, 600));
        // Successful pair consumes both exactly once.
        let c = format!("{uniq}:c");
        assert!(rate_limit_reserve_pair(&a, 1, 600, &c, 1, 600));
        assert!(!rate_limit_check(&a, 1, 600));
        assert!(!rate_limit_check(&c, 1, 600));
        // Degenerate params fail closed and write nothing.
        let d = format!("{uniq}:d");
        assert!(!rate_limit_reserve_pair(&d, 0, 600, &c, 1, 600));
        assert!(rate_limit_check(&d, 1, 600));
    }

    #[test]
    fn allowed_hosts_parse_tolerates_empty_entries() {
        // Trailing comma / doubled commas / blank entries used to
        // panic the process; they are punctuation, not hosts.
        assert_eq!(
            parse_allowed_hosts("example.com,").unwrap(),
            vec!["example.com"]
        );
        assert_eq!(
            parse_allowed_hosts(" , *.Example.COM. ,, other.test ,").unwrap(),
            vec!["*.example.com", "other.test"]
        );
        assert_eq!(parse_allowed_hosts(",,,").unwrap(), Vec::<String>::new());
        assert_eq!(parse_allowed_hosts("").unwrap(), Vec::<String>::new());
        // A genuinely invalid entry is a clear error, not a panic
        // and not silently dropped.
        assert!(parse_allowed_hosts("example.com,bad host!").is_err());
        assert!(parse_allowed_hosts("example.com:8080").is_err());
        assert!(parse_allowed_hosts("*.").is_err());
    }

    #[test]
    fn cidr_parse_tolerates_empty_entries() {
        assert_eq!(
            parse_cidr_entries("X", "127.0.0.0/8,").unwrap().len(),
            1
        );
        assert_eq!(
            parse_cidr_entries("X", " , 10.0.0.0/8 ,, ::1/128 ").unwrap().len(),
            2
        );
        assert_eq!(parse_cidr_entries("X", ",,,").unwrap().len(), 0);
        assert!(parse_cidr_entries("X", "10.0.0.0/8,not-a-cidr").is_err());
        assert!(parse_cidr_entries("X", "10.0.0.0/99").is_err());
    }

    #[test]
    fn rate_limit_reserve_pair_capacity_rejection_consumes_neither() {
        // Drive the in-memory core with a tiny capacity: a shard
        // with no room for BOTH new buckets must reject without
        // consuming either (the old sequential reserve consumed
        // the first bucket, then failed on capacity).
        let now_ts = 1_800_000_000i64;
        let mut shards: Vec<ShardMap> =
            (0..RATE_LIMIT_SHARDS).map(|_| HashMap::new()).collect();
        // Two keys in the same shard need two slots there.
        let a = "pair-capacity-a".to_string();
        let mut b = String::new();
        for i in 0..10_000 {
            let candidate = format!("pair-capacity-b-{i}");
            if shard_index(&candidate) == shard_index(&a) {
                b = candidate;
                break;
            }
        }
        assert!(!b.is_empty());
        let mut maps: Vec<&mut ShardMap> = shards.iter_mut().collect();
        // Capacity 1 < 2 needed in that shard: reject, write nothing.
        assert!(!rate_limit_reserve_pair_in(
            &mut maps, &a, 5, 600, &b, 5, 600, now_ts, 1
        ));
        assert!(maps.iter().all(|m| m.is_empty()));
        // Capacity 2 admits both exactly once.
        assert!(rate_limit_reserve_pair_in(
            &mut maps, &a, 5, 600, &b, 5, 600, now_ts, 2
        ));
        assert_eq!(maps[shard_index(&a)][&a].stamps.len(), 1);
        assert_eq!(maps[shard_index(&b)][&b].stamps.len(), 1);
    }

    #[test]
    fn rate_limit_reserve_pair_concurrent_never_overshoots() {
        // Many threads racing the same pair: exactly `max`
        // admissions total, and both buckets end with exactly
        // `max` stamps (no half-consumed pair under contention).
        let uniq = format!("test-pair-conc-{}-{}", std::process::id(), now());
        let a = format!("{uniq}:a");
        let b = format!("{uniq}:b");
        let max = 10usize;
        let admitted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let (a, b, admitted) = (a.clone(), b.clone(), admitted.clone());
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    if rate_limit_reserve_pair(&a, max, 600, &b, max, 600) {
                        admitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(admitted.load(std::sync::atomic::Ordering::SeqCst), max);
        for key in [&a, &b] {
            let (_, shard) = shard_for(key);
            let map = shard.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(map[key].stamps.len(), max, "bucket {key}");
        }
    }

    #[test]
    fn rate_limit_attempt_and_once_rejection_consumes_neither() {
        let uniq = format!("test-attempt-once-{}-{}", std::process::id(), now());
        let attempt = format!("{uniq}:attempts");
        let count = format!("{uniq}:count");
        let once = format!("{uniq}:once");
        // Exhaust the recovery budget via another session.
        assert!(rate_limit_ok_once_per(&count, &format!("{uniq}:other"), 1, 3600));
        // Rejection must not consume the attempt cap.
        assert!(!rate_limit_ok_attempt_and_once_per(
            &attempt, 1, &count, &once, 1, 3600
        ));
        assert!(rate_limit_check(&attempt, 1, 3600));
        // Fresh budget: first presentation counts attempt + recovery;
        // same-session retry counts attempt only.
        let count2 = format!("{uniq}:count2");
        assert!(rate_limit_ok_attempt_and_once_per(
            &attempt, 2, &count2, &once, 1, 3600
        ));
        assert!(rate_limit_ok_attempt_and_once_per(
            &attempt, 2, &count2, &once, 1, 3600
        ));
        // Attempt cap (2) now exhausted; rejection leaves the
        // recovery budget as-is (still exactly one counted).
        assert!(!rate_limit_ok_attempt_and_once_per(
            &attempt, 2, &count2, &once, 1, 3600
        ));
        assert!(!rate_limit_ok_once_per(
            &count2,
            &format!("{uniq}:another"),
            1,
            3600
        ));
    }

    #[test]
    fn dns_rebinding_host_downgrades_management_channel() {
        // A tailnet management peer using an attacker-controlled Host
        // must be downgraded even when Origin would equal Host.
        let management_peer = Some("100.101.102.103".parse().unwrap());
        let mut h = headers(&[("host", "evil.example.com")]);
        normalize_channel(&mut h, management_peer);
        assert!(is_public_request(&h));
        // Only loopback/IP/localhost names receive ambient management
        // trust. Arbitrary mDNS and Tailscale-shaped suffixes must be
        // explicitly allowlisted by the operator.
        for host in ["localhost:8443", "100.101.102.103:8443", "[::1]:8443"] {
            let mut h = headers(&[("host", host)]);
            normalize_channel(&mut h, management_peer);
            assert!(is_management_channel(&h), "host {host}");
        }
        for host in ["nas.local", "myhost.tail1234.ts.net"] {
            let mut h = headers(&[("host", host)]);
            normalize_channel(&mut h, management_peer);
            assert!(is_public_request(&h), "unlisted host {host}");
        }
        // A direct tailnet management peer without proxy headers remains management.
        let mut direct = headers(&[("host", "localhost")]);
        normalize_channel(&mut direct, management_peer);
        assert!(is_management_channel(&direct));
        // Malformed host fails closed to public.
        let mut h = headers(&[("host", "bad host!")]);
        normalize_channel(&mut h, management_peer);
        assert!(is_public_request(&h));
        // No Host at all also fails closed (SRV-P3-3): a Host-less
        // request from a management peer gets no ambient trust.
        let mut h = headers(&[]);
        normalize_channel(&mut h, management_peer);
        assert!(is_public_request(&h));
    }

    #[test]
    fn redact_space_separated_pairs_and_ipv4_port() {
        // Space-separated key/value pairs, with and without a
        // standalone separator token.
        assert!(!redact_sensitive("login failed password hunter2secret").contains("hunter2"));
        assert!(!redact_sensitive("token abc123secret expired").contains("abc123secret"));
        assert!(!redact_sensitive("password = hunter2secret").contains("hunter2"));
        assert!(!redact_sensitive("api_key: abc123secret").contains("abc123secret"));
        // Prose after a bare key stays readable.
        assert!(redact_sensitive("device token expired").contains("expired"));
        assert!(redact_sensitive("password mismatch").contains("mismatch"));
        // IPv4 authorities get the same port validation as hosts.
        assert!(validate_anisette_url("https://1.2.3.4:8443/").is_ok());
        assert!(validate_anisette_url("https://1.2.3.4:99999/").is_err());
        assert!(validate_anisette_url("https://1.2.3.4:0/").is_err());
        assert!(validate_anisette_url("https://1.2.3.4:abc/").is_err());
        assert!(validate_anisette_url("https://1.2.3.4:/").is_err());
        assert!(validate_anisette_url("https://1.2.3.4:80:90/").is_err());
        assert!(validate_anisette_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_anisette_url("http://127.0.0.1:99999").is_err());
    }
}
