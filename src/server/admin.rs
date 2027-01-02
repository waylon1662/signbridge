//! Built-in single-password portal login (SR-style, hardened).
//!
//! - First start with no password file: generate a long random
//!   password, store only its salted iterated hash in the data
//!   volume, and print the plaintext to the log exactly once with a
//!   "save it now, then clear the log" prompt. There is no
//!   default/weak password. The log line is the only plaintext copy
//!   and log rotation is not a cleanup guarantee: after saving,
//!   clear/truncate the container log, or change the password —
//!   changing it immediately invalidates the logged initial
//!   password, so the old log line can no longer log in.
//! - Change it at `/admin/password` (current password required);
//!   only the new hash is stored, never plaintext. Changing it
//!   invalidates existing login cookies and the initial password
//!   printed in the first-start log.
//! - The generated initial password carries a `must-change` flag in
//!   its hash line: a session authenticated with it (cookie / Basic
//!   / header) may only reach `/admin/password` (and `/logout`)
//!   until the password is changed, which clears the flag. The
//!   helper first-install flow is not blocked: `/helper/api/login`
//!   still exchanges the initial password for a helper token (the
//!   response flags `mustChangePassword`), and that token is bound
//!   to the password fingerprint, so the eventual change revokes
//!   it and the helper simply logs in again with the new password.
//!   Management-channel / proxy-identity requests that present no
//!   admin credential are not gated by the flag, and pre-flag hash
//!   lines (existing deployments) count as already changed.
//! - Forgot it: delete the password file
//!   (`admin-password.hash` next to the database, override with
//!   `SIGNBRIDGE_ADMIN_PASSWORD_FILE`) and restart — a fresh one is
//!   generated and printed once; all other data is untouched.
//!
//! The management channel (peer-IP based: loopback / tailnet, or
//! Tailscale Serve through the trusted local proxy — never the
//! forgeable Host header) and a reverse-proxy login (Authelia
//! Remote-* headers from the trusted proxy only) still count as
//! logged in, matching `auth::portal_logged_in`; the built-in
//! password protects public access when no proxy login is set up.
//! Client API and helper/install bypass paths keep their own
//! scoped credentials and are not gated here.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use axum::{
    extract::{ConnectInfo, Form, Query, Request},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use base64::prelude::*;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::server::{auth, config::Config, state::AppState};

static GATE_STATE: OnceLock<AppState> = OnceLock::new();

/// The gate runs outside the stateful routers; main registers the
/// app state once so CSRF exemption can verify presented credentials
/// against the DB instead of trusting header presence.
pub fn set_gate_state(state: AppState) {
    let _ = GATE_STATE.set(state);
}

const COOKIE_NAME: &str = "sb_admin";
/// SRV-N4: on HTTPS deployments the session cookie uses the
/// `__Host-` prefix, so a sibling subdomain cannot toss a
/// same-name cookie onto the portal host (browsers reject
/// `__Host-` cookies with a Domain attribute, and host-only
/// cookies are never sent to other hosts). The prefix requires
/// Secure + Path=/ + no Domain, all already true here; plain
/// HTTP management deployments keep the unprefixed name because
/// browsers would reject a Secure cookie there. Both names are
/// accepted on read (migration + inconsistent X-Forwarded-Proto
/// must not lock the admin out); a tossed unprefixed cookie is
/// still just an invalid MAC and never authenticates.
const COOKIE_NAME_HOST: &str = "__Host-sb_admin";
const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const HASH_ITERATIONS: u32 = 600_000;
const LEGACY_HASH_ITERATIONS: u32 = 210_000;
const MIN_NEW_PASSWORD_LEN: usize = 12;

/// Call once at startup, after logging is up: resolve the password
/// file inside the data volume and generate + print the first
/// password if there is none yet.
pub fn init(config: &Config, secret_key: [u8; 32]) {
    let path = std::env::var("SIGNBRIDGE_ADMIN_PASSWORD_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let db = PathBuf::from(&config.storage.database_path);
            match db.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir.join("admin-password.hash"),
                _ => PathBuf::from("admin-password.hash"),
            }
        });
    // OnceLock set is first-writer-wins; init runs once at startup.
    let _ = ADMIN_FILE.set(path);
    let _ = ADMIN_SECRET.set(hex::encode(secret_key));
    ensure_password();
}

static ADMIN_FILE: OnceLock<PathBuf> = OnceLock::new();
static ADMIN_SECRET: OnceLock<String> = OnceLock::new();

fn file_path() -> PathBuf {
    ADMIN_FILE
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("admin-password.hash"))
}

fn secret() -> String {
    ADMIN_SECRET.get().cloned().unwrap_or_default()
}

/// Legacy iterated-SHA256 hash (v1 lines only; new lines are v2).
fn hash_password_legacy(password: &str, salt_hex: &str, iterations: u32) -> String {
    let mut state = Sha256::digest(format!("{salt_hex}:{password}").as_bytes()).to_vec();
    for _ in 1..iterations {
        let mut h = Sha256::new();
        h.update(&state);
        h.update(salt_hex.as_bytes());
        state = h.finalize().to_vec();
    }
    hex::encode(state)
}

fn make_hash_line(password: &str) -> String {
    make_hash_line_flagged(password, false)
}

/// `must_change` marks a generated initial password that has not
/// been replaced yet. The flag lives in the hash line itself so it
/// is written/cleared atomically with the password (a user-chosen
/// password is stored without it), and it feeds the password
/// fingerprint, so helper tokens issued under the initial password
/// stop validating once the password is changed.
fn make_hash_line_flagged(password: &str, must_change: bool) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let dk = crate::server::crypto::pbkdf2_hmac_sha256(
        password.as_bytes(),
        &salt,
        HASH_ITERATIONS,
    );
    let line = format!("v2${HASH_ITERATIONS}${salt_hex}${}", hex::encode(dk));
    if must_change {
        format!("{line}$must-change")
    } else {
        line
    }
}

fn line_must_change(line: &str) -> bool {
    line.split('$').nth(4) == Some("must-change")
}

/// True while the password in force is still the generated initial
/// one. Legacy lines without the flag count as already changed, so
/// existing deployments are not suddenly locked to the change page.
pub fn must_change_password() -> bool {
    read_hash_line().map(|line| line_must_change(&line)).unwrap_or(false)
}

fn valid_hash_line(line: &str) -> bool {
    let parts: Vec<&str> = line.split('$').collect();
    if !(parts.len() == 4 || (parts.len() == 5 && parts[4] == "must-change"))
        || !matches!(parts[0], "v1" | "v2")
    {
        return false;
    }
    // Bound the work a tampered hash file can make verify do, and
    // require real hex salt/hash of sane length.
    let iterations: u32 = match parts[1].parse() {
        Ok(n) if (50_000..=2_000_000).contains(&n) => n,
        _ => return false,
    };
    let _ = iterations;
    let is_hex = |s: &str, min: usize, max: usize| {
        s.len() >= min
            && s.len() <= max
            && s.len() % 2 == 0
            && s.chars().all(|c| c.is_ascii_hexdigit())
    };
    is_hex(parts[2], 32, 128) && is_hex(parts[3], 64, 64)
}

fn read_hash_line() -> Option<String> {
    let line = std::fs::read_to_string(file_path()).ok()?;
    let line = line.trim().to_string();
    valid_hash_line(&line).then_some(line)
}

/// fsync a directory so a rename inside it survives power loss
/// (SB-SRV-15; shared shape with backup import staging).
pub(crate) fn sync_parent_dir(path: &std::path::Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        if let Ok(file) = std::fs::File::open(dir) {
            let _ = file.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_hash_line(line: &str) -> std::io::Result<()> {
    let path = file_path();
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    // Unique temp name: concurrent password changes must not
    // write through the same staging file.
    let tmp = path.with_extension(format!("hash.tmp-{}", uuid::Uuid::new_v4()));
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(format!("{line}\n").as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)?;
        sync_parent_dir(&path);
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

fn generate_password() -> String {
    let mut raw = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut raw);
    let hex = hex::encode(raw);
    hex.as_bytes()
        .chunks(6)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

fn ensure_password() {
    if read_hash_line().is_some() {
        return;
    }
    if file_path().exists() {
        // SB-SRV-15: an existing but corrupt password file must
        // NOT silently reset the admin password (whoever can
        // corrupt the file could then read the fresh password
        // from the log). Refuse to generate; operator deletes
        // the file explicitly to reset, or restores a backup.
        tracing::error!(
            "Admin password file {:?} exists but is unreadable/invalid;              refusing to auto-reset the admin password. Delete the file              and restart to generate a fresh password, or restore it from backup.",
            file_path()
        );
        return;
    }
    let password = generate_password();
    match write_hash_line(&make_hash_line_flagged(&password, true)) {
        Ok(()) => {
            // Printed exactly once, SR-style. Only the hash is stored.
            // One line carries the plaintext (not two): fewer copies
            // sitting in the log until the operator clears it.
            info!("============================================================");
            info!("SignBridge 门户管理员密码（首次生成，只显示这一次，请立刻保存）:");
            info!("  {password}");
            info!("Portal admin password (generated once, save it now).");
            info!("保存后请清理容器日志，日志里这行明文不要长期留存；");
            info!("用初始密码登录门户会被要求先改密（/admin/password），改密后日志里的初始密码立即失效；");
            info!("小助手首装可先用初始密码登录，改密后小助手令牌失效、用新密码重新登录即可。");
            info!("Clear the container log after saving, or change the password");
            info!("at /admin/password: the logged initial password then stops working.");
            info!(
                "忘记密码: 删除 {:?} 后重启，会重新生成，数据不动",
                file_path()
            );
            info!("============================================================");
        }
        Err(e) => {
            // Never fall back to a default password: without a stored
            // hash nobody can log in with the built-in password.
            warn!("Could not write admin password file {:?}: {e}", file_path());
        }
    }
}

/// Fingerprint of the admin password hash currently in force.
/// Helper admin tokens record it at issue time and stop validating
/// when it changes, so changing (or regenerating) the admin password
/// revokes every outstanding helper token, like login cookies.
fn fingerprint_of(line: &str) -> String {
    hex::encode(Sha256::digest(line.as_bytes()))
}

pub fn password_fingerprint() -> String {
    fingerprint_of(&read_hash_line().unwrap_or_default())
}

/// Short-lived cache of a just-verified password so Basic/header
/// auth on every request does not run the KDF every time (which
/// would itself be a CPU DoS). Keyed by password hash + the hash
/// line in force; a password change invalidates it immediately.
fn verified_cache() -> &'static Mutex<Option<(String, String, i64)>> {
    static CACHE: OnceLock<Mutex<Option<(String, String, i64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn verify_password(password: &str) -> bool {
    // Passwords are exact: no trimming (a trailing space is part of it).
    let Some(line) = read_hash_line() else {
        return false;
    };
    let pw_hash = auth::hash_hex(password);
    {
        let cache = verified_cache().lock().unwrap_or_else(|p| p.into_inner());
        if let Some((cached_line, cached_pw, expiry)) = cache.as_ref() {
            if cached_line == &line && cached_pw == &pw_hash && *expiry > auth::now() {
                return true;
            }
        }
    }
    let parts: Vec<&str> = line.split('$').collect();
    let iterations: u32 = parts[1].parse().unwrap_or(LEGACY_HASH_ITERATIONS);
    let candidate = if parts[0] == "v2" {
        match hex::decode(parts[2]) {
            Ok(salt) => hex::encode(crate::server::crypto::pbkdf2_hmac_sha256(
                password.as_bytes(),
                &salt,
                iterations,
            )),
            Err(_) => return false,
        }
    } else {
        hash_password_legacy(password, parts[2], iterations)
    };
    let ok = constant_time_eq(candidate.as_bytes(), parts[3].as_bytes());
    if !ok {
        *failed_cache().lock().unwrap_or_else(|p| p.into_inner()) =
            Some((line.clone(), pw_hash.clone(), auth::now() + 10));
    }
    if ok {
        *verified_cache().lock().unwrap_or_else(|p| p.into_inner()) =
            Some((line, pw_hash, auth::now() + 300));
    }
    ok
}

fn failed_cache() -> &'static Mutex<Option<(String, String, i64)>> {
    static CACHE: OnceLock<Mutex<Option<(String, String, i64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// True when this exact password just failed verification (10s):
/// the gate and the CSRF check can both ask about the same bogus
/// Basic credential in one request; the second ask must not burn
/// another rate-limit reservation and another 600k-round KDF.
pub fn password_recently_failed(password: &str) -> bool {
    let Some(line) = read_hash_line() else {
        return false;
    };
    let pw_hash = auth::hash_hex(password);
    let cache = failed_cache().lock().unwrap_or_else(|p| p.into_inner());
    matches!(cache.as_ref(), Some((l, p, exp)) if l == &line && p == &pw_hash && *exp > auth::now())
}

/// True when this exact password was verified moments ago (cache
/// hit): no KDF and no rate-limit reservation needed.
pub fn password_recently_verified(password: &str) -> bool {
    let Some(line) = read_hash_line() else {
        return false;
    };
    let pw_hash = auth::hash_hex(password);
    let cache = verified_cache().lock().unwrap_or_else(|p| p.into_inner());
    matches!(cache.as_ref(), Some((l, p, exp)) if l == &line && p == &pw_hash && *exp > auth::now())
}

/// Async verify: KDF runs bounded on a blocking thread.
pub async fn verify_password_async(password: &str) -> bool {
    if password_recently_verified(password) {
        return true;
    }
    let pw = password.to_string();
    auth::kdf_blocking(move || verify_password(&pw))
        .await
        .unwrap_or(false)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Session epoch: bumping it (logout, password change) revokes every
/// outstanding login cookie at once, not just the current browser's.
fn epoch_path() -> PathBuf {
    file_path().with_extension("epoch")
}

fn session_epoch() -> u64 {
    match std::fs::read_to_string(epoch_path()) {
        // Missing file: epoch 0 (no bump yet) is correct.
        Err(_) => 0,
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(v) => v,
            // SB-SRV-15: corrupt epoch must not fall back to 0 and
            // revive cookies a bump meant to revoke. A huge
            // sentinel invalidates every outstanding cookie;
            // bump_session_epoch writes sentinel+1 durably.
            Err(_) => u64::MAX / 2,
        },
    }
}

fn bump_session_epoch() {
    // Serialize read-modify-write: a logout racing a password
    // change must not lose one increment (reviving cookies the
    // other bump meant to revoke).
    static EPOCH_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let _guard = EPOCH_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let next = session_epoch().saturating_add(1);
    // Atomic replace: a crash mid-write must not truncate the
    // epoch back to a parse failure (= 0, reviving old cookies).
    let path = epoch_path();
    let tmp = path.with_extension(format!("epoch.tmp-{}", uuid::Uuid::new_v4()));
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(next.to_string().as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)?;
        sync_parent_dir(&path);
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn session_mac(expiry: i64) -> String {
    // HMAC-SHA256 with a domain label and length-prefixed fields, so
    // field boundaries can never be shifted (the old plain
    // concatenation had none). Existing cookies are invalidated.
    let hash_line = read_hash_line().unwrap_or_default();
    let key = hex::decode(secret()).unwrap_or_else(|_| secret().into_bytes());
    let mut msg = Vec::new();
    msg.extend_from_slice(b"signbridge-admin-session-v1");
    for field in [
        expiry.to_string(),
        hash_line,
        session_epoch().to_string(),
    ] {
        msg.extend_from_slice(&(field.len() as u64).to_be_bytes());
        msg.extend_from_slice(field.as_bytes());
    }
    hex::encode(crate::server::crypto::hmac_sha256(&key, &msg))
}

fn make_cookie(headers: &HeaderMap) -> String {
    let expiry = auth::now() + SESSION_TTL_SECS;
    let https = auth::is_https_request(headers);
    let name = if https { COOKIE_NAME_HOST } else { COOKIE_NAME };
    let secure = if https { "; Secure" } else { "" };
    format!(
        "{name}={expiry}.{}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}{secure}",
        session_mac(expiry)
    )
}

/// Clear-cookie header for one name (logout / migration cleanup
/// of the other name after a login sets the current one).
fn clear_cookie(name: &str, headers: &HeaderMap) -> String {
    let secure = if auth::is_https_request(headers) { "; Secure" } else { "" };
    format!("{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}")
}

/// Append the session cookie plus a clear for the other name, so
/// a legacy/tossed unprefixed cookie does not linger next to the
/// `__Host-` one (and vice versa on HTTP).
fn append_session_cookie(resp: &mut Response, headers: &HeaderMap) {
    if let Ok(value) = make_cookie(headers).parse() {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
    let other = if auth::is_https_request(headers) {
        COOKIE_NAME
    } else {
        COOKIE_NAME_HOST
    };
    if let Ok(value) = clear_cookie(other, headers).parse() {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn cookie_value<'a>(part: &'a str) -> Option<&'a str> {
    part.strip_prefix(&format!("{COOKIE_NAME_HOST}="))
        .or_else(|| part.strip_prefix(&format!("{COOKIE_NAME}=")))
}

fn cookie_valid(headers: &HeaderMap) -> bool {
    let Some(cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = cookie_value(part) {
            if let Some((expiry, mac)) = value.split_once('.') {
                if let Ok(expiry) = expiry.parse::<i64>() {
                    if expiry > auth::now()
                        && constant_time_eq(mac.as_bytes(), session_mac(expiry).as_bytes())
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn presented_admin_password(headers: &HeaderMap) -> Option<String> {
    if let Some(pw) = headers
        .get("x-admin-password")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        return Some(pw.to_string());
    }
    if let Some(authz) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(b64) = authz.strip_prefix("Basic ") {
            if let Ok(decoded) = BASE64_STANDARD.decode(b64.trim()) {
                if let Ok(text) = String::from_utf8(decoded) {
                    // Single password: username is ignored.
                    if let Some((_, pw)) = text.split_once(':') {
                        return Some(pw.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Header/Basic admin auth, failure-rate-limited per client IP just
/// like the login form (previously this path was unthrottled).
async fn basic_or_header_valid(headers: &HeaderMap) -> bool {
    let Some(pw) = presented_admin_password(headers) else {
        return false;
    };
    if password_recently_verified(&pw) {
        return true;
    }
    if password_recently_failed(&pw) {
        return false;
    }
    let bucket = format!("admin-cred:{}", auth::client_ip(headers));
    // Reserve before the KDF: concurrent guesses cannot all pass a
    // check-then-record gate.
    if !auth::rate_limit_reserve(&bucket, 10, 600) {
        return false;
    }
    // No clear on success: the bucket is per shared IP (NAT/proxy),
    // clearing would reset a co-located attacker's guessing budget.
    // The verified-password cache keeps legit repeats off the KDF.
    verify_password_async(&pw).await
}

/// Built-in-password login via cookie, Basic auth, or header.
pub async fn admin_logged_in(headers: &HeaderMap) -> bool {
    cookie_valid(headers) || basic_or_header_valid(headers).await
}

/// Cheap presence check (no verification, no file read): only a
/// request presenting an admin credential can be an initial-
/// password session, so management-channel / proxy-identity
/// requests without one skip the must-change gate entirely.
fn has_admin_credential(headers: &HeaderMap) -> bool {
    if presented_admin_password(headers).is_some() {
        return true;
    }
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|cookie| {
            cookie.split(';').any(|part| {
                cookie_value(part.trim())
                    .map(|value| !value.is_empty())
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Paths an initial-password session may still reach. `/login` and
/// `/logout` are gate-exempt already; everything else non-exempt
/// (portal pages, wizard, server functions, backup) waits until
/// the password has been changed. Exempt scoped-credential paths
/// (helper / device / sign / install) are never blocked here, so
/// helper first install and phone refresh keep working.
fn must_change_allows(path: &str) -> bool {
    path == "/admin/password"
}

/// API-style requests get a JSON 403 the caller can surface;
/// page navigations redirect to the change form.
fn must_change_is_api(path: &str, method: &axum::http::Method) -> bool {
    use axum::http::Method;
    !matches!(*method, Method::GET | Method::HEAD)
        || path.starts_with("/api/")
        || path.starts_with("/onboard/api/")
        || path.starts_with("/helper/api/")
}

fn must_change_block(path: &str, method: &axum::http::Method) -> Response {
    let mut resp = if must_change_is_api(path, method) {
        auth::api_error(
            StatusCode::FORBIDDEN,
            "password_change_required",
            "这是首次生成的初始密码，请先打开 /admin/password 修改密码再继续",
        )
    } else {
        Redirect::to("/admin/password?must_change=1").into_response()
    };
    add_security_headers(&mut resp, path);
    resp
}

/// 手机日常路径：带设备令牌头即可过门禁，handler 再验
/// 令牌并做本机 UDID 范围校验。管理写操作（删设备/改
/// ID/改密码/配对导出等）不在此列，设备令牌到不了。
fn device_daily_path(path: &str) -> bool {
    if matches!(
        path,
        "/helper/api/admin/overview"
            | "/helper/api/admin/devices"
            | "/helper/api/admin/accounts"
            | "/helper/api/admin/apps"
            | "/helper/api/admin/jobs"
            | "/helper/api/admin/logs"
            | "/helper/api/admin/settings"
            | "/helper/api/settings/transport"
            | "/helper/api/logout"
    ) {
        return true;
    }
    // /helper/api/admin/{apps,devices,jobs}/{id}/{action}
    let Some(rest) = path.strip_prefix("/helper/api/admin/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(kind), Some(id), Some(action), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if id.is_empty() {
        return false;
    }
    matches!(
        (kind, action),
        ("apps", "refresh")
            | ("apps", "sign-refresh")
            | ("apps", "local-installed")
            | ("apps", "local-install-failed")
            | ("apps", "refresh-enabled")
            | ("apps", "icon")
            | ("devices", "refresh")
            | ("devices", "ip")
            | ("devices", "install-ipa")
            | ("devices", "sign-ipa")
            | ("jobs", "signed.ipa")
            | ("jobs", "cancel")
    )
}

fn is_exempt(path: &str, headers: &HeaderMap) -> bool {
    if matches!(
        path,
        "/login" | "/logout" | "/favicon.svg" | "/favicon.ico"
    ) || path == "/status"
        // Read-only version info (no sensitive data) and the
        // device-token-authenticated backup acknowledgement.
        || path == "/version"
        || path == "/backup/ack"
        || path == "/refresh-profiles"
        || path == "/device/token/revoke"
        || path == "/sign"
        || path.starts_with("/sign/")
        || path.starts_with("/device/")
        || path == "/onboard/api/code-verify"
        || path == "/onboard/api/pairing"
        || path.starts_with("/onboard/api/helper/")
        || path.starts_with("/onboard/install/")
        // Helper login / password change check the admin password
        // themselves (rate-limited in the handlers).
        || path == "/helper/api/login"
        || path == "/helper/api/admin/password"
    {
        return true;
    }
    // Desktop-helper admin token: the gate has no DB state, so it only
    // checks the header is present and lets the handler verify the
    // token (helper handlers always require a valid one; the wizard
    // steps below accept it in place of the portal login). A bogus
    // header therefore still ends at the handler's 401, and paths
    // outside this list stay gated even with the header.
    // Scoped onboard helper token polling wizard state: the handler
    // validates it and only ever returns the scoped view (an invalid
    // token is a plain 401, never the wizard view). Without this the
    // documented GET /onboard/api/state + X-Helper-Token poll was
    // gated out on the public channel.
    let scoped_helper_present = headers
        .get("x-helper-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.starts_with("Bearer ") && !s[7..].trim().is_empty())
            .unwrap_or(false);
    if path == "/onboard/api/state" && scoped_helper_present {
        return true;
    }
    // 手机取应用图标：只带设备令牌也放行到 handler，handler
    // 验令牌且只许取本设备应用的图标。
    let device_token_present = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if device_token_present
        && path.starts_with("/helper/api/admin/apps/")
        && path.ends_with("/icon")
    {
        return true;
    }
    let helper_admin_present = headers
        .get("x-helper-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    // 设备令牌日常路径：门禁无 DB 状态，只看头在不在，
    // handler 验真伪+本机范围；假头到 handler 仍是 401。
    let device_token_present = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.starts_with("Bearer ") && !s[7..].trim().is_empty())
            .unwrap_or(false);
    if device_token_present && device_daily_path(path) {
        return true;
    }
    helper_admin_present
        && (path.starts_with("/helper/api/")
            || matches!(
                path,
                "/onboard/api/state"
                    | "/onboard/api/register-team"
                    | "/onboard/api/device-token"
                    | "/onboard/api/cert-status"
                    | "/onboard/api/sign-sb"
                    | "/onboard/api/pairing/confirm"
            ))
}

async fn verified_own_credential(headers: &HeaderMap) -> bool {
    if headers.contains_key("x-admin-password")
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.starts_with("Basic "))
            .unwrap_or(false)
    {
        return basic_or_header_valid(headers).await;
    }
    let Some(state) = GATE_STATE.get() else {
        return false;
    };
    // 设备令牌两种放法都认：X-Device-Token 头或
    // Authorization: Bearer（与 handler presented_device_token 同口径，
    // 否则 Bearer 形式过门禁却被 CSRF 拦下）。
    let device_token = headers
        .get("x-device-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(token) = device_token {
        if auth::verify_device_token(state, token).await.is_some() {
            return true;
        }
    }
    if headers.contains_key("x-helper-admin-token")
        && crate::server::helper::require_helper_admin(state, headers)
            .await
            .is_ok()
    {
        return true;
    }
    if headers.contains_key("x-helper-token")
        || headers.contains_key("x-onboard-token")
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.starts_with("Bearer "))
            .unwrap_or(false)
    {
        return crate::server::onboard::verify_scoped_credential(state, headers).await;
    }
    false
}

/// Mutating requests that rely on ambient auth (admin cookie,
/// management channel, proxy identity) must carry a same-site
/// Origin/Referer: browsers always send Origin on POST, so a
/// cross-site form/fetch is rejected even though no cookie check
/// would catch the management channel. Requests carrying their own
/// token/password headers are not ambient and are exempt.
/// True for a browser cross-site subresource/fetch request
/// (img/script/fetch from another site), as opposed to a
/// top-level navigation. Ambient management-channel auth does
/// not need a cookie, so SameSite=Lax alone cannot stop a
/// cross-site <img> GET from reaching a handler with side
/// effects (install-link heal, stuck-session recovery,
/// cleanup) on a loopback/tailnet address. Navigations stay
/// allowed (deep links, downloads); non-browser clients send
/// no Sec-Fetch-* and are unaffected.
fn sec_fetch_cross_site_subresource(headers: &HeaderMap) -> bool {
    let site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase());
    let mode = headers
        .get("sec-fetch-mode")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase());
    site.as_deref() == Some("cross-site")
        && matches!(mode.as_deref(), Some(m) if m != "navigate")
}

async fn csrf_ok(
    method: axum::http::Method,
    headers: HeaderMap,
    path: String,
) -> bool {
    use axum::http::Method;
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        if method != Method::OPTIONS && sec_fetch_cross_site_subresource(&headers) {
            // Own-credential callers (helper/device token) are
            // not ambient and keep working; ambient-auth
            // cross-site subresource GETs are refused.
            return verified_own_credential(&headers).await;
        }
        return true;
    }
    // Body-credential endpoints used by the non-browser helper:
    // they authenticate inside the handler, rely on no ambient
    // cookie/channel auth, and set no cookie, so a cross-site form
    // gains nothing and a missing Origin must not block the helper.
    if matches!(
        path.as_str(),
        "/helper/api/login"
            | "/helper/api/admin/password"
            | "/onboard/api/code-verify"
            | "/onboard/api/pairing"
            | "/device/pairing"
    ) {
        return true;
    }
    // Own-credential exemption only for a credential that actually
    // verifies; a bogus header must not disable the origin check.
    // (Owned headers/method: &Request is not Send across the await.)
    if verified_own_credential(&headers).await {
        return true;
    }
    // Compare hosts ignoring default ports: a proxy may forward
    // Host: example.com:443 while Origin is https://example.com.
    fn norm_host(host: &str, scheme: Option<&str>) -> String {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some((name, port)) = host.rsplit_once(':') {
            let default = matches!(
                (scheme, port),
                (Some("https"), "443") | (Some("http"), "80") | (None, "443") | (None, "80")
            );
            if default && !name.is_empty() {
                return name.trim_end_matches('.').to_string();
            }
        }
        host
    }
    let expected_host = norm_host(
        headers
            .get("x-sb-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
        None,
    );
    let origin = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once("://")?;
            let scheme = scheme.to_ascii_lowercase();
            Some((
                norm_host(
                    rest.split('/').next().unwrap_or_default(),
                    Some(&scheme),
                ),
                scheme,
            ))
        });
    match origin {
        // Host must match, and an https deployment (trusted
        // proxy forwarded proto) must not accept an http
        // Origin for the same host: a plaintext same-host site
        // is a different, weaker origin than the portal.
        Some((host, scheme)) => {
            !expected_host.is_empty()
                && host == expected_host
                && (!auth::is_https_request(&headers) || scheme == "https")
        }
        // No Origin/Referer: only the login form itself is allowed
        // (login CSRF is bounded by the failure rate limit); every
        // other ambient-auth mutation must prove same-site origin.
        None => path == "/login",
    }
}

fn add_security_headers(resp: &mut Response, path: &str) {
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().unwrap(),
    );
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers.insert(
        header::X_FRAME_OPTIONS,
        "SAMEORIGIN".parse().unwrap(),
    );
    if path.starts_with("/onboard")
        || path.starts_with("/helper")
        || path.starts_with("/admin")
        || path.starts_with("/device")
        || path.starts_with("/sign")
        || path == "/login"
        || path == "/status"
        || path == "/refresh-profiles"
        || path == "/backup/ack"
    {
        headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    }
}

/// Gate portal pages, the wizard, and Leptos server functions.
/// Exempt paths keep their own scoped credentials. Also the single
/// place the request channel is classified from the peer IP.
/// Wrapped in a global concurrency cap + overall timeout so a
/// flood of slow requests cannot exhaust the process (30 minutes
/// leaves room for a 512MB upload on a slow link).
pub async fn gate(req: Request, next: Next) -> Response {
    // X-P3-1: a rejection note left by an earlier request on
    // this thread must never decorate this request's 429.
    auth::clear_rate_limit_rejection();
    static SEMAPHORE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let semaphore = SEMAPHORE
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(128)))
        .clone();
    // Security headers are applied here, once, to EVERY response
    // leaving the gate — including the early error returns below
    // and gate_inner's 401/403/413/429/redirect paths, which
    // previously went out without them.
    let path = req.uri().path().to_string();
    let mut resp = match semaphore.try_acquire_owned() {
        Err(_) => auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_busy",
            "服务器忙，请稍后再试",
        ),
        Ok(_permit) => {
            match tokio::time::timeout(
                std::time::Duration::from_secs(30 * 60),
                gate_inner(req, next),
            )
            .await
            {
                Ok(resp) => resp,
                Err(_) => auth::api_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "请求超时",
                ),
            }
        }
    };
    add_security_headers(&mut resp, &path);
    resp
}

/// SB-SRV-04: destructive / trust-root server functions require
/// the strict built-in admin login — management-channel or
/// proxy-identity presence alone is not enough (a tailnet peer or
/// a rebound browser must not revoke certs / delete accounts).
/// Read-only functions keep the portal-login gate.
fn requires_strict_admin(path: &str) -> bool {
    // E-1: destructive onboard steps get the same strict
    //口径 at the gate. Requests carrying a helper-admin token
    // are gate-exempt (is_exempt) and the handler verifies the
    // token; what reaches this check is the browser wizard,
    // where management-channel / proxy identity alone must not
    // confirm pairings, rotate tokens or trigger signing.
    if matches!(
        path,
        "/onboard/api/pairing/confirm"
            | "/onboard/api/register-team"
            | "/onboard/api/device-token"
            | "/onboard/api/sign-sb"
    ) {
        return true;
    }
    let Some(name) = path.strip_prefix("/api/") else {
        return false;
    };
    let name = name.split('/').next().unwrap_or(name);
    // Leptos' default server-fn endpoint is the function name
    // followed by a unique numeric hash (e.g.
    // /api/delete_device123456789); exact-name matching never
    // fired on real requests. Strip the digit suffix, then match
    // the bare name exactly (a different fn sharing a prefix,
    // e.g. delete_appx, still does not match).
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit());
    matches!(
        name,
        "delete_device"
            | "delete_account"
            | "delete_app"
            | "begin_login"
            | "submit_two_factor"
            | "revoke_all_certs"
            | "reimport_pairing"
            | "export_pairing"
            | "export_livecontainer_cert"
            | "install_ipa"
            | "set_anisette_url"
            | "register_device"
            | "change_device_ip"
            // Signing triggers can revoke certificates; reconcile
            // rewrites app rows; the refresh toggle and device
            // probe are operator actions, not reads.
            | "refresh_app"
            | "refresh_device"
            | "reconcile_apps"
            | "set_refresh_enabled"
            | "probe_device"
    )
}


/// SB-SRV-14 upload budget enforced in the gate, before any
/// handler/extractor materializes or streams the body: per
/// upload class a body cap (declared length checked here,
/// chunked bodies still bounded by the route DefaultBodyLimit
/// while reading) and a concurrency cap, plus one global
/// in-flight declared-byte budget across all classes so
/// parallel large uploads cannot jointly exhaust memory/disk
/// (install_ipa bodies are materialized base64; /sign streams
/// to disk but reserves the same resource pool). A chunked
/// upload with no declared length reserves its full class
/// cap. Returns (class, cap_bytes, concurrency).
fn upload_budget(path: &str) -> Option<(&'static str, u64, usize)> {
    const MB: u64 = 1024 * 1024;
    if path.starts_with("/api/install_ipa") {
        Some(("install_ipa", 720 * MB, 1))
    } else if path == "/sign" {
        Some(("sign", 512 * MB, 4))
    } else if path == "/admin/backup/import"
        || path == "/helper/api/admin/backup/import"
    {
        // 门户与助手两条备份导入同类：100MB 包 + multipart 开销；
        // 不加助手路径会被 2MB 小请求上限拦掉真备份。
        Some(("backup_import", 101 * MB, 1))
    } else if path == "/onboard/api/pairing" {
        Some(("pairing", MB + 4096, 8))
    } else if path == "/device/pairing" {
        Some(("device_pairing", 2 * MB, 8))
    } else if path.starts_with("/helper/api/admin/devices/")
        && (path.ends_with("/install-ipa") || path.ends_with("/sign-ipa"))
    {
        // Helper arbitrary-IPA install / sign-only streams to disk
        // (512MB cap in the handler); without an upload class the
        // 2MB small-body cap would reject every real IPA.
        Some(("helper_install_ipa", 513 * MB, 1))
    } else if path.starts_with("/helper/api/admin/devices/")
        && path.ends_with("/pairing/import")
    {
        // Pairing re-import JSON (base64 pairing, route limit 2MB).
        Some(("helper_pairing_import", 2 * MB + 64 * 1024, 2))
    } else {
        None
    }
}

/// Global in-flight upload byte budget (declared lengths).
/// Sized for the 2C4G deployment: two install_ipa bodies
/// (2 x 720MB) fit, a third large upload waits for a 429
/// instead of pushing the process into OOM.
const UPLOAD_BYTE_BUDGET: u64 = 1536 * 1024 * 1024;

fn upload_bytes_inflight() -> &'static std::sync::atomic::AtomicU64 {
    static INFLIGHT: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    &INFLIGHT
}

/// Reserve `bytes` against the global budget; None when it
/// would exceed it. The guard releases on drop (response
/// built / request finished / cancelled).
struct UploadByteGuard(u64);
impl Drop for UploadByteGuard {
    fn drop(&mut self) {
        upload_bytes_inflight()
            .fetch_sub(self.0, std::sync::atomic::Ordering::SeqCst);
    }
}
fn reserve_upload_bytes(bytes: u64) -> Option<UploadByteGuard> {
    let inflight = upload_bytes_inflight();
    let mut current = inflight.load(std::sync::atomic::Ordering::SeqCst);
    loop {
        if current.saturating_add(bytes) > UPLOAD_BYTE_BUDGET {
            return None;
        }
        match inflight.compare_exchange_weak(
            current,
            current + bytes,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(_) => return Some(UploadByteGuard(bytes)),
            Err(actual) => current = actual,
        }
    }
}

fn upload_class_semaphore(class: &str, concurrency: usize) -> std::sync::Arc<tokio::sync::Semaphore> {
    static SEMS: OnceLock<Mutex<std::collections::HashMap<&'static str, std::sync::Arc<tokio::sync::Semaphore>>>> =
        OnceLock::new();
    let sems = SEMS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut guard = sems.lock().unwrap_or_else(|p| p.into_inner());
    // Class names come from the fixed upload_budget table.
    let key: &'static str = match class {
        "install_ipa" => "install_ipa",
        "sign" => "sign",
        "backup_import" => "backup_import",
        "pairing" => "pairing",
        "helper_install_ipa" => "helper_install_ipa",
        "helper_pairing_import" => "helper_pairing_import",
        _ => "device_pairing",
    };
    guard
        .entry(key)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency)))
        .clone()
}

/// Small-body cap for every non-upload mutating request:
/// server functions keep 1MB, everything else (helper /
/// onboard / device JSON, login forms) 2MB — the gate buffers
/// with a hard limit so chunked bodies cannot materialize
/// hundreds of MB in an extractor that has no route limit.
/// Concurrent small-body buffering cap: each buffered body is
/// up to 2MB in memory, so unbounded concurrency was its own
/// memory-exhaustion path (SB-SRV-14 residual).
fn small_body_semaphore() -> &'static tokio::sync::Semaphore {
    static SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
        std::sync::OnceLock::new();
    SEM.get_or_init(|| tokio::sync::Semaphore::new(32))
}

fn small_body_cap(path: &str) -> u64 {
    if path.starts_with("/api/") {
        1024 * 1024
    } else {
        2 * 1024 * 1024
    }
}

async fn gate_inner(mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    auth::normalize_channel(req.headers_mut(), peer);
    let path = req.uri().path().to_string();
    // X-P2-1 版本门禁（最小改动）：只查跨端 API 路径且
    // 客户端带了协议版本头时；无头旧客户端/门户浏览器
    // 不拦。426 + 明确升级哪端，不让不兼容走到业务层
    // 才撞字段/错误码不一致。
    if path.starts_with("/helper/api/") || path.starts_with("/onboard/api/")
        || matches!(path.as_str(),
            "/status" | "/refresh-profiles" | "/sign"
            | "/device/pairing" | "/device/resign-sb"
            | "/device/backup/ack" | "/device/token/revoke")
        || path.starts_with("/sign/")
    {
        let header = req.headers()
            .get("x-sidebridge-api-version")
            .and_then(|v| v.to_str().ok());
        if let Some((code, message)) =
            crate::server::ops::client_api_gate(header) {
            return auth::api_error(
                StatusCode::UPGRADE_REQUIRED, code, message);
        }
    }
    let exempt = is_exempt(&path, req.headers());
    if exempt || auth::portal_logged_in(req.headers()).await {
        // Initial-password session: only the change form (plus the
        // exempt login/logout and scoped-credential paths) until
        // the password is replaced. Verified credential required —
        // a bogus cookie riding the management channel or a proxy
        // identity is not an initial-password login.
        if !exempt
            && !must_change_allows(&path)
            && has_admin_credential(req.headers())
            && must_change_password()
            && admin_logged_in(req.headers()).await
        {
            return must_change_block(&path, req.method());
        }
        if !exempt && requires_strict_admin(&path) && !admin_logged_in(req.headers()).await {
            return auth::api_error(
                StatusCode::UNAUTHORIZED,
                "admin_login_required",
                "这个操作需要先用管理员密码登录门户（仅管理通道/代理身份不够）",
            );
        }
        // CSRF before any body handling: a cross-site request
        // must not occupy upload permits or gate buffering.
        if !csrf_ok(req.method().clone(), req.headers().clone(), path.clone()).await {
            return auth::api_error(
                StatusCode::FORBIDDEN,
                "csrf_check_failed",
                "请求来源校验失败，请从门户页面操作",
            );
        }
        // SB-SRV-14: upload concurrency + body budget in the
        // gate, before any handler materializes/streams the
        // body (in-handler semaphores ran only after the body
        // was already in memory / on disk).
        let declared_len = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let has_body_method = !matches!(
            *req.method(),
            axum::http::Method::GET
                | axum::http::Method::HEAD
                | axum::http::Method::OPTIONS
        );
        let mut _upload_permit = None;
        let mut _upload_bytes = None;
        if has_body_method {
            if let Some((class, cap, concurrency)) = upload_budget(&path) {
                if declared_len.map(|len| len > cap).unwrap_or(false) {
                    return auth::api_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "body_too_large",
                        "请求体太大，已拒绝",
                    );
                }
                // Concurrency first, then the global byte
                // budget; both held until the response is
                // built. Chunked (no declared length) reserves
                // the full class cap — the route limit still
                // bounds the actual read.
                match upload_class_semaphore(class, concurrency)
                    .try_acquire_owned()
                {
                    Ok(permit) => _upload_permit = Some(permit),
                    Err(_) => {
                        return auth::api_error(
                            StatusCode::TOO_MANY_REQUESTS,
                            "upload_busy",
                            "同时上传的请求太多，等当前上传完成再试",
                        )
                    }
                }
                match reserve_upload_bytes(declared_len.unwrap_or(cap)) {
                    Some(guard) => _upload_bytes = Some(guard),
                    None => {
                        return auth::api_error(
                            StatusCode::TOO_MANY_REQUESTS,
                            "upload_busy",
                            "同时上传的总量太大，等当前上传完成再试",
                        )
                    }
                }
            } else {
                // Non-upload mutation: small JSON/form body.
                // Declared length checked, then buffered with
                // a hard cap so a chunked body cannot
                // materialize unbounded in an extractor with
                // no route limit of its own.
                let cap = small_body_cap(&path);
                let _small_permit = match small_body_semaphore().try_acquire() {
                    Ok(permit) => permit,
                    Err(_) => {
                        return auth::api_error(
                            StatusCode::TOO_MANY_REQUESTS,
                            "upload_busy",
                            "同时请求太多，等当前请求完成再试",
                        )
                    }
                };
                if declared_len.map(|len| len > cap).unwrap_or(false) {
                    return auth::api_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "body_too_large",
                        "请求体太大，已拒绝",
                    );
                }
                let (parts, body) = req.into_parts();
                match axum::body::to_bytes(body, cap as usize).await {
                    Ok(bytes) => {
                        req = Request::from_parts(
                            parts,
                            axum::body::Body::from(bytes),
                        );
                    }
                    Err(_) => {
                        return auth::api_error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "body_too_large",
                            "请求体太大，已拒绝",
                        );
                    }
                }
            }
        }
        let mut resp = next.run(req).await;
        add_security_headers(&mut resp, &path);
        return resp;
    }
    if path.starts_with("/onboard/api/")
        || path.starts_with("/api/")
        || path.starts_with("/helper/api/")
    {
        return auth::api_error(
            StatusCode::UNAUTHORIZED,
            "portal_login_required",
            "请先登录门户再继续这一步",
        );
    }
    let next_path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    Redirect::to(&format!("/login?next={}", url_encode(&next_path))).into_response()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn safe_next(next: Option<String>) -> String {
    let ok = |n: &str| {
        // Same-site absolute path only: no scheme-relative //, no
        // backslash (browsers normalize /\ to //), no encoded
        // separators, no controls/whitespace.
        n.starts_with('/')
            && !n.starts_with("//")
            && !n.contains('\\')
            && !n.chars().any(|c| c.is_control() || c.is_whitespace())
            && !n.to_ascii_lowercase().starts_with("/%2f")
            && !n.to_ascii_lowercase().starts_with("/%5c")
            // A colon inside the path/query (e.g. ?t=12:30) is a
            // same-site path, not a scheme: the leading '/' plus
            // the // and backslash checks already rule out
            // scheme-relative open redirects.
    };
    match next {
        Some(n) if ok(&n) => n,
        _ => "/".to_string(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct LoginForm {
    password: String,
    next: Option<String>,
}

#[derive(Deserialize)]
struct ChangeForm {
    current: String,
    new_password: String,
    confirm: String,
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><link rel=\"icon\" href=\"/favicon.svg\">\
         <style>body{{font-family:system-ui,sans-serif;max-width:360px;margin:12vh auto;padding:0 16px}}\
         input{{width:100%;box-sizing:border-box;padding:10px;margin:6px 0 14px}}\
         button{{width:100%;padding:11px;cursor:pointer}}.err{{color:#c0392b}}.ok{{color:#1e8449}}\
         .muted{{color:#888;font-size:13px}}</style></head><body>{body}</body></html>"
    ))
}

/// After a successful login the initial password goes straight to
/// the change form, ignoring any `next` the gate would bounce.
fn post_login_target(next: Option<String>, must_change: bool) -> String {
    if must_change {
        "/admin/password?must_change=1".to_string()
    } else {
        safe_next(next)
    }
}

async fn login_page(Query(q): Query<LoginQuery>, headers: HeaderMap) -> Response {
    if auth::portal_logged_in(&headers).await {
        return Redirect::to(&safe_next(q.next)).into_response();
    }
    let error = if q.error.is_some() {
        "<p class=\"err\">密码不对 / Wrong password</p>"
    } else {
        ""
    };
    let next = safe_next(q.next).replace('"', "%22").replace('<', "%3C");
    page(
        "SignBridge-签名门户",
        &format!(
            "<h2>SignBridge-签名门户</h2><p class=\"muted\">SignBridge - Signing Portal</p>{error}\
             <form method=\"post\" action=\"/login\">\
             <input type=\"hidden\" name=\"next\" value=\"{next}\">\
             <label>管理员密码 / Admin password\
             <input type=\"password\" name=\"password\" autocomplete=\"current-password\" autofocus required></label>\
             <button type=\"submit\">登录 / Log in</button></form>\
             <p class=\"muted\">首次密码在容器日志里，只显示一次；保存后请清理日志。\
             用初始密码登录后会被要求先改密，改密后日志里的初始密码失效。忘记了删数据卷里的 \
             admin-password.hash 后重启重新生成。</p>"
        ),
    )
    .into_response()
}

async fn login_submit(headers: HeaderMap, Form(form): Form<LoginForm>) -> Response {
    let bucket = format!("admin-login:{}", auth::client_ip(&headers));
    if !password_recently_verified(&form.password)
        && !auth::rate_limit_reserve(&bucket, 10, 600)
    {
        // X-P3-1: HTML 429 carries Retry-After too.
        let wait = auth::take_rate_limit_retry_after()
            .unwrap_or(auth::BUSY_RETRY_AFTER_SECS);
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            page("SignBridge-签名门户", "<p class=\"err\">尝试太多次，请稍后再试 / Too many attempts</p>"),
        )
            .into_response();
        if let Ok(value) = wait.to_string().parse() {
            resp.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return resp;
    }
    if !verify_password_async(&form.password).await {
        return Redirect::to("/login?error=1").into_response();
    }
    // Shared IP bucket not cleared on success (see basic auth).
    let mut resp = Redirect::to(&post_login_target(form.next, must_change_password()))
        .into_response();
    append_session_cookie(&mut resp, &headers);
    resp
}

async fn logout(headers: HeaderMap) -> Response {
    // Only an authenticated logout revokes every outstanding session
    // cookie. /logout is gate-exempt, so an unauthenticated cross-site
    // POST must not be able to kick the admin out globally; it just
    // clears the caller's own (absent/invalid) cookie.
    if admin_logged_in(&headers).await || auth::portal_logged_in(&headers).await {
        bump_session_epoch();
    }
    let mut resp = Redirect::to("/login").into_response();
    for name in [COOKIE_NAME, COOKIE_NAME_HOST] {
        if let Ok(value) = clear_cookie(name, &headers).parse() {
            resp.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    resp
}

async fn change_page(Query(q): Query<LoginQuery>) -> Response {
    let done = if q.error.as_deref() == Some("done") {
        "<p class=\"ok\">密码已修改，旧密码（含首次生成时日志里的初始密码）已失效。\
         仍建议清理含初始密码的旧容器日志。 / Password changed; the old password, \
         including the initial one printed in the first-start log, no longer works. \
         Clearing that old log is still recommended.</p>"
    } else if q.error.is_some() {
        "<p class=\"err\">改密失败：当前密码不对、新密码太短（至少 12 位）或两次不一致</p>"
    } else if must_change_password() {
        "<p class=\"err\">你正在用首次生成的初始密码登录，请先改成自己的密码；\
         改完之前门户其他页面不可用。改密后小助手令牌会失效，用新密码在小助手里重新登录即可。\
         / You logged in with the generated initial password: change it first. \
         Helper tokens are revoked by the change; log the helper in again with the new password.</p>"
    } else {
        ""
    };
    page(
        "SignBridge-修改管理员密码",
        &format!(
            "<h2>修改管理员密码</h2><p class=\"muted\">Change admin password</p>{done}\
             <form method=\"post\" action=\"/admin/password\">\
             <label>当前密码 / Current password\
             <input type=\"password\" name=\"current\" autocomplete=\"current-password\" required></label>\
             <label>新密码（至少 12 位）/ New password\
             <input type=\"password\" name=\"new_password\" autocomplete=\"new-password\" required></label>\
             <label>再输一次 / Confirm\
             <input type=\"password\" name=\"confirm\" autocomplete=\"new-password\" required></label>\
             <button type=\"submit\">修改 / Change</button></form>\
             <p class=\"muted\">只存哈希不存明文；改完旧登录失效，首次生成时打在容器日志里的\
             初始密码也随之失效（仍建议清理旧日志，别让明文长期留存）。忘记密码删数据卷里的 \
             admin-password.hash 后重启重新生成，数据不动。</p>"
        ),
    )
    .into_response()
}

async fn change_submit(headers: HeaderMap, Form(form): Form<ChangeForm>) -> Response {
    // Serialize the whole verify-current -> write-new -> bump-epoch
    // sequence: two concurrent changes must not both verify the old
    // password and silently overwrite each other (first reporting
    // success for a password that is no longer in force).
    let _change_guard = change_lock().lock().await;
    let bucket = format!("admin-change:{}", auth::client_ip(&headers));
    if !password_recently_verified(&form.current)
        && !auth::rate_limit_reserve(&bucket, 10, 600)
    {
        return Redirect::to("/admin/password?error=1").into_response();
    }
    // Exact passwords, no trimming.
    let new = form.new_password.as_str();
    if !verify_password_async(&form.current).await {
        return Redirect::to("/admin/password?error=1").into_response();
    }
    // Shared IP bucket not cleared even after proving the current
    // password (see basic auth).
    if new.chars().count() < MIN_NEW_PASSWORD_LEN
        || new.len() > 1024
        || new != form.confirm.as_str()
        || new == form.current.as_str()
    {
        return Redirect::to("/admin/password?error=1").into_response();
    }
    let new_owned = new.to_string();
    // Current password already proven and changes are serialized
    // above, so hash on a plain blocking thread instead of queueing
    // behind the shared unauthenticated-login KDF pool (a login
    // flood must not be able to starve a password change).
    let hash_line =
        match tokio::task::spawn_blocking(move || make_hash_line(&new_owned)).await {
            Ok(line) => line,
            Err(_) => return Redirect::to("/admin/password?error=1").into_response(),
        };
    match write_hash_line(&hash_line) {
        Ok(()) => {
            bump_session_epoch();
            info!(
                "Portal admin password changed; the initial password from the \
                 first-start log is now invalid (clearing that old log is still recommended)"
            );
            let mut resp = Redirect::to("/admin/password?error=done").into_response();
            append_session_cookie(&mut resp, &headers);
            resp
        }
        Err(e) => {
            warn!("Could not write admin password file: {e}");
            Redirect::to("/admin/password?error=1").into_response()
        }
    }
}

fn change_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChangePasswordError {
    WrongCurrent,
    TooShort,
    SameAsCurrent,
    TooLong,
    RateLimited,
    Io,
}

/// Change the admin password with proof of the current one.
/// Shared by the desktop-helper API; the portal form keeps its own
/// redirect-shaped flow above but serializes on the same lock.
/// Rate-limited per caller bucket; success bumps the session epoch
/// and (via the fingerprint) revokes every helper token.
pub async fn change_password(
    current: &str,
    new: &str,
    bucket: &str,
) -> Result<(), ChangePasswordError> {
    if current.len() > 1024 || new.len() > 1024 {
        return Err(ChangePasswordError::TooLong);
    }
    if new.chars().count() < MIN_NEW_PASSWORD_LEN {
        return Err(ChangePasswordError::TooShort);
    }
    if new == current {
        return Err(ChangePasswordError::SameAsCurrent);
    }
    let _guard = change_lock().lock().await;
    if !password_recently_verified(current) && !auth::rate_limit_reserve(bucket, 10, 600) {
        return Err(ChangePasswordError::RateLimited);
    }
    if !verify_password_async(current).await {
        return Err(ChangePasswordError::WrongCurrent);
    }
    let new_owned = new.to_string();
    let hash_line = tokio::task::spawn_blocking(move || make_hash_line(&new_owned))
        .await
        .map_err(|_| ChangePasswordError::Io)?;
    write_hash_line(&hash_line).map_err(|e| {
        warn!("Could not write admin password file: {e}");
        ChangePasswordError::Io
    })?;
    bump_session_epoch();
    info!("Portal admin password changed via helper API; old password and helper tokens are now invalid");
    Ok(())
}

pub fn router() -> Router {
    Router::new()
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", axum::routing::post(logout))
        .route("/admin/password", get(change_page).post(change_submit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_daily_paths_only() {
        for path in [
            "/helper/api/admin/overview",
            "/helper/api/admin/settings",
            "/helper/api/settings/transport",
            "/helper/api/logout",
            "/helper/api/admin/devices",
            "/helper/api/admin/accounts",
            "/helper/api/admin/apps",
            "/helper/api/admin/jobs",
            "/helper/api/admin/logs",
            "/helper/api/admin/apps/a1/refresh",
            "/helper/api/admin/apps/a1/sign-refresh",
            "/helper/api/admin/apps/a1/local-installed",
            "/helper/api/admin/apps/a1/local-install-failed",
            "/helper/api/admin/devices/d1/ip",
            "/helper/api/admin/jobs/j1/cancel",
            "/helper/api/admin/apps/a1/refresh-enabled",
            "/helper/api/admin/apps/a1/icon",
            "/helper/api/admin/devices/d1/refresh",
            "/helper/api/admin/devices/d1/install-ipa",
            "/helper/api/admin/devices/d1/sign-ipa",
            "/helper/api/admin/jobs/j1/signed.ipa",
        ] {
            assert!(device_daily_path(path), "{path}");
        }
        for path in [
            "/helper/api/admin/devices/d1/delete",
            "/helper/api/admin/devices/d1/revoke-token",
            "/helper/api/admin/devices/d1/pairing/export",
            "/helper/api/admin/devices/d1/sign-sidebridge",
            "/helper/api/admin/accounts/a1/delete",
            "/helper/api/admin/accounts/a1/primary",
            "/helper/api/admin/settings/anisette",
            "/helper/api/admin/password",
            "/helper/api/device-token/issue",
            "/helper/api/admin/jobs/j1/delete",
            "/helper/api/admin/apps//refresh",
            "/helper/api/admin/apps/a1/refresh/extra",
        ] {
            assert!(!device_daily_path(path), "{path}");
        }
        // 带设备令牌头日常路径过门禁，管理路径不过。
        let mut h = HeaderMap::new();
        h.insert("x-device-token", "tok".parse().unwrap());
        assert!(is_exempt("/helper/api/admin/overview", &h));
        assert!(!is_exempt("/helper/api/admin/devices/d1/delete", &h));
        assert!(!is_exempt("/helper/api/admin/overview", &HeaderMap::new()));
    }

    #[test]
    fn strict_admin_and_body_cap_paths() {
        assert!(requires_strict_admin("/api/revoke_all_certs"));
        assert!(requires_strict_admin("/api/delete_account"));
        assert!(requires_strict_admin("/api/install_ipa"));
        // Real Leptos paths carry a numeric hash suffix.
        assert!(requires_strict_admin("/api/delete_device123456789"));
        assert!(requires_strict_admin("/api/refresh_app42"));
        assert!(requires_strict_admin("/api/install_ipa987654321"));
        assert!(!requires_strict_admin("/api/list_devices"));
        assert!(!requires_strict_admin("/api/list_devices123456789"));
        assert!(!requires_strict_admin("/api/delete_appx123"));
        assert!(!requires_strict_admin("/status"));
        // E-1: destructive onboard steps are strict at the
        // gate too; read-only wizard steps are not.
        for path in [
            "/onboard/api/pairing/confirm",
            "/onboard/api/register-team",
            "/onboard/api/device-token",
            "/onboard/api/sign-sb",
        ] {
            assert!(requires_strict_admin(path), "{path}");
        }
        assert!(!requires_strict_admin("/onboard/api/state"));
        assert!(!requires_strict_admin("/onboard/api/cert-status"));
        assert!(!requires_strict_admin("/onboard/api/sessions"));
    }

    #[test]
    fn upload_budget_table_and_byte_reservation() {
        const MB: u64 = 1024 * 1024;
        assert_eq!(
            upload_budget("/api/install_ipa123"),
            Some(("install_ipa", 720 * MB, 1))
        );
        assert_eq!(upload_budget("/sign"), Some(("sign", 512 * MB, 4)));
        assert_eq!(
            upload_budget("/admin/backup/import"),
            Some(("backup_import", 101 * MB, 1))
        );
        assert_eq!(
            upload_budget("/helper/api/admin/backup/import"),
            Some(("backup_import", 101 * MB, 1))
        );
        assert_eq!(
            upload_budget("/onboard/api/pairing"),
            Some(("pairing", MB + 4096, 8))
        );
        assert_eq!(
            upload_budget("/device/pairing"),
            Some(("device_pairing", 2 * MB, 8))
        );
        assert_eq!(
            upload_budget("/helper/api/admin/devices/d1/install-ipa"),
            Some(("helper_install_ipa", 513 * MB, 1))
        );
        assert_eq!(
            upload_budget("/helper/api/admin/devices/d1/sign-ipa"),
            Some(("helper_install_ipa", 513 * MB, 1))
        );
        assert_eq!(
            upload_budget("/helper/api/admin/devices/d1/pairing/import"),
            Some(("helper_pairing_import", 2 * MB + 64 * 1024, 2))
        );
        // Lookalikes are not upload classes.
        assert_eq!(upload_budget("/sign/abc"), None);
        assert_eq!(upload_budget("/helper/api/admin/devices/d1/sync"), None);
        assert_eq!(upload_budget("/onboard/api/pairing/confirm"), None);
        assert_eq!(small_body_cap("/api/list_devices"), MB);
        assert_eq!(small_body_cap("/helper/api/login"), 2 * MB);
        // Global byte budget: reserve/release accounting.
        // (Other tests do not reserve, so the counter is ours.)
        let before = upload_bytes_inflight()
            .load(std::sync::atomic::Ordering::SeqCst);
        let guard = reserve_upload_bytes(UPLOAD_BYTE_BUDGET - before)
            .expect("full remaining budget reservable");
        assert!(reserve_upload_bytes(1).is_none(), "over budget refused");
        drop(guard);
        assert_eq!(
            upload_bytes_inflight()
                .load(std::sync::atomic::Ordering::SeqCst),
            before,
            "drop releases the reservation"
        );
    }

    #[test]
    fn session_cookie_host_prefix_on_https_only() {
        // SRV-N4: HTTPS gets __Host- + Secure + Path=/ and no
        // Domain; plain HTTP keeps the legacy name (browsers
        // reject Secure there). Both names validate on read so
        // migration / proto inconsistency cannot lock admin out,
        // and a tossed invalid cookie never authenticates.
        let mut https = HeaderMap::new();
        https.insert("x-sb-forwarded-proto", "https".parse().unwrap());
        let cookie = make_cookie(&https);
        assert!(cookie.starts_with("__Host-sb_admin="), "{cookie}");
        assert!(cookie.contains("; Secure"), "{cookie}");
        assert!(cookie.contains("; Path=/"), "{cookie}");
        assert!(!cookie.contains("Domain="), "{cookie}");
        let http = HeaderMap::new();
        let cookie = make_cookie(&http);
        assert!(cookie.starts_with("sb_admin="), "{cookie}");
        assert!(!cookie.contains("Secure"), "{cookie}");
        // A valid MAC under either name passes; tossed garbage
        // under either name does not, and does not mask a valid
        // cookie presented alongside it.
        let expiry = auth::now() + 3600;
        let mac = session_mac(expiry);
        for presented in [
            format!("__Host-sb_admin={expiry}.{mac}"),
            format!("sb_admin={expiry}.{mac}"),
            format!("sb_admin=1.deadbeef; __Host-sb_admin={expiry}.{mac}"),
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::COOKIE, presented.parse().unwrap());
            assert!(cookie_valid(&h));
            assert!(has_admin_credential(&h));
        }
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "sb_admin=9999999999.deadbeef".parse().unwrap());
        assert!(!cookie_valid(&h));
    }

    #[test]
    fn safe_next_rejects_open_redirects() {
        assert_eq!(safe_next(Some("/onboard".into())), "/onboard");
        assert_eq!(safe_next(Some("//evil.example".into())), "/");
        assert_eq!(safe_next(Some("/\\evil.example".into())), "/");
        assert_eq!(safe_next(Some("/%2fevil.example".into())), "/");
        assert_eq!(safe_next(Some("/%5cevil.example".into())), "/");
        assert_eq!(safe_next(Some("https://evil.example".into())), "/");
        assert_eq!(safe_next(Some("/a b".into())), "/");
        assert_eq!(
            safe_next(Some("/queue?t=12:30".into())),
            "/queue?t=12:30"
        );
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn hash_line_bounds() {
        let salt = "ab".repeat(16);
        let hash = "cd".repeat(32);
        assert!(valid_hash_line(&format!("v2$600000${salt}${hash}")));
        assert!(valid_hash_line(&format!("v1$210000${salt}${hash}")));
        assert!(!valid_hash_line(&format!("v2$999999999${salt}${hash}")));
        assert!(!valid_hash_line(&format!("v2$1000${salt}${hash}")));
        assert!(!valid_hash_line(&format!("v2$600000$zz${hash}")));
        assert!(!valid_hash_line(&format!("v2$600000${salt}$abcd")));
        assert!(!valid_hash_line("v3$600000$aa$bb"));
    }

    #[test]
    fn must_change_flag_round_trip() {
        let salt = "ab".repeat(16);
        let hash = "cd".repeat(32);
        let initial = format!("v2$600000${salt}${hash}$must-change");
        let changed = format!("v2$600000${salt}${hash}");
        assert!(valid_hash_line(&initial));
        assert!(line_must_change(&initial));
        // A user-chosen password is stored without the flag, and
        // legacy pre-flag lines count as already changed.
        assert!(valid_hash_line(&changed));
        assert!(!line_must_change(&changed));
        assert!(!line_must_change(&format!("v1$210000${salt}${hash}")));
        // Only the exact flag is accepted; anything else is a
        // corrupt/tampered line and must not verify.
        assert!(!valid_hash_line(&format!("{changed}$must_change")));
        assert!(!valid_hash_line(&format!("{initial}$extra")));
        // The flag feeds the fingerprint helper tokens bind to, so
        // clearing it by changing the password revokes tokens
        // issued under the initial password.
        assert_ne!(fingerprint_of(&initial), fingerprint_of(&changed));
    }

    #[test]
    fn must_change_gate_decisions() {
        use axum::http::Method;
        assert!(must_change_allows("/admin/password"));
        assert!(!must_change_allows("/"));
        assert!(!must_change_allows("/admin/backup"));
        assert!(!must_change_allows("/onboard"));
        // Page navigations redirect; mutations and API calls get
        // the JSON 403 instead of an HTML redirect.
        assert!(!must_change_is_api("/", &Method::GET));
        assert!(!must_change_is_api("/settings", &Method::HEAD));
        assert!(must_change_is_api("/admin/backup/export", &Method::POST));
        assert!(must_change_is_api("/api/export_pairing", &Method::GET));
        assert!(must_change_is_api("/onboard/api/state", &Method::GET));
        assert_eq!(
            post_login_target(Some("/onboard".into()), true),
            "/admin/password?must_change=1"
        );
        assert_eq!(post_login_target(Some("/onboard".into()), false), "/onboard");
        assert_eq!(post_login_target(None, false), "/");
    }

    #[test]
    fn admin_credential_presence() {
        let mut headers = HeaderMap::new();
        assert!(!has_admin_credential(&headers));
        headers.insert(header::COOKIE, "other=1".parse().unwrap());
        assert!(!has_admin_credential(&headers));
        headers.insert(header::COOKIE, "sb_admin=".parse().unwrap());
        assert!(!has_admin_credential(&headers));
        headers.insert(
            header::COOKIE,
            "other=1; sb_admin=123.abc".parse().unwrap(),
        );
        assert!(has_admin_credential(&headers));

        let mut headers = HeaderMap::new();
        headers.insert("x-admin-password", "secret".parse().unwrap());
        assert!(has_admin_credential(&headers));
    }
    #[test]
    fn sec_fetch_cross_site_subresource_detection() {
        let mut headers = HeaderMap::new();
        // Non-browser clients send nothing: unaffected.
        assert!(!sec_fetch_cross_site_subresource(&headers));
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        headers.insert("sec-fetch-mode", "no-cors".parse().unwrap());
        assert!(sec_fetch_cross_site_subresource(&headers));
        headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        assert!(sec_fetch_cross_site_subresource(&headers));
        // Top-level navigation (deep link / download) stays open.
        headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        assert!(!sec_fetch_cross_site_subresource(&headers));
        headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        assert!(!sec_fetch_cross_site_subresource(&headers));
        headers.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert!(!sec_fetch_cross_site_subresource(&headers));
        headers.insert("sec-fetch-site", "none".parse().unwrap());
        headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        assert!(!sec_fetch_cross_site_subresource(&headers));
    }

    #[test]
    fn gate_error_response_carries_security_headers() {
        // The gate applies add_security_headers to every response,
        // including early api_error returns (401/403/413/429/503/
        // 504) that previously went out without them.
        let mut resp = auth::api_error(
            StatusCode::FORBIDDEN,
            "csrf_check_failed",
            "请求来源校验失败，请从门户页面操作",
        );
        add_security_headers(&mut resp, "/api/delete_device");
        let headers = resp.headers();
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "SAMEORIGIN");
    }

}
