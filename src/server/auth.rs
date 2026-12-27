//! Device-token authentication for the SideBridge client API.
//!
//! Policy (direct + loopback dual mode, agreed 2026-12-27):
//!   - Public HTTPS (reverse proxy, e.g. sr.example.com via Caddy):
//!     `X-Device-Token` is REQUIRED. The proxy bypasses the portal login
//!     (Authelia) for API paths only; the device token is the credential.
//!   - Management channel (Tailscale Serve 8443 / localhost): token is
//!     required too; all clients send it (unified request builder).
//!
//! Tokens are issued by the onboarding wizard (bound to a UDID), shown
//! once, and stored only as sha256 hashes. Re-issuing rotates the token
//! and invalidates the previous one.

use std::{
    collections::HashMap,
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
use tracing::info;

use crate::server::state::AppState;

pub fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

pub fn hash_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Log-safe identifier: only the last four characters survive.
pub fn mask_tail(value: &str) -> String {
    let tail: String = value.chars().rev().take(4).collect();
    format!("…{}", tail.chars().rev().collect::<String>())
}

/// First hop of X-Forwarded-For, else "local" (Serve / localhost).
pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

/// True when the request arrived via the public reverse proxy rather than
/// Tailscale Serve / localhost. Forging X-Forwarded-Host on the management
/// channel only makes auth stricter, never weaker; the public proxy sets
/// it itself and clients cannot strip it.
pub fn is_public_request(headers: &HeaderMap) -> bool {
    if headers.contains_key("x-forwarded-host") {
        return true;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let host = host.rsplit(':').next_back().unwrap_or(host);
    let host = host.trim_matches(|c| c == '[' || c == ']');
    !(host.is_empty()
        || host == "localhost"
        || host.starts_with("127.")
        || host == "::1"
        || host.ends_with(".ts.net"))
}

/// Portal-login check for wizard steps that act on the stored Apple
/// account, plus wizard session creation and state. On the public
/// reverse proxy the login layer (e.g. Authelia via Caddy
/// forward_auth) injects the identity as Remote-* headers; requests
/// that bypassed that layer carry none and are rejected. The
/// management channel (localhost / Tailscale Serve) is already
/// authenticated by the channel itself, matching `token_required`.
/// The proxy must strip client-supplied Remote-*, X-Forwarded-User
/// and X-Auth-Request-* headers on any path that bypasses its login
/// layer (code verification, pairing upload, helper state/download,
/// install link, client API), so only it can set them; a forged
/// Remote-User from outside must never reach this check.
pub fn portal_logged_in(headers: &HeaderMap) -> bool {
    if !is_public_request(headers) {
        return true;
    }
    // Built-in single-password login (cookie / Basic / header), for
    // public access without a reverse-proxy login layer.
    if crate::server::admin::admin_logged_in(headers) {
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

pub fn require_portal_login(headers: &HeaderMap) -> Result<(), Response> {
    if portal_logged_in(headers) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "portal_login_required",
            "请先登录门户再继续这一步",
        ))
    }
}

/// Serial queue for Apple-portal operations: one at a time across the
/// API, wizard, scheduler and portal pages, so concurrent requests do
/// not collide with each other or with Apple's rate limits.
pub fn portal_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// How long a portal operation may wait in the serial queue before it
/// gives up with 503 `portal_busy` instead of hanging (e.g. past the
/// ~27s Shortcut window). This bounds queueing only: once the lock is
/// acquired, the operation itself has no time limit here, however
/// long Apple takes to answer.
pub const PORTAL_QUEUE_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

pub const PORTAL_BUSY_CODE: &str = "portal_busy";
pub const PORTAL_BUSY_MESSAGE: &str =
    "服务器正忙：其他签名/刷新任务排队中，请稍后重试";

/// Queue wait exceeded `PORTAL_QUEUE_WAIT`; the operation never
/// started, so retrying later is always safe.
#[derive(Debug)]
pub struct PortalBusy;

impl std::fmt::Display for PortalBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PORTAL_BUSY_CODE}: {PORTAL_BUSY_MESSAGE}")
    }
}

impl std::error::Error for PortalBusy {}

/// Acquire the portal serial queue, waiting at most
/// `PORTAL_QUEUE_WAIT`. Holding the returned guard is unbounded.
pub async fn acquire_portal_lock(
) -> Result<tokio::sync::MutexGuard<'static, ()>, PortalBusy> {
    tokio::time::timeout(PORTAL_QUEUE_WAIT, portal_lock().lock())
        .await
        .map_err(|_| PortalBusy)
}

/// 503 response for a queue-wait timeout.
pub fn portal_busy_response() -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        PORTAL_BUSY_CODE,
        PORTAL_BUSY_MESSAGE,
    )
}

pub fn token_required(_headers: &HeaderMap) -> bool {
    // Clients all send X-Device-Token (unified request builder +
    // download); required on every channel, management included.
    true
}

/// Strict admin check with NO management-channel bypass: built-in
/// admin login (cookie/Basic/header) or reverse-proxy identity.
/// For sensitive routes (backup export) reachable via localhost/TS.
pub fn require_admin_login(headers: &HeaderMap) -> Result<(), Response> {
    let proxy_identity = [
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
    });
    if crate::server::admin::admin_logged_in(headers) || proxy_identity {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "admin_login_required",
            "请先用管理员密码登录再继续",
        ))
    }
}

/// Issue (or rotate) the device token for a UDID. Plaintext is returned
/// exactly once; only its hash is stored.
pub async fn issue_device_token(state: &AppState, udid: &str) -> Result<String, String> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = hex::encode(raw);
    sqlx::query(
        "INSERT INTO device_tokens (udid, token_hash, created_at, last_used_at, revoked_at) \
         VALUES (?, ?, ?, NULL, NULL) \
         ON CONFLICT(udid) DO UPDATE SET token_hash = excluded.token_hash, \
         created_at = excluded.created_at, last_used_at = NULL, revoked_at = NULL",
    )
    .bind(udid)
    .bind(hash_hex(&token))
    .bind(now())
    .execute(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    info!("Device token issued for UDID {}", mask_tail(udid));
    Ok(token)
}

pub async fn verify_device_token(state: &AppState, token: &str) -> Option<String> {
    let udid: Option<String> = sqlx::query_scalar(
        "SELECT udid FROM device_tokens WHERE token_hash = ? AND revoked_at IS NULL",
    )
    .bind(hash_hex(token.trim()))
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if let Some(udid) = &udid {
        let _ = sqlx::query("UPDATE device_tokens SET last_used_at = ? WHERE udid = ?")
            .bind(now())
            .bind(udid)
            .execute(&state.db)
            .await;
    }
    udid
}

pub async fn device_token_issued(state: &AppState, udid: &str) -> bool {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM device_tokens WHERE udid = ? AND revoked_at IS NULL",
    )
    .bind(udid)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    found.is_some()
}

/// Gate for client API routes. Returns the token's UDID when a valid token
/// was presented, `None` for the management channel without a token.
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
                "设备令牌不对或已被更换，请在向导页重新生成并填进 SideBridge",
            )),
        },
        None if token_required(headers) => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "device_token_required",
            "需要设备令牌（X-Device-Token），请先在向导页生成并填进 SideBridge",
        )),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Pairing-code / session-creation rate limiting (in-memory; the code is
// only 6 digits, so guessing must be throttled per source IP).
// ---------------------------------------------------------------------------

fn attempts() -> &'static Mutex<HashMap<String, Vec<i64>>> {
    static ATTEMPTS: OnceLock<Mutex<HashMap<String, Vec<i64>>>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record an attempt under `key`; false when the budget is exhausted.
pub fn rate_limit_ok(key: &str, max: usize, window_secs: i64) -> bool {
    let mut map = attempts().lock().unwrap_or_else(|p| p.into_inner());
    let cutoff = now() - window_secs;
    map.retain(|_, v| {
        v.retain(|t| *t > cutoff);
        !v.is_empty()
    });
    let entry = map.entry(key.to_string()).or_default();
    if entry.len() >= max {
        return false;
    }
    entry.push(now());
    true
}
