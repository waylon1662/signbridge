//! SideBridge first-run onboarding wizard.
//!
//! Flow (agreed with Nolan + Finch, 2026-12-27):
//!   1. Desktop helper (USB) generates an RPPairing file and uploads it here
//!      with a one-time code, then opens the wizard page in the browser.
//!   2. Wizard guides Apple ID login (existing portal flow, incl. 2FA).
//!   3. Device identification over Tailscale: the server itself is on the
//!      tailnet, reads peer list from tailscaled (LocalAPI socket or a
//!      status JSON file), then probes each online iOS peer on port 49152
//!      with the uploaded pairing file. The peer whose handshake succeeds
//!      and returns a UDID is the device — no name guessing.
//!   4. Register the device on the Apple developer team (independent step,
//!      not a side effect of installing).
//!   5. Sign SideBridge server-side and hand out an itms-services install
//!      link (manifest + IPA), with an explicit certificate-revocation
//!      confirmation before signing.
//!
//! Security: every API call needs the session token (stored hashed);
//! pairing upload is single-use and time-boxed; the pairing file is
//! AES-GCM encrypted at rest. Self-hosted per user — put the wizard behind
//! your reverse-proxy login (e.g. Authelia) as well.

use std::path::PathBuf;

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use isideload::dev::{certificates::CertificatesApi, devices::DevicesApi};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tracing::{info, warn};

use crate::server::{api, db, sideload, state::AppState};

const SESSION_TTL_SECS: i64 = 2 * 3600;
const PAIRING_UPLOAD_WINDOW_SECS: i64 = 15 * 60;
const PAIRING_MAX_BYTES: usize = 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/onboard", get(wizard_page))
        .route("/onboard/api/sessions", post(create_session))
        .route("/onboard/api/pairing", post(upload_pairing))
        .route("/onboard/api/state", get(session_state))
        .route("/onboard/api/identify", post(identify))
        .route("/onboard/api/register-team", post(register_team))
        .route("/onboard/api/cert-status", get(cert_status))
        .route("/onboard/api/sign-sb", post(sign_sb))
        .route("/onboard/install/{token}/manifest.plist", get(manifest))
        .route("/onboard/install/{token}/app.ipa", get(install_ipa))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

fn hash_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[derive(Clone, Default)]
struct Session {
    id: String,
    step: String,
    pairing_blob: Option<Vec<u8>>,
    udid: Option<String>,
    device_name: Option<String>,
    ts_ip: Option<String>,
    ts_node_id: Option<String>,
    ts_hostname: Option<String>,
    bundle_id: Option<String>,
    error: Option<String>,
    probe_status: Option<String>,
    created_at: i64,
    pairing_uploaded_at: Option<i64>,
}

async fn load_session(state: &AppState, token: &str) -> Option<Session> {
    let row = sqlx::query(
        "SELECT id, step, pairing_blob, udid, device_name, ts_ip, ts_node_id, \
         ts_hostname, bundle_id, error, probe_status, created_at, pairing_uploaded_at \
         FROM onboard_sessions WHERE token_hash = ? AND expires_at > ?",
    )
    .bind(hash_hex(token))
    .bind(now())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()?;
    Some(Session {
        id: row.get("id"),
        step: row.get("step"),
        pairing_blob: row.get("pairing_blob"),
        udid: row.get("udid"),
        device_name: row.get("device_name"),
        ts_ip: row.get("ts_ip"),
        ts_node_id: row.get("ts_node_id"),
        ts_hostname: row.get("ts_hostname"),
        bundle_id: row.get("bundle_id"),
        error: row.get("error"),
        probe_status: row.get("probe_status"),
        created_at: row.get("created_at"),
        pairing_uploaded_at: row.get("pairing_uploaded_at"),
    })
}

fn token_from(headers: &HeaderMap, query_token: Option<&str>) -> Option<String> {
    headers
        .get("x-onboard-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| query_token.map(|s| s.to_string()))
        .filter(|s| !s.is_empty())
}

async fn require_session(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<Session, Response> {
    let Some(token) = token_from(headers, query_token) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_token_missing",
            "缺少向导会话令牌，请从小助手打开的链接进入",
        ));
    };
    load_session(state, &token).await.ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "onboard_session_expired",
            "向导会话不存在或已过期，请重新运行小助手",
        )
    })
}

async fn set_step(state: &AppState, id: &str, step: &str, error: Option<&str>) {
    let _ = sqlx::query("UPDATE onboard_sessions SET step = ?, error = ? WHERE id = ?")
        .bind(step)
        .bind(error)
        .bind(id)
        .execute(&state.db)
        .await;
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

// ---------------------------------------------------------------------------
// Session creation + pairing upload (desktop helper side)
// ---------------------------------------------------------------------------

async fn create_session(State(state): State<AppState>) -> Response {
    // Opportunistic cleanup of expired sessions.
    let _ = sqlx::query("DELETE FROM onboard_sessions WHERE expires_at <= ?")
        .bind(now())
        .execute(&state.db)
        .await;

    let id = uuid::Uuid::new_v4().to_string();
    let token = uuid::Uuid::new_v4().to_string();
    let code: String = (0..6)
        .map(|_| char::from_digit(rand::thread_rng().gen_range(0..10), 10).unwrap())
        .collect();
    let created = now();
    let result = sqlx::query(
        "INSERT INTO onboard_sessions \
         (id, token_hash, code_hash, step, created_at, expires_at) \
         VALUES (?, ?, ?, 'created', ?, ?)",
    )
    .bind(&id)
    .bind(hash_hex(&token))
    .bind(hash_hex(&code))
    .bind(created)
    .bind(created + SESSION_TTL_SECS)
    .execute(&state.db)
    .await;
    if let Err(e) = result {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
    }
    info!("Onboard session {id} created");
    Json(json!({
        "sessionId": id,
        "token": token,
        "code": code,
        "wizardPath": format!("/onboard?token={token}&code={code}"),
        "pairingUploadPath": "/onboard/api/pairing",
        "expiresInSecs": SESSION_TTL_SECS,
    }))
    .into_response()
}

/// Raw RPPairing plist bytes; header X-Onboard-Token, optional X-Onboard-Code.
/// Single-use: a second upload is rejected.
async fn upload_pairing(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let session = match require_session(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.pairing_uploaded_at.is_some() {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_already_uploaded",
            "配对文件已上传过，如需重传请重新运行小助手",
        );
    }
    if now() - session.created_at > PAIRING_UPLOAD_WINDOW_SECS {
        return api_error(
            StatusCode::GONE,
            "pairing_window_expired",
            "配对文件上传已超时（15 分钟），请重新运行小助手",
        );
    }
    if let Some(code) = headers.get("x-onboard-code").and_then(|v| v.to_str().ok()) {
        let ok: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM onboard_sessions WHERE id = ? AND code_hash = ?",
        )
        .bind(&session.id)
        .bind(hash_hex(code.trim()))
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        if ok.is_none() {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "onboard_code_mismatch",
                "一次性配对码不对，请核对小助手显示的 6 位数字",
            );
        }
    }
    if body.is_empty() || body.len() > PAIRING_MAX_BYTES {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "配对文件为空或过大",
        );
    }
    if let Err(e) = sideload::validate_pairing_bytes(&body) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "pairing_invalid",
            format!("配对文件格式不对：{e}"),
        );
    }
    let encrypted = state.crypto.encrypt(&body);
    let result = sqlx::query(
        "UPDATE onboard_sessions SET pairing_blob = ?, pairing_uploaded_at = ?, \
         step = 'pairing_uploaded', error = NULL WHERE id = ?",
    )
    .bind(&encrypted)
    .bind(now())
    .bind(&session.id)
    .execute(&state.db)
    .await;
    if let Err(e) = result {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
    }
    info!("Onboard session {} pairing uploaded ({} bytes)", session.id, body.len());
    Json(json!({ "ok": true, "step": "pairing_uploaded" })).into_response()
}

// ---------------------------------------------------------------------------
// Wizard state
// ---------------------------------------------------------------------------

async fn session_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match api::first_account(&state).await {
        Ok(a) => a.map(|(row, _)| row.apple_id),
        Err(_) => None,
    };
    Json(json!({
        "step": session.step,
        "pairingUploaded": session.pairing_uploaded_at.is_some(),
        "appleIdLoggedIn": account.is_some(),
        "appleId": account,
        "deviceName": session.device_name,
        "udidTail": session.udid.as_ref().map(|u| u.chars().rev().take(4).collect::<String>().chars().rev().collect::<String>()),
        "tsIp": session.ts_ip,
        "tsHostname": session.ts_hostname,
        "bundleId": session.bundle_id,
        "error": session.error,
        "probeStatus": session.probe_status,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Tailscale peer discovery + connectivity-verified identification
// ---------------------------------------------------------------------------

struct TsPeer {
    node_id: String,
    hostname: String,
    os: String,
    ip: String,
    online: bool,
}

/// Read `tailscale status --json` equivalent: LocalAPI unix socket first,
/// then a status JSON file (for setups where tailscaled lives in another
/// container and a host timer refreshes the file).
async fn tailscale_status_json() -> Option<Value> {
    let socket_path = std::env::var("JAS_TAILSCALED_SOCKET")
        .unwrap_or_else(|_| "/var/run/tailscale/tailscaled.sock".to_string());
    if let Some(v) = localapi_status(&socket_path).await {
        return Some(v);
    }
    let file_path = std::env::var("JAS_TS_STATUS_FILE")
        .unwrap_or_else(|_| "ts-status.json".to_string());
    let bytes = tokio::fs::read(&file_path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

async fn localapi_status(socket_path: &str) -> Option<Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::UnixStream::connect(socket_path),
    )
    .await
    .ok()?
    .ok()?;
    let req = "GET /localapi/v0/status HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut raw = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1)?;
    // LocalAPI replies without chunked encoding for this endpoint; if a
    // future version chunks, the JSON parse fails and we fall back to file.
    serde_json::from_str(body.trim()).ok()
}

fn parse_peers(status: &Value) -> Vec<TsPeer> {
    let mut peers = Vec::new();
    if let Some(map) = status.get("Peer").and_then(|p| p.as_object()) {
        for peer in map.values() {
            let ip = peer
                .get("TailscaleIPs")
                .and_then(|v| v.as_array())
                .and_then(|ips| {
                    ips.iter()
                        .filter_map(|i| i.as_str())
                        .find(|i| i.contains('.'))
                        .map(|s| s.to_string())
                });
            let Some(ip) = ip else { continue };
            peers.push(TsPeer {
                node_id: peer
                    .get("ID")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                hostname: peer
                    .get("HostName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                os: peer
                    .get("OS")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                ip,
                online: peer.get("Online").and_then(|v| v.as_bool()).unwrap_or(false),
            });
        }
    }
    peers
}

async fn identify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.pairing_blob.is_none() {
        return api_error(
            StatusCode::CONFLICT,
            "pairing_missing",
            "还没收到配对文件，请先运行电脑小助手插线生成并上传",
        );
    }
    if session.step == "identifying" {
        return Json(json!({ "ok": true, "step": "identifying" })).into_response();
    }
    set_step(&state, &session.id, "identifying", None).await;
    let _ = sqlx::query("UPDATE onboard_sessions SET probe_status = ? WHERE id = ?")
        .bind("正在读取 Tailscale 设备列表…")
        .bind(&session.id)
        .execute(&state.db)
        .await;
    tokio::spawn(run_identify(state, session));
    Json(json!({ "ok": true, "step": "identifying" })).into_response()
}

async fn run_identify(state: AppState, session: Session) {
    let fail = |state: AppState, id: String, step: &'static str, msg: String| async move {
        warn!("Onboard identify {id}: {msg}");
        set_step(&state, &id, step, Some(&msg)).await;
    };

    let Some(pairing_encrypted) = session.pairing_blob.clone() else {
        fail(state, session.id, "pairing_uploaded", "配对文件丢失，请重新运行小助手".into()).await;
        return;
    };
    let pairing_bytes = match state.crypto.decrypt(&pairing_encrypted) {
        Ok(b) => b,
        Err(_) => {
            fail(state, session.id, "pairing_uploaded", "配对文件解密失败".into()).await;
            return;
        }
    };

    let Some(status) = tailscale_status_json().await else {
        fail(
            state,
            session.id,
            "ts_unavailable",
            "服务器读不到 Tailscale 状态：确认服务器已加入 tailnet（tailscaled socket 或状态文件）".into(),
        )
        .await;
        return;
    };
    let peers = parse_peers(&status);
    let candidates: Vec<&TsPeer> = peers
        .iter()
        .filter(|p| p.online && p.os.eq_ignore_ascii_case("ios"))
        .collect();
    if candidates.is_empty() {
        fail(
            state,
            session.id,
            "ts_not_found",
            "tailnet 里没有在线的 iOS 设备：请先在手机上装 Tailscale、登录并打开开关".into(),
        )
        .await;
        return;
    }

    // Connectivity verification: only the real device completes the
    // RPPairing handshake with this pairing file and returns its UDID.
    for (idx, peer) in candidates.iter().enumerate() {
        let _ = sqlx::query("UPDATE onboard_sessions SET probe_status = ? WHERE id = ?")
            .bind(format!(
                "正在验证第 {}/{} 台在线 iOS 设备（{}）…",
                idx + 1,
                candidates.len(),
                peer.hostname
            ))
            .bind(&session.id)
            .execute(&state.db)
            .await;
        let probe = tokio::time::timeout(
            std::time::Duration::from_secs(12),
            sideload::fetch_device_identity(&peer.ip, &pairing_bytes),
        )
        .await;
        let (udid, name) = match probe {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                info!("Onboard probe {} ({}) no match: {e}", peer.hostname, peer.ip);
                continue;
            }
            Err(_) => {
                info!("Onboard probe {} ({}) timed out", peer.hostname, peer.ip);
                continue;
            }
        };

        // Matched. Remember UDID <-> TS node, upsert the device row.
        let _ = sqlx::query(
            "INSERT INTO device_ts_map (udid, ts_node_id, ts_ip, hostname, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(udid) DO UPDATE SET ts_node_id = excluded.ts_node_id, \
             ts_ip = excluded.ts_ip, hostname = excluded.hostname, \
             updated_at = excluded.updated_at",
        )
        .bind(&udid)
        .bind(&peer.node_id)
        .bind(&peer.ip)
        .bind(&peer.hostname)
        .bind(now())
        .execute(&state.db)
        .await;

        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM devices WHERE udid = ?")
                .bind(&udid)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        match existing {
            Some(device_id) => {
                let _ = sqlx::query(
                    "UPDATE devices SET name = ?, ip = ?, pairing_blob = ?, \
                     discovery = 'tailscale' WHERE id = ?",
                )
                .bind(&name)
                .bind(&peer.ip)
                .bind(&pairing_encrypted)
                .bind(&device_id)
                .execute(&state.db)
                .await;
            }
            None => {
                let device_id = uuid::Uuid::new_v4().to_string();
                if let Err(e) = db::insert_device(
                    &state.db,
                    &device_id,
                    &name,
                    &udid,
                    &peer.ip,
                    49152,
                    &pairing_encrypted,
                    "tailscale",
                )
                .await
                {
                    fail(state, session.id, "identified", format!("保存设备失败：{e}")).await;
                    return;
                }
            }
        }

        let _ = sqlx::query(
            "UPDATE onboard_sessions SET step = 'identified', error = NULL, \
             probe_status = NULL, udid = ?, device_name = ?, ts_ip = ?, \
             ts_node_id = ?, ts_hostname = ? WHERE id = ?",
        )
        .bind(&udid)
        .bind(&name)
        .bind(&peer.ip)
        .bind(&peer.node_id)
        .bind(&peer.hostname)
        .bind(&session.id)
        .execute(&state.db)
        .await;
        info!("Onboard session {} identified device {name} at {}", session.id, peer.ip);
        return;
    }

    fail(
        state,
        session.id,
        "ts_not_found",
        "在线 iOS 设备都验证不通过：确认这台手机已加入同一个 tailnet、Tailscale 开关打开，且配对文件是这台手机生成的".into(),
    )
    .await;
}

// ---------------------------------------------------------------------------
// Team registration (independent step)
// ---------------------------------------------------------------------------

async fn register_team(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let (Some(udid), Some(name)) = (session.udid.clone(), session.device_name.clone()) else {
        return api_error(
            StatusCode::CONFLICT,
            "device_not_identified",
            "还没识别到设备，先完成 Tailscale 识别",
        );
    };
    let account = match api::first_account(&state).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "not_logged_in",
                "服务器还没登录 Apple ID，先在账号页登录",
            )
        }
        Err(resp) => return resp,
    };
    let (row, encrypted_spd) = account;
    let mut dev_session = match api::dev_session(&state, &row, &encrypted_spd).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let team = match api::fetch_team(&mut dev_session, &row).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Err(e) = dev_session
        .ensure_device_registered(&team, &name, &udid, None)
        .await
    {
        let message = format!("注册设备到 team 失败：{e}");
        set_step(&state, &session.id, "identified", Some(&message)).await;
        return api_error(StatusCode::BAD_GATEWAY, "team_register_failed", message);
    }
    set_step(&state, &session.id, "team_registered", None).await;
    info!("Onboard session {} device registered on team {}", session.id, team.team_id);
    Json(json!({ "ok": true, "step": "team_registered", "teamId": team.team_id })).into_response()
}

// ---------------------------------------------------------------------------
// Certificate status + sign SideBridge + install link
// ---------------------------------------------------------------------------

async fn cert_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let _session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match api::first_account(&state).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return Json(json!({ "loggedIn": false, "certCount": null })).into_response()
        }
        Err(resp) => return resp,
    };
    let (row, encrypted_spd) = account;
    let mut dev_session = match api::dev_session(&state, &row, &encrypted_spd).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let team = match api::fetch_team(&mut dev_session, &row).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    match dev_session.list_ios_certs(&team).await {
        Ok(certs) => Json(json!({
            "loggedIn": true,
            "certCount": certs.len(),
            "warning": "免费账号证书数量有限；签名时如果证书已满，旧证书会被吊销，用旧证书签的 App 会失效。确认后再签。",
        }))
        .into_response(),
        Err(e) => api_error(
            StatusCode::BAD_GATEWAY,
            "internal",
            format!("查询证书失败：{e}"),
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignSbRequest {
    #[serde(default)]
    confirm_cert_risk: bool,
}

fn sidebridge_ipa_path(state: &AppState) -> PathBuf {
    if let Ok(p) = std::env::var("JAS_SIDEBRIDGE_IPA") {
        return PathBuf::from(p);
    }
    PathBuf::from(&state.config.storage.ipa_dir).join("sidebridge.ipa")
}

fn session_dir(state: &AppState, session_id: &str) -> PathBuf {
    PathBuf::from(&state.config.storage.ipa_dir)
        .join("onboard")
        .join(session_id)
}

async fn sign_sb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    body: axum::body::Bytes,
) -> Response {
    let session = match require_session(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let req: SignSbRequest = serde_json::from_slice(&body).unwrap_or(SignSbRequest {
        confirm_cert_risk: false,
    });
    if !req.confirm_cert_risk {
        return api_error(
            StatusCode::BAD_REQUEST,
            "cert_risk_not_confirmed",
            "请先勾选确认证书吊销风险再签名",
        );
    }
    if session.step != "team_registered" && session.step != "signed" {
        return api_error(
            StatusCode::CONFLICT,
            "team_not_registered",
            "先把设备注册到 team 再签名",
        );
    }
    let ipa_path = sidebridge_ipa_path(&state);
    if tokio::fs::metadata(&ipa_path).await.is_err() {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "sidebridge_ipa_missing",
            format!(
                "服务器上没有未签名的 SideBridge 安装包（{}），请管理员先放好",
                ipa_path.display()
            ),
        );
    }
    set_step(&state, &session.id, "signing", None).await;
    tokio::spawn(run_sign_sb(state, session, ipa_path));
    Json(json!({ "ok": true, "step": "signing" })).into_response()
}

async fn run_sign_sb(state: AppState, session: Session, ipa_path: PathBuf) {
    let dir = session_dir(&state, &session.id);
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        set_step(&state, &session.id, "team_registered", Some(&format!("创建目录失败：{e}"))).await;
        return;
    }
    match api::sign_ipa(&state, &ipa_path, &dir).await {
        Ok(bundle_id) => {
            let _ = sqlx::query(
                "UPDATE onboard_sessions SET step = 'signed', error = NULL, bundle_id = ? WHERE id = ?",
            )
            .bind(&bundle_id)
            .bind(&session.id)
            .execute(&state.db)
            .await;
            info!("Onboard session {} SideBridge signed: {bundle_id}", session.id);
        }
        Err(message) => {
            warn!("Onboard sign {} failed: {message}", session.id);
            set_step(&state, &session.id, "team_registered", Some(&message)).await;
        }
    }
}

fn base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(if host.starts_with("localhost") || host.starts_with("127.") {
            "http"
        } else {
            "https"
        });
    format!("{proto}://{host}")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn signed_session(
    state: &AppState,
    token: &str,
) -> Result<Session, Response> {
    let session = load_session(state, token).await.ok_or_else(|| {
        api_error(StatusCode::NOT_FOUND, "job_not_found", "安装链接不存在或已过期")
    })?;
    if session.step != "signed" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "job_not_ready",
            "SideBridge 还没签好",
        ));
    }
    Ok(session)
}

async fn manifest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Response {
    let session = match signed_session(&state, &token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let base = base_url(&headers);
    let ipa_url = format!("{base}/onboard/install/{token}/app.ipa");
    let bundle_id = session.bundle_id.clone().unwrap_or_default();
    let title = session
        .device_name
        .as_ref()
        .map(|_| "SideBridge".to_string())
        .unwrap_or_else(|| "SideBridge".to_string());
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>{}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>{}</string>
        <key>bundle-version</key>
        <string>1.0</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>{}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#,
        xml_escape(&ipa_url),
        xml_escape(&bundle_id),
        xml_escape(&title),
    );
    (
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        plist,
    )
        .into_response()
}

async fn install_ipa(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let session = match signed_session(&state, &token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let path = session_dir(&state, &session.id).join("signed.ipa");
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"SideBridge.ipa\"".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("读取已签安装包失败：{e}"),
        ),
    }
}

async fn wizard_page() -> Html<&'static str> {
    Html(WIZARD_HTML)
}

const WIZARD_HTML: &str = include_str!("onboard_wizard.html");
