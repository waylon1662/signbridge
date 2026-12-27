//! REST API for the SideBridge client (方案 B: login + signing stay server-side).
//!
//! Routes (served on the same listener as the Leptos portal; clients reach
//! them over Tailscale Serve, never the public internet):
//!   GET  /status              -> {loggedIn, account, team}
//!   POST /refresh-profiles    -> {profiles: [{bundleIdentifier, profileDataBase64}]}
//!   POST /sign                -> 202 {jobId}   (multipart: ipa file + profiles JSON)
//!   GET  /sign/{jobId}        -> {jobId, status, error, bundleId, createdAt}
//!   GET  /sign/{jobId}/download -> signed IPA bytes
//!
//! Errors are uniformly `{error: {code, message}}`.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::prelude::*;
use isideload::{
    dev::{
        app_groups::AppGroupsApi, app_ids::AppIdsApi, developer_session::DeveloperSession,
        device_type::DeveloperDeviceType, teams::{DeveloperTeam, TeamsApi},
    },
    sideload::{builder::MaxCertsBehavior, sideloader::Sideloader, SideloaderBuilder, TeamSelection},
    util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::server::{
    db::{self, storage::DbStorage, AccountRow},
    sideload,
    state::AppState,
};

const SIGN_JOB_RETENTION_SECS: i64 = 24 * 3600;
const SIGN_UPLOAD_LIMIT: usize = 512 * 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/refresh-profiles", post(refresh_profiles))
        .route(
            "/sign",
            post(sign).layer(DefaultBodyLimit::max(SIGN_UPLOAD_LIMIT)),
        )
        .route("/sign/{job_id}", get(sign_status))
        .route("/sign/{job_id}/download", get(sign_download))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

fn bad_request(message: impl Into<String>) -> Response {
    api_error(StatusCode::BAD_REQUEST, "bad_request", message)
}

fn not_logged_in() -> Response {
    api_error(
        StatusCode::UNAUTHORIZED,
        "not_logged_in",
        "JAS has no Apple ID account; log in via the JAS portal first",
    )
}

/// Map a portal / sideload error message onto the agreed error codes.
fn map_portal_error(message: &str) -> (StatusCode, &'static str) {
    let m = message.to_lowercase();
    if m.contains("rate") && (m.contains("limit") || m.contains("429"))
        || m.contains("too many requests")
    {
        (StatusCode::TOO_MANY_REQUESTS, "portal_rate_limited")
    } else if m.contains("app id")
        && (m.contains("maximum") || m.contains("limit") || m.contains("too many"))
    {
        (StatusCode::CONFLICT, "app_id_limit")
    } else if m.contains("certificate") && m.contains("revok") {
        (StatusCode::CONFLICT, "certificate_revoked")
    } else if m.contains("device") && (m.contains("not registered") || m.contains("register")) {
        (StatusCode::CONFLICT, "device_not_registered")
    } else if m.contains("session")
        || m.contains("token")
        || m.contains("unauthorized")
        || m.contains("authentication")
        || m.contains("grandslam")
        || m.contains("-29004")
    {
        (StatusCode::UNAUTHORIZED, "session_expired")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
}

fn portal_error(context: &str, err: impl std::fmt::Display) -> Response {
    let message = format!("{context}: {err}");
    warn!("API portal error: {message}");
    let (status, code) = map_portal_error(&message);
    api_error(status, code, message)
}

// ---------------------------------------------------------------------------
// Account / session helpers (same pattern as the Leptos server functions)
// ---------------------------------------------------------------------------

pub(crate) async fn first_account(state: &AppState) -> Result<Option<(AccountRow, Vec<u8>)>, Response> {
    let rows = db::list_accounts(&state.db)
        .await
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let encrypted_spd: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT session_blob FROM apple_accounts WHERE id = ?")
            .bind(&row.id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
            })?;
    match encrypted_spd {
        Some(spd) => Ok(Some((row, spd))),
        None => Ok(None),
    }
}

pub(crate) async fn dev_session(
    state: &AppState,
    row: &AccountRow,
    encrypted_spd: &[u8],
) -> Result<DeveloperSession, Response> {
    let anisette_url = state.anisette_url.read().await.clone();
    sideload::get_dev_session(
        &state.db,
        &row.apple_id,
        encrypted_spd,
        &state.crypto,
        &anisette_url,
    )
    .await
    .map_err(|e| portal_error("developer session", e))
}

fn pick_team(teams: Vec<DeveloperTeam>, preferred_id: Option<&str>) -> Option<DeveloperTeam> {
    if let Some(id) = preferred_id {
        if let Some(team) = teams.iter().find(|t| t.team_id == id) {
            return Some(team.clone());
        }
    }
    teams.into_iter().next()
}

pub(crate) async fn fetch_team(
    session: &mut DeveloperSession,
    row: &AccountRow,
) -> Result<DeveloperTeam, Response> {
    let teams = session
        .list_teams()
        .await
        .map_err(|e| portal_error("list teams", e))?;
    pick_team(teams, row.team_id.as_deref()).ok_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "account has no developer team",
        )
    })
}

// ---------------------------------------------------------------------------
// GET /status
// ---------------------------------------------------------------------------

async fn status(State(state): State<AppState>) -> Response {
    let account = match first_account(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some((row, encrypted_spd)) = account else {
        return Json(json!({ "loggedIn": false, "account": null, "team": null }))
            .into_response();
    };

    // Enrich with live portal data (team name/type, session validity) but
    // never let a slow/broken portal make /status itself fail: the stored
    // account is the source of truth for loggedIn.
    let mut team_id = row.team_id.clone();
    let mut team_name = row.team_name.clone();
    let mut team_type: Option<&'static str> = None;
    let mut session_valid: Option<bool> = None;

    let enrich = async {
        let mut session = dev_session(&state, &row, &encrypted_spd).await.ok()?;
        let teams = session.list_teams().await.ok()?;
        let team = pick_team(teams, row.team_id.as_deref())?;
        // Free vs paid: portal type string first, App ID quota as fallback
        // (free teams are capped at 10 App IDs).
        let ty = match team.r#type.as_deref() {
            Some(t) if t.to_lowercase().contains("free") => Some("free"),
            _ => match session.list_app_ids(&team, DeveloperDeviceType::Ios).await {
                Ok(resp) => match resp.max_quantity {
                    Some(q) if q <= 10 => Some("free"),
                    Some(_) => Some("paid"),
                    None => None,
                },
                Err(_) => None,
            },
        };
        Some((team, ty))
    };
    match tokio::time::timeout(std::time::Duration::from_secs(30), enrich).await {
        Ok(Some((team, ty))) => {
            session_valid = Some(true);
            team_id = Some(team.team_id);
            if team.name.is_some() {
                team_name = team.name;
            }
            team_type = ty;
        }
        _ => {
            session_valid = Some(false);
        }
    }

    let team = match (team_id, team_name) {
        (Some(id), name) => json!({
            "identifier": id,
            "name": name.unwrap_or_default(),
            "type": team_type,
        }),
        _ => Value::Null,
    };

    Json(json!({
        "loggedIn": true,
        "account": { "appleID": row.apple_id, "identifier": row.id },
        "team": team,
        "sessionValid": session_valid,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// POST /refresh-profiles
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    device_type: String,
    items: Vec<RefreshItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshItem {
    bundle_identifier: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    app_groups: Vec<String>,
    #[serde(default)]
    entitlement_keys: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    is_extension: bool,
}

async fn refresh_profiles(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    let req: RefreshRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid JSON body: {e}")),
    };
    // Only iphone / ipad (case-insensitive: the client currently sends
    // String(describing: ALTDeviceType), e.g. "iPhone").
    match req.device_type.to_lowercase().as_str() {
        "iphone" | "ipad" => {}
        other => {
            return bad_request(format!(
                "deviceType must be \"iphone\" or \"ipad\", got {other:?}"
            ))
        }
    }
    if req.items.is_empty() {
        return bad_request("items must not be empty");
    }

    let account = match first_account(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some((row, encrypted_spd)) = account else {
        return not_logged_in();
    };

    let mut session = match dev_session(&state, &row, &encrypted_spd).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let team = match fetch_team(&mut session, &row).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let existing = match session.list_app_ids(&team, DeveloperDeviceType::Ios).await {
        Ok(resp) => resp.app_ids,
        Err(e) => return portal_error("list app ids", e),
    };

    let mut profiles = Vec::with_capacity(req.items.len());
    for item in &req.items {
        let mut app_id = match existing
            .iter()
            .find(|a| a.identifier == item.bundle_identifier)
        {
            Some(found) => found.clone(),
            None => {
                let name = if item.name.is_empty() {
                    item.bundle_identifier.as_str()
                } else {
                    item.name.as_str()
                };
                match session
                    .add_app_id(&team, name, &item.bundle_identifier, DeveloperDeviceType::Ios)
                    .await
                {
                    Ok(created) => created,
                    Err(e) => {
                        return portal_error(
                            &format!("add app id {}", item.bundle_identifier),
                            e,
                        )
                    }
                }
            }
        };

        let wants_groups = !item.app_groups.is_empty()
            || item
                .entitlement_keys
                .iter()
                .any(|k| k == "com.apple.security.application-groups");
        if wants_groups {
            if let Err(e) = app_id.ensure_group_feature(&mut session, &team).await {
                return portal_error("enable app group feature", e);
            }
            for group_id in &item.app_groups {
                let group_name = if item.name.is_empty() {
                    item.bundle_identifier.as_str()
                } else {
                    item.name.as_str()
                };
                let group = match session
                    .ensure_app_group(&team, group_name, group_id, DeveloperDeviceType::Ios)
                    .await
                {
                    Ok(g) => g,
                    Err(e) => return portal_error(&format!("ensure app group {group_id}"), e),
                };
                if let Err(e) = session
                    .assign_app_group(&team, &group, &app_id, DeveloperDeviceType::Ios)
                    .await
                {
                    return portal_error(&format!("assign app group {group_id}"), e);
                }
            }
        }

        let profile = match session
            .download_team_provisioning_profile(&team, &app_id, DeveloperDeviceType::Ios)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                return portal_error(
                    &format!("download profile for {}", item.bundle_identifier),
                    e,
                )
            }
        };
        info!(
            "API refresh-profiles: {} -> profile {} ({} bytes)",
            item.bundle_identifier,
            profile.uuid,
            profile.encoded_profile.as_ref().len()
        );
        profiles.push(json!({
            "bundleIdentifier": item.bundle_identifier,
            "profileDataBase64": BASE64_STANDARD.encode(profile.encoded_profile.as_ref()),
        }));
    }

    Json(json!({ "profiles": profiles })).into_response()
}

// ---------------------------------------------------------------------------
// POST /sign, GET /sign/{jobId}, GET /sign/{jobId}/download
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SignJob {
    status: &'static str, // queued | running | done | failed
    error: Option<Value>,
    bundle_id: Option<String>,
    created_at: i64,
    dir: PathBuf,
}

fn sign_jobs() -> &'static Arc<Mutex<HashMap<String, SignJob>>> {
    static JOBS: OnceLock<Arc<Mutex<HashMap<String, SignJob>>>> = OnceLock::new();
    JOBS.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

fn cleanup_expired_jobs() {
    let now = chrono::Utc::now().timestamp();
    let mut expired_dirs = Vec::new();
    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|_, job| {
            let keep = now - job.created_at < SIGN_JOB_RETENTION_SECS;
            if !keep {
                expired_dirs.push(job.dir.clone());
            }
            keep
        });
    }
    for dir in expired_dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn set_job(job_id: &str, update: impl FnOnce(&mut SignJob)) {
    let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(job) = jobs.get_mut(job_id) {
        update(job);
    }
}

async fn sign(State(state): State<AppState>, mut multipart: Multipart) -> Response {
    cleanup_expired_jobs();

    // Fail fast when there is no account to sign with.
    match first_account(&state).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_logged_in(),
        Err(resp) => return resp,
    }

    let job_id = uuid::Uuid::new_v4().to_string();
    let dir = PathBuf::from(&state.config.storage.ipa_dir)
        .join("sign-jobs")
        .join(&job_id);
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("create job dir: {e}"),
        );
    }

    let mut ipa_path: Option<PathBuf> = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return bad_request(format!("multipart error: {e}"));
            }
        };
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            // The unsigned IPA. Streamed to disk; IPAs can be hundreds of MB.
            "ipa" | "file" | "app" => {
                let path = dir.join("input.ipa");
                let mut field = field;
                let mut file = match tokio::fs::File::create(&path).await {
                    Ok(f) => f,
                    Err(e) => {
                        return api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            format!("create input file: {e}"),
                        )
                    }
                };
                use tokio::io::AsyncWriteExt;
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if let Err(e) = file.write_all(&chunk).await {
                                return api_error(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "internal",
                                    format!("write input file: {e}"),
                                );
                            }
                        }
                        Ok(None) => break,
                        Err(e) => return bad_request(format!("upload read error: {e}")),
                    }
                }
                ipa_path = Some(path);
            }
            // Profiles the client fetched via /refresh-profiles. Recorded for
            // reference; signing regenerates profiles server-side so the
            // embedded profile always matches the signing certificate.
            "profiles" | "profile" => match field.bytes().await {
                Ok(bytes) => {
                    if serde_json::from_slice::<Value>(&bytes).is_err() {
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return bad_request("profiles field is not valid JSON");
                    }
                    let _ = tokio::fs::write(dir.join("profiles.json"), &bytes).await;
                }
                Err(e) => return bad_request(format!("profiles read error: {e}")),
            },
            _ => {
                // Ignore unknown fields (drain them).
                let _ = field.bytes().await;
            }
        }
    }

    let Some(ipa_path) = ipa_path else {
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return bad_request("multipart field \"ipa\" (the unsigned IPA) is required");
    };
    match tokio::fs::metadata(&ipa_path).await {
        Ok(m) if m.len() > 0 => {}
        _ => {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return bad_request("uploaded IPA is empty");
        }
    }

    {
        let mut jobs = sign_jobs().lock().unwrap_or_else(|p| p.into_inner());
        jobs.insert(
            job_id.clone(),
            SignJob {
                status: "queued",
                error: None,
                bundle_id: None,
                created_at: chrono::Utc::now().timestamp(),
                dir: dir.clone(),
            },
        );
    }
    info!("API sign job {job_id} queued");
    tokio::spawn(run_sign_job(state, job_id.clone(), ipa_path, dir));

    (
        StatusCode::ACCEPTED,
        Json(json!({ "jobId": job_id, "status": "queued" })),
    )
        .into_response()
}

async fn run_sign_job(state: AppState, job_id: String, ipa_path: PathBuf, dir: PathBuf) {
    set_job(&job_id, |j| j.status = "running");
    match sign_ipa(&state, &ipa_path, &dir).await {
        Ok(bundle_id) => {
            info!("API sign job {job_id} done: {bundle_id}");
            set_job(&job_id, |j| {
                j.status = "done";
                j.bundle_id = Some(bundle_id);
            });
        }
        Err(message) => {
            warn!("API sign job {job_id} failed: {message}");
            let (_, code) = map_portal_error(&message);
            set_job(&job_id, |j| {
                j.status = "failed";
                j.error = Some(json!({ "code": code, "message": message }));
            });
        }
    }
}

/// Sign an uploaded IPA with the stored account and write `signed.ipa`
/// into the job directory. Returns the signed bundle identifier.
pub(crate) async fn sign_ipa(state: &AppState, ipa_path: &PathBuf, dir: &PathBuf) -> Result<String, String> {
    let (row, encrypted_spd) = first_account(state)
        .await
        .map_err(|_| "failed to load account".to_string())?
        .ok_or_else(|| "not_logged_in: no Apple ID account stored".to_string())?;

    let anisette_url = state.anisette_url.read().await.clone();
    let dev_session = sideload::get_dev_session(
        &state.db,
        &row.apple_id,
        &encrypted_spd,
        &state.crypto,
        &anisette_url,
    )
    .await
    .map_err(|e| format!("developer session: {e}"))?;

    let db_storage = DbStorage::load(
        state.db.clone(),
        &sideload::account_storage_prefix(&row.apple_id),
    )
    .await
    .map_err(|e| format!("storage load: {e}"))?;

    let mut sideloader: Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox> =
        SideloaderBuilder::new(dev_session, row.apple_id.clone())
            .team_selection(TeamSelection::First)
            .max_certs_behavior(MaxCertsBehavior::Revoke)
            .storage(Box::new(db_storage))
            .machine_name("jas".to_string())
            .build();

    // NOTE: no device registration here (the request carries no UDID);
    // the profile covers devices already registered on the team.
    let (signed_app_path, _special) = sideloader
        .sign_app(
            ipa_path.clone(),
            None,
            None::<fn(f32) -> std::future::Ready<()>>,
            None,
            None,
        )
        .await
        .map_err(|e| format!("sign_app: {e}"))?;

    let ipa_bytes = tokio::task::spawn_blocking(move || sideload::create_ipa(&signed_app_path))
        .await
        .map_err(|e| format!("zip task panicked: {e}"))?
        .map_err(|e| format!("create signed IPA: {e}"))?;

    let bundle_id = sideload::read_ipa_info(&ipa_bytes)
        .map(|info| info.bundle_id)
        .unwrap_or_default();

    tokio::fs::write(dir.join("signed.ipa"), &ipa_bytes)
        .await
        .map_err(|e| format!("write signed IPA: {e}"))?;

    Ok(bundle_id)
}

fn get_job(job_id: &str) -> Option<SignJob> {
    cleanup_expired_jobs();
    sign_jobs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(job_id)
        .cloned()
}

async fn sign_status(Path(job_id): Path<String>) -> Response {
    match get_job(&job_id) {
        Some(job) => Json(json!({
            "jobId": job_id,
            "status": job.status,
            "error": job.error,
            "bundleId": job.bundle_id,
            "createdAt": job.created_at,
        }))
        .into_response(),
        None => api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            "sign job not found (unknown id, expired after 24h, or server restarted)",
        ),
    }
}

async fn sign_download(Path(job_id): Path<String>) -> Response {
    let Some(job) = get_job(&job_id) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "job_not_found",
            "sign job not found (unknown id, expired after 24h, or server restarted)",
        );
    };
    if job.status != "done" {
        return api_error(
            StatusCode::CONFLICT,
            "job_not_ready",
            format!("sign job is {}", job.status),
        );
    }
    match tokio::fs::read(job.dir.join("signed.ipa")).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"signed.ipa\"".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("read signed IPA: {e}"),
        ),
    }
}
