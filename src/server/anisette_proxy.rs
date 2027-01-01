//! Redirect-SSRF guard for the remote anisette server.
//!
//! isideload's `RemoteV3AnisetteProvider` (pinned rev 29395333)
//! builds its reqwest client without a redirect policy, so the
//! default applies: up to 10 redirects are followed, including a
//! 307/308 resending the `/v3/get_headers` body (which carries the
//! anisette `adi_pb`) to whatever `Location` names — a compromised
//! or malicious anisette server could bounce this server into
//! cloud-metadata or LAN services despite the URL validation in
//! `auth::validate_anisette_url_resolved`.
//!
//! The provider API offers no way to inject a client, and
//! `AnisetteData` has private fields with no constructor, so a
//! home-grown `AnisetteProvider` cannot return data; vendoring the
//! whole crate for a one-line policy change was rejected. Instead
//! the provider is pointed at a loopback-only reverse proxy owned
//! by this module, which forwards exactly the three anisette v3
//! endpoints to the validated upstream with redirects disabled:
//! a 3xx from upstream becomes a 502 here and its `Location` is
//! never contacted. DNS answers are re-validated at connect time
//! (HTTP via a custom reqwest resolver, WebSocket by dialing a
//! validated address directly), closing the check-then-connect
//! rebinding window as well.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{
        ws::{Message as AxumMessage, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;

use crate::server::auth;

/// Bodies are small JSON (identifier + adi_pb); cap both ways.
const MAX_BODY_BYTES: usize = 1024 * 1024;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const WS_TOTAL_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone)]
struct Upstream {
    /// Validated base URL without trailing slash, e.g.
    /// `https://ani.example.com` or with a path prefix.
    base: String,
    scheme: String,
    host: String,
    port: u16,
    path_prefix: String,
    /// Operator explicitly configured a loopback upstream
    /// (`http://127.0.0.1:…` / `localhost`): loopback answers are
    /// the point there, everything else still applies.
    allow_loopback: bool,
    client: reqwest::Client,
    /// P2-5 per-listener secret path segment: loopback alone is
    /// not authorization (any local process/user could drive the
    /// proxy to the upstream with adi_pb-shaped bodies).
    token: String,
    /// SRV-N7: live request count shared with the registry
    /// entry; eviction never shuts down a listener with a
    /// request in flight.
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
}

/// RAII in-flight marker for one proxied request (SRV-N7).
struct InFlightGuard(Arc<std::sync::atomic::AtomicUsize>);
impl InFlightGuard {
    fn new(counter: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(counter.clone())
    }
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Parse a validated anisette base URL into proxy parts. The URL
/// has already passed `validate_anisette_url_resolved`; this only
/// splits it and rejects shapes the provider could never use
/// (a query string would end up mid-path once `/v3/…` is appended).
fn parse_upstream(base: &str) -> Result<(String, String, u16, String, bool), String> {
    let (scheme, rest) = base
        .split_once("://")
        .ok_or_else(|| "Anisette 地址格式不对".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    if authority.contains('?') || path.contains('?') {
        return Err("Anisette 地址不能带查询参数".into());
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (inside, tail) = r
            .split_once(']')
            .ok_or_else(|| "Anisette 地址不合法".to_string())?;
        (
            inside.to_ascii_lowercase(),
            tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()),
        )
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_ascii_lowercase(), p.parse::<u16>().ok())
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    let allow_loopback = host == "localhost"
        || host
            .parse::<IpAddr>()
            .map(|ip| auth::normalize_ip(ip).is_loopback())
            .unwrap_or(false);
    Ok((
        scheme,
        host,
        port,
        path.trim_end_matches('/').to_string(),
        allow_loopback,
    ))
}

/// Resolve `host` and validate every answer before it is dialed.
/// Literal IPs were operator-typed and already validated (private
/// LAN anisette is allowed; metadata/blocked never is). Hostnames
/// must answer with public addresses only, except an explicitly
/// configured loopback upstream.
async fn resolve_validated(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = auth::normalize_ip(ip);
        if auth::anisette_resolved_ip_forbidden(ip) && !ip.is_loopback() {
            // Private literal IPs are operator intent (LAN
            // anisette); metadata/link-local/multicast are not.
            // anisette_resolved_ip_forbidden also flags private,
            // so re-check the hard-blocked set precisely:
            if !ip_is_hard_blocked(ip) {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            return Err(format!("Anisette 地址 {ip} 被拒绝"));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "Anisette 地址域名解析超时".to_string())?
    .map_err(|e| format!("Anisette 地址域名解析失败：{e}"))?
    .collect();
    if addrs.is_empty() {
        return Err("Anisette 地址域名无解析结果".into());
    }
    // P2-4: an explicitly loopback upstream (localhost) must
    // answer loopback only — mixed answers are refused whole.
    if allow_loopback && host == "localhost" {
        if !addrs.iter().all(|a| auth::normalize_ip(a.ip()).is_loopback()) {
            return Err("Anisette localhost 解析结果不全是回环地址，拒绝使用".into());
        }
        return Ok(addrs);
    }
    for addr in &addrs {
        let ip = auth::normalize_ip(addr.ip());
        if allow_loopback && ip.is_loopback() {
            continue;
        }
        if auth::anisette_resolved_ip_forbidden(ip) {
            return Err(format!(
                "Anisette 地址域名解析到内网/元数据地址（{ip}），拒绝使用"
            ));
        }
    }
    Ok(addrs)
}

/// Metadata / link-local / multicast / unspecified: never a
/// legitimate anisette address, literal or resolved.
fn ip_is_hard_blocked(ip: IpAddr) -> bool {
    match auth::normalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets() == [169, 254, 169, 254]
                || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254]
        }
    }
}

/// reqwest DNS resolver that validates answers at connect time:
/// the address checked is the address dialed, so a rebinding
/// answer between URL validation and connect is refused.
struct ValidatingResolver {
    allow_loopback: bool,
    port: u16,
}

impl reqwest::dns::Resolve for ValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback;
        let port = self.port;
        Box::pin(async move {
            let addrs = resolve_validated(&host, port, allow_loopback)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                    e.into()
                })?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn build_client(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<reqwest::Client, String> {
    // reqwest is rustls-no-provider: main installs ring at
    // startup; install here too (no-op if already set) so the
    // proxy never panics when used standalone.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut builder = reqwest::ClientBuilder::new()
        // The whole point: never follow a redirect from the
        // anisette server, to anywhere.
        .redirect(reqwest::redirect::Policy::none())
        // Environment proxies must not reroute (or observe) this
        // traffic either.
        .no_proxy()
        .timeout(UPSTREAM_TIMEOUT)
        .connect_timeout(Duration::from_secs(10));
    // Literal-IP upstreams need no resolver (and reqwest would not
    // call it); hostnames get connect-time validation.
    if host.parse::<IpAddr>().is_err() {
        builder = builder.dns_resolver(Arc::new(ValidatingResolver {
            allow_loopback,
            port,
        }));
    }
    builder
        .build()
        .map_err(|e| format!("Anisette 代理客户端构建失败：{e}"))
}

struct ProxyEntry {
    port: u16,
    token: String,
    /// Last-used sequence (SRV-N7): bumped on every provider
    /// lookup and every proxied request, so eviction is LRU,
    /// not insertion-order.
    seq: u64,
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}
/// P2-5 registry cap: distinct upstreams are operator-configured
/// and tiny; beyond the cap idle listeners are shut down
/// instead of accumulating for the process life. SRV-N7: a
/// listener with a request in flight is never evicted — if all
/// are busy the registry temporarily exceeds the cap (bounded
/// by live providers) and the next insert prunes idle extras.
const MAX_PROXIES: usize = 4;
fn registry() -> &'static Mutex<HashMap<String, ProxyEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, ProxyEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn next_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// Mark `base` as just used (provider lookup or proxied
/// request) so LRU eviction spares it.
fn touch(base: &str) {
    if let Some(entry) = registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_mut(base)
    {
        entry.seq = next_seq();
    }
}

/// Shut down least-recently-used IDLE listeners until at most
/// `limit` remain. Busy listeners are skipped; if every entry
/// is busy, nothing is evicted.
fn prune_idle(map: &mut HashMap<String, ProxyEntry>, limit: usize) {
    while map.len() > limit {
        let victim = map
            .iter()
            .filter(|(_, e)| {
                e.in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0
            })
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        let Some(victim) = victim else { break };
        if let Some(mut entry) = map.remove(&victim) {
            if let Some(tx) = entry.shutdown.take() {
                let _ = tx.send(());
            }
        }
    }
}

/// Return the loopback base URL the anisette provider should use
/// for `upstream`, starting the per-upstream proxy on first use.
/// One listener per distinct validated upstream for the life of
/// the process (operator-configured, so the set is tiny); the
/// listener binds 127.0.0.1 only and serves just the three v3
/// endpoints.
pub async fn proxied_anisette_url(upstream: &str) -> Result<String, String> {
    let base = auth::validate_anisette_url_resolved(upstream).await?;
    {
        let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = map.get_mut(&base) {
            entry.seq = next_seq();
            return Ok(format!("http://127.0.0.1:{}/{}", entry.port, entry.token));
        }
    }
    let (scheme, host, port, path_prefix, allow_loopback) = parse_upstream(&base)?;
    let client = build_client(&host, port, allow_loopback)?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let state = Upstream {
        base: base.clone(),
        scheme,
        host,
        port,
        path_prefix,
        allow_loopback,
        client,
        token: token.clone(),
        in_flight: in_flight.clone(),
    };
    let app = Router::new()
        .route("/{token}/v3/client_info", get(client_info))
        .route("/{token}/v3/get_headers", post(get_headers))
        .route("/{token}/v3/provisioning_session", get(provisioning_session))
        .with_state(state);
    // Bind with std so the socket can move to the dedicated
    // serving thread below: a tokio listener is registered with
    // the caller's reactor and cannot be driven by another
    // runtime.
    let std_listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("Anisette 代理监听失败：{e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("Anisette 代理监听失败：{e}"))?;
    let local_port = std_listener
        .local_addr()
        .map_err(|e| format!("Anisette 代理监听失败：{e}"))?
        .port();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = map.get_mut(&base) {
            existing.seq = next_seq();
            return Ok(format!(
                "http://127.0.0.1:{}/{}",
                existing.port, existing.token
            ));
        }
        // Cap: shut down LRU idle listener(s) to make room;
        // busy ones survive even past the cap (SRV-N7).
        prune_idle(&mut map, MAX_PROXIES - 1);
        map.insert(
            base.clone(),
            ProxyEntry {
                port: local_port,
                token: token.clone(),
                seq: next_seq(),
                in_flight,
                shutdown: Some(shutdown_tx),
            },
        );
    }
    // The listener must outlive the caller's runtime: Apple
    // login runs on a dedicated thread with its own
    // current_thread runtime, and a listener spawned there died
    // with that runtime at thread end while the static registry
    // kept handing out its (now dead) loopback port — every
    // later login then failed at get_headers with "error
    // sending request for url (http://127.0.0.1:…)". Serve on a
    // dedicated thread with its own runtime instead, and drop
    // the registry entry when serving ends so a dead port is
    // never handed out again.
    let base_for_thread = base.clone();
    let spawn_result = std::thread::Builder::new()
        .name("anisette-proxy".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("anisette proxy runtime");
            let base_for_serve = base_for_thread.clone();
            rt.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(std_listener) {
                    Ok(listener) => listener,
                    Err(e) => {
                        tracing::error!("Anisette proxy listener adopt failed: {e}");
                        return;
                    }
                };
                let serve =
                    axum::serve(listener, app).with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    });
                if let Err(e) = serve.await {
                    tracing::error!(
                        "Anisette proxy for {} stopped: {e}",
                        auth::mask_tail(&base_for_serve)
                    );
                }
            });
            let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
            if map.get(&base_for_thread).map(|e| e.port) == Some(local_port) {
                map.remove(&base_for_thread);
            }
        });
    if let Err(e) = spawn_result {
        // Never leave a registry entry pointing at a port
        // nothing listens on.
        let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
        if map.get(&base).map(|entry| entry.port) == Some(local_port) {
            map.remove(&base);
        }
        return Err(format!("Anisette 代理线程启动失败：{e}"));
    }
    Ok(format!("http://127.0.0.1:{local_port}/{token}"))
}

fn token_ok(upstream: &Upstream, presented: &str) -> bool {
    // Constant-time-ish compare; lengths are fixed UUID-simple.
    presented.len() == upstream.token.len()
        && presented
            .bytes()
            .zip(upstream.token.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}
fn token_refused() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

fn redirect_refused(status: StatusCode) -> Response {
    tracing::warn!(
        "Anisette upstream answered {status} redirect; refusing to follow (SSRF guard)"
    );
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "result": "GetHeadersError",
            "message": "anisette server redirect refused",
        })),
    )
        .into_response()
}

async fn forward(
    upstream: &Upstream,
    method: reqwest::Method,
    path: &str,
    body: Option<Bytes>,
) -> Response {
    let url = format!("{}{path}", upstream.base);
    let mut request = upstream.client.request(method, &url);
    if let Some(body) = body {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let mut resp = match request.send().await {
        Ok(resp) => resp,
        Err(e) => {
            tracing::warn!("Anisette upstream request failed: {e}");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "result": "GetHeadersError",
                    "message": "anisette server unreachable",
                })),
            )
                .into_response();
        }
    };
    let status = resp.status();
    if status.is_redirection() {
        return redirect_refused(status);
    }
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let mut body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_BODY_BYTES {
                    tracing::warn!("Anisette upstream response too large; refusing");
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({
                            "result": "GetHeadersError",
                            "message": "anisette response too large",
                        })),
                    )
                        .into_response();
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                tracing::warn!("Anisette upstream body read failed: {e}");
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "result": "GetHeadersError",
                        "message": "anisette response incomplete",
                    })),
                )
                    .into_response();
            }
        }
    }
    (
        status,
        [(header::CONTENT_TYPE, content_type)],
        body,
    )
        .into_response()
}

async fn client_info(
    State(upstream): State<Upstream>,
    axum::extract::Path(token): axum::extract::Path<String>,
) -> Response {
    if !token_ok(&upstream, &token) {
        return token_refused();
    }
    let _in_flight = InFlightGuard::new(&upstream.in_flight);
    touch(&upstream.base);
    forward(&upstream, reqwest::Method::GET, "/v3/client_info", None).await
}

async fn get_headers(
    State(upstream): State<Upstream>,
    axum::extract::Path(token): axum::extract::Path<String>,
    body: Bytes,
) -> Response {
    if !token_ok(&upstream, &token) {
        return token_refused();
    }
    let _in_flight = InFlightGuard::new(&upstream.in_flight);
    touch(&upstream.base);
    if body.len() > MAX_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "result": "GetHeadersError",
                "message": "request too large",
            })),
        )
            .into_response();
    }
    forward(
        &upstream,
        reqwest::Method::POST,
        "/v3/get_headers",
        Some(body),
    )
    .await
}

async fn provisioning_session(
    State(upstream): State<Upstream>,
    axum::extract::Path(token): axum::extract::Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if !token_ok(&upstream, &token) {
        return token_refused();
    }
    touch(&upstream.base);
    let in_flight = InFlightGuard::new(&upstream.in_flight);
    ws.max_message_size(MAX_BODY_BYTES)
        .max_frame_size(MAX_BODY_BYTES)
        .on_upgrade(move |socket| async move {
            // Guard lives for the whole provisioning session.
            let _in_flight = in_flight;
            pump_provisioning(socket, upstream).await
        })
}

/// Connect the upstream provisioning WebSocket by dialing a
/// validated address directly. tungstenite's client handshake
/// does not follow redirects (a 3xx fails the handshake), and the
/// address dialed is the address validated.
async fn connect_upstream_ws(
    upstream: &Upstream,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    String,
> {
    let addrs = resolve_validated(&upstream.host, upstream.port, upstream.allow_loopback).await?;
    let mut last_err = String::new();
    let mut tcp = None;
    for addr in addrs {
        match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "connect timed out".to_string(),
        }
    }
    let tcp = tcp.ok_or_else(|| format!("Anisette provisioning connect failed: {last_err}"))?;
    let ws_scheme = if upstream.scheme == "https" { "wss" } else { "ws" };
    // Omit the default port so the Host header matches what the
    // provider would have sent directly (virtual-host routing).
    let default_port = if upstream.scheme == "https" { 443 } else { 80 };
    let authority = if upstream.port == default_port {
        if upstream.host.contains(':') {
            format!("[{}]", upstream.host)
        } else {
            upstream.host.clone()
        }
    } else if upstream.host.contains(':') {
        format!("[{}]:{}", upstream.host, upstream.port)
    } else {
        format!("{}:{}", upstream.host, upstream.port)
    };
    let uri = format!(
        "{ws_scheme}://{authority}{}/v3/provisioning_session",
        upstream.path_prefix
    );
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_BODY_BYTES))
        .max_frame_size(Some(MAX_BODY_BYTES));
    let connector = if upstream.scheme == "https" {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(tokio_tungstenite::Connector::Rustls(Arc::new(tls)))
    } else {
        None
    };
    let (stream, _response) = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::client_async_tls_with_config(uri, tcp, Some(config), connector),
    )
    .await
    .map_err(|_| "Anisette provisioning handshake timed out".to_string())?
    .map_err(|e| format!("Anisette provisioning handshake failed: {e}"))?;
    Ok(stream)
}

async fn pump_provisioning(mut socket: WebSocket, upstream: Upstream) {
    let upstream_ws = match connect_upstream_ws(&upstream).await {
        Ok(ws) => ws,
        Err(e) => {
            tracing::warn!("{e}");
            let _ = socket.close().await;
            return;
        }
    };
    let (mut up_tx, mut up_rx) = upstream_ws.split();
    let deadline = tokio::time::Instant::now() + WS_TOTAL_TIMEOUT;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                tracing::warn!("Anisette provisioning session exceeded total timeout; closing");
                break;
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(AxumMessage::Text(text))) => {
                        if up_tx.send(tokio_tungstenite::tungstenite::Message::Text(text.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumMessage::Binary(bytes))) => {
                        if up_tx.send(tokio_tungstenite::tungstenite::Message::Binary(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumMessage::Ping(bytes))) => {
                        if up_tx.send(tokio_tungstenite::tungstenite::Message::Ping(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumMessage::Pong(bytes))) => {
                        if up_tx.send(tokio_tungstenite::tungstenite::Message::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumMessage::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            outgoing = up_rx.next() => {
                match outgoing {
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text))) => {
                        if socket.send(AxumMessage::Text(text.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(bytes))) => {
                        if socket.send(AxumMessage::Binary(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Ping(bytes))) => {
                        if socket.send(AxumMessage::Ping(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Pong(bytes))) => {
                        if socket.send(AxumMessage::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
                    | Some(Ok(tokio_tungstenite::tungstenite::Message::Frame(_)))
                    | None
                    | Some(Err(_)) => break,
                }
            }
        }
    }
    let _ = socket.close().await;
    let _ = up_tx.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn parse_upstream_shapes() {
        let (scheme, host, port, prefix, loopback) =
            parse_upstream("https://ani.example.com").unwrap();
        assert_eq!(
            (scheme.as_str(), host.as_str(), port, prefix.as_str(), loopback),
            ("https", "ani.example.com", 443, "", false)
        );
        let (_, host, port, prefix, loopback) =
            parse_upstream("http://127.0.0.1:8080/ani").unwrap();
        assert_eq!(
            (host.as_str(), port, prefix.as_str(), loopback),
            ("127.0.0.1", 8080, "/ani", true)
        );
        let (_, host, port, _, _) = parse_upstream("https://[2001:db8::1]:8443").unwrap();
        assert_eq!((host.as_str(), port), ("2001:db8::1", 8443));
        assert!(parse_upstream("https://ani.example.com/?x=1").is_err());
    }

    #[test]
    fn prune_idle_evicts_lru_idle_never_busy() {
        // SRV-N7: oldest entry is busy (provider mid-login), so
        // the next-oldest idle one goes; when all are busy,
        // nothing is evicted even past the cap.
        let entry = |seq: u64, busy: bool| ProxyEntry {
            port: 0,
            token: String::new(),
            seq,
            in_flight: Arc::new(AtomicUsize::new(if busy { 1 } else { 0 })),
            shutdown: None,
        };
        let mut map: HashMap<String, ProxyEntry> = [
            ("a".to_string(), entry(1, true)),
            ("b".to_string(), entry(2, false)),
            ("c".to_string(), entry(3, false)),
            ("d".to_string(), entry(4, false)),
        ]
        .into_iter()
        .collect();
        prune_idle(&mut map, 3);
        assert!(map.contains_key("a"), "busy listener must survive");
        assert!(!map.contains_key("b"), "LRU idle listener evicted");
        assert_eq!(map.len(), 3);
        for e in map.values() {
            e.in_flight.store(1, Ordering::SeqCst);
        }
        prune_idle(&mut map, 1);
        assert_eq!(map.len(), 3, "all busy: cap exceeded, none evicted");
    }

    #[tokio::test]
    async fn resolve_validated_rejects_metadata_literal() {
        assert!(resolve_validated("169.254.169.254", 80, false)
            .await
            .is_err());
        assert!(resolve_validated("100.100.100.200", 80, false)
            .await
            .is_err());
        // Operator-typed private LAN / loopback literals pass.
        assert!(resolve_validated("192.168.1.10", 443, false).await.is_ok());
        assert!(resolve_validated("127.0.0.1", 8080, true).await.is_ok());
    }

    async fn spawn_mock(app: Router) -> u16 {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        port
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anisette_proxy_refuses_redirects_and_passes_through() {
        // "Internal" target the redirect tries to bounce us to.
        let evil_hits = Arc::new(AtomicUsize::new(0));
        let evil = {
            let hits = evil_hits.clone();
            Router::new().fallback(move || {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "metadata-secret"
                }
            })
        };
        let evil_port = spawn_mock(evil).await;

        // Malicious anisette: redirects client_info (302) and
        // get_headers (307, would resend adi_pb) at the internal
        // target; serves a normal response on a third path shape
        // via query-free distinct behaviour keyed by header.
        let upstream = Router::new()
            .route(
                "/v3/client_info",
                get(move || async move {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, format!("http://127.0.0.1:{evil_port}/latest/meta-data/"))],
                    )
                }),
            )
            .route(
                "/v3/get_headers",
                post(move || async move {
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [(header::LOCATION, format!("http://127.0.0.1:{evil_port}/steal"))],
                    )
                }),
            );
        let upstream_port = spawn_mock(upstream).await;
        let proxy = proxied_anisette_url(&format!("http://127.0.0.1:{upstream_port}"))
            .await
            .unwrap();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();

        let resp = client
            .get(format!("{proxy}/v3/client_info"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let resp = client
            .post(format!("{proxy}/v3/get_headers"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(r#"{"identifier":"x","adi_pb":"secret"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            evil_hits.load(Ordering::SeqCst),
            0,
            "redirect Location must never be contacted"
        );

        // Normal upstream responses pass through unchanged.
        let good = Router::new()
            .route(
                "/v3/client_info",
                get(|| async {
                    Json(json!({"client_info": "ci", "user_agent": "ua"}))
                }),
            )
            .route(
                "/v3/get_headers",
                post(|| async {
                    Json(json!({
                        "result": "Headers",
                        "X-Apple-I-MD-M": "m",
                        "X-Apple-I-MD": "otp",
                        "X-Apple-I-MD-RINFO": "17106176"
                    }))
                }),
            );
        let good_port = spawn_mock(good).await;
        let proxy = proxied_anisette_url(&format!("http://127.0.0.1:{good_port}"))
            .await
            .unwrap();
        let resp = client
            .get(format!("{proxy}/v3/client_info"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["client_info"], "ci");
        let resp = client
            .post(format!("{proxy}/v3/get_headers"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // P2-5: wrong/absent token segment is refused.
        let base = proxy.rsplit('/').next_back().map(|_| {
            proxy[..proxy.rfind('/').unwrap()].to_string()
        }).unwrap();
        let resp = client
            .get(format!("{base}/deadbeef/v3/client_info"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = client
            .get(format!("{base}/v3/client_info"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Unknown paths are not proxied at all.
        let resp = client
            .get(format!("{proxy}/admin"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anisette_proxy_websocket_echo_and_redirect_refused() {
        // Echo upstream.
        let echo = Router::new().route(
            "/v3/provisioning_session",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(msg)) = socket.recv().await {
                        if socket.send(msg).await.is_err() {
                            break;
                        }
                    }
                })
            }),
        );
        let echo_port = spawn_mock(echo).await;
        let proxy = proxied_anisette_url(&format!("http://127.0.0.1:{echo_port}"))
            .await
            .unwrap();
        let ws_url = format!("{}/v3/provisioning_session", proxy.replace("http://", "ws://"));
        let (mut stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        stream
            .send(tokio_tungstenite::tungstenite::Message::Text(
                "hello".into(),
            ))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply.to_text().unwrap(), "hello");
        let _ = stream.close(None).await;

        // Redirecting upstream: handshake must fail, target untouched.
        let evil_hits = Arc::new(AtomicUsize::new(0));
        let evil = {
            let hits = evil_hits.clone();
            Router::new().fallback(move || {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "nope"
                }
            })
        };
        let evil_port = spawn_mock(evil).await;
        let redirecting = Router::new().route(
            "/v3/provisioning_session",
            get(move || async move {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("http://127.0.0.1:{evil_port}/ws"))],
                )
            }),
        );
        let redir_port = spawn_mock(redirecting).await;
        let proxy = proxied_anisette_url(&format!("http://127.0.0.1:{redir_port}"))
            .await
            .unwrap();
        let ws_url = format!("{}/v3/provisioning_session", proxy.replace("http://", "ws://"));
        // The proxy accepts the upgrade, then closes when the
        // upstream handshake is refused: the client sees a close
        // (or handshake error), never a working session.
        match tokio_tungstenite::connect_async(&ws_url).await {
            Ok((mut stream, _)) => {
                let first = tokio::time::timeout(Duration::from_secs(5), stream.next())
                    .await
                    .unwrap();
                assert!(
                    matches!(
                        first,
                        None
                            | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
                            | Some(Err(_))
                    ),
                    "redirected provisioning must not yield a session: {first:?}"
                );
            }
            Err(_) => {}
        }
        assert_eq!(evil_hits.load(Ordering::SeqCst), 0);
    }

    /// Regression: the proxy listener used to be spawned on the
    /// caller's runtime. Apple login's dedicated thread runtime
    /// dropped at thread end, killing the listener while the
    /// registry kept returning its dead port.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anisette_proxy_survives_caller_runtime_drop() {
        let upstream = Router::new().route(
            "/v3/client_info",
            get(|| async { Json(json!({"ok": true})) }),
        );
        let upstream_port = spawn_mock(upstream).await;
        let upstream_url = format!("http://127.0.0.1:{upstream_port}");
        // Create the proxy from a throwaway runtime, like the
        // apple-login thread does, then drop that runtime.
        let proxy = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move { proxied_anisette_url(&upstream_url).await.unwrap() })
        })
        .join()
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("{proxy}/v3/client_info"))
            .send()
            .await
            .expect("proxy listener must survive caller runtime drop");
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
