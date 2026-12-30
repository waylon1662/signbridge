#[cfg(feature = "ssr")]
// Worker floor above the 2C deployment's core count: the
// sync DbStorage trait (isideload calls it inside sign_app)
// can block its worker for up to its 10s total budget, and
// portal signing is serialized — with only core-count
// workers that stall would starve HTTP handling. Extra
// workers are idle threads, not CPU.
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    use axum::Router;
    use leptos::prelude::*;
    use leptos_axum::{generate_route_list, LeptosRoutes};
    use tokio::sync::mpsc;
    use tracing::info;

    use jas::{
        app::App,
        server::{
            config::Config,
            db::create_pool,
            mdns::run_mdns,
            scheduler::{run_scheduler, run_workers},
            state::AppState,
        },
    };

    // Both ring and aws-lc-rs end up enabled in the dependency tree, so rustls
    // can't pick a default and reqwest panics on first use without this.
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    // Load config. Parse/validation failure is fatal: never run on
    // silently-defaulted config or a zero secret key.
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("SignBridge 配置错误：{e}");
            std::process::exit(2);
        }
    };
    let key = match config.secret_key_bytes() {
        Ok(key) => key,
        Err(e) => {
            eprintln!("SignBridge 密钥错误：{e}");
            std::process::exit(2);
        }
    };

    // Single-instance lock (SB-SRV-02): taken at the earliest
    // point where the data directory is known — after config and
    // secret validation (pure reads), before logging setup, admin
    // password generation, pending-import application, database
    // open/migration/recovery, or any cleanup. A second process
    // sharing the data directory exits here having done no
    // destructive startup work. The handle is held until main
    // returns (after the shutdown drain); the OS releases the
    // lock on exit/crash, so no stale lock survives.
    let _instance_lock =
        match jas::server::config::acquire_instance_lock(&config) {
            Ok(lock) => lock,
            Err(e) => {
                eprintln!("SignBridge 启动拒绝：{e}");
                std::process::exit(3);
            }
        };

    // Init logging.
    let log_level = config.server.log_level.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&log_level)),
        )
        .init();

    info!("JAS starting");

    // Illegal CIDR/allowed-host env entries are a clear config
    // error at startup (exit 2, like a bad config file), not a
    // panic and not silently dropped (a typo must not quietly
    // widen/narrow trust). Empty entries are tolerated.
    if let Err(e) = jas::server::auth::validate_env_cidrs() {
        eprintln!("SignBridge 配置错误：{e}");
        std::process::exit(2);
    }

    // Built-in portal admin password: first start generates a long
    // random one, stores only its hash in the data volume, and
    // prints it to the log exactly once.
    jas::server::admin::init(&config, key);

    // Apply a staged backup import before opening the database
    // (backs up current data first; see backup_export).
    jas::server::backup_export::cleanup_stale_snapshots(&config);
    jas::server::backup_export::apply_pending_import(&config).await;

    // Create DB pool and run migrations.
    let pool = create_pool(&config).await.expect("Database init failed");
    info!("Database ready at {}", config.storage.database_path);

    let stored_anisette: Option<String> = sqlx::query_scalar!(
        "SELECT value FROM sideload_storage WHERE key = '_server/anisette_url'"
    )
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();
    let anisette_url = match stored_anisette {
        Some(url) => match jas::server::auth::validate_anisette_url_resolved(&url).await {
            Ok(valid) => valid,
            Err(e) => {
                tracing::warn!("Stored anisette URL rejected ({e}); using default");
                "https://ani.stikstore.app".to_string()
            }
        },
        None => "https://ani.stikstore.app".to_string(),
    };
    info!("Anisette server: {anisette_url}");

    // Job queue channel.
    let (job_tx, job_rx) = mpsc::channel::<jas::server::state::JobRequest>(64);

    let app_state = AppState::new(pool, config.clone(), key, job_tx, anisette_url);
    jas::server::admin::set_gate_state(app_state.clone());
    jas::server::onboard::recover_signing_sessions_on_startup(&app_state).await;
    // Reload persisted sign jobs and resume queued/running ones;
    // must run before orphan cleanup so restored dirs are known.
    jas::server::api::init_sign_jobs(&app_state).await;
    // Restart leftovers: orphan sign/session dirs + cache cap.
    jas::server::api::cleanup_orphan_dirs(&app_state);

    // Spawn the refresh scheduler.
    let scheduler_handle = {
        let state = app_state.clone();
        tokio::spawn(run_scheduler(state))
    };

    // Spawn the job worker pool.
    let workers_handle = {
        let state = app_state.clone();
        tokio::spawn(run_workers(state, job_rx))
    };

    // Spawn the mDNS browser. It self-exits if discovery.mdns_enabled = false.
    let mdns_handle = {
        let state = app_state.clone();
        tokio::spawn(run_mdns(state))
    };

    // Build Leptos + Axum router.
    let conf = get_configuration(None).unwrap();
    // bind was validated at config load.
    let addr: std::net::SocketAddr = config
        .server
        .bind
        .parse()
        .unwrap_or(conf.leptos_options.site_addr);
    let leptos_options = conf.leptos_options;
    let routes = generate_route_list(App);

    {
        let state = app_state.clone();
        let leptos_options = leptos_options.clone();
        // SideBridge REST API (/status, /refresh-profiles, /sign) shares the
        // listener with the portal; clients reach it via Tailscale Serve.
        let api_router = jas::server::api::router(app_state.clone())
            .merge(jas::server::onboard::router(app_state.clone()))
            .merge(jas::server::helper::router(app_state.clone()))
            .merge(jas::server::helper_admin::router(app_state.clone()))
            .merge(jas::server::admin::router())
            .merge(jas::server::backup_export::router(app_state.clone()));
        let leptos_router = Router::new()
            .leptos_routes_with_context(
                &leptos_options,
                routes,
                move || {
                    provide_context(state.clone());
                },
                {
                    let leptos_options = leptos_options.clone();
                    move || jas::app::shell(leptos_options.clone())
                },
            )
            .fallback(leptos_axum::file_and_error_handler(jas::app::shell))
            // SB-SRV-14: hard cap while reading (chunked bodies
            // have no Content-Length for the gate to check);
            // sized for install_ipa base64, gate enforces the
            // tighter per-function caps.
            .layer(axum::extract::DefaultBodyLimit::max(720 * 1024 * 1024))
            .with_state(leptos_options);
        let app = api_router
            .merge(leptos_router)
            .layer(axum::middleware::from_fn(jas::server::admin::gate));

        info!("Listening on http://{addr}");
        let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
        // ConnectInfo peer address drives channel classification
        // (management vs public); Host headers are never trusted.
        // Graceful shutdown on SIGTERM/SIGINT: stop accepting and
        // let in-flight requests finish instead of being killed
        // mid-sign / mid-upload by the container runtime. The
        // drain is bounded (30s): axum's graceful shutdown waits
        // for every connection, so one stuck/idle connection
        // would otherwise hang shutdown until SIGKILL and the
        // job drain below would never run. compose.yaml sets
        // stop_grace_period 60s to cover 30s HTTP + 25s jobs.
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let serve = async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                #[cfg(unix)]
                {
                    let mut term = tokio::signal::unix::signal(
                        tokio::signal::unix::SignalKind::terminate(),
                    )
                    .expect("SIGTERM handler");
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = term.recv() => {}
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = tokio::signal::ctrl_c().await;
                }
                info!("Shutdown signal received, draining connections");
                let _ = shutdown_tx.send(true);
            })
            .await
        };
        tokio::pin!(serve);
        tokio::select! {
            result = &mut serve => result.unwrap(),
            _ = async {
                let _ = shutdown_rx.wait_for(|signalled| *signalled).await;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            } => {
                tracing::warn!(
                    "Shutdown: connections still open after 30s grace, forcing exit"
                );
            }
        }
    }

    // HTTP drained; now stop the background tasks instead of
    // exiting under them. Scheduler/mDNS stop immediately (no
    // new work); jobs already executing get a bounded grace
    // period to finish signing/installing rather than being
    // killed mid-operation. Anything still running after that
    // is left for orphan recovery on next start, as before.
    // The drain covers BOTH scheduler jobs and detached API
    // sign jobs (run_sign_job): HTTP draining does not wait for
    // the latter, so counting only scheduler jobs exited under
    // in-flight signs.
    scheduler_handle.abort();
    mdns_handle.abort();
    // Stop taking queued jobs; already-spawned job tasks are
    // detached and keep running through the drain below.
    workers_handle.abort();
    let active_work = || {
        jas::server::scheduler::active_jobs()
            + jas::server::api::active_sign_jobs()
            + jas::server::api::active_refresh_jobs()
            + jas::server::onboard::active_wizard_signs()
            // REV-15: sign-job persist/delete retries are work too;
            // exiting under a delete retry left the row behind
            // (the tombstone covers restart, the drain gives the
            // retry its bounded chance first).
            + jas::server::api::active_sign_job_retries()
    };
    let drain_deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(25);
    while active_work() > 0 && tokio::time::Instant::now() < drain_deadline {
        info!(
            "Shutdown: waiting for {} running job(s) to finish",
            active_work()
        );
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    if active_work() > 0 {
        tracing::warn!(
            "Shutdown: {} job(s) still running after grace period, exiting",
            active_work()
        );
    }
}

#[cfg(not(feature = "ssr"))]
pub fn main() {}
