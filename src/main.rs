//! Entry point for `scruple-electrum`.
//!
//! Owned by the `server` builder.

use std::sync::Arc;

use clap::Parser;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use scruple_electrum::config::Config;
use scruple_electrum::mempool::MempoolState;
use scruple_electrum::metrics::Metrics;
use scruple_electrum::ratelimit::RateLimiter;
use scruple_electrum::rpc_client::{NodeRpc, ScrupleRpcClient};
use scruple_electrum::server::{self, AppState};
use scruple_electrum::store::IndexStore;
use scruple_electrum::sync::{EventBus, SyncEngine};
use scruple_electrum::types::{network_name, SERVER_SOFTWARE};

/// Capacity of the internal chain/mempool event broadcast channel.
const EVENT_BUS_CAPACITY: usize = 1024;

#[tokio::main]
async fn main() {
    let config = Config::parse();
    if let Err(err) = config.validate() {
        eprintln!("invalid configuration: {err}");
        std::process::exit(2);
    }

    init_tracing(&config.log_level);

    info!(
        software = SERVER_SOFTWARE,
        network = network_name(config.network),
        listen = %config.listen,
        node_rpc = %config.effective_node_rpc(),
        data_dir = %config.data_dir.display(),
        "starting scruple-electrum"
    );

    let db_path = config.index_db_path();
    let store = match IndexStore::open(&db_path) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            error!(path = %db_path.display(), error = %err, "failed to open IndexStore");
            std::process::exit(1);
        }
    };

    let rpc_client = match ScrupleRpcClient::from_config(&config) {
        Ok(c) => Arc::new(c) as Arc<dyn NodeRpc>,
        Err(err) => {
            error!(error = %err, "failed to initialize Scruple RPC client");
            std::process::exit(1);
        }
    };

    let mempool = Arc::new(MempoolState::new());
    let events = EventBus::new(EVENT_BUS_CAPACITY);
    let rate_limiter = Arc::new(RateLimiter::new(&config));
    let metrics = Arc::new(Metrics::new());

    let sync_engine = Arc::new(SyncEngine::new(
        Arc::clone(&rpc_client),
        Arc::clone(&store),
        Arc::clone(&mempool),
        events.clone(),
        config.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn OS signal handler (SIGINT / SIGTERM).
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_os_signal().await;
        info!("received shutdown signal; stopping server and sync engine");
        let _ = sig_tx.send(true);
    });

    // Spawn background blockchain & mempool synchronization loop.
    let sync_task = tokio::spawn(Arc::clone(&sync_engine).run(shutdown_rx.clone()));

    let state = AppState {
        config: Arc::new(config),
        rpc: rpc_client,
        store,
        mempool,
        sync: sync_engine,
        events,
        rate_limiter,
        metrics,
    };

    let serve_result = server::serve(state, shutdown_rx).await;

    // Ensure the sync loop exits cleanly after the HTTP/WS server finishes (or errors).
    let _ = shutdown_tx.send(true);
    if let Err(err) = sync_task.await {
        error!(error = %err, "sync engine task failed during shutdown");
    }

    if let Err(err) = serve_result {
        error!(error = %err, "server exited with error");
        std::process::exit(1);
    }

    info!("scruple-electrum stopped cleanly");
}

fn init_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}

async fn wait_for_os_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to install Ctrl-C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
