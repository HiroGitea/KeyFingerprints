use kf_core::EnforcementMode;
use kf_server::{AppState, ServerConfig, build_router};
use kf_store::SqliteStore;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg_path = std::env::var("KF_CONFIG").ok().map(PathBuf::from);
    let config = ServerConfig::load(cfg_path.as_deref())?;
    if config.enforcement_mode == EnforcementMode::Enforce
        && config
            .signing_secret
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err(
            "KF_SIGNING_SECRET / signing_secret must be set in enforce mode (generate 32+ random bytes)"
                .into(),
        );
    }
    if config
        .signing_secret
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        warn!("signing_secret unset in shadow mode; using ephemeral CSPRNG secret");
    }
    let addr: SocketAddr = config.bind_addr.parse()?;

    let store = if config.database_path == ":memory:" {
        SqliteStore::open_in_memory()?
    } else {
        SqliteStore::open(&config.database_path)?
    };

    let state = Arc::new(AppState::new(Arc::new(store), config.clone())?);
    let app = build_router(state);

    info!(
        bind_addr = %addr,
        mode = ?config.enforcement_mode,
        pocket_id_enabled = config.pocket_id.enabled,
        "starting KeyFingerprints server"
    );

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("shutdown signal received");
}
