use kf_core::EnforcementMode;
use kf_proxy::{ProxyConfig, ProxyListenerMode, ProxyState, build_tls_acceptor, serve_proxy};
use kf_store::SqliteStore;
use rand::RngCore;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::warn;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg_path = std::env::var("KF_PROXY_CONFIG").ok().map(PathBuf::from);
    let config = ProxyConfig::load(cfg_path.as_deref())?;
    let addr: SocketAddr = config.bind_addr.parse()?;

    let signing_secret = match config
        .signing_secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => s.as_bytes().to_vec(),
        None if config.enforcement_mode == EnforcementMode::Enforce => {
            return Err(
                "KF_SIGNING_SECRET / signing_secret must be set in enforce mode (must match kf-server)"
                    .into(),
            );
        }
        None => {
            warn!("signing_secret unset in shadow mode; generating ephemeral CSPRNG secret");
            let mut buf = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut buf);
            buf
        }
    };

    let store = if config.database_path == ":memory:" {
        SqliteStore::open_in_memory()?
    } else {
        SqliteStore::open(&config.database_path)?
    };

    let tls_acceptor = if config.mode == ProxyListenerMode::Tls {
        let (acc, _der) = build_tls_acceptor(&config)?;
        Some(acc)
    } else {
        None
    };

    let state = Arc::new(ProxyState::new(config, Arc::new(store), signing_secret));
    let listener = TcpListener::bind(addr).await?;
    serve_proxy(listener, state, tls_acceptor).await?;
    Ok(())
}
