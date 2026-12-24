//! Guard API server entry point.

use std::net::SocketAddr;
use std::time::Duration;

use guard_core::config::init_tracing;
use guard_core::Config;
use guard_db::Store;

#[tokio::main]
async fn main() {
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Guard API configuration error: {e}");
            std::process::exit(2);
        }
    };
    init_tracing(&cfg.log_format);
    if let Err(e) = run(cfg).await {
        tracing::error!(error = %e, "Guard API stopped with an error");
        std::process::exit(1);
    }
}

async fn run(cfg: Config) -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::connect(&cfg.database_url, 20).await?;
    store.migrate().await?;
    let bind = cfg.api_bind;
    let state = guard_api::AppState::new(cfg.clone(), store).await;
    let router = guard_api::routes::build_router(state.clone());

    // Periodic maintenance: prune idle rate-limit buckets.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            loop {
                tick.tick().await;
                state.rate.cleanup();
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, version = guard_api::VERSION, oauth = cfg.oauth_configured(), dev_login = cfg.dev_login, redis = state.realtime.redis_available(), "Guard API listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    tracing::info!("Guard API stopped gracefully");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
