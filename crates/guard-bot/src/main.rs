//! Guard Discord bot (Quadton). Boots configuration, database, Redis control
//! listener and the Serenity gateway client; all security logic lives in the
//! `guard-engine` crate and all persistence in `guard-db`.

mod actions;
mod automation;
mod commands;
mod events;
mod state;
mod verification;
mod workers;

use std::sync::atomic::Ordering;

use futures_util::StreamExt;
use guard_core::config::{init_tracing, Config};
use guard_db::Store;
use serenity::all::{Client, GatewayIntents};

use crate::events::Handler;
use crate::state::BotState;

async fn redis_control_loop(cfg: Config, state: state::Shared) {
    let Some(url) = cfg.redis_url.clone() else {
        tracing::warn!("GUARD_REDIS_URL is not set: bots will still work, but cross-instance cache invalidation and live bot events are disabled");
        return;
    };
    let client = match redis::Client::open(url.as_str()) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "invalid Redis URL; running without Redis");
            return;
        }
    };
    let mut backoff = 1u64;
    loop {
        let attempt: Result<(), String> = async {
            let mut pubsub = client.get_async_pubsub().await.map_err(|e| e.to_string())?;
            pubsub
                .subscribe("guard:control")
                .await
                .map_err(|e| e.to_string())?;
            state.redis_ok.store(true, Ordering::Relaxed);
            tracing::info!("subscribed to guard:control");
            let mut stream = pubsub.on_message();
            while let Some(msg) = stream.next().await {
                let payload: String = msg.get_payload().unwrap_or_default();
                match serde_json::from_str::<serde_json::Value>(&payload) {
                    Ok(v) => {
                        if let Some(guild_id) = v.get("guild_id").and_then(|g| g.as_i64()) {
                            state.invalidate(guild_id);
                        }
                    }
                    Err(e) => tracing::debug!(error = %e, "non-JSON control message"),
                }
            }
            Err("control stream ended".to_string())
        }
        .await;
        state.redis_ok.store(false, Ordering::Relaxed);
        tracing::warn!(error = %attempt.unwrap_err(), backoff_secs = backoff, "Redis control channel unavailable; retrying");
        tokio::time::sleep(std::time::Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}

#[tokio::main]
async fn main() {
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Guard bot configuration error: {e}");
            std::process::exit(2);
        }
    };
    init_tracing(&cfg.log_format);
    let token = match cfg.require_bot_token() {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(2);
        }
    };
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting Guard bot");

    let store = match Store::connect(&cfg.database_url, 10).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "could not connect to PostgreSQL; check GUARD_DATABASE_URL");
            std::process::exit(1);
        }
    };
    if let Err(e) = store.migrate().await {
        tracing::error!(error = %e, "database migration failed");
        std::process::exit(1);
    }

    let state = BotState::new(store, cfg.clone()).await;
    tracing::info!(redis = state.redis.is_some(), "state initialised");
    let _ = &state.cfg.web_url;

    tokio::spawn(redis_control_loop(cfg.clone(), state.clone()));

    let intents = GatewayIntents::GUILDS
        | GatewayIntents::GUILD_MEMBERS
        | GatewayIntents::GUILD_MODERATION
        | GatewayIntents::GUILD_MESSAGES
        | GatewayIntents::MESSAGE_CONTENT
        | GatewayIntents::GUILD_INTEGRATIONS
        | GatewayIntents::GUILD_WEBHOOKS;

    let mut client = match Client::builder(&token, intents)
        .event_handler(Handler {
            state: state.clone(),
        })
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "could not create the Discord client; check GUARD_DISCORD_BOT_TOKEN");
            std::process::exit(1);
        }
    };

    tracing::info!("connecting to the Discord gateway");
    if let Err(e) = client.start_autosharded().await {
        tracing::error!(error = %e, "gateway client stopped with an error");
        std::process::exit(1);
    }
}
