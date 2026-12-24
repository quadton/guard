//! Background workers: verification expiry, lockdown expiry and raid
//! auto-recovery, timed punishment cleanup, heartbeat, retention and metrics.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration as StdDuration;

use chrono::Utc;
use guard_core::{Category, SecurityEvent, Severity};
use guard_db::moderation::CaseFilter;
use guard_db::Paging;
use serde_json::json;
use serenity::all::{Context, RoleId, UserId};
use tokio::time::{interval, MissedTickBehavior};

use crate::actions;
use crate::state::{emit, load_bundle, Shared};
use crate::verification;

pub fn spawn(ctx: Context, state: Shared) {
    tokio::spawn(verification_worker(ctx.clone(), state.clone()));
    tokio::spawn(lockdown_worker(ctx.clone(), state.clone()));
    tokio::spawn(punishment_worker(ctx.clone(), state.clone()));
    tokio::spawn(heartbeat_worker(state.clone()));
    tokio::spawn(retention_worker(state.clone()));
    let bind = state.cfg.bot_metrics_bind;
    tokio::spawn(async move {
        if let Err(e) = metrics_server(bind, state).await {
            tracing::warn!(error = %e, "metrics server stopped");
        }
    });
}

async fn installed(state: &Shared) -> Vec<i64> {
    state
        .store
        .list_installed_guilds()
        .await
        .map(|g| g.into_iter().map(|x| x.id).collect())
        .unwrap_or_default()
}

async fn verification_worker(ctx: Context, state: Shared) {
    let mut tick = interval(StdDuration::from_secs(10));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        for guild_id in installed(&state).await {
            let bundle = match load_bundle(&state, guild_id).await {
                Ok(b) => b,
                Err(_) => continue,
            };
            verification::expire_due(&ctx, &state, guild_id, &bundle).await;
        }
    }
}

async fn lockdown_worker(ctx: Context, state: Shared) {
    let mut tick = interval(StdDuration::from_secs(15));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = Utc::now();
        for guild_id in installed(&state).await {
            // 1. A timed lockdown (manual or raid) that reached its end time.
            let expired = {
                let map = state.lockdowns.lock().unwrap();
                map.get(&guild_id).map(|l| now >= l.until).unwrap_or(false)
            };
            if expired {
                let bundle = load_bundle(&state, guild_id).await.ok();
                match actions::lift_lockdown(&ctx, &state, guild_id, "Lockdown duration elapsed")
                    .await
                {
                    Ok((restored, l)) => {
                        let _ = state
                            .store
                            .insert_audit_log(Some(guild_id), None, "lockdown.expired", None, None, &json!({ "restored": restored, "minutes": l.minutes, "source": l.source }))
                            .await;
                        emit(&state, SecurityEvent::new(guild_id, Category::AdminAction, "lockdown.ended", Severity::Medium, format!("Lockdown expired automatically; restored posting permissions on {restored} channel(s).")).payload(json!({ "automatic": true, "source": l.source }))).await;
                        state
                            .publish(
                                guild_id,
                                "lockdown.updated",
                                json!({ "active": false, "automatic": true }),
                            )
                            .await;
                        if let Some(bundle) = &bundle {
                            actions::send_alert(&ctx, bundle, "🔓 Lockdown expired", &format!("The lockdown ended automatically after {} minute(s). Restored {restored} channel(s).", l.minutes), 0x22c55e).await;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(guild_id, error = %e, "could not lift expired lockdown")
                    }
                }
                continue;
            }
            // 2. Raid lockdown auto-recovery once joins have been quiet long enough.
            let bundle = match load_bundle(&state, guild_id).await {
                Ok(b) => b,
                Err(_) => continue,
            };
            if !bundle.antiraid.enabled || !bundle.antiraid.auto_recovery {
                continue;
            }
            let raid_active = {
                let map = state.lockdowns.lock().unwrap();
                map.get(&guild_id)
                    .map(|l| l.source == "raid")
                    .unwrap_or(false)
            };
            if !raid_active {
                continue;
            }
            let last_join = {
                let trackers = state.trackers.lock().unwrap();
                trackers.get(&guild_id).and_then(|t| t.last_join_at)
            };
            let quiet_secs = last_join
                .map(|t| (now - t).num_seconds())
                .unwrap_or(i64::MAX);
            if quiet_secs >= bundle.antiraid.recovery_quiet_seconds as i64 {
                match actions::lift_lockdown(
                    &ctx,
                    &state,
                    guild_id,
                    "Raid wave subsided (auto recovery)",
                )
                .await
                {
                    Ok((restored, l)) => {
                        let _ = state
                            .store
                            .insert_audit_log(
                                Some(guild_id),
                                None,
                                "lockdown.auto_recovered",
                                None,
                                None,
                                &json!({ "restored": restored, "quiet_seconds": quiet_secs }),
                            )
                            .await;
                        emit(&state, SecurityEvent::new(guild_id, Category::AntiRaid, "raid.auto_recovered", Severity::Medium, format!("Raid lockdown lifted automatically after {quiet_secs}s without new joins; restored {restored} channel(s).")).payload(json!({ "quiet_seconds": quiet_secs, "source": l.source }))).await;
                        state
                            .publish(
                                guild_id,
                                "lockdown.updated",
                                json!({ "active": false, "automatic": true }),
                            )
                            .await;
                        actions::send_alert(&ctx, &bundle, "🛡️ Raid lockdown lifted", &format!("No new joins for {quiet_secs} seconds, so Guard restored {restored} channel(s) automatically. Review the incident in the dashboard."), 0x22c55e).await;
                    }
                    Err(e) => {
                        tracing::warn!(guild_id, error = %e, "raid auto-recovery failed to lift lockdown")
                    }
                }
            }
        }
    }
}

async fn punishment_worker(ctx: Context, state: Shared) {
    let mut tick = interval(StdDuration::from_secs(30));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = Utc::now();
        for guild_id in installed(&state).await {
            let filter = CaseFilter {
                status: Some("open".into()),
                ..Default::default()
            };
            let page = match state
                .store
                .list_cases(guild_id, &filter, Paging::new(Some(100), Some(0)))
                .await
            {
                Ok(p) => p,
                Err(_) => continue,
            };
            let bundle = match load_bundle(&state, guild_id).await {
                Ok(b) => b,
                Err(_) => continue,
            };
            for case in page.items {
                let Some(expires_at) = case.expires_at else {
                    continue;
                };
                if expires_at > now {
                    continue;
                }
                match case.action.as_str() {
                    "quarantine" => {
                        let mut note = "Timed quarantine expired.".to_string();
                        if let Some(role) = bundle.verification.quarantine_role_id {
                            match ctx
                                .http
                                .remove_member_role(
                                    serenity::all::GuildId::new(guild_id as u64),
                                    UserId::new(case.target_id as u64),
                                    RoleId::new(role as u64),
                                    Some("Guard: timed quarantine expired"),
                                )
                                .await
                            {
                                Ok(_) => {}
                                Err(e) => note
                                    .push_str(&format!(" Discord rejected the role removal: {e}")),
                            }
                        }
                        let _ = state
                            .store
                            .update_case_status(guild_id, case.id, "resolved")
                            .await;
                        let _ = state
                            .store
                            .add_case_note(guild_id, case.id, state.bot_user_id(), &note)
                            .await;
                        emit(
                            &state,
                            SecurityEvent::new(
                                guild_id,
                                Category::Moderation,
                                "quarantine.expired",
                                Severity::Low,
                                format!(
                                    "Timed quarantine for <@{}> expired (case #{}).",
                                    case.target_id, case.case_number
                                ),
                            )
                            .user(case.target_id),
                        )
                        .await;
                        state.publish(guild_id, "case.updated", json!({ "case_id": case.id, "status": "resolved", "expired": true })).await;
                    }
                    "timeout" => {
                        // Discord lifts timeouts itself; close the case record and log it.
                        let _ = state
                            .store
                            .update_case_status(guild_id, case.id, "resolved")
                            .await;
                        let _ = state
                            .store
                            .add_case_note(
                                guild_id,
                                case.id,
                                state.bot_user_id(),
                                "Timeout duration elapsed (Discord lifts timeouts automatically).",
                            )
                            .await;
                        state.publish(guild_id, "case.updated", json!({ "case_id": case.id, "status": "resolved", "expired": true })).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn heartbeat_worker(state: Shared) {
    let mut tick = interval(StdDuration::from_secs(15));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let shard = state.shard.lock().unwrap().clone();
        let payload = json!({
            "ok": true,
            "bot_id": state.bot_id.load(Ordering::Relaxed),
            "guilds": state.guild_count.load(Ordering::Relaxed),
            "events_processed": state.events_processed.load(Ordering::Relaxed),
            "errors": state.errors.load(Ordering::Relaxed),
            "workers": state.workers_started.load(Ordering::SeqCst),
            "redis": state.redis_ok.load(Ordering::Relaxed),
            "shard": shard.map(|(id, total)| json!({ "id": id, "total": total })),
            "latency_ms": null,
            "events_per_minute": null,
            "uptime_seconds": uptime(&state),
            "version": env!("CARGO_PKG_VERSION"),
        });
        if let Err(e) = state.store.set_heartbeat("bot", &payload, 45).await {
            tracing::warn!(error = %e, "could not write bot heartbeat");
        }
        for guild_id in installed(&state).await {
            state.publish(guild_id, "bot.status", payload.clone()).await;
        }
    }
}

async fn retention_worker(state: Shared) {
    let every = state.cfg.retention_interval_secs.max(60);
    loop {
        tokio::time::sleep(StdDuration::from_secs(every)).await;
        match state.store.run_retention().await {
            Ok(report) => tracing::info!(?report, "retention pass finished"),
            Err(e) => {
                state.errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "retention pass failed");
            }
        }
    }
}

fn uptime(state: &Shared) -> i64 {
    (Utc::now() - state.started_at).num_seconds().max(0)
}

// ------------------------------------------------------------------ metrics --

async fn metrics_server(bind: SocketAddr, state: Shared) -> Result<(), String> {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;

    #[derive(Clone)]
    struct App {
        state: Shared,
    }

    async fn healthz(State(app): State<App>) -> impl IntoResponse {
        let db_ok = sqlx::query("SELECT 1")
            .fetch_one(&app.state.store.pool)
            .await
            .is_ok();
        let redis_ok = app.state.redis_ok.load(Ordering::Relaxed);
        let code = if db_ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (
            code,
            axum::Json(json!({
                "status": if db_ok { "ok" } else { "degraded" },
                "database": db_ok,
                "redis": redis_ok,
                "guilds": app.state.guild_count.load(Ordering::Relaxed),
                "workers": app.state.workers_started.load(Ordering::SeqCst),
                "uptime_seconds": uptime(&app.state),
            })),
        )
    }

    async fn metrics(State(app): State<App>) -> impl IntoResponse {
        let s = &app.state;
        let body = format!(
            "# HELP guard_bot_guilds Number of guilds Guard is installed in.\n# TYPE guard_bot_guilds gauge\nguard_bot_guilds {}\n\
             # HELP guard_bot_events_processed_total Gateway events and detections processed since start.\n# TYPE guard_bot_events_processed_total counter\nguard_bot_events_processed_total {}\n\
             # HELP guard_bot_errors_total Errors recorded since start.\n# TYPE guard_bot_errors_total counter\nguard_bot_errors_total {}\n\
             # HELP guard_bot_workers_started Background workers running (1 = yes).\n# TYPE guard_bot_workers_started gauge\nguard_bot_workers_started {}\n\
             # HELP guard_bot_redis_up Redis availability as last observed (1 = up).\n# TYPE guard_bot_redis_up gauge\nguard_bot_redis_up {}\n\
             # HELP guard_bot_uptime_seconds Process uptime in seconds.\n# TYPE guard_bot_uptime_seconds counter\nguard_bot_uptime_seconds {}\n",
            s.guild_count.load(Ordering::Relaxed),
            s.events_processed.load(Ordering::Relaxed),
            s.errors.load(Ordering::Relaxed),
            if s.workers_started.load(Ordering::SeqCst) { 1 } else { 0 },
            if s.redis_ok.load(Ordering::Relaxed) { 1 } else { 0 },
            uptime(s),
        );
        (
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
    }

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .with_state(App { state });
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    tracing::info!(%bind, "bot metrics and health endpoint listening");
    axum::serve(listener, app).await.map_err(|e| e.to_string())
}
