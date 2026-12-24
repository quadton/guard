//! Health, readiness, Prometheus metrics and public status.

use std::sync::atomic::Ordering;

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde_json::{json, Value};

use crate::state::{SharedState, VERSION};

pub async fn health(State(state): State<SharedState>) -> Json<Value> {
    let db_ok = state.store.ping().await.is_ok();
    let uptime = (Utc::now() - state.boot_time).num_seconds().max(0);
    Json(json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "version": VERSION,
        "uptime_seconds": uptime,
        "database": db_ok,
        "realtime": if state.realtime.redis_available() { "redis" } else { "in_process" },
    }))
}

pub async fn ready(State(state): State<SharedState>) -> Response {
    match state.store.ping().await {
        Ok(_) => (StatusCode::OK, Json(json!({ "ready": true }))).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ready": false, "reason": "database_unreachable" })),
        )
            .into_response(),
    }
}

/// Prometheus text exposition format (no external crate needed).
pub async fn metrics(State(state): State<SharedState>) -> Response {
    let db_up = state.store.ping().await.is_ok();
    let uptime = (Utc::now() - state.boot_time).num_seconds().max(0);
    let requests = state.request_count.load(Ordering::Relaxed);
    let errors = state.error_count.load(Ordering::Relaxed);
    let redis_up = state.realtime.redis_available();
    let body = format!(
        "# HELP guard_api_up 1 when the API process is running\n# TYPE guard_api_up gauge\nguard_api_up 1\n\
         # HELP guard_api_uptime_seconds Seconds since API start\n# TYPE guard_api_uptime_seconds gauge\nguard_api_uptime_seconds {uptime}\n\
         # HELP guard_api_requests_total HTTP requests handled\n# TYPE guard_api_requests_total counter\nguard_api_requests_total {requests}\n\
         # HELP guard_api_errors_total HTTP 5xx responses\n# TYPE guard_api_errors_total counter\nguard_api_errors_total {errors}\n\
         # HELP guard_db_up 1 when PostgreSQL answers\n# TYPE guard_db_up gauge\nguard_db_up {}\n\
         # HELP guard_redis_up 1 when Redis is configured\n# TYPE guard_redis_up gauge\nguard_redis_up {}\n\
         # HELP guard_rate_limit_buckets In-memory rate-limit buckets\n# TYPE guard_rate_limit_buckets gauge\nguard_rate_limit_buckets {}\n",
        if db_up { 1 } else { 0 },
        if redis_up { 1 } else { 0 },
        state.rate.bucket_count()
    );
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

/// Public status snapshot for the website status page.
pub async fn status(State(state): State<SharedState>) -> Json<Value> {
    let db_ok = state.store.ping().await.is_ok();
    let bot = match state.store.get_heartbeat("bot").await {
        Ok(Some(detail)) => Some(detail),
        _ => None,
    };
    let intel_configured = state.intel.configured_providers();
    let services = vec![
        json!({ "name": "API", "status": "operational", "detail": format!("Guard API v{VERSION}") }),
        json!({ "name": "Database", "status": if db_ok { "operational" } else { "outage" }, "detail": if db_ok { "PostgreSQL reachable" } else { "PostgreSQL unreachable" } }),
        json!({ "name": "Real-time", "status": if state.realtime.redis_available() { "operational" } else { "degraded" }, "detail": if state.realtime.redis_available() { "Redis pub/sub connected" } else { "In-process delivery only (Redis not configured)" } }),
        json!({ "name": "Bot", "status": if bot.is_some() { "operational" } else { "unknown" }, "detail": if bot.is_some() { "Gateway connected" } else { "No recent bot heartbeat" } }),
        json!({ "name": "Threat intelligence", "status": if intel_configured.is_empty() { "local_only" } else { "operational" }, "detail": if intel_configured.is_empty() { "Local heuristics and blocklist only".to_string() } else { format!("Providers configured: {}", intel_configured.join(", ")) } }),
    ];
    Json(json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "version": VERSION,
        "updated_at": Utc::now(),
        "services": services,
        "bot": bot,
    }))
}
