//! HTTP middleware: rate limiting, security headers and metrics counters.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::error::ApiError;
use crate::state::{RateDecision, SharedState};

/// Best-effort client IP: first X-Forwarded-For hop, else socket address.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            let ip = first.trim();
            if !ip.is_empty() && ip.len() <= 45 {
                return ip.to_string();
            }
        }
    }
    if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let ip = real.trim();
        if !ip.is_empty() && ip.len() <= 45 {
            return ip.to_string();
        }
    }
    peer.map(|p| p.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn classify(path: &str) -> (&'static str, u32, u64) {
    if path.starts_with("/api/v1/auth/") {
        ("auth", 60, 60)
    } else if path.ends_with("/ai") {
        ("ai", 12, 60)
    } else if path.contains("/export") || path.contains("/logs") {
        ("export", 90, 60)
    } else {
        ("api", 600, 60)
    }
}

/// Global rate limiter. Health and metrics endpoints are exempt.
pub async fn rate_limit(State(state): State<SharedState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if path == "/api/v1/health"
        || path == "/api/v1/ready"
        || path == "/api/v1/metrics"
        || path.starts_with("/api/v1/status")
    {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let ip = client_ip(req.headers(), peer);
    let (bucket, limit, window) = classify(&path);
    match state.rate.check(bucket, &ip, limit, window).await {
        RateDecision::Allowed { remaining } => {
            let mut resp = next.run(req).await;
            let headers = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&limit.to_string()) {
                headers.insert("x-ratelimit-limit", v);
            }
            if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
                headers.insert("x-ratelimit-remaining", v);
            }
            resp
        }
        RateDecision::Denied { retry_after } => {
            let err = ApiError::too_many("Too many requests. Slow down and try again shortly.");
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": { "code": "rate_limited", "message": err.message } })),
            )
                .into_response();
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_str(&retry_after.to_string())
                    .unwrap_or(HeaderValue::from_static("60")),
            );
            resp.headers_mut().insert(
                "x-ratelimit-limit",
                HeaderValue::from_str(&limit.to_string()).unwrap_or(HeaderValue::from_static("0")),
            );
            resp.headers_mut()
                .insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
            resp
        }
    }
}

/// Adds baseline security headers to every API response.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    if path.starts_with("/api/") {
        headers.insert(
            "content-security-policy",
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    resp
}

/// Counts requests and server errors for /metrics.
pub async fn metrics_counter(
    State(state): State<SharedState>,
    req: Request,
    next: Next,
) -> Response {
    state.request_count.fetch_add(1, Ordering::Relaxed);
    let resp = next.run(req).await;
    if resp.status().is_server_error() {
        state.error_count.fetch_add(1, Ordering::Relaxed);
    }
    resp
}
