//! Authentication: Discord OAuth2, sessions, CSRF checks and auth handlers.

use std::collections::HashMap;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use chrono::{Duration, Utc};
use guard_db::auth::DiscordGuildInfo;
use guard_db::SessionRow;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::discord::DiscordOAuth;
use crate::error::{ApiError, ApiResult};
use crate::middleware::client_ip;
use crate::state::{constant_time_eq, random_token, sha256_hex, SharedState};

pub const SESSION_COOKIE: &str = "guard_session";
pub const CSRF_COOKIE: &str = "guard_csrf";
pub const OAUTH_STATE_COOKIE: &str = "guard_oauth_state";
/// Seeded local development operator (see `guard-seed`). Only usable when GUARD_DEV_LOGIN=true.
pub const DEV_OPERATOR_ID: i64 = 900_000_000_000_000_001;

pub fn parse_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    out
}

pub fn build_cookie(
    name: &str,
    value: &str,
    max_age: i64,
    http_only: bool,
    state: &SharedState,
) -> String {
    let mut c = format!("{name}={value}; Path=/; Max-Age={max_age}; SameSite=Lax");
    if http_only {
        c.push_str("; HttpOnly");
    }
    if state.cfg.cookie_secure {
        c.push_str("; Secure");
    }
    if let Some(domain) = &state.cfg.cookie_domain {
        if !domain.is_empty() {
            c.push_str(&format!("; Domain={domain}"));
        }
    }
    c
}

fn clear_cookie(name: &str, state: &SharedState) -> String {
    build_cookie(name, "", 0, true, state)
}

pub fn oauth_client(state: &SharedState) -> DiscordOAuth {
    DiscordOAuth::new(
        state.http.clone(),
        &state.cfg.discord_client_id,
        &state.cfg.discord_client_secret,
        &state.cfg.oauth_redirect_url,
    )
}

/// Creates a real database session and returns `(session, raw_token)`.
pub async fn create_session(
    state: &SharedState,
    user_id: i64,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> ApiResult<(SessionRow, String)> {
    let token = random_token(32);
    let csrf = random_token(24);
    let expires_at = Utc::now() + Duration::hours(state.cfg.session_ttl_hours.clamp(1, 24 * 90));
    let session = state
        .store
        .create_session(
            &sha256_hex(&token),
            user_id,
            &csrf,
            ip,
            user_agent,
            expires_at,
        )
        .await?;
    Ok((session, token))
}

/// Authenticated dashboard user. Extractor also enforces the CSRF header on
/// mutating methods (double-submit bound to the server-side session token).
pub struct AuthCtx {
    pub session: SessionRow,
    pub user: guard_db::UserRow,
    pub ip: Option<String>,
}

fn is_mutating(method: &axum::http::Method) -> bool {
    matches!(
        *method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    )
}

#[axum::async_trait]
impl axum::extract::FromRequestParts<SharedState> for AuthCtx {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let cookies = parse_cookies(&parts.headers);
        let token = cookies.get(SESSION_COOKIE).cloned().ok_or_else(|| {
            ApiError::unauthorized("not_authenticated", "Sign in with Discord to continue.")
        })?;
        if token.len() < 32 || token.len() > 128 {
            return Err(ApiError::unauthorized(
                "not_authenticated",
                "Sign in with Discord to continue.",
            ));
        }
        let (session, user) = state
            .store
            .session_user(&sha256_hex(&token))
            .await?
            .ok_or_else(|| {
                ApiError::unauthorized(
                    "session_expired",
                    "Your session has expired. Sign in again.",
                )
            })?;

        if is_mutating(&parts.method) {
            let provided = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if provided.is_empty() || !constant_time_eq(provided, &session.csrf_token) {
                return Err(ApiError::forbidden(
                    "csrf_failed",
                    "Missing or invalid CSRF token.",
                ));
            }
        }
        let ip = parts
            .extensions
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip().to_string());
        Ok(AuthCtx { session, user, ip })
    }
}

fn redirect_with_cookie(location: &str, cookie: String) -> Response {
    let mut resp = Redirect::to(location).into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

// ------------------------------------------------------------------ handlers --

/// GET /api/v1/auth/login — starts the Discord OAuth2 flow.
pub async fn login(State(state): State<SharedState>) -> Result<Response, ApiError> {
    let oauth = oauth_client(&state);
    if !oauth.configured() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "oauth_not_configured",
            "Discord sign-in is not configured on this server yet.",
        ));
    }
    let oauth_state = random_token(24);
    let url = oauth.authorize_url(&oauth_state);
    Ok(redirect_with_cookie(
        &url,
        build_cookie(OAUTH_STATE_COOKIE, &oauth_state, 600, true, &state),
    ))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// GET /api/v1/auth/callback — completes the OAuth2 flow and creates a session.
pub async fn callback(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let oauth = oauth_client(&state);
    if !oauth.configured() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "oauth_not_configured",
            "Discord sign-in is not configured on this server yet.",
        ));
    }
    let fail = |reason: &str| {
        Redirect::to(&format!("{}/login?error={reason}", state.cfg.web_url)).into_response()
    };
    if query.error.is_some() {
        return Ok(fail("cancelled"));
    }
    let (Some(code), Some(returned_state)) = (query.code, query.state) else {
        return Ok(fail("invalid_request"));
    };
    let cookies = parse_cookies(&headers);
    let expected = cookies.get(OAUTH_STATE_COOKIE).cloned().unwrap_or_default();
    if expected.is_empty() || !constant_time_eq(&expected, &returned_state) {
        return Ok(fail("state_mismatch"));
    }

    let access_token = match oauth.exchange_code(&code).await {
        Ok(t) => t,
        Err(_) => return Ok(fail("token_exchange")),
    };
    let discord_user = match oauth.fetch_user(&access_token).await {
        Ok(u) => u,
        Err(_) => return Ok(fail("profile")),
    };
    let discord_id: i64 = match discord_user.id.parse() {
        Ok(id) => id,
        Err(_) => return Ok(fail("profile")),
    };
    let guilds = oauth.fetch_guilds(&access_token).await.unwrap_or_default();

    let user = state
        .store
        .upsert_user(
            discord_id,
            &discord_user.username,
            discord_user.global_name.as_deref(),
            discord_user.avatar.as_deref(),
        )
        .await?;
    state.store.replace_user_guilds(user.id, &guilds).await?;

    let ip = client_ip(&headers, None);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(200).collect::<String>());
    let (session, token) = create_session(&state, user.id, Some(&ip), ua.as_deref()).await?;
    let _ = state
        .store
        .insert_audit_log(
            None,
            Some(user.id),
            "auth.login",
            Some(&user.id.to_string()),
            Some(&ip),
            &json!({ "method": "discord_oauth", "guilds": guilds.len() }),
        )
        .await;

    let mut resp = Redirect::to(&format!("{}/dashboard", state.cfg.web_url)).into_response();
    for cookie in [
        build_cookie(
            SESSION_COOKIE,
            &token,
            state.cfg.session_ttl_hours * 3600,
            true,
            &state,
        ),
        build_cookie(
            CSRF_COOKIE,
            &session.csrf_token,
            state.cfg.session_ttl_hours * 3600,
            false,
            &state,
        ),
        clear_cookie(OAUTH_STATE_COOKIE, &state),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

/// POST /api/v1/auth/dev-login — local development only (GUARD_DEV_LOGIN=true).
pub async fn dev_login(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !state.cfg.dev_login {
        return Err(ApiError::not_found("Not found."));
    }
    let user = state
        .store
        .get_user(DEV_OPERATOR_ID)
        .await?
        .ok_or_else(|| {
            ApiError::conflict(
                "dev_user_missing",
                "Run `guard-seed` to create the local development operator before using dev login.",
            )
        })?;
    state.store.refresh_user_guild_presence(user.id).await?;
    let ip = client_ip(&headers, None);
    let (session, token) =
        create_session(&state, user.id, Some(&ip), Some("guard-dev-login")).await?;
    let _ = state
        .store
        .insert_audit_log(
            None,
            Some(user.id),
            "auth.dev_login",
            Some(&user.id.to_string()),
            Some(&ip),
            &json!({}),
        )
        .await;
    let body = Json(json!({
        "user": { "id": user.id.to_string(), "username": user.username, "global_name": user.global_name, "avatar": user.avatar },
        "csrf_token": session.csrf_token,
        "expires_at": session.expires_at,
    }));
    let mut resp = body.into_response();
    for cookie in [
        build_cookie(
            SESSION_COOKIE,
            &token,
            state.cfg.session_ttl_hours * 3600,
            true,
            &state,
        ),
        build_cookie(
            CSRF_COOKIE,
            &session.csrf_token,
            state.cfg.session_ttl_hours * 3600,
            false,
            &state,
        ),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

/// GET /api/v1/auth/config — public feature flags used by the login page.
pub async fn config(State(state): State<SharedState>) -> Json<Value> {
    Json(json!({
        "oauth_enabled": oauth_client(&state).configured(),
        "dev_login_enabled": state.cfg.dev_login,
    }))
}

/// GET /api/v1/auth/me — current user, guilds, plan info.
pub async fn me(State(state): State<SharedState>, auth: AuthCtx) -> ApiResult<Json<Value>> {
    let guilds = state.store.list_manageable_guilds(auth.user.id).await?;
    Ok(Json(json!({
        "user": {
            "id": auth.user.id.to_string(),
            "username": auth.user.username,
            "global_name": auth.user.global_name,
            "avatar": auth.user.avatar,
        },
        "csrf_token": auth.session.csrf_token,
        "expires_at": auth.session.expires_at,
        "oauth_enabled": oauth_client(&state).configured(),
        "dev_login_enabled": state.cfg.dev_login,
        "guilds": guilds,
    })))
}

/// POST /api/v1/auth/logout — deletes the session and clears cookies.
pub async fn logout(State(state): State<SharedState>, auth: AuthCtx) -> ApiResult<Response> {
    state.store.delete_session(&auth.session.token_hash).await?;
    let _ = state
        .store
        .insert_audit_log(
            None,
            Some(auth.user.id),
            "auth.logout",
            Some(&auth.user.id.to_string()),
            auth.ip.as_deref(),
            &json!({}),
        )
        .await;
    let mut resp = Json(json!({ "ok": true })).into_response();
    for cookie in [
        clear_cookie(SESSION_COOKIE, &state),
        build_cookie(CSRF_COOKIE, "", 0, false, &state),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

/// POST /api/v1/auth/ws-ticket — issues a single-use WebSocket ticket.
pub async fn ws_ticket(State(state): State<SharedState>, auth: AuthCtx) -> ApiResult<Json<Value>> {
    let ticket = state.tickets.issue(auth.user.id);
    Ok(Json(json!({ "ticket": ticket, "expires_in": 60 })))
}

/// POST /api/v1/auth/logout-all — invalidates every session for this user.
pub async fn logout_all(State(state): State<SharedState>, auth: AuthCtx) -> ApiResult<Response> {
    let removed = state.store.delete_user_sessions(auth.user.id).await?;
    let _ = state
        .store
        .insert_audit_log(
            None,
            Some(auth.user.id),
            "auth.logout_all",
            Some(&auth.user.id.to_string()),
            auth.ip.as_deref(),
            &json!({ "sessions": removed }),
        )
        .await;
    let mut resp = Json(json!({ "ok": true, "sessions_removed": removed })).into_response();
    for cookie in [
        clear_cookie(SESSION_COOKIE, &state),
        build_cookie(CSRF_COOKIE, "", 0, false, &state),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

#[allow(dead_code)]
pub fn guild_icon_url(guild_id: i64, icon: &str) -> String {
    format!("https://cdn.discordapp.com/icons/{guild_id}/{icon}.png?size=128")
}

#[allow(dead_code)]
pub fn discord_guilds_to_rows(list: &[DiscordGuildInfo]) -> Vec<Value> {
    list.iter()
        .map(|g| json!({ "id": g.id, "name": g.name, "icon": g.icon, "owner": g.owner }))
        .collect()
}
