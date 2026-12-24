//! HTTP routing, shared helpers and policy validation.

pub mod automation;
pub mod guilds;
pub mod health;
pub mod incidents;
pub mod logs;
pub mod moderation;

use std::str::FromStr;

use axum::extract::Query;
use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use chrono::{DateTime, Utc};
use guard_core::Plan;
use guard_db::UserGuildRow;
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::auth::{self, AuthCtx};
use crate::error::{ApiError, ApiResult};
use crate::middleware;
use crate::state::SharedState;
use crate::ws;

/// Ensures the authenticated user may manage `guild_id` (owner, Administrator
/// or Manage Guild). This is the tenant-isolation gate for every guild route.
pub async fn require_guild(
    state: &crate::state::AppState,
    auth: &AuthCtx,
    guild_id: i64,
) -> ApiResult<UserGuildRow> {
    if guild_id <= 0 {
        return Err(ApiError::bad_request("invalid_guild", "Invalid server id."));
    }
    state
        .store
        .guild_access(auth.user.id, guild_id)
        .await?
        .ok_or_else(|| {
            ApiError::forbidden(
                "guild_access_denied",
                "You do not have permission to manage this server in Guard.",
            )
        })
}

pub async fn audit(
    state: &crate::state::AppState,
    guild_id: Option<i64>,
    actor: Option<i64>,
    action: &str,
    target: Option<&str>,
    ip: Option<&str>,
    metadata: Value,
) {
    if let Err(e) = state
        .store
        .insert_audit_log(guild_id, actor, action, target, ip, &metadata)
        .await
    {
        tracing::warn!(error = %e, "failed to write audit log");
    }
}

pub async fn broadcast(state: &crate::state::AppState, guild_id: i64, kind: &str, data: Value) {
    state
        .realtime
        .publish(json!({ "type": kind, "guild_id": guild_id, "data": data, "ts": Utc::now() }))
        .await;
}

/// Parses RFC 3339 or a simple `YYYY-MM-DD` date (treated as UTC midnight).
pub fn parse_time(value: &Option<String>, end_of_day: bool) -> ApiResult<Option<DateTime<Utc>>> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        let dt = if end_of_day {
            d.and_hms_opt(23, 59, 59)
        } else {
            d.and_hms_opt(0, 0, 0)
        }
        .unwrap()
        .and_utc();
        return Ok(Some(dt));
    }
    Err(ApiError::bad_request(
        "invalid_time",
        "Use ISO-8601 (2026-01-31T12:00:00Z) or YYYY-MM-DD.",
    ))
}

pub fn parse_uuid(value: &Option<String>) -> ApiResult<Option<uuid::Uuid>> {
    match value {
        Some(v) if !v.trim().is_empty() => uuid::Uuid::from_str(v.trim())
            .map(Some)
            .map_err(|_| ApiError::bad_request("invalid_id", "Invalid identifier.")),
        _ => Ok(None),
    }
}

pub fn parse_days(days: Option<i64>, default: i64) -> i64 {
    days.unwrap_or(default).clamp(1, 90)
}

#[derive(Deserialize)]
pub struct LimitQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Deserialize)]
pub struct DaysQuery {
    pub days: Option<i64>,
}

/// Validates a raw policy JSON for `key` against its typed schema, range rules
/// and plan entitlements. Returns `(enabled, normalised_config)`.
pub fn validate_policy(key: &str, body: Value, plan: Plan) -> ApiResult<(bool, Value)> {
    use guard_core::policy::*;
    use serde::de::DeserializeOwned;
    use serde::Serialize;

    fn parse<T: DeserializeOwned + Serialize>(
        body: Value,
        validate: impl Fn(&T) -> Result<(), String>,
    ) -> ApiResult<Value> {
        let typed: T = serde_json::from_value(body).map_err(|e| {
            ApiError::bad_request("invalid_policy", format!("Invalid configuration: {e}"))
                .details(json!({ "reason": e.to_string() }))
        })?;
        validate(&typed).map_err(|m| ApiError::bad_request("invalid_policy", m))?;
        serde_json::to_value(&typed)
            .map_err(|_| ApiError::internal("Could not serialize the policy."))
    }

    let limits = plan.limits();
    let normalized = match key {
        "antiraid" => parse::<AntiRaidPolicy>(body, |p| {
            if !(1..=10_000).contains(&p.join_threshold) {
                return Err("join_threshold must be between 1 and 10000".into());
            }
            if !(5..=3600).contains(&p.window_seconds) {
                return Err("window_seconds must be between 5 and 3600".into());
            }
            if !(1.0..=10.0).contains(&p.severe_multiplier) {
                return Err("severe_multiplier must be between 1.0 and 10.0".into());
            }
            if p.min_account_age_days > 3650 {
                return Err("min_account_age_days must be at most 3650".into());
            }
            if !(0.0..=1.0).contains(&p.suspicious_join_ratio) {
                return Err("suspicious_join_ratio must be between 0 and 1".into());
            }
            if p.min_joins_for_ratio == 0 || p.min_joins_for_ratio > 1000 {
                return Err("min_joins_for_ratio must be between 1 and 1000".into());
            }
            if p.bot_join_threshold > 1000 || p.churn_threshold > 1000 {
                return Err("bot_join_threshold and churn_threshold must be at most 1000".into());
            }
            if !(1..=1440).contains(&p.lockdown_minutes) {
                return Err("lockdown_minutes must be between 1 and 1440".into());
            }
            if p.recovery_quiet_seconds > 86_400 {
                return Err("recovery_quiet_seconds must be at most 86400".into());
            }
            Ok(())
        })?,
        "antinuke" => parse::<AntiNukePolicy>(body, |p| {
            if !(5..=3600).contains(&p.window_seconds) {
                return Err("window_seconds must be between 5 and 3600".into());
            }
            let t = &p.thresholds;
            if [
                t.channel_delete,
                t.channel_create,
                t.role_delete,
                t.role_create,
                t.ban,
                t.kick,
                t.webhook_change,
                t.permission_change,
                t.bot_add,
                t.integration_change,
            ]
            .iter()
            .any(|v| *v > 1000)
            {
                return Err("thresholds must be at most 1000".into());
            }
            Ok(())
        })?,
        "antispam" => parse::<AntiSpamPolicy>(body, |p| {
            if !(1..=100).contains(&p.max_messages) {
                return Err("max_messages must be between 1 and 100".into());
            }
            if !(1..=600).contains(&p.window_seconds) {
                return Err("window_seconds must be between 1 and 600".into());
            }
            if p.duplicate_threshold > 100 {
                return Err("duplicate_threshold must be at most 100".into());
            }
            if !(1..=3600).contains(&p.duplicate_window_seconds) {
                return Err("duplicate_window_seconds must be between 1 and 3600".into());
            }
            if p.mention_limit > 100
                || p.emoji_limit > 500
                || p.link_limit > 100
                || p.invite_limit > 100
                || p.attachment_limit > 100
            {
                return Err("spam limits are out of range".into());
            }
            if !(0.0..=1.0).contains(&p.caps_ratio) {
                return Err("caps_ratio must be between 0 and 1".into());
            }
            if p.caps_min_length == 0 || p.caps_min_length > 200 {
                return Err("caps_min_length must be between 1 and 200".into());
            }
            if !(1..=40_320).contains(&p.timeout_minutes) {
                return Err("timeout_minutes must be between 1 and 40320".into());
            }
            if !(1..=50).contains(&p.escalate_after) {
                return Err("escalate_after must be between 1 and 50".into());
            }
            if !(1..=720).contains(&p.repeat_decay_hours) {
                return Err("repeat_decay_hours must be between 1 and 720".into());
            }
            if p.channel_overrides.iter().any(|o| o.channel_id <= 0) {
                return Err("channel override needs a valid channel_id".into());
            }
            Ok(())
        })?,
        "automod" => {
            let typed: AutoModPolicy = serde_json::from_value(body).map_err(|e| {
                ApiError::bad_request("invalid_policy", format!("Invalid configuration: {e}"))
            })?;
            if let Err(errors) = guard_engine::automod::validate_policy(&typed) {
                return Err(ApiError::bad_request(
                    "invalid_policy",
                    "AutoMod rules are not valid.",
                )
                .details(json!({ "errors": errors })));
            }
            serde_json::to_value(&typed)
                .map_err(|_| ApiError::internal("Could not serialize the policy."))?
        }
        "verification" => parse::<VerificationPolicy>(body, |p| {
            if p.enabled && p.verified_role_id.is_none() {
                return Err("verified_role_id is required when verification is enabled".into());
            }
            if p.verified_role_id.is_some() && p.verified_role_id == p.quarantine_role_id {
                return Err("verified_role_id and quarantine_role_id must differ".into());
            }
            if !(30..=86_400).contains(&p.timeout_seconds) {
                return Err("timeout_seconds must be between 30 and 86400".into());
            }
            if !(4..=8).contains(&p.challenge_length) {
                return Err("challenge_length must be between 4 and 8".into());
            }
            if !(1..=10).contains(&p.max_attempts) {
                return Err("max_attempts must be between 1 and 10".into());
            }
            if p.title.trim().is_empty() || p.title.chars().count() > 256 {
                return Err("title must be 1-256 characters".into());
            }
            if p.body.trim().is_empty() || p.body.chars().count() > 4000 {
                return Err("body must be 1-4000 characters".into());
            }
            if p.button_label.trim().is_empty() || p.button_label.chars().count() > 80 {
                return Err("button_label must be 1-80 characters".into());
            }
            if p.success_message.chars().count() > 1000 || p.failure_message.chars().count() > 1000
            {
                return Err(
                    "success_message and failure_message must be at most 1000 characters".into(),
                );
            }
            if !p.send_in_dm && p.prompt_channel_id.is_none() {
                return Err("prompt_channel_id is required when send_in_dm is false".into());
            }
            if p.method_for_age(p.challenge_below_age_days as i64 + 1)
                .is_none()
                && p.enabled
                && p.min_account_age_days > 0
            {
                return Err("challenge_below_age_days must be smaller than min_account_age_days so members can still verify".into());
            }
            Ok(())
        })?,
        "phishing" => {
            if !limits.threat_intel_providers {
                let sb = body
                    .get("use_safe_browsing")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let uh = body
                    .get("use_urlhaus")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if sb || uh {
                    return Err(ApiError::plan_required(
                        "External threat intelligence providers",
                    ));
                }
            }
            parse::<PhishingPolicy>(body, |p| {
                if !(1..=40_320).contains(&p.timeout_minutes) {
                    return Err("timeout_minutes must be between 1 and 40320".into());
                }
                if !(0.1..=1.0).contains(&p.min_confidence_report) {
                    return Err("min_confidence_report must be between 0.1 and 1.0".into());
                }
                let clean = |list: &[String]| {
                    list.iter().all(|d| {
                        !d.trim().is_empty() && d.len() <= 253 && !d.contains(char::is_whitespace)
                    })
                };
                if !clean(&p.lookalike_protected_domains)
                    || !clean(&p.allowlist_domains)
                    || !clean(&p.extra_blocklist)
                {
                    return Err("domain lists must contain bare domains without spaces".into());
                }
                if p.lookalike_protected_domains.len() > 200 || p.extra_blocklist.len() > 500 {
                    return Err("too many domains in list".into());
                }
                Ok(())
            })?
        }
        "impersonation" => parse::<ImpersonationPolicy>(body, |p| {
            if p.similarity_threshold > 4 {
                return Err("similarity_threshold must be at most 4".into());
            }
            if !(3..=32).contains(&p.min_name_length) {
                return Err("min_name_length must be between 3 and 32".into());
            }
            if p.protected_identities.len() > 100 {
                return Err("at most 100 protected identities are allowed".into());
            }
            for identity in &p.protected_identities {
                if identity.label.trim().is_empty() {
                    return Err("every protected identity needs a label".into());
                }
                if identity.names.iter().all(|n| n.trim().is_empty()) {
                    return Err(format!(
                        "identity \"{}\" needs at least one name",
                        identity.label
                    ));
                }
                if identity.names.len() > 20 {
                    return Err(format!(
                        "identity \"{}\" has too many names (max 20)",
                        identity.label
                    ));
                }
            }
            Ok(())
        })?,
        "antibot" => parse::<AntiBotPolicy>(body, |p| {
            if !(0.0..=1.0).contains(&p.min_confidence_for_action) {
                return Err("min_confidence_for_action must be between 0 and 1".into());
            }
            if p.allowlist_user_ids.len() > 500 {
                return Err("at most 500 allowlisted bots".into());
            }
            if p.dangerous_permissions.len() > 50 {
                return Err("too many dangerous permission entries".into());
            }
            Ok(())
        })?,
        "account_security" => parse::<AccountSecurityPolicy>(body, |p| {
            if p.min_account_age_days > 3650 {
                return Err("min_account_age_days must be at most 3650".into());
            }
            if p.auto_quarantine_score < 50 {
                return Err("auto_quarantine_score must be at least 50 so weak signals never trigger quarantine".into());
            }
            let w = &p.weights;
            let all = [
                w.new_account,
                w.no_avatar,
                w.join_burst,
                w.username_similarity,
                w.threat_intel,
                w.previous_incidents,
                w.verification_failed,
                w.unauthorized_bot,
                w.unsafe_bot_permissions,
                w.phishing,
                w.spam,
                w.nuke_signal,
                w.join_leave_churn,
            ];
            if all.iter().any(|v| !v.is_finite() || *v < 0.0 || *v > 100.0) {
                return Err("risk weights must be between 0 and 100".into());
            }
            Ok(())
        })?,
        "moderation" => parse::<ModerationPolicy>(body, |p| {
            guard_engine::moderation::validate_escalation(p)?;
            if p.max_ban_delete_seconds > 604_800 {
                return Err("max_ban_delete_seconds must be at most 604800".into());
            }
            if p.duplicate_action_guard_seconds > 3600 {
                return Err("duplicate_action_guard_seconds must be at most 3600".into());
            }
            Ok(())
        })?,
        other => return Err(ApiError::not_found(format!("Unknown policy key: {other}"))),
    };
    let enabled = normalized
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    Ok((enabled, normalized))
}

pub fn build_router(state: SharedState) -> Router {
    let api = Router::new()
        // Public
        .route("/health", get(health::health))
        .route("/ready", get(health::ready))
        .route("/metrics", get(health::metrics))
        .route("/status", get(health::status))
        // Auth
        .route("/auth/config", get(auth::config))
        .route("/auth/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .route("/auth/dev-login", post(auth::dev_login))
        .route("/auth/me", get(auth::me))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/logout-all", post(auth::logout_all))
        .route("/auth/ws-ticket", post(auth::ws_ticket))
        // User
        .route("/notifications", get(logs::list_notifications))
        .route("/notifications/:id/read", post(logs::read_notification))
        .route(
            "/notifications/read-all",
            post(logs::read_all_notifications),
        )
        // Guild collection
        .route("/guilds", get(guilds::list_guilds))
        .route("/guilds/:guild_id", get(guilds::get_guild))
        .route("/guilds/:guild_id/overview", get(guilds::overview))
        .route("/guilds/:guild_id/analytics", get(guilds::analytics))
        .route(
            "/guilds/:guild_id/settings",
            get(guilds::get_settings).put(guilds::put_settings),
        )
        .route("/guilds/:guild_id/policies", get(guilds::list_policies))
        .route(
            "/guilds/:guild_id/policies/:key",
            get(guilds::get_policy).put(guilds::put_policy),
        )
        .route("/guilds/:guild_id/automod/test", post(guilds::automod_test))
        .route(
            "/guilds/:guild_id/trusted",
            get(guilds::list_trusted).post(guilds::add_trusted),
        )
        .route(
            "/guilds/:guild_id/trusted/:user_id",
            delete(guilds::remove_trusted),
        )
        .route(
            "/guilds/:guild_id/protected",
            get(guilds::list_protected).post(guilds::add_protected),
        )
        .route(
            "/guilds/:guild_id/protected/:kind/:target_id",
            delete(guilds::remove_protected),
        )
        .route(
            "/guilds/:guild_id/exemptions",
            get(guilds::list_exemptions).post(guilds::add_exemption),
        )
        .route(
            "/guilds/:guild_id/exemptions/:kind/:target_id",
            delete(guilds::remove_exemption),
        )
        .route("/guilds/:guild_id/threats", get(guilds::threats))
        .route("/guilds/:guild_id/intel", post(guilds::add_intel))
        .route("/guilds/:guild_id/intel/:id", delete(guilds::delete_intel))
        .route("/guilds/:guild_id/billing", get(guilds::billing))
        .route("/guilds/:guild_id/export", get(guilds::export_data))
        .route("/guilds/:guild_id/data", delete(guilds::delete_data))
        // Detections & incidents
        .route(
            "/guilds/:guild_id/detections",
            get(incidents::list_detections),
        )
        .route(
            "/guilds/:guild_id/incidents",
            get(incidents::list_incidents),
        )
        .route(
            "/guilds/:guild_id/incidents/:id",
            get(incidents::get_incident).patch(incidents::patch_incident),
        )
        .route(
            "/guilds/:guild_id/incidents/:id/export",
            get(incidents::export_incident),
        )
        // Moderation
        .route(
            "/guilds/:guild_id/cases",
            get(moderation::list_cases).post(moderation::create_case),
        )
        .route(
            "/guilds/:guild_id/cases/:id",
            get(moderation::get_case).patch(moderation::patch_case),
        )
        .route(
            "/guilds/:guild_id/cases/:id/notes",
            post(moderation::add_note),
        )
        .route(
            "/guilds/:guild_id/moderation/active",
            get(moderation::active_punishments),
        )
        .route(
            "/guilds/:guild_id/moderation/analytics",
            get(moderation::moderation_analytics),
        )
        .route("/guilds/:guild_id/members", get(moderation::search_members))
        .route(
            "/guilds/:guild_id/members/:user_id",
            get(moderation::member_lookup),
        )
        .route("/guilds/:guild_id/appeals", get(moderation::list_appeals))
        .route(
            "/guilds/:guild_id/appeals/:id/resolve",
            post(moderation::resolve_appeal),
        )
        // Automations
        .route(
            "/guilds/:guild_id/automations",
            get(automation::list_automations).post(automation::create_automation),
        )
        .route(
            "/guilds/:guild_id/automations/test",
            post(automation::test_draft),
        )
        .route(
            "/guilds/:guild_id/automations/executions",
            get(automation::list_executions),
        )
        .route(
            "/guilds/:guild_id/automations/:id",
            get(automation::get_automation)
                .put(automation::update_automation)
                .delete(automation::delete_automation),
        )
        .route(
            "/guilds/:guild_id/automations/:id/test",
            post(automation::test_saved),
        )
        // Logs, audit, verification
        .route("/guilds/:guild_id/logs", get(logs::list_logs))
        .route("/guilds/:guild_id/logs/export", get(logs::export_logs))
        .route("/guilds/:guild_id/audit", get(logs::list_audit))
        .route(
            "/guilds/:guild_id/verification",
            get(logs::verification_overview),
        )
        .route(
            "/guilds/:guild_id/verification/records",
            get(logs::verification_records),
        )
        // AI assistant
        .route("/guilds/:guild_id/ai", post(crate::ai::assistant))
        // WebSocket
        .route("/ws", get(ws::ws_handler))
        .with_state(state.clone());

    let mut cors = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            HeaderName::from_static("x-csrf-token"),
            header::AUTHORIZATION,
        ])
        .allow_credentials(true);
    if let Ok(origin) = HeaderValue::from_str(state.cfg.web_url.as_str()) {
        cors = cors.allow_origin(AllowOrigin::exact(origin));
    }

    Router::new()
        .nest("/api/v1", api)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::metrics_counter,
        ))
        .layer(axum::middleware::from_fn(middleware::security_headers))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::rate_limit,
        ))
        .layer(TraceLayer::new_for_http())
        .layer(axum::extract::DefaultBodyLimit::max(512 * 1024))
        .layer(cors)
}

#[allow(dead_code)]
pub fn routes_summary() -> Vec<(&'static str, &'static str)> {
    vec![
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/guilds"),
        ("GET", "/api/v1/guilds/:guild_id/overview"),
        ("GET", "/api/v1/guilds/:guild_id/incidents"),
        ("GET", "/api/v1/ws"),
    ]
}
