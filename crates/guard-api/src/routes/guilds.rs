//! Guild overview, analytics, policies, settings, trust lists, intel, billing and data controls.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use guard_core::policy::{
    policy_label, AntiBotPolicy, AutoModPolicy, GuildSettings, PhishingPolicy, POLICY_KEYS,
};
use guard_core::{Category, Plan, SecurityEvent, Severity};
use guard_db::Paging;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthCtx;
use crate::error::{require_confirm, ApiError, ApiResult};
use crate::routes::{
    audit, broadcast, parse_days, parse_time, parse_uuid, require_guild, validate_policy,
    DaysQuery, LimitQuery,
};
use crate::state::SharedState;

pub async fn list_guilds(
    State(state): State<SharedState>,
    auth: AuthCtx,
) -> ApiResult<Json<Value>> {
    let guilds = state.store.list_manageable_guilds(auth.user.id).await?;
    Ok(Json(json!({ "guilds": guilds })))
}

pub async fn get_guild(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let access = require_guild(&state, &auth, guild_id).await?;
    let guild = state.store.get_guild(guild_id).await?;
    let settings = state.store.get_settings(guild_id).await?.to_settings();
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    let policies = state.store.list_policies(guild_id).await?;
    let trusted = state.store.list_trusted_admins(guild_id).await?.len();
    let protected = state.store.list_protected_resources(guild_id).await?.len();
    let exemptions = state.store.list_exemptions(guild_id).await?.len();
    let automations = state.store.count_automations(guild_id).await?;
    Ok(Json(json!({
        "guild": guild,
        "access": access,
        "settings": settings,
        "subscription": subscription,
        "plan": { "id": plan.as_str(), "label": plan.label(), "limits": plan.limits() },
        "policies": policies.iter().map(|p| json!({
            "key": p.policy_key,
            "label": policy_label(&p.policy_key),
            "enabled": p.enabled,
            "updated_at": p.updated_at,
            "updated_by": p.updated_by,
        })).collect::<Vec<_>>(),
        "counts": { "trusted_admins": trusted, "protected_resources": protected, "exemptions": exemptions, "automations": automations },
    })))
}

pub async fn overview(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let stats = state
        .store
        .overview(guild_id, parse_days(q.days, 7))
        .await?;
    Ok(Json(json!({ "overview": stats })))
}

pub async fn analytics(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let limits = Plan::parse(&subscription.plan).limits();
    let days = parse_days(q.days, 30);
    if !limits.extended_analytics && days > 14 {
        return Err(ApiError::plan_required("Analytics beyond 14 days"));
    }
    let data = state.store.analytics(guild_id, days).await?;
    Ok(Json(
        json!({ "analytics": data, "plan": { "id": subscription.plan, "limits": limits } }),
    ))
}

// ---------------------------------------------------------------- policies --
pub async fn list_policies(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let rows = state.store.list_policies(guild_id).await?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|p| {
            json!({
                "key": p.policy_key,
                "label": policy_label(&p.policy_key),
                "enabled": p.enabled,
                "policy": p.config,
                "updated_at": p.updated_at,
                "updated_by": p.updated_by,
            })
        })
        .collect();
    Ok(Json(json!({ "policies": out })))
}

pub async fn get_policy(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, key)): Path<(i64, String)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if !POLICY_KEYS.contains(&key.as_str()) {
        return Err(ApiError::not_found("Unknown policy key."));
    }
    let config = state.store.policy_config(guild_id, &key).await?;
    let enabled = config
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let row = state.store.get_policy(guild_id, &key).await?;
    Ok(Json(json!({
        "key": key,
        "label": policy_label(&key),
        "enabled": enabled,
        "policy": config,
        "updated_at": row.as_ref().map(|r| r.updated_at),
        "updated_by": row.as_ref().and_then(|r| r.updated_by),
    })))
}

pub async fn put_policy(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, key)): Path<(i64, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if !POLICY_KEYS.contains(&key.as_str()) {
        return Err(ApiError::not_found("Unknown policy key."));
    }
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    let (enabled, normalized) = validate_policy(&key, body, plan)?;
    let row = state
        .store
        .set_policy(guild_id, &key, enabled, &normalized, Some(auth.user.id))
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "policy.updated",
        Some(&key),
        auth.ip.as_deref(),
        json!({ "enabled": enabled }),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &SecurityEvent::new(
                guild_id,
                Category::ConfigChange,
                "policy_updated",
                Severity::Low,
                format!(
                    "{} policy updated by {}",
                    policy_label(&key),
                    auth.user.username
                ),
            )
            .actor(auth.user.id)
            .payload(json!({ "policy": key, "enabled": enabled })),
        )
        .await;
    broadcast(
        &state,
        guild_id,
        "policy.updated",
        json!({ "key": key, "enabled": enabled }),
    )
    .await;
    Ok(Json(json!({
        "key": key,
        "label": policy_label(&key),
        "enabled": enabled,
        "policy": row.config,
        "updated_at": row.updated_at,
        "updated_by": row.updated_by,
    })))
}

// ---------------------------------------------------------------- automod --
#[derive(Deserialize)]
pub struct AutoModTestBody {
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub nickname: Option<String>,
    /// Optional draft policy to test unsaved rules. Falls back to the stored policy.
    #[serde(default)]
    pub policy: Option<AutoModPolicy>,
}

/// Dry-runs AutoMod rules against sample input. Never executes actions or stores anything.
pub async fn automod_test(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<AutoModTestBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let content: String = body.content.chars().take(4000).collect();
    if content.trim().is_empty() {
        return Err(ApiError::bad_request(
            "invalid_content",
            "content is required for the rule tester.",
        ));
    }
    let policy = match body.policy {
        Some(p) => {
            if let Err(errors) = guard_engine::automod::validate_policy(&p) {
                return Err(ApiError::bad_request(
                    "invalid_policy",
                    "AutoMod rules are not valid.",
                )
                .details(json!({ "errors": errors })));
            }
            p
        }
        None => {
            let raw = state.store.policy_config(guild_id, "automod").await?;
            serde_json::from_value::<AutoModPolicy>(raw).unwrap_or_default()
        }
    };
    let username: String = if body.username.trim().is_empty() {
        "tester".into()
    } else {
        body.username.chars().take(64).collect()
    };
    let nickname: Option<String> = body.nickname.as_ref().map(|s| s.chars().take(64).collect());
    let input = guard_engine::automod::AutoModInput {
        user_id: 0,
        channel_id: 0,
        content: &content,
        username: &username,
        nickname: nickname.as_deref(),
        author_roles: &[],
        attachments: &[],
    };
    let results: Vec<Value> = policy
        .rules
        .iter()
        .map(|rule| {
            let t = guard_engine::automod::test_rule(rule, &input);
            json!({
                "rule_id": t.rule_id,
                "rule_name": t.rule_name,
                "enabled": rule.enabled,
                "matched": t.matched,
                "matched_matchers": t.matched_matchers,
                "reason": t.reason,
                "actions": t.actions.iter().map(|a| a.label()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let detections = guard_engine::automod::evaluate_automod(&policy, &input);
    Ok(Json(json!({
        "policy_enabled": policy.enabled,
        "matched": !detections.is_empty(),
        "detection_count": detections.len(),
        "results": results,
    })))
}

// ---------------------------------------------------------------- settings --
pub async fn get_settings(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let settings = state.store.get_settings(guild_id).await?.to_settings();
    Ok(Json(json!({ "settings": settings })))
}

fn validate_settings(mut s: GuildSettings, plan: Plan) -> ApiResult<GuildSettings> {
    let limits = plan.limits();
    let tz_ok = !s.timezone.is_empty()
        && s.timezone.len() <= 64
        && s.timezone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-'));
    if !tz_ok {
        return Err(ApiError::bad_request(
            "invalid_settings",
            "timezone must be an IANA name such as UTC or Europe/Berlin.",
        ));
    }
    let locale_ok = (2..=10).contains(&s.locale.len())
        && s.locale
            .chars()
            .all(|c| c.is_ascii_alphabetic() || c == '-');
    if !locale_ok {
        return Err(ApiError::bad_request(
            "invalid_settings",
            "locale must be a language code such as en.",
        ));
    }
    if !matches!(
        s.accent_color.as_str(),
        "signal" | "cyan" | "amber" | "violet" | "rose"
    ) {
        return Err(ApiError::bad_request(
            "invalid_settings",
            "accent_color must be signal, cyan, amber, violet or rose.",
        ));
    }
    if s.retention_days < 1 {
        return Err(ApiError::bad_request(
            "invalid_settings",
            "retention_days must be at least 1.",
        ));
    }
    if s.retention_days > limits.max_retention_days {
        return Err(ApiError::plan_required(&format!(
            "Retention beyond {} days",
            limits.max_retention_days
        )));
    }
    for id in [s.log_channel_id, s.alert_channel_id].into_iter().flatten() {
        if id <= 0 {
            return Err(ApiError::bad_request(
                "invalid_settings",
                "channel ids must be positive Discord snowflakes.",
            ));
        }
    }
    s.timezone = s.timezone.trim().to_string();
    s.locale = s.locale.trim().to_lowercase();
    Ok(s)
}

pub async fn put_settings(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<GuildSettings>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    let settings = validate_settings(body, plan)?;
    let row = state.store.update_settings(guild_id, &settings).await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "settings.updated",
        Some(&guild_id.to_string()),
        auth.ip.as_deref(),
        json!({ "retention_days": settings.retention_days, "timezone": settings.timezone }),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &SecurityEvent::new(
                guild_id,
                Category::ConfigChange,
                "settings_updated",
                Severity::Low,
                format!("Server settings updated by {}", auth.user.username),
            )
            .actor(auth.user.id),
        )
        .await;
    broadcast(&state, guild_id, "settings.updated", json!({})).await;
    Ok(Json(
        json!({ "settings": row.to_settings(), "updated_at": row.updated_at }),
    ))
}

// ----------------------------------------------------------------- trusted --
pub async fn list_trusted(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let items = state.store.list_trusted_admins(guild_id).await?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
pub struct AddTrustedBody {
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    #[serde(default)]
    pub note: String,
}

pub async fn add_trusted(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<AddTrustedBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if body.user_id <= 0 {
        return Err(ApiError::bad_request(
            "invalid_user",
            "user_id must be a Discord user id.",
        ));
    }
    if body.note.chars().count() > 300 {
        return Err(ApiError::bad_request(
            "invalid_note",
            "note must be at most 300 characters.",
        ));
    }
    let row = state
        .store
        .add_trusted_admin(guild_id, body.user_id, Some(auth.user.id), body.note.trim())
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "trusted.added",
        Some(&body.user_id.to_string()),
        auth.ip.as_deref(),
        json!({ "note": body.note }),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &SecurityEvent::new(
                guild_id,
                Category::Trust,
                "trusted_admin_added",
                Severity::Low,
                format!(
                    "User {} added to trusted administrators by {}",
                    body.user_id, auth.user.username
                ),
            )
            .actor(auth.user.id)
            .user(body.user_id),
        )
        .await;
    broadcast(&state, guild_id, "trusted.updated", json!({})).await;
    Ok(Json(json!({ "item": row })))
}

pub async fn remove_trusted(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, user_id)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let removed = state.store.remove_trusted_admin(guild_id, user_id).await?;
    if !removed {
        return Err(ApiError::not_found("Trusted administrator not found."));
    }
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "trusted.removed",
        Some(&user_id.to_string()),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &SecurityEvent::new(
                guild_id,
                Category::Trust,
                "trusted_admin_removed",
                Severity::Low,
                format!(
                    "User {} removed from trusted administrators by {}",
                    user_id, auth.user.username
                ),
            )
            .actor(auth.user.id)
            .user(user_id),
        )
        .await;
    broadcast(&state, guild_id, "trusted.updated", json!({})).await;
    Ok(Json(json!({ "ok": true })))
}

// --------------------------------------------------------------- protected --
pub async fn list_protected(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    Ok(Json(
        json!({ "items": state.store.list_protected_resources(guild_id).await? }),
    ))
}

#[derive(Deserialize)]
pub struct AddProtectedBody {
    pub kind: String,
    #[serde(with = "guard_core::idstring")]
    pub target_id: i64,
    #[serde(default)]
    pub label: String,
}

pub async fn add_protected(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<AddProtectedBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if !matches!(
        body.kind.as_str(),
        "role" | "channel" | "category" | "webhook"
    ) {
        return Err(ApiError::bad_request(
            "invalid_kind",
            "kind must be role, channel, category or webhook.",
        ));
    }
    if body.target_id <= 0 || body.label.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "invalid_target",
            "target_id must be a Discord id and label at most 120 characters.",
        ));
    }
    let row = state
        .store
        .add_protected_resource(guild_id, &body.kind, body.target_id, body.label.trim())
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "protected.added",
        Some(&format!("{}:{}", body.kind, body.target_id)),
        auth.ip.as_deref(),
        json!({ "label": body.label }),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &SecurityEvent::new(
                guild_id,
                Category::ConfigChange,
                "protected_resource_added",
                Severity::Low,
                format!(
                    "{} {} registered as protected by {}",
                    body.kind, body.target_id, auth.user.username
                ),
            )
            .actor(auth.user.id),
        )
        .await;
    broadcast(&state, guild_id, "protected.updated", json!({})).await;
    Ok(Json(json!({ "item": row })))
}

pub async fn remove_protected(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, kind, target_id)): Path<(i64, String, i64)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let removed = state
        .store
        .remove_protected_resource(guild_id, &kind, target_id)
        .await?;
    if !removed {
        return Err(ApiError::not_found("Protected resource not found."));
    }
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "protected.removed",
        Some(&format!("{kind}:{target_id}")),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &SecurityEvent::new(
                guild_id,
                Category::ConfigChange,
                "protected_resource_removed",
                Severity::Low,
                format!(
                    "{kind} {target_id} removed from protected resources by {}",
                    auth.user.username
                ),
            )
            .actor(auth.user.id),
        )
        .await;
    broadcast(&state, guild_id, "protected.updated", json!({})).await;
    Ok(Json(json!({ "ok": true })))
}

// -------------------------------------------------------------- exemptions --
pub async fn list_exemptions(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    Ok(Json(
        json!({ "items": state.store.list_exemptions(guild_id).await? }),
    ))
}

#[derive(Deserialize)]
pub struct AddExemptionBody {
    pub kind: String,
    #[serde(with = "guard_core::idstring")]
    pub target_id: i64,
    #[serde(default)]
    pub systems: Vec<String>,
}

const EXEMPTION_SYSTEMS: [&str; 6] = [
    "antispam",
    "automod",
    "impersonation",
    "phishing",
    "antibot",
    "antinuke",
];

pub async fn add_exemption(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<AddExemptionBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if !matches!(body.kind.as_str(), "role" | "channel") {
        return Err(ApiError::bad_request(
            "invalid_kind",
            "kind must be role or channel.",
        ));
    }
    if body.target_id <= 0 {
        return Err(ApiError::bad_request(
            "invalid_target",
            "target_id must be a Discord id.",
        ));
    }
    if body
        .systems
        .iter()
        .any(|s| !EXEMPTION_SYSTEMS.contains(&s.as_str()))
    {
        return Err(ApiError::bad_request("invalid_systems", "systems must be chosen from antispam, automod, impersonation, phishing, antibot, antinuke."));
    }
    let row = state
        .store
        .add_exemption(guild_id, &body.kind, body.target_id, &body.systems)
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "exemption.added",
        Some(&format!("{}:{}", body.kind, body.target_id)),
        auth.ip.as_deref(),
        json!({ "systems": body.systems }),
    )
    .await;
    broadcast(&state, guild_id, "exemptions.updated", json!({})).await;
    Ok(Json(json!({ "item": row })))
}

pub async fn remove_exemption(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, kind, target_id)): Path<(i64, String, i64)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let removed = state
        .store
        .remove_exemption(guild_id, &kind, target_id)
        .await?;
    if !removed {
        return Err(ApiError::not_found("Exemption not found."));
    }
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "exemption.removed",
        Some(&format!("{kind}:{target_id}")),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    broadcast(&state, guild_id, "exemptions.updated", json!({})).await;
    Ok(Json(json!({ "ok": true })))
}

// --------------------------------------------------------- threats & intel --
pub async fn threats(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let summary = state.store.intel_summary().await?;
    let intel = state
        .store
        .list_intel_for_guild(guild_id, Paging::new(Some(100), Some(0)))
        .await?;
    let policy_value = state.store.policy_config(guild_id, "phishing").await?;
    let policy: PhishingPolicy = serde_json::from_value(policy_value.clone()).unwrap_or_default();
    let providers = state.intel.status(&policy);
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    Ok(Json(json!({
        "summary": summary,
        "indicators": intel.items,
        "total": intel.total,
        "providers": providers,
        "policy": policy_value,
        "plan": { "id": plan.as_str(), "limits": plan.limits() },
        "guild_source": format!("guild:{guild_id}"),
    })))
}

#[derive(Deserialize)]
pub struct AddIntelBody {
    pub indicator: String,
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

pub async fn add_intel(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<AddIntelBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if body.description.chars().count() > 500 {
        return Err(ApiError::bad_request(
            "invalid_description",
            "description must be at most 500 characters.",
        ));
    }
    let source = format!("guild:{guild_id}");
    let row = state
        .store
        .add_intel(
            &body.indicator,
            &body.kind,
            &source,
            "high",
            body.description.trim(),
            body.expires_at,
        )
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "intel.added",
        Some(&row.indicator),
        auth.ip.as_deref(),
        json!({ "kind": row.kind }),
    )
    .await;
    broadcast(&state, guild_id, "intel.updated", json!({})).await;
    Ok(Json(json!({ "item": row })))
}

pub async fn delete_intel(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let removed = state.store.delete_guild_intel(guild_id, id).await?;
    if !removed {
        return Err(ApiError::not_found(
            "Indicator not found, or it is a global entry managed by Quadton.",
        ));
    }
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "intel.removed",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    broadcast(&state, guild_id, "intel.updated", json!({})).await;
    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------- billing & data ----
pub async fn billing(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    Ok(Json(json!({
        "subscription": subscription,
        "plan": { "id": plan.as_str(), "label": plan.label(), "limits": plan.limits() },
        "billing_enabled": false,
        "note": "Guard does not process payments in this release. Plans are assigned by Quadton.",
        "tiers": [
            { "id": "free", "label": "Free", "limits": Plan::Free.limits(), "highlights": ["Essential moderation", "Basic anti-raid and anti-spam", "Verification", "Standard structured logging", "Core dashboard"] },
            { "id": "pro", "label": "Pro", "limits": Plan::Pro.limits(), "highlights": ["Advanced anti-raid, anti-nuke and AutoMod", "Threat intelligence providers", "AI security assistant", "Extended automation and analytics (180 day retention)"] },
            { "id": "enterprise", "label": "Enterprise", "limits": Plan::Enterprise.limits(), "highlights": ["730 day retention", "Up to 100 automations and larger workflows", "Priority support from Quadton"] },
        ]
    })))
}

pub async fn export_data(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Response> {
    require_guild(&state, &auth, guild_id).await?;
    let data = state.store.export_guild_data(guild_id).await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "data.exported",
        Some(&guild_id.to_string()),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    let body = serde_json::to_vec_pretty(&data).unwrap_or_default();
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!(
        "attachment; filename=\"guard-{guild_id}-export.json\""
    )) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub struct ConfirmBody {
    pub confirm: Option<Value>,
}

pub async fn delete_data(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<ConfirmBody>,
) -> ApiResult<Response> {
    require_guild(&state, &auth, guild_id).await?;
    require_confirm(body.confirm.as_ref(), "DELETE")?;
    let report = state
        .store
        .delete_guild_data(guild_id, Some(auth.user.id))
        .await?;
    broadcast(&state, guild_id, "data.deleted", json!({})).await;
    Ok((
        StatusCode::OK,
        Json(json!({ "ok": true, "deleted": report })),
    )
        .into_response())
}

#[allow(dead_code)]
pub fn index_of(key: &str) -> Option<usize> {
    POLICY_KEYS.iter().position(|k| *k == key)
}
