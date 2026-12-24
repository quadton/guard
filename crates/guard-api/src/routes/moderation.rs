//! Moderation Center endpoints: cases, notes, appeals, member lookup, moderator analytics.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::Duration;
use guard_core::policy::ModerationPolicy;
use guard_core::{Category, Severity};
use guard_db::events::{DetectionFilter, EventFilter};
use guard_db::moderation::{CaseFilter, NewCase};
use guard_db::Paging;
use guard_engine::moderation::{canonical_action, is_offense};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AuthCtx;
use crate::error::{ApiError, ApiResult};
use crate::routes::{audit, broadcast, parse_days, parse_time, require_guild, DaysQuery};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct CaseQuery {
    pub target_id: Option<i64>,
    pub moderator_id: Option<i64>,
    pub action: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_cases(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<CaseQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let filter = CaseFilter {
        target_id: q.target_id,
        moderator_id: q.moderator_id,
        action: q.action.filter(|s| !s.is_empty()),
        status: q.status.filter(|s| !s.is_empty()),
        search: q
            .search
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().chars().take(100).collect()),
        from: parse_time(&q.from, false)?,
        to: parse_time(&q.to, true)?,
    };
    let page = state
        .store
        .list_cases(guild_id, &filter, Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "cases": page })))
}

#[derive(Deserialize)]
pub struct CreateCaseBody {
    pub action: String,
    #[serde(with = "guard_core::idstring")]
    pub target_id: i64,
    pub target_username: Option<String>,
    #[serde(default)]
    pub reason: String,
    pub duration_seconds: Option<i64>,
    pub evidence: Option<Value>,
}

pub async fn create_case(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<CreateCaseBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let action = canonical_action(&body.action)
        .ok_or_else(|| ApiError::bad_request("invalid_action", "Unknown moderation action."))?;
    if body.target_id <= 0 {
        return Err(ApiError::bad_request(
            "invalid_target",
            "target_id must be a Discord id.",
        ));
    }
    if body.reason.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "reason must be at most 1000 characters.",
        ));
    }
    if let Some(d) = body.duration_seconds {
        if !(0..=31_536_000).contains(&d) {
            return Err(ApiError::bad_request(
                "invalid_duration",
                "duration_seconds must be between 0 and 31536000.",
            ));
        }
    }
    let expires_at = match (action, body.duration_seconds) {
        ("timeout" | "ban" | "quarantine", Some(d)) if d > 0 => {
            Some(chrono::Utc::now() + Duration::seconds(d))
        }
        _ => None,
    };
    let evidence = match body.evidence {
        Some(v @ Value::Array(_)) | Some(v @ Value::Object(_)) | Some(v @ Value::String(_)) => v,
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_evidence",
                "evidence must be a list, object or text.",
            ))
        }
        None => json!([]),
    };
    let new = NewCase {
        target_id: body.target_id,
        target_username: body
            .target_username
            .as_deref()
            .map(|s| s.chars().take(100).collect()),
        moderator_id: auth.user.id,
        action: action.to_string(),
        reason: body.reason.trim().to_string(),
        duration_seconds: body.duration_seconds,
        evidence,
        expires_at,
    };
    let case = state
        .store
        .create_case(guild_id, &new, is_offense(action))
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "case.created",
        Some(&case.case_number.to_string()),
        auth.ip.as_deref(),
        json!({ "action": case.action, "target_id": case.target_id }),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &guard_core::SecurityEvent::new(guild_id, Category::Moderation, "case_recorded", Severity::Low, format!("Case #{} recorded: {} on {} by {}", case.case_number, case.action, case.target_id, auth.user.username))
                .actor(auth.user.id)
                .user(case.target_id)
                .payload(json!({ "case_id": case.id, "case_number": case.case_number, "action": case.action })),
        )
        .await;
    broadcast(&state, guild_id, "case.created", json!({ "case": case })).await;
    Ok(Json(json!({ "case": case })))
}

pub async fn get_case(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let case = state
        .store
        .get_case(guild_id, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Case not found."))?;
    let notes = state.store.list_case_notes(guild_id, id).await?;
    Ok(Json(json!({ "case": case, "notes": notes })))
}

#[derive(Deserialize)]
pub struct PatchCaseBody {
    pub status: String,
}

pub async fn patch_case(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Json(body): Json<PatchCaseBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let case = state
        .store
        .update_case_status(guild_id, id, &body.status)
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "case.status_updated",
        Some(&case.case_number.to_string()),
        auth.ip.as_deref(),
        json!({ "status": case.status }),
    )
    .await;
    broadcast(&state, guild_id, "case.updated", json!({ "case": case })).await;
    Ok(Json(json!({ "case": case })))
}

#[derive(Deserialize)]
pub struct NoteBody {
    pub content: String,
}

pub async fn add_note(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Json(body): Json<NoteBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let content = body.content.trim();
    if content.is_empty() || content.chars().count() > 2000 {
        return Err(ApiError::bad_request(
            "invalid_note",
            "Note must be between 1 and 2000 characters.",
        ));
    }
    let note = state
        .store
        .add_case_note(guild_id, id, auth.user.id, content)
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "case.note_added",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    Ok(Json(json!({ "note": note })))
}

pub async fn active_punishments(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let items = state.store.list_active_punishments(guild_id, 100).await?;
    Ok(Json(json!({ "items": items })))
}

pub async fn moderation_analytics(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let days = parse_days(q.days, 30);
    let stats = state.store.moderator_stats(guild_id, days).await?;
    let total: i64 = stats.iter().map(|s| s.count).sum();
    let mut by_action: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for s in &stats {
        *by_action.entry(s.action.clone()).or_default() += s.count;
    }
    Ok(Json(json!({
        "days": days,
        "total_cases": total,
        "moderator_stats": stats,
        "by_action": by_action.into_iter().map(|(action, count)| json!({ "action": action, "count": count })).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct MemberSearchQuery {
    pub q: Option<String>,
    pub limit: Option<i64>,
}

pub async fn search_members(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<MemberSearchQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let query =
        q.q.unwrap_or_default()
            .trim()
            .chars()
            .take(80)
            .collect::<String>();
    if query.is_empty() {
        return Ok(Json(json!({ "members": [] })));
    }
    let members = state
        .store
        .search_member_snapshots(guild_id, &query, q.limit.unwrap_or(20).clamp(1, 50))
        .await?;
    Ok(Json(json!({ "members": members })))
}

pub async fn member_lookup(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, user_id)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if user_id <= 0 {
        return Err(ApiError::bad_request("invalid_user", "Invalid user id."));
    }
    let snapshot = state.store.get_member_snapshot(guild_id, user_id).await?;
    let cases = state
        .store
        .list_cases(
            guild_id,
            &CaseFilter {
                target_id: Some(user_id),
                ..Default::default()
            },
            Paging::new(Some(25), Some(0)),
        )
        .await?;
    let detections = state
        .store
        .list_detections(
            guild_id,
            &DetectionFilter {
                user_id: Some(user_id),
                ..Default::default()
            },
            Paging::new(Some(15), Some(0)),
        )
        .await?;
    let events = state
        .store
        .list_events(
            guild_id,
            &EventFilter {
                user_id: Some(user_id),
                ..Default::default()
            },
            Paging::new(Some(15), Some(0)),
        )
        .await?;
    let policy_value = state.store.policy_config(guild_id, "moderation").await?;
    let policy: ModerationPolicy = serde_json::from_value(policy_value).unwrap_or_default();
    let offenses = state
        .store
        .offense_count(guild_id, user_id, policy.escalation_window_days)
        .await?;
    Ok(Json(json!({
        "user_id": user_id.to_string(),
        "snapshot": snapshot,
        "cases": cases,
        "detections": detections,
        "events": events,
        "offenses_in_window": offenses,
        "escalation_window_days": policy.escalation_window_days,
        "active_punishments": cases.items.iter().filter(|c| c.status == "open" && matches!(c.action.as_str(), "timeout" | "ban" | "quarantine")).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct AppealQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_appeals(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<AppealQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let status = q
        .status
        .filter(|s| matches!(s.as_str(), "pending" | "accepted" | "denied"));
    let page = state
        .store
        .list_appeals(guild_id, status.as_deref(), Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "appeals": page })))
}

#[derive(Deserialize)]
pub struct ResolveAppealBody {
    pub decision: String,
    #[serde(default)]
    pub resolution: String,
}

pub async fn resolve_appeal(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Json(body): Json<ResolveAppealBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    if body.resolution.chars().count() > 2000 {
        return Err(ApiError::bad_request(
            "invalid_resolution",
            "resolution must be at most 2000 characters.",
        ));
    }
    let appeal = state
        .store
        .resolve_appeal(
            guild_id,
            id,
            &body.decision,
            body.resolution.trim(),
            auth.user.id,
        )
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "appeal.resolved",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({ "decision": appeal.status }),
    )
    .await;
    let _ = state
        .store
        .insert_event(
            &guard_core::SecurityEvent::new(guild_id, Category::Appeal, "appeal_resolved", Severity::Low, format!("Appeal from {} {}", appeal.user_id, appeal.status)).actor(auth.user.id).user(appeal.user_id).payload(json!({ "appeal_id": appeal.id, "case_id": appeal.case_id, "decision": appeal.status })),
        )
        .await;
    broadcast(
        &state,
        guild_id,
        "appeal.resolved",
        json!({ "appeal": appeal }),
    )
    .await;
    Ok(Json(json!({ "appeal": appeal })))
}
