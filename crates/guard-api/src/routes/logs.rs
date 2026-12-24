//! Structured logs, export, audit trail, verification overview and notifications.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue};
use axum::response::Response;
use axum::Json;
use guard_core::Plan;
use guard_db::events::EventFilter;
use guard_db::Paging;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AuthCtx;
use crate::error::{ApiError, ApiResult};
use crate::routes::{parse_time, parse_uuid, require_guild};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct EventQuery {
    pub category: Option<String>,
    pub severity: Option<String>,
    pub event_type: Option<String>,
    pub user_id: Option<i64>,
    pub incident_id: Option<String>,
    pub search: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

fn event_filter(q: &EventQuery) -> ApiResult<EventFilter> {
    Ok(EventFilter {
        category: q.category.clone().filter(|s| !s.is_empty()),
        severity: q.severity.clone().filter(|s| !s.is_empty()),
        event_type: q.event_type.clone().filter(|s| !s.is_empty()),
        user_id: q.user_id,
        incident_id: parse_uuid(&q.incident_id)?,
        search: q
            .search
            .clone()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().chars().take(100).collect()),
        from: parse_time(&q.from, false)?,
        to: parse_time(&q.to, true)?,
    })
}

pub async fn list_logs(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let filter = event_filter(&q)?;
    let page = state
        .store
        .list_events(guild_id, &filter, Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "events": page })))
}

fn csv_escape(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[derive(Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
    #[serde(flatten)]
    pub filter: EventQuery,
}

pub async fn export_logs(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    require_guild(&state, &auth, guild_id).await?;
    let filter = event_filter(&q.filter)?;
    let max_rows: i64 = 5000;
    let mut rows = Vec::new();
    let mut offset = 0i64;
    while (rows.len() as i64) < max_rows {
        let page = state
            .store
            .list_events(guild_id, &filter, Paging { limit: 100, offset })
            .await?;
        let fetched = page.items.len();
        rows.extend(page.items);
        if fetched < 100 {
            break;
        }
        offset += 100;
    }
    rows.truncate(max_rows as usize);
    let format = q.format.as_deref().unwrap_or("jsonl");
    let (content_type, filename, body) = if format == "csv" {
        let mut out = String::from("id,guild_id,category,event_type,severity,user_id,actor_id,channel_id,incident_id,message,created_at\n");
        for e in &rows {
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{}\n",
                e.id,
                e.guild_id,
                csv_escape(e.category.as_str()),
                csv_escape(&e.event_type),
                csv_escape(&e.severity),
                e.user_id.map(|v| v.to_string()).unwrap_or_default(),
                e.actor_id.map(|v| v.to_string()).unwrap_or_default(),
                e.channel_id.map(|v| v.to_string()).unwrap_or_default(),
                e.incident_id.map(|v| v.to_string()).unwrap_or_default(),
                csv_escape(&e.message),
                e.created_at.to_rfc3339(),
            ));
        }
        (
            "text/csv; charset=utf-8",
            format!("guard-{guild_id}-logs.csv"),
            out,
        )
    } else {
        let mut out = String::new();
        for e in &rows {
            if let Ok(line) = serde_json::to_string(e) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        (
            "application/x-ndjson; charset=utf-8",
            format!("guard-{guild_id}-logs.jsonl"),
            out,
        )
    };
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub actor_id: Option<i64>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_audit(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let page = state
        .store
        .list_audit_logs(guild_id, q.actor_id, Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "audit": page })))
}

pub async fn verification_overview(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let policy = state.store.policy_config(guild_id, "verification").await?;
    let stats = state.store.verification_stats(guild_id, 30).await?;
    let records = state
        .store
        .list_verifications(guild_id, None, Paging::new(Some(25), Some(0)))
        .await?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    Ok(Json(json!({
        "policy": policy,
        "stats_30d": stats,
        "records": records,
        "plan": { "id": plan.as_str(), "limits": plan.limits() },
    })))
}

#[derive(Deserialize)]
pub struct VerificationQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn verification_records(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<VerificationQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let status = q.status.filter(|s| {
        matches!(
            s.as_str(),
            "pending" | "verified" | "failed" | "expired" | "escalated"
        )
    });
    let page = state
        .store
        .list_verifications(guild_id, status.as_deref(), Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "records": page })))
}

// ---------------------------------------------------------- notifications --
pub async fn list_notifications(
    State(state): State<SharedState>,
    auth: AuthCtx,
) -> ApiResult<Json<Value>> {
    let items = state.store.list_notifications(auth.user.id, 30).await?;
    let unread = state.store.unread_notification_count(auth.user.id).await?;
    Ok(Json(json!({ "items": items, "unread": unread })))
}

pub async fn read_notification(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let ok = state.store.mark_notification_read(auth.user.id, id).await?;
    if !ok {
        return Err(ApiError::not_found("Notification not found."));
    }
    Ok(Json(json!({ "ok": true })))
}

pub async fn read_all_notifications(
    State(state): State<SharedState>,
    auth: AuthCtx,
) -> ApiResult<Json<Value>> {
    let updated = state
        .store
        .mark_all_notifications_read(auth.user.id)
        .await?;
    Ok(Json(json!({ "ok": true, "updated": updated })))
}
