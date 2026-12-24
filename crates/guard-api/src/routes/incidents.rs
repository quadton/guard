//! Threat detections and incident investigation endpoints.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue};
use axum::response::Response;
use axum::Json;
use chrono::Utc;
use guard_db::events::{DetectionFilter, IncidentExport, IncidentFilter, IncidentPatch};
use guard_db::Paging;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AuthCtx;
use crate::error::{ApiError, ApiResult};
use crate::routes::{audit, broadcast, parse_time, parse_uuid, require_guild};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct DetectionQuery {
    pub category: Option<String>,
    pub severity: Option<String>,
    pub user_id: Option<i64>,
    pub incident_id: Option<String>,
    pub execution_status: Option<String>,
    pub search: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_detections(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<DetectionQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let filter = DetectionFilter {
        category: q.category.filter(|s| !s.is_empty()),
        severity: q.severity.filter(|s| !s.is_empty()),
        user_id: q.user_id,
        incident_id: parse_uuid(&q.incident_id)?,
        execution_status: q.execution_status.filter(|s| !s.is_empty()),
        search: q
            .search
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().chars().take(100).collect()),
        from: parse_time(&q.from, false)?,
        to: parse_time(&q.to, true)?,
    };
    let page = state
        .store
        .list_detections(guild_id, &filter, Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "detections": page })))
}

#[derive(Deserialize)]
pub struct IncidentQuery {
    pub status: Option<String>,
    pub category: Option<String>,
    pub search: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_incidents(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<IncidentQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let filter = IncidentFilter {
        status: q.status.filter(|s| !s.is_empty()),
        category: q.category.filter(|s| !s.is_empty()),
        search: q
            .search
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().chars().take(100).collect()),
        from: parse_time(&q.from, false)?,
        to: parse_time(&q.to, true)?,
    };
    let page = state
        .store
        .list_incidents(guild_id, &filter, Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "incidents": page })))
}

pub async fn get_incident(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let incident = state
        .store
        .get_incident(guild_id, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Incident not found."))?;
    let detections = state.store.list_incident_detections(guild_id, id).await?;
    let events = state.store.list_incident_events(guild_id, id, 200).await?;
    let actions = state.store.list_incident_actions(guild_id, id).await?;
    Ok(Json(
        json!({ "incident": incident, "detections": detections, "events": events, "actions": actions }),
    ))
}

#[derive(Deserialize)]
pub struct PatchIncidentBody {
    pub status: Option<String>,
    pub assigned_to: Option<i64>,
    #[serde(default)]
    pub clear_assignee: bool,
    pub resolution_notes: Option<String>,
}

pub async fn patch_incident(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Json(body): Json<PatchIncidentBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let patch = IncidentPatch {
        status: body.status.clone(),
        assigned_to: body.assigned_to,
        clear_assignee: body.clear_assignee,
        resolution_notes: body.resolution_notes.clone(),
        actor_id: Some(auth.user.id),
    };
    let incident = state.store.update_incident(guild_id, id, &patch).await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "incident.updated",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({ "status": incident.status, "assigned_to": incident.assigned_to }),
    )
    .await;
    broadcast(
        &state,
        guild_id,
        "incident.updated",
        json!({ "incident": incident }),
    )
    .await;
    Ok(Json(json!({ "incident": incident })))
}

pub async fn export_incident(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Response> {
    require_guild(&state, &auth, guild_id).await?;
    let export = state.store.export_incident(guild_id, id).await?;
    let format = q.get("format").map(|s| s.as_str()).unwrap_or("json");
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "incident.exported",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({ "format": format }),
    )
    .await;
    let short = &id.to_string()[..8];
    if format == "markdown" || format == "md" {
        let body = render_markdown(&export);
        let mut resp = Response::new(axum::body::Body::from(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/markdown; charset=utf-8"),
        );
        if let Ok(cd) = HeaderValue::from_str(&format!(
            "attachment; filename=\"guard-incident-{short}.md\""
        )) {
            resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
        }
        return Ok(resp);
    }
    let body = serde_json::to_vec_pretty(&export).unwrap_or_default();
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!(
        "attachment; filename=\"guard-incident-{short}.json\""
    )) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

fn render_markdown(export: &IncidentExport) -> String {
    let i = &export.incident;
    let mut out = String::new();
    out.push_str(&format!("# Incident report: {}\n\n", i.title));
    out.push_str(&format!("- **Incident ID:** `{}`\n", i.id));
    out.push_str(&format!("- **Category:** {}\n", i.category));
    out.push_str(&format!("- **Severity:** {}\n", i.severity));
    out.push_str(&format!("- **Status:** {}\n", i.status));
    out.push_str(&format!(
        "- **Risk score:** {}/100 (confidence {:.0}%)\n",
        i.risk_score,
        i.confidence * 100.0
    ));
    out.push_str(&format!(
        "- **Started:** {}\n",
        i.started_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!(
        "- **Last updated:** {}\n",
        i.updated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    if let Some(end) = i.ended_at {
        out.push_str(&format!(
            "- **Ended:** {}\n",
            end.format("%Y-%m-%d %H:%M:%S UTC")
        ));
    }
    out.push_str(&format!(
        "- **Detections:** {}\n- **Affected members (approx.):** {}\n",
        i.detection_count, i.affected_users
    ));
    if let Some(a) = i.assigned_to {
        out.push_str(&format!("- **Assigned to:** {a}\n"));
    }
    out.push_str(&format!(
        "\n## Summary\n\n{}\n",
        if i.summary.is_empty() {
            "No summary recorded."
        } else {
            i.summary.as_str()
        }
    ));
    if let Some(notes) = i.resolution_notes.as_ref().filter(|n| !n.is_empty()) {
        out.push_str(&format!("\n## Resolution notes\n\n{notes}\n"));
    }
    out.push_str("\n## Detections and evidence\n\n");
    if export.detections.is_empty() {
        out.push_str("No detections correlated with this incident.\n");
    }
    for (idx, d) in export.detections.iter().enumerate() {
        out.push_str(&format!("### {}. {} (`{}`)\n\n", idx + 1, d.title, d.kind));
        out.push_str(&format!("- Category: {} | Severity: {} | Confidence: {:.0}% | Risk: {}/100 | Response status: {}\n", d.category, d.severity, d.confidence * 100.0, d.risk_score, d.execution_status));
        out.push_str(&format!(
            "- Time: {}\n",
            d.created_at.format("%Y-%m-%d %H:%M:%S UTC")
        ));
        if let Some(u) = d.user_id {
            out.push_str(&format!("- Member: {u}\n"));
        }
        out.push_str(&format!("\nReason: {}\n\n", d.reason));
        if let Some(ev) = d.evidence.as_array() {
            out.push_str("Evidence:\n");
            for e in ev {
                let kind = e.get("kind").and_then(|v| v.as_str()).unwrap_or("evidence");
                let summary = e.get("summary").and_then(|v| v.as_str()).unwrap_or("");
                out.push_str(&format!("- `{kind}`: {summary}\n"));
            }
            out.push('\n');
        }
        if let Some(rec) = d.recommended.as_array() {
            let labels: Vec<&str> = rec
                .iter()
                .filter_map(|r| r.get("type").and_then(|t| t.as_str()))
                .collect();
            out.push_str(&format!(
                "Recommended response: {}\n\n",
                if labels.is_empty() {
                    "none".to_string()
                } else {
                    labels.join(", ")
                }
            ));
        }
    }
    out.push_str("\n## Investigation timeline\n\n");
    if export.actions.is_empty() && export.events.is_empty() {
        out.push_str("No timeline entries.\n");
    }
    for a in &export.actions {
        out.push_str(&format!(
            "- {} — [{}] {} {}: {}\n",
            a.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
            a.kind,
            a.actor_id
                .map(|u| format!("user {u}"))
                .unwrap_or_else(|| "system".into()),
            a.action,
            a.detail
        ));
    }
    out.push_str("\n## Related security events\n\n");
    for e in &export.events {
        out.push_str(&format!(
            "- {} — [{}] {} ({}) {}\n",
            e.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
            e.category,
            e.event_type,
            e.severity,
            e.message
        ));
    }
    out.push_str(&format!("\n---\nExported by Guard at {}. This report contains stored records and does not guarantee that an unlisted risk is absent.\n", Utc::now().format("%Y-%m-%d %H:%M:%S UTC")));
    out
}
