//! Automation builder endpoints: CRUD, validation, dry-run testing, execution history.

use std::time::Instant;

use axum::extract::{Path, Query, State};
use axum::Json;
use guard_core::Plan;
use guard_db::automations::{AutomationPatch, NewAutomation, NewExecution};
use guard_db::Paging;
use guard_engine::automation::{
    plan_workflow, templates, validate_workflow, AutomationContext, TriggerType, Workflow,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AuthCtx;
use crate::error::{ApiError, ApiResult};
use crate::routes::{audit, broadcast, parse_uuid, require_guild};
use crate::state::SharedState;

fn parse_trigger(v: &Value) -> ApiResult<TriggerType> {
    let name = v
        .as_str()
        .map(|s| s.to_string())
        .or_else(|| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|s| s.to_string())
        })
        .ok_or_else(|| {
            ApiError::bad_request("invalid_trigger", "trigger must be a trigger type string.")
        })?;
    TriggerType::parse(&name).ok_or_else(|| {
        ApiError::bad_request("invalid_trigger", format!("Unknown trigger \"{name}\"."))
    })
}

fn workflow_error(errors: Vec<String>) -> ApiError {
    ApiError::bad_request("invalid_workflow", "The workflow is not valid.")
        .details(json!({ "errors": errors }))
}

fn validate_meta(name: &str, priority: i32, cooldown: i64) -> ApiResult<()> {
    if name.trim().is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "name must be between 1 and 100 characters.",
        ));
    }
    if !(-1000..=1000).contains(&priority) {
        return Err(ApiError::bad_request(
            "invalid_priority",
            "priority must be between -1000 and 1000.",
        ));
    }
    if !(0..=86_400).contains(&cooldown) {
        return Err(ApiError::bad_request(
            "invalid_cooldown",
            "cooldown_seconds must be between 0 and 86400.",
        ));
    }
    Ok(())
}

pub async fn list_automations(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let items = state.store.list_automations(guild_id).await?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let plan = Plan::parse(&subscription.plan);
    Ok(Json(json!({
        "items": items,
        "templates": templates(),
        "count": items.len(),
        "plan": { "id": plan.as_str(), "limits": plan.limits() },
        "triggers": TriggerType::ALL.iter().map(|t| json!({ "type": t.as_str(), "label": t.label() })).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct CreateAutomationBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub cooldown_seconds: i64,
    pub trigger: Value,
    pub definition: Workflow,
}

fn default_true() -> bool {
    true
}
fn default_priority() -> i32 {
    100
}

pub async fn create_automation(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<CreateAutomationBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let limits = Plan::parse(&subscription.plan).limits();
    validate_meta(&body.name, body.priority, body.cooldown_seconds)?;
    if body.description.chars().count() > 500 {
        return Err(ApiError::bad_request(
            "invalid_description",
            "description must be at most 500 characters.",
        ));
    }
    let trigger = parse_trigger(&body.trigger)?;
    if let Err(errors) = validate_workflow(&body.definition, limits.max_workflow_steps) {
        return Err(workflow_error(errors));
    }
    let count = state.store.count_automations(guild_id).await?;
    if count >= limits.max_automations {
        return Err(ApiError::plan_required(&format!(
            "More than {} automations",
            limits.max_automations
        )));
    }
    let new = NewAutomation {
        name: body.name.trim().to_string(),
        description: body.description.trim().to_string(),
        enabled: body.enabled,
        priority: body.priority,
        cooldown_seconds: body.cooldown_seconds,
        trigger: json!({ "type": trigger.as_str() }),
        definition: serde_json::to_value(&body.definition)
            .map_err(|_| ApiError::internal("Could not serialize workflow."))?,
        created_by: Some(auth.user.id),
    };
    let row = state.store.create_automation(guild_id, &new).await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "automation.created",
        Some(&row.id.to_string()),
        auth.ip.as_deref(),
        json!({ "name": row.name, "trigger": trigger.as_str() }),
    )
    .await;
    broadcast(
        &state,
        guild_id,
        "automation.updated",
        json!({ "id": row.id }),
    )
    .await;
    Ok(Json(json!({ "item": row })))
}

pub async fn get_automation(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let row = state
        .store
        .get_automation(guild_id, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Automation not found."))?;
    let executions = state
        .store
        .list_executions(guild_id, Some(id), Paging::new(Some(10), Some(0)))
        .await?;
    Ok(Json(
        json!({ "item": row, "recent_executions": executions.items }),
    ))
}

#[derive(Deserialize)]
pub struct UpdateAutomationBody {
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    pub cooldown_seconds: Option<i64>,
    pub trigger: Option<Value>,
    pub definition: Option<Workflow>,
}

pub async fn update_automation(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Json(body): Json<UpdateAutomationBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let current = state
        .store
        .get_automation(guild_id, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Automation not found."))?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let limits = Plan::parse(&subscription.plan).limits();
    let name = body.name.clone().unwrap_or_else(|| current.name.clone());
    let priority = body.priority.unwrap_or(current.priority);
    let cooldown = body.cooldown_seconds.unwrap_or(current.cooldown_seconds);
    validate_meta(&name, priority, cooldown)?;
    if body
        .description
        .as_ref()
        .is_some_and(|d| d.chars().count() > 500)
    {
        return Err(ApiError::bad_request(
            "invalid_description",
            "description must be at most 500 characters.",
        ));
    }
    let trigger = match &body.trigger {
        Some(v) => Some(json!({ "type": parse_trigger(v)?.as_str() })),
        None => None,
    };
    let definition = match &body.definition {
        Some(wf) => {
            if let Err(errors) = validate_workflow(wf, limits.max_workflow_steps) {
                return Err(workflow_error(errors));
            }
            Some(
                serde_json::to_value(wf)
                    .map_err(|_| ApiError::internal("Could not serialize workflow."))?,
            )
        }
        None => None,
    };
    let patch = AutomationPatch {
        name: Some(name.trim().to_string()),
        description: body.description.as_ref().map(|d| d.trim().to_string()),
        enabled: body.enabled,
        priority: Some(priority),
        cooldown_seconds: Some(cooldown),
        trigger,
        definition,
    };
    let row = state.store.update_automation(guild_id, id, &patch).await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "automation.updated",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({ "enabled": row.enabled }),
    )
    .await;
    broadcast(
        &state,
        guild_id,
        "automation.updated",
        json!({ "id": row.id }),
    )
    .await;
    Ok(Json(json!({ "item": row })))
}

pub async fn delete_automation(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let removed = state.store.delete_automation(guild_id, id).await?;
    if !removed {
        return Err(ApiError::not_found("Automation not found."));
    }
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "automation.deleted",
        Some(&id.to_string()),
        auth.ip.as_deref(),
        json!({}),
    )
    .await;
    broadcast(
        &state,
        guild_id,
        "automation.updated",
        json!({ "id": id, "deleted": true }),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
pub struct TestBody {
    #[serde(default)]
    pub context: Option<Value>,
}

fn build_context(
    raw: Option<Value>,
    guild_id: i64,
    trigger: TriggerType,
) -> ApiResult<AutomationContext> {
    let mut ctx = match raw {
        Some(v) if !v.is_null() => serde_json::from_value::<AutomationContext>(v).map_err(|e| {
            ApiError::bad_request("invalid_context", format!("Invalid test context: {e}"))
        })?,
        _ => AutomationContext::default(),
    };
    ctx.guild_id = guild_id;
    ctx.trigger = Some(trigger);
    Ok(ctx)
}

/// Dry-runs an unsaved workflow from the builder. Never executes actions.
pub async fn test_draft(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let trigger_value = body.get("trigger").cloned().unwrap_or(Value::Null);
    let trigger = parse_trigger(&trigger_value)?;
    let definition_value = body
        .get("definition")
        .cloned()
        .ok_or_else(|| ApiError::bad_request("invalid_workflow", "definition is required."))?;
    let workflow: Workflow = serde_json::from_value(definition_value)
        .map_err(|e| ApiError::bad_request("invalid_workflow", format!("Invalid workflow: {e}")))?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let limits = Plan::parse(&subscription.plan).limits();
    if let Err(errors) = validate_workflow(&workflow, limits.max_workflow_steps) {
        return Err(workflow_error(errors));
    }
    let ctx = build_context(body.get("context").cloned(), guild_id, trigger)?;
    let steps = plan_workflow(&workflow, &ctx);
    Ok(Json(
        json!({ "trigger": trigger.as_str(), "matched": !steps.is_empty(), "steps": steps, "dry_run": true }),
    ))
}

/// Dry-runs a saved automation and records a `dry_run` execution entry.
pub async fn test_saved(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path((guild_id, id)): Path<(i64, Uuid)>,
    Json(body): Json<TestBody>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let row = state
        .store
        .get_automation(guild_id, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Automation not found."))?;
    let trigger = parse_trigger(&row.trigger)?;
    let workflow: Workflow = serde_json::from_value(row.definition.clone()).map_err(|e| {
        ApiError::bad_request(
            "invalid_workflow",
            format!("Stored workflow is invalid: {e}"),
        )
    })?;
    let subscription = state.store.get_subscription(guild_id).await?;
    let limits = Plan::parse(&subscription.plan).limits();
    if let Err(errors) = validate_workflow(&workflow, limits.max_workflow_steps) {
        return Err(workflow_error(errors));
    }
    let ctx = build_context(body.context.clone(), guild_id, trigger)?;
    let started = Instant::now();
    let steps = plan_workflow(&workflow, &ctx);
    let execution = state
        .store
        .record_execution(&NewExecution {
            automation_id: row.id,
            guild_id,
            status: "dry_run".into(),
            dry_run: true,
            trigger_event_id: None,
            result: json!({ "steps": steps, "matched": !steps.is_empty(), "context": ctx }),
            error: None,
            duration_ms: started.elapsed().as_millis() as i32,
        })
        .await?;
    audit(
        &state,
        Some(guild_id),
        Some(auth.user.id),
        "automation.tested",
        Some(&row.id.to_string()),
        auth.ip.as_deref(),
        json!({ "steps": steps.len() }),
    )
    .await;
    Ok(Json(
        json!({ "trigger": trigger.as_str(), "matched": !steps.is_empty(), "steps": steps, "execution": execution, "dry_run": true }),
    ))
}

#[derive(Deserialize)]
pub struct ExecutionQuery {
    pub automation_id: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_executions(
    State(state): State<SharedState>,
    auth: AuthCtx,
    Path(guild_id): Path<i64>,
    Query(q): Query<ExecutionQuery>,
) -> ApiResult<Json<Value>> {
    require_guild(&state, &auth, guild_id).await?;
    let automation_id = parse_uuid(&q.automation_id)?;
    let page = state
        .store
        .list_executions(guild_id, automation_id, Paging::new(q.limit, q.offset))
        .await?;
    Ok(Json(json!({ "executions": page })))
}
