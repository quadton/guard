//! Event-driven automation execution.
//!
//! Workflows are loaded per trigger in priority order, planned by the engine
//! (conditions + branching + delays) and executed in a background task so a
//! delayed step never blocks gateway event handling. Every run is recorded as
//! an execution row with per-step results and errors.

use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use guard_core::{Category, SecurityEvent, Severity};
use guard_db::automations::NewExecution;
use guard_db::models::AutomationRow;
use guard_engine::automation::{
    plan_workflow, AutomationContext, PlannedStep, TriggerType, Workflow,
};
use serde_json::{json, Value};
use serenity::all::Context;
use tokio::time::{sleep, Duration};

use crate::actions::{self, MsgCtx};
use crate::state::{emit, GuildBundle, Shared};

/// Per-event data available to automation conditions and actions.
#[derive(Clone, Default)]
pub struct AutoInput {
    pub target_user: Option<i64>,
    pub channel_id: Option<i64>,
    pub message_id: Option<i64>,
    pub account_age_days: Option<i64>,
    pub risk_score: u8,
    pub severity: Severity,
    pub previous_offenses: i64,
    pub user_roles: Vec<i64>,
    pub event: Value,
}

/// Evaluates and runs all enabled workflows bound to `trigger` for a guild.
/// Never fails the caller: problems are logged and recorded on the execution.
pub async fn fire(
    ctx: &Context,
    state: &Shared,
    guild_id: i64,
    bundle: &Arc<GuildBundle>,
    trigger: &str,
    input: AutoInput,
) {
    let Some(trigger_type) = TriggerType::parse(trigger) else {
        tracing::warn!(trigger, "unknown automation trigger");
        return;
    };
    let rows = match state.store.automations_for_trigger(guild_id, trigger).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(guild_id, trigger, error = %e, "could not load automations");
            return;
        }
    };
    if rows.is_empty() {
        return;
    }
    let member_key = input.target_user.unwrap_or(0);
    let now = Utc::now();
    for row in rows {
        if row.cooldown_seconds > 0 {
            let trackers = state.trackers.lock().unwrap();
            if let Some(last) = trackers
                .get(&guild_id)
                .and_then(|t| t.cooldowns.get(&(row.id, member_key)))
            {
                if now.signed_duration_since(*last).num_seconds() < row.cooldown_seconds {
                    tracing::debug!(guild_id, automation = %row.name, "automation skipped: cooldown active");
                    continue;
                }
            }
        }
        let workflow: Workflow = match serde_json::from_value(row.definition.clone()) {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(guild_id, automation = %row.name, error = %e, "stored workflow definition is invalid");
                continue;
            }
        };
        let auto_ctx = AutomationContext {
            guild_id,
            trigger: Some(trigger_type),
            event: input.event.clone(),
            account_age_days: input.account_age_days,
            risk_score: input.risk_score,
            severity: input.severity,
            previous_offenses: input.previous_offenses,
            user_roles: input.user_roles.clone(),
            channel_id: input.channel_id,
        };
        let steps = plan_workflow(&workflow, &auto_ctx);
        if steps.is_empty() {
            tracing::debug!(guild_id, automation = %row.name, trigger, "workflow matched but no step applies to this context");
            continue;
        }
        let ctx = ctx.clone();
        let state = state.clone();
        let bundle = bundle.clone();
        let inp = input.clone();
        let started = Instant::now();
        tokio::spawn(async move {
            run_workflow(
                &ctx, &state, guild_id, &bundle, &row, steps, &auto_ctx, inp, member_key, started,
            )
            .await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_workflow(
    ctx: &Context,
    state: &Shared,
    guild_id: i64,
    bundle: &Arc<GuildBundle>,
    row: &AutomationRow,
    steps: Vec<PlannedStep>,
    auto_ctx: &AutomationContext,
    input: AutoInput,
    member_key: i64,
    started: Instant,
) {
    let msg = MsgCtx {
        message_id: input.message_id,
        channel_id: input.channel_id.or(auto_ctx.channel_id),
    };
    let target = input
        .target_user
        .or_else(|| auto_ctx.event.get("user_id").and_then(|v| v.as_i64()));
    let mut elapsed: u64 = 0;
    let mut executed: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for step in &steps {
        if step.delay_seconds > elapsed {
            let wait = step.delay_seconds - elapsed;
            if wait > 86_400 {
                errors.push(format!(
                    "Step delay of {wait}s exceeds 24 hours; step skipped."
                ));
                continue;
            }
            if wait > 0 {
                sleep(Duration::from_secs(wait)).await;
            }
            elapsed = step.delay_seconds;
        }
        match actions::execute_workflow_action(
            ctx,
            state,
            guild_id,
            bundle,
            &step.action,
            target,
            msg,
        )
        .await
        {
            Ok(detail) => executed.push(format!(
                "[{}] {}",
                step.branch_path,
                detail.chars().take(300).collect::<String>()
            )),
            Err(e) => errors.push(format!(
                "[{}] {}",
                step.branch_path,
                e.chars().take(300).collect::<String>()
            )),
        }
    }

    let status = if errors.is_empty() {
        "succeeded"
    } else if executed.is_empty() {
        "failed"
    } else {
        "partial"
    };
    let duration_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
    let error_text = if errors.is_empty() {
        None
    } else {
        Some(errors.join("; ").chars().take(1500).collect::<String>())
    };
    let record = NewExecution {
        automation_id: row.id,
        guild_id,
        status: status.to_string(),
        dry_run: false,
        trigger_event_id: None,
        result: json!({
            "workflow": row.name,
            "trigger": auto_ctx.trigger.map(|t| t.as_str()),
            "matched": true,
            "steps": steps.len(),
            "executed": executed,
            "errors": errors,
            "target_user": target,
        }),
        error: error_text.clone(),
        duration_ms,
    };
    if let Err(e) = state.store.record_execution(&record).await {
        tracing::warn!(guild_id, automation = %row.name, error = %e, "could not record automation execution");
    }

    // Cooldown starts after a real run for this member.
    if row.cooldown_seconds > 0 {
        let mut trackers = state.trackers.lock().unwrap();
        let entry = trackers.entry(guild_id).or_default();
        if entry.cooldowns.len() > 50_000 {
            let cutoff = Utc::now() - chrono::Duration::hours(24);
            entry.cooldowns.retain(|_, at| *at > cutoff);
        }
        entry.cooldowns.insert((row.id, member_key), Utc::now());
    }

    let severity = if status == "succeeded" {
        Severity::Info
    } else {
        Severity::Medium
    };
    let summary = if status == "succeeded" {
        format!(
            "Automation \"{}\" ran {} step(s) in {} ms.",
            row.name,
            executed.len(),
            duration_ms
        )
    } else {
        format!(
            "Automation \"{}\" finished with status {status}: {}",
            row.name,
            error_text
                .clone()
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect::<String>()
        )
    };
    emit(
        state,
        SecurityEvent::new(guild_id, Category::Automation, "automation.executed", severity, summary)
            .payload(json!({ "automation_id": row.id, "name": row.name, "status": status, "steps": steps.len(), "executed": executed.len(), "errors": errors.len(), "duration_ms": duration_ms })),
    )
    .await;
    state
        .publish(
            guild_id,
            "automation.updated",
            json!({ "id": row.id, "executed": true, "status": status }),
        )
        .await;

    if !errors.is_empty() {
        actions::log_line(
            ctx,
            bundle,
            &format!("Automation failed: {}", row.name),
            &format!(
                "Status: **{status}**\n\n{}",
                errors.join("\n").chars().take(3000).collect::<String>()
            ),
            0xef4444,
        )
        .await;
        if bundle.settings.notifications.automations {
            actions::send_alert(
                ctx,
                bundle,
                "Automation failed",
                &format!(
                    "Workflow **{}** finished with status **{status}**.\n{}",
                    row.name,
                    error_text.unwrap_or_default()
                ),
                0xf59e0b,
            )
            .await;
        }
    }
}
