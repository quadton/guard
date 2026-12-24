//! Automation workflows and execution history.

use chrono::{DateTime, Utc};
use guard_core::Page;
use uuid::Uuid;

use crate::models::*;
use crate::{DbError, DbResult, Store};

#[derive(Clone, Debug)]
pub struct NewAutomation {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub priority: i32,
    pub cooldown_seconds: i64,
    pub trigger: serde_json::Value,
    pub definition: serde_json::Value,
    pub created_by: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct AutomationPatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    pub cooldown_seconds: Option<i64>,
    pub trigger: Option<serde_json::Value>,
    pub definition: Option<serde_json::Value>,
}

#[derive(Clone, Debug)]
pub struct NewExecution {
    pub automation_id: Uuid,
    pub guild_id: i64,
    pub status: String,
    pub dry_run: bool,
    pub trigger_event_id: Option<Uuid>,
    pub result: serde_json::Value,
    pub error: Option<String>,
    pub duration_ms: i32,
}

impl Store {
    pub async fn list_automations(&self, guild_id: i64) -> DbResult<Vec<AutomationRow>> {
        Ok(sqlx::query_as::<_, AutomationRow>(
            "SELECT * FROM automations WHERE guild_id = $1 ORDER BY priority, created_at",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Enabled workflows bound to a trigger, in execution priority order.
    pub async fn automations_for_trigger(
        &self,
        guild_id: i64,
        trigger: &str,
    ) -> DbResult<Vec<AutomationRow>> {
        Ok(sqlx::query_as::<_, AutomationRow>(
            "SELECT * FROM automations WHERE guild_id = $1 AND enabled = TRUE AND trigger->>'type' = $2 ORDER BY priority, created_at",
        )
        .bind(guild_id)
        .bind(trigger)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn get_automation(&self, guild_id: i64, id: Uuid) -> DbResult<Option<AutomationRow>> {
        Ok(sqlx::query_as::<_, AutomationRow>(
            "SELECT * FROM automations WHERE guild_id = $1 AND id = $2",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn count_automations(&self, guild_id: i64) -> DbResult<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM automations WHERE guild_id = $1")
                .bind(guild_id)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn create_automation(
        &self,
        guild_id: i64,
        new: &NewAutomation,
    ) -> DbResult<AutomationRow> {
        Ok(sqlx::query_as::<_, AutomationRow>(
            "INSERT INTO automations (guild_id, name, description, enabled, priority, cooldown_seconds, trigger, definition, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *",
        )
        .bind(guild_id)
        .bind(&new.name)
        .bind(&new.description)
        .bind(new.enabled)
        .bind(new.priority)
        .bind(new.cooldown_seconds)
        .bind(&new.trigger)
        .bind(&new.definition)
        .bind(new.created_by)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn update_automation(
        &self,
        guild_id: i64,
        id: Uuid,
        patch: &AutomationPatch,
    ) -> DbResult<AutomationRow> {
        let current = self
            .get_automation(guild_id, id)
            .await?
            .ok_or(DbError::NotFound)?;
        let row = sqlx::query_as::<_, AutomationRow>(
            "UPDATE automations SET name = $3, description = $4, enabled = $5, priority = $6, cooldown_seconds = $7,
                trigger = $8, definition = $9, updated_at = now()
             WHERE guild_id = $1 AND id = $2 RETURNING *",
        )
        .bind(guild_id)
        .bind(id)
        .bind(patch.name.clone().unwrap_or(current.name))
        .bind(patch.description.clone().unwrap_or(current.description))
        .bind(patch.enabled.unwrap_or(current.enabled))
        .bind(patch.priority.unwrap_or(current.priority))
        .bind(patch.cooldown_seconds.unwrap_or(current.cooldown_seconds))
        .bind(patch.trigger.clone().unwrap_or(current.trigger))
        .bind(patch.definition.clone().unwrap_or(current.definition))
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn delete_automation(&self, guild_id: i64, id: Uuid) -> DbResult<bool> {
        let res = sqlx::query("DELETE FROM automations WHERE guild_id = $1 AND id = $2")
            .bind(guild_id)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn record_execution(&self, new: &NewExecution) -> DbResult<AutomationExecutionRow> {
        Ok(sqlx::query_as::<_, AutomationExecutionRow>(
            "INSERT INTO automation_executions (automation_id, guild_id, status, dry_run, trigger_event_id, result, error, duration_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *",
        )
        .bind(new.automation_id)
        .bind(new.guild_id)
        .bind(&new.status)
        .bind(new.dry_run)
        .bind(new.trigger_event_id)
        .bind(&new.result)
        .bind(&new.error)
        .bind(new.duration_ms)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn list_executions(
        &self,
        guild_id: i64,
        automation_id: Option<Uuid>,
        paging: Paging,
    ) -> DbResult<Page<AutomationExecutionRow>> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automation_executions WHERE guild_id = $1 AND ($2::uuid IS NULL OR automation_id = $2)")
            .bind(guild_id)
            .bind(automation_id)
            .fetch_one(&self.pool)
            .await?;
        let items = sqlx::query_as::<_, AutomationExecutionRow>(
            "SELECT * FROM automation_executions WHERE guild_id = $1 AND ($2::uuid IS NULL OR automation_id = $2)
             ORDER BY created_at DESC LIMIT $3 OFFSET $4",
        )
        .bind(guild_id)
        .bind(automation_id)
        .bind(paging.limit)
        .bind(paging.offset)
        .fetch_all(&self.pool)
        .await?;
        Ok(Page {
            items,
            total,
            limit: paging.limit,
            offset: paging.offset,
        })
    }

    /// Timestamp of the latest non-dry-run execution, used for cooldown checks.
    pub async fn last_real_execution(
        &self,
        automation_id: Uuid,
    ) -> DbResult<Option<DateTime<Utc>>> {
        Ok(sqlx::query_scalar("SELECT created_at FROM automation_executions WHERE automation_id = $1 AND dry_run = FALSE ORDER BY created_at DESC LIMIT 1")
            .bind(automation_id)
            .fetch_optional(&self.pool)
            .await?)
    }
}
