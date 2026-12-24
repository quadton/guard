//! Audit logs, notifications, threat intel, retention, export and deletion.

use chrono::{DateTime, Utc};
use guard_core::Page;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::models::*;
use crate::{DbError, DbResult, Store};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RetentionReport {
    pub events_deleted: u64,
    pub detections_deleted: u64,
    pub incidents_deleted: u64,
    pub executions_deleted: u64,
    pub verifications_deleted: u64,
    pub audit_logs_deleted: u64,
    pub sessions_deleted: u64,
    pub guilds_processed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntelSummary {
    pub total: i64,
    pub sources: Vec<SourceCount>,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct SourceCount {
    pub source: String,
    pub count: i64,
}

impl Store {
    // ---------------------------------------------------------- audit logs --
    pub async fn insert_audit_log(
        &self,
        guild_id: Option<i64>,
        actor_id: Option<i64>,
        action: &str,
        target: Option<&str>,
        ip: Option<&str>,
        metadata: &Value,
    ) -> DbResult<()> {
        sqlx::query("INSERT INTO audit_logs (guild_id, actor_id, action, target, ip, metadata) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(guild_id)
            .bind(actor_id)
            .bind(action)
            .bind(target)
            .bind(ip)
            .bind(metadata)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_audit_logs(
        &self,
        guild_id: i64,
        actor_id: Option<i64>,
        paging: Paging,
    ) -> DbResult<Page<AuditLogRow>> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE guild_id = $1 AND ($2::bigint IS NULL OR actor_id = $2)")
            .bind(guild_id)
            .bind(actor_id)
            .fetch_one(&self.pool)
            .await?;
        let items = sqlx::query_as::<_, AuditLogRow>(
            "SELECT * FROM audit_logs WHERE guild_id = $1 AND ($2::bigint IS NULL OR actor_id = $2) ORDER BY created_at DESC LIMIT $3 OFFSET $4",
        )
        .bind(guild_id)
        .bind(actor_id)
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

    // -------------------------------------------------------- notifications --
    pub async fn create_notification(
        &self,
        guild_id: Option<i64>,
        user_id: Option<i64>,
        kind: &str,
        title: &str,
        body: &str,
    ) -> DbResult<NotificationRow> {
        Ok(sqlx::query_as::<_, NotificationRow>(
            "INSERT INTO notifications (guild_id, user_id, kind, title, body) VALUES ($1, $2, $3, $4, $5) RETURNING *",
        )
        .bind(guild_id)
        .bind(user_id)
        .bind(kind)
        .bind(title)
        .bind(body)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn list_notifications(
        &self,
        user_id: i64,
        limit: i64,
    ) -> DbResult<Vec<NotificationRow>> {
        Ok(sqlx::query_as::<_, NotificationRow>(
            "SELECT * FROM notifications WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(user_id)
        .bind(limit.clamp(1, 100))
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn unread_notification_count(&self, user_id: i64) -> DbResult<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM notifications WHERE user_id = $1 AND read_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn mark_notification_read(&self, user_id: i64, id: uuid::Uuid) -> DbResult<bool> {
        let res = sqlx::query("UPDATE notifications SET read_at = COALESCE(read_at, now()) WHERE user_id = $1 AND id = $2").bind(user_id).bind(id).execute(&self.pool).await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_all_notifications_read(&self, user_id: i64) -> DbResult<u64> {
        let res = sqlx::query(
            "UPDATE notifications SET read_at = now() WHERE user_id = $1 AND read_at IS NULL",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    // -------------------------------------------------------- threat intel --
    pub async fn known_bad_indicators(&self) -> DbResult<Vec<String>> {
        let rows = sqlx::query_scalar::<_, String>("SELECT indicator FROM threat_intel WHERE kind IN ('domain', 'url') AND (expires_at IS NULL OR expires_at > now())")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn list_intel(&self, paging: Paging) -> DbResult<Page<IntelRow>> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_intel")
            .fetch_one(&self.pool)
            .await?;
        let items = sqlx::query_as::<_, IntelRow>(
            "SELECT * FROM threat_intel ORDER BY created_at DESC LIMIT $1 OFFSET $2",
        )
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

    pub async fn intel_summary(&self) -> DbResult<IntelSummary> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_intel")
            .fetch_one(&self.pool)
            .await?;
        let sources = sqlx::query_as::<_, SourceCount>("SELECT source, COUNT(*) AS count FROM threat_intel GROUP BY source ORDER BY count DESC").fetch_all(&self.pool).await?;
        Ok(IntelSummary { total, sources })
    }

    pub async fn add_intel(
        &self,
        indicator: &str,
        kind: &str,
        source: &str,
        severity: &str,
        description: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> DbResult<IntelRow> {
        if !matches!(kind, "domain" | "url" | "hash" | "pattern") {
            return Err(DbError::Validation(
                "kind must be domain, url, hash or pattern".into(),
            ));
        }
        let indicator = indicator.trim().trim_matches('.').to_ascii_lowercase();
        if indicator.is_empty() || indicator.len() > 500 {
            return Err(DbError::Validation(
                "indicator must be 1-500 characters".into(),
            ));
        }
        Ok(sqlx::query_as::<_, IntelRow>(
            "INSERT INTO threat_intel (indicator, kind, source, severity, description, expires_at) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (indicator, source) DO UPDATE SET kind = EXCLUDED.kind, severity = EXCLUDED.severity,
               description = EXCLUDED.description, expires_at = EXCLUDED.expires_at
             RETURNING *",
        )
        .bind(&indicator)
        .bind(kind)
        .bind(source)
        .bind(severity)
        .bind(description)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn delete_intel(&self, id: i64) -> DbResult<bool> {
        let res = sqlx::query("DELETE FROM threat_intel WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Threat intel visible to a guild: global entries plus entries that belong
    /// to this guild (`source = 'guild:<id>'`).
    pub async fn list_intel_for_guild(
        &self,
        guild_id: i64,
        paging: Paging,
    ) -> DbResult<Page<IntelRow>> {
        let source = format!("guild:{guild_id}");
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM threat_intel WHERE source = $1 OR source NOT LIKE 'guild:%'",
        )
        .bind(&source)
        .fetch_one(&self.pool)
        .await?;
        let items = sqlx::query_as::<_, IntelRow>(
            "SELECT * FROM threat_intel WHERE source = $1 OR source NOT LIKE 'guild:%' ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(&source)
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

    pub async fn delete_guild_intel(&self, guild_id: i64, id: i64) -> DbResult<bool> {
        let source = format!("guild:{guild_id}");
        let res = sqlx::query("DELETE FROM threat_intel WHERE id = $1 AND source = $2")
            .bind(id)
            .bind(&source)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ------------------------------------------------------- heartbeats --
    /// Upserts a service heartbeat with a TTL. Used by the bot for status pages.
    pub async fn set_heartbeat(
        &self,
        name: &str,
        detail: &Value,
        ttl_seconds: i64,
    ) -> DbResult<()> {
        sqlx::query(
            "INSERT INTO service_heartbeats (name, detail, updated_at, expires_at) VALUES ($1, $2, now(), now() + make_interval(secs => $3))
             ON CONFLICT (name) DO UPDATE SET detail = EXCLUDED.detail, updated_at = now(), expires_at = EXCLUDED.expires_at",
        )
        .bind(name)
        .bind(detail)
        .bind(ttl_seconds.max(5) as f64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns the heartbeat detail when it has not expired.
    pub async fn get_heartbeat(&self, name: &str) -> DbResult<Option<Value>> {
        let row = sqlx::query("SELECT detail FROM service_heartbeats WHERE name = $1 AND (expires_at IS NULL OR expires_at > now())")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.try_get::<Value, _>("detail").unwrap_or(Value::Null)))
    }

    // ------------------------------------------------------------ retention --
    /// Applies each guild's retention days (capped by plan) and purges expired
    /// sessions. Returns the number of deleted rows per table.
    pub async fn run_retention(&self) -> DbResult<RetentionReport> {
        let mut report = RetentionReport::default();
        let rows = sqlx::query(
            "SELECT g.id AS guild_id,
                    LEAST(COALESCE(gs.retention_days, 90), COALESCE(s.plan_max, 30)) AS days
             FROM guilds g
             LEFT JOIN guild_settings gs ON gs.guild_id = g.id
             LEFT JOIN LATERAL (
                SELECT CASE COALESCE(sub.plan, 'free') WHEN 'pro' THEN 180 WHEN 'enterprise' THEN 730 ELSE 30 END AS plan_max
                FROM subscriptions sub WHERE sub.guild_id = g.id
             ) s ON TRUE",
        )
        .fetch_all(&self.pool)
        .await?;
        for row in rows {
            let guild_id: i64 = row.try_get("guild_id")?;
            let days: i32 = row.try_get::<i32, _>("days").unwrap_or(30).max(1);
            report.guilds_processed += 1;
            report.events_deleted += sqlx::query("DELETE FROM security_events WHERE guild_id = $1 AND created_at < now() - make_interval(days => $2)").bind(guild_id).bind(days).execute(&self.pool).await?.rows_affected();
            report.detections_deleted += sqlx::query("DELETE FROM threat_detections WHERE guild_id = $1 AND created_at < now() - make_interval(days => $2)").bind(guild_id).bind(days).execute(&self.pool).await?.rows_affected();
            report.incidents_deleted += sqlx::query("DELETE FROM incidents WHERE guild_id = $1 AND status IN ('resolved', 'false_positive') AND started_at < now() - make_interval(days => $2)").bind(guild_id).bind(days).execute(&self.pool).await?.rows_affected();
            report.executions_deleted += sqlx::query("DELETE FROM automation_executions WHERE guild_id = $1 AND created_at < now() - make_interval(days => $2)").bind(guild_id).bind(days).execute(&self.pool).await?.rows_affected();
            report.verifications_deleted += sqlx::query("DELETE FROM verification_records WHERE guild_id = $1 AND created_at < now() - make_interval(days => $2)").bind(guild_id).bind(days).execute(&self.pool).await?.rows_affected();
            report.audit_logs_deleted += sqlx::query("DELETE FROM audit_logs WHERE guild_id = $1 AND created_at < now() - make_interval(days => $2)").bind(guild_id).bind(days).execute(&self.pool).await?.rows_affected();
        }
        report.sessions_deleted = self.purge_expired_sessions().await?;
        Ok(report)
    }

    // ------------------------------------------------------ export & delete --
    /// Exports all stored data for a guild as a JSON document.
    pub async fn export_guild_data(&self, guild_id: i64) -> DbResult<Value> {
        let guild = self.get_guild(guild_id).await?.ok_or(DbError::NotFound)?;
        let settings = self.get_settings(guild_id).await?;
        let policies = self.list_policies(guild_id).await?;
        let trusted = self.list_trusted_admins(guild_id).await?;
        let protected = self.list_protected_resources(guild_id).await?;
        let exemptions = self.list_exemptions(guild_id).await?;
        let automations = self.list_automations(guild_id).await?;
        let subscription = self.get_subscription(guild_id).await?;
        let cases = sqlx::query_as::<_, ModerationCaseRow>("SELECT * FROM moderation_cases WHERE guild_id = $1 ORDER BY created_at DESC LIMIT 2000").bind(guild_id).fetch_all(&self.pool).await?;
        let appeals = sqlx::query_as::<_, AppealRow>(
            "SELECT * FROM appeals WHERE guild_id = $1 ORDER BY created_at DESC LIMIT 1000",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?;
        let incidents = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE guild_id = $1 ORDER BY started_at DESC LIMIT 1000",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?;
        let detections = sqlx::query_as::<_, DetectionRow>("SELECT * FROM threat_detections WHERE guild_id = $1 ORDER BY created_at DESC LIMIT 3000").bind(guild_id).fetch_all(&self.pool).await?;
        let events = sqlx::query_as::<_, EventRow>(
            "SELECT * FROM security_events WHERE guild_id = $1 ORDER BY created_at DESC LIMIT 5000",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?;
        let verifications = sqlx::query_as::<_, VerificationRecordRow>("SELECT * FROM verification_records WHERE guild_id = $1 ORDER BY created_at DESC LIMIT 1000").bind(guild_id).fetch_all(&self.pool).await?;
        Ok(json!({
            "exported_at": Utc::now(),
            "format": "guard-export-v1",
            "guild": guild,
            "settings": settings,
            "subscription": subscription,
            "policies": policies,
            "trusted_admins": trusted,
            "protected_resources": protected,
            "exemptions": exemptions,
            "automations": automations,
            "cases": cases,
            "appeals": appeals,
            "incidents": incidents,
            "detections": detections,
            "events": events,
            "verifications": verifications,
        }))
    }

    /// Deletes operational data for a guild (logs, detections, incidents, cases,
    /// automations, verification records, notifications). Keeps the guild row,
    /// settings and policies so protection keeps working. Writes an audit entry.
    pub async fn delete_guild_data(
        &self,
        guild_id: i64,
        actor_id: Option<i64>,
    ) -> DbResult<RetentionReport> {
        let mut report = RetentionReport::default();
        let mut tx = self.pool.begin().await?;
        report.events_deleted = sqlx::query("DELETE FROM security_events WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        report.detections_deleted =
            sqlx::query("DELETE FROM threat_detections WHERE guild_id = $1")
                .bind(guild_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        report.incidents_deleted = sqlx::query("DELETE FROM incidents WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        report.executions_deleted =
            sqlx::query("DELETE FROM automation_executions WHERE guild_id = $1")
                .bind(guild_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        report.verifications_deleted =
            sqlx::query("DELETE FROM verification_records WHERE guild_id = $1")
                .bind(guild_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        sqlx::query("DELETE FROM moderation_cases WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM appeals WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM automations WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM notifications WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM member_snapshots WHERE guild_id = $1")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO audit_logs (guild_id, actor_id, action, target, metadata) VALUES ($1, $2, 'data.deleted', $3, $4)")
            .bind(guild_id)
            .bind(actor_id)
            .bind(guild_id.to_string())
            .bind(json!({ "events": report.events_deleted, "detections": report.detections_deleted, "incidents": report.incidents_deleted }))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        report.guilds_processed = 1;
        Ok(report)
    }
}
