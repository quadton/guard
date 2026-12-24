//! Structured security events, detections and incident management.

use chrono::{DateTime, Utc};
use guard_core::{Detection, Page, SecurityEvent, Severity};
use guard_engine::incidents as corr;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use crate::models::*;
use crate::{DbError, DbResult, Store};

#[derive(Clone, Debug, Default)]
pub struct DetectionFilter {
    pub category: Option<String>,
    pub severity: Option<String>,
    pub user_id: Option<i64>,
    pub incident_id: Option<Uuid>,
    pub execution_status: Option<String>,
    pub search: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct IncidentFilter {
    pub status: Option<String>,
    pub category: Option<String>,
    pub search: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct EventFilter {
    pub category: Option<String>,
    pub severity: Option<String>,
    pub event_type: Option<String>,
    pub user_id: Option<i64>,
    pub incident_id: Option<Uuid>,
    pub search: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct IncidentPatch {
    pub status: Option<String>,
    pub assigned_to: Option<i64>,
    pub clear_assignee: bool,
    pub resolution_notes: Option<String>,
    pub actor_id: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncidentExport {
    pub exported_at: DateTime<Utc>,
    pub incident: IncidentRow,
    pub detections: Vec<DetectionRow>,
    pub events: Vec<EventRow>,
    pub actions: Vec<IncidentActionRow>,
}

fn push_detection_filters(qb: &mut QueryBuilder<'_, Postgres>, f: &DetectionFilter) {
    if let Some(c) = &f.category {
        qb.push(" AND category = ").push_bind(c.clone());
    }
    if let Some(s) = &f.severity {
        qb.push(" AND severity = ").push_bind(s.clone());
    }
    if let Some(u) = f.user_id {
        qb.push(" AND user_id = ").push_bind(u);
    }
    if let Some(i) = f.incident_id {
        qb.push(" AND incident_id = ").push_bind(i);
    }
    if let Some(e) = &f.execution_status {
        qb.push(" AND execution_status = ").push_bind(e.clone());
    }
    if let Some(q) = &f.search {
        let pat = format!("%{q}%");
        qb.push(" AND (title ILIKE ")
            .push_bind(pat.clone())
            .push(" OR reason ILIKE ")
            .push_bind(pat.clone())
            .push(" OR kind ILIKE ")
            .push_bind(pat)
            .push(")");
    }
    if let Some(from) = f.from {
        qb.push(" AND created_at >= ").push_bind(from);
    }
    if let Some(to) = f.to {
        qb.push(" AND created_at <= ").push_bind(to);
    }
}

fn push_incident_filters(qb: &mut QueryBuilder<'_, Postgres>, f: &IncidentFilter) {
    if let Some(s) = &f.status {
        qb.push(" AND status = ").push_bind(s.clone());
    }
    if let Some(c) = &f.category {
        qb.push(" AND category = ").push_bind(c.clone());
    }
    if let Some(q) = &f.search {
        let pat = format!("%{q}%");
        qb.push(" AND (title ILIKE ")
            .push_bind(pat.clone())
            .push(" OR summary ILIKE ")
            .push_bind(pat.clone())
            .push(" OR category ILIKE ")
            .push_bind(pat)
            .push(")");
    }
    if let Some(from) = f.from {
        qb.push(" AND started_at >= ").push_bind(from);
    }
    if let Some(to) = f.to {
        qb.push(" AND started_at <= ").push_bind(to);
    }
}

fn push_event_filters(qb: &mut QueryBuilder<'_, Postgres>, f: &EventFilter) {
    if let Some(c) = &f.category {
        qb.push(" AND category = ").push_bind(c.clone());
    }
    if let Some(s) = &f.severity {
        qb.push(" AND severity = ").push_bind(s.clone());
    }
    if let Some(t) = &f.event_type {
        qb.push(" AND event_type = ").push_bind(t.clone());
    }
    if let Some(u) = f.user_id {
        qb.push(" AND (user_id = ")
            .push_bind(u)
            .push(" OR actor_id = ")
            .push_bind(u)
            .push(")");
    }
    if let Some(i) = f.incident_id {
        qb.push(" AND incident_id = ").push_bind(i);
    }
    if let Some(q) = &f.search {
        let pat = format!("%{q}%");
        qb.push(" AND (message ILIKE ")
            .push_bind(pat.clone())
            .push(" OR event_type ILIKE ")
            .push_bind(pat)
            .push(")");
    }
    if let Some(from) = f.from {
        qb.push(" AND created_at >= ").push_bind(from);
    }
    if let Some(to) = f.to {
        qb.push(" AND created_at <= ").push_bind(to);
    }
}

impl Store {
    // ------------------------------------------------------------- events --
    pub async fn insert_event(&self, ev: &SecurityEvent) -> DbResult<Uuid> {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO security_events (guild_id, category, event_type, severity, user_id, actor_id, channel_id, message, payload)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
        )
        .bind(ev.guild_id)
        .bind(ev.category.as_str())
        .bind(&ev.event_type)
        .bind(ev.severity.as_str())
        .bind(ev.user_id)
        .bind(ev.actor_id)
        .bind(ev.channel_id)
        .bind(&ev.message)
        .bind(&ev.payload)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    // --------------------------------------------------------- detections --
    /// Inserts a detection and correlates it with an open incident, creating a
    /// new incident when no related incident is open within the category window.
    pub async fn record_detection(
        &self,
        guild_id: i64,
        det: &Detection,
        execution_status: &str,
    ) -> DbResult<(Uuid, Uuid)> {
        let mut tx = self.pool.begin().await?;
        let window_secs = corr::correlation_window_seconds(det.category);
        let open: Option<IncidentRow> = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE guild_id = $1 AND category = $2 AND status IN ('open', 'investigating')
               AND updated_at >= now() - make_interval(secs => $3)
             ORDER BY started_at DESC LIMIT 1",
        )
        .bind(guild_id)
        .bind(det.category.as_str())
        .bind(window_secs as f64)
        .fetch_optional(&mut *tx)
        .await?;

        let incident_id = match open {
            Some(inc) => {
                let current = Severity::parse(&inc.severity);
                let new_sev = if det.severity > current {
                    det.severity
                } else {
                    current
                };
                sqlx::query(
                    "UPDATE incidents SET detection_count = detection_count + 1, affected_users = affected_users + $2,
                        severity = $3, confidence = GREATEST(confidence, $4), risk_score = GREATEST(risk_score, $5),
                        updated_at = now(), ended_at = NULL WHERE id = $1",
                )
                .bind(inc.id)
                .bind(if det.user_id.is_some() { 1 } else { 0 })
                .bind(new_sev.as_str())
                .bind(det.confidence)
                .bind(det.risk_score as i32)
                .execute(&mut *tx)
                .await?;
                inc.id
            }
            None => {
                let title = corr::title_for(det);
                let summary: String = det.reason.chars().take(500).collect();
                let metadata = serde_json::json!({ "first_detection_kind": det.kind, "first_detection_title": det.title });
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO incidents (guild_id, category, title, summary, severity, confidence, risk_score, detection_count, affected_users, metadata)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9) RETURNING id",
                )
                .bind(guild_id)
                .bind(det.category.as_str())
                .bind(&title)
                .bind(&summary)
                .bind(det.severity.as_str())
                .bind(det.confidence)
                .bind(det.risk_score as i32)
                .bind(if det.user_id.is_some() { 1 } else { 0 })
                .bind(&metadata)
                .fetch_one(&mut *tx)
                .await?
            }
        };

        let evidence =
            serde_json::to_value(&det.evidence).unwrap_or_else(|_| serde_json::json!([]));
        let recommended =
            serde_json::to_value(&det.recommended).unwrap_or_else(|_| serde_json::json!([]));
        let detection_id: Uuid = sqlx::query_scalar(
            "INSERT INTO threat_detections (guild_id, incident_id, category, kind, title, reason, severity, confidence, risk_score,
                evidence, recommended, execution_status, blocked, user_id, channel_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id",
        )
        .bind(guild_id)
        .bind(incident_id)
        .bind(det.category.as_str())
        .bind(&det.kind)
        .bind(&det.title)
        .bind(&det.reason)
        .bind(det.severity.as_str())
        .bind(det.confidence)
        .bind(det.risk_score as i32)
        .bind(&evidence)
        .bind(&recommended)
        .bind(execution_status)
        .bind(det.blocked)
        .bind(det.user_id)
        .bind(det.channel_id)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query("INSERT INTO incident_actions (incident_id, actor_id, kind, action, detail) VALUES ($1, NULL, 'automated', $2, $3)")
            .bind(incident_id)
            .bind(&det.kind)
            .bind(format!("{} — {}", det.title, det.reason.chars().take(400).collect::<String>()))
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok((detection_id, incident_id))
    }

    pub async fn insert_detection_only(
        &self,
        guild_id: i64,
        det: &Detection,
        execution_status: &str,
        incident_id: Option<Uuid>,
    ) -> DbResult<Uuid> {
        let evidence =
            serde_json::to_value(&det.evidence).unwrap_or_else(|_| serde_json::json!([]));
        let recommended =
            serde_json::to_value(&det.recommended).unwrap_or_else(|_| serde_json::json!([]));
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO threat_detections (guild_id, incident_id, category, kind, title, reason, severity, confidence, risk_score,
                evidence, recommended, execution_status, blocked, user_id, channel_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id",
        )
        .bind(guild_id)
        .bind(incident_id)
        .bind(det.category.as_str())
        .bind(&det.kind)
        .bind(&det.title)
        .bind(&det.reason)
        .bind(det.severity.as_str())
        .bind(det.confidence)
        .bind(det.risk_score as i32)
        .bind(&evidence)
        .bind(&recommended)
        .bind(execution_status)
        .bind(det.blocked)
        .bind(det.user_id)
        .bind(det.channel_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn update_detection_execution(
        &self,
        id: Uuid,
        status: &str,
        blocked: bool,
    ) -> DbResult<()> {
        sqlx::query("UPDATE threat_detections SET execution_status = $2, blocked = GREATEST(blocked, $3) WHERE id = $1")
            .bind(id)
            .bind(status)
            .bind(blocked)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_detection(&self, guild_id: i64, id: Uuid) -> DbResult<Option<DetectionRow>> {
        Ok(sqlx::query_as::<_, DetectionRow>(
            "SELECT * FROM threat_detections WHERE guild_id = $1 AND id = $2",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn list_detections(
        &self,
        guild_id: i64,
        filter: &DetectionFilter,
        paging: Paging,
    ) -> DbResult<Page<DetectionRow>> {
        let mut cq: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT COUNT(*) FROM threat_detections WHERE guild_id = ");
        cq.push_bind(guild_id);
        push_detection_filters(&mut cq, filter);
        let total: i64 = cq.build_query_scalar().fetch_one(&self.pool).await?;

        let mut q: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT * FROM threat_detections WHERE guild_id = ");
        q.push_bind(guild_id);
        push_detection_filters(&mut q, filter);
        q.push(" ORDER BY created_at DESC LIMIT ")
            .push_bind(paging.limit)
            .push(" OFFSET ")
            .push_bind(paging.offset);
        let items = q
            .build_query_as::<DetectionRow>()
            .fetch_all(&self.pool)
            .await?;
        Ok(Page {
            items,
            total,
            limit: paging.limit,
            offset: paging.offset,
        })
    }

    /// Recent detections for the overview and the bot.
    pub async fn recent_detections(
        &self,
        guild_id: i64,
        limit: i64,
    ) -> DbResult<Vec<DetectionRow>> {
        Ok(sqlx::query_as::<_, DetectionRow>(
            "SELECT * FROM threat_detections WHERE guild_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(guild_id)
        .bind(limit.clamp(1, 50))
        .fetch_all(&self.pool)
        .await?)
    }

    // ---------------------------------------------------------- incidents --
    pub async fn list_incidents(
        &self,
        guild_id: i64,
        filter: &IncidentFilter,
        paging: Paging,
    ) -> DbResult<Page<IncidentRow>> {
        let mut cq: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT COUNT(*) FROM incidents WHERE guild_id = ");
        cq.push_bind(guild_id);
        push_incident_filters(&mut cq, filter);
        let total: i64 = cq.build_query_scalar().fetch_one(&self.pool).await?;

        let mut q: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT * FROM incidents WHERE guild_id = ");
        q.push_bind(guild_id);
        push_incident_filters(&mut q, filter);
        q.push(" ORDER BY (status IN ('open','investigating')) DESC, started_at DESC LIMIT ")
            .push_bind(paging.limit)
            .push(" OFFSET ")
            .push_bind(paging.offset);
        let items = q
            .build_query_as::<IncidentRow>()
            .fetch_all(&self.pool)
            .await?;
        Ok(Page {
            items,
            total,
            limit: paging.limit,
            offset: paging.offset,
        })
    }

    pub async fn get_incident(&self, guild_id: i64, id: Uuid) -> DbResult<Option<IncidentRow>> {
        Ok(sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE guild_id = $1 AND id = $2",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Applies an administrator's update to an incident and records a timeline entry.
    pub async fn update_incident(
        &self,
        guild_id: i64,
        id: Uuid,
        patch: &IncidentPatch,
    ) -> DbResult<IncidentRow> {
        let mut tx = self.pool.begin().await?;
        let current = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE guild_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DbError::NotFound)?;

        let mut notes: Vec<String> = Vec::new();
        let status = match &patch.status {
            Some(s) => {
                let s = s.trim().to_ascii_lowercase();
                if !matches!(
                    s.as_str(),
                    "open" | "investigating" | "contained" | "resolved" | "false_positive"
                ) {
                    return Err(DbError::Validation("invalid incident status".into()));
                }
                if s != current.status {
                    notes.push(format!("Status changed from {} to {}", current.status, s));
                }
                s
            }
            None => current.status.clone(),
        };
        let assigned_to = if patch.clear_assignee {
            if current.assigned_to.is_some() {
                notes.push("Incident unassigned".into());
            }
            None
        } else if let Some(a) = patch.assigned_to {
            if current.assigned_to != Some(a) {
                notes.push(format!("Assigned to user {a}"));
            }
            Some(a)
        } else {
            current.assigned_to
        };
        let resolution_notes = match &patch.resolution_notes {
            Some(n) => {
                let n = n.trim().to_string();
                if n.chars().count() > 4000 {
                    return Err(DbError::Validation(
                        "resolution notes are too long (max 4000 chars)".into(),
                    ));
                }
                notes.push("Resolution notes updated".into());
                Some(n)
            }
            None => current.resolution_notes.clone(),
        };
        let closed = matches!(status.as_str(), "resolved" | "false_positive");
        let ended_at = if closed {
            current.ended_at.or(Some(Utc::now()))
        } else {
            None
        };

        let updated = sqlx::query_as::<_, IncidentRow>(
            "UPDATE incidents SET status = $3, assigned_to = $4, resolution_notes = $5, ended_at = $6, updated_at = now()
             WHERE guild_id = $1 AND id = $2 RETURNING *",
        )
        .bind(guild_id)
        .bind(id)
        .bind(&status)
        .bind(assigned_to)
        .bind(&resolution_notes)
        .bind(ended_at)
        .fetch_one(&mut *tx)
        .await?;

        for note in &notes {
            sqlx::query("INSERT INTO incident_actions (incident_id, actor_id, kind, action, detail) VALUES ($1, $2, 'administrator', $3, $4)")
                .bind(id)
                .bind(patch.actor_id)
                .bind(note)
                .bind(patch.resolution_notes.clone().unwrap_or_default().chars().take(300).collect::<String>())
                .execute(&mut *tx)
                .await?;
        }
        if notes.is_empty() {
            sqlx::query("INSERT INTO incident_actions (incident_id, actor_id, kind, action, detail) VALUES ($1, $2, 'administrator', 'Incident reviewed', '')")
                .bind(id)
                .bind(patch.actor_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(updated)
    }

    pub async fn add_incident_action(
        &self,
        incident_id: Uuid,
        actor_id: Option<i64>,
        kind: &str,
        action: &str,
        detail: &str,
    ) -> DbResult<()> {
        sqlx::query("INSERT INTO incident_actions (incident_id, actor_id, kind, action, detail) VALUES ($1, $2, $3, $4, $5)")
            .bind(incident_id)
            .bind(actor_id)
            .bind(kind)
            .bind(action)
            .bind(detail)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_incident_actions(
        &self,
        guild_id: i64,
        incident_id: Uuid,
    ) -> DbResult<Vec<IncidentActionRow>> {
        Ok(sqlx::query_as::<_, IncidentActionRow>(
            "SELECT ia.* FROM incident_actions ia JOIN incidents i ON i.id = ia.incident_id
             WHERE ia.incident_id = $1 AND i.guild_id = $2 ORDER BY ia.created_at, ia.id",
        )
        .bind(incident_id)
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn list_incident_detections(
        &self,
        guild_id: i64,
        incident_id: Uuid,
    ) -> DbResult<Vec<DetectionRow>> {
        Ok(sqlx::query_as::<_, DetectionRow>("SELECT * FROM threat_detections WHERE guild_id = $1 AND incident_id = $2 ORDER BY created_at")
            .bind(guild_id)
            .bind(incident_id)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn list_incident_events(
        &self,
        guild_id: i64,
        incident_id: Uuid,
        limit: i64,
    ) -> DbResult<Vec<EventRow>> {
        Ok(sqlx::query_as::<_, EventRow>("SELECT * FROM security_events WHERE guild_id = $1 AND incident_id = $2 ORDER BY created_at LIMIT $3")
            .bind(guild_id)
            .bind(incident_id)
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn export_incident(&self, guild_id: i64, id: Uuid) -> DbResult<IncidentExport> {
        let incident = self
            .get_incident(guild_id, id)
            .await?
            .ok_or(DbError::NotFound)?;
        let detections = self.list_incident_detections(guild_id, id).await?;
        let events = self.list_incident_events(guild_id, id, 500).await?;
        let actions = self.list_incident_actions(guild_id, id).await?;
        Ok(IncidentExport {
            exported_at: Utc::now(),
            incident,
            detections,
            events,
            actions,
        })
    }

    // ------------------------------------------------------------- events --
    pub async fn list_events(
        &self,
        guild_id: i64,
        filter: &EventFilter,
        paging: Paging,
    ) -> DbResult<Page<EventRow>> {
        let mut cq: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT COUNT(*) FROM security_events WHERE guild_id = ");
        cq.push_bind(guild_id);
        push_event_filters(&mut cq, filter);
        let total: i64 = cq.build_query_scalar().fetch_one(&self.pool).await?;

        let mut q: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT * FROM security_events WHERE guild_id = ");
        q.push_bind(guild_id);
        push_event_filters(&mut q, filter);
        q.push(" ORDER BY created_at DESC LIMIT ")
            .push_bind(paging.limit)
            .push(" OFFSET ")
            .push_bind(paging.offset);
        let items = q.build_query_as::<EventRow>().fetch_all(&self.pool).await?;
        Ok(Page {
            items,
            total,
            limit: paging.limit,
            offset: paging.offset,
        })
    }

    pub async fn recent_events(&self, guild_id: i64, limit: i64) -> DbResult<Vec<EventRow>> {
        Ok(sqlx::query_as::<_, EventRow>(
            "SELECT * FROM security_events WHERE guild_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(guild_id)
        .bind(limit.clamp(1, 100))
        .fetch_all(&self.pool)
        .await?)
    }
}
