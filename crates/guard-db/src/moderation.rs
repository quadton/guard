//! Moderation cases, notes, appeals, active punishments and moderator analytics.

use chrono::{DateTime, Utc};
use guard_core::Page;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use crate::models::*;
use crate::{DbError, DbResult, Store};

const OFFENSE_ACTIONS: [&str; 6] = ["warn", "timeout", "kick", "ban", "softban", "quarantine"];

#[derive(Clone, Debug)]
pub struct NewCase {
    pub target_id: i64,
    pub target_username: Option<String>,
    pub moderator_id: i64,
    pub action: String,
    pub reason: String,
    pub duration_seconds: Option<i64>,
    pub evidence: serde_json::Value,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct CaseFilter {
    pub target_id: Option<i64>,
    pub moderator_id: Option<i64>,
    pub action: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct ModeratorStat {
    #[serde(with = "guard_core::idstring")]
    pub moderator_id: i64,
    pub action: String,
    pub count: i64,
}

fn push_case_filters(qb: &mut QueryBuilder<'_, Postgres>, f: &CaseFilter) {
    if let Some(t) = f.target_id {
        qb.push(" AND target_id = ").push_bind(t);
    }
    if let Some(m) = f.moderator_id {
        qb.push(" AND moderator_id = ").push_bind(m);
    }
    if let Some(a) = &f.action {
        qb.push(" AND action = ").push_bind(a.clone());
    }
    if let Some(s) = &f.status {
        qb.push(" AND status = ").push_bind(s.clone());
    }
    if let Some(q) = &f.search {
        let pat = format!("%{q}%");
        qb.push(" AND (reason ILIKE ")
            .push_bind(pat.clone())
            .push(" OR COALESCE(target_username, '') ILIKE ")
            .push_bind(pat.clone())
            .push(" OR action ILIKE ")
            .push_bind(pat.clone())
            .push(" OR CAST(case_number AS TEXT) = ")
            .push_bind(q.trim().trim_start_matches('#').to_string())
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
    /// Creates a case with a per-guild sequential number and computes prior offenses.
    pub async fn create_case(
        &self,
        guild_id: i64,
        new: &NewCase,
        count_as_offense: bool,
    ) -> DbResult<ModerationCaseRow> {
        let mut tx = self.pool.begin().await?;
        let next: i64 = sqlx::query_scalar(
            "INSERT INTO guild_counters (guild_id, name, value) VALUES ($1, 'case', 1)
             ON CONFLICT (guild_id, name) DO UPDATE SET value = guild_counters.value + 1 RETURNING value",
        )
        .bind(guild_id)
        .fetch_one(&mut *tx)
        .await?;

        let previous: i64 = if count_as_offense {
            sqlx::query_scalar("SELECT COUNT(*) FROM moderation_cases WHERE guild_id = $1 AND target_id = $2 AND action = ANY($3)")
                .bind(guild_id)
                .bind(new.target_id)
                .bind(OFFENSE_ACTIONS.map(|s| s.to_string()).to_vec())
                .fetch_one(&mut *tx)
                .await?
        } else {
            0
        };

        let row = sqlx::query_as::<_, ModerationCaseRow>(
            "INSERT INTO moderation_cases (guild_id, case_number, target_id, target_username, moderator_id, action, reason,
                duration_seconds, evidence, previous_offenses, status, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'open', $11) RETURNING *",
        )
        .bind(guild_id)
        .bind(next as i32)
        .bind(new.target_id)
        .bind(&new.target_username)
        .bind(new.moderator_id)
        .bind(&new.action)
        .bind(&new.reason)
        .bind(new.duration_seconds)
        .bind(&new.evidence)
        .bind(previous as i32)
        .bind(new.expires_at)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    pub async fn get_case(&self, guild_id: i64, id: Uuid) -> DbResult<Option<ModerationCaseRow>> {
        Ok(sqlx::query_as::<_, ModerationCaseRow>(
            "SELECT * FROM moderation_cases WHERE guild_id = $1 AND id = $2",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn get_case_by_number(
        &self,
        guild_id: i64,
        case_number: i32,
    ) -> DbResult<Option<ModerationCaseRow>> {
        Ok(sqlx::query_as::<_, ModerationCaseRow>(
            "SELECT * FROM moderation_cases WHERE guild_id = $1 AND case_number = $2",
        )
        .bind(guild_id)
        .bind(case_number)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn list_cases(
        &self,
        guild_id: i64,
        filter: &CaseFilter,
        paging: Paging,
    ) -> DbResult<Page<ModerationCaseRow>> {
        let mut cq: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT COUNT(*) FROM moderation_cases WHERE guild_id = ");
        cq.push_bind(guild_id);
        push_case_filters(&mut cq, filter);
        let total: i64 = cq.build_query_scalar().fetch_one(&self.pool).await?;

        let mut q: QueryBuilder<'_, Postgres> =
            QueryBuilder::new("SELECT * FROM moderation_cases WHERE guild_id = ");
        q.push_bind(guild_id);
        push_case_filters(&mut q, filter);
        q.push(" ORDER BY created_at DESC LIMIT ")
            .push_bind(paging.limit)
            .push(" OFFSET ")
            .push_bind(paging.offset);
        let items = q
            .build_query_as::<ModerationCaseRow>()
            .fetch_all(&self.pool)
            .await?;
        Ok(Page {
            items,
            total,
            limit: paging.limit,
            offset: paging.offset,
        })
    }

    pub async fn update_case_status(
        &self,
        guild_id: i64,
        id: Uuid,
        status: &str,
    ) -> DbResult<ModerationCaseRow> {
        if !matches!(
            status,
            "open" | "resolved" | "appealed" | "overturned" | "expired"
        ) {
            return Err(DbError::Validation("invalid case status".into()));
        }
        sqlx::query_as::<_, ModerationCaseRow>(
            "UPDATE moderation_cases SET status = $3 WHERE guild_id = $1 AND id = $2 RETURNING *",
        )
        .bind(guild_id)
        .bind(id)
        .bind(status)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(DbError::NotFound)
    }

    pub async fn add_case_note(
        &self,
        guild_id: i64,
        case_id: Uuid,
        author_id: i64,
        content: &str,
    ) -> DbResult<CaseNoteRow> {
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM moderation_cases WHERE guild_id = $1 AND id = $2")
                .bind(guild_id)
                .bind(case_id)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_none() {
            return Err(DbError::NotFound);
        }
        Ok(sqlx::query_as::<_, CaseNoteRow>(
            "INSERT INTO case_notes (case_id, author_id, content) VALUES ($1, $2, $3) RETURNING *",
        )
        .bind(case_id)
        .bind(author_id)
        .bind(content)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn list_case_notes(
        &self,
        guild_id: i64,
        case_id: Uuid,
    ) -> DbResult<Vec<CaseNoteRow>> {
        Ok(sqlx::query_as::<_, CaseNoteRow>(
            "SELECT n.* FROM case_notes n JOIN moderation_cases c ON c.id = n.case_id
             WHERE n.case_id = $1 AND c.guild_id = $2 ORDER BY n.created_at, n.id",
        )
        .bind(case_id)
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Open punishments that have not expired (timeouts, bans, quarantines).
    pub async fn list_active_punishments(
        &self,
        guild_id: i64,
        limit: i64,
    ) -> DbResult<Vec<ModerationCaseRow>> {
        Ok(sqlx::query_as::<_, ModerationCaseRow>(
            "SELECT * FROM moderation_cases WHERE guild_id = $1 AND status = 'open'
               AND action IN ('timeout', 'ban', 'quarantine') AND (expires_at IS NULL OR expires_at > now())
             ORDER BY created_at DESC LIMIT $2",
        )
        .bind(guild_id)
        .bind(limit.clamp(1, 100))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Number of offense cases for a member inside the escalation window.
    pub async fn offense_count(
        &self,
        guild_id: i64,
        target_id: i64,
        window_days: u32,
    ) -> DbResult<i64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS c FROM moderation_cases WHERE guild_id = $1 AND target_id = $2 AND action = ANY($3)
               AND status <> 'overturned' AND created_at >= now() - make_interval(days => $4)",
        )
        .bind(guild_id)
        .bind(target_id)
        .bind(OFFENSE_ACTIONS.map(|s| s.to_string()).to_vec())
        .bind(window_days as i32)
        .fetch_one(&self.pool)
        .await?;
        use sqlx::Row;
        Ok(row.try_get::<i64, _>("c").unwrap_or(0))
    }

    /// Duplicate-action guard for automated moderation.
    pub async fn has_recent_automated_action(
        &self,
        guild_id: i64,
        target_id: i64,
        action: &str,
        within_seconds: i64,
    ) -> DbResult<bool> {
        let row = sqlx::query(
            "SELECT 1 FROM moderation_cases WHERE guild_id = $1 AND target_id = $2 AND action = $3 AND status = 'open'
               AND created_at >= now() - make_interval(secs => $4) LIMIT 1",
        )
        .bind(guild_id)
        .bind(target_id)
        .bind(action)
        .bind(within_seconds.max(0) as f64)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    pub async fn moderator_stats(&self, guild_id: i64, days: i64) -> DbResult<Vec<ModeratorStat>> {
        let rows = sqlx::query_as::<_, ModeratorStat>(
            "SELECT moderator_id, action, COUNT(*) AS count FROM moderation_cases
             WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2)
             GROUP BY moderator_id, action ORDER BY count DESC",
        )
        .bind(guild_id)
        .bind(days.clamp(1, 365) as i32)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    // ------------------------------------------------------------- appeals --
    pub async fn create_appeal(
        &self,
        guild_id: i64,
        case_id: Option<Uuid>,
        user_id: i64,
        username: Option<&str>,
        reason: &str,
    ) -> DbResult<AppealRow> {
        if let Some(cid) = case_id {
            let exists: Option<i32> = sqlx::query_scalar(
                "SELECT 1 FROM moderation_cases WHERE guild_id = $1 AND id = $2",
            )
            .bind(guild_id)
            .bind(cid)
            .fetch_optional(&self.pool)
            .await?;
            if exists.is_none() {
                return Err(DbError::Validation("case not found in this server".into()));
            }
        }
        Ok(sqlx::query_as::<_, AppealRow>(
            "INSERT INTO appeals (guild_id, case_id, user_id, username, reason) VALUES ($1, $2, $3, $4, $5) RETURNING *",
        )
        .bind(guild_id)
        .bind(case_id)
        .bind(user_id)
        .bind(username)
        .bind(reason)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn list_appeals(
        &self,
        guild_id: i64,
        status: Option<&str>,
        paging: Paging,
    ) -> DbResult<Page<AppealRow>> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM appeals WHERE guild_id = $1 AND ($2::text IS NULL OR status = $2)")
            .bind(guild_id)
            .bind(status)
            .fetch_one(&self.pool)
            .await?;
        let items = sqlx::query_as::<_, AppealRow>(
            "SELECT * FROM appeals WHERE guild_id = $1 AND ($2::text IS NULL OR status = $2) ORDER BY created_at DESC LIMIT $3 OFFSET $4",
        )
        .bind(guild_id)
        .bind(status)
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

    pub async fn get_appeal(&self, guild_id: i64, id: Uuid) -> DbResult<Option<AppealRow>> {
        Ok(
            sqlx::query_as::<_, AppealRow>("SELECT * FROM appeals WHERE guild_id = $1 AND id = $2")
                .bind(guild_id)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Resolves an appeal. Accepting an appeal overturns the linked case.
    pub async fn resolve_appeal(
        &self,
        guild_id: i64,
        id: Uuid,
        decision: &str,
        resolution: &str,
        resolved_by: i64,
    ) -> DbResult<AppealRow> {
        if !matches!(decision, "accepted" | "denied") {
            return Err(DbError::Validation(
                "decision must be accepted or denied".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        let appeal = sqlx::query_as::<_, AppealRow>(
            "SELECT * FROM appeals WHERE guild_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DbError::NotFound)?;
        if appeal.status != "pending" {
            return Err(DbError::Validation(
                "appeal has already been resolved".into(),
            ));
        }
        let updated = sqlx::query_as::<_, AppealRow>(
            "UPDATE appeals SET status = $3, resolution = $4, resolved_by = $5, resolved_at = now()
             WHERE guild_id = $1 AND id = $2 RETURNING *",
        )
        .bind(guild_id)
        .bind(id)
        .bind(decision)
        .bind(resolution)
        .bind(resolved_by)
        .fetch_one(&mut *tx)
        .await?;
        if decision == "accepted" {
            if let Some(case_id) = appeal.case_id {
                sqlx::query("UPDATE moderation_cases SET status = 'overturned' WHERE guild_id = $1 AND id = $2").bind(guild_id).bind(case_id).execute(&mut *tx).await?;
            }
        }
        tx.commit().await?;
        Ok(updated)
    }
}
