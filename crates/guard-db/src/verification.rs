//! Verification records and statistics.

use chrono::{DateTime, Utc};
use guard_core::Page;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::models::*;
use crate::{DbError, DbResult, Store};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VerificationStats {
    pub total: i64,
    pub pending: i64,
    pub verified: i64,
    pub failed: i64,
    pub expired: i64,
    pub escalated: i64,
    pub conversion_rate: f64,
    pub avg_completion_seconds: Option<f64>,
}

impl Store {
    /// Starts a verification attempt. Any older pending record for the member
    /// is marked expired so only one challenge is active at a time.
    pub async fn create_verification(
        &self,
        guild_id: i64,
        user_id: i64,
        username: Option<&str>,
        method: &str,
        challenge_hash: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> DbResult<VerificationRecordRow> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE verification_records SET status = 'expired' WHERE guild_id = $1 AND user_id = $2 AND status = 'pending'")
            .bind(guild_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let row = sqlx::query_as::<_, VerificationRecordRow>(
            "INSERT INTO verification_records (guild_id, user_id, username, method, status, challenge_hash, expires_at)
             VALUES ($1, $2, $3, $4, 'pending', $5, $6) RETURNING *",
        )
        .bind(guild_id)
        .bind(user_id)
        .bind(username)
        .bind(method)
        .bind(challenge_hash)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    pub async fn get_verification(
        &self,
        guild_id: i64,
        id: Uuid,
    ) -> DbResult<Option<VerificationRecordRow>> {
        Ok(sqlx::query_as::<_, VerificationRecordRow>(
            "SELECT * FROM verification_records WHERE guild_id = $1 AND id = $2",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn latest_pending_verification(
        &self,
        guild_id: i64,
        user_id: i64,
    ) -> DbResult<Option<VerificationRecordRow>> {
        Ok(sqlx::query_as::<_, VerificationRecordRow>(
            "SELECT * FROM verification_records WHERE guild_id = $1 AND user_id = $2 AND status = 'pending' ORDER BY created_at DESC LIMIT 1",
        )
        .bind(guild_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Updates status and attempts. `completed` sets `completed_at` for terminal states.
    pub async fn set_verification_status(
        &self,
        guild_id: i64,
        id: Uuid,
        status: &str,
        attempts: i32,
    ) -> DbResult<VerificationRecordRow> {
        if !matches!(
            status,
            "pending" | "verified" | "failed" | "expired" | "escalated"
        ) {
            return Err(DbError::Validation("invalid verification status".into()));
        }
        let completed = !matches!(status, "pending");
        sqlx::query_as::<_, VerificationRecordRow>(
            "UPDATE verification_records SET status = $3, attempts = $4,
                completed_at = CASE WHEN $5 THEN now() ELSE completed_at END
             WHERE guild_id = $1 AND id = $2 RETURNING *",
        )
        .bind(guild_id)
        .bind(id)
        .bind(status)
        .bind(attempts)
        .bind(completed)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(DbError::NotFound)
    }

    pub async fn increment_verification_attempt(
        &self,
        guild_id: i64,
        id: Uuid,
    ) -> DbResult<VerificationRecordRow> {
        sqlx::query_as::<_, VerificationRecordRow>(
            "UPDATE verification_records SET attempts = attempts + 1 WHERE guild_id = $1 AND id = $2 RETURNING *",
        )
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(DbError::NotFound)
    }

    /// Marks overdue pending records as expired. Returns affected rows.
    pub async fn expire_overdue_verifications(&self, guild_id: Option<i64>) -> DbResult<u64> {
        let res = match guild_id {
            Some(g) => {
                sqlx::query("UPDATE verification_records SET status = 'expired', completed_at = now() WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at <= now() AND guild_id = $1")
                    .bind(g)
                    .execute(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("UPDATE verification_records SET status = 'expired', completed_at = now() WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at <= now()")
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(res.rows_affected())
    }

    /// Records whose timeout elapsed and that require the kick follow-up.
    pub async fn due_timeout_verifications(
        &self,
        guild_id: i64,
    ) -> DbResult<Vec<VerificationRecordRow>> {
        Ok(sqlx::query_as::<_, VerificationRecordRow>(
            "SELECT * FROM verification_records WHERE guild_id = $1 AND status = 'pending' AND expires_at IS NOT NULL AND expires_at <= now()",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn list_verifications(
        &self,
        guild_id: i64,
        status: Option<&str>,
        paging: Paging,
    ) -> DbResult<Page<VerificationRecordRow>> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM verification_records WHERE guild_id = $1 AND ($2::text IS NULL OR status = $2)")
            .bind(guild_id)
            .bind(status)
            .fetch_one(&self.pool)
            .await?;
        let items = sqlx::query_as::<_, VerificationRecordRow>(
            "SELECT * FROM verification_records WHERE guild_id = $1 AND ($2::text IS NULL OR status = $2) ORDER BY created_at DESC LIMIT $3 OFFSET $4",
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

    pub async fn verification_stats(
        &self,
        guild_id: i64,
        days: i64,
    ) -> DbResult<VerificationStats> {
        let row = sqlx::query(
            "SELECT
                COUNT(*) AS total,
                COUNT(*) FILTER (WHERE status = 'pending') AS pending,
                COUNT(*) FILTER (WHERE status = 'verified') AS verified,
                COUNT(*) FILTER (WHERE status = 'failed') AS failed,
                COUNT(*) FILTER (WHERE status = 'expired') AS expired,
                COUNT(*) FILTER (WHERE status = 'escalated') AS escalated,
                AVG(EXTRACT(EPOCH FROM (completed_at - created_at))) FILTER (WHERE status = 'verified') AS avg_seconds
             FROM verification_records
             WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2)",
        )
        .bind(guild_id)
        .bind(days.clamp(1, 365) as i32)
        .fetch_one(&self.pool)
        .await?;
        let total: i64 = row.try_get("total").unwrap_or(0);
        let verified: i64 = row.try_get("verified").unwrap_or(0);
        let finished = verified
            + row.try_get::<i64, _>("failed").unwrap_or(0)
            + row.try_get::<i64, _>("expired").unwrap_or(0);
        Ok(VerificationStats {
            total,
            pending: row.try_get("pending").unwrap_or(0),
            verified,
            failed: row.try_get("failed").unwrap_or(0),
            expired: row.try_get("expired").unwrap_or(0),
            escalated: row.try_get("escalated").unwrap_or(0),
            conversion_rate: if finished > 0 {
                verified as f64 / finished as f64
            } else {
                0.0
            },
            avg_completion_seconds: row.try_get::<Option<f64>, _>("avg_seconds").unwrap_or(None),
        })
    }
}
