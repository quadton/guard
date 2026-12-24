//! Aggregated analytics and the dashboard overview, computed from stored rows.

use std::collections::HashMap;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::models::*;
use crate::verification::VerificationStats;
use crate::{DbResult, Store};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewStats {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub member_count: i32,
    pub recent_joins: i64,
    pub threats_detected: i64,
    pub threats_blocked: i64,
    pub detections_24h: i64,
    pub blocked_24h: i64,
    pub active_incidents: i64,
    pub critical_incidents: i64,
    pub moderation_actions: i64,
    pub raid_attempts: i64,
    pub verification: VerificationStats,
    /// healthy | elevated | critical — derived from open incidents and recent detections.
    pub security_status: String,
    /// Posture indicator 0..=100 derived from the stored data (not a guarantee).
    pub security_score: i64,
    pub plan: String,
    pub recent_events: Vec<EventRow>,
    pub open_incidents: Vec<IncidentRow>,
    pub recent_detections: Vec<DetectionRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DailyPoint {
    pub date: String,
    pub detections: i64,
    pub blocked: i64,
    pub events: i64,
    pub moderation: i64,
    pub joins: i64,
    pub verifications: i64,
    pub incidents: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct CategoryCount {
    pub category: String,
    pub count: i64,
    pub blocked: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct SeverityCount {
    pub severity: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct KindCount {
    pub kind: String,
    pub category: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct ActionCount {
    pub action: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AutomationStats {
    pub executions: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub dry_runs: i64,
    pub automated_responses: i64,
    pub avg_duration_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Analytics {
    pub days: i64,
    pub daily: Vec<DailyPoint>,
    pub by_category: Vec<CategoryCount>,
    pub by_severity: Vec<SeverityCount>,
    pub top_kinds: Vec<KindCount>,
    pub moderation_by_action: Vec<ActionCount>,
    pub verification: VerificationStats,
    pub automation: AutomationStats,
    pub incidents_total: i64,
    pub incidents_false_positive: i64,
    pub false_positive_rate: f64,
    pub detection_effectiveness: f64,
}

async fn scalar(pool: &sqlx::PgPool, sql: &str, guild_id: i64, days: i64) -> DbResult<i64> {
    let row = sqlx::query(sql)
        .bind(guild_id)
        .bind(days as i32)
        .fetch_one(pool)
        .await?;
    Ok(row.try_get::<i64, _>(0).unwrap_or(0))
}

impl Store {
    pub async fn overview(&self, guild_id: i64, days: i64) -> DbResult<OverviewStats> {
        let days = days.clamp(1, 90);
        let guild = self.get_guild(guild_id).await?;
        let member_count = guild.as_ref().map(|g| g.member_count).unwrap_or(0);

        let recent_joins: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM security_events WHERE guild_id = $1 AND event_type = 'member_join' AND created_at >= now() - interval '7 days'",
        )
        .bind(guild_id)
        .fetch_one(&self.pool)
        .await?;
        let threats_detected = scalar(&self.pool, "SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let threats_blocked = scalar(&self.pool, "SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND blocked = TRUE AND created_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let detections_24h: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND created_at >= now() - interval '24 hours'").bind(guild_id).fetch_one(&self.pool).await?;
        let blocked_24h: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND blocked = TRUE AND created_at >= now() - interval '24 hours'").bind(guild_id).fetch_one(&self.pool).await?;
        let active_incidents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE guild_id = $1 AND status IN ('open', 'investigating', 'contained')").bind(guild_id).fetch_one(&self.pool).await?;
        let critical_incidents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE guild_id = $1 AND status IN ('open', 'investigating', 'contained') AND severity = 'critical'").bind(guild_id).fetch_one(&self.pool).await?;
        let moderation_actions = scalar(&self.pool, "SELECT COUNT(*) FROM moderation_cases WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let raid_attempts = scalar(&self.pool, "SELECT COUNT(*) FROM incidents WHERE guild_id = $1 AND category = 'anti_raid' AND started_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let verification = self.verification_stats(guild_id, days).await?;
        let plan = self
            .get_subscription(guild_id)
            .await
            .map(|s| s.plan)
            .unwrap_or_else(|_| "free".into());

        let security_status = if critical_incidents > 0 {
            "critical"
        } else if active_incidents > 0 || detections_24h >= 5 {
            "elevated"
        } else {
            "healthy"
        }
        .to_string();
        let blocked_credit = blocked_24h.min(detections_24h);
        let security_score =
            (100 - active_incidents * 5 - critical_incidents * 15 - detections_24h.min(15)
                + blocked_credit)
                .clamp(0, 100);

        let recent_events = self.recent_events(guild_id, 10).await?;
        let open_incidents = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE guild_id = $1 AND status IN ('open', 'investigating', 'contained') ORDER BY started_at DESC LIMIT 5",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?;
        let recent_detections = self.recent_detections(guild_id, 6).await?;

        Ok(OverviewStats {
            guild_id,
            member_count,
            recent_joins,
            threats_detected,
            threats_blocked,
            detections_24h,
            blocked_24h,
            active_incidents,
            critical_incidents,
            moderation_actions,
            raid_attempts,
            verification,
            security_status,
            security_score,
            plan,
            recent_events,
            open_incidents,
            recent_detections,
        })
    }

    pub async fn analytics(&self, guild_id: i64, days: i64) -> DbResult<Analytics> {
        let days = days.clamp(1, 90);
        let today = Utc::now().date_naive();
        let mut map: HashMap<String, DailyPoint> = HashMap::new();
        for i in (0..days).rev() {
            let date = (today - Duration::days(i)).format("%Y-%m-%d").to_string();
            map.insert(
                date.clone(),
                DailyPoint {
                    date,
                    detections: 0,
                    blocked: 0,
                    events: 0,
                    moderation: 0,
                    joins: 0,
                    verifications: 0,
                    incidents: 0,
                },
            );
        }
        let key = |s: String| s;

        // Detections per day.
        let rows = sqlx::query(
            "SELECT to_char(created_at, 'YYYY-MM-DD') AS d, COUNT(*) AS c, COUNT(*) FILTER (WHERE blocked) AS b
             FROM threat_detections WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY 1",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_all(&self.pool)
        .await?;
        for r in rows {
            if let Some(p) = map.get_mut(&key(r.try_get::<String, _>("d").unwrap_or_default())) {
                p.detections = r.try_get("c").unwrap_or(0);
                p.blocked = r.try_get("b").unwrap_or(0);
            }
        }
        // Events per day.
        let rows = sqlx::query("SELECT to_char(created_at, 'YYYY-MM-DD') AS d, COUNT(*) AS c FROM security_events WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY 1")
            .bind(guild_id)
            .bind(days as i32)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            if let Some(p) = map.get_mut(&key(r.try_get::<String, _>("d").unwrap_or_default())) {
                p.events = r.try_get("c").unwrap_or(0);
            }
        }
        // Moderation per day.
        let rows = sqlx::query("SELECT to_char(created_at, 'YYYY-MM-DD') AS d, COUNT(*) AS c FROM moderation_cases WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY 1")
            .bind(guild_id)
            .bind(days as i32)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            if let Some(p) = map.get_mut(&key(r.try_get::<String, _>("d").unwrap_or_default())) {
                p.moderation = r.try_get("c").unwrap_or(0);
            }
        }
        // Joins per day.
        let rows = sqlx::query("SELECT to_char(created_at, 'YYYY-MM-DD') AS d, COUNT(*) AS c FROM security_events WHERE guild_id = $1 AND event_type = 'member_join' AND created_at >= now() - make_interval(days => $2) GROUP BY 1")
            .bind(guild_id)
            .bind(days as i32)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            if let Some(p) = map.get_mut(&key(r.try_get::<String, _>("d").unwrap_or_default())) {
                p.joins = r.try_get("c").unwrap_or(0);
            }
        }
        // Verified per day.
        let rows = sqlx::query("SELECT to_char(completed_at, 'YYYY-MM-DD') AS d, COUNT(*) AS c FROM verification_records WHERE guild_id = $1 AND status = 'verified' AND completed_at >= now() - make_interval(days => $2) GROUP BY 1")
            .bind(guild_id)
            .bind(days as i32)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            if let Some(p) = map.get_mut(&key(r.try_get::<String, _>("d").unwrap_or_default())) {
                p.verifications = r.try_get("c").unwrap_or(0);
            }
        }
        // Incidents per day.
        let rows = sqlx::query("SELECT to_char(started_at, 'YYYY-MM-DD') AS d, COUNT(*) AS c FROM incidents WHERE guild_id = $1 AND started_at >= now() - make_interval(days => $2) GROUP BY 1")
            .bind(guild_id)
            .bind(days as i32)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            if let Some(p) = map.get_mut(&key(r.try_get::<String, _>("d").unwrap_or_default())) {
                p.incidents = r.try_get("c").unwrap_or(0);
            }
        }
        let mut daily: Vec<DailyPoint> = map.into_values().collect();
        daily.sort_by(|a, b| a.date.cmp(&b.date));

        let by_category = sqlx::query_as::<_, CategoryCount>(
            "SELECT category, COUNT(*) AS count, COUNT(*) FILTER (WHERE blocked) AS blocked FROM threat_detections
             WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY category ORDER BY count DESC",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_all(&self.pool)
        .await?;
        let by_severity = sqlx::query_as::<_, SeverityCount>(
            "SELECT severity, COUNT(*) AS count FROM threat_detections
             WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY severity",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_all(&self.pool)
        .await?;
        let top_kinds = sqlx::query_as::<_, KindCount>(
            "SELECT kind, category, COUNT(*) AS count FROM threat_detections
             WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY kind, category ORDER BY count DESC LIMIT 12",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_all(&self.pool)
        .await?;
        let moderation_by_action = sqlx::query_as::<_, ActionCount>(
            "SELECT action, COUNT(*) AS count FROM moderation_cases
             WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2) GROUP BY action ORDER BY count DESC",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_all(&self.pool)
        .await?;

        let verification = self.verification_stats(guild_id, days).await?;

        let row = sqlx::query(
            "SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE status = 'success') AS ok, COUNT(*) FILTER (WHERE status = 'failed') AS failed,
                    COUNT(*) FILTER (WHERE dry_run) AS dry, AVG(duration_ms) AS avg_ms
             FROM automation_executions WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2)",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_one(&self.pool)
        .await?;
        let automated_responses = scalar(&self.pool, "SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND execution_status = 'executed' AND created_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let automation = AutomationStats {
            executions: row.try_get("total").unwrap_or(0),
            succeeded: row.try_get("ok").unwrap_or(0),
            failed: row.try_get("failed").unwrap_or(0),
            dry_runs: row.try_get("dry").unwrap_or(0),
            automated_responses,
            avg_duration_ms: row.try_get::<Option<f64>, _>("avg_ms").unwrap_or(None),
        };

        let row = sqlx::query(
            "SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE status = 'false_positive') AS fp
             FROM incidents WHERE guild_id = $1 AND started_at >= now() - make_interval(days => $2)",
        )
        .bind(guild_id)
        .bind(days as i32)
        .fetch_one(&self.pool)
        .await?;
        let incidents_total: i64 = row.try_get("total").unwrap_or(0);
        let incidents_false_positive: i64 = row.try_get("fp").unwrap_or(0);
        let false_positive_rate = if incidents_total > 0 {
            incidents_false_positive as f64 / incidents_total as f64
        } else {
            0.0
        };

        let detected = scalar(&self.pool, "SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND created_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let blocked = scalar(&self.pool, "SELECT COUNT(*) FROM threat_detections WHERE guild_id = $1 AND blocked = TRUE AND created_at >= now() - make_interval(days => $2)", guild_id, days).await?;
        let detection_effectiveness = if detected > 0 {
            blocked as f64 / detected as f64
        } else {
            0.0
        };

        Ok(Analytics {
            days,
            daily,
            by_category,
            by_severity,
            top_kinds,
            moderation_by_action,
            verification,
            automation,
            incidents_total,
            incidents_false_positive,
            false_positive_rate,
            detection_effectiveness,
        })
    }
}
