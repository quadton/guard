//! Guilds, settings, policies, trusted admins, protected resources and exemptions.

use guard_core::policy::{
    default_policy_config, default_policy_enabled, GuildSettings, POLICY_KEYS,
};
use serde_json::Value;
use sqlx::Row;

use crate::models::*;
use crate::{DbError, DbResult, Store};

impl Store {
    /// Creates or refreshes a guild row and ensures settings, subscription and
    /// default policy rows exist. Called by the bot on join/startup and by the
    /// dev seed tool.
    pub async fn ensure_guild(
        &self,
        guild_id: i64,
        name: &str,
        icon: Option<&str>,
        owner_id: Option<i64>,
        member_count: i32,
    ) -> DbResult<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO guilds (id, name, icon, owner_id, member_count) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, icon = EXCLUDED.icon,
               owner_id = COALESCE(EXCLUDED.owner_id, guilds.owner_id), member_count = EXCLUDED.member_count, updated_at = now()",
        )
        .bind(guild_id)
        .bind(name)
        .bind(icon)
        .bind(owner_id)
        .bind(member_count)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO guild_settings (guild_id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO subscriptions (guild_id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(guild_id)
            .execute(&mut *tx)
            .await?;
        for key in POLICY_KEYS {
            let config = default_policy_config(key).unwrap_or_else(|| serde_json::json!({}));
            let enabled = default_policy_enabled(key);
            sqlx::query(
                "INSERT INTO security_policies (guild_id, policy_key, enabled, config) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (guild_id, policy_key) DO NOTHING",
            )
            .bind(guild_id)
            .bind(key)
            .bind(enabled)
            .bind(&config)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Updates cached metadata and marks the bot present for cached user guild lists.
    pub async fn refresh_guild_meta(
        &self,
        guild_id: i64,
        name: &str,
        icon: Option<&str>,
        member_count: i32,
    ) -> DbResult<()> {
        sqlx::query("UPDATE guilds SET name = $2, icon = COALESCE($3, icon), member_count = $4, updated_at = now() WHERE id = $1")
            .bind(guild_id)
            .bind(name)
            .bind(icon)
            .bind(member_count)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn update_member_count(&self, guild_id: i64, member_count: i32) -> DbResult<()> {
        sqlx::query("UPDATE guilds SET member_count = $2, updated_at = now() WHERE id = $1")
            .bind(guild_id)
            .bind(member_count)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Marks whether Guard is installed in each cached guild for a user.
    pub async fn refresh_user_guild_presence(&self, user_id: i64) -> DbResult<()> {
        sqlx::query(
            "UPDATE user_guilds ug SET bot_present = EXISTS (SELECT 1 FROM guilds g WHERE g.id = ug.guild_id), updated_at = now()
             WHERE ug.user_id = $1",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Marks the bot as present/absent for every cached user guild row.
    pub async fn set_guild_bot_present(&self, guild_id: i64, present: bool) -> DbResult<()> {
        sqlx::query(
            "UPDATE user_guilds SET bot_present = $2, updated_at = now() WHERE guild_id = $1",
        )
        .bind(guild_id)
        .bind(present)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_guild(&self, guild_id: i64) -> DbResult<Option<GuildRow>> {
        Ok(
            sqlx::query_as::<_, GuildRow>("SELECT * FROM guilds WHERE id = $1")
                .bind(guild_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Guilds where Guard is installed, for bot startup and health reporting.
    pub async fn list_installed_guilds(&self) -> DbResult<Vec<GuildRow>> {
        Ok(
            sqlx::query_as::<_, GuildRow>("SELECT * FROM guilds ORDER BY id")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Guilds the user can administer (owner, Administrator or Manage Guild)
    /// where Guard is installed.
    pub async fn list_manageable_guilds(&self, user_id: i64) -> DbResult<Vec<UserGuildRow>> {
        Ok(sqlx::query_as::<_, UserGuildRow>(
            "SELECT ug.user_id, ug.guild_id, COALESCE(g.name, ug.name) AS name, COALESCE(g.icon, ug.icon) AS icon,
                    ug.owner, ug.permissions, (g.id IS NOT NULL) AS bot_present, ug.updated_at
             FROM user_guilds ug LEFT JOIN guilds g ON g.id = ug.guild_id
             WHERE ug.user_id = $1 AND (ug.owner OR (ug.permissions & 40) <> 0)
             ORDER BY (g.id IS NOT NULL) DESC, COALESCE(g.name, ug.name)",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Tenant-isolation check: the user may manage this guild.
    pub async fn guild_access(
        &self,
        user_id: i64,
        guild_id: i64,
    ) -> DbResult<Option<UserGuildRow>> {
        Ok(sqlx::query_as::<_, UserGuildRow>(
            "SELECT ug.user_id, ug.guild_id, COALESCE(g.name, ug.name) AS name, COALESCE(g.icon, ug.icon) AS icon,
                    ug.owner, ug.permissions, (g.id IS NOT NULL) AS bot_present, ug.updated_at
             FROM user_guilds ug LEFT JOIN guilds g ON g.id = ug.guild_id
             WHERE ug.user_id = $1 AND ug.guild_id = $2 AND (ug.owner OR (ug.permissions & 40) <> 0)",
        )
        .bind(user_id)
        .bind(guild_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    // ------------------------------------------------------------- settings --
    pub async fn get_settings(&self, guild_id: i64) -> DbResult<SettingsRow> {
        // Ensure the row exists so callers always get a value.
        sqlx::query("INSERT INTO guild_settings (guild_id) SELECT id FROM guilds WHERE id = $1 ON CONFLICT DO NOTHING").bind(guild_id).execute(&self.pool).await?;
        sqlx::query_as::<_, SettingsRow>("SELECT * FROM guild_settings WHERE guild_id = $1")
            .bind(guild_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(DbError::NotFound)
    }

    pub async fn update_settings(
        &self,
        guild_id: i64,
        settings: &GuildSettings,
    ) -> DbResult<SettingsRow> {
        let notifications =
            serde_json::to_value(&settings.notifications).unwrap_or_else(|_| serde_json::json!({}));
        sqlx::query(
            "UPDATE guild_settings SET log_channel_id = $2, alert_channel_id = $3, timezone = $4, locale = $5,
                    retention_days = $6, accent_color = $7, notifications = $8, updated_at = now() WHERE guild_id = $1",
        )
        .bind(guild_id)
        .bind(settings.log_channel_id)
        .bind(settings.alert_channel_id)
        .bind(&settings.timezone)
        .bind(&settings.locale)
        .bind(settings.retention_days as i32)
        .bind(&settings.accent_color)
        .bind(notifications)
        .execute(&self.pool)
        .await?;
        self.get_settings(guild_id).await
    }

    // ------------------------------------------------------------- policies --
    pub async fn list_policies(&self, guild_id: i64) -> DbResult<Vec<PolicyRow>> {
        // Ensure defaults exist for guilds created before a new policy existed.
        for key in POLICY_KEYS {
            let config = default_policy_config(key).unwrap_or_else(|| serde_json::json!({}));
            sqlx::query("INSERT INTO security_policies (guild_id, policy_key, enabled, config) SELECT id, $2, $3, $4 FROM guilds WHERE id = $1 ON CONFLICT (guild_id, policy_key) DO NOTHING")
                .bind(guild_id)
                .bind(key)
                .bind(default_policy_enabled(key))
                .bind(config)
                .execute(&self.pool)
                .await?;
        }
        Ok(sqlx::query_as::<_, PolicyRow>(
            "SELECT * FROM security_policies WHERE guild_id = $1 ORDER BY policy_key",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn get_policy(&self, guild_id: i64, key: &str) -> DbResult<Option<PolicyRow>> {
        Ok(sqlx::query_as::<_, PolicyRow>(
            "SELECT * FROM security_policies WHERE guild_id = $1 AND policy_key = $2",
        )
        .bind(guild_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Returns the stored config for `key`, or the typed default when absent.
    pub async fn policy_config(&self, guild_id: i64, key: &str) -> DbResult<Value> {
        match self.get_policy(guild_id, key).await? {
            Some(row) => Ok(row.config),
            None => Ok(default_policy_config(key).unwrap_or_else(|| serde_json::json!({}))),
        }
    }

    pub async fn set_policy(
        &self,
        guild_id: i64,
        key: &str,
        enabled: bool,
        config: &Value,
        actor_id: Option<i64>,
    ) -> DbResult<PolicyRow> {
        sqlx::query(
            "INSERT INTO security_policies (guild_id, policy_key, enabled, config, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, now())
             ON CONFLICT (guild_id, policy_key) DO UPDATE SET enabled = EXCLUDED.enabled, config = EXCLUDED.config,
               updated_by = EXCLUDED.updated_by, updated_at = now()",
        )
        .bind(guild_id)
        .bind(key)
        .bind(enabled)
        .bind(config)
        .bind(actor_id)
        .execute(&self.pool)
        .await?;
        self.get_policy(guild_id, key)
            .await?
            .ok_or(DbError::NotFound)
    }

    // ------------------------------------------------------------- trusted --
    pub async fn list_trusted_admins(&self, guild_id: i64) -> DbResult<Vec<TrustedAdminRow>> {
        Ok(sqlx::query_as::<_, TrustedAdminRow>(
            "SELECT * FROM trusted_admins WHERE guild_id = $1 ORDER BY created_at",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn add_trusted_admin(
        &self,
        guild_id: i64,
        user_id: i64,
        added_by: Option<i64>,
        note: &str,
    ) -> DbResult<TrustedAdminRow> {
        Ok(sqlx::query_as::<_, TrustedAdminRow>(
            "INSERT INTO trusted_admins (guild_id, user_id, added_by, note) VALUES ($1, $2, $3, $4)
             ON CONFLICT (guild_id, user_id) DO UPDATE SET note = EXCLUDED.note
             RETURNING *",
        )
        .bind(guild_id)
        .bind(user_id)
        .bind(added_by)
        .bind(note)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn remove_trusted_admin(&self, guild_id: i64, user_id: i64) -> DbResult<bool> {
        let res = sqlx::query("DELETE FROM trusted_admins WHERE guild_id = $1 AND user_id = $2")
            .bind(guild_id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn is_trusted_admin(&self, guild_id: i64, user_id: i64) -> DbResult<bool> {
        let row = sqlx::query("SELECT 1 FROM trusted_admins WHERE guild_id = $1 AND user_id = $2")
            .bind(guild_id)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    // ----------------------------------------------------------- protected --
    pub async fn list_protected_resources(
        &self,
        guild_id: i64,
    ) -> DbResult<Vec<ProtectedResourceRow>> {
        Ok(sqlx::query_as::<_, ProtectedResourceRow>(
            "SELECT * FROM protected_resources WHERE guild_id = $1 ORDER BY kind, created_at",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn add_protected_resource(
        &self,
        guild_id: i64,
        kind: &str,
        target_id: i64,
        label: &str,
    ) -> DbResult<ProtectedResourceRow> {
        Ok(sqlx::query_as::<_, ProtectedResourceRow>(
            "INSERT INTO protected_resources (guild_id, kind, target_id, label) VALUES ($1, $2, $3, $4)
             ON CONFLICT (guild_id, kind, target_id) DO UPDATE SET label = EXCLUDED.label RETURNING *",
        )
        .bind(guild_id)
        .bind(kind)
        .bind(target_id)
        .bind(label)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn remove_protected_resource(
        &self,
        guild_id: i64,
        kind: &str,
        target_id: i64,
    ) -> DbResult<bool> {
        let res = sqlx::query(
            "DELETE FROM protected_resources WHERE guild_id = $1 AND kind = $2 AND target_id = $3",
        )
        .bind(guild_id)
        .bind(kind)
        .bind(target_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn is_protected(&self, guild_id: i64, kind: &str, target_id: i64) -> DbResult<bool> {
        let row = sqlx::query("SELECT 1 FROM protected_resources WHERE guild_id = $1 AND kind = $2 AND target_id = $3")
            .bind(guild_id)
            .bind(kind)
            .bind(target_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    // ----------------------------------------------------------- exemptions --
    pub async fn list_exemptions(&self, guild_id: i64) -> DbResult<Vec<ExemptionRow>> {
        Ok(sqlx::query_as::<_, ExemptionRow>(
            "SELECT * FROM guild_exemptions WHERE guild_id = $1 ORDER BY kind, created_at",
        )
        .bind(guild_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn add_exemption(
        &self,
        guild_id: i64,
        kind: &str,
        target_id: i64,
        systems: &[String],
    ) -> DbResult<ExemptionRow> {
        Ok(sqlx::query_as::<_, ExemptionRow>(
            "INSERT INTO guild_exemptions (guild_id, kind, target_id, systems) VALUES ($1, $2, $3, $4)
             ON CONFLICT (guild_id, kind, target_id) DO UPDATE SET systems = EXCLUDED.systems RETURNING *",
        )
        .bind(guild_id)
        .bind(kind)
        .bind(target_id)
        .bind(systems)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn remove_exemption(
        &self,
        guild_id: i64,
        kind: &str,
        target_id: i64,
    ) -> DbResult<bool> {
        let res = sqlx::query(
            "DELETE FROM guild_exemptions WHERE guild_id = $1 AND kind = $2 AND target_id = $3",
        )
        .bind(guild_id)
        .bind(kind)
        .bind(target_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    // --------------------------------------------------------- subscription --
    pub async fn get_subscription(&self, guild_id: i64) -> DbResult<SubscriptionRow> {
        sqlx::query("INSERT INTO subscriptions (guild_id) SELECT id FROM guilds WHERE id = $1 ON CONFLICT DO NOTHING").bind(guild_id).execute(&self.pool).await?;
        sqlx::query_as::<_, SubscriptionRow>("SELECT * FROM subscriptions WHERE guild_id = $1")
            .bind(guild_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(DbError::NotFound)
    }

    /// Operator-only plan change (no payment processing). Used by admin tooling.
    pub async fn set_subscription_plan(
        &self,
        guild_id: i64,
        plan: &str,
    ) -> DbResult<SubscriptionRow> {
        if !matches!(plan, "free" | "pro" | "enterprise") {
            return Err(DbError::Validation(
                "plan must be free, pro or enterprise".into(),
            ));
        }
        sqlx::query("INSERT INTO subscriptions (guild_id, plan, updated_at) VALUES ($1, $2, now()) ON CONFLICT (guild_id) DO UPDATE SET plan = EXCLUDED.plan, updated_at = now()")
            .bind(guild_id)
            .bind(plan)
            .execute(&self.pool)
            .await?;
        self.get_subscription(guild_id).await
    }

    // ------------------------------------------------------------- members --
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_member_snapshot(
        &self,
        guild_id: i64,
        user_id: i64,
        username: &str,
        display_name: Option<&str>,
        account_created_at: Option<chrono::DateTime<chrono::Utc>>,
        joined_at: chrono::DateTime<chrono::Utc>,
        risk_score: i32,
        risk_band: &str,
    ) -> DbResult<()> {
        sqlx::query(
            "INSERT INTO member_snapshots (guild_id, user_id, username, display_name, account_created_at, joined_at, risk_score, risk_band)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (guild_id, user_id) DO UPDATE SET username = EXCLUDED.username, display_name = EXCLUDED.display_name,
               account_created_at = COALESCE(EXCLUDED.account_created_at, member_snapshots.account_created_at),
               risk_score = GREATEST(member_snapshots.risk_score, EXCLUDED.risk_score),
               risk_band = CASE WHEN EXCLUDED.risk_score >= member_snapshots.risk_score THEN EXCLUDED.risk_band ELSE member_snapshots.risk_band END,
               last_seen_at = now()",
        )
        .bind(guild_id)
        .bind(user_id)
        .bind(username)
        .bind(display_name)
        .bind(account_created_at)
        .bind(joined_at)
        .bind(risk_score)
        .bind(risk_band)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_member_risk(
        &self,
        guild_id: i64,
        user_id: i64,
        risk_score: i32,
        risk_band: &str,
    ) -> DbResult<()> {
        sqlx::query("UPDATE member_snapshots SET risk_score = GREATEST(risk_score, $3), risk_band = CASE WHEN $3 >= risk_score THEN $4 ELSE risk_band END, last_seen_at = now() WHERE guild_id = $1 AND user_id = $2")
            .bind(guild_id)
            .bind(user_id)
            .bind(risk_score)
            .bind(risk_band)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_member_snapshot(
        &self,
        guild_id: i64,
        user_id: i64,
    ) -> DbResult<Option<MemberSnapshotRow>> {
        Ok(sqlx::query_as::<_, MemberSnapshotRow>(
            "SELECT * FROM member_snapshots WHERE guild_id = $1 AND user_id = $2",
        )
        .bind(guild_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn search_member_snapshots(
        &self,
        guild_id: i64,
        query: &str,
        limit: i64,
    ) -> DbResult<Vec<MemberSnapshotRow>> {
        let pattern = format!("%{}%", query);
        let rows = if query.chars().all(|c| c.is_ascii_digit()) && !query.is_empty() {
            sqlx::query_as::<_, MemberSnapshotRow>(
                "SELECT * FROM member_snapshots WHERE guild_id = $1 AND (user_id = $3 OR username ILIKE $2) ORDER BY last_seen_at DESC LIMIT $4",
            )
            .bind(guild_id)
            .bind(&pattern)
            .bind(query.parse::<i64>().unwrap_or(-1))
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as::<_, MemberSnapshotRow>(
                "SELECT * FROM member_snapshots WHERE guild_id = $1 AND (username ILIKE $2 OR COALESCE(display_name, '') ILIKE $2) ORDER BY last_seen_at DESC LIMIT $3",
            )
            .bind(guild_id)
            .bind(&pattern)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        };
        Ok(rows)
    }

    /// Used by the bot's moderation analytics command.
    pub async fn count_cases(&self, guild_id: i64) -> DbResult<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS c FROM moderation_cases WHERE guild_id = $1")
            .bind(guild_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get::<i64, _>("c").unwrap_or(0))
    }
}
