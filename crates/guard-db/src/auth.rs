//! Users, OAuth guild cache and dashboard sessions.

use chrono::{DateTime, Utc};

use crate::models::*;
use crate::Store;
use crate::{DbError, DbResult};

/// One guild from the Discord OAuth `guilds` scope.
#[derive(Clone, Debug)]
pub struct DiscordGuildInfo {
    pub id: i64,
    pub name: String,
    pub icon: Option<String>,
    pub owner: bool,
    pub permissions: i64,
}

impl Store {
    pub async fn upsert_user(
        &self,
        id: i64,
        username: &str,
        global_name: Option<&str>,
        avatar: Option<&str>,
    ) -> DbResult<UserRow> {
        Ok(sqlx::query_as::<_, UserRow>(
            "INSERT INTO users (id, username, global_name, avatar) VALUES ($1, $2, $3, $4)
             ON CONFLICT (id) DO UPDATE SET username = EXCLUDED.username, global_name = EXCLUDED.global_name,
               avatar = COALESCE(EXCLUDED.avatar, users.avatar), updated_at = now()
             RETURNING *",
        )
        .bind(id)
        .bind(username)
        .bind(global_name)
        .bind(avatar)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn get_user(&self, id: i64) -> DbResult<Option<UserRow>> {
        Ok(
            sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Replaces the cached guild list for a user and refreshes bot presence.
    pub async fn replace_user_guilds(
        &self,
        user_id: i64,
        guilds: &[DiscordGuildInfo],
    ) -> DbResult<()> {
        let mut tx = self.pool.begin().await?;
        let ids: Vec<i64> = guilds.iter().map(|g| g.id).collect();
        sqlx::query("DELETE FROM user_guilds WHERE user_id = $1 AND NOT (guild_id = ANY($2))")
            .bind(user_id)
            .bind(&ids)
            .execute(&mut *tx)
            .await?;
        for g in guilds {
            sqlx::query(
                "INSERT INTO user_guilds (user_id, guild_id, name, icon, owner, permissions) VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (user_id, guild_id) DO UPDATE SET name = EXCLUDED.name, icon = EXCLUDED.icon,
                   owner = EXCLUDED.owner, permissions = EXCLUDED.permissions, updated_at = now()",
            )
            .bind(user_id)
            .bind(g.id)
            .bind(&g.name)
            .bind(&g.icon)
            .bind(g.owner)
            .bind(g.permissions)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE user_guilds ug SET bot_present = EXISTS (SELECT 1 FROM guilds g WHERE g.id = ug.guild_id)
             WHERE ug.user_id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn create_session(
        &self,
        token_hash: &str,
        user_id: i64,
        csrf_token: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> DbResult<SessionRow> {
        Ok(sqlx::query_as::<_, SessionRow>(
            "INSERT INTO dashboard_sessions (token_hash, user_id, csrf_token, ip, user_agent, expires_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(csrf_token)
        .bind(ip)
        .bind(user_agent)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Returns a non-expired session and refreshes `last_seen_at` at most once a minute.
    pub async fn get_session(&self, token_hash: &str) -> DbResult<Option<SessionRow>> {
        let Some(session) = sqlx::query_as::<_, SessionRow>(
            "SELECT * FROM dashboard_sessions WHERE token_hash = $1 AND expires_at > now()",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        if (Utc::now() - session.last_seen_at).num_seconds() > 60 {
            let _ = sqlx::query(
                "UPDATE dashboard_sessions SET last_seen_at = now() WHERE token_hash = $1",
            )
            .bind(token_hash)
            .execute(&self.pool)
            .await;
        }
        Ok(Some(session))
    }

    pub async fn delete_session(&self, token_hash: &str) -> DbResult<()> {
        sqlx::query("DELETE FROM dashboard_sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_user_sessions(&self, user_id: i64) -> DbResult<u64> {
        let res = sqlx::query("DELETE FROM dashboard_sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn purge_expired_sessions(&self) -> DbResult<u64> {
        let res = sqlx::query("DELETE FROM dashboard_sessions WHERE expires_at <= now()")
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    /// Looks up a session's user; returns `None` for expired or unknown sessions.
    pub async fn session_user(&self, token_hash: &str) -> DbResult<Option<(SessionRow, UserRow)>> {
        let Some(session) = self.get_session(token_hash).await? else {
            return Ok(None);
        };
        let Some(user) = self.get_user(session.user_id).await? else {
            return Ok(None);
        };
        Ok(Some((session, user)))
    }

    pub async fn require_user(&self, id: i64) -> DbResult<UserRow> {
        self.get_user(id).await?.ok_or(DbError::NotFound)
    }
}
