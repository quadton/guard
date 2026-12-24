//! Row models returned by the store and serialized by the API.

use chrono::{DateTime, Utc};
use guard_core::policy::GuildSettings;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct GuildRow {
    pub id: i64,
    pub name: String,
    pub icon: Option<String>,
    #[serde(with = "guard_core::idstring::opt")]
    pub owner_id: Option<i64>,
    pub member_count: i32,
    pub bot_joined_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct UserGuildRow {
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub name: String,
    pub icon: Option<String>,
    pub owner: bool,
    pub permissions: i64,
    pub bot_present: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct PolicyRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub policy_key: String,
    pub enabled: bool,
    pub config: serde_json::Value,
    #[serde(with = "guard_core::idstring::opt")]
    pub updated_by: Option<i64>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct SettingsRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub log_channel_id: Option<i64>,
    pub alert_channel_id: Option<i64>,
    pub timezone: String,
    pub locale: String,
    pub retention_days: i32,
    pub accent_color: String,
    pub notifications: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

impl SettingsRow {
    pub fn to_settings(&self) -> GuildSettings {
        GuildSettings {
            log_channel_id: self.log_channel_id,
            alert_channel_id: self.alert_channel_id,
            timezone: self.timezone.clone(),
            locale: self.locale.clone(),
            retention_days: self.retention_days as i64,
            accent_color: self.accent_color.clone(),
            notifications: serde_json::from_value(self.notifications.clone()).unwrap_or_default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct TrustedAdminRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    #[serde(with = "guard_core::idstring::opt")]
    pub added_by: Option<i64>,
    pub note: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct ProtectedResourceRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub kind: String,
    #[serde(with = "guard_core::idstring")]
    pub target_id: i64,
    pub label: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct ExemptionRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub kind: String,
    #[serde(with = "guard_core::idstring")]
    pub target_id: i64,
    pub systems: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct ModerationCaseRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub case_number: i32,
    #[serde(with = "guard_core::idstring")]
    pub target_id: i64,
    pub target_username: Option<String>,
    #[serde(with = "guard_core::idstring")]
    pub moderator_id: i64,
    pub action: String,
    pub reason: String,
    pub duration_seconds: Option<i64>,
    pub evidence: serde_json::Value,
    pub previous_offenses: i32,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct CaseNoteRow {
    pub id: i64,
    pub case_id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub author_id: i64,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct AppealRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub case_id: Option<Uuid>,
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    pub username: Option<String>,
    pub reason: String,
    pub status: String,
    pub resolution: Option<String>,
    #[serde(with = "guard_core::idstring::opt")]
    pub resolved_by: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct IncidentRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub category: String,
    pub title: String,
    pub summary: String,
    pub severity: String,
    pub confidence: f32,
    pub risk_score: i32,
    pub status: String,
    #[serde(with = "guard_core::idstring::opt")]
    pub assigned_to: Option<i64>,
    pub resolution_notes: Option<String>,
    pub detection_count: i32,
    pub affected_users: i32,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub metadata: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct IncidentActionRow {
    pub id: i64,
    pub incident_id: Uuid,
    #[serde(with = "guard_core::idstring::opt")]
    pub actor_id: Option<i64>,
    pub kind: String,
    pub action: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct DetectionRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub incident_id: Option<Uuid>,
    pub category: String,
    pub kind: String,
    pub title: String,
    pub reason: String,
    pub severity: String,
    pub confidence: f32,
    pub risk_score: i32,
    pub evidence: serde_json::Value,
    pub recommended: serde_json::Value,
    pub execution_status: String,
    pub blocked: bool,
    #[serde(with = "guard_core::idstring::opt")]
    pub user_id: Option<i64>,
    #[serde(with = "guard_core::idstring::opt")]
    pub channel_id: Option<i64>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct EventRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub category: String,
    pub event_type: String,
    pub severity: String,
    #[serde(with = "guard_core::idstring::opt")]
    pub user_id: Option<i64>,
    #[serde(with = "guard_core::idstring::opt")]
    pub actor_id: Option<i64>,
    #[serde(with = "guard_core::idstring::opt")]
    pub channel_id: Option<i64>,
    pub message: String,
    pub incident_id: Option<Uuid>,
    pub payload: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct VerificationRecordRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    pub username: Option<String>,
    pub method: String,
    pub status: String,
    pub attempts: i32,
    pub challenge_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct AutomationRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub priority: i32,
    pub cooldown_seconds: i64,
    pub trigger: serde_json::Value,
    pub definition: serde_json::Value,
    #[serde(with = "guard_core::idstring::opt")]
    pub created_by: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct AutomationExecutionRow {
    pub id: Uuid,
    pub automation_id: Uuid,
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub status: String,
    pub dry_run: bool,
    pub trigger_event_id: Option<Uuid>,
    pub result: serde_json::Value,
    pub error: Option<String>,
    pub duration_ms: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct SessionRow {
    pub token_hash: String,
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    pub csrf_token: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct AuditLogRow {
    pub id: i64,
    #[serde(with = "guard_core::idstring::opt")]
    pub guild_id: Option<i64>,
    #[serde(with = "guard_core::idstring::opt")]
    pub actor_id: Option<i64>,
    pub action: String,
    pub target: Option<String>,
    pub ip: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct NotificationRow {
    pub id: Uuid,
    #[serde(with = "guard_core::idstring::opt")]
    pub guild_id: Option<i64>,
    #[serde(with = "guard_core::idstring::opt")]
    pub user_id: Option<i64>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct SubscriptionRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    pub plan: String,
    pub status: String,
    pub current_period_end: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct IntelRow {
    pub id: i64,
    pub indicator: String,
    pub kind: String,
    pub source: String,
    pub severity: String,
    pub description: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct MemberSnapshotRow {
    #[serde(with = "guard_core::idstring")]
    pub guild_id: i64,
    #[serde(with = "guard_core::idstring")]
    pub user_id: i64,
    pub username: String,
    pub display_name: Option<String>,
    pub account_created_at: Option<DateTime<Utc>>,
    pub joined_at: DateTime<Utc>,
    pub risk_score: i32,
    pub risk_band: String,
    pub last_seen_at: DateTime<Utc>,
}

/// Pagination parameters shared by list endpoints.
#[derive(Clone, Copy, Debug)]
pub struct Paging {
    pub limit: i64,
    pub offset: i64,
}

impl Paging {
    pub fn new(limit: Option<i64>, offset: Option<i64>) -> Self {
        Self {
            limit: limit.unwrap_or(25).clamp(1, 100),
            offset: offset.unwrap_or(0).max(0),
        }
    }
}
