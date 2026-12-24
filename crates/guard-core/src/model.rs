//! Core domain models shared across the engine, database, API and bot.

use serde::{Deserialize, Serialize};

pub type Snowflake = i64;

/// Security severity. Ordered from lowest to highest.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Info,
        }
    }
    /// Numeric weight used for ordering and risk scoring.
    pub fn weight(self) -> i32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }
    pub fn color(self) -> u32 {
        match self {
            Severity::Info => 0x64748b,
            Severity::Low => 0x22c55e,
            Severity::Medium => 0xeab308,
            Severity::High => 0xf97316,
            Severity::Critical => 0xef4444,
        }
    }
    pub fn escalate(self) -> Severity {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            Severity::High | Severity::Critical => Severity::Critical,
        }
    }
}

/// Event / detection / log categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    AntiRaid,
    AntiNuke,
    AntiSpam,
    AutoMod,
    Verification,
    Phishing,
    Impersonation,
    AntiBot,
    Moderation,
    RoleChange,
    ChannelChange,
    PermissionChange,
    BotActivity,
    AdminAction,
    ConfigChange,
    Automation,
    AccountSecurity,
    System,
    Appeal,
    Trust,
}

impl Category {
    pub const ALL: [Category; 20] = [
        Category::AntiRaid,
        Category::AntiNuke,
        Category::AntiSpam,
        Category::AutoMod,
        Category::Verification,
        Category::Phishing,
        Category::Impersonation,
        Category::AntiBot,
        Category::Moderation,
        Category::RoleChange,
        Category::ChannelChange,
        Category::PermissionChange,
        Category::BotActivity,
        Category::AdminAction,
        Category::ConfigChange,
        Category::Automation,
        Category::AccountSecurity,
        Category::System,
        Category::Appeal,
        Category::Trust,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::AntiRaid => "anti_raid",
            Category::AntiNuke => "anti_nuke",
            Category::AntiSpam => "anti_spam",
            Category::AutoMod => "automod",
            Category::Verification => "verification",
            Category::Phishing => "phishing",
            Category::Impersonation => "impersonation",
            Category::AntiBot => "anti_bot",
            Category::Moderation => "moderation",
            Category::RoleChange => "role_change",
            Category::ChannelChange => "channel_change",
            Category::PermissionChange => "permission_change",
            Category::BotActivity => "bot_activity",
            Category::AdminAction => "admin_action",
            Category::ConfigChange => "config_change",
            Category::Automation => "automation",
            Category::AccountSecurity => "account_security",
            Category::System => "system",
            Category::Appeal => "appeal",
            Category::Trust => "trust",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "anti_raid" => Category::AntiRaid,
            "anti_nuke" => Category::AntiNuke,
            "anti_spam" => Category::AntiSpam,
            "automod" => Category::AutoMod,
            "verification" => Category::Verification,
            "phishing" => Category::Phishing,
            "impersonation" => Category::Impersonation,
            "anti_bot" => Category::AntiBot,
            "moderation" => Category::Moderation,
            "role_change" => Category::RoleChange,
            "channel_change" => Category::ChannelChange,
            "permission_change" => Category::PermissionChange,
            "bot_activity" => Category::BotActivity,
            "admin_action" => Category::AdminAction,
            "config_change" => Category::ConfigChange,
            "automation" => Category::Automation,
            "account_security" => Category::AccountSecurity,
            "appeal" => Category::Appeal,
            "trust" => Category::Trust,
            _ => Category::System,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Category::AntiRaid => "Anti-Raid",
            Category::AntiNuke => "Anti-Nuke",
            Category::AntiSpam => "Anti-Spam",
            Category::AutoMod => "AutoMod",
            Category::Verification => "Verification",
            Category::Phishing => "Phishing",
            Category::Impersonation => "Impersonation",
            Category::AntiBot => "Anti-Bot",
            Category::Moderation => "Moderation",
            Category::RoleChange => "Role Changes",
            Category::ChannelChange => "Channel Changes",
            Category::PermissionChange => "Permission Changes",
            Category::BotActivity => "Bot Activity",
            Category::AdminAction => "Administrative Actions",
            Category::ConfigChange => "Configuration Changes",
            Category::Automation => "Automation",
            Category::AccountSecurity => "Account Security",
            Category::System => "System",
            Category::Appeal => "Appeals",
            Category::Trust => "Trust",
        }
    }
}

/// One piece of supporting evidence for a detection. Evidence is always a
/// structured, inspectable fact — never an opaque score.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Evidence {
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl Evidence {
    pub fn new(kind: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            summary: summary.into(),
            data: None,
        }
    }
    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }
}

/// An action Guard can take in response to a detection. Actions are planned by
/// the engine and executed by the bot only after policy authorization checks.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseAction {
    DeleteMessages {
        #[serde(default)]
        count: Option<u32>,
        #[serde(default)]
        channel_id: Option<Snowflake>,
    },
    Warn {
        reason: String,
    },
    Timeout {
        duration_minutes: u32,
        reason: String,
    },
    Quarantine {
        reason: String,
    },
    ResetNickname {
        reason: String,
    },
    Kick {
        reason: String,
    },
    Ban {
        reason: String,
        #[serde(default)]
        delete_message_seconds: Option<u32>,
    },
    StripRoles {
        role_ids: Vec<Snowflake>,
        reason: String,
    },
    LockChannel {
        channel_id: Snowflake,
    },
    Lockdown {
        duration_minutes: u32,
    },
    NotifyAdmins {
        message: String,
    },
    CreateIncident {
        title: String,
    },
    RequireVerification {
        #[serde(default)]
        method: Option<String>,
    },
    /// Recommend that an administrator reviews the signal. No automatic action.
    Review,
}

impl ResponseAction {
    pub fn label(&self) -> &'static str {
        match self {
            ResponseAction::DeleteMessages { .. } => "Delete messages",
            ResponseAction::Warn { .. } => "Warn user",
            ResponseAction::Timeout { .. } => "Timeout user",
            ResponseAction::Quarantine { .. } => "Quarantine user",
            ResponseAction::ResetNickname { .. } => "Reset nickname",
            ResponseAction::Kick { .. } => "Kick user",
            ResponseAction::Ban { .. } => "Ban user",
            ResponseAction::StripRoles { .. } => "Strip roles",
            ResponseAction::LockChannel { .. } => "Lock channel",
            ResponseAction::Lockdown { .. } => "Activate lockdown",
            ResponseAction::NotifyAdmins { .. } => "Notify administrators",
            ResponseAction::CreateIncident { .. } => "Create incident",
            ResponseAction::RequireVerification { .. } => "Require verification",
            ResponseAction::Review => "Manual review",
        }
    }
}

/// A structured threat detection produced by the security engine.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Detection {
    pub category: Category,
    /// Stable machine name for the specific signal, e.g. `join_burst`.
    pub kind: String,
    pub title: String,
    /// Plain-language reason that explains why this fired.
    pub reason: String,
    pub severity: Severity,
    /// Confidence 0.0..=1.0 that the signal is a true positive.
    pub confidence: f32,
    pub risk_score: u8,
    pub evidence: Vec<Evidence>,
    pub recommended: Vec<ResponseAction>,
    pub user_id: Option<Snowflake>,
    pub channel_id: Option<Snowflake>,
    /// True when the recommended response fully neutralised the threat.
    pub blocked: bool,
}

impl Detection {
    pub fn new(
        category: Category,
        kind: impl Into<String>,
        title: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            category,
            kind: kind.into(),
            title: title.into(),
            reason: reason.into(),
            severity: Severity::Medium,
            confidence: 0.5,
            risk_score: 0,
            evidence: Vec::new(),
            recommended: Vec::new(),
            user_id: None,
            channel_id: None,
            blocked: false,
        }
    }
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    pub fn confidence(mut self, c: f32) -> Self {
        self.confidence = c.clamp(0.0, 1.0);
        self
    }
    pub fn risk(mut self, r: u8) -> Self {
        self.risk_score = r.min(100);
        self
    }
    pub fn evidence(mut self, e: Evidence) -> Self {
        self.evidence.push(e);
        self
    }
    pub fn respond(mut self, a: ResponseAction) -> Self {
        self.recommended.push(a);
        self
    }
    pub fn user(mut self, id: Snowflake) -> Self {
        self.user_id = Some(id);
        self
    }
    pub fn channel(mut self, id: Snowflake) -> Self {
        self.channel_id = Some(id);
        self
    }
    pub fn blocked(mut self, b: bool) -> Self {
        self.blocked = b;
        self
    }
}

/// A timestamped record that an event happened in a guild. The structured log
/// is the source of truth; Discord channels only present a copy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub guild_id: Snowflake,
    pub category: Category,
    pub event_type: String,
    pub severity: Severity,
    pub user_id: Option<Snowflake>,
    pub actor_id: Option<Snowflake>,
    pub channel_id: Option<Snowflake>,
    pub message: String,
    pub payload: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl SecurityEvent {
    pub fn new(
        guild_id: Snowflake,
        category: Category,
        event_type: impl Into<String>,
        severity: Severity,
        message: impl Into<String>,
    ) -> Self {
        Self {
            guild_id,
            category,
            event_type: event_type.into(),
            severity,
            user_id: None,
            actor_id: None,
            channel_id: None,
            message: message.into(),
            payload: serde_json::json!({}),
            created_at: chrono::Utc::now(),
        }
    }
    pub fn user(mut self, id: Snowflake) -> Self {
        self.user_id = Some(id);
        self
    }
    pub fn actor(mut self, id: Snowflake) -> Self {
        self.actor_id = Some(id);
        self
    }
    pub fn channel(mut self, id: Snowflake) -> Self {
        self.channel_id = Some(id);
        self
    }
    pub fn payload(mut self, p: serde_json::Value) -> Self {
        self.payload = p;
        self
    }
}

/// Risk band derived from a 0..=100 risk score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskBand {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskBand {
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=24 => RiskBand::Low,
            25..=49 => RiskBand::Medium,
            50..=74 => RiskBand::High,
            _ => RiskBand::Critical,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            RiskBand::Low => "low",
            RiskBand::Medium => "medium",
            RiskBand::High => "high",
            RiskBand::Critical => "critical",
        }
    }
}

/// Standard paginated list envelope for the API.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Standard error body for the API.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: ApiErrorDetail,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}
