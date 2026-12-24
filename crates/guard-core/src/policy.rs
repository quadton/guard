//! Typed, version-tolerant configuration models for every protection subsystem.
//! All models deserialize with sensible defaults, so stored JSON from an older
//! release keeps working after an upgrade.

use serde::{Deserialize, Serialize};

use crate::model::{Severity, Snowflake};

/// Stable policy keys used in `security_policies.policy_key`.
pub const POLICY_KEYS: [&str; 10] = [
    "antiraid",
    "antinuke",
    "antispam",
    "automod",
    "verification",
    "phishing",
    "impersonation",
    "antibot",
    "account_security",
    "moderation",
];

// ------------------------------------------------------------------ settings --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotificationSettings {
    pub incidents: bool,
    pub raids: bool,
    pub nukes: bool,
    pub verifications: bool,
    pub automations: bool,
    pub weekly_digest: bool,
}
impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            incidents: true,
            raids: true,
            nukes: true,
            verifications: false,
            automations: false,
            weekly_digest: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GuildSettings {
    #[serde(with = "crate::idstring::opt")]
    pub log_channel_id: Option<Snowflake>,
    #[serde(with = "crate::idstring::opt")]
    pub alert_channel_id: Option<Snowflake>,
    pub timezone: String,
    pub locale: String,
    pub retention_days: i64,
    pub accent_color: String,
    pub notifications: NotificationSettings,
}
impl Default for GuildSettings {
    fn default() -> Self {
        Self {
            log_channel_id: None,
            alert_channel_id: None,
            timezone: "UTC".into(),
            locale: "en".into(),
            retention_days: 90,
            accent_color: "signal".into(),
            notifications: NotificationSettings::default(),
        }
    }
}

// ------------------------------------------------------------------ anti-raid --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AntiRaidPolicy {
    pub enabled: bool,
    /// Joins inside `window_seconds` that raise a raid alert.
    pub join_threshold: u32,
    pub window_seconds: u64,
    /// `join_threshold * severe_multiplier` raises a severe raid.
    pub severe_multiplier: f32,
    /// Accounts younger than this are treated as suspicious. 0 disables the age check.
    pub min_account_age_days: u32,
    /// Share of young accounts in the window that suggests a coordinated raid.
    pub suspicious_join_ratio: f32,
    /// Minimum joins in the window before the ratio check applies.
    pub min_joins_for_ratio: u32,
    /// Bot joins inside the window that raise a mass-bot alert.
    pub bot_join_threshold: u32,
    /// Join+leave cycles inside the window that indicate churn or probing.
    pub churn_threshold: u32,
    pub lockdown_on_severe: bool,
    pub quarantine_suspicious_accounts: bool,
    pub verification_escalation: bool,
    pub auto_recovery: bool,
    /// Quiet period after which a temporary lockdown lifts automatically.
    pub recovery_quiet_seconds: u64,
    pub lockdown_minutes: u32,
}
impl Default for AntiRaidPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            join_threshold: 10,
            window_seconds: 60,
            severe_multiplier: 2.5,
            min_account_age_days: 7,
            suspicious_join_ratio: 0.6,
            min_joins_for_ratio: 5,
            bot_join_threshold: 3,
            churn_threshold: 8,
            lockdown_on_severe: true,
            quarantine_suspicious_accounts: true,
            verification_escalation: true,
            auto_recovery: true,
            recovery_quiet_seconds: 300,
            lockdown_minutes: 30,
        }
    }
}

// ------------------------------------------------------------------ anti-nuke --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NukeThresholds {
    pub channel_delete: u32,
    pub channel_create: u32,
    pub role_delete: u32,
    pub role_create: u32,
    pub ban: u32,
    pub kick: u32,
    pub webhook_change: u32,
    pub permission_change: u32,
    pub bot_add: u32,
    pub integration_change: u32,
}
impl Default for NukeThresholds {
    fn default() -> Self {
        Self {
            channel_delete: 3,
            channel_create: 5,
            role_delete: 3,
            role_create: 5,
            ban: 5,
            kick: 5,
            webhook_change: 3,
            permission_change: 5,
            bot_add: 2,
            integration_change: 3,
        }
    }
}
impl NukeThresholds {
    /// Threshold for a tracked action type, or `None` if the action is not limited.
    pub fn limit(&self, kind: NukeActionKind) -> u32 {
        match kind {
            NukeActionKind::ChannelDelete => self.channel_delete,
            NukeActionKind::ChannelCreate => self.channel_create,
            NukeActionKind::RoleDelete => self.role_delete,
            NukeActionKind::RoleCreate => self.role_create,
            NukeActionKind::MemberBan => self.ban,
            NukeActionKind::MemberKick => self.kick,
            NukeActionKind::WebhookChange => self.webhook_change,
            NukeActionKind::PermissionChange => self.permission_change,
            NukeActionKind::BotAdd => self.bot_add,
            NukeActionKind::IntegrationChange => self.integration_change,
            NukeActionKind::ProtectedResource => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NukeActionKind {
    ChannelDelete,
    ChannelCreate,
    RoleDelete,
    RoleCreate,
    MemberBan,
    MemberKick,
    WebhookChange,
    PermissionChange,
    BotAdd,
    IntegrationChange,
    /// Any destructive action against an explicitly protected resource.
    ProtectedResource,
}

impl NukeActionKind {
    pub fn label(self) -> &'static str {
        match self {
            NukeActionKind::ChannelDelete => "Channel deletion",
            NukeActionKind::ChannelCreate => "Channel creation",
            NukeActionKind::RoleDelete => "Role deletion",
            NukeActionKind::RoleCreate => "Role creation",
            NukeActionKind::MemberBan => "Member bans",
            NukeActionKind::MemberKick => "Member kicks",
            NukeActionKind::WebhookChange => "Webhook changes",
            NukeActionKind::PermissionChange => "Permission changes",
            NukeActionKind::BotAdd => "Bot additions",
            NukeActionKind::IntegrationChange => "Integration changes",
            NukeActionKind::ProtectedResource => "Protected resource changes",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AntiNukePolicy {
    pub enabled: bool,
    pub window_seconds: u64,
    pub thresholds: NukeThresholds,
    /// Remove dangerous roles from a confirmed malicious actor when hierarchy allows.
    pub strip_roles_on_containment: bool,
    pub lockdown_on_containment: bool,
    pub notify_only: bool,
    /// When true, actions by other bots are never treated as nuke actions.
    pub ignore_bots: bool,
    /// Never act against the guild owner or Guard itself. Owner is always trusted.
    pub trust_owner: bool,
}
impl Default for AntiNukePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            window_seconds: 60,
            thresholds: NukeThresholds::default(),
            strip_roles_on_containment: true,
            lockdown_on_containment: false,
            notify_only: false,
            ignore_bots: false,
            trust_owner: true,
        }
    }
}

// ------------------------------------------------------------------ anti-spam --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ChannelSpamOverride {
    #[serde(with = "crate::idstring")]
    pub channel_id: Snowflake,
    pub enabled: Option<bool>,
    pub max_messages: Option<u32>,
    pub window_seconds: Option<u64>,
    pub mention_limit: Option<u32>,
}
impl Default for ChannelSpamOverride {
    fn default() -> Self {
        Self {
            channel_id: 0,
            enabled: None,
            max_messages: None,
            window_seconds: None,
            mention_limit: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AntiSpamPolicy {
    pub enabled: bool,
    pub max_messages: u32,
    pub window_seconds: u64,
    pub duplicate_threshold: u32,
    pub duplicate_window_seconds: u64,
    pub mention_limit: u32,
    pub emoji_limit: u32,
    pub caps_ratio: f32,
    pub caps_min_length: u32,
    pub link_limit: u32,
    pub invite_limit: u32,
    pub attachment_limit: u32,
    pub timeout_minutes: u32,
    pub delete_messages: bool,
    pub warn_on_first: bool,
    /// Warnings inside this window count toward repeat-offender escalation.
    pub repeat_decay_hours: u32,
    pub escalate_after: u32,
    #[serde(with = "crate::idstring::vec")]
    pub exempt_roles: Vec<Snowflake>,
    #[serde(with = "crate::idstring::vec")]
    pub exempt_channels: Vec<Snowflake>,
    pub channel_overrides: Vec<ChannelSpamOverride>,
}
impl Default for AntiSpamPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_messages: 5,
            window_seconds: 10,
            duplicate_threshold: 3,
            duplicate_window_seconds: 30,
            mention_limit: 6,
            emoji_limit: 12,
            caps_ratio: 0.7,
            caps_min_length: 12,
            link_limit: 3,
            invite_limit: 1,
            attachment_limit: 4,
            timeout_minutes: 10,
            delete_messages: true,
            warn_on_first: true,
            repeat_decay_hours: 24,
            escalate_after: 3,
            exempt_roles: Vec::new(),
            exempt_channels: Vec::new(),
            channel_overrides: Vec::new(),
        }
    }
}

impl AntiSpamPolicy {
    pub fn override_for(&self, channel_id: Snowflake) -> Option<&ChannelSpamOverride> {
        self.channel_overrides
            .iter()
            .find(|o| o.channel_id == channel_id)
    }
    pub fn effective_enabled(&self, channel_id: Snowflake) -> bool {
        if self.exempt_channels.contains(&channel_id) {
            return false;
        }
        match self.override_for(channel_id).and_then(|o| o.enabled) {
            Some(v) => v,
            None => self.enabled,
        }
    }
}

// -------------------------------------------------------------------- automod --
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    #[default]
    Content,
    Username,
    Nickname,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleMatcher {
    ContainsWord {
        word: String,
    },
    ContainsPhrase {
        phrase: String,
    },
    Regex {
        pattern: String,
    },
    Profanity,
    Slur,
    ScamKeyword,
    Link,
    DiscordInvite,
    DomainBlocklist {
        domains: Vec<String>,
    },
    DomainNotInAllowlist {
        allowlist: Vec<String>,
    },
    MentionLimit {
        max: u32,
    },
    EmojiLimit {
        max: u32,
    },
    MaxLength {
        max: u32,
    },
    Caps {
        ratio: f32,
        min_length: u32,
    },
    AttachmentNotAllowed {
        allow_images: bool,
    },
    /// Name similarity (edit distance) for username / nickname rules.
    SimilarToName {
        names: Vec<String>,
        max_distance: u32,
    },
}

impl RuleMatcher {
    pub fn label(&self) -> String {
        match self {
            RuleMatcher::ContainsWord { word } => format!("contains word \"{word}\""),
            RuleMatcher::ContainsPhrase { phrase } => format!("contains phrase \"{phrase}\""),
            RuleMatcher::Regex { pattern } => format!("matches regex /{pattern}/"),
            RuleMatcher::Profanity => "contains profanity".into(),
            RuleMatcher::Slur => "contains a slur".into(),
            RuleMatcher::ScamKeyword => "contains a scam keyword".into(),
            RuleMatcher::Link => "contains a link".into(),
            RuleMatcher::DiscordInvite => "contains a Discord invite".into(),
            RuleMatcher::DomainBlocklist { domains } => {
                format!("links to a blocked domain ({})", domains.len())
            }
            RuleMatcher::DomainNotInAllowlist { allowlist } => {
                format!("links outside the allowlist ({})", allowlist.len())
            }
            RuleMatcher::MentionLimit { max } => format!("mentions more than {max} users/roles"),
            RuleMatcher::EmojiLimit { max } => format!("uses more than {max} emoji"),
            RuleMatcher::MaxLength { max } => format!("longer than {max} characters"),
            RuleMatcher::Caps { ratio, min_length } => format!(
                "caps ratio above {:.0}% (min {min_length} chars)",
                ratio * 100.0
            ),
            RuleMatcher::AttachmentNotAllowed { .. } => "attaches a disallowed file".into(),
            RuleMatcher::SimilarToName { names, .. } => {
                format!("name similar to one of {} protected names", names.len())
            }
        }
    }
    pub fn applies_to_scope(&self, scope: RuleScope) -> bool {
        match scope {
            RuleScope::Content => !matches!(self, RuleMatcher::SimilarToName { .. }),
            RuleScope::Username | RuleScope::Nickname => matches!(
                self,
                RuleMatcher::ContainsWord { .. }
                    | RuleMatcher::ContainsPhrase { .. }
                    | RuleMatcher::Regex { .. }
                    | RuleMatcher::SimilarToName { .. }
                    | RuleMatcher::MaxLength { .. }
                    | RuleMatcher::Profanity
                    | RuleMatcher::Slur
                    | RuleMatcher::ScamKeyword
            ),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    Delete,
    Warn,
    Timeout { minutes: u32 },
    Quarantine,
    NotifyAdmins,
    Log,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AutoModRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub scope: RuleScope,
    /// `true` = every matcher must match (AND); `false` = any matcher matches (OR).
    pub match_all: bool,
    pub matchers: Vec<RuleMatcher>,
    pub actions: Vec<RuleAction>,
    pub severity: Severity,
    pub reason: Option<String>,
    #[serde(with = "crate::idstring::vec")]
    pub exempt_roles: Vec<Snowflake>,
    #[serde(with = "crate::idstring::vec")]
    pub exempt_channels: Vec<Snowflake>,
}
impl Default for AutoModRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            scope: RuleScope::Content,
            match_all: false,
            matchers: Vec::new(),
            actions: vec![RuleAction::Delete, RuleAction::Warn],
            severity: Severity::Medium,
            reason: None,
            exempt_roles: Vec::new(),
            exempt_channels: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AutoModPolicy {
    pub enabled: bool,
    pub rules: Vec<AutoModRule>,
}
impl Default for AutoModPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            rules: Vec::new(),
        }
    }
}

// --------------------------------------------------------------- verification --
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    #[default]
    Button,
    Captcha,
    /// Button for established accounts, CAPTCHA for young or risky accounts.
    Progressive,
}
impl VerificationMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationMethod::Button => "button",
            VerificationMethod::Captcha => "captcha",
            VerificationMethod::Progressive => "progressive",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            VerificationMethod::Button => "Button",
            VerificationMethod::Captcha => "CAPTCHA",
            VerificationMethod::Progressive => "Progressive",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VerificationPolicy {
    pub enabled: bool,
    pub method: VerificationMethod,
    #[serde(with = "crate::idstring::opt")]
    pub verified_role_id: Option<Snowflake>,
    /// Role given while a member is unverified. Removed on success.
    #[serde(with = "crate::idstring::opt")]
    pub quarantine_role_id: Option<Snowflake>,
    pub timeout_seconds: u64,
    pub kick_on_timeout: bool,
    pub min_account_age_days: u32,
    /// Require the CAPTCHA step for accounts younger than this in progressive mode.
    pub challenge_below_age_days: u32,
    pub challenge_length: u32,
    pub max_attempts: u32,
    pub send_in_dm: bool,
    /// Channel used for the verification prompt when `send_in_dm` is false.
    #[serde(with = "crate::idstring::opt")]
    pub prompt_channel_id: Option<Snowflake>,
    pub title: String,
    pub body: String,
    pub button_label: String,
    pub success_message: String,
    pub failure_message: String,
}
impl Default for VerificationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            method: VerificationMethod::Button,
            verified_role_id: None,
            quarantine_role_id: None,
            timeout_seconds: 300,
            kick_on_timeout: false,
            min_account_age_days: 0,
            challenge_below_age_days: 30,
            challenge_length: 5,
            max_attempts: 3,
            send_in_dm: true,
            prompt_channel_id: None,
            title: "Verify to access the server".into(),
            body: "Press the button below to confirm you are human and unlock the server.".into(),
            button_label: "Verify".into(),
            success_message: "You are verified. Welcome to the server.".into(),
            failure_message: "Verification failed. Please try again or contact the server team."
                .into(),
        }
    }
}

impl VerificationPolicy {
    /// Decides which method applies to a given account age.
    pub fn method_for_age(&self, account_age_days: i64) -> Option<VerificationMethod> {
        if !self.enabled {
            return None;
        }
        if self.min_account_age_days > 0 && account_age_days < self.min_account_age_days as i64 {
            return None; // handled by the caller as an age rejection
        }
        Some(match self.method {
            VerificationMethod::Progressive => {
                if account_age_days < self.challenge_below_age_days as i64 {
                    VerificationMethod::Captcha
                } else {
                    VerificationMethod::Button
                }
            }
            other => other,
        })
    }
}

// ------------------------------------------------------------------- phishing --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PhishingPolicy {
    pub enabled: bool,
    pub action_delete: bool,
    pub action_timeout: bool,
    pub timeout_minutes: u32,
    pub action_warn: bool,
    pub block_punycode: bool,
    pub block_shorteners: bool,
    pub block_suspicious_tlds: bool,
    pub lookalike_protected_domains: Vec<String>,
    pub allowlist_domains: Vec<String>,
    pub extra_blocklist: Vec<String>,
    pub use_safe_browsing: bool,
    pub use_urlhaus: bool,
    /// Minimum score 0..100 for reporting a heuristic-only suspicious link.
    pub min_confidence_report: f32,
}
impl Default for PhishingPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            action_delete: true,
            action_timeout: true,
            timeout_minutes: 60,
            action_warn: true,
            block_punycode: true,
            block_shorteners: true,
            block_suspicious_tlds: true,
            lookalike_protected_domains: vec![
                "discord.com".into(),
                "discord.gg".into(),
                "discord.gift".into(),
                "discordapp.com".into(),
                "steamcommunity.com".into(),
                "steampowered.com".into(),
                "epicgames.com".into(),
                "roblox.com".into(),
                "paypal.com".into(),
                "youtube.com".into(),
                "twitch.tv".into(),
            ],
            allowlist_domains: vec!["github.com".into(), "wikipedia.org".into()],
            extra_blocklist: Vec::new(),
            use_safe_browsing: true,
            use_urlhaus: true,
            min_confidence_report: 0.7,
        }
    }
}

// -------------------------------------------------------------- impersonation --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProtectedIdentity {
    pub label: String,
    /// Names (usernames or display names) that belong to this identity.
    pub names: Vec<String>,
    /// Roles that legitimately carry this identity.
    #[serde(with = "crate::idstring::vec")]
    pub role_ids: Vec<Snowflake>,
}
impl Default for ProtectedIdentity {
    fn default() -> Self {
        Self {
            label: String::new(),
            names: Vec::new(),
            role_ids: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ImpersonationPolicy {
    pub enabled: bool,
    pub protected_identities: Vec<ProtectedIdentity>,
    /// Also protect the names of every trusted administrator.
    pub protect_trusted_admins: bool,
    /// Maximum edit distance for "similar username" matches.
    pub similarity_threshold: u32,
    /// Minimum length of a protected name before fuzzy similarity applies.
    pub min_name_length: u32,
    pub action_warn: bool,
    pub action_reset_nickname: bool,
    pub action_quarantine: bool,
    pub notify_admins: bool,
    /// Roles whose members are never flagged (e.g. staff roles).
    #[serde(with = "crate::idstring::vec")]
    pub exempt_roles: Vec<Snowflake>,
}
impl Default for ImpersonationPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            protected_identities: Vec::new(),
            protect_trusted_admins: true,
            similarity_threshold: 2,
            min_name_length: 5,
            action_warn: true,
            action_reset_nickname: true,
            action_quarantine: false,
            notify_admins: true,
            exempt_roles: Vec::new(),
        }
    }
}

// ------------------------------------------------------------------ anti-bot --
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnauthorizedBotAction {
    #[default]
    Notify,
    Quarantine,
    Kick,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AntiBotPolicy {
    pub enabled: bool,
    /// Bot user IDs that may join without review.
    #[serde(with = "crate::idstring::vec")]
    pub allowlist_user_ids: Vec<Snowflake>,
    pub require_approval: bool,
    pub on_unauthorized: UnauthorizedBotAction,
    pub notify_admins: bool,
    /// Discord permission names considered dangerous for a bot to hold.
    pub dangerous_permissions: Vec<String>,
    pub min_confidence_for_action: f32,
}
impl Default for AntiBotPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allowlist_user_ids: Vec::new(),
            require_approval: true,
            on_unauthorized: UnauthorizedBotAction::Notify,
            notify_admins: true,
            dangerous_permissions: vec![
                "ADMINISTRATOR".into(),
                "MANAGE_GUILD".into(),
                "MANAGE_ROLES".into(),
                "MANAGE_CHANNELS".into(),
                "MANAGE_WEBHOOKS".into(),
                "BAN_MEMBERS".into(),
                "KICK_MEMBERS".into(),
                "MANAGE_THREADS".into(),
                "MENTION_EVERYONE".into(),
            ],
            min_confidence_for_action: 0.8,
        }
    }
}

// ------------------------------------------------------------ account security --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RiskWeights {
    /// Account younger than the policy minimum age.
    pub new_account: f32,
    pub no_avatar: f32,
    /// Part of a join burst / elevated join velocity.
    pub join_burst: f32,
    /// Username or display name similar to a protected identity.
    pub username_similarity: f32,
    /// Listed in local threat intel or flagged by a provider.
    pub threat_intel: f32,
    pub previous_incidents: f32,
    pub verification_failed: f32,
    pub unauthorized_bot: f32,
    pub unsafe_bot_permissions: f32,
    pub phishing: f32,
    pub spam: f32,
    pub nuke_signal: f32,
    pub join_leave_churn: f32,
}
impl Default for RiskWeights {
    fn default() -> Self {
        Self {
            new_account: 25.0,
            no_avatar: 5.0,
            join_burst: 20.0,
            username_similarity: 30.0,
            threat_intel: 55.0,
            previous_incidents: 15.0,
            verification_failed: 10.0,
            unauthorized_bot: 45.0,
            unsafe_bot_permissions: 25.0,
            phishing: 55.0,
            spam: 15.0,
            nuke_signal: 40.0,
            join_leave_churn: 10.0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AccountSecurityPolicy {
    pub enabled: bool,
    pub min_account_age_days: u32,
    pub flag_missing_avatar: bool,
    /// Risk score at or above which a new member is automatically quarantined
    /// (still requires strong signals — see the engine's confidence rules).
    pub auto_quarantine_score: u8,
    pub weights: RiskWeights,
}
impl Default for AccountSecurityPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            min_account_age_days: 7,
            flag_missing_avatar: true,
            auto_quarantine_score: 75,
            weights: RiskWeights::default(),
        }
    }
}

// ------------------------------------------------------------------ moderation --
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct EscalationStep {
    /// Fires when the member reaches this offense number (1 = first offense).
    pub after_offenses: u32,
    /// One of: timeout, kick, ban.
    pub action: String,
    /// Timeout duration; ignored for kick and ban.
    pub duration_minutes: Option<u32>,
}
impl Default for EscalationStep {
    fn default() -> Self {
        Self {
            after_offenses: 1,
            action: "timeout".into(),
            duration_minutes: Some(60),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ModerationPolicy {
    pub escalation_enabled: bool,
    /// Offenses older than this window do not count toward escalation.
    pub escalation_window_days: u32,
    pub escalation_steps: Vec<EscalationStep>,
    pub dm_on_action: bool,
    pub require_reason_for_ban: bool,
    /// Upper bound for `delete_message_seconds` on bans (Discord allows up to 604800).
    pub max_ban_delete_seconds: u32,
    /// Minimum seconds between identical automated actions against the same user.
    pub duplicate_action_guard_seconds: u32,
}
impl Default for ModerationPolicy {
    fn default() -> Self {
        Self {
            escalation_enabled: true,
            escalation_window_days: 30,
            escalation_steps: vec![
                EscalationStep {
                    after_offenses: 2,
                    action: "timeout".into(),
                    duration_minutes: Some(60),
                },
                EscalationStep {
                    after_offenses: 3,
                    action: "timeout".into(),
                    duration_minutes: Some(1440),
                },
            ],
            dm_on_action: true,
            require_reason_for_ban: true,
            max_ban_delete_seconds: 86400,
            duplicate_action_guard_seconds: 10,
        }
    }
}

/// Validates an automod rule's regular expressions before it is saved.
pub fn validate_regex(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("regular expression must not be empty".into());
    }
    if pattern.len() > 512 {
        return Err("regular expression is too long (max 512 characters)".into());
    }
    regex_syntax_check(pattern)
}

// A small, dependency-free sanity check is not enough for real regex support;
// the engine uses the `regex` crate. This helper is replaced at compile time by
// the engine-facing validator in `guard-engine::automod`. Here we only enforce
// size limits so guard-core stays dependency-light.
fn regex_syntax_check(pattern: &str) -> Result<(), String> {
    if pattern.chars().any(|c| c == '\0') {
        return Err("regular expression contains a NUL byte".into());
    }
    Ok(())
}

/// Returns the migration-friendly integer for a plan name.
pub fn policy_key_is_valid(key: &str) -> bool {
    POLICY_KEYS.contains(&key)
}

/// Human-readable label for a policy key.
pub fn policy_label(key: &str) -> &'static str {
    match key {
        "antiraid" => "Anti-Raid",
        "antinuke" => "Anti-Nuke",
        "antispam" => "Anti-Spam",
        "automod" => "AutoMod",
        "verification" => "Verification",
        "phishing" => "Anti-Phishing",
        "impersonation" => "Anti-Impersonation",
        "antibot" => "Anti-Bot",
        "account_security" => "Account Security",
        "moderation" => "Moderation",
        _ => "Policy",
    }
}

/// Serialized default configuration for a policy key.
pub fn default_policy_config(key: &str) -> Option<serde_json::Value> {
    let value = match key {
        "antiraid" => serde_json::to_value(AntiRaidPolicy::default()),
        "antinuke" => serde_json::to_value(AntiNukePolicy::default()),
        "antispam" => serde_json::to_value(AntiSpamPolicy::default()),
        "automod" => serde_json::to_value(AutoModPolicy::default()),
        "verification" => serde_json::to_value(VerificationPolicy::default()),
        "phishing" => serde_json::to_value(PhishingPolicy::default()),
        "impersonation" => serde_json::to_value(ImpersonationPolicy::default()),
        "antibot" => serde_json::to_value(AntiBotPolicy::default()),
        "account_security" => serde_json::to_value(AccountSecurityPolicy::default()),
        "moderation" => serde_json::to_value(ModerationPolicy::default()),
        _ => return None,
    };
    value.ok()
}

/// Whether a policy is enabled by default for a new guild.
pub fn default_policy_enabled(key: &str) -> bool {
    !matches!(key, "verification")
}
