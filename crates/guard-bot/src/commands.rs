//! Slash commands. Every command group documented on the website and in
//! `apps/web/src/lib/commands.ts` is registered here and backed by real
//! database, engine and Discord API calls.

use std::collections::HashMap;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use guard_core::policy::*;
use guard_core::{Category, SecurityEvent, Severity};
use guard_db::events::EventFilter;
use guard_db::models::ModerationCaseRow;
use guard_db::moderation::{CaseFilter, NewCase};
use guard_db::Paging;
use guard_engine::automod::{self, AutoModInput, RuleTest};
use guard_engine::moderation as mod_engine;
use guard_engine::phishing;
use guard_engine::url as guard_url;
use serde_json::{json, Value};
use serenity::all::{
    Command, CommandInteraction, CommandOptionType, Context, CreateAllowedMentions, CreateCommand,
    CreateCommandOption, CreateEmbed, CreateEmbedFooter, CreateInteractionResponse,
    CreateInteractionResponseMessage, EditChannel, EditMember, GuildId, ResolvedOption,
    ResolvedValue, RoleId, Timestamp, UserId,
};
use uuid::Uuid;

use crate::actions;
use crate::state::{emit, err_str, load_bundle, GuildBundle, Shared};

const ACCENT: u32 = 0xc8f04e;
const ACCENT_IDS: [&str; 5] = ["signal", "cyan", "amber", "violet", "rose"];
const EXEMPT_SYSTEMS: [&str; 6] = [
    "antispam",
    "automod",
    "impersonation",
    "phishing",
    "antibot",
    "antinuke",
];

fn footer() -> CreateEmbedFooter {
    CreateEmbedFooter::new("Guard · Quadton")
}

fn no_pings() -> CreateAllowedMentions {
    CreateAllowedMentions::new().empty_users().empty_roles()
}

fn embed(title: &str) -> CreateEmbed {
    CreateEmbed::new()
        .title(title.chars().take(250).collect::<String>())
        .color(ACCENT)
        .footer(footer())
}

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

fn parse_duration_secs(raw: &str) -> Option<i64> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    if let Ok(n) = t.parse::<i64>() {
        return (n > 0).then_some(n);
    }
    let (num, unit) = t.split_at(t.len() - 1);
    let n: i64 = num.parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    (n > 0).then_some(n * mult)
}

// ------------------------------------------------------------- registration --

fn opt(kind: CommandOptionType, name: &str, desc: &str, required: bool) -> CreateCommandOption {
    CreateCommandOption::new(kind, name, desc).required(required)
}
fn s(name: &str, desc: &str, required: bool) -> CreateCommandOption {
    opt(CommandOptionType::String, name, desc, required).max_length(1500)
}
fn so(name: &str, desc: &str) -> CreateCommandOption {
    s(name, desc, false)
}
fn int(name: &str, desc: &str, required: bool) -> CreateCommandOption {
    opt(CommandOptionType::Integer, name, desc, required)
}
fn io(name: &str, desc: &str) -> CreateCommandOption {
    int(name, desc, false)
}
fn bo(name: &str, desc: &str) -> CreateCommandOption {
    opt(CommandOptionType::Boolean, name, desc, false)
}
fn req_bool(name: &str, desc: &str) -> CreateCommandOption {
    opt(CommandOptionType::Boolean, name, desc, true)
}
fn user(name: &str, desc: &str, required: bool) -> CreateCommandOption {
    opt(CommandOptionType::User, name, desc, required)
}
fn channel(name: &str, desc: &str, required: bool) -> CreateCommandOption {
    opt(CommandOptionType::Channel, name, desc, required)
}
fn role(name: &str, desc: &str, required: bool) -> CreateCommandOption {
    opt(CommandOptionType::Role, name, desc, required)
}
fn sub(name: &str, desc: &str, opts: Vec<CreateCommandOption>) -> CreateCommandOption {
    opts.into_iter().fold(
        CreateCommandOption::new(CommandOptionType::SubCommand, name, desc),
        |o, opt| o.add_sub_option(opt),
    )
}

pub fn build_commands() -> Vec<CreateCommand> {
    vec![
        CreateCommand::new("security").description("Security status and policy health settings.").add_option(sub("status", "Overall security status, active incidents and 24-hour detections.", vec![])).add_option(sub("health", "Snapshot of every protection module, enabled state and key thresholds.", vec![])),
        CreateCommand::new("antiraid")
            .description("Configure raid detection and recovery.")
            .add_option(sub("status", "Current anti-raid thresholds, window and recovery settings.", vec![]))
            .add_option(sub("enable", "Enable or disable anti-raid protection.", vec![req_bool("enabled", "On or off")]))
            .add_option(sub("thresholds", "Set join threshold, window and minimum account age.", vec![int("join_threshold", "Joins inside the window that raise an alert (1-1000)", true), int("window_seconds", "Detection window in seconds (5-3600)", true), int("min_account_age_days", "Accounts younger than this are suspicious; 0 disables", true)]))
            .add_option(sub("reset", "Restore the default anti-raid policy.", vec![])),
        CreateCommand::new("antinuke")
            .description("Configure destructive-action protection.")
            .add_option(sub("status", "Current thresholds, containment and trust settings.", vec![]))
            .add_option(sub("enable", "Enable or disable anti-nuke protection.", vec![req_bool("enabled", "On or off")]))
            .add_option(sub("threshold", "Set one anti-nuke threshold.", vec![s("action", "Action to count, such as ban, kick, role_delete or bot_add", true), int("value", "Actions inside the window before containment (1-1000)", true)]))
            .add_option(sub("reset", "Restore the default anti-nuke policy.", vec![])),
        CreateCommand::new("antispam")
            .description("Configure flood, duplicate and mention spam protection.")
            .add_option(sub("status", "Current spam limits, timeout and repeat-offender settings.", vec![]))
            .add_option(sub("enable", "Enable or disable anti-spam protection.", vec![req_bool("enabled", "On or off")]))
            .add_option(sub("limits", "Set message limit, window and timeout duration.", vec![int("max_messages", "Messages in the window (1-100)", true), int("window_seconds", "Window in seconds (1-600)", true), int("timeout_minutes", "Timeout duration in minutes (1-1440)", true)]))
            .add_option(sub("reset", "Restore the default anti-spam policy.", vec![])),
        CreateCommand::new("automod")
            .description("Manage AutoMod rules and test content against them.")
            .add_option(sub("list", "List configured rules with id, scope, matchers, actions and state.", vec![]))
            .add_option(sub("test", "Run text through the AutoMod engine and show which rules would fire.", vec![s("text", "Text to test", true)]))
            .add_option(sub("toggle", "Enable or disable a rule.", vec![s("rule_id", "Rule id from /automod list", true)]))
            .add_option(sub("add-word", "Create a rule blocking a word.", vec![s("word", "Word to block", true), s("action", "delete, warn, timeout or quarantine", true)]))
            .add_option(sub("add-phrase", "Create a rule blocking a phrase.", vec![s("phrase", "Phrase to block", true), s("action", "delete, warn, timeout or quarantine", true)]))
            .add_option(sub("delete", "Delete a custom rule.", vec![s("rule_id", "Rule id from /automod list", true)])),
        CreateCommand::new("verification")
            .description("Set up and inspect member verification.")
            .add_option(sub("status", "Current verification policy and settings.", vec![]))
            .add_option(sub("setup", "Enable verification with a button, captcha or progressive method.", vec![role("verified_role", "Role granted after verification", true), s("method", "button, captcha or progressive", true), role("quarantine_role", "Role held while unverified", false), int("timeout_seconds", "Seconds before the prompt expires (30-86400)", false)]))
            .add_option(sub("panel", "Post the verification prompt in the prompt channel or the current channel.", vec![]))
            .add_option(sub("disable", "Disable verification for new members.", vec![]))
            .add_option(sub("stats", "Verification totals, conversion rate and recent records.", vec![])),
        CreateCommand::new("moderation")
            .description("Moderation actions, each recorded as a numbered case.")
            .add_option(sub("ban", "Ban a member and optionally delete recent messages.", vec![user("user", "Member to ban", true), s("reason", "Reason (required)", true), io("delete_days", "Delete this many days of messages (0-7)")]))
            .add_option(sub("unban", "Remove a ban by user id.", vec![s("user_id", "User id to unban", true), s("reason", "Reason", true)]))
            .add_option(sub("kick", "Kick a member.", vec![user("user", "Member to kick", true), s("reason", "Reason", true)]))
            .add_option(sub("timeout", "Timeout a member (for example 30m, 2h, 1d).", vec![user("user", "Member", true), s("duration", "Duration such as 30m, 2h, 1d", true), s("reason", "Reason", true)]))
            .add_option(sub("untimeout", "Remove a timeout.", vec![user("user", "Member", true), s("reason", "Reason", true)]))
            .add_option(sub("warn", "Warn a member and apply configured escalation.", vec![user("user", "Member", true), s("reason", "Reason", true)]))
            .add_option(sub("purge", "Delete up to 100 recent messages, optionally only from one user.", vec![int("count", "Number of messages (1-100)", true), user("user", "Only delete messages from this member", false)]))
            .add_option(sub("softban", "Ban and immediately unban to remove recent messages.", vec![user("user", "Member", true), s("reason", "Reason", true)]))
            .add_option(sub("lock", "Deny Send Messages for @everyone in a channel.", vec![channel("channel", "Channel (defaults to current)", false)]))
            .add_option(sub("unlock", "Restore Send Messages in a locked channel.", vec![channel("channel", "Channel (defaults to current)", false)]))
            .add_option(sub("slowmode", "Set channel slowmode (0-21600 seconds).", vec![int("seconds", "Slowmode in seconds, 0 disables", true), channel("channel", "Channel (defaults to current)", false)]))
            .add_option(sub("nickname", "Set or clear a member's nickname.", vec![user("user", "Member", true), so("nickname", "New nickname; leave empty to clear")]))
            .add_option(sub("role-add", "Add a role to a member.", vec![user("user", "Member", true), role("role", "Role to add", true)]))
            .add_option(sub("role-remove", "Remove a role from a member.", vec![user("user", "Member", true), role("role", "Role to remove", true)]))
            .add_option(sub("quarantine", "Quarantine a member with the quarantine role.", vec![user("user", "Member", true), s("reason", "Reason", true), io("minutes", "Optional duration in minutes")]))
            .add_option(sub("unquarantine", "Release a member from quarantine.", vec![user("user", "Member", true)]))
            .add_option(sub("mass-ban", "Ban several user ids at once with confirmation and hierarchy checks.", vec![s("users", "Comma or space separated user ids", true), s("reason", "Reason", true), req_bool("confirm", "Must be true to run a mass ban")])),
        CreateCommand::new("cases")
            .description("Search and manage moderation cases.")
            .add_option(sub("view", "Show a case with evidence and notes.", vec![s("case", "Case number (e.g. 12) or case id", true)]))
            .add_option(sub("search", "Search cases by user, reason or case number.", vec![s("query", "Search text", true)]))
            .add_option(sub("note", "Add a moderator note to a case.", vec![s("case", "Case number or id", true), s("text", "Note text", true)]))
            .add_option(sub("status", "Update case status (open, resolved, appealed, closed).", vec![s("case", "Case number or id", true), s("status", "New status", true)]))
            .add_option(sub("list", "List recent cases, optionally for one member.", vec![user("user", "Filter by member", false)])),
        CreateCommand::new("warnings")
            .description("Review and clear warnings for a member.")
            .add_option(sub("list", "List active warnings for a member.", vec![user("user", "Member", true)]))
            .add_option(sub("clear", "Mark a member's warnings as resolved.", vec![user("user", "Member", true), s("reason", "Reason", true)])),
        CreateCommand::new("quarantine")
            .description("Quarantine members who should not interact until reviewed.")
            .add_option(sub("add", "Apply quarantine to a member.", vec![user("user", "Member", true), s("reason", "Reason", true), io("minutes", "Optional duration in minutes")]))
            .add_option(sub("remove", "Remove quarantine from a member.", vec![user("user", "Member", true)]))
            .add_option(sub("list", "List members currently in quarantine.", vec![])),
        CreateCommand::new("lockdown")
            .description("Start or inspect an emergency lockdown.")
            .add_option(sub("start", "Lock channels for @everyone and raise verification requirements.", vec![io("minutes", "Duration in minutes (1-1440, default 30)"), so("reason", "Reason for the lockdown")]))
            .add_option(sub("status", "Show whether a lockdown is active and when it ends.", vec![])),
        CreateCommand::new("unlockdown")
            .description("End an active lockdown.")
            .add_option(sub("end", "Lift the lockdown and restore normal posting permissions.", vec![so("reason", "Reason for ending the lockdown")])),
        CreateCommand::new("logs")
            .description("Configure logging and query the structured log.")
            .add_option(sub("channel", "Set the channel that receives security log embeds.", vec![channel("channel", "Log channel", true)]))
            .add_option(sub("alerts", "Set the channel for urgent administrator alerts.", vec![channel("channel", "Alert channel", true)]))
            .add_option(sub("recent", "Show the most recent security events.", vec![io("limit", "How many events (1-25, default 10)")]))
            .add_option(sub("search", "Search stored events with optional filters.", vec![s("query", "Search text", true), so("category", "Category key such as anti_spam"), so("severity", "info, low, medium, high or critical")])),
        CreateCommand::new("threats")
            .description("Check links and manage server threat intelligence.")
            .add_option(sub("check", "Analyse a URL with local heuristics and configured providers. Never visits it.", vec![s("url", "URL to analyse", true)]))
            .add_option(sub("summary", "Show threat-intelligence totals and provider status.", vec![]))
            .add_option(sub("intel-add", "Add a server-scoped indicator (domain, url, sha256, keyword).", vec![s("indicator", "Indicator to block", true), s("kind", "domain, url, sha256 or keyword", true), so("description", "Why this is blocked")]))
            .add_option(sub("intel-remove", "Remove a server-scoped indicator.", vec![s("indicator", "Exact indicator text", true)])),
        CreateCommand::new("trusted")
            .description("Manage administrators that anti-nuke will not act against.")
            .add_option(sub("list", "List trusted administrators.", vec![]))
            .add_option(sub("add", "Add a trusted administrator.", vec![user("user", "Administrator", true), so("note", "Optional note")]))
            .add_option(sub("remove", "Remove a trusted administrator.", vec![user("user", "Administrator", true)])),
        CreateCommand::new("protect")
            .description("Manage protected roles, channels, categories and webhooks.")
            .add_option(sub("list", "List protected resources.", vec![]))
            .add_option(sub("add", "Protect a resource. Kind: role, channel, category, webhook.", vec![s("kind", "role, channel, category or webhook", true), s("target_id", "Discord id of the resource", true), so("label", "Optional label")]))
            .add_option(sub("remove", "Remove a protected resource.", vec![s("kind", "role, channel, category or webhook", true), s("target_id", "Discord id", true)])),
        CreateCommand::new("appeals")
            .description("Submit and resolve moderation appeals.")
            .add_option(sub("submit", "Submit an appeal for your own case.", vec![int("case_number", "Case number", true), s("reason", "Why the case should be reviewed", true)]))
            .add_option(sub("list", "List appeals (pending, accepted, denied).", vec![so("status", "pending, accepted or denied")]))
            .add_option(sub("resolve", "Accept or deny an appeal.", vec![s("appeal_id", "Appeal id from /appeals list", true), s("decision", "accepted or denied", true), so("resolution", "Resolution notes")])),
        CreateCommand::new("config")
            .description("Server settings, exemptions and presentation.")
            .add_option(sub("view", "Show server settings: channels, timezone, locale, accent and retention.", vec![]))
            .add_option(sub("timezone", "Set the IANA timezone used in reports.", vec![s("timezone", "IANA timezone such as UTC or Europe/Berlin", true)]))
            .add_option(sub("retention", "Set the data-retention window allowed by your plan.", vec![int("days", "Retention in days", true)]))
            .add_option(sub("accent", "Set the dashboard accent colour.", vec![s("color", "signal, cyan, amber, violet or rose", true)]))
            .add_option(sub("locale", "Set the language code used in Guard messages.", vec![s("locale", "Language code such as en or de", true)]))
            .add_option(sub("exempt", "Exempt a role or channel from systems.", vec![s("kind", "role or channel", true), s("target_id", "Discord role or channel id", true), s("systems", "Comma-separated: antispam, automod, impersonation, phishing, antibot, antinuke", true)]))
            .add_option(sub("unexempt", "Remove an exemption.", vec![s("kind", "role or channel", true), s("target_id", "Discord role or channel id", true)])),
        CreateCommand::new("analytics")
            .description("Security and moderation analytics for this server.")
            .add_option(sub("overview", "Detection counts, top categories and incident totals.", vec![io("days", "Days to look back (default 7)")]))
            .add_option(sub("moderation", "Case counts, actions and top moderators.", vec![io("days", "Days to look back (default 30)")]))
            .add_option(sub("verification", "Verification conversion and failures.", vec![io("days", "Days to look back (default 30)")])),
        CreateCommand::new("help").description("How Guard works and where to find documentation.").add_option(so("topic", "Optional command group to get help with")),
        CreateCommand::new("premium").description("Show this server's plan and limits.").add_option(sub("status", "Show the current plan, limits and how plans are assigned.", vec![])),
    ]
}

pub fn command_count() -> usize {
    build_commands().len()
}

pub async fn register(ctx: &Context) -> Result<(), String> {
    let commands = build_commands();
    Command::set_global_commands(&ctx.http, commands)
        .await
        .map(|_| ())
        // Include the Debug form so the Discord 400 response body is logged.
        .map_err(|e| format!("{e} (details: {e:?})"))
}

// ---------------------------------------------------------------- arguments --

fn arg_value(args: &[ResolvedOption<'_>], name: &str) -> Option<String> {
    for o in args {
        if o.name != name {
            continue;
        }
        return match &o.value {
            ResolvedValue::String(s) => Some((*s).to_string()),
            ResolvedValue::Integer(i) => Some(i.to_string()),
            ResolvedValue::Number(n) => Some(n.to_string()),
            ResolvedValue::Boolean(b) => Some(b.to_string()),
            ResolvedValue::User(u, _) => Some(u.id.get().to_string()),
            ResolvedValue::Channel(c) => Some(c.id.get().to_string()),
            ResolvedValue::Role(r) => Some(r.id.get().to_string()),
            _ => None,
        };
    }
    None
}

fn arg_id(args: &[ResolvedOption<'_>], name: &str) -> Option<i64> {
    for o in args {
        if o.name != name {
            continue;
        }
        return match &o.value {
            ResolvedValue::User(u, _) => Some(u.id.get() as i64),
            ResolvedValue::Channel(c) => Some(c.id.get() as i64),
            ResolvedValue::Role(r) => Some(r.id.get() as i64),
            ResolvedValue::Integer(i) => Some(*i),
            _ => None,
        };
    }
    None
}

fn arg_bool(args: &[ResolvedOption<'_>], name: &str) -> Option<bool> {
    for o in args {
        if o.name != name {
            continue;
        }
        if let ResolvedValue::Boolean(b) = &o.value {
            return Some(*b);
        }
    }
    None
}

/// Context for one command invocation.
struct C<'a> {
    ctx: &'a Context,
    state: &'a Shared,
    cmd: &'a CommandInteraction,
    guild_id: i64,
    bundle: &'a GuildBundle,
    actor: i64,
    actor_name: &'a str,
    is_admin: bool,
    is_mod: bool,
    args: &'a [ResolvedOption<'a>],
    top: &'a str,
}

impl<'a> C<'a> {
    fn arg(&self, name: &str) -> Option<String> {
        arg_value(self.args, name)
    }
    fn arg_i(&self, name: &str) -> Option<i64> {
        arg_id(self.args, name)
    }
    fn arg_b(&self, name: &str) -> Option<bool> {
        arg_bool(self.args, name)
    }
    fn gid(&self) -> GuildId {
        GuildId::new(self.guild_id as u64)
    }
    async fn text(&self, text: impl Into<String>) -> Result<(), String> {
        let msg = CreateInteractionResponseMessage::new()
            .content(trunc(&text.into(), 1950))
            .ephemeral(true)
            .allowed_mentions(no_pings());
        self.cmd
            .create_response(&self.ctx.http, CreateInteractionResponse::Message(msg))
            .await
            .map_err(err_str)
    }
    async fn ok(&self, e: CreateEmbed) -> Result<(), String> {
        let msg = CreateInteractionResponseMessage::new()
            .embed(e)
            .ephemeral(true)
            .allowed_mentions(no_pings());
        self.cmd
            .create_response(&self.ctx.http, CreateInteractionResponse::Message(msg))
            .await
            .map_err(err_str)
    }
    async fn deny(&self, what: &str) -> Result<(), String> {
        self.text(format!("❌ You need **{what}** to use `/{}`.", self.top))
            .await
    }
    async fn require_admin(&self) -> Result<bool, String> {
        if !self.is_admin {
            self.deny("Manage Server").await?;
            return Ok(false);
        }
        Ok(true)
    }
    async fn require_mod(&self) -> Result<bool, String> {
        if !self.is_mod {
            self.deny("Moderator permissions (Kick, Ban, Manage Messages or Manage Roles)")
                .await?;
            return Ok(false);
        }
        Ok(true)
    }
}

async fn reply_text(ctx: &Context, cmd: &CommandInteraction, content: &str) {
    let msg = CreateInteractionResponseMessage::new()
        .content(trunc(content, 1950))
        .ephemeral(true)
        .allowed_mentions(no_pings());
    if let Err(e) = cmd
        .create_response(&ctx.http, CreateInteractionResponse::Message(msg))
        .await
    {
        tracing::warn!(error = %e, "could not reply to interaction");
    }
}

// -------------------------------------------------------------- entry point --

pub async fn handle_command(
    ctx: &Context,
    state: &Shared,
    cmd: &CommandInteraction,
) -> Result<(), String> {
    let Some(guild_id_s) = cmd.guild_id else {
        reply_text(ctx, cmd, "Guard commands only work inside a server.").await;
        return Ok(());
    };
    let guild_id = guild_id_s.get() as i64;
    let bundle = match load_bundle(state, guild_id).await {
        Ok(b) => b,
        Err(e) => {
            reply_text(
                ctx,
                cmd,
                &format!("Guard is not ready for this server yet: {e}"),
            )
            .await;
            return Ok(());
        }
    };
    let actor = cmd.user.id.get() as i64;
    let perms = cmd.member.as_ref().and_then(|m| m.permissions);
    let is_admin = state.owner_of(guild_id) == Some(actor)
        || perms.is_some_and(|p| p.administrator() || p.manage_guild());
    let is_mod = is_admin
        || perms.is_some_and(|p| {
            p.kick_members()
                || p.ban_members()
                || p.manage_messages()
                || p.manage_roles()
                || p.manage_threads()
        });
    let actor_name = cmd
        .member
        .as_ref()
        .and_then(|m| m.nick.clone())
        .or_else(|| cmd.user.global_name.clone())
        .unwrap_or_else(|| cmd.user.name.clone());
    let options = cmd.data.options();
    let (sub_name, args): (&str, Vec<ResolvedOption>) = match options.into_iter().next() {
        Some(ResolvedOption {
            name,
            value: ResolvedValue::SubCommand(args),
            ..
        }) => (name, args),
        Some(ResolvedOption { name, .. }) => (name, Vec::new()),
        None => ("", Vec::new()),
    };
    let top = cmd.data.name.as_str();
    let c = C {
        ctx,
        state,
        cmd,
        guild_id,
        bundle: &bundle,
        actor,
        actor_name: &actor_name,
        is_admin,
        is_mod,
        args: &args,
        top,
    };
    let result = match top {
        "security" => cmd_security(&c, sub_name).await,
        "antiraid" => cmd_antiraid(&c, sub_name).await,
        "antinuke" => cmd_antinuke(&c, sub_name).await,
        "antispam" => cmd_antispam(&c, sub_name).await,
        "automod" => cmd_automod(&c, sub_name).await,
        "verification" => cmd_verification(&c, sub_name).await,
        "moderation" => cmd_moderation(&c, sub_name).await,
        "cases" => cmd_cases(&c, sub_name).await,
        "warnings" => cmd_warnings(&c, sub_name).await,
        "quarantine" => cmd_quarantine(&c, sub_name).await,
        "lockdown" => cmd_lockdown(&c, sub_name).await,
        "unlockdown" => cmd_unlockdown(&c, sub_name).await,
        "logs" => cmd_logs(&c, sub_name).await,
        "threats" => cmd_threats(&c, sub_name).await,
        "trusted" => cmd_trusted(&c, sub_name).await,
        "protect" => cmd_protect(&c, sub_name).await,
        "appeals" => cmd_appeals(&c, sub_name).await,
        "config" => cmd_config(&c, sub_name).await,
        "analytics" => cmd_analytics(&c, sub_name).await,
        "help" => cmd_help(&c).await,
        "premium" => cmd_premium(&c).await,
        other => Err(format!("Unknown command `/{other}`.")),
    };
    if let Err(e) = result {
        tracing::warn!(command = top, error = %e, "slash command failed");
        reply_text(ctx, cmd, &format!("❌ {e}")).await;
    }
    Ok(())
}

// ---------------------------------------------------------------- utilities --

async fn save_policy(c: &C<'_>, key: &str, row_enabled: bool, value: Value) -> Result<(), String> {
    c.state
        .store
        .set_policy(c.guild_id, key, row_enabled, &value, Some(c.actor))
        .await
        .map_err(err_str)?;
    c.state.invalidate(c.guild_id);
    let _ = c
        .state
        .store
        .insert_audit_log(
            Some(c.guild_id),
            Some(c.actor),
            "policy.updated",
            Some(key),
            None,
            &json!({ "via": "discord", "enabled": row_enabled }),
        )
        .await;
    emit(
        c.state,
        SecurityEvent::new(
            c.guild_id,
            Category::ConfigChange,
            "policy.updated",
            Severity::Low,
            format!(
                "{} policy updated by {} via Discord",
                policy_label(key),
                c.actor_name
            ),
        )
        .actor(c.actor)
        .payload(json!({ "policy": key, "enabled": row_enabled })),
    )
    .await;
    c.state
        .publish(
            c.guild_id,
            "policy.updated",
            json!({ "key": key, "enabled": row_enabled }),
        )
        .await;
    Ok(())
}

async fn reset_policy(c: &C<'_>, key: &str) -> Result<(), String> {
    let default = default_policy_config(key).ok_or("Unknown policy.")?;
    save_policy(c, key, default_policy_enabled(key), default).await?;
    c.text(format!(
        "✅ {} policy restored to defaults.",
        policy_label(key)
    ))
    .await
}

async fn create_case(
    c: &C<'_>,
    target: i64,
    username: Option<String>,
    action: &str,
    reason: &str,
    duration_seconds: Option<i64>,
    evidence: Value,
) -> Result<ModerationCaseRow, String> {
    let now = Utc::now();
    let canonical = mod_engine::canonical_action(action)
        .unwrap_or(action)
        .to_string();
    let new = NewCase {
        target_id: target,
        target_username: username,
        moderator_id: c.actor,
        action: canonical.clone(),
        reason: trunc(reason, 900),
        duration_seconds,
        evidence,
        expires_at: duration_seconds.map(|d| now + ChronoDuration::seconds(d)),
    };
    c.state
        .store
        .create_case(c.guild_id, &new, mod_engine::is_offense(&canonical))
        .await
        .map_err(err_str)
}

async fn find_case(c: &C<'_>, raw: &str) -> Result<Option<ModerationCaseRow>, String> {
    let t = raw.trim().trim_start_matches('#');
    if let Ok(n) = t.parse::<i32>() {
        return c
            .state
            .store
            .get_case_by_number(c.guild_id, n)
            .await
            .map_err(err_str);
    }
    if let Ok(id) = Uuid::parse_str(t) {
        return c
            .state
            .store
            .get_case(c.guild_id, id)
            .await
            .map_err(err_str);
    }
    Ok(None)
}

async fn apply_escalation(c: &C<'_>, target: i64, username: Option<&str>) -> Option<String> {
    let policy = &c.bundle.moderation;
    if !policy.escalation_enabled {
        return None;
    }
    let offenses = c
        .state
        .store
        .offense_count(c.guild_id, target, policy.escalation_window_days.max(1))
        .await
        .unwrap_or(0)
        .max(0) as u32;
    let step = mod_engine::escalation_for(policy, offenses)?.clone();
    let gid = c.gid();
    let uid = UserId::new(target as u64);
    if Some(target) == c.state.owner_of(c.guild_id) || target == c.state.bot_user_id() {
        return None;
    }
    let minutes = step.duration_minutes.unwrap_or(60).clamp(1, 40320);
    match step.action.as_str() {
        "timeout" => {
            let ts = Timestamp::from_unix_timestamp(Utc::now().timestamp() + minutes as i64 * 60)
                .ok()?;
            if c.ctx
                .http
                .edit_member(
                    gid,
                    uid,
                    &EditMember::new().disable_communication_until_datetime(ts),
                    Some("Guard: escalation after repeat offenses"),
                )
                .await
                .is_ok()
            {
                let _ = create_case(
                    c,
                    target,
                    username.map(|s| s.to_string()),
                    "timeout",
                    "Automatic escalation after repeat offenses",
                    Some(minutes as i64 * 60),
                    json!({ "escalation": true, "offense_number": offenses }),
                )
                .await;
                return Some(format!(
                    "Automatic escalation: timeout for {minutes} minute(s) (offense #{offenses})."
                ));
            }
            None
        }
        "kick" => {
            if c.ctx
                .http
                .kick_member(gid, uid, Some("Guard: escalation after repeat offenses"))
                .await
                .is_ok()
            {
                let _ = create_case(
                    c,
                    target,
                    username.map(|s| s.to_string()),
                    "kick",
                    "Automatic escalation after repeat offenses",
                    None,
                    json!({ "escalation": true, "offense_number": offenses }),
                )
                .await;
                return Some(format!(
                    "Automatic escalation: member kicked (offense #{offenses})."
                ));
            }
            None
        }
        _ => None,
    }
}

fn display_of(c: &C<'_>, target: Option<i64>) -> Option<String> {
    let _ = (c, target);
    None
}

// ---------------------------------------------------------------- /security --

async fn cmd_security(c: &C<'_>, sub: &str) -> Result<(), String> {
    match sub {
        "status" => {
            if !c.require_admin().await? {
                return Ok(());
            }
            let o = c
                .state
                .store
                .overview(c.guild_id, 1)
                .await
                .map_err(err_str)?;
            let e = embed("Guard security status")
                .field("Status", format!("{} (posture score {}/100)", o.security_status.to_uppercase(), o.security_score), true)
                .field("Plan", o.plan, true)
                .field("Members", o.member_count.to_string(), true)
                .field("Detections (24h)", format!("{} ({} contained)", o.detections_24h, o.blocked_24h), true)
                .field("Active incidents", format!("{} ({} critical)", o.active_incidents, o.critical_incidents), true)
                .field("Raid attempts", o.raid_attempts.to_string(), true)
                .field("Verification pending", o.verification.pending.to_string(), true)
                .description("Posture score is derived from stored incidents and detections; it is an indicator, not a guarantee.");
            c.ok(e).await
        }
        "health" => {
            if !c.require_admin().await? {
                return Ok(());
            }
            let b = c.bundle;
            let on = |v: bool| if v { "✅ enabled" } else { "⛔ disabled" };
            let e = embed("Protection health").fields([
                (
                    "Anti-Raid",
                    format!(
                        "{} · {} joins/{}s · young < {}d",
                        on(b.antiraid.enabled),
                        b.antiraid.join_threshold,
                        b.antiraid.window_seconds,
                        b.antiraid.min_account_age_days
                    ),
                    true,
                ),
                (
                    "Anti-Nuke",
                    format!(
                        "{} · {}s window · {}",
                        on(b.antinuke.enabled),
                        b.antinuke.window_seconds,
                        if b.antinuke.notify_only {
                            "notify only"
                        } else {
                            "containment"
                        }
                    ),
                    true,
                ),
                (
                    "Anti-Spam",
                    format!(
                        "{} · {}/{}s · timeout {}m",
                        on(b.antispam.enabled),
                        b.antispam.max_messages,
                        b.antispam.window_seconds,
                        b.antispam.timeout_minutes
                    ),
                    true,
                ),
                (
                    "AutoMod",
                    format!(
                        "{} · {} rule(s)",
                        on(b.automod.enabled),
                        b.automod.rules.iter().filter(|r| r.enabled).count()
                    ),
                    true,
                ),
                (
                    "Anti-Phishing",
                    format!(
                        "{} · safe_browsing {} · urlhaus {}",
                        on(b.phishing.enabled),
                        b.phishing.use_safe_browsing,
                        b.phishing.use_urlhaus
                    ),
                    true,
                ),
                (
                    "Anti-Impersonation",
                    format!(
                        "{} · {} protected identit(ies) + {} trusted admin(s)",
                        on(b.impersonation.enabled),
                        b.impersonation.protected_identities.len(),
                        b.trusted.len()
                    ),
                    true,
                ),
                (
                    "Anti-Bot",
                    format!(
                        "{} · {} allowlisted · on unauthorized: {:?}",
                        on(b.antibot.enabled),
                        b.antibot.allowlist_user_ids.len(),
                        b.antibot.on_unauthorized
                    ),
                    true,
                ),
                (
                    "Account Security",
                    format!(
                        "{} · min age {}d · auto-quarantine at {}",
                        on(b.account.enabled),
                        b.account.min_account_age_days,
                        b.account.auto_quarantine_score
                    ),
                    true,
                ),
                (
                    "Verification",
                    format!(
                        "{} · {:?} method · {} verified role",
                        on(b.verification.enabled),
                        b.verification.method,
                        if b.verification.verified_role_id.is_some() {
                            "set"
                        } else {
                            "not set"
                        }
                    ),
                    true,
                ),
                (
                    "Logging",
                    format!(
                        "log channel: {} · alert channel: {}",
                        if b.settings.log_channel_id.is_some() {
                            "set"
                        } else {
                            "not set"
                        },
                        if b.settings.alert_channel_id.is_some() {
                            "set"
                        } else {
                            "not set"
                        }
                    ),
                    false,
                ),
            ]);
            c.ok(e).await
        }
        _ => c.text("Usage: /security status | health").await,
    }
}

// ---------------------------------------------------------------- /antiraid --

async fn cmd_antiraid(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    let mut p = c.bundle.antiraid.clone();
    match sub {
        "status" => {
            let e = embed("Anti-raid policy").fields([
                ("Enabled", p.enabled.to_string(), true),
                (
                    "Join threshold",
                    format!("{} joins / {}s", p.join_threshold, p.window_seconds),
                    true,
                ),
                (
                    "Severe multiplier",
                    format!("{}×", p.severe_multiplier),
                    true,
                ),
                (
                    "Account age",
                    format!(
                        "younger than {} day(s) are suspicious",
                        p.min_account_age_days
                    ),
                    true,
                ),
                (
                    "Ratio",
                    format!(
                        "{:.0}% young with at least {} joins",
                        p.suspicious_join_ratio * 100.0,
                        p.min_joins_for_ratio
                    ),
                    true,
                ),
                (
                    "Bot joins",
                    format!("alert at {} bot joins", p.bot_join_threshold),
                    true,
                ),
                (
                    "Churn",
                    format!("alert at {} join/leave cycles", p.churn_threshold),
                    true,
                ),
                (
                    "Lockdown",
                    format!(
                        "on severe: {} · {} min",
                        p.lockdown_on_severe, p.lockdown_minutes
                    ),
                    true,
                ),
                (
                    "Quarantine",
                    format!("suspicious accounts: {}", p.quarantine_suspicious_accounts),
                    true,
                ),
                (
                    "Verification escalation",
                    p.verification_escalation.to_string(),
                    true,
                ),
                (
                    "Auto recovery",
                    format!(
                        "{} · quiet {}s (a manual lockdown is never lifted automatically)",
                        p.auto_recovery, p.recovery_quiet_seconds
                    ),
                    true,
                ),
            ]);
            c.ok(e).await
        }
        "enable" => {
            let on = c.arg_b("enabled").ok_or("enabled is required.")?;
            p.enabled = on;
            save_policy(
                c,
                "antiraid",
                on,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Anti-raid is now **{}**.",
                if on { "enabled" } else { "disabled" }
            ))
            .await
        }
        "thresholds" => {
            let jt = c.arg_i("join_threshold").unwrap_or(p.join_threshold as i64);
            let ws = c.arg_i("window_seconds").unwrap_or(p.window_seconds as i64);
            let age = c
                .arg_i("min_account_age_days")
                .unwrap_or(p.min_account_age_days as i64);
            if !(1..=1000).contains(&jt) || !(5..=3600).contains(&ws) || !(0..=365).contains(&age) {
                return c.text("❌ Limits: join_threshold 1–1000, window_seconds 5–3600, min_account_age_days 0–365.").await;
            }
            p.join_threshold = jt as u32;
            p.window_seconds = ws as u64;
            p.min_account_age_days = age as u32;
            save_policy(
                c,
                "antiraid",
                c.bundle.on("antiraid") || p.enabled,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Anti-raid thresholds set: {} joins / {}s, minimum account age {} day(s).",
                p.join_threshold, p.window_seconds, p.min_account_age_days
            ))
            .await
        }
        "reset" => reset_policy(c, "antiraid").await,
        _ => {
            c.text("Usage: /antiraid status | enable | thresholds | reset")
                .await
        }
    }
}

// ---------------------------------------------------------------- /antinuke --

async fn cmd_antinuke(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    let mut p = c.bundle.antinuke.clone();
    match sub {
        "status" => {
            let t = &p.thresholds;
            let e = embed("Anti-nuke policy").fields([
                ("Enabled", p.enabled.to_string(), true),
                ("Window", format!("{} seconds", p.window_seconds), true),
                (
                    "Mode",
                    if p.notify_only {
                        "notify only"
                    } else {
                        "automatic containment"
                    }
                    .to_string(),
                    true,
                ),
                (
                    "Containment",
                    format!(
                        "strip roles: {} · lockdown: {}",
                        p.strip_roles_on_containment, p.lockdown_on_containment
                    ),
                    true,
                ),
                (
                    "Bots / owner",
                    format!(
                        "ignore other bots: {} · owner always trusted",
                        p.ignore_bots
                    ),
                    true,
                ),
                (
                    "Channel delete / create",
                    format!("{} / {}", t.channel_delete, t.channel_create),
                    true,
                ),
                (
                    "Role delete / create",
                    format!("{} / {}", t.role_delete, t.role_create),
                    true,
                ),
                ("Ban / kick", format!("{} / {}", t.ban, t.kick), true),
                (
                    "Webhook / permission",
                    format!("{} / {}", t.webhook_change, t.permission_change),
                    true,
                ),
                (
                    "Bot add / integration",
                    format!("{} / {}", t.bot_add, t.integration_change),
                    true,
                ),
                (
                    "Trusted admins",
                    format!("{} configured (plus the owner)", c.bundle.trusted.len()),
                    false,
                ),
            ]);
            c.ok(e).await
        }
        "enable" => {
            let on = c.arg_b("enabled").ok_or("enabled is required.")?;
            p.enabled = on;
            save_policy(
                c,
                "antinuke",
                on,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Anti-nuke is now **{}**.",
                if on { "enabled" } else { "disabled" }
            ))
            .await
        }
        "threshold" => {
            let action = c.arg("action").unwrap_or_default().to_ascii_lowercase();
            let value = c.arg_i("value").ok_or("value is required.")?;
            if !(1..=1000).contains(&value) {
                return c.text("❌ The threshold must be between 1 and 1000.").await;
            }
            let v = value as u32;
            match action.as_str() {
                "channel_delete" => p.thresholds.channel_delete = v,
                "channel_create" => p.thresholds.channel_create = v,
                "role_delete" => p.thresholds.role_delete = v,
                "role_create" => p.thresholds.role_create = v,
                "ban" => p.thresholds.ban = v,
                "kick" => p.thresholds.kick = v,
                "webhook_change" => p.thresholds.webhook_change = v,
                "permission_change" => p.thresholds.permission_change = v,
                "bot_add" => p.thresholds.bot_add = v,
                "integration_change" => p.thresholds.integration_change = v,
                _ => return c.text("❌ action must be one of: channel_delete, channel_create, role_delete, role_create, ban, kick, webhook_change, permission_change, bot_add, integration_change.").await,
            }
            save_policy(
                c,
                "antinuke",
                c.bundle.on("antinuke") || p.enabled,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Anti-nuke threshold `{action}` set to {v} action(s) per {} seconds.",
                p.window_seconds
            ))
            .await
        }
        "reset" => reset_policy(c, "antinuke").await,
        _ => {
            c.text("Usage: /antinuke status | enable | threshold | reset")
                .await
        }
    }
}

// ---------------------------------------------------------------- /antispam --

async fn cmd_antispam(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    let mut p = c.bundle.antispam.clone();
    match sub {
        "status" => {
            let e = embed("Anti-spam policy").fields([
                ("Enabled", p.enabled.to_string(), true),
                (
                    "Flood",
                    format!("{} messages / {}s", p.max_messages, p.window_seconds),
                    true,
                ),
                (
                    "Duplicates",
                    format!(
                        "{} in {}s",
                        p.duplicate_threshold, p.duplicate_window_seconds
                    ),
                    true,
                ),
                (
                    "Mentions / emoji",
                    format!("{} mentions · {} emoji", p.mention_limit, p.emoji_limit),
                    true,
                ),
                (
                    "Caps",
                    format!(
                        "{:.0}% in at least {} letters",
                        p.caps_ratio * 100.0,
                        p.caps_min_length
                    ),
                    true,
                ),
                (
                    "Links / invites",
                    format!("{} links · {} invites", p.link_limit, p.invite_limit),
                    true,
                ),
                (
                    "Attachments",
                    format!("{} per window", p.attachment_limit),
                    true,
                ),
                (
                    "Response",
                    format!(
                        "delete messages: {} · timeout: {} min",
                        p.delete_messages, p.timeout_minutes
                    ),
                    true,
                ),
                (
                    "Escalation",
                    format!(
                        "warn first: {} · escalate after {} warnings in {}h",
                        p.warn_on_first, p.escalate_after, p.repeat_decay_hours
                    ),
                    true,
                ),
                (
                    "Exemptions",
                    format!(
                        "{} role(s) · {} channel(s) · {} channel override(s)",
                        p.exempt_roles.len(),
                        p.exempt_channels.len(),
                        p.channel_overrides.len()
                    ),
                    true,
                ),
            ]);
            c.ok(e).await
        }
        "enable" => {
            let on = c.arg_b("enabled").ok_or("enabled is required.")?;
            p.enabled = on;
            save_policy(
                c,
                "antispam",
                on,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Anti-spam is now **{}**.",
                if on { "enabled" } else { "disabled" }
            ))
            .await
        }
        "limits" => {
            let max = c.arg_i("max_messages").unwrap_or(p.max_messages as i64);
            let window = c.arg_i("window_seconds").unwrap_or(p.window_seconds as i64);
            let timeout = c
                .arg_i("timeout_minutes")
                .unwrap_or(p.timeout_minutes as i64);
            if !(1..=100).contains(&max)
                || !(1..=600).contains(&window)
                || !(1..=1440).contains(&timeout)
            {
                return c.text("❌ Limits: max_messages 1–100, window_seconds 1–600, timeout_minutes 1–1440.").await;
            }
            p.max_messages = max as u32;
            p.window_seconds = window as u64;
            p.timeout_minutes = timeout as u32;
            save_policy(
                c,
                "antispam",
                c.bundle.on("antispam") || p.enabled,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Anti-spam limits set: {} messages / {}s, timeout {} minute(s).",
                p.max_messages, p.window_seconds, p.timeout_minutes
            ))
            .await
        }
        "reset" => reset_policy(c, "antispam").await,
        _ => {
            c.text("Usage: /antispam status | enable | limits | reset")
                .await
        }
    }
}

// ----------------------------------------------------------------- /automod --

fn rule_actions_for(action: &str) -> Result<Vec<RuleAction>, String> {
    match action.to_ascii_lowercase().as_str() {
        "delete" => Ok(vec![RuleAction::Delete, RuleAction::Log]),
        "warn" => Ok(vec![RuleAction::Delete, RuleAction::Warn]),
        "timeout" => Ok(vec![
            RuleAction::Delete,
            RuleAction::Timeout { minutes: 10 },
            RuleAction::Warn,
        ]),
        "quarantine" => Ok(vec![
            RuleAction::Delete,
            RuleAction::Quarantine,
            RuleAction::NotifyAdmins,
        ]),
        _ => Err("action must be delete, warn, timeout or quarantine.".into()),
    }
}

async fn cmd_automod(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    let mut p = c.bundle.automod.clone();
    match sub {
        "list" => {
            let e = if p.rules.is_empty() {
                embed("AutoMod rules").description("No custom rules are configured. Add one with `/automod add-word` or `/automod add-phrase`, or build rules visually in the dashboard.")
            } else {
                let mut e = embed("AutoMod rules");
                for r in &p.rules {
                    e = e.field(
                        format!("#{} {}", r.id, if r.enabled { "" } else { "(disabled) " })
                            .trim_end()
                            .to_string()
                            + &format!(" {}", r.name),
                        format!(
                            "scope: {:?} · {} · matchers: {} · actions: {}",
                            r.scope,
                            if r.enabled { "enabled" } else { "disabled" },
                            if r.matchers.is_empty() {
                                "none".to_string()
                            } else {
                                r.matchers
                                    .iter()
                                    .map(|m| m.label())
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            },
                            r.actions
                                .iter()
                                .map(|a| format!("{a:?}"))
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "test" => {
            let text = c.arg("text").unwrap_or_default();
            let input = AutoModInput {
                user_id: c.actor,
                channel_id: 0,
                content: &text,
                username: c.actor_name,
                nickname: None,
                author_roles: &[],
                attachments: &[],
            };
            let mut base = format!("Testing: `{}`", trunc(&text.replace('`', "'"), 500));
            if p.rules.is_empty() {
                base.push_str("\n\nNo rules are configured, so nothing would fire.");
            }
            base.push_str("\nOnly enabled rules run in production; disabled rules are evaluated here for information.");
            let mut e = embed("AutoMod rule test").description(base);
            for r in &p.rules {
                let t: RuleTest = automod::test_rule(r, &input);
                let reason = t.reason.clone().unwrap_or_default();
                e = e.field(
                    format!("{} {}", if t.matched { "🔴" } else { "⚪" }, r.name),
                    format!(
                        "{} · matched: {} · {}",
                        if r.enabled {
                            "enabled"
                        } else {
                            "disabled (would not run)"
                        },
                        if t.matched {
                            t.matched_matchers.join(", ")
                        } else {
                            "no matcher".into()
                        },
                        trunc(&reason, 300)
                    ),
                    false,
                );
            }
            c.ok(e).await
        }
        "toggle" => {
            let id = c.arg("rule_id").unwrap_or_default();
            let Some(rule) = p.rules.iter_mut().find(|r| r.id == id) else {
                return c
                    .text(format!("❌ No rule with id `{id}`. Use `/automod list`."))
                    .await;
            };
            rule.enabled = !rule.enabled;
            let name = rule.name.clone();
            let now = rule.enabled;
            save_policy(
                c,
                "automod",
                c.bundle.on("automod") || p.enabled,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Rule `{id}` ({name}) is now **{}**.",
                if now { "enabled" } else { "disabled" }
            ))
            .await
        }
        "add-word" | "add-phrase" => {
            let word = c
                .arg(if sub == "add-word" { "word" } else { "phrase" })
                .unwrap_or_default()
                .trim()
                .to_string();
            if word.is_empty() || word.chars().count() > 200 {
                return c
                    .text("❌ The text must be between 1 and 200 characters.")
                    .await;
            }
            if p.rules.len() >= 100 {
                return c
                    .text("❌ The rule limit (100) has been reached. Delete a rule first.")
                    .await;
            }
            let action = c.arg("action").unwrap_or_else(|| "warn".into());
            let actions = match rule_actions_for(&action) {
                Ok(a) => a,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let id = format!("custom-{}", &Uuid::new_v4().simple().to_string()[..8]);
            let matcher = if sub == "add-word" {
                RuleMatcher::ContainsWord { word: word.clone() }
            } else {
                RuleMatcher::ContainsPhrase {
                    phrase: word.clone(),
                }
            };
            let rule = AutoModRule {
                id: id.clone(),
                name: format!(
                    "{}: {}",
                    if sub == "add-word" { "Word" } else { "Phrase" },
                    trunc(&word, 60)
                ),
                enabled: true,
                scope: RuleScope::Content,
                match_all: false,
                matchers: vec![matcher],
                actions,
                severity: Severity::Medium,
                reason: Some(format!("Blocked by server rule {id}")),
                exempt_roles: vec![],
                exempt_channels: vec![],
            };
            p.rules.push(rule);
            save_policy(
                c,
                "automod",
                c.bundle.on("automod") || p.enabled,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!("✅ Rule `{id}` created: block `{}` with action `{action}`. Test it with `/automod test`.", trunc(&word, 100))).await
        }
        "delete" => {
            let id = c.arg("rule_id").unwrap_or_default();
            let before = p.rules.len();
            p.rules.retain(|r| r.id != id);
            if p.rules.len() == before {
                return c
                    .text(format!("❌ No rule with id `{id}`. Use `/automod list`."))
                    .await;
            }
            save_policy(
                c,
                "automod",
                c.bundle.on("automod") || p.enabled,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!("✅ Rule `{id}` deleted.")).await
        }
        _ => {
            c.text("Usage: /automod list | test | toggle | add-word | add-phrase | delete")
                .await
        }
    }
}

// ------------------------------------------------------------ /verification --

async fn cmd_verification(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    let mut p = c.bundle.verification.clone();
    match sub {
        "status" => {
            let e = embed("Verification policy").fields([
                ("Enabled", p.enabled.to_string(), true),
                ("Method", format!("{:?}", p.method), true),
                (
                    "Verified role",
                    p.verified_role_id
                        .map(|r| format!("<@&{r}>"))
                        .unwrap_or_else(|| "not set".into()),
                    true,
                ),
                (
                    "Quarantine role",
                    p.quarantine_role_id
                        .map(|r| format!("<@&{r}>"))
                        .unwrap_or_else(|| "not set".into()),
                    true,
                ),
                (
                    "Timeout",
                    format!(
                        "{} seconds · kick on timeout: {}",
                        p.timeout_seconds, p.kick_on_timeout
                    ),
                    true,
                ),
                (
                    "Minimum account age",
                    format!("{} day(s)", p.min_account_age_days),
                    true,
                ),
                (
                    "CAPTCHA",
                    format!(
                        "{} characters · {} attempts · progressive below {} days",
                        p.challenge_length, p.max_attempts, p.challenge_below_age_days
                    ),
                    true,
                ),
                (
                    "Delivery",
                    if p.send_in_dm {
                        "direct message".into()
                    } else {
                        format!(
                            "prompt channel {}",
                            p.prompt_channel_id
                                .map(|x| format!("<#{x}>"))
                                .unwrap_or_else(|| "not set".into())
                        )
                    },
                    true,
                ),
            ]);
            c.ok(e).await
        }
        "setup" => {
            let verified = c
                .arg_i("verified_role")
                .ok_or("verified_role is required.")?;
            let method = c.arg("method").unwrap_or_default().to_ascii_lowercase();
            let method_enum = match method.as_str() {
                "button" => VerificationMethod::Button,
                "captcha" => VerificationMethod::Captcha,
                "progressive" => VerificationMethod::Progressive,
                _ => {
                    return c
                        .text("❌ method must be button, captcha or progressive.")
                        .await
                }
            };
            if verified == c.guild_id {
                return c.text("❌ The verified role cannot be @everyone.").await;
            }
            p.verified_role_id = Some(verified);
            p.method = method_enum;
            if let Some(q) = c.arg_i("quarantine_role") {
                if q == c.guild_id {
                    return c.text("❌ The quarantine role cannot be @everyone.").await;
                }
                p.quarantine_role_id = Some(q);
            }
            if let Some(t) = c.arg_i("timeout_seconds") {
                if !(30..=86_400).contains(&t) {
                    return c
                        .text("❌ timeout_seconds must be between 30 and 86400.")
                        .await;
                }
                p.timeout_seconds = t as u64;
            }
            p.enabled = true;
            save_policy(
                c,
                "verification",
                true,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text(format!(
                "✅ Verification enabled with method **{method}**. Members receive the prompt and are granted <@&{verified}> after completing it.{} Use `/verification panel` to post a prompt in a channel, or it is sent on join.",
                p.quarantine_role_id.map(|q| format!(" Quarantine role: <@&{q}>.")).unwrap_or_default()
            ))
            .await
        }
        "panel" => {
            if !p.enabled {
                return c
                    .text("❌ Verification is disabled. Run `/verification setup` first.")
                    .await;
            }
            let target = p.prompt_channel_id.unwrap_or(c.cmd.channel_id.get() as i64);
            let e = embed(&if p.title.trim().is_empty() { "Verification".into() } else { p.title.clone() })
                .description(if p.body.trim().is_empty() { "Press the button below to verify and unlock the server.".into() } else { p.body.clone() })
                .field("How to verify", "Press the Verify button. You will receive a CAPTCHA if this server requires one for your account.", false);
            let row =
                serenity::all::CreateActionRow::Buttons(vec![serenity::all::CreateButton::new(
                    format!("guard:verify:panel:{}", c.guild_id),
                )
                .style(serenity::all::ButtonStyle::Success)
                .label(if p.button_label.trim().is_empty() {
                    "Verify".to_string()
                } else {
                    p.button_label.clone()
                })]);
            let channel = serenity::model::id::ChannelId::new(target as u64);
            match channel
                .send_message(
                    &c.ctx.http,
                    serenity::all::CreateMessage::new()
                        .embed(e)
                        .components(vec![row])
                        .allowed_mentions(no_pings()),
                )
                .await
            {
                Ok(_) => {
                    c.text(format!("✅ Verification panel posted in <#{target}>."))
                        .await
                }
                Err(e) => Err(format!("Could not post the panel in <#{target}>: {e}")),
            }
        }
        "disable" => {
            p.enabled = false;
            save_policy(
                c,
                "verification",
                false,
                serde_json::to_value(&p).map_err(err_str)?,
            )
            .await?;
            c.text("✅ Verification is now disabled. New members will not be prompted.")
                .await
        }
        "stats" => {
            let s = c
                .state
                .store
                .verification_stats(c.guild_id, 30)
                .await
                .map_err(err_str)?;
            let e = embed("Verification statistics · 30 days").fields([
                ("Started", s.total.to_string(), true),
                ("Verified", s.verified.to_string(), true),
                ("Pending", s.pending.to_string(), true),
                ("Failed", s.failed.to_string(), true),
                ("Expired", s.expired.to_string(), true),
                ("Escalated", s.escalated.to_string(), true),
                (
                    "Conversion",
                    format!("{:.1}%", s.conversion_rate * 100.0),
                    true,
                ),
                (
                    "Avg completion",
                    s.avg_completion_seconds
                        .map(|v| format!("{:.0}s", v))
                        .unwrap_or_else(|| "—".into()),
                    true,
                ),
            ]);
            c.ok(e).await
        }
        _ => {
            c.text("Usage: /verification status | setup | panel | disable | stats")
                .await
        }
    }
}

// -------------------------------------------------------------- /moderation --

async fn cmd_moderation(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_mod().await? {
        return Ok(());
    }
    let guild = c.gid();
    let me = c.state.bot_user_id();
    let owner = c.state.owner_of(c.guild_id);
    let target = c.arg_i("user");
    let reason = c.arg("reason").unwrap_or_default();
    let target_name = |_t: Option<i64>| display_of(c, None);
    let guard_target = |t: i64| -> Result<(), String> {
        if Some(t) == owner {
            return Err("Guard will not action the server owner. Use Discord's own tools if the owner must be actioned.".into());
        }
        if t == me {
            return Err("Guard will not action itself.".into());
        }
        Ok(())
    };

    match sub {
        "ban" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            if reason.trim().is_empty() {
                return c.text("❌ A reason is required for bans.").await;
            }
            let days = c.arg_i("delete_days").unwrap_or(0).clamp(0, 7) as u8;
            match c.ctx.http.ban_user(guild, UserId::new(t as u64), days, Some(&reason)).await {
                Ok(_) => {
                    let case = create_case(c, t, target_name(target), "ban", &reason, None, json!({ "delete_days": days })).await?;
                    c.text(format!("🔨 Banned <@{t}> · case #{} · deleted {days} day(s) of messages.", case.case_number)).await
                }
                Err(e) => c.text(format!("❌ Discord rejected the ban: {e}")).await,
            }
        }
        "unban" => {
            let raw = c.arg("user_id").unwrap_or_default();
            let t: i64 = raw.trim().parse().map_err(|_| "user_id must be a numeric Discord user id.")?;
            match c.ctx.http.remove_ban(guild, UserId::new(t as u64), Some(&reason)).await {
                Ok(_) => {
                    let case = create_case(c, t, None, "unban", &reason, None, json!({})).await?;
                    c.text(format!("✅ Unbanned `{t}` · case #{}.", case.case_number)).await
                }
                Err(e) => c.text(format!("❌ Discord rejected the unban: {e}")).await,
            }
        }
        "kick" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            match c.ctx.http.kick_member(guild, UserId::new(t as u64), Some(&reason)).await {
                Ok(_) => {
                    let case = create_case(c, t, target_name(target), "kick", &reason, None, json!({})).await?;
                    c.text(format!("👢 Kicked <@{t}> · case #{}.", case.case_number)).await
                }
                Err(e) => c.text(format!("❌ Discord rejected the kick: {e}")).await,
            }
        }
        "timeout" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            let secs = parse_duration_secs(&c.arg("duration").unwrap_or_default()).ok_or("duration must look like 30m, 2h or 1d.")?.clamp(60, 28 * 86_400);
            let ts = Timestamp::from_unix_timestamp(Utc::now().timestamp() + secs).map_err(err_str)?;
            match c.ctx.http.edit_member(guild, UserId::new(t as u64), &EditMember::new().disable_communication_until_datetime(ts), Some(&reason)).await {
                Ok(_) => {
                    let case = create_case(c, t, target_name(target), "timeout", &reason, Some(secs), json!({})).await?;
                    c.text(format!("⏳ Timed out <@{t}> for {} · case #{}.", guard_core_duration(secs), case.case_number)).await
                }
                Err(e) => c.text(format!("❌ Discord rejected the timeout: {e}")).await,
            }
        }
        "untimeout" => {
            let t = target.ok_or("user is required.")?;
            match c.ctx.http.edit_member(guild, UserId::new(t as u64), &EditMember::new().enable_communication(), Some(&reason)).await {
                Ok(_) => {
                    let case = create_case(c, t, target_name(target), "untimeout", &reason, None, json!({})).await?;
                    c.text(format!("✅ Timeout removed from <@{t}> · case #{}.", case.case_number)).await
                }
                Err(e) => c.text(format!("❌ Discord rejected the change: {e}")).await,
            }
        }
        "warn" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            let case = create_case(c, t, target_name(target), "warn", &reason, None, json!({})).await?;
            let mut out = format!("⚠️ Warned <@{t}> · case #{} · previous offenses: {}.", case.case_number, case.previous_offenses);
            if c.bundle.moderation.escalation_enabled {
                if let Some(note) = apply_escalation(c, t, target_name(target).as_deref()).await {
                    out.push(' ');
                    out.push_str(&note);
                }
            }
            c.text(out).await
        }
        "purge" => {
            let count = c.arg_i("count").unwrap_or(0).clamp(1, 100) as u8;
            let only_user = c.arg_i("user");
            let channel = serenity::model::id::ChannelId::new(c.cmd.channel_id.get());
            let messages = c.ctx.http.get_messages(channel, None, Some(count)).await.map_err(|e| format!("Could not read messages: {e}"))?;
            let now = Utc::now();
            let mut deleted = 0usize;
            for m in messages {
                if let Some(u) = only_user {
                    if m.author.id.get() as i64 != u {
                        continue;
                    }
                }
                let ts = DateTime::from_timestamp(m.timestamp.unix_timestamp(), 0).unwrap_or(now);
                if now.signed_duration_since(ts).num_days() >= 14 {
                    continue;
                }
                if c.ctx.http.delete_message(channel, m.id, Some(&format!("Guard: purge by {}", c.actor_name))).await.is_ok() {
                    deleted += 1;
                }
            }
            let _ = create_case(c, only_user.unwrap_or(0), None, "purge", &format!("Purged {deleted} message(s) in <#{}>", c.cmd.channel_id.get()), None, json!({ "deleted": deleted, "channel_id": c.cmd.channel_id.get(), "count_requested": count })).await;
            c.text(format!("🧹 Deleted {deleted} message(s) (messages older than 14 days cannot be bulk-deleted by Discord).")).await
        }
        "softban" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            c.ctx.http.ban_user(guild, UserId::new(t as u64), 1, Some(&reason)).await.map_err(|e| format!("Ban failed: {e}"))?;
            c.ctx.http.remove_ban(guild, UserId::new(t as u64), Some("Softban: immediate unban")).await.map_err(|e| format!("The member was banned but the unban failed: {e}"))?;
            let case = create_case(c, t, target_name(target), "softban", &reason, None, json!({})).await?;
            c.text(format!("🧹 Softbanned <@{t}> · case #{}.", case.case_number)).await
        }
        "lock" | "unlock" => {
            let lock = sub == "lock";
            let ch = c.arg_i("channel").unwrap_or(c.cmd.channel_id.get() as i64);
            actions::set_channel_lock(c.ctx, c.guild_id, ch, lock, if lock { "Guard: channel locked" } else { "Guard: channel unlocked" }).await?;
            let case = create_case(c, 0, None, sub, &format!("{} channel <#{ch}>", if lock { "Locked" } else { "Unlocked" }), None, json!({ "channel_id": ch })).await?;
            c.text(format!("{} <#{ch}> · case #{}.", if lock { "🔒 Locked" } else { "🔓 Unlocked" }, case.case_number)).await
        }
        "slowmode" => {
            let seconds = c.arg_i("seconds").unwrap_or(0).clamp(0, 21_600) as u16;
            let ch = c.arg_i("channel").unwrap_or(c.cmd.channel_id.get() as i64);
            c.ctx.http.edit_channel(serenity::model::id::ChannelId::new(ch as u64), &EditChannel::new().rate_limit_per_user(seconds), Some("Guard: slowmode")).await.map_err(|e| format!("Could not set slowmode: {e}"))?;
            let _ = create_case(c, 0, None, "slowmode", &format!("Slowmode set to {seconds}s in <#{ch}>"), None, json!({ "channel_id": ch, "seconds": seconds })).await;
            c.text(format!("🐌 Slowmode in <#{ch}> set to {seconds} second(s).")).await
        }
        "nickname" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            let nick = c.arg("nickname").unwrap_or_default();
            c.ctx.http.edit_member(guild, UserId::new(t as u64), &EditMember::new().nickname(nick.chars().take(32).collect::<String>()), Some(&format!("Guard: nickname by {}", c.actor_name))).await.map_err(|e| format!("Discord rejected the nickname change: {e}"))?;
            let case = create_case(c, t, target_name(target), "nickname", &format!("Nickname set to {}", if nick.is_empty() { "(cleared)".to_string() } else { format!("\"{nick}\"") }), None, json!({})).await?;
            c.text(format!("✅ Nickname updated for <@{t}> · case #{}.", case.case_number)).await
        }
        "role-add" | "role-remove" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            let r = c.arg_i("role").ok_or("role is required.")?;
            if r == c.guild_id {
                return c.text("❌ The @everyone role cannot be assigned or removed.").await;
            }
            let rid = RoleId::new(r as u64);
            let res = if sub == "role-add" {
                c.ctx.http.add_member_role(guild, UserId::new(t as u64), rid, Some(&format!("Guard: role added by {}", c.actor_name))).await
            } else {
                c.ctx.http.remove_member_role(guild, UserId::new(t as u64), rid, Some(&format!("Guard: role removed by {}", c.actor_name))).await
            };
            res.map_err(|e| format!("Discord rejected the role change (check role hierarchy and Manage Roles): {e}"))?;
            let action = if sub == "role-add" { "role_add" } else { "role_remove" };
            let case = create_case(c, t, target_name(target), action, &format!("{} role <@&{r}>", if sub == "role-add" { "Added" } else { "Removed" }), None, json!({ "role_id": r })).await?;
            c.text(format!("✅ Role <@&{r}> {} <@{t}> · case #{}.", if sub == "role-add" { "added to" } else { "removed from" }, case.case_number)).await
        }
        "quarantine" => {
            let t = target.ok_or("user is required.")?;
            guard_target(t)?;
            let minutes = c.arg_i("minutes").map(|m| m.clamp(1, 525_600) as u32);
            let case = actions::quarantine_member(c.ctx, c.state, c.guild_id, c.bundle, t, target_name(target).as_deref(), &reason, minutes).await?;
            c.text(format!("🚧 Quarantined <@{t}> · case #{}{}. The quarantine role is removed with `/quarantine remove` or when a timed quarantine expires.", case.case_number, minutes.map(|m| format!(" · {m} minute(s)")).unwrap_or_default())).await
        }
        "unquarantine" => {
            let t = target.ok_or("user is required.")?;
            let Some(role) = c.bundle.verification.quarantine_role_id else {
                return c.text("❌ No quarantine role is configured in the verification policy.").await;
            };
            c.ctx.http.remove_member_role(guild, UserId::new(t as u64), RoleId::new(role as u64), Some("Guard: quarantine lifted")).await.map_err(|e| format!("Discord rejected the role removal: {e}"))?;
            let case = create_case(c, t, target_name(target), "unquarantine", "Quarantine lifted", None, json!({})).await?;
            c.text(format!("✅ Quarantine lifted from <@{t}> · case #{}.", case.case_number)).await
        }
        "mass-ban" => {
            let raw = c.arg("users").unwrap_or_default();
            if c.arg_b("confirm") != Some(true) {
                return c.text("⚠️ Mass ban requires `confirm:true`. Nothing was changed.").await;
            }
            let mut ids: Vec<i64> = Vec::new();
            for part in raw.split(|ch: char| ch == ',' || ch == ' ' || ch == '\n').filter(|p| !p.trim().is_empty()) {
                if let Ok(v) = part.trim().parse::<i64>() {
                    if v > 0 && !ids.contains(&v) {
                        ids.push(v);
                    }
                }
            }
            if ids.is_empty() {
                return c.text("❌ No valid user ids were found in `users`.").await;
            }
            if ids.len() > 25 || ids.len() > c.bundle.plan.limits().max_workflow_steps.max(25) && ids.len() > 25 {
                return c.text("❌ Mass ban accepts at most 25 user ids per run.").await;
            }
            let mut banned = 0usize;
            let mut skipped = Vec::new();
            let mut failed = 0usize;
            for t in &ids {
                if Some(*t) == owner || *t == me || c.bundle.trusted.contains(t) {
                    skipped.push(*t);
                    continue;
                }
                match c.ctx.http.ban_user(guild, UserId::new(*t as u64), 0, Some(&format!("Mass ban by {}: {reason}", c.actor_name))).await {
                    Ok(_) => {
                        banned += 1;
                        let _ = create_case(c, *t, None, "ban", &format!("Mass ban: {reason}"), None, json!({ "mass_ban": true, "batch": ids.len() })).await;
                    }
                    Err(_) => failed += 1,
                }
            }
            let _ = c.state.store.insert_audit_log(Some(c.guild_id), Some(c.actor), "moderation.mass_ban", None, None, &json!({ "requested": ids.len(), "banned": banned, "failed": failed, "skipped": skipped })).await;
            c.text(format!("🔨 Mass ban finished: {banned} banned, {failed} failed (hierarchy or Discord error), {} skipped (owner, Guard or trusted admin).", skipped.len())).await
        }
        _ => c.text("Usage: /moderation ban | unban | kick | timeout | untimeout | warn | purge | softban | lock | unlock | slowmode | nickname | role-add | role-remove | quarantine | unquarantine | mass-ban").await,
    }
}

fn guard_core_duration(secs: i64) -> String {
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3600 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}m", (secs / 60).max(1))
    }
}

// ------------------------------------------------------------------ /cases --

fn case_summary(case: &ModerationCaseRow) -> String {
    format!(
        "**#{}** · {} · {} · {} · <@{}>{}",
        case.case_number,
        case.action,
        case.status,
        trunc(&case.reason.replace('\n', " "), 160),
        case.target_id,
        if case.target_id == 0 {
            " (server/channel action)".to_string()
        } else {
            format!(
                " (target {})",
                case.target_username
                    .clone()
                    .unwrap_or_else(|| "unknown".into())
            )
        }
    )
}

async fn cmd_cases(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_mod().await? {
        return Ok(());
    }
    match sub {
        "view" => {
            let Some(case) = find_case(c, &c.arg("case").unwrap_or_default()).await? else {
                return c
                    .text("❌ Case not found. Use the case number (e.g. 12) or the full case id.")
                    .await;
            };
            let notes = c
                .state
                .store
                .list_case_notes(c.guild_id, case.id)
                .await
                .unwrap_or_default();
            let mut e = embed(&format!("Case #{} · {}", case.case_number, case.action))
                .description(trunc(&case.reason, 1500))
                .field("Status", case.status.clone(), true)
                .field(
                    "Target",
                    if case.target_id == 0 {
                        "—".into()
                    } else {
                        format!("<@{}>", case.target_id)
                    },
                    true,
                )
                .field("Moderator", format!("<@{}>", case.moderator_id), true)
                .field(
                    "Created",
                    case.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                    true,
                )
                .field(
                    "Duration",
                    case.duration_seconds
                        .map(|d| guard_core_duration(d))
                        .unwrap_or_else(|| "—".into()),
                    true,
                )
                .field(
                    "Previous offenses",
                    case.previous_offenses.to_string(),
                    true,
                )
                .field("Evidence", trunc(&case.evidence.to_string(), 1000), false)
                .field("Case id", case.id.to_string(), false);
            for n in notes.iter().take(10) {
                e = e.field(
                    format!(
                        "Note · <@{}> · {}",
                        n.author_id,
                        n.created_at.format("%Y-%m-%d %H:%M")
                    ),
                    trunc(&n.content, 900),
                    false,
                );
            }
            c.ok(e).await
        }
        "search" => {
            let query = c.arg("query").unwrap_or_default();
            let filter = CaseFilter {
                search: Some(query.clone()),
                ..Default::default()
            };
            let page = c
                .state
                .store
                .list_cases(c.guild_id, &filter, Paging::new(Some(10), Some(0)))
                .await
                .map_err(err_str)?;
            let e = if page.items.is_empty() {
                embed("Case search")
                    .description(format!("No cases matched `{}`.", trunc(&query, 100)))
            } else {
                let mut e = embed(&format!("Case search · {} match(es)", page.total));
                for case in &page.items {
                    e = e.field(
                        format!("Case #{} · {}", case.case_number, case.action),
                        trunc(&case.reason, 300)
                            + &format!(
                                "\nstatus: {} · target: <@{}> · created {}",
                                case.status,
                                case.target_id,
                                case.created_at.format("%Y-%m-%d")
                            ),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "note" => {
            let Some(case) = find_case(c, &c.arg("case").unwrap_or_default()).await? else {
                return c.text("❌ Case not found.").await;
            };
            let text = c.arg("text").unwrap_or_default();
            if text.trim().is_empty() {
                return c.text("❌ The note cannot be empty.").await;
            }
            let note = c
                .state
                .store
                .add_case_note(c.guild_id, case.id, c.actor, &text)
                .await
                .map_err(err_str)?;
            c.state
                .publish(
                    c.guild_id,
                    "case.updated",
                    json!({ "case_id": case.id, "note": true }),
                )
                .await;
            c.text(format!(
                "✅ Note added to case #{} (note {}).",
                case.case_number, note.id
            ))
            .await
        }
        "status" => {
            let Some(case) = find_case(c, &c.arg("case").unwrap_or_default()).await? else {
                return c.text("❌ Case not found.").await;
            };
            let status = c.arg("status").unwrap_or_default().to_ascii_lowercase();
            if !["open", "resolved", "appealed", "closed"].contains(&status.as_str()) {
                return c
                    .text("❌ status must be open, resolved, appealed or closed.")
                    .await;
            }
            let updated = c
                .state
                .store
                .update_case_status(c.guild_id, case.id, &status)
                .await
                .map_err(err_str)?;
            c.state
                .publish(
                    c.guild_id,
                    "case.updated",
                    json!({ "case_id": case.id, "status": status }),
                )
                .await;
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "case.status_updated",
                    Some(&case.id.to_string()),
                    None,
                    &json!({ "status": status, "via": "discord" }),
                )
                .await;
            c.text(format!(
                "✅ Case #{} is now **{}**.",
                updated.case_number, updated.status
            ))
            .await
        }
        "list" => {
            let filter = CaseFilter {
                target_id: c.arg_i("user"),
                ..Default::default()
            };
            let page = c
                .state
                .store
                .list_cases(c.guild_id, &filter, Paging::new(Some(10), Some(0)))
                .await
                .map_err(err_str)?;
            let e = if page.items.is_empty() {
                embed("Cases").description("No cases found.")
            } else {
                let mut e = embed(&format!("Recent cases · {} total", page.total));
                for case in &page.items {
                    e = e.field(
                        format!("Case #{} · {}", case.case_number, case.action),
                        trunc(&case_summary(case), 300),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        _ => {
            c.text("Usage: /cases view | search | note | status | list")
                .await
        }
    }
}

// --------------------------------------------------------------- /warnings --

async fn cmd_warnings(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_mod().await? {
        return Ok(());
    }
    let Some(t) = c.arg_i("user") else {
        return c.text("❌ user is required.").await;
    };
    let filter = CaseFilter {
        target_id: Some(t),
        action: Some("warn".into()),
        status: Some("open".into()),
        ..Default::default()
    };
    match sub {
        "list" => {
            let page = c
                .state
                .store
                .list_cases(c.guild_id, &filter, Paging::new(Some(15), Some(0)))
                .await
                .map_err(err_str)?;
            let e = if page.items.is_empty() {
                embed("Warnings").description(format!("<@{t}> has no active warnings."))
            } else {
                let mut e = embed(&format!("Active warnings for <@{t}> · {}", page.total));
                for case in &page.items {
                    e = e.field(
                        format!(
                            "Warning · case #{} · {}",
                            case.case_number,
                            case.created_at.format("%Y-%m-%d")
                        ),
                        format!("{} · by <@{}>", trunc(&case.reason, 400), case.moderator_id),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "clear" => {
            let reason = c.arg("reason").unwrap_or_default();
            let page = c
                .state
                .store
                .list_cases(c.guild_id, &filter, Paging::new(Some(100), Some(0)))
                .await
                .map_err(err_str)?;
            let mut cleared = 0usize;
            for case in &page.items {
                if c.state
                    .store
                    .update_case_status(c.guild_id, case.id, "resolved")
                    .await
                    .is_ok()
                {
                    let _ = c
                        .state
                        .store
                        .add_case_note(
                            c.guild_id,
                            case.id,
                            c.actor,
                            &format!("Warning cleared by {}: {reason}", c.actor_name),
                        )
                        .await;
                    cleared += 1;
                }
            }
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "warnings.cleared",
                    Some(&t.to_string()),
                    None,
                    &json!({ "cleared": cleared, "reason": reason, "via": "discord" }),
                )
                .await;
            c.state
                .publish(
                    c.guild_id,
                    "case.updated",
                    json!({ "user_id": t, "warnings_cleared": cleared }),
                )
                .await;
            c.text(format!("✅ Cleared {cleared} warning(s) for <@{t}>."))
                .await
        }
        _ => c.text("Usage: /warnings list | clear").await,
    }
}

// ------------------------------------------------------------- /quarantine --

async fn cmd_quarantine(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_mod().await? {
        return Ok(());
    }
    match sub {
        "add" => {
            let Some(t) = c.arg_i("user") else {
                return c.text("❌ user is required.").await;
            };
            if Some(t) == c.state.owner_of(c.guild_id) || t == c.state.bot_user_id() {
                return c
                    .text("❌ Guard will not quarantine the server owner or itself.")
                    .await;
            }
            let reason = c.arg("reason").unwrap_or_default();
            let minutes = c.arg_i("minutes").map(|m| m.clamp(1, 525_600) as u32);
            let case = actions::quarantine_member(
                c.ctx, c.state, c.guild_id, c.bundle, t, None, &reason, minutes,
            )
            .await?;
            c.text(format!(
                "🚧 Quarantined <@{t}> · case #{}{}.",
                case.case_number,
                minutes
                    .map(|m| format!(" for {m} minute(s)"))
                    .unwrap_or_default()
            ))
            .await
        }
        "remove" => {
            let Some(t) = c.arg_i("user") else {
                return c.text("❌ user is required.").await;
            };
            let Some(role) = c.bundle.verification.quarantine_role_id else {
                return c
                    .text("❌ No quarantine role is configured in the verification policy.")
                    .await;
            };
            c.ctx
                .http
                .remove_member_role(
                    c.gid(),
                    UserId::new(t as u64),
                    RoleId::new(role as u64),
                    Some("Guard: quarantine lifted"),
                )
                .await
                .map_err(|e| format!("Discord rejected the role removal: {e}"))?;
            let case = create_case(
                c,
                t,
                None,
                "unquarantine",
                "Quarantine lifted",
                None,
                json!({}),
            )
            .await?;
            c.text(format!(
                "✅ Quarantine lifted from <@{t}> · case #{}.",
                case.case_number
            ))
            .await
        }
        "list" => {
            let items = c
                .state
                .store
                .list_active_punishments(c.guild_id, 50)
                .await
                .map_err(err_str)?;
            let quarantined: Vec<_> = items
                .into_iter()
                .filter(|x| x.action == "quarantine")
                .collect();
            let e = if quarantined.is_empty() {
                embed("Quarantine").description("No members are currently quarantined.")
            } else {
                let mut e = embed("Quarantined members");
                for q in quarantined.iter().take(20) {
                    e = e.field(
                        format!("<@{}> · case #{}", q.target_id, q.case_number),
                        format!(
                            "{} · expires: {}",
                            trunc(&q.reason, 200),
                            q.expires_at
                                .map(|x| x.format("%Y-%m-%d %H:%M UTC").to_string())
                                .unwrap_or_else(|| "no expiry".into())
                        ),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        _ => c.text("Usage: /quarantine add | remove | list").await,
    }
}

// --------------------------------------------------------------- /lockdown --

async fn cmd_lockdown(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    match sub {
        "start" => {
            let minutes = c.arg_i("minutes").unwrap_or(30).clamp(1, 1440) as u32;
            let reason = c
                .arg("reason")
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| format!("Emergency lockdown started by {}", c.actor_name));
            let locked = match actions::activate_lockdown(
                c.ctx, c.state, c.guild_id, minutes, &reason, "manual",
            )
            .await
            {
                Ok(n) => n,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let _ = c.state.store.insert_audit_log(Some(c.guild_id), Some(c.actor), "lockdown.started", None, None, &json!({ "minutes": minutes, "channels": locked, "reason": reason, "via": "discord" })).await;
            emit(
                c.state,
                SecurityEvent::new(
                    c.guild_id,
                    Category::AdminAction,
                    "lockdown.started",
                    Severity::High,
                    format!(
                        "Emergency lockdown started by {} for {minutes} minute(s): {reason}",
                        c.actor_name
                    ),
                )
                .actor(c.actor)
                .payload(json!({ "minutes": minutes, "channels_locked": locked })),
            )
            .await;
            c.state
                .publish(
                    c.guild_id,
                    "lockdown.updated",
                    json!({ "active": true, "minutes": minutes }),
                )
                .await;
            actions::send_alert(c.ctx, c.bundle, "🔒 Emergency lockdown active", &format!("Started by <@{}> for {minutes} minute(s).\nReason: {reason}\n{locked} channel(s) now deny Send Messages for @everyone.", c.actor), 0xef4444).await;
            c.text(format!("🔒 Lockdown active for {minutes} minute(s). {locked} channel(s) locked. End it early with `/unlockdown end`.")).await
        }
        "status" => {
            let active = c.state.lockdowns.lock().unwrap().get(&c.guild_id).map(|l| {
                (
                    l.started_at,
                    l.until,
                    l.reason.clone(),
                    l.source.clone(),
                    l.minutes,
                    l.previous.len(),
                )
            });
            match active {
                Some((started, until, reason, source, minutes, channels)) => {
                    let e = embed("Lockdown status")
                        .description("A lockdown is **active**.")
                        .field(
                            "Started",
                            started.format("%Y-%m-%d %H:%M UTC").to_string(),
                            true,
                        )
                        .field("Ends", until.format("%Y-%m-%d %H:%M UTC").to_string(), true)
                        .field("Source", source, true)
                        .field("Duration", format!("{minutes} minute(s)"), true)
                        .field("Channels locked", channels.to_string(), true)
                        .field("Reason", reason, false);
                    c.ok(e).await
                }
                None => c.text("✅ No lockdown is active for this server.").await,
            }
        }
        _ => c.text("Usage: /lockdown start | status").await,
    }
}

async fn cmd_unlockdown(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    if sub != "end" {
        return c.text("Usage: /unlockdown end [reason]").await;
    }
    let reason = c
        .arg("reason")
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| format!("Ended by {}", c.actor_name));
    match actions::lift_lockdown(c.ctx, c.state, c.guild_id, &reason).await {
        Ok((restored, lockdown)) => {
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "lockdown.ended",
                    None,
                    None,
                    &json!({ "restored": restored, "reason": reason, "via": "discord" }),
                )
                .await;
            emit(c.state, SecurityEvent::new(c.guild_id, Category::AdminAction, "lockdown.ended", Severity::Medium, format!("Lockdown ended by {}: {reason}", c.actor_name)).actor(c.actor).payload(json!({ "channels_restored": restored, "source": lockdown.source, "reason": reason }))).await;
            c.state
                .publish(c.guild_id, "lockdown.updated", json!({ "active": false }))
                .await;
            actions::log_line(
                c.ctx,
                c.bundle,
                "🔓 Lockdown ended",
                &format!(
                    "Ended by <@{}>.\nRestored {restored} channel(s).\nReason: {reason}",
                    c.actor
                ),
                0x22c55e,
            )
            .await;
            c.text(format!(
                "🔓 Lockdown ended. Restored posting permissions on {restored} channel(s)."
            ))
            .await
        }
        Err(e) => c.text(format!("❌ {e}")).await,
    }
}

// ------------------------------------------------------------------- /logs --

async fn cmd_logs(c: &C<'_>, sub: &str) -> Result<(), String> {
    match sub {
        "channel" | "alerts" => {
            if !c.require_admin().await? {
                return Ok(());
            }
            let channel = c.arg_i("channel").ok_or("channel is required.")?;
            let mut settings = c.bundle.settings.clone();
            if sub == "channel" {
                settings.log_channel_id = Some(channel);
            } else {
                settings.alert_channel_id = Some(channel);
            }
            c.state
                .store
                .update_settings(c.guild_id, &settings)
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "settings.updated",
                    Some(&format!("{sub}_channel")),
                    None,
                    &json!({ "channel_id": channel, "via": "discord" }),
                )
                .await;
            c.state.publish(c.guild_id, "settings.updated", json!({ "log_channel_id": settings.log_channel_id, "alert_channel_id": settings.alert_channel_id })).await;
            c.text(format!(
                "✅ {} channel set to <#{channel}>.",
                if sub == "channel" {
                    "Security log"
                } else {
                    "Alert"
                }
            ))
            .await
        }
        "recent" => {
            let limit = c.arg_i("limit").unwrap_or(10).clamp(1, 25);
            let events = c
                .state
                .store
                .recent_events(c.guild_id, limit)
                .await
                .map_err(err_str)?;
            let e = if events.is_empty() {
                embed("Recent security events").description("No events are stored yet.")
            } else {
                let mut e = embed("Recent security events");
                for ev in &events {
                    e = e.field(
                        format!(
                            "[{}] {} · {}",
                            ev.severity.to_uppercase(),
                            ev.event_type,
                            ev.created_at.format("%m-%d %H:%M UTC")
                        ),
                        trunc(&ev.message, 300),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "search" => {
            let query = c.arg("query").unwrap_or_default();
            let filter = EventFilter {
                search: Some(query.clone()),
                category: c.arg("category").map(|x| x.to_ascii_lowercase()),
                severity: c.arg("severity").map(|x| x.to_ascii_lowercase()),
                ..Default::default()
            };
            let page = c
                .state
                .store
                .list_events(c.guild_id, &filter, Paging::new(Some(10), Some(0)))
                .await
                .map_err(err_str)?;
            let e = if page.items.is_empty() {
                embed("Log search")
                    .description(format!("No events matched `{}`.", trunc(&query, 100)))
            } else {
                let mut e = embed(&format!("Log search · {} match(es)", page.total));
                for ev in &page.items {
                    e = e.field(
                        format!(
                            "[{}] {} · {}",
                            ev.severity.to_uppercase(),
                            ev.event_type,
                            ev.created_at.format("%Y-%m-%d %H:%M UTC")
                        ),
                        trunc(&ev.message, 300),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        _ => {
            c.text("Usage: /logs channel | alerts | recent | search")
                .await
        }
    }
}

// ---------------------------------------------------------------- /threats --

async fn cmd_threats(c: &C<'_>, sub: &str) -> Result<(), String> {
    match sub {
        "check" => {
            if !c.require_mod().await? {
                return Ok(());
            }
            let raw = c.arg("url").unwrap_or_default();
            if guard_url::extract_urls(&raw).is_empty() {
                return c.text("❌ That does not look like a URL. Example: `/threats check url:https://example.com`").await;
            }
            let hits = if c.bundle.plan.limits().threat_intel_providers {
                c.state
                    .intel
                    .lookup(&c.bundle.phishing, &[raw.clone()])
                    .await
            } else {
                Vec::new()
            };
            let analysis = phishing::analyze_url(&raw, &c.bundle.phishing, &c.bundle.intel);
            let mut e = embed("URL threat check").description("Guard analysed this URL lexically and (when configured) through reputation providers. **Guard never visits the URL.** A clean result does not guarantee that a link is safe.");
            match analysis {
                Some(a) => {
                    e = e
                        .field("Host", a.host.clone(), true)
                        .field("Heuristic score", format!("{}/100", a.score), true)
                        .field("Confidence", format!("{:.0}%", a.confidence * 100.0), true)
                        .field("Local intel match", a.intel_match.to_string(), true);
                    let reasons: Vec<String> = a
                        .reasons
                        .iter()
                        .take(8)
                        .map(|r| format!("• {}", trunc(&r.summary, 200)))
                        .collect();
                    e = e.field(
                        "Reasons",
                        if reasons.is_empty() {
                            "No heuristic signal fired.".into()
                        } else {
                            reasons.join("\n")
                        },
                        false,
                    );
                }
                None => {
                    e = e.field("Heuristic result", "No heuristic rule fired for this URL. It may still be malicious; treat it with caution.", false);
                }
            }
            if !hits.is_empty() {
                let lines: Vec<String> = hits
                    .iter()
                    .map(|h| format!("• {}: {} ({})", h.provider, h.threat, trunc(&h.url, 120)))
                    .collect();
                e = e.field("Reputation providers", lines.join("\n"), false);
            } else if c.bundle.plan.limits().threat_intel_providers {
                e = e.field(
                    "Reputation providers",
                    "No provider hit (or no provider is configured).",
                    false,
                );
            } else {
                e = e.field(
                    "Reputation providers",
                    "Not available on this plan; only local heuristics ran.",
                    false,
                );
            }
            c.ok(e).await
        }
        "summary" => {
            if !c.require_mod().await? {
                return Ok(());
            }
            let summary = c.state.store.intel_summary().await.map_err(err_str)?;
            let mut e = embed("Threat intelligence summary").field(
                "Indicators",
                summary.total.to_string(),
                true,
            );
            let providers = c.state.intel.status(&c.bundle.phishing);
            let lines: Vec<String> = providers
                .iter()
                .map(|p| {
                    format!(
                        "• {}: configured={} · enabled by policy={} · cooling_down={}",
                        p.provider, p.configured, p.enabled_by_policy, p.cooling_down
                    )
                })
                .collect();
            e = e.field("Providers", lines.join("\n"), false);
            if !summary.sources.is_empty() {
                let src: Vec<String> = summary
                    .sources
                    .iter()
                    .map(|s| format!("• {}: {}", s.source, s.count))
                    .collect();
                e = e.field(
                    "Sources",
                    src.join("\n").chars().take(1000).collect::<String>(),
                    false,
                );
            }
            e = e.description(format!(
                "This server sees {} indicator(s). Server-scoped entries use source `guild:{}`.",
                c.bundle.intel.len(),
                c.guild_id
            ));
            c.ok(e).await
        }
        "intel-add" => {
            if !c.require_admin().await? {
                return Ok(());
            }
            let indicator = c
                .arg("indicator")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let kind = c
                .arg("kind")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let description = c.arg("description").unwrap_or_default();
            if indicator.is_empty() || indicator.chars().count() > 300 {
                return c
                    .text("❌ The indicator must be between 1 and 300 characters.")
                    .await;
            }
            if !["domain", "url", "sha256", "keyword"].contains(&kind.as_str()) {
                return c
                    .text("❌ kind must be domain, url, sha256 or keyword.")
                    .await;
            }
            let source = format!("guild:{}", c.guild_id);
            match c
                .state
                .store
                .add_intel(
                    &indicator,
                    &kind,
                    &source,
                    "medium",
                    &trunc(&description, 400),
                    None,
                )
                .await
            {
                Ok(row) => {
                    c.state.invalidate(c.guild_id);
                    c.state
                        .publish(c.guild_id, "intel.updated", json!({ "id": row.id }))
                        .await;
                    c.text(format!("✅ Added server-scoped indicator `{}` ({kind}, id {}). It applies to this server only.", trunc(&indicator, 120), row.id)).await
                }
                Err(e) => c.text(format!("❌ Could not add the indicator: {e}")).await,
            }
        }
        "intel-remove" => {
            if !c.require_admin().await? {
                return Ok(());
            }
            let indicator = c
                .arg("indicator")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let source = format!("guild:{}", c.guild_id);
            let page = c
                .state
                .store
                .list_intel_for_guild(c.guild_id, Paging::new(Some(100), Some(0)))
                .await
                .map_err(err_str)?;
            let mut removed = 0usize;
            for row in page.items {
                if row.source == source && row.indicator.eq_ignore_ascii_case(&indicator) {
                    if c.state
                        .store
                        .delete_guild_intel(c.guild_id, row.id)
                        .await
                        .unwrap_or(false)
                    {
                        removed += 1;
                    }
                }
            }
            if removed == 0 {
                return c.text("❌ No server-scoped indicator with that exact value was found. Global indicators cannot be removed from a server.").await;
            }
            c.state.invalidate(c.guild_id);
            c.state
                .publish(c.guild_id, "intel.updated", json!({ "removed": removed }))
                .await;
            c.text(format!("✅ Removed {removed} server-scoped indicator(s)."))
                .await
        }
        _ => {
            c.text("Usage: /threats check | summary | intel-add | intel-remove")
                .await
        }
    }
}

// ---------------------------------------------------------------- /trusted --

async fn cmd_trusted(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    match sub {
        "list" => {
            let items = c
                .state
                .store
                .list_trusted_admins(c.guild_id)
                .await
                .map_err(err_str)?;
            let e = if items.is_empty() {
                embed("Trusted administrators").description("No trusted administrators are configured. The server owner and Guard are always trusted.")
            } else {
                let mut e = embed(&format!("Trusted administrators · {}", items.len()));
                for t in items {
                    e = e.field(
                        format!("<@{}>", t.user_id),
                        format!(
                            "{} · added {}",
                            if t.note.is_empty() {
                                "no note".into()
                            } else {
                                trunc(&t.note, 200)
                            },
                            t.created_at.format("%Y-%m-%d")
                        ),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "add" => {
            let Some(t) = c.arg_i("user") else {
                return c.text("❌ user is required.").await;
            };
            let note = c.arg("note").unwrap_or_default();
            c.state
                .store
                .add_trusted_admin(c.guild_id, t, Some(c.actor), &trunc(&note, 300))
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "trusted.added",
                    Some(&t.to_string()),
                    None,
                    &json!({ "note": note, "via": "discord" }),
                )
                .await;
            emit(
                c.state,
                SecurityEvent::new(
                    c.guild_id,
                    Category::Trust,
                    "trusted.added",
                    Severity::Low,
                    format!(
                        "<@{t}> was added as a trusted administrator by {}",
                        c.actor_name
                    ),
                )
                .actor(c.actor)
                .user(t),
            )
            .await;
            c.state
                .publish(c.guild_id, "trusted.updated", json!({ "user_id": t }))
                .await;
            c.text(format!(
                "✅ <@{t}> is now a trusted administrator. Anti-nuke will never act against them."
            ))
            .await
        }
        "remove" => {
            let Some(t) = c.arg_i("user") else {
                return c.text("❌ user is required.").await;
            };
            let removed = c
                .state
                .store
                .remove_trusted_admin(c.guild_id, t)
                .await
                .map_err(err_str)?;
            if !removed {
                return c
                    .text("❌ That member is not on the trusted administrator list.")
                    .await;
            }
            c.state.invalidate(c.guild_id);
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "trusted.removed",
                    Some(&t.to_string()),
                    None,
                    &json!({ "via": "discord" }),
                )
                .await;
            emit(
                c.state,
                SecurityEvent::new(
                    c.guild_id,
                    Category::Trust,
                    "trusted.removed",
                    Severity::Low,
                    format!(
                        "<@{t}> was removed from trusted administrators by {}",
                        c.actor_name
                    ),
                )
                .actor(c.actor)
                .user(t),
            )
            .await;
            c.state
                .publish(
                    c.guild_id,
                    "trusted.updated",
                    json!({ "user_id": t, "removed": true }),
                )
                .await;
            c.text(format!("✅ <@{t}> is no longer a trusted administrator."))
                .await
        }
        _ => c.text("Usage: /trusted list | add | remove").await,
    }
}

// ---------------------------------------------------------------- /protect --

async fn cmd_protect(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    let parse_target = |raw: &str| -> Result<i64, String> {
        raw.trim()
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| "target_id must be a numeric Discord id.".to_string())
    };
    match sub {
        "list" => {
            let items = c
                .state
                .store
                .list_protected_resources(c.guild_id)
                .await
                .map_err(err_str)?;
            let e = if items.is_empty() {
                embed("Protected resources").description("Nothing is protected yet. Add roles, channels, categories or webhooks with `/protect add`.")
            } else {
                let mut e = embed(&format!("Protected resources · {}", items.len()));
                for p in items {
                    e = e.field(
                        format!(
                            "{} · {}",
                            p.kind,
                            if p.label.is_empty() {
                                p.target_id.to_string()
                            } else {
                                p.label.clone()
                            }
                        ),
                        format!(
                            "id: `{}` · added {}",
                            p.target_id,
                            p.created_at.format("%Y-%m-%d")
                        ),
                        true,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "add" => {
            let kind = c.arg("kind").unwrap_or_default().to_ascii_lowercase();
            if !["role", "channel", "category", "webhook"].contains(&kind.as_str()) {
                return c
                    .text("❌ kind must be role, channel, category or webhook.")
                    .await;
            }
            let target = match parse_target(&c.arg("target_id").unwrap_or_default()) {
                Ok(t) => t,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let label = c.arg("label").unwrap_or_default();
            c.state
                .store
                .add_protected_resource(c.guild_id, &kind, target, &trunc(&label, 120))
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "protected.added",
                    Some(&format!("{kind}:{target}")),
                    None,
                    &json!({ "label": label, "via": "discord" }),
                )
                .await;
            c.state
                .publish(
                    c.guild_id,
                    "protected.updated",
                    json!({ "kind": kind, "target_id": target }),
                )
                .await;
            c.text(format!("✅ Protected {kind} `{target}`. Any destructive action against it now raises an immediate anti-nuke detection.")).await
        }
        "remove" => {
            let kind = c.arg("kind").unwrap_or_default().to_ascii_lowercase();
            let target = match parse_target(&c.arg("target_id").unwrap_or_default()) {
                Ok(t) => t,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let removed = c
                .state
                .store
                .remove_protected_resource(c.guild_id, &kind, target)
                .await
                .map_err(err_str)?;
            if !removed {
                return c
                    .text("❌ That resource is not on the protected list.")
                    .await;
            }
            c.state.invalidate(c.guild_id);
            c.state
                .publish(
                    c.guild_id,
                    "protected.updated",
                    json!({ "kind": kind, "target_id": target, "removed": true }),
                )
                .await;
            c.text(format!("✅ Removed protection from {kind} `{target}`."))
                .await
        }
        _ => c.text("Usage: /protect list | add | remove").await,
    }
}

// ---------------------------------------------------------------- /appeals --

async fn cmd_appeals(c: &C<'_>, sub: &str) -> Result<(), String> {
    match sub {
        "submit" => {
            let number = c.arg_i("case_number").ok_or("case_number is required.")? as i32;
            let reason = c.arg("reason").unwrap_or_default();
            if reason.trim().len() < 10 {
                return c.text("❌ Please describe why the case should be reviewed (at least 10 characters).").await;
            }
            let Some(case) = c
                .state
                .store
                .get_case_by_number(c.guild_id, number)
                .await
                .map_err(err_str)?
            else {
                return c
                    .text(format!("❌ Case #{number} was not found in this server."))
                    .await;
            };
            if case.target_id != c.actor {
                return c.text("❌ You can only appeal your own cases.").await;
            }
            let appeal = c
                .state
                .store
                .create_appeal(
                    c.guild_id,
                    Some(case.id),
                    c.actor,
                    Some(c.actor_name),
                    &reason,
                )
                .await
                .map_err(err_str)?;
            emit(
                c.state,
                SecurityEvent::new(
                    c.guild_id,
                    Category::Appeal,
                    "appeal.submitted",
                    Severity::Low,
                    format!("{} submitted an appeal for case #{number}", c.actor_name),
                )
                .user(c.actor)
                .payload(json!({ "appeal_id": appeal.id, "case_number": number })),
            )
            .await;
            c.state
                .publish(
                    c.guild_id,
                    "appeal.created",
                    json!({ "appeal_id": appeal.id }),
                )
                .await;
            c.text(format!("✅ Appeal submitted for case #{number}. A moderator will review it. Appeal id: `{}`", appeal.id)).await
        }
        "list" => {
            if !c.require_mod().await? {
                return Ok(());
            }
            let status = c.arg("status").map(|s| s.to_ascii_lowercase());
            if let Some(s) = &status {
                if !["pending", "accepted", "denied"].contains(&s.as_str()) {
                    return c
                        .text("❌ status must be pending, accepted or denied.")
                        .await;
                }
            }
            let page = c
                .state
                .store
                .list_appeals(
                    c.guild_id,
                    status.as_deref(),
                    Paging::new(Some(10), Some(0)),
                )
                .await
                .map_err(err_str)?;
            let e = if page.items.is_empty() {
                embed("Appeals").description("No appeals found for this filter.")
            } else {
                let mut e = embed(&format!("Appeals · {} total", page.total));
                for a in &page.items {
                    e = e.field(
                        format!(
                            "Appeal {} · {} · {}",
                            a.id,
                            a.status,
                            a.username
                                .clone()
                                .unwrap_or_else(|| format!("user {}", a.user_id))
                        ),
                        format!(
                            "{} · created {}",
                            trunc(&a.reason, 300),
                            a.created_at.format("%Y-%m-%d %H:%M UTC")
                        ),
                        false,
                    );
                }
                e
            };
            c.ok(e).await
        }
        "resolve" => {
            if !c.require_mod().await? {
                return Ok(());
            }
            let id = Uuid::parse_str(c.arg("appeal_id").unwrap_or_default().trim())
                .map_err(|_| "appeal_id must be the full id from /appeals list.")?;
            let decision = c.arg("decision").unwrap_or_default().to_ascii_lowercase();
            if decision != "accepted" && decision != "denied" {
                return c.text("❌ decision must be accepted or denied.").await;
            }
            let resolution = c.arg("resolution").unwrap_or_default();
            match c
                .state
                .store
                .resolve_appeal(
                    c.guild_id,
                    id,
                    &decision,
                    &trunc(&resolution, 2000),
                    c.actor,
                )
                .await
            {
                Ok(a) => {
                    c.state
                        .publish(
                            c.guild_id,
                            "appeal.resolved",
                            json!({ "appeal_id": a.id, "decision": decision }),
                        )
                        .await;
                    let _ = c.state.store.insert_audit_log(Some(c.guild_id), Some(c.actor), "appeal.resolved", Some(&a.id.to_string()), None, &json!({ "decision": decision, "via": "discord", "appeal_user": a.user_id })).await;
                    emit(
                        c.state,
                        SecurityEvent::new(
                            c.guild_id,
                            Category::Appeal,
                            "appeal.resolved",
                            Severity::Low,
                            format!("Appeal {} was {decision} by {}", a.id, c.actor_name),
                        )
                        .actor(c.actor)
                        .user(a.user_id)
                        .payload(json!({ "appeal_id": a.id, "decision": decision })),
                    )
                    .await;
                    c.text(format!(
                        "✅ Appeal `{}` is now **{decision}**.{}",
                        a.id,
                        if resolution.is_empty() {
                            String::new()
                        } else {
                            format!(" Resolution: {resolution}")
                        }
                    ))
                    .await
                }
                Err(e) => {
                    c.text(format!("❌ Could not resolve the appeal: {e}"))
                        .await
                }
            }
        }
        _ => c.text("Usage: /appeals submit | list | resolve").await,
    }
}

// ----------------------------------------------------------------- /config --

async fn cmd_config(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_admin().await? {
        return Ok(());
    }
    match sub {
        "view" => {
            let s = &c.bundle.settings;
            let e = embed("Server settings").fields([
                (
                    "Log channel",
                    s.log_channel_id
                        .map(|x| format!("<#{x}>"))
                        .unwrap_or_else(|| "not set".into()),
                    true,
                ),
                (
                    "Alert channel",
                    s.alert_channel_id
                        .map(|x| format!("<#{x}>"))
                        .unwrap_or_else(|| "not set".into()),
                    true,
                ),
                ("Timezone", s.timezone.clone(), true),
                ("Locale", s.locale.clone(), true),
                ("Accent", s.accent_color.clone(), true),
                (
                    "Retention",
                    format!(
                        "{} day(s) (plan limit {} days)",
                        s.retention_days,
                        c.bundle.plan.limits().max_retention_days
                    ),
                    true,
                ),
                ("Plan", c.bundle.plan.as_str().to_string(), true),
            ]);
            c.ok(e).await
        }
        "timezone" => {
            let tz = c.arg("timezone").unwrap_or_default().trim().to_string();
            if tz.is_empty()
                || tz.chars().count() > 64
                || !tz
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '_' | '-' | '+'))
            {
                return c.text("❌ Enter an IANA timezone name such as UTC, Europe/Berlin or America/New_York.").await;
            }
            let mut s = c.bundle.settings.clone();
            s.timezone = tz.clone();
            c.state
                .store
                .update_settings(c.guild_id, &s)
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            c.state
                .publish(c.guild_id, "settings.updated", json!({ "timezone": tz }))
                .await;
            c.text(format!("✅ Timezone set to **{tz}**. Guard does not validate the name against the IANA database.")).await
        }
        "retention" => {
            let days = c.arg_i("days").unwrap_or(0);
            let max = c.bundle.plan.limits().max_retention_days;
            if days < 1 || days > max {
                return c
                    .text(format!(
                        "❌ Retention must be between 1 and {max} days on the {} plan.",
                        c.bundle.plan.as_str()
                    ))
                    .await;
            }
            let mut s = c.bundle.settings.clone();
            s.retention_days = days;
            c.state
                .store
                .update_settings(c.guild_id, &s)
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            c.state
                .publish(
                    c.guild_id,
                    "settings.updated",
                    json!({ "retention_days": days }),
                )
                .await;
            c.text(format!("✅ Retention set to {days} day(s). The retention worker deletes older events, detections, incidents, executions, verification records and audit logs.")).await
        }
        "accent" => {
            let color = c.arg("color").unwrap_or_default().to_ascii_lowercase();
            if !ACCENT_IDS.contains(&color.as_str()) {
                return c
                    .text("❌ color must be signal, cyan, amber, violet or rose.")
                    .await;
            }
            let mut s = c.bundle.settings.clone();
            s.accent_color = color.clone();
            c.state
                .store
                .update_settings(c.guild_id, &s)
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            c.state
                .publish(
                    c.guild_id,
                    "settings.updated",
                    json!({ "accent_color": color }),
                )
                .await;
            c.text(format!("✅ Dashboard accent set to **{color}**."))
                .await
        }
        "locale" => {
            let locale = c
                .arg("locale")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if locale.len() < 2
                || locale.len() > 10
                || !locale
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
            {
                return c
                    .text("❌ Enter a short language code such as en, de or pt-BR.")
                    .await;
            }
            let mut s = c.bundle.settings.clone();
            s.locale = locale.clone();
            c.state
                .store
                .update_settings(c.guild_id, &s)
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            c.state
                .publish(c.guild_id, "settings.updated", json!({ "locale": locale }))
                .await;
            c.text(format!("✅ Locale stored as **{locale}**.")).await
        }
        "exempt" => {
            let kind = c.arg("kind").unwrap_or_default().to_ascii_lowercase();
            if kind != "role" && kind != "channel" {
                return c.text("❌ kind must be role or channel.").await;
            }
            let target: i64 = match c.arg("target_id").unwrap_or_default().trim().parse() {
                Ok(v) if v > 0 => v,
                _ => return c.text("❌ target_id must be a numeric Discord id. Tip: enable Developer Mode and copy the id.").await,
            };
            let systems: Vec<String> = c
                .arg("systems")
                .unwrap_or_default()
                .split(',')
                .map(|x| x.trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty())
                .collect();
            if systems.is_empty()
                || systems
                    .iter()
                    .any(|x| !EXEMPT_SYSTEMS.contains(&x.as_str()))
            {
                return c
                    .text(format!(
                        "❌ systems must be a comma-separated list from: {}.",
                        EXEMPT_SYSTEMS.join(", ")
                    ))
                    .await;
            }
            c.state
                .store
                .add_exemption(c.guild_id, &kind, target, &systems)
                .await
                .map_err(err_str)?;
            c.state.invalidate(c.guild_id);
            c.state
                .publish(
                    c.guild_id,
                    "exemptions.updated",
                    json!({ "kind": kind, "target_id": target }),
                )
                .await;
            let _ = c
                .state
                .store
                .insert_audit_log(
                    Some(c.guild_id),
                    Some(c.actor),
                    "exemption.added",
                    Some(&format!("{kind}:{target}")),
                    None,
                    &json!({ "systems": systems, "via": "discord" }),
                )
                .await;
            c.text(format!(
                "✅ {kind} `{target}` is exempt from: {}.",
                systems.join(", ")
            ))
            .await
        }
        "unexempt" => {
            let kind = c.arg("kind").unwrap_or_default().to_ascii_lowercase();
            let target: i64 = match c.arg("target_id").unwrap_or_default().trim().parse() {
                Ok(v) if v > 0 => v,
                _ => return c.text("❌ target_id must be a numeric Discord id.").await,
            };
            let removed = c
                .state
                .store
                .remove_exemption(c.guild_id, &kind, target)
                .await
                .map_err(err_str)?;
            if !removed {
                return c.text("❌ That exemption does not exist.").await;
            }
            c.state.invalidate(c.guild_id);
            c.state
                .publish(
                    c.guild_id,
                    "exemptions.updated",
                    json!({ "kind": kind, "target_id": target, "removed": true }),
                )
                .await;
            c.text(format!("✅ Removed the exemption for {kind} `{target}`."))
                .await
        }
        _ => {
            c.text(
                "Usage: /config view | timezone | retention | accent | locale | exempt | unexempt",
            )
            .await
        }
    }
}

// -------------------------------------------------------------- /analytics --

fn clamp_days(c: &C<'_>, requested: Option<i64>, default: i64) -> Result<i64, String> {
    let days = requested.unwrap_or(default).clamp(1, 365);
    let max = if c.bundle.plan.limits().extended_analytics {
        90
    } else {
        14
    };
    if days > max {
        return Err(format!(
            "The {} plan allows at most {max} days of analytics. Pick {max} days or fewer.",
            c.bundle.plan.as_str()
        ));
    }
    Ok(days)
}

async fn cmd_analytics(c: &C<'_>, sub: &str) -> Result<(), String> {
    if !c.require_mod().await? {
        return Ok(());
    }
    match sub {
        "overview" => {
            let days = match clamp_days(c, c.arg_i("days"), 7) {
                Ok(d) => d,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let a = c
                .state
                .store
                .analytics(c.guild_id, days)
                .await
                .map_err(err_str)?;
            let cats: Vec<String> = a
                .by_category
                .iter()
                .take(8)
                .map(|x| format!("• {}: {} ({} contained)", x.category, x.count, x.blocked))
                .collect();
            let top: Vec<String> = a
                .top_kinds
                .iter()
                .take(6)
                .map(|x| format!("• {} ({}) ×{}", x.kind, x.category, x.count))
                .collect();
            let e = embed(&format!("Security analytics · {days} days"))
                .field(
                    "Incidents",
                    format!(
                        "{} total · {} false positives ({:.1}%)",
                        a.incidents_total,
                        a.incidents_false_positive,
                        a.false_positive_rate * 100.0
                    ),
                    true,
                )
                .field(
                    "Automation",
                    format!(
                        "{} runs · {} failed · {} dry runs",
                        a.automation.executions, a.automation.failed, a.automation.dry_runs
                    ),
                    true,
                )
                .field(
                    "Detection effectiveness",
                    format!("{:.1}%", a.detection_effectiveness * 100.0),
                    true,
                )
                .field(
                    "By category",
                    if cats.is_empty() {
                        "No detections in this window.".into()
                    } else {
                        cats.join("\n")
                    },
                    false,
                )
                .field(
                    "Top signals",
                    if top.is_empty() {
                        "—".into()
                    } else {
                        top.join("\n")
                    },
                    false,
                );
            c.ok(e).await
        }
        "moderation" => {
            let days = match clamp_days(c, c.arg_i("days"), 30) {
                Ok(d) => d,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let stats = c
                .state
                .store
                .moderator_stats(c.guild_id, days)
                .await
                .map_err(err_str)?;
            let a = c
                .state
                .store
                .analytics(c.guild_id, days)
                .await
                .map_err(err_str)?;
            let total: i64 = stats.iter().map(|s| s.count).sum();
            let mods: Vec<String> = stats
                .iter()
                .take(8)
                .map(|s| format!("• <@{}> · {} · {}", s.moderator_id, s.action, s.count))
                .collect();
            let actions: Vec<String> = a
                .moderation_by_action
                .iter()
                .take(8)
                .map(|x| format!("• {}: {}", x.action, x.count))
                .collect();
            let e = embed(&format!("Moderation analytics · {days} days"))
                .field("Cases", total.to_string(), true)
                .field(
                    "By action",
                    if actions.is_empty() {
                        "—".into()
                    } else {
                        actions.join("\n")
                    },
                    true,
                )
                .field(
                    "By moderator",
                    if mods.is_empty() {
                        "No cases in this window.".into()
                    } else {
                        mods.join("\n")
                    },
                    false,
                );
            c.ok(e).await
        }
        "verification" => {
            let days = match clamp_days(c, c.arg_i("days"), 30) {
                Ok(d) => d,
                Err(e) => return c.text(format!("❌ {e}")).await,
            };
            let s = c
                .state
                .store
                .verification_stats(c.guild_id, days)
                .await
                .map_err(err_str)?;
            let e = embed(&format!("Verification analytics · {days} days")).fields([
                ("Started", s.total.to_string(), true),
                ("Verified", s.verified.to_string(), true),
                ("Failed", s.failed.to_string(), true),
                ("Expired", s.expired.to_string(), true),
                ("Pending", s.pending.to_string(), true),
                ("Escalated", s.escalated.to_string(), true),
                (
                    "Conversion",
                    format!("{:.1}%", s.conversion_rate * 100.0),
                    true,
                ),
                (
                    "Avg completion",
                    s.avg_completion_seconds
                        .map(|v| format!("{:.0}s", v))
                        .unwrap_or_else(|| "—".into()),
                    true,
                ),
            ]);
            c.ok(e).await
        }
        _ => {
            c.text("Usage: /analytics overview | moderation | verification")
                .await
        }
    }
}

// ------------------------------------------------------------------- /help --

async fn cmd_help(c: &C<'_>) -> Result<(), String> {
    let topic = c
        .arg("topic")
        .map(|t| t.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let groups: Vec<(&str, &str)> = vec![
        ("security", "status, health"),
        ("antiraid", "status, enable, thresholds, reset"),
        ("antinuke", "status, enable, threshold, reset"),
        ("antispam", "status, enable, limits, reset"),
        ("automod", "list, test, toggle, add-word, add-phrase, delete"),
        ("verification", "status, setup, panel, disable, stats"),
        ("moderation", "ban, unban, kick, timeout, untimeout, warn, purge, softban, lock, unlock, slowmode, nickname, role-add, role-remove, quarantine, unquarantine, mass-ban"),
        ("cases", "view, search, note, status, list"),
        ("warnings", "list, clear"),
        ("quarantine", "add, remove, list"),
        ("lockdown", "start, status"),
        ("unlockdown", "end"),
        ("logs", "channel, alerts, recent, search"),
        ("threats", "check, summary, intel-add, intel-remove"),
        ("trusted", "list, add, remove"),
        ("protect", "list, add, remove"),
        ("appeals", "submit, list, resolve"),
        ("config", "view, timezone, retention, accent, locale, exempt, unexempt"),
        ("analytics", "overview, moderation, verification"),
        ("help", "topic"),
        ("premium", "status"),
    ];
    if !topic.is_empty() {
        let key = topic.trim_start_matches('/');
        if let Some((name, subs)) = groups.iter().find(|(n, _)| *n == key) {
            let e = embed(&format!("/{name}")).description(format!("Subcommands: {subs}\n\nAll responses are ephemeral. Run `/{} status` or the relevant subcommand to see current settings.", name)).field("Documentation", format!("{}/docs", c.state.cfg.web_url), false);
            return c.ok(e).await;
        }
        return c
            .text(format!(
                "No help topic `{topic}`. Use `/help` for the command overview."
            ))
            .await;
    }
    let mut e = embed("Guard help").description(format!("Guard is Quadton's Discord security platform. Dashboard: {}\nDocumentation: {}/docs\n\nCommands are grouped below. Use `/help topic:<group>` for a group overview.", c.state.cfg.web_url, c.state.cfg.web_url));
    let half = groups.len() / 2;
    for (chunk_idx, chunk) in groups.chunks(half.max(1)).enumerate() {
        let lines: Vec<String> = chunk
            .iter()
            .map(|(n, subs)| format!("**/{n}** — {}", trunc(subs, 150)))
            .collect();
        e = e.field(
            if chunk_idx == 0 {
                "Command groups (1)"
            } else {
                "Command groups (2)"
            },
            lines.join("\n").chars().take(1000).collect::<String>(),
            false,
        );
    }
    c.ok(e).await
}

// ---------------------------------------------------------------- /premium --

async fn cmd_premium(c: &C<'_>) -> Result<(), String> {
    let sub = c
        .state
        .store
        .get_subscription(c.guild_id)
        .await
        .map_err(err_str)?;
    let plan = c.bundle.plan;
    let l = plan.limits();
    let e = embed("Plan & limits")
        .description("Guard does not process payments in this release. Plans are assigned by Quadton; no payment has been taken or simulated by this command.")
        .fields([
            ("Plan", format!("{} ({})", plan.label(), plan.as_str()), true),
            ("Subscription status", sub.status.clone(), true),
            ("Automations", l.max_automations.to_string(), true),
            ("Steps per workflow", l.max_workflow_steps.to_string(), true),
            ("Retention", format!("{} days", l.max_retention_days), true),
            ("Analytics window", if l.extended_analytics { "90 days".into() } else { "14 days".into() }, true),
            ("Threat-intel providers", if l.threat_intel_providers { "included" } else { "not included" }.to_string(), true),
            ("AI assistant", if l.ai_assistant { "included" } else { "not included" }.to_string(), true),
            ("Incident export window", format!("{} days", l.max_incident_export_days), true),
        ]);
    c.ok(e).await
}

// Keep the HashMap import useful for future per-command help indexes.
#[allow(dead_code)]
fn _help_index() -> HashMap<&'static str, &'static str> {
    HashMap::new()
}
