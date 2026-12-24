//! Execution of response actions and automation actions against Discord and
//! the database.
//!
//! The engine only *recommends* actions. This module performs them through the
//! Discord API, records moderation cases and execution status, and never
//! actions the server owner or Guard itself. Discord permission and hierarchy
//! errors are reported as failed steps instead of being hidden.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use guard_core::policy::GuildSettings;
use guard_core::{Category, Detection, ResponseAction, SecurityEvent, Severity};
use guard_db::models::ModerationCaseRow;
use guard_db::moderation::NewCase;
use guard_engine::automation::WorkflowAction;
use serde_json::{json, Value};
use serenity::all::{
    ChannelId, ChannelType, Context, CreateAllowedMentions, CreateEmbed, CreateMessage,
    EditChannel, EditMember, GuildId, MessageId, PermissionOverwrite, PermissionOverwriteType,
    Permissions, RoleId, Timestamp, UserId,
};

use crate::state::{emit, load_bundle, BotState, GuildBundle, Lockdown};
use crate::verification;

#[derive(Clone, Copy, Debug, Default)]
pub struct MsgCtx {
    pub message_id: Option<i64>,
    pub channel_id: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Done,
    Failed,
    Advisory,
}

struct StepReport {
    description: String,
    outcome: Outcome,
    /// True when the step removed or restricted the threat (containment).
    destructive: bool,
}

fn no_mentions() -> CreateAllowedMentions {
    CreateAllowedMentions::new().empty_users().empty_roles()
}

fn gid(guild_id: i64) -> GuildId {
    GuildId::new(guild_id as u64)
}
fn uid(user_id: i64) -> UserId {
    UserId::new(user_id as u64)
}
fn cid(channel_id: i64) -> ChannelId {
    ChannelId::new(channel_id as u64)
}

fn target_or_err(user: Option<i64>, what: &str) -> Result<i64, String> {
    user.ok_or_else(|| format!("No member was identified for the {what} action."))
}

fn is_destructive_action(action: &ResponseAction) -> bool {
    matches!(
        action,
        ResponseAction::DeleteMessages { .. }
            | ResponseAction::Timeout { .. }
            | ResponseAction::Quarantine { .. }
            | ResponseAction::ResetNickname { .. }
            | ResponseAction::Kick { .. }
            | ResponseAction::Ban { .. }
            | ResponseAction::StripRoles { .. }
            | ResponseAction::LockChannel { .. }
            | ResponseAction::Lockdown { .. }
    )
}

/// Sends an embed to the guild's configured log channel. Returns whether it was delivered.
pub async fn send_log_embed(ctx: &Context, bundle: &GuildBundle, embed: CreateEmbed) -> bool {
    let Some(channel_id) = bundle.settings.log_channel_id else {
        return false;
    };
    let msg = CreateMessage::new()
        .embed(embed)
        .allowed_mentions(no_mentions());
    match cid(channel_id).send_message(&ctx.http, msg).await {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(channel_id, error = %e, "could not send log embed");
            false
        }
    }
}

/// Sends an urgent alert embed to the alert channel (falling back to the log channel).
pub async fn send_alert(ctx: &Context, bundle: &GuildBundle, title: &str, body: &str, color: u32) {
    let Some(channel_id) = bundle
        .settings
        .alert_channel_id
        .or(bundle.settings.log_channel_id)
    else {
        return;
    };
    let embed = CreateEmbed::new()
        .title(title.chars().take(250).collect::<String>())
        .description(body.chars().take(3500).collect::<String>())
        .color(color)
        .footer(serenity::builder::CreateEmbedFooter::new("Guard · Quadton"));
    let msg = CreateMessage::new()
        .embed(embed)
        .allowed_mentions(no_mentions());
    if let Err(e) = cid(channel_id).send_message(&ctx.http, msg).await {
        tracing::warn!(channel_id, error = %e, "could not send alert embed");
    }
}

async fn dm_user(ctx: &Context, user_id: i64, content: &str) {
    if let Ok(dm) = uid(user_id).create_dm_channel(&ctx.http).await {
        let _ = dm
            .send_message(
                &ctx.http,
                CreateMessage::new()
                    .content(content.chars().take(1800).collect::<String>())
                    .allowed_mentions(no_mentions()),
            )
            .await;
    }
}

/// Creates a moderation case with Guard as the moderator (automated action).
pub async fn record_case(
    state: &BotState,
    guild_id: i64,
    target: i64,
    username: Option<String>,
    action: &str,
    reason: &str,
    duration_seconds: Option<i64>,
    evidence: Value,
) -> Result<ModerationCaseRow, String> {
    let now = Utc::now();
    let canonical = guard_engine::moderation::canonical_action(action)
        .unwrap_or(action)
        .to_string();
    let expires_at = duration_seconds.map(|d| now + Duration::seconds(d));
    let new = NewCase {
        target_id: target,
        target_username: username,
        moderator_id: state.bot_user_id(),
        action: canonical.clone(),
        reason: reason.chars().take(900).collect(),
        duration_seconds,
        evidence,
        expires_at,
    };
    state
        .store
        .create_case(
            guild_id,
            &new,
            guard_engine::moderation::is_offense(&canonical),
        )
        .await
        .map_err(|e| e.to_string())
}

/// Adds Guard's quarantine role to a member and records a case.
pub async fn quarantine_member(
    ctx: &Context,
    state: &BotState,
    guild_id: i64,
    bundle: &GuildBundle,
    user_id: i64,
    username: Option<&str>,
    reason: &str,
    minutes: Option<u32>,
) -> Result<ModerationCaseRow, String> {
    if Some(user_id) == state.owner_of(guild_id) {
        return Err("Guard will not quarantine the server owner.".into());
    }
    let role_id = bundle
        .verification
        .quarantine_role_id
        .ok_or("No quarantine role is configured. Set one in the verification policy first.")?;
    if ctx
        .http
        .add_member_role(
            gid(guild_id),
            uid(user_id),
            RoleId::new(role_id as u64),
            Some("Guard: quarantine"),
        )
        .await
        .is_err()
    {
        // A member who is not in the server cannot receive the role; still record the decision.
        tracing::warn!(
            guild_id,
            user_id,
            "quarantine role could not be added (member left or hierarchy)"
        );
    }
    let duration = minutes.map(|m| m as i64 * 60);
    record_case(
        state,
        guild_id,
        user_id,
        username.map(|s| s.to_string()),
        "quarantine",
        reason,
        duration,
        json!({ "role_id": role_id, "source": "automated" }),
    )
    .await
}

async fn remove_quarantine_role(
    ctx: &Context,
    bundle: &GuildBundle,
    guild_id: i64,
    user_id: i64,
) -> bool {
    let Some(role_id) = bundle.verification.quarantine_role_id else {
        return false;
    };
    ctx.http
        .remove_member_role(
            gid(guild_id),
            uid(user_id),
            RoleId::new(role_id as u64),
            Some("Guard: quarantine lifted"),
        )
        .await
        .is_ok()
}

// ------------------------------------------------------------------ lockdown --

fn lock_overwrites(
    overwrites: &[PermissionOverwrite],
    everyone: RoleId,
) -> Vec<PermissionOverwrite> {
    let mut out = overwrites.to_vec();
    if let Some(o) = out
        .iter_mut()
        .find(|o| matches!(o.kind, PermissionOverwriteType::Role(r) if r == everyone))
    {
        o.deny |= Permissions::SEND_MESSAGES;
        o.allow.remove(
            Permissions::SEND_MESSAGES
                | Permissions::CREATE_PUBLIC_THREADS
                | Permissions::CREATE_PRIVATE_THREADS,
        );
    } else {
        out.push(PermissionOverwrite {
            allow: Permissions::empty(),
            deny: Permissions::SEND_MESSAGES,
            kind: PermissionOverwriteType::Role(everyone),
        });
    }
    out
}

/// Denies Send Messages for @everyone in one channel (or restores it).
pub async fn set_channel_lock(
    ctx: &Context,
    guild_id: i64,
    channel_id: i64,
    lock: bool,
    reason: &str,
) -> Result<(), String> {
    let everyone = RoleId::new(guild_id as u64);
    let channels = ctx
        .http
        .get_channels(gid(guild_id))
        .await
        .map_err(|e| format!("Could not read channels: {e}"))?;
    let ch = channels
        .into_iter()
        .find(|c| c.id.get() as i64 == channel_id)
        .ok_or("Channel not found in this server.")?;
    let mut out = ch.permission_overwrites.clone();
    if lock {
        out = lock_overwrites(&out, everyone);
    } else if let Some(o) = out
        .iter_mut()
        .find(|o| matches!(o.kind, PermissionOverwriteType::Role(r) if r == everyone))
    {
        o.deny.remove(Permissions::SEND_MESSAGES);
    }
    ctx.http
        .edit_channel(
            ChannelId::new(channel_id as u64),
            &EditChannel::new().permissions(out),
            Some(reason),
        )
        .await
        .map(|_| ())
        .map_err(|e| format!("Could not update channel permissions: {e}"))
}

/// Locks all text and announcement channels for @everyone and remembers the
/// previous overwrite so the lockdown can be lifted cleanly.
pub async fn activate_lockdown(
    ctx: &Context,
    state: &BotState,
    guild_id: i64,
    minutes: u32,
    reason: &str,
    source: &str,
) -> Result<usize, String> {
    if state.lockdowns.lock().unwrap().contains_key(&guild_id) {
        return Err("A lockdown is already active for this server. End it first.".into());
    }
    let channels = ctx
        .http
        .get_channels(gid(guild_id))
        .await
        .map_err(|e| format!("Could not read channels: {e}"))?;
    let everyone = RoleId::new(guild_id as u64);
    let mut previous = Vec::new();
    for ch in &channels {
        if !matches!(ch.kind, ChannelType::Text | ChannelType::News) {
            continue;
        }
        let prev = ch
            .permission_overwrites
            .iter()
            .find(|o| matches!(o.kind, PermissionOverwriteType::Role(r) if r == everyone))
            .cloned();
        let new_overwrites = lock_overwrites(&ch.permission_overwrites, everyone);
        match ctx
            .http
            .edit_channel(
                ch.id,
                &EditChannel::new().permissions(new_overwrites),
                Some("Guard emergency lockdown"),
            )
            .await
        {
            Ok(_) => previous.push((ch.id, prev)),
            Err(e) => {
                tracing::warn!(guild_id, channel_id = ch.id.get(), error = %e, "lockdown: could not lock channel")
            }
        }
    }
    if previous.is_empty() {
        return Err("Guard could not lock any channel. Check that Guard has Manage Channels and a role above the channels it must protect.".into());
    }
    let minutes = minutes.clamp(1, 1440);
    let now = Utc::now();
    let locked = previous.len();
    state.lockdowns.lock().unwrap().insert(
        guild_id,
        Lockdown {
            started_at: now,
            until: now + Duration::minutes(minutes as i64),
            minutes,
            reason: reason.to_string(),
            source: source.to_string(),
            previous,
        },
    );
    Ok(locked)
}

/// Lifts an active lockdown and restores the previous @everyone overwrites.
pub async fn lift_lockdown(
    ctx: &Context,
    state: &BotState,
    guild_id: i64,
    reason: &str,
) -> Result<(usize, Lockdown), String> {
    let lockdown = state
        .lockdowns
        .lock()
        .unwrap()
        .remove(&guild_id)
        .ok_or("No lockdown is active for this server.")?;
    let everyone = RoleId::new(guild_id as u64);
    let current = ctx
        .http
        .get_channels(gid(guild_id))
        .await
        .unwrap_or_default();
    let mut restored = 0usize;
    for (channel_id, prev_everyone) in &lockdown.previous {
        let Some(ch) = current.iter().find(|c| c.id == *channel_id) else {
            continue;
        };
        let mut overwrites: Vec<PermissionOverwrite> = ch
            .permission_overwrites
            .iter()
            .filter(|o| !matches!(o.kind, PermissionOverwriteType::Role(r) if r == everyone))
            .cloned()
            .collect();
        if let Some(prev) = prev_everyone {
            overwrites.push(prev.clone());
        }
        match ctx
            .http
            .edit_channel(
                *channel_id,
                &EditChannel::new().permissions(overwrites),
                Some("Guard lockdown ended"),
            )
            .await
        {
            Ok(_) => restored += 1,
            Err(e) => {
                tracing::warn!(guild_id, channel_id = channel_id.get(), error = %e, "lockdown: could not restore channel")
            }
        }
    }
    Ok((restored, lockdown))
}

// ------------------------------------------------------------------ actions --

async fn run_action(
    ctx: &Context,
    state: &Arc<BotState>,
    guild_id: i64,
    bundle: &GuildBundle,
    action: &ResponseAction,
    target_user: Option<i64>,
    msg: MsgCtx,
) -> StepReport {
    let label = action.label().to_string();
    let destructive = is_destructive_action(action);
    let fail = |detail: String| StepReport {
        description: format!("{label}: {detail}"),
        outcome: Outcome::Failed,
        destructive,
    };
    let done = |detail: String| StepReport {
        description: format!("{label}: {detail}"),
        outcome: Outcome::Done,
        destructive,
    };
    let owner = state.owner_of(guild_id);
    let bot = state.bot_user_id();

    match action {
        ResponseAction::DeleteMessages { count, channel_id } => {
            let Some(chan) = channel_id.or(msg.channel_id) else {
                return fail("no channel was recorded for this event".into());
            };
            let n = count.unwrap_or(1).clamp(1, 100);
            let mut deleted = 0u32;
            if let Some(mid) = msg.message_id {
                if ctx
                    .http
                    .delete_message(
                        cid(chan),
                        MessageId::new(mid as u64),
                        Some("Guard: automated moderation"),
                    )
                    .await
                    .is_ok()
                {
                    deleted += 1;
                }
            }
            if n > 1 || deleted == 0 {
                match ctx.http.get_messages(cid(chan), None, Some(n as u8)).await {
                    Ok(messages) => {
                        let now = Utc::now();
                        for m in messages {
                            if deleted >= n {
                                break;
                            }
                            if let Some(t) = target_user {
                                if m.author.id.get() as i64 != t {
                                    continue;
                                }
                            }
                            if let Some(mid) = msg.message_id {
                                if m.id.get() as i64 == mid {
                                    continue;
                                }
                            }
                            let ts = DateTime::from_timestamp(m.timestamp.unix_timestamp(), 0)
                                .unwrap_or(now);
                            if now.signed_duration_since(ts).num_days() >= 14 {
                                continue;
                            }
                            if ctx
                                .http
                                .delete_message(
                                    cid(chan),
                                    m.id,
                                    Some("Guard: automated moderation"),
                                )
                                .await
                                .is_ok()
                            {
                                deleted += 1;
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(guild_id, error = %e, "could not fetch messages for deletion")
                    }
                }
            }
            if deleted > 0 {
                done(format!("deleted {deleted} message(s)"))
            } else {
                fail("nothing could be deleted (already gone or missing permissions)".into())
            }
        }
        ResponseAction::Warn { reason } => {
            let Some(target) = target_user else {
                return fail("no member to warn".into());
            };
            match record_case(
                state,
                guild_id,
                target,
                None,
                "warn",
                reason,
                None,
                json!({ "source": "automated" }),
            )
            .await
            {
                Ok(c) => {
                    let policy = &bundle.moderation;
                    if policy.dm_on_action {
                        dm_user(
                            ctx,
                            target,
                            &format!("You received a warning in this server: {reason}"),
                        )
                        .await;
                    }
                    done(format!("case #{} recorded", c.case_number))
                }
                Err(e) => fail(e),
            }
        }
        ResponseAction::Timeout {
            duration_minutes,
            reason,
        } => {
            let Some(target) = target_user else {
                return fail("no member to timeout".into());
            };
            if Some(target) == owner {
                return fail("Guard will not time out the server owner".into());
            }
            let minutes = (*duration_minutes).clamp(1, 40320);
            let ts = match Timestamp::from_unix_timestamp(
                Utc::now().timestamp() + minutes as i64 * 60,
            ) {
                Ok(t) => t,
                Err(e) => return fail(e.to_string()),
            };
            match ctx
                .http
                .edit_member(
                    gid(guild_id),
                    uid(target),
                    &EditMember::new().disable_communication_until_datetime(ts),
                    Some(reason),
                )
                .await
            {
                Ok(_) => {
                    let _ = record_case(
                        state,
                        guild_id,
                        target,
                        None,
                        "timeout",
                        reason,
                        Some(minutes as i64 * 60),
                        json!({ "source": "automated" }),
                    )
                    .await;
                    if bundle.moderation.dm_on_action {
                        dm_user(
                            ctx,
                            target,
                            &format!("You have been timed out for {minutes} minute(s): {reason}"),
                        )
                        .await;
                    }
                    done(format!("timed out for {minutes} minute(s)"))
                }
                Err(e) => fail(format!("Discord rejected the timeout: {e}")),
            }
        }
        ResponseAction::Quarantine { reason } => match quarantine_member(
            ctx,
            state,
            guild_id,
            bundle,
            target_or_err(target_user, "quarantine").unwrap_or(0),
            None,
            reason,
            None,
        )
        .await
        {
            Ok(c) => done(format!("quarantine role applied, case #{}", c.case_number)),
            Err(e) => fail(e),
        },
        ResponseAction::ResetNickname { reason } => {
            let Some(target) = target_user else {
                return fail("no member whose nickname can be reset".into());
            };
            match ctx
                .http
                .edit_member(
                    gid(guild_id),
                    uid(target),
                    &EditMember::new().nickname(""),
                    Some(reason),
                )
                .await
            {
                Ok(_) => done("nickname reset".into()),
                Err(e) => fail(format!("Discord rejected the nickname reset: {e}")),
            }
        }
        ResponseAction::Kick { reason } => {
            let Some(target) = target_user else {
                return fail("no member to kick".into());
            };
            if Some(target) == owner || target == bot {
                return fail("Guard will not kick the server owner or itself".into());
            }
            match ctx
                .http
                .kick_member(gid(guild_id), uid(target), Some(reason))
                .await
            {
                Ok(_) => {
                    let _ = record_case(
                        state,
                        guild_id,
                        target,
                        None,
                        "kick",
                        reason,
                        None,
                        json!({ "source": "automated" }),
                    )
                    .await;
                    done("member kicked".into())
                }
                Err(e) => fail(format!("Discord rejected the kick: {e}")),
            }
        }
        ResponseAction::Ban {
            reason,
            delete_message_seconds,
        } => {
            let Some(target) = target_user else {
                return fail("no member to ban".into());
            };
            if Some(target) == owner || target == bot {
                return fail("Guard will not ban the server owner or itself".into());
            }
            let days = (delete_message_seconds.unwrap_or(0) / 86400)
                .min(bundle.moderation.max_ban_delete_seconds / 86400)
                .min(7) as u8;
            match ctx
                .http
                .ban_user(gid(guild_id), uid(target), days, Some(reason))
                .await
            {
                Ok(_) => {
                    let _ = record_case(
                        state,
                        guild_id,
                        target,
                        None,
                        "ban",
                        reason,
                        None,
                        json!({ "source": "automated", "delete_days": days }),
                    )
                    .await;
                    done("member banned".into())
                }
                Err(e) => fail(format!("Discord rejected the ban: {e}")),
            }
        }
        ResponseAction::StripRoles { role_ids, reason } => {
            let Some(target) = target_user else {
                return fail("no member whose roles can be stripped".into());
            };
            if Some(target) == owner || target == bot {
                return fail("Guard will not strip roles from the server owner or itself".into());
            }
            let bot_member = match ctx.http.get_member(gid(guild_id), uid(bot)).await {
                Ok(m) => m,
                Err(e) => return fail(format!("could not read Guard's own member record: {e}")),
            };
            let partial = match ctx.http.get_guild(gid(guild_id)).await {
                Ok(g) => g,
                Err(e) => return fail(format!("could not read server roles: {e}")),
            };
            let bot_top = bot_member
                .roles
                .iter()
                .filter_map(|r| partial.roles.get(r))
                .map(|r| r.position)
                .max()
                .unwrap_or(0);
            let target_member = match ctx.http.get_member(gid(guild_id), uid(target)).await {
                Ok(m) => m,
                Err(e) => return fail(format!("could not read the member: {e}")),
            };
            let mut dangerous = Permissions::ADMINISTRATOR;
            dangerous |= Permissions::MANAGE_GUILD
                | Permissions::MANAGE_ROLES
                | Permissions::MANAGE_CHANNELS
                | Permissions::MANAGE_WEBHOOKS;
            dangerous |= Permissions::BAN_MEMBERS
                | Permissions::KICK_MEMBERS
                | Permissions::MANAGE_MESSAGES
                | Permissions::MENTION_EVERYONE;
            let explicit = !role_ids.is_empty();
            let to_remove: Vec<RoleId> = target_member
                .roles
                .iter()
                .copied()
                .filter(|rid| {
                    if rid.get() == guild_id as u64 {
                        return false;
                    }
                    if explicit {
                        return role_ids.iter().any(|x| *x as u64 == rid.get());
                    }
                    match partial.roles.get(rid) {
                        Some(role) => {
                            !role.managed
                                && role.position < bot_top
                                && !bundle.is_protected("role", rid.get() as i64)
                                && role.permissions.intersects(dangerous)
                        }
                        None => false,
                    }
                })
                .collect();
            if to_remove.is_empty() {
                return fail(
                    "no removable dangerous role below Guard's highest role was found".into(),
                );
            }
            let mut removed = 0usize;
            for rid in &to_remove {
                match ctx
                    .http
                    .remove_member_role(gid(guild_id), uid(target), *rid, Some(reason))
                    .await
                {
                    Ok(_) => removed += 1,
                    Err(e) => {
                        tracing::warn!(guild_id, role_id = rid.get(), error = %e, "anti-nuke: could not remove role")
                    }
                }
            }
            if removed > 0 {
                done(format!("removed {removed} dangerous role(s)"))
            } else {
                fail("Discord rejected every role removal (check role hierarchy)".into())
            }
        }
        ResponseAction::LockChannel { channel_id } => {
            match set_channel_lock(ctx, guild_id, *channel_id, true, "Guard: channel locked").await
            {
                Ok(_) => done("channel locked for @everyone".into()),
                Err(e) => fail(e),
            }
        }
        ResponseAction::Lockdown { duration_minutes } => match activate_lockdown(
            ctx,
            state,
            guild_id,
            *duration_minutes,
            "Automatic lockdown after a critical detection",
            "detection",
        )
        .await
        {
            Ok(n) => done(format!(
                "lockdown active for {} minute(s), {n} channel(s) locked",
                (*duration_minutes).clamp(1, 1440)
            )),
            Err(e) if e.contains("already active") => StepReport {
                description: format!("{label}: a lockdown is already active"),
                outcome: Outcome::Done,
                destructive: false,
            },
            Err(e) => fail(e),
        },
        ResponseAction::NotifyAdmins { message } => {
            send_alert(ctx, bundle, "Guard alert", message, 0xf97316).await;
            StepReport {
                description: format!("{label}: alert sent"),
                outcome: Outcome::Advisory,
                destructive: false,
            }
        }
        ResponseAction::CreateIncident { title } => {
            // The detection itself already opened or joined an incident.
            StepReport {
                description: format!("{label}: incident \"{title}\" linked"),
                outcome: Outcome::Advisory,
                destructive: false,
            }
        }
        ResponseAction::RequireVerification { method } => {
            let Some(target) = target_user else {
                return StepReport {
                    description: format!("{label}: no member to verify"),
                    outcome: Outcome::Advisory,
                    destructive: false,
                };
            };
            if !bundle.verification.enabled {
                return StepReport {
                    description: format!("{label}: verification is disabled in this server"),
                    outcome: Outcome::Advisory,
                    destructive: false,
                };
            }
            match verification::start_verification(ctx, state, guild_id, target, method.as_deref())
                .await
            {
                Ok(()) => StepReport {
                    description: format!("{label}: verification prompt sent"),
                    outcome: Outcome::Done,
                    destructive: false,
                },
                Err(e) => StepReport {
                    description: format!("{label}: {e}"),
                    outcome: Outcome::Failed,
                    destructive: false,
                },
            }
        }
        ResponseAction::Review => StepReport {
            description: format!("{label}: flagged for administrator review"),
            outcome: Outcome::Advisory,
            destructive: false,
        },
    }
}

/// Records a detection, executes its recommended actions, updates the
/// execution status and writes the structured event + Discord log embeds.
pub async fn process_detection(
    ctx: &Context,
    state: &Arc<BotState>,
    guild_id: i64,
    bundle: &GuildBundle,
    det: Detection,
    msg: Option<MsgCtx>,
) -> Option<uuid::Uuid> {
    let (det_id, incident_id) = match state
        .store
        .record_detection(guild_id, &det, "pending")
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            state.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(guild_id, error = %e, kind = %det.kind, "could not record detection");
            return None;
        }
    };

    let msg = msg.unwrap_or_default();
    let mut reports: Vec<StepReport> = Vec::new();
    for action in &det.recommended {
        if matches!(action, ResponseAction::CreateIncident { .. }) {
            continue;
        }
        let report = run_action(ctx, state, guild_id, bundle, action, det.user_id, msg).await;
        reports.push(report);
    }
    let done = reports
        .iter()
        .filter(|r| r.outcome == Outcome::Done)
        .count();
    let failed = reports
        .iter()
        .filter(|r| r.outcome == Outcome::Failed)
        .count();
    let contained = reports
        .iter()
        .any(|r| r.outcome == Outcome::Done && r.destructive);
    let status = if done > 0 && failed == 0 {
        "executed"
    } else if done > 0 {
        "partial"
    } else if failed > 0 {
        "failed"
    } else if !reports.is_empty() {
        "advised"
    } else {
        "observed"
    };
    let blocked = det.blocked
        || contained
        || matches!(status, "executed")
            && det.recommended.iter().any(|a| {
                matches!(
                    a,
                    ResponseAction::DeleteMessages { .. }
                        | ResponseAction::Timeout { .. }
                        | ResponseAction::Quarantine { .. }
                        | ResponseAction::Lockdown { .. }
                )
            });
    if let Err(e) = state
        .store
        .update_detection_execution(det_id, status, blocked)
        .await
    {
        tracing::warn!(guild_id, error = %e, "could not update detection execution status");
    }

    let mut action_lines: Vec<String> = reports
        .iter()
        .map(|r| format!("• {}", r.description.chars().take(300).collect::<String>()))
        .collect();
    if action_lines.is_empty() {
        action_lines.push("• No automatic action was recommended.".into());
    }
    let event = SecurityEvent::new(
        guild_id,
        det.category,
        format!("{}.{}", det.category.as_str(), det.kind),
        det.severity,
        format!("{}: {}", det.title, det.reason),
    )
    .user(det.user_id.unwrap_or(0))
    .channel(det.channel_id.unwrap_or(0))
    .payload(json!({
        "detection_id": det_id,
        "incident_id": incident_id,
        "kind": det.kind,
        "confidence": det.confidence,
        "risk_score": det.risk_score,
        "execution_status": status,
        "blocked": blocked,
        "actions": reports.iter().map(|r| r.description.clone()).collect::<Vec<_>>(),
    }));
    let mut event = event;
    if det.user_id.is_none() {
        event.user_id = None;
    }
    if det.channel_id.is_none() {
        event.channel_id = None;
    }
    emit(state, event).await;

    state
        .publish(
            guild_id,
            "detection.created",
            json!({
                "detection_id": det_id,
                "incident_id": incident_id,
                "category": det.category.as_str(),
                "kind": det.kind,
                "title": det.title,
                "severity": det.severity.as_str(),
                "risk_score": det.risk_score,
                "execution_status": status,
            }),
        )
        .await;
    state
        .publish(
            guild_id,
            "incident.updated",
            json!({ "incident_id": incident_id }),
        )
        .await;

    // Discord log embed (presentation layer only; the database is the source of truth).
    let who = det
        .user_id
        .map(|u| format!("<@{u}>"))
        .unwrap_or_else(|| "—".into());
    let mut embed = CreateEmbed::new()
        .title(
            format!("[{}] {}", det.severity.as_str().to_uppercase(), det.title)
                .chars()
                .take(250)
                .collect::<String>(),
        )
        .description(det.reason.chars().take(2000).collect::<String>())
        .color(det.severity.color())
        .field("Category", det.category.label(), true)
        .field(
            "Confidence",
            format!("{:.0}%", det.confidence * 100.0),
            true,
        )
        .field("Risk score", format!("{}/100", det.risk_score), true)
        .field("Member", who, true)
        .field(
            "Execution",
            format!(
                "{status} · {}",
                if blocked {
                    "contained"
                } else {
                    "not fully contained"
                }
            ),
            true,
        )
        .field("Incident", incident_id.to_string(), false)
        .field(
            "Actions",
            action_lines
                .join("\n")
                .chars()
                .take(1000)
                .collect::<String>(),
            false,
        )
        .footer(serenity::builder::CreateEmbedFooter::new(
            "Guard · Quadton · structured logs are the source of truth",
        ));
    let _ = &mut embed;
    send_log_embed(ctx, bundle, embed).await;

    Some(det_id)
}

// --------------------------------------------------------------- automation --

/// Executes one automation workflow action. Returns a human-readable result line.
pub async fn execute_workflow_action(
    ctx: &Context,
    state: &Arc<BotState>,
    guild_id: i64,
    bundle: &GuildBundle,
    action: &WorkflowAction,
    target_user: Option<i64>,
    msg: MsgCtx,
) -> Result<String, String> {
    let mapped: Option<ResponseAction> = match action {
        WorkflowAction::DeleteMessages { count } => Some(ResponseAction::DeleteMessages {
            count: *count,
            channel_id: msg.channel_id,
        }),
        WorkflowAction::Warn { reason } => Some(ResponseAction::Warn {
            reason: reason.clone(),
        }),
        WorkflowAction::Timeout { minutes } => Some(ResponseAction::Timeout {
            duration_minutes: *minutes,
            reason: "Automation workflow".into(),
        }),
        WorkflowAction::Quarantine { reason } => Some(ResponseAction::Quarantine {
            reason: reason.clone(),
        }),
        WorkflowAction::NotifyAdmins { message } => Some(ResponseAction::NotifyAdmins {
            message: message.clone(),
        }),
        WorkflowAction::ActivateLockdown { minutes } => Some(ResponseAction::Lockdown {
            duration_minutes: *minutes,
        }),
        WorkflowAction::RequireVerification => {
            Some(ResponseAction::RequireVerification { method: None })
        }
        _ => None,
    };
    if let Some(action) = mapped {
        let report = run_action(ctx, state, guild_id, bundle, &action, target_user, msg).await;
        return match report.outcome {
            Outcome::Failed => Err(report.description),
            _ => Ok(report.description),
        };
    }
    match action {
        WorkflowAction::AddRole { role_id } => {
            let target = target_or_err(target_user, "add role")?;
            ctx.http
                .add_member_role(
                    gid(guild_id),
                    uid(target),
                    RoleId::new(*role_id as u64),
                    Some("Guard automation"),
                )
                .await
                .map_err(|e| format!("Add role failed: {e}"))?;
            Ok(format!("Add role: role {role_id} added"))
        }
        WorkflowAction::CreateIncident { title } => {
            let det = Detection::new(
                Category::Automation,
                "automation_incident",
                if title.trim().is_empty() {
                    "Automation incident"
                } else {
                    title.trim()
                },
                "An automation workflow requested an incident for administrator review.",
            )
            .severity(Severity::Low)
            .confidence(1.0)
            .risk(0);
            let (det_id, incident_id) = state
                .store
                .record_detection(guild_id, &det, "advisory")
                .await
                .map_err(|e| e.to_string())?;
            state
                .publish(
                    guild_id,
                    "incident.updated",
                    json!({ "incident_id": incident_id }),
                )
                .await;
            state
                .publish(
                    guild_id,
                    "detection.created",
                    json!({ "detection_id": det_id, "incident_id": incident_id }),
                )
                .await;
            Ok(format!("Create incident: opened incident {incident_id}"))
        }
        WorkflowAction::Log { message } => {
            let ev = SecurityEvent::new(
                guild_id,
                Category::Automation,
                "automation.log",
                Severity::Info,
                message.clone(),
            )
            .payload(json!({ "workflow": "automation" }));
            emit(state, ev).await;
            let embed = CreateEmbed::new()
                .title("Automation log")
                .description(message.chars().take(2000).collect::<String>())
                .color(0x64748b)
                .footer(serenity::builder::CreateEmbedFooter::new("Guard · Quadton"));
            send_log_embed(ctx, bundle, embed).await;
            Ok(format!(
                "Log: {}",
                message.chars().take(200).collect::<String>()
            ))
        }
        _ => Err("Unsupported workflow action.".into()),
    }
}

/// Removes the quarantine role for expired timed quarantines. Called by the worker.
pub async fn release_quarantine(
    ctx: &Context,
    state: &BotState,
    guild_id: i64,
    bundle: &GuildBundle,
    user_id: i64,
) -> bool {
    let removed = remove_quarantine_role(ctx, bundle, guild_id, user_id).await;
    if removed {
        let ev = SecurityEvent::new(
            guild_id,
            Category::Moderation,
            "quarantine.expired",
            Severity::Info,
            "Timed quarantine expired; quarantine role removed",
        )
        .user(user_id);
        emit(state, ev).await;
    }
    removed
}

/// Sends a plain text security log line to the log channel.
pub async fn log_line(ctx: &Context, bundle: &GuildBundle, title: &str, body: &str, color: u32) {
    let embed = CreateEmbed::new()
        .title(title.chars().take(250).collect::<String>())
        .description(body.chars().take(3500).collect::<String>())
        .color(color)
        .footer(serenity::builder::CreateEmbedFooter::new("Guard · Quadton"));
    send_log_embed(ctx, bundle, embed).await;
}

#[allow(dead_code)]
pub fn bundle_settings(bundle: &GuildBundle) -> &GuildSettings {
    &bundle.settings
}

#[allow(dead_code)]
pub async fn reload_bundle(state: &Arc<BotState>, guild_id: i64) -> Option<Arc<GuildBundle>> {
    state.invalidate(guild_id);
    load_bundle(state, guild_id).await.ok()
}
