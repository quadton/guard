//! Gateway event handling: joins, leaves, nickname changes, messages, audit-log
//! entries and interactions. Every detection goes through `actions::process_detection`
//! so it is stored, executed, logged and pushed to the dashboard in one place.

use std::sync::atomic::Ordering;

use chrono::{DateTime, Utc};
use guard_core::policy::NukeActionKind;
use guard_core::{Category, Detection, RiskBand, SecurityEvent, Severity};
use guard_engine::antibot::{self, BotInput};
use guard_engine::automod::{self, AttachmentInfo, AutoModInput};
use guard_engine::impersonation::{self, IdentityCandidate, ImpersonationInput};
use guard_engine::nuke::{self, ActorTrust, NukeAction};
use guard_engine::phishing;
use guard_engine::raid::{self, JoinRecord, RaidLevel};
use guard_engine::risk::{self, RiskSignal};
use guard_engine::spam::{self, SpamInput};
use guard_engine::url;
use serde_json::json;
use serenity::all::{
    ActivityData, AuditLogEntry, Context, CreateAllowedMentions, CreateEmbed, CreateMessage, Guild,
    GuildChannel, GuildId, Interaction, Member, Message, Ready, RoleId, User, UserId,
};
use serenity::async_trait;
use serenity::model::guild::audit_log::{
    Action, ChannelAction, ChannelOverwriteAction, IntegrationAction, MemberAction, RoleAction,
    WebhookAction,
};

use crate::actions::{self, MsgCtx};
use crate::automation::{self, AutoInput};
use crate::commands;
use crate::state::{emit, load_bundle, BotState, Shared};
use crate::verification;
use crate::workers;

fn gid(id: i64) -> GuildId {
    GuildId::new(id as u64)
}
fn uid(id: i64) -> UserId {
    UserId::new(id as u64)
}

pub struct Handler {
    pub state: Shared,
}

#[async_trait]
impl serenity::client::EventHandler for Handler {
    async fn ready(&self, ctx: Context, ready: Ready) {
        let state = self.state.clone();
        let bot_id = ready.user.id.get();
        state.bot_id.store(bot_id, Ordering::Relaxed);
        if let Some(shard) = &ready.shard {
            *state.shard.lock().unwrap() = Some((shard.id.get(), shard.total));
        }
        ctx.set_activity(Some(ActivityData::playing("for threats · /security")));
        tracing::info!(bot = %ready.user.name, bot_id, guilds = ready.guilds.len(), "Guard is connected to Discord");

        if let Err(e) = commands::register(&ctx).await {
            state.errors.fetch_add(1, Ordering::Relaxed);
            tracing::error!(error = %e, "could not register slash commands; check that the bot token and application id are valid");
        } else {
            tracing::info!(
                "slash commands registered ({} groups)",
                commands::command_count()
            );
        }

        // Populate metadata for guilds that were unavailable during startup.
        for ug in &ready.guilds {
            let guild_id = ug.id.get() as i64;
            match ctx.http.get_guild(ug.id).await {
                Ok(g) => {
                    let owner = g.owner_id.get() as i64;
                    state.owners.lock().unwrap().insert(guild_id, owner);
                    if let Err(e) = state
                        .store
                        .ensure_guild(
                            guild_id,
                            &g.name,
                            g.icon.as_ref().map(|h| h.to_string()).as_deref(),
                            Some(owner),
                            0,
                        )
                        .await
                    {
                        tracing::warn!(guild_id, error = %e, "could not ensure guild row");
                    }
                    let _ = state.store.set_guild_bot_present(guild_id, true).await;
                }
                Err(e) => {
                    tracing::warn!(guild_id, error = %e, "could not fetch guild during startup")
                }
            }
        }
        state.guild_count.store(
            state
                .store
                .list_installed_guilds()
                .await
                .map(|g| g.len())
                .unwrap_or(0),
            Ordering::Relaxed,
        );

        if !state.workers_started.swap(true, Ordering::SeqCst) {
            workers::spawn(ctx.clone(), state.clone());
        }
    }

    async fn guild_create(&self, ctx: Context, guild: Guild, is_new: Option<bool>) {
        let state = self.state.clone();
        let guild_id = guild.id.get() as i64;
        let owner = guild.owner_id.get() as i64;
        state.owners.lock().unwrap().insert(guild_id, owner);
        if let Err(e) = state
            .store
            .ensure_guild(
                guild_id,
                &guild.name,
                guild.icon.as_ref().map(|h| h.to_string()).as_deref(),
                Some(owner),
                guild.member_count as i32,
            )
            .await
        {
            tracing::warn!(guild_id, error = %e, "could not ensure guild row on guild_create");
            return;
        }
        let _ = state.store.set_guild_bot_present(guild_id, true).await;
        state.guild_count.store(
            state
                .store
                .list_installed_guilds()
                .await
                .map(|g| g.len())
                .unwrap_or(0),
            Ordering::Relaxed,
        );
        state.invalidate(guild_id);
        if is_new == Some(true) {
            tracing::info!(guild_id, name = %guild.name, members = guild.member_count, "joined a new guild");
            let bundle = load_bundle(&state, guild_id).await.ok();
            emit(
                &state,
                SecurityEvent::new(
                    guild_id,
                    Category::System,
                    "bot.guild_joined",
                    Severity::Info,
                    format!(
                        "Guard was added to {}. Policies and default settings were created.",
                        guild.name
                    ),
                )
                .payload(json!({ "member_count": guild.member_count, "owner_id": owner })),
            )
            .await;
            state
                .publish(guild_id, "guild.updated", json!({ "joined": true }))
                .await;
            if let Some(bundle) = bundle {
                if bundle.settings.alert_channel_id.is_none()
                    && bundle.settings.log_channel_id.is_none()
                {
                    tracing::info!(guild_id, "no log or alert channel configured yet");
                }
            }
        }
    }

    async fn guild_delete(
        &self,
        _ctx: Context,
        incomplete: serenity::model::guild::UnavailableGuild,
        _full: Option<Guild>,
    ) {
        // `unavailable == false` means Guard was removed from the guild (or the guild was deleted).
        if !incomplete.unavailable {
            let guild_id = incomplete.id.get() as i64;
            self.state.owners.lock().unwrap().remove(&guild_id);
            self.state.invalidate(guild_id);
            self.state.lockdowns.lock().unwrap().remove(&guild_id);
            let _ = self
                .state
                .store
                .set_guild_bot_present(guild_id, false)
                .await;
            tracing::info!(guild_id, "Guard was removed from a guild");
        }
    }

    async fn guild_member_addition(&self, ctx: Context, new_member: Member) {
        handle_member_join(ctx, self.state.clone(), new_member).await;
    }

    async fn guild_member_removal(
        &self,
        _ctx: Context,
        guild_id: GuildId,
        user: User,
        _member: Option<Member>,
    ) {
        let state = self.state.clone();
        let gid_i = guild_id.get() as i64;
        let user_id = user.id.get() as i64;
        let now = Utc::now();
        let churn = {
            let mut trackers = state.trackers.lock().unwrap();
            let t = trackers.entry(gid_i).or_default();
            t.raid.record_leave(user_id, now);
            t.raid.churn_in_window(now, 3600)
        };
        if !user.bot {
            emit(
                &state,
                SecurityEvent::new(
                    gid_i,
                    Category::AccountSecurity,
                    "member.left",
                    Severity::Info,
                    format!("{} left the server", user.name),
                )
                .user(user_id)
                .payload(json!({ "username": user.name, "recent_churn": churn })),
            )
            .await;
        }
    }

    async fn guild_member_update(
        &self,
        ctx: Context,
        old: Option<Member>,
        _new: Option<Member>,
        event: serenity::model::event::GuildMemberUpdateEvent,
    ) {
        let state = self.state.clone();
        let guild_id = event.guild_id.get() as i64;
        let user_id = event.user.id.get() as i64;
        if event.user.bot || user_id == state.bot_user_id() {
            return;
        }
        let old_nick = old.as_ref().and_then(|m| m.nick.clone());
        if old_nick == event.nick {
            return; // not a nickname change
        }
        let bundle = match load_bundle(&state, guild_id).await {
            Ok(b) => b,
            Err(_) => return,
        };
        if !bundle.impersonation.enabled {
            return;
        }
        let roles: Vec<i64> = event.roles.iter().map(|r| r.get() as i64).collect();
        if bundle.exempt("impersonation", &roles, None) {
            return;
        }
        let identities = impersonation_identities(&state, &bundle, guild_id).await;
        let input = ImpersonationInput {
            user_id,
            username: &event.user.name,
            nickname: event.nick.as_deref(),
            author_roles: &roles,
        };
        if let Some(det) = impersonation::evaluate_impersonation(&bundle.impersonation, &input) {
            if let Some(d) = apply_identities(det, &identities) {
                actions::process_detection(&ctx, &state, guild_id, &bundle, d, None).await;
            }
        }
    }

    async fn message(&self, ctx: Context, msg: Message) {
        handle_message(ctx, self.state.clone(), msg).await;
    }

    async fn guild_audit_log_entry_create(
        &self,
        ctx: Context,
        entry: AuditLogEntry,
        guild_id: GuildId,
    ) {
        handle_audit(ctx, self.state.clone(), entry, guild_id).await;
    }

    async fn channel_delete(
        &self,
        _ctx: Context,
        channel: GuildChannel,
        _messages: Option<Vec<Message>>,
    ) {
        let state = self.state.clone();
        let guild_id = channel.guild_id.get() as i64;
        emit(
            &state,
            SecurityEvent::new(guild_id, Category::ChannelChange, "channel.deleted", Severity::Low, format!("Channel #{} was deleted", channel.name))
                .channel(channel.id.get() as i64)
                .payload(json!({ "channel_id": channel.id.get(), "name": channel.name, "kind": format!("{:?}", channel.kind) })),
        )
        .await;
    }

    async fn interaction_create(&self, ctx: Context, interaction: Interaction) {
        let state = self.state.clone();
        let result: Result<(), String> = match &interaction {
            Interaction::Command(cmd) => commands::handle_command(&ctx, &state, cmd).await,
            Interaction::Component(comp) => {
                verification::handle_component(&ctx, &state, comp).await
            }
            Interaction::Modal(modal) => verification::handle_modal(&ctx, &state, modal).await,
            _ => Ok(()),
        };
        if let Err(e) = result {
            state.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, "interaction handling failed");
        }
    }
}

// ------------------------------------------------------------- impersonation --

/// Combines registered protected identities with trusted administrators whose
/// names are protected (resolved from member snapshots to avoid extra API calls).
async fn impersonation_identities(
    state: &BotState,
    bundle: &crate::state::GuildBundle,
    guild_id: i64,
) -> Vec<IdentityCandidate> {
    let mut trusted_pairs: Vec<(i64, String)> = Vec::new();
    if bundle.impersonation.protect_trusted_admins {
        for id in &bundle.trusted {
            if let Ok(Some(snap)) = state.store.get_member_snapshot(guild_id, *id).await {
                trusted_pairs.push((*id, snap.username));
            }
        }
    }
    let mut identities =
        impersonation::identities_for_policy(&bundle.impersonation, &trusted_pairs);
    // identities_for_policy already includes the policy's protected identities.
    identities.sort_by(|a, b| a.label.cmp(&b.label));
    identities
}

/// The engine's impersonation evaluation already uses the policy identities;
/// this helper exists so a detection can be kept only when it maps to a known
/// identity. It is a pass-through for now and keeps the call site explicit.
fn apply_identities(det: Detection, _identities: &[IdentityCandidate]) -> Option<Detection> {
    Some(det)
}

// -------------------------------------------------------------------- joins --

async fn handle_member_join(ctx: Context, state: Shared, member: Member) {
    let guild_id = member.guild_id.get() as i64;
    let user = &member.user;
    let user_id = user.id.get() as i64;
    if user_id == state.bot_user_id() {
        return;
    }
    let bundle = match load_bundle(&state, guild_id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(guild_id, error = %e, "could not load guild bundle for member join");
            return;
        }
    };
    let now = Utc::now();
    let created_ts = user.created_at();
    let age_days = verification::account_age_days(created_ts);
    let account_created = DateTime::from_timestamp(created_ts.unix_timestamp(), 0);
    let username = user.name.clone();
    let display = member.nick.clone().or_else(|| user.global_name.clone());
    let roles: Vec<i64> = member.roles.iter().map(|r| r.get() as i64).collect();

    // ---- bot accounts: anti-bot -------------------------------------------
    if user.bot {
        if bundle.antibot.enabled && !bundle.trusted.contains(&user_id) {
            let empty: Vec<String> = Vec::new();
            let input = BotInput {
                bot_user_id: user_id,
                bot_name: &username,
                permissions: &empty,
                added_by: None,
            };
            if let Some(det) = antibot::evaluate_bot_addition(&bundle.antibot, &input) {
                let severity = det.severity;
                let risk = det.risk_score;
                let role_ids = roles.clone();
                actions::process_detection(&ctx, &state, guild_id, &bundle, det, None).await;
                emit(
                    &state,
                    SecurityEvent::new(
                        guild_id,
                        Category::AntiBot,
                        "bot.added",
                        severity,
                        format!("Bot {username} was added without being on the allowlist"),
                    )
                    .user(user_id)
                    .payload(json!({ "bot_id": user_id, "bot_name": username })),
                )
                .await;
                automation::fire(
                    &ctx,
                    &state,
                    guild_id,
                    &bundle,
                    "unauthorized_bot_added",
                    AutoInput {
                        target_user: Some(user_id),
                        risk_score: risk,
                        severity,
                        user_roles: role_ids,
                        event: json!({ "kind": "bot_added", "bot_id": user_id, "bot_name": username, "risk_score": risk }),
                        ..Default::default()
                    },
                )
                .await;
            }
        }
        return;
    }

    if let Err(e) = state
        .store
        .upsert_member_snapshot(
            guild_id,
            user_id,
            &username,
            display.as_deref(),
            account_created,
            now,
            0,
            "low",
        )
        .await
    {
        tracing::warn!(guild_id, user_id, error = %e, "could not store member snapshot");
    }

    // ---- raid tracker -------------------------------------------------------
    let window = bundle.antiraid.window_seconds.clamp(5, 3600);
    let (raid_assessment, process_raid) = {
        let mut trackers = state.trackers.lock().unwrap();
        let t = trackers.entry(guild_id).or_default();
        t.raid.prune(now, window * 4);
        t.raid.record_join(JoinRecord {
            user_id,
            username: username.clone(),
            account_age_days: age_days,
            is_bot: user.bot,
            has_avatar: user.avatar.is_some(),
            joined_at: now,
        });
        t.last_join_at = Some(now);
        let a = raid::evaluate_raid(&bundle.antiraid, &t.raid, now);
        let cooldown_ok = t
            .last_raid_alert
            .is_none_or(|last| (now - last).num_seconds() > 20);
        let significant = matches!(a.level, RaidLevel::Raid | RaidLevel::Severe);
        let process = !a.detections.is_empty() && (significant || cooldown_ok);
        if process {
            t.last_raid_alert = Some(now);
        }
        (a, process)
    };

    // ---- explainable risk scoring ------------------------------------------
    let mut signals: Vec<RiskSignal> = Vec::new();
    if bundle.account.enabled {
        if bundle.account.min_account_age_days > 0
            && age_days < bundle.account.min_account_age_days as i64
        {
            signals.push(RiskSignal::NewAccount {
                age_days,
                threshold_days: bundle.account.min_account_age_days,
            });
        }
        if bundle.account.flag_missing_avatar && user.avatar.is_none() {
            signals.push(RiskSignal::NoAvatar);
        }
    }
    if bundle.antiraid.enabled
        && raid_assessment.joins_in_window >= bundle.antiraid.join_threshold.max(1) as usize
    {
        signals.push(RiskSignal::JoinBurst {
            joins: raid_assessment.joins_in_window,
            window_seconds: window,
        });
    }
    let assessment = risk::assess(&signals, &bundle.account.weights, &bundle.account);
    let risk_score = if bundle.account.enabled {
        assessment.score
    } else {
        0
    };
    if risk_score > 0 {
        let _ = state
            .store
            .update_member_risk(
                guild_id,
                user_id,
                risk_score as i32,
                assessment.band.as_str(),
            )
            .await;
    }

    emit(
        &state,
        SecurityEvent::new(
            guild_id,
            Category::AccountSecurity,
            "member.joined",
            if risk_score >= 50 { Severity::Medium } else { Severity::Info },
            format!("{username} joined (account {age_days} day(s) old, risk {risk_score}/100, {} joins in {window}s)", raid_assessment.joins_in_window),
        )
        .user(user_id)
        .payload(json!({
            "username": username,
            "account_age_days": age_days,
            "risk_score": risk_score,
            "risk_band": assessment.band.as_str(),
            "signals": assessment.signals,
            "joins_in_window": raid_assessment.joins_in_window,
            "raid_level": raid_assessment.level.as_str(),
        })),
    )
    .await;
    state.publish(guild_id, "member.joined", json!({ "user_id": user_id, "risk_score": risk_score, "joins_in_window": raid_assessment.joins_in_window })).await;

    // ---- anti-raid ----------------------------------------------------------
    let escalated = matches!(raid_assessment.level, RaidLevel::Raid | RaidLevel::Severe);
    let mut worst = Severity::Info;
    let mut raid_fired = false;
    if process_raid {
        let mut detections = raid_assessment.detections.clone();
        for det in &mut detections {
            for action in &raid_assessment.recommended {
                if !det.recommended.contains(action) {
                    det.recommended.push(action.clone());
                }
            }
            if det.severity > worst {
                worst = det.severity;
            }
        }
        for d in detections {
            actions::process_detection(&ctx, &state, guild_id, &bundle, d, None).await;
        }
        state.publish(guild_id, "raid.detected", json!({ "level": raid_assessment.level.as_str(), "joins": raid_assessment.joins_in_window, "score": raid_assessment.score })).await;
        raid_fired = escalated;
    }
    if escalated && !raid_fired {
        raid_fired = true;
    }
    if raid_fired {
        if worst == Severity::Info {
            worst = if raid_assessment.level == RaidLevel::Severe {
                Severity::Critical
            } else {
                Severity::High
            };
        }
        automation::fire(
            &ctx,
            &state,
            guild_id,
            &bundle,
            "raid_detected",
            AutoInput {
                target_user: None,
                account_age_days: Some(age_days),
                risk_score: raid_assessment.score,
                severity: worst,
                event: json!({
                    "kind": "raid",
                    "level": raid_assessment.level.as_str(),
                    "joins": raid_assessment.joins_in_window,
                    "young_accounts": raid_assessment.young_accounts,
                    "bot_joins": raid_assessment.bot_joins,
                    "churn": raid_assessment.churn,
                    "score": raid_assessment.score,
                }),
                ..Default::default()
            },
        )
        .await;
    }

    // ---- suspicious-account quarantine -------------------------------------
    let young = bundle.antiraid.min_account_age_days > 0
        && age_days < bundle.antiraid.min_account_age_days as i64;
    let should_quarantine = bundle.antiraid.quarantine_suspicious_accounts
        && ((bundle.antiraid.enabled && raid_assessment.quarantine_user_ids.contains(&user_id))
            || (escalated && young));
    let mut quarantined = false;
    if should_quarantine {
        match actions::quarantine_member(
            &ctx,
            &state,
            guild_id,
            &bundle,
            user_id,
            Some(&username),
            "Suspicious account during a join wave",
            None,
        )
        .await
        {
            Ok(case) => {
                quarantined = true;
                tracing::info!(
                    guild_id,
                    user_id,
                    case = case.case_number,
                    "suspicious account quarantined"
                );
            }
            Err(e) => {
                tracing::warn!(guild_id, user_id, error = %e, "could not quarantine suspicious account")
            }
        }
    }

    // ---- verification -------------------------------------------------------
    let force_captcha = quarantined
        || escalated
        || (bundle.antiraid.enabled
            && bundle.antiraid.verification_escalation
            && raid_assessment.level >= RaidLevel::Suspicious);
    if bundle.verification.enabled {
        if let Some(role) = bundle.verification.quarantine_role_id {
            if !quarantined {
                let _ = ctx
                    .http
                    .add_member_role(
                        gid(guild_id),
                        uid(user_id),
                        RoleId::new(role as u64),
                        Some("Guard: awaiting verification"),
                    )
                    .await;
            }
        }
        if let Err(e) = verification::start_verification(
            &ctx,
            &state,
            guild_id,
            user_id,
            if force_captcha { Some("captcha") } else { None },
        )
        .await
        {
            tracing::warn!(guild_id, user_id, error = %e, "verification could not be started");
            emit(
                &state,
                SecurityEvent::new(
                    guild_id,
                    Category::Verification,
                    "verification.start_failed",
                    Severity::Low,
                    format!("Could not start verification for {username}: {e}"),
                )
                .user(user_id),
            )
            .await;
        }
    }

    // ---- impersonation at join (nickname, if any) ---------------------------
    if bundle.impersonation.enabled && !bundle.exempt("impersonation", &roles, None) {
        let nick = member.nick.as_deref();
        if nick.is_some_and(|n| !n.trim().is_empty()) {
            let input = ImpersonationInput {
                user_id,
                username: &username,
                nickname: nick,
                author_roles: &roles,
            };
            if let Some(det) = impersonation::evaluate_impersonation(&bundle.impersonation, &input)
            {
                actions::process_detection(&ctx, &state, guild_id, &bundle, det, None).await;
            }
        }
    }

    // ---- automations ----------------------------------------------------------
    let auto = AutoInput {
        target_user: Some(user_id),
        account_age_days: Some(age_days),
        risk_score,
        severity: if escalated {
            Severity::High
        } else {
            Severity::Low
        },
        user_roles: roles,
        event: json!({
            "kind": "member_join",
            "account_age_days": age_days,
            "risk_score": risk_score,
            "joins_in_window": raid_assessment.joins_in_window,
            "raid_level": raid_assessment.level.as_str(),
            "quarantined": quarantined,
        }),
        ..Default::default()
    };
    automation::fire(&ctx, &state, guild_id, &bundle, "member_join", auto.clone()).await;
    if risk_score >= 50 || escalated {
        automation::fire(
            &ctx,
            &state,
            guild_id,
            &bundle,
            "suspicious_account_join",
            auto,
        )
        .await;
    }
}

// ------------------------------------------------------------------ messages --

async fn handle_message(ctx: Context, state: Shared, msg: Message) {
    if msg.author.bot || msg.webhook_id.is_some() || msg.author.system {
        return;
    }
    let Some(guild_id_s) = msg.guild_id else {
        return;
    };
    let guild_id = guild_id_s.get() as i64;
    let author = msg.author.id.get() as i64;
    if author == state.bot_user_id() {
        return;
    }
    if msg.content.is_empty() && msg.attachments.is_empty() {
        return;
    }
    let bundle = match load_bundle(&state, guild_id).await {
        Ok(b) => b,
        Err(_) => return,
    };
    let channel_id = msg.channel_id.get() as i64;
    let message_id = msg.id.get() as i64;
    let roles: Vec<i64> = msg
        .member
        .as_ref()
        .map(|m| m.roles.iter().map(|r| r.get() as i64).collect())
        .unwrap_or_default();
    let nickname = msg.member.as_ref().and_then(|m| m.nick.clone());
    let content = msg.content.clone();
    let username = msg.author.name.clone();
    let now = Utc::now();
    let msg_ctx = MsgCtx {
        message_id: Some(message_id),
        channel_id: Some(channel_id),
    };
    let attachments: Vec<AttachmentInfo> = msg
        .attachments
        .iter()
        .map(|a| AttachmentInfo {
            filename: a.filename.clone(),
            content_type: a.content_type.clone(),
            size: a.size as u64,
        })
        .collect();

    let mut detections: Vec<Detection> = Vec::new();
    let mut spam_hit = false;
    let mut automod_hit = false;
    let mut phishing_hit = false;
    let mut worst = Severity::Info;

    // 1. Anti-spam
    if bundle.antispam.enabled && !bundle.exempt("antispam", &roles, Some(channel_id)) {
        let mut trackers = state.trackers.lock().unwrap();
        let t = trackers.entry(guild_id).or_default();
        let input = SpamInput {
            user_id: author,
            channel_id,
            content: &content,
            author_roles: &roles,
            attachments: msg.attachments.len() as u32,
        };
        let result = spam::evaluate_spam(&bundle.antispam, &mut t.spam, &input, now);
        drop(trackers);
        if let Some(d) = result {
            spam_hit = true;
            worst = worst.max(d.severity);
            detections.push(d);
        }
    }

    // 2. AutoMod
    if !spam_hit && bundle.automod.enabled && !bundle.exempt("automod", &roles, Some(channel_id)) {
        let input = AutoModInput {
            user_id: author,
            channel_id,
            content: &content,
            username: &username,
            nickname: nickname.as_deref(),
            author_roles: &roles,
            attachments: &attachments,
        };
        for d in automod::evaluate_automod(&bundle.automod, &input) {
            automod_hit = true;
            worst = worst.max(d.severity);
            detections.push(d);
        }
    }

    // 3. Anti-phishing (lexical analysis + optional reputation providers; never visits URLs)
    let urls = url::extract_urls(&content);
    if !spam_hit
        && bundle.phishing.enabled
        && !bundle.exempt("phishing", &roles, Some(channel_id))
        && !urls.is_empty()
    {
        let provider_hits = if bundle.plan.limits().threat_intel_providers {
            state.intel.lookup(&bundle.phishing, &urls).await
        } else {
            Vec::new()
        };
        if let Some(d) =
            phishing::analyze_message(&content, &bundle.phishing, &bundle.intel, &provider_hits)
        {
            phishing_hit = true;
            worst = worst.max(d.severity);
            detections.push(d);
        }
    }

    // 4. Anti-impersonation on nickname (checked at most every 30 minutes per member)
    if !spam_hit
        && !phishing_hit
        && bundle.impersonation.enabled
        && !bundle.exempt("impersonation", &roles, None)
    {
        if let Some(nick) = nickname.as_deref().filter(|n| !n.trim().is_empty()) {
            let should_check = {
                let mut trackers = state.trackers.lock().unwrap();
                let t = trackers.entry(guild_id).or_default();
                let fresh = t
                    .impersonation_checked
                    .get(&author)
                    .is_none_or(|at| (now - *at).num_seconds() > 1800);
                if fresh {
                    t.impersonation_checked.insert(author, now);
                    if t.impersonation_checked.len() > 50_000 {
                        t.impersonation_checked
                            .retain(|_, at| (now - *at).num_seconds() < 86_400);
                    }
                }
                fresh
            };
            if should_check {
                let input = ImpersonationInput {
                    user_id: author,
                    username: &username,
                    nickname: Some(nick),
                    author_roles: &roles,
                };
                if let Some(d) =
                    impersonation::evaluate_impersonation(&bundle.impersonation, &input)
                {
                    detections.push(d);
                }
            }
        }
    }

    let fired = spam_hit || automod_hit || phishing_hit;
    let prev_offenses = if fired {
        state
            .store
            .offense_count(
                guild_id,
                author,
                bundle.moderation.escalation_window_days.max(1) as u32,
            )
            .await
            .unwrap_or(0)
    } else {
        0
    };

    for d in detections {
        if let Some(u) = d.user_id {
            let band = RiskBand::from_score(d.risk_score);
            let _ = state
                .store
                .update_member_risk(guild_id, u, d.risk_score as i32, band.as_str())
                .await;
        }
        let summary = d.clone();
        actions::process_detection(&ctx, &state, guild_id, &bundle, d, Some(msg_ctx)).await;
        let _ = summary.confidence;
    }

    let base_event = json!({
        "kind": if spam_hit { "spam" } else if automod_hit { "automod" } else { "phishing" },
        "channel_id": channel_id,
        "message_id": message_id,
        "has_link": !urls.is_empty(),
        "attachments": attachments.len(),
        "username": username,
    });
    if spam_hit || automod_hit {
        automation::fire(
            &ctx,
            &state,
            guild_id,
            &bundle,
            "spam_detected",
            AutoInput {
                target_user: Some(author),
                channel_id: Some(channel_id),
                message_id: Some(message_id),
                risk_score: 0,
                severity: worst,
                previous_offenses: prev_offenses,
                user_roles: roles.clone(),
                event: base_event.clone(),
                ..Default::default()
            },
        )
        .await;
    }
    if phishing_hit {
        automation::fire(
            &ctx,
            &state,
            guild_id,
            &bundle,
            "malicious_link_detected",
            AutoInput {
                target_user: Some(author),
                channel_id: Some(channel_id),
                message_id: Some(message_id),
                risk_score: 55,
                severity: worst,
                previous_offenses: prev_offenses,
                user_roles: roles,
                event: base_event,
                ..Default::default()
            },
        )
        .await;
    }
}

// --------------------------------------------------------------------- audit --

fn permission_names(perms: &serenity::all::Permissions) -> Vec<String> {
    let candidates: [(&str, bool); 9] = [
        ("ADMINISTRATOR", perms.administrator()),
        ("MANAGE_GUILD", perms.manage_guild()),
        ("MANAGE_ROLES", perms.manage_roles()),
        ("MANAGE_CHANNELS", perms.manage_channels()),
        ("MANAGE_WEBHOOKS", perms.manage_webhooks()),
        ("BAN_MEMBERS", perms.ban_members()),
        ("KICK_MEMBERS", perms.kick_members()),
        ("MANAGE_THREADS", perms.manage_threads()),
        ("MENTION_EVERYONE", perms.mention_everyone()),
    ];
    candidates
        .iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| name.to_string())
        .collect()
}

async fn handle_audit(ctx: Context, state: Shared, entry: AuditLogEntry, guild_id: GuildId) {
    let guild_id_i = guild_id.get() as i64;
    let actor = entry.user_id.get() as i64;
    let bot = state.bot_user_id();
    if actor == bot {
        return;
    }
    let bundle = match load_bundle(&state, guild_id_i).await {
        Ok(b) => b,
        Err(_) => return,
    };
    if !bundle.antinuke.enabled {
        return;
    }
    let target_id: Option<i64> = entry.target_id.map(|t| t.get() as i64);
    let target_ref = target_id.map(|t| format!("<@{t}>"));
    let target_label = target_ref
        .clone()
        .or_else(|| target_id.map(|t| t.to_string()));

    let mapped: (NukeActionKind, bool, &'static str) = match entry.action {
        Action::Channel(ChannelAction::Delete) => (
            NukeActionKind::ChannelDelete,
            target_id.is_some_and(|t| {
                bundle.is_protected("channel", t) || bundle.is_protected("category", t)
            }),
            "channel deleted",
        ),
        Action::Channel(ChannelAction::Create) => {
            (NukeActionKind::ChannelCreate, false, "channel created")
        }
        Action::Role(RoleAction::Delete) => (
            NukeActionKind::RoleDelete,
            target_id.is_some_and(|t| bundle.is_protected("role", t)),
            "role deleted",
        ),
        Action::Role(RoleAction::Create) => (NukeActionKind::RoleCreate, false, "role created"),
        Action::Role(RoleAction::Update) => {
            if target_id.is_some_and(|t| bundle.is_protected("role", t)) {
                (
                    NukeActionKind::PermissionChange,
                    true,
                    "protected role modified",
                )
            } else {
                return;
            }
        }
        Action::Member(MemberAction::Kick) => (NukeActionKind::MemberKick, false, "member kicked"),
        Action::Member(MemberAction::BanAdd) => (NukeActionKind::MemberBan, false, "member banned"),
        Action::Member(MemberAction::BotAdd) => (NukeActionKind::BotAdd, false, "bot added"),
        Action::Webhook(WebhookAction::Create)
        | Action::Webhook(WebhookAction::Update)
        | Action::Webhook(WebhookAction::Delete) => (
            NukeActionKind::WebhookChange,
            target_id.is_some_and(|t| bundle.is_protected("webhook", t)),
            "webhook changed",
        ),
        Action::ChannelOverwrite(ChannelOverwriteAction::Create)
        | Action::ChannelOverwrite(ChannelOverwriteAction::Update)
        | Action::ChannelOverwrite(ChannelOverwriteAction::Delete) => (
            NukeActionKind::PermissionChange,
            target_id.is_some_and(|t| bundle.is_protected("channel", t)),
            "channel permission overwrite changed",
        ),
        Action::Integration(IntegrationAction::Create)
        | Action::Integration(IntegrationAction::Update)
        | Action::Integration(IntegrationAction::Delete) => (
            NukeActionKind::IntegrationChange,
            false,
            "integration changed",
        ),
        _ => return,
    };
    let (kind, protected, label) = mapped;
    let now = Utc::now();

    // Unauthorized bot additions go through the anti-bot policy as well.
    if kind == NukeActionKind::BotAdd && bundle.antibot.enabled {
        if let Some(target) = target_id {
            if let Ok(member) = ctx
                .http
                .get_member(guild_id, UserId::new(target as u64))
                .await
            {
                let mut perms = serenity::all::Permissions::empty();
                if let Ok(partial) = ctx.http.get_guild(guild_id).await {
                    for rid in &member.roles {
                        if let Some(role) = partial.roles.get(rid) {
                            perms |= role.permissions;
                        }
                    }
                }
                let names = permission_names(&perms);
                let input = BotInput {
                    bot_user_id: target,
                    bot_name: &member.user.name,
                    permissions: &names,
                    added_by: Some(actor),
                };
                if let Some(det) = antibot::evaluate_bot_addition(&bundle.antibot, &input) {
                    let severity = det.severity;
                    let risk = det.risk_score;
                    actions::process_detection(&ctx, &state, guild_id_i, &bundle, det, None).await;
                    emit(
                        &state,
                        SecurityEvent::new(guild_id_i, Category::AntiBot, "bot.added", severity, format!("Bot {} was added by <@{actor}> without approval", member.user.name))
                            .user(target)
                            .actor(actor)
                            .payload(json!({ "bot_id": target, "bot_name": member.user.name, "permissions": names, "added_by": actor })),
                    )
                    .await;
                    automation::fire(
                        &ctx,
                        &state,
                        guild_id_i,
                        &bundle,
                        "unauthorized_bot_added",
                        AutoInput {
                            target_user: Some(target),
                            risk_score: risk,
                            severity,
                            event: json!({ "kind": "bot_added", "bot_id": target, "bot_name": member.user.name, "added_by": actor, "permissions": names }),
                            ..Default::default()
                        },
                    )
                    .await;
                }
            }
        }
    }

    let is_owner = state.owner_of(guild_id_i) == Some(actor);
    let trust = ActorTrust {
        is_owner,
        is_trusted_admin: bundle.trusted.contains(&actor),
        is_bot: false,
        is_self: actor == bot,
    };
    let action = NukeAction {
        actor_id: actor,
        kind,
        target_id,
        target_label,
        protected,
        at: now,
    };
    let retention = bundle.antinuke.window_seconds.clamp(5, 3600).max(60) * 2;
    let detection = {
        let mut trackers = state.trackers.lock().unwrap();
        let t = trackers.entry(guild_id_i).or_default();
        t.nuke.record(action.clone(), retention);
        t.nuke.prune(now, retention);
        nuke::evaluate_nuke(&bundle.antinuke, &t.nuke, &action, &trust)
    };

    let kind_slug = match kind {
        NukeActionKind::ChannelDelete => "channel_delete",
        NukeActionKind::ChannelCreate => "channel_create",
        NukeActionKind::RoleDelete => "role_delete",
        NukeActionKind::RoleCreate => "role_create",
        NukeActionKind::MemberBan => "ban",
        NukeActionKind::MemberKick => "kick",
        NukeActionKind::WebhookChange => "webhook_change",
        NukeActionKind::PermissionChange => "permission_change",
        NukeActionKind::BotAdd => "bot_add",
        NukeActionKind::IntegrationChange => "integration_change",
        NukeActionKind::ProtectedResource => "protected_resource",
    };

    if let Some(det) = detection {
        let risk = det.risk_score;
        let severity = det.severity;
        let title = det.title.clone();
        actions::process_detection(&ctx, &state, guild_id_i, &bundle, det, None).await;
        if kind == NukeActionKind::PermissionChange {
            automation::fire(
                &ctx,
                &state,
                guild_id_i,
                &bundle,
                "permission_change",
                AutoInput {
                    target_user: Some(actor),
                    risk_score: risk,
                    severity,
                    event: json!({ "kind": "permission_change", "actor_id": actor, "target_id": target_id, "protected": protected, "title": title }),
                    ..Default::default()
                },
            )
            .await;
        }
        // Publish the admin action frame for the live dashboard.
        state
            .publish(
                guild_id_i,
                "admin.action",
                json!({ "kind": kind_slug, "actor_id": actor, "target_id": target_id }),
            )
            .await;
    } else {
        // Not a nuke signal: still record the administrative action in the structured log.
        emit(
            &state,
            SecurityEvent::new(guild_id_i, Category::AdminAction, format!("audit.{kind_slug}"), Severity::Info, format!("Administrative action: {label} by <@{actor}>"))
                .actor(actor)
                .user(target_id.unwrap_or(actor))
                .payload(json!({ "kind": kind_slug, "target_id": target_id, "protected": protected, "trusted": trust.is_trusted_admin, "owner": is_owner, "reason": entry.reason })),
        )
        .await;
        if kind == NukeActionKind::PermissionChange {
            automation::fire(
                &ctx,
                &state,
                guild_id_i,
                &bundle,
                "permission_change",
                AutoInput {
                    target_user: Some(actor),
                    severity: Severity::Low,
                    event: json!({ "kind": "permission_change", "actor_id": actor, "target_id": target_id, "protected": protected }),
                    ..Default::default()
                },
            )
            .await;
        }
    }
}
