//! Member verification: button, image CAPTCHA and progressive methods, custom
//! prompts, DM/channel delivery, expiry and escalation.

use std::sync::Arc;

use chrono::{Duration, Utc};
use guard_core::policy::VerificationPolicy;
use guard_core::{Category, SecurityEvent, Severity};
use guard_engine::captcha;
use serde_json::json;
use serenity::all::{
    ActionRowComponent, ButtonStyle, ComponentInteraction, Context, CreateActionRow,
    CreateAttachment, CreateButton, CreateEmbed, CreateInputText, CreateInteractionResponse,
    CreateInteractionResponseMessage, CreateMessage, CreateModal, GuildId, InputTextStyle,
    ModalInteraction, RoleId, Timestamp, UserId,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::automation::{self, AutoInput};
use crate::state::{emit, load_bundle, BotState, GuildBundle, PendingChallenge, Shared};

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn account_age_days(created: Timestamp) -> i64 {
    (Utc::now().timestamp() - created.unix_timestamp()) / 86_400
}

fn parse_ids(custom_id: &str) -> Option<(&str, i64, Option<i64>)> {
    let mut parts = custom_id.split(':');
    if parts.next()? != "guard" || parts.next()? != "verify" {
        return None;
    }
    let kind = match parts.next()? {
        "button" => "button",
        "captcha" => "captcha",
        "captcha_modal" => "captcha_modal",
        "panel" => "panel",
        _ => return None,
    };
    let guild_id: i64 = parts.next()?.parse().ok()?;
    let user_id: Option<i64> = parts.next().and_then(|p| p.parse().ok());
    Some((kind, guild_id, user_id))
}

fn prompt_button(
    policy: &VerificationPolicy,
    guild_id: i64,
    user_id: i64,
    method: &str,
) -> CreateActionRow {
    let (custom_id, style, label) = if method == "captcha" {
        (
            format!("guard:verify:captcha:{guild_id}:{user_id}"),
            ButtonStyle::Primary,
            "Enter code".to_string(),
        )
    } else {
        (
            format!("guard:verify:button:{guild_id}:{user_id}"),
            ButtonStyle::Success,
            if policy.button_label.trim().is_empty() {
                "Verify".to_string()
            } else {
                policy.button_label.clone()
            },
        )
    };
    CreateActionRow::Buttons(vec![CreateButton::new(custom_id)
        .style(style)
        .label(label.chars().take(80).collect::<String>())])
}

fn prompt_parts(
    policy: &VerificationPolicy,
    guild_id: i64,
    user_id: i64,
    method: &str,
    png: Option<Vec<u8>>,
) -> (CreateEmbed, Vec<CreateActionRow>, Option<CreateAttachment>) {
    let title = if policy.title.trim().is_empty() {
        "Verification"
    } else {
        policy.title.as_str()
    };
    let body = if policy.body.trim().is_empty() {
        "Complete verification to access the server."
    } else {
        policy.body.as_str()
    };
    let mut embed = CreateEmbed::new()
        .title(title.chars().take(250).collect::<String>())
        .description(body.chars().take(2000).collect::<String>())
        .color(0x22c55e);
    let mut attachment = None;
    if method == "captcha" {
        embed = embed
            .field(
                "How to verify",
                format!(
                    "Type the {} characters shown in the image below into the code prompt.",
                    policy.challenge_length.clamp(4, 8)
                ),
                false,
            )
            .image("attachment://captcha.png")
            .footer(serenity::builder::CreateEmbedFooter::new(
                "Guard · Quadton · verification",
            ));
        if let Some(bytes) = png {
            attachment = Some(CreateAttachment::bytes(bytes, "captcha.png"));
        }
    } else {
        embed = embed
            .field(
                "How to verify",
                "Press the button below. It takes a second and unlocks the server for you.",
                false,
            )
            .footer(serenity::builder::CreateEmbedFooter::new(
                "Guard · Quadton · verification",
            ));
    }
    (
        embed,
        vec![prompt_button(policy, guild_id, user_id, method)],
        attachment,
    )
}

struct Challenge {
    record_id: Uuid,
    png: Option<Vec<u8>>,
}

/// Creates a verification record + challenge secret for a member.
async fn create_challenge(
    state: &BotState,
    policy: &VerificationPolicy,
    guild_id: i64,
    user_id: i64,
    username: Option<&str>,
    method: &str,
) -> Result<Challenge, String> {
    let seconds = policy.timeout_seconds.clamp(30, 86_400) as i64;
    let expires_at = Utc::now() + Duration::seconds(seconds);
    let (code_hash, png) = if method == "captcha" {
        let img = captcha::generate(policy.challenge_length.clamp(4, 8) as usize)
            .map_err(|e| format!("Could not create a CAPTCHA image: {e}"))?;
        (Some(sha256_hex(&img.code)), Some(img.png))
    } else {
        (None, None)
    };
    let record = state
        .store
        .create_verification(
            guild_id,
            user_id,
            username,
            method,
            code_hash.as_deref(),
            expires_at,
        )
        .await
        .map_err(|e| e.to_string())?;
    state.challenges.lock().unwrap().insert(
        (guild_id, user_id),
        PendingChallenge {
            record_id: record.id,
            method: method.to_string(),
            expires_at,
            guild_id,
            user_id,
        },
    );
    Ok(Challenge {
        record_id: record.id,
        png,
    })
}

async fn deliver_prompt(
    ctx: &Context,
    policy: &VerificationPolicy,
    guild_id: i64,
    user_id: i64,
    username: Option<&str>,
    method: &str,
    png: Option<Vec<u8>>,
) -> Result<&'static str, String> {
    let (embed, rows, attachment) = prompt_parts(policy, guild_id, user_id, method, png);
    let mut target_channel = None;
    if policy.send_in_dm {
        match UserId::new(user_id as u64)
            .create_dm_channel(&ctx.http)
            .await
        {
            Ok(dm) => target_channel = Some(dm.id),
            Err(e) => {
                tracing::warn!(guild_id, user_id, error = %e, "verification DM could not be opened")
            }
        }
    }
    let used_dm = target_channel.is_some();
    if target_channel.is_none() {
        target_channel = policy
            .prompt_channel_id
            .map(|c| serenity::model::id::ChannelId::new(c as u64));
    }
    let Some(channel) = target_channel else {
        return Err("Guard could not send a direct message to this member and no verification prompt channel is configured.".into());
    };
    let mut msg = CreateMessage::new()
        .embed(embed)
        .components(rows)
        .allowed_mentions(
            serenity::all::CreateAllowedMentions::new()
                .empty_users()
                .empty_roles(),
        );
    if let Some(file) = attachment {
        msg = msg.add_file(file);
    }
    if !used_dm {
        msg = msg.content(format!("<@{}> please complete verification.", user_id));
    }
    channel
        .send_message(&ctx.http, msg)
        .await
        .map_err(|e| format!("Could not send the verification prompt: {e}"))?;
    if let Some(uname) = username {
        tracing::debug!(
            guild_id,
            user_id,
            username = uname,
            method,
            used_dm,
            "verification prompt sent"
        );
    }
    Ok(if used_dm { "dm" } else { "channel" })
}

/// Starts verification for a member: creates the challenge and sends the prompt.
pub async fn start_verification(
    ctx: &Context,
    state: &Shared,
    guild_id: i64,
    user_id: i64,
    force_method: Option<&str>,
) -> Result<(), String> {
    if user_id == state.bot_user_id() {
        return Err("Guard does not verify itself.".into());
    }
    let bundle = load_bundle(state, guild_id).await?;
    let policy = bundle.verification.clone();
    if !policy.enabled {
        return Err("Verification is not enabled in this server.".into());
    }
    let member = ctx
        .http
        .get_member(GuildId::new(guild_id as u64), UserId::new(user_id as u64))
        .await
        .map_err(|_| "The member is not currently in this server.".to_string())?;
    let age = account_age_days(member.user.created_at());
    if policy.min_account_age_days > 0 && age < policy.min_account_age_days as i64 {
        emit(
            state,
            SecurityEvent::new(
                guild_id,
                Category::Verification,
                "verification.rejected_age",
                Severity::Medium,
                format!("Account is {age} day(s) old, below the {} day minimum; verification was refused.", policy.min_account_age_days),
            )
            .user(user_id)
            .payload(json!({ "account_age_days": age, "min_account_age_days": policy.min_account_age_days })),
        )
        .await;
        if policy.kick_on_timeout && Some(user_id) != state.owner_of(guild_id) {
            let _ = ctx
                .http
                .kick_member(
                    GuildId::new(guild_id as u64),
                    UserId::new(user_id as u64),
                    Some("Account does not meet the minimum account age"),
                )
                .await;
        }
        return Err(format!(
            "Your account is younger than the {} day minimum for this server.",
            policy.min_account_age_days
        ));
    }
    let method = force_method
        .map(|m| m.to_string())
        .or_else(|| policy.method_for_age(age).map(|m| m.as_str().to_string()))
        .ok_or("No verification method applies to this account.")?;
    let method = if method == "progressive" {
        "button".to_string()
    } else {
        method
    };
    // Reuse an existing live prompt instead of spamming duplicates.
    if let Ok(Some(existing)) = state
        .store
        .latest_pending_verification(guild_id, user_id)
        .await
    {
        if existing.expires_at.is_some_and(|e| e > Utc::now()) {
            let delivery = deliver_prompt(
                ctx,
                &policy,
                guild_id,
                user_id,
                Some(&member.user.name),
                &existing.method,
                None,
            )
            .await;
            return delivery.map(|_| ());
        }
    }
    let challenge = create_challenge(
        state,
        &policy,
        guild_id,
        user_id,
        Some(&member.user.name),
        &method,
    )
    .await?;
    let delivery = deliver_prompt(
        ctx,
        &policy,
        guild_id,
        user_id,
        Some(&member.user.name),
        &method,
        challenge.png,
    )
    .await;
    if let Err(e) = delivery {
        let _ = state
            .store
            .set_verification_status(guild_id, challenge.record_id, "failed", 0)
            .await;
        state
            .challenges
            .lock()
            .unwrap()
            .remove(&(guild_id, user_id));
        return Err(e);
    }
    emit(
        state,
        SecurityEvent::new(
            guild_id,
            Category::Verification,
            "verification.started",
            Severity::Info,
            format!("Verification started for <@{user_id}> using {method}"),
        )
        .user(user_id)
        .payload(json!({ "method": method, "record_id": challenge.record_id })),
    )
    .await;
    state
        .publish(
            guild_id,
            "verification.updated",
            json!({ "user_id": user_id, "status": "pending" }),
        )
        .await;
    Ok(())
}

async fn complete_verification(
    ctx: &Context,
    state: &Shared,
    guild_id: i64,
    user_id: i64,
    record_id: Uuid,
    attempts: i32,
) -> Result<String, String> {
    let bundle = load_bundle(state, guild_id).await?;
    let policy = bundle.verification.clone();
    let mut notes: Vec<String> = Vec::new();
    if let Some(role) = policy.verified_role_id {
        match ctx
            .http
            .add_member_role(
                GuildId::new(guild_id as u64),
                UserId::new(user_id as u64),
                RoleId::new(role as u64),
                Some("Guard verification"),
            )
            .await
        {
            Ok(_) => notes.push("verified role assigned".into()),
            Err(e) => notes.push(format!("verified role could not be assigned ({e})")),
        }
    }
    if let Some(role) = policy.quarantine_role_id {
        let _ = ctx
            .http
            .remove_member_role(
                GuildId::new(guild_id as u64),
                UserId::new(user_id as u64),
                RoleId::new(role as u64),
                Some("Guard verification passed"),
            )
            .await;
    }
    state
        .store
        .set_verification_status(guild_id, record_id, "verified", attempts.max(1))
        .await
        .map_err(|e| e.to_string())?;
    state
        .challenges
        .lock()
        .unwrap()
        .remove(&(guild_id, user_id));
    emit(
        state,
        SecurityEvent::new(
            guild_id,
            Category::Verification,
            "verification.passed",
            Severity::Info,
            format!("<@{user_id}> completed verification. {}", notes.join("; ")),
        )
        .user(user_id)
        .payload(json!({ "record_id": record_id, "notes": notes })),
    )
    .await;
    state
        .publish(
            guild_id,
            "verification.updated",
            json!({ "user_id": user_id, "status": "verified" }),
        )
        .await;
    Ok(policy.success_message.clone())
}

async fn final_failure(
    ctx: &Context,
    state: &Shared,
    guild_id: i64,
    user_id: i64,
    record_id: Uuid,
    attempts: i32,
    reason: &str,
) -> String {
    let _ = state
        .store
        .set_verification_status(guild_id, record_id, "failed", attempts)
        .await;
    state
        .challenges
        .lock()
        .unwrap()
        .remove(&(guild_id, user_id));
    let bundle = load_bundle(state, guild_id).await.ok();
    let failure_message = bundle
        .as_ref()
        .map(|b| b.verification.failure_message.clone())
        .unwrap_or_else(|| "Verification failed.".into());
    emit(
        state,
        SecurityEvent::new(guild_id, Category::Verification, "verification.failed", Severity::Medium, format!("Verification failed for <@{user_id}> after {attempts} attempt(s): {reason}"))
            .user(user_id)
            .payload(json!({ "record_id": record_id, "attempts": attempts, "reason": reason, "kind": "failed" })),
    )
    .await;
    state
        .publish(
            guild_id,
            "verification.updated",
            json!({ "user_id": user_id, "status": "failed" }),
        )
        .await;
    if let Some(bundle) = bundle {
        automation::fire(
            ctx,
            state,
            guild_id,
            &bundle,
            "verification_failed",
            AutoInput {
                target_user: Some(user_id),
                severity: Severity::Medium,
                event: json!({ "kind": "failed", "reason": reason, "attempts": attempts }),
                ..Default::default()
            },
        )
        .await;
    }
    failure_message
}

/// Handles verification button and CAPTCHA-button component interactions.
pub async fn handle_component(
    ctx: &Context,
    state: &Shared,
    comp: &ComponentInteraction,
) -> Result<(), String> {
    let Some((kind, guild_id, target)) = parse_ids(&comp.data.custom_id) else {
        return Ok(());
    };
    let clicker = comp.user.id.get() as i64;
    let ephemeral = |content: String| {
        let ctx = ctx.clone();
        let comp = comp.clone();
        async move {
            let _ = comp
                .create_response(
                    &ctx.http,
                    CreateInteractionResponse::Message(
                        CreateInteractionResponseMessage::new()
                            .content(content.chars().take(1900).collect::<String>())
                            .ephemeral(true),
                    ),
                )
                .await;
        }
    };

    if kind == "panel" {
        match start_verification(ctx, state, guild_id, clicker, None).await {
            Ok(()) => {
                ephemeral(
                    "I sent you a verification prompt. Complete it to unlock the server.".into(),
                )
                .await
            }
            Err(e) => ephemeral(format!("Verification could not be started: {e}")).await,
        }
        return Ok(());
    }

    let Some(user_id) = target else { return Ok(()) };
    if user_id != clicker {
        ephemeral("This verification prompt belongs to another member. Run the verification again to get your own.".into()).await;
        return Ok(());
    }
    let pending = match state
        .store
        .latest_pending_verification(guild_id, user_id)
        .await
    {
        Ok(Some(p)) if p.expires_at.is_none_or(|e| e > Utc::now()) => p,
        _ => {
            let _ = comp
                .create_response(&ctx.http, CreateInteractionResponse::UpdateMessage(CreateInteractionResponseMessage::new().content("This verification prompt is no longer active. Use the verification panel to start again.")))
                .await;
            return Ok(());
        }
    };

    if kind == "button" {
        match complete_verification(ctx, state, guild_id, user_id, pending.id, pending.attempts)
            .await
        {
            Ok(message) => {
                let _ = comp
                    .create_response(
                        &ctx.http,
                        CreateInteractionResponse::UpdateMessage(
                            CreateInteractionResponseMessage::new()
                                .content(format!("✅ {message}")),
                        ),
                    )
                    .await;
            }
            Err(e) => ephemeral(format!("Verification could not be completed: {e}")).await,
        }
        return Ok(());
    }

    // captcha button -> open the code modal
    let modal = CreateModal::new(
        format!("guard:verify:captcha_modal:{guild_id}:{user_id}"),
        "Verification code",
    )
    .components(vec![CreateActionRow::InputText(
        CreateInputText::new(
            InputTextStyle::Short,
            "Enter the code from the image",
            "code",
        )
        .min_length(4)
        .max_length(8)
        .required(true),
    )]);
    if let Err(e) = comp
        .create_response(&ctx.http, CreateInteractionResponse::Modal(modal))
        .await
    {
        // The modal can expire if the prompt is stale; expire the record so a new prompt can be issued.
        tracing::warn!(guild_id, user_id, error = %e, "could not open verification modal");
        let _ = state
            .store
            .set_verification_status(guild_id, pending.id, "expired", pending.attempts)
            .await;
        ephemeral("This verification prompt has expired. Please start verification again.".into())
            .await;
    }
    Ok(())
}

/// Handles the CAPTCHA code modal submission.
pub async fn handle_modal(
    ctx: &Context,
    state: &Shared,
    modal: &ModalInteraction,
) -> Result<(), String> {
    let Some((kind, guild_id, target)) = parse_ids(&modal.data.custom_id) else {
        return Ok(());
    };
    if kind != "captcha_modal" {
        return Ok(());
    }
    let Some(user_id) = target else { return Ok(()) };
    let clicker = modal.user.id.get() as i64;
    let reply = |content: String| {
        let ctx = ctx.clone();
        let modal = modal.clone();
        async move {
            let _ = modal
                .create_response(
                    &ctx.http,
                    CreateInteractionResponse::Message(
                        CreateInteractionResponseMessage::new()
                            .content(content.chars().take(1900).collect::<String>())
                            .ephemeral(true),
                    ),
                )
                .await;
        }
    };
    if clicker != user_id {
        reply("This verification prompt belongs to another member.".into()).await;
        return Ok(());
    }
    let pending = match state
        .store
        .latest_pending_verification(guild_id, user_id)
        .await
    {
        Ok(Some(p)) if p.expires_at.is_none_or(|e| e > Utc::now()) => p,
        _ => {
            reply("This verification prompt has expired or was already completed. Start verification again if you still need access.".into()).await;
            return Ok(());
        }
    };
    let bundle = load_bundle(state, guild_id).await?;
    let policy = bundle.verification.clone();
    let mut code = String::new();
    'rows: for row in &modal.data.components {
        for component in &row.components {
            if let ActionRowComponent::InputText(input) = component {
                code = input.value.as_deref().unwrap_or("").trim().to_string();
                break 'rows;
            }
        }
    }
    let expected = pending.challenge_hash.clone().unwrap_or_default();
    let answer_hash = sha256_hex(&code.to_ascii_uppercase());
    if !expected.is_empty() && answer_hash == expected {
        match complete_verification(
            ctx,
            state,
            guild_id,
            user_id,
            pending.id,
            pending.attempts + 1,
        )
        .await
        {
            Ok(message) => reply(format!("✅ {message}")).await,
            Err(e) => reply(format!("Verification could not be completed: {e}")).await,
        }
        return Ok(());
    }

    // Wrong code: count the attempt and either issue a fresh challenge or fail.
    let attempts = pending.attempts + 1;
    let max_attempts = policy.max_attempts.max(1) as i32;
    if attempts >= max_attempts {
        let message = final_failure(
            ctx,
            state,
            guild_id,
            user_id,
            pending.id,
            attempts,
            "wrong CAPTCHA code",
        )
        .await;
        reply(format!("❌ {message}")).await;
        return Ok(());
    }
    let username = pending.username.clone();
    // create_challenge expires the previous pending record and stores a new hash.
    let challenge = match create_challenge(
        state,
        &policy,
        guild_id,
        user_id,
        username.as_deref(),
        "captcha",
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            reply(format!("A new challenge could not be created: {e}")).await;
            return Ok(());
        }
    };
    let (embed, rows, attachment) =
        prompt_parts(&policy, guild_id, user_id, "captcha", challenge.png);
    let left = max_attempts - attempts;
    let mut response = CreateInteractionResponseMessage::new()
        .content(format!(
            "❌ That code was not correct. {left} attempt(s) left. Here is a new code:"
        ))
        .embed(embed)
        .components(rows)
        .ephemeral(true);
    if let Some(file) = attachment {
        response = response.add_file(file);
    }
    let _ = modal
        .create_response(&ctx.http, CreateInteractionResponse::Message(response))
        .await;
    Ok(())
}

/// Worker: expires overdue pending verifications and applies the timeout policy.
pub async fn expire_due(ctx: &Context, state: &Shared, guild_id: i64, bundle: &Arc<GuildBundle>) {
    let due = match state.store.due_timeout_verifications(guild_id).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(guild_id, error = %e, "could not load due verifications");
            return;
        }
    };
    let policy = &bundle.verification;
    for row in due {
        state
            .challenges
            .lock()
            .unwrap()
            .remove(&(guild_id, row.user_id));
        if let Err(e) = state
            .store
            .set_verification_status(guild_id, row.id, "expired", row.attempts)
            .await
        {
            tracing::warn!(guild_id, error = %e, "could not expire verification");
            continue;
        }
        let mut notes: Vec<String> = Vec::new();
        if let Some(role) = policy.quarantine_role_id {
            if ctx
                .http
                .remove_member_role(
                    GuildId::new(guild_id as u64),
                    UserId::new(row.user_id as u64),
                    RoleId::new(role as u64),
                    Some("Guard: verification timed out"),
                )
                .await
                .is_ok()
            {
                notes.push("quarantine role removed".to_string());
            }
        }
        if policy.kick_on_timeout
            && Some(row.user_id) != state.owner_of(guild_id)
            && row.user_id != state.bot_user_id()
        {
            match ctx
                .http
                .kick_member(
                    GuildId::new(guild_id as u64),
                    UserId::new(row.user_id as u64),
                    Some("Verification was not completed in time"),
                )
                .await
            {
                Ok(_) => notes.push("member kicked by timeout policy".to_string()),
                Err(e) => notes.push(format!("kick failed: {e}")),
            }
        }
        emit(
            state,
            SecurityEvent::new(guild_id, Category::Verification, "verification.expired", Severity::Medium, format!("Verification for <@{}> timed out after {} attempt(s). {}", row.user_id, row.attempts, notes.join("; ")))
                .user(row.user_id)
                .payload(json!({ "record_id": row.id, "attempts": row.attempts, "kind": "timeout", "notes": notes })),
        )
        .await;
        state
            .publish(
                guild_id,
                "verification.updated",
                json!({ "user_id": row.user_id, "status": "expired" }),
            )
            .await;
        automation::fire(
            ctx,
            state,
            guild_id,
            bundle,
            "verification_failed",
            AutoInput {
                target_user: Some(row.user_id),
                severity: Severity::Medium,
                event: json!({ "kind": "timeout", "attempts": row.attempts }),
                ..Default::default()
            },
        )
        .await;
    }
}
