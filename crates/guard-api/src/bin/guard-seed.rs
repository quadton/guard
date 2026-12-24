//! Local development seed for Guard.
//!
//! Creates a real operator user, two demo servers and realistic stored records
//! (policies, incidents, detections, cases, appeals, verification history,
//! automations and executions) so the dashboard can be reviewed locally with
//! `GUARD_DEV_LOGIN=true`. Every value is stored in PostgreSQL; nothing is
//! mocked in the API. Never run this against production data.

use chrono::{DateTime, Duration, Utc};
use guard_core::policy::*;
use guard_core::{Category, Detection, Evidence, ResponseAction, SecurityEvent, Severity};
use guard_db::auth::DiscordGuildInfo;
use guard_db::automations::{NewAutomation, NewExecution};
use guard_db::Store;
use guard_engine::automation::templates;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

const OPERATOR: i64 = 900_000_000_000_000_001;
const GUILD_A: i64 = 900_000_000_000_000_101;
const GUILD_B: i64 = 900_000_000_000_000_102;

fn operator() -> i64 {
    OPERATOR
}

#[tokio::main]
async fn main() {
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let store = match Store::connect(&database_url, 5).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Could not connect to PostgreSQL: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = store.migrate().await {
        eprintln!("Migration failed: {e}");
        std::process::exit(1);
    }
    match seed(&store).await {
        Ok(()) => {
            println!("Seeded Guard development data:");
            println!("  operator user : {OPERATOR} (Guard Demo Operator)");
            println!("  guild         : {GUILD_A} (Guard Demo Guild, Pro plan)");
            println!("  guild         : {GUILD_B} (Quadton Community, Free plan)");
            println!("Start the API with GUARD_DEV_LOGIN=true, then use 'Continue as local operator' on /login.");
        }
        Err(e) => {
            eprintln!("Seed failed: {e}");
            std::process::exit(1);
        }
    }
}

async fn reset(store: &Store) -> Result<(), sqlx::Error> {
    for gid in [GUILD_A, GUILD_B] {
        sqlx::query("DELETE FROM guilds WHERE id = $1")
            .bind(gid)
            .execute(&store.pool)
            .await?;
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(OPERATOR)
        .execute(&store.pool)
        .await?;
    sqlx::query("DELETE FROM threat_intel WHERE source = 'seed'")
        .execute(&store.pool)
        .await?;
    Ok(())
}

async fn seed(store: &Store) -> Result<(), Box<dyn std::error::Error>> {
    reset(store).await?;
    let now = Utc::now();
    let t = |days: i64, hours: i64, mins: i64| -> DateTime<Utc> {
        now - Duration::days(days) - Duration::hours(hours) - Duration::minutes(mins)
    };

    // ------------------------------------------------------------- users --
    store
        .upsert_user(
            OPERATOR,
            "guard_operator",
            Some("Guard Demo Operator"),
            None,
        )
        .await?;
    for (id, name, global) in [
        (900_000_000_000_000_011_i64, "marcus_mod", Some("Marcus")),
        (900_000_000_000_000_012, "lena_staff", Some("Lena")),
        (900_000_000_000_000_013, "raider_0001", None),
        (900_000_000_000_000_014, "raider_0002", None),
        (
            900_000_000_000_000_015,
            "free_nitro_winner",
            Some("Free Nitro Winner"),
        ),
        (
            900_000_000_000_000_016,
            "quiet_member",
            Some("Quiet Member"),
        ),
    ] {
        store.upsert_user(id, name, global, None).await?;
    }

    // ------------------------------------------------------------ guilds --
    store
        .ensure_guild(GUILD_A, "Guard Demo Guild", None, Some(OPERATOR), 12_480)
        .await?;
    store
        .ensure_guild(GUILD_B, "Quadton Community", None, Some(OPERATOR), 3_410)
        .await?;
    store.set_subscription_plan(GUILD_A, "pro").await?;
    store
        .replace_user_guilds(
            OPERATOR,
            &[
                DiscordGuildInfo {
                    id: GUILD_A,
                    name: "Guard Demo Guild".into(),
                    icon: None,
                    owner: true,
                    permissions: 40,
                },
                DiscordGuildInfo {
                    id: GUILD_B,
                    name: "Quadton Community".into(),
                    icon: None,
                    owner: true,
                    permissions: 40,
                },
            ],
        )
        .await?;

    // ---------------------------------------------------------- settings --
    let settings = GuildSettings {
        log_channel_id: Some(900_000_000_000_000_401),
        alert_channel_id: Some(900_000_000_000_000_402),
        timezone: "UTC".into(),
        locale: "en".into(),
        retention_days: 180,
        accent_color: "signal".into(),
        notifications: NotificationSettings::default(),
    };
    store.update_settings(GUILD_A, &settings).await?;

    // ---------------------------------------------------------- policies --
    let mut antiraid = AntiRaidPolicy::default();
    antiraid.join_threshold = 8;
    antiraid.window_seconds = 60;
    antiraid.min_joins_for_ratio = 5;
    store
        .set_policy(
            GUILD_A,
            "antiraid",
            antiraid.enabled,
            &serde_json::to_value(&antiraid)?,
            Some(OPERATOR),
        )
        .await?;

    let mut automod = AutoModPolicy::default();
    automod.rules = vec![
        AutoModRule {
            id: "scam-phrases".into(),
            name: "Scam and giveaway bait".into(),
            matchers: vec![RuleMatcher::ScamKeyword, RuleMatcher::Link],
            match_all: true,
            actions: vec![
                RuleAction::Delete,
                RuleAction::Warn,
                RuleAction::NotifyAdmins,
            ],
            severity: Severity::High,
            reason: Some("Scam wording combined with a link".into()),
            ..Default::default()
        },
        AutoModRule {
            id: "discord-invites".into(),
            name: "Unsolicited Discord invites".into(),
            matchers: vec![RuleMatcher::DiscordInvite],
            actions: vec![RuleAction::Delete, RuleAction::Warn],
            severity: Severity::Medium,
            ..Default::default()
        },
        AutoModRule {
            id: "slurs".into(),
            name: "Slurs and harassment".into(),
            matchers: vec![RuleMatcher::Slur],
            actions: vec![
                RuleAction::Delete,
                RuleAction::Timeout { minutes: 60 },
                RuleAction::Warn,
            ],
            severity: Severity::High,
            ..Default::default()
        },
        AutoModRule {
            id: "risky-attachments".into(),
            name: "Non-image attachments".into(),
            matchers: vec![RuleMatcher::AttachmentNotAllowed { allow_images: true }],
            actions: vec![RuleAction::Delete, RuleAction::NotifyAdmins],
            severity: Severity::High,
            ..Default::default()
        },
        AutoModRule {
            id: "impersonation-names".into(),
            name: "Impersonation names".into(),
            scope: RuleScope::Username,
            matchers: vec![RuleMatcher::SimilarToName {
                names: vec!["Guard Staff".into(), "Nova".into()],
                max_distance: 1,
            }],
            actions: vec![RuleAction::NotifyAdmins],
            severity: Severity::Medium,
            ..Default::default()
        },
    ];
    store
        .set_policy(
            GUILD_A,
            "automod",
            automod.enabled,
            &serde_json::to_value(&automod)?,
            Some(OPERATOR),
        )
        .await?;

    let mut phishing = PhishingPolicy::default();
    phishing.extra_blocklist = vec!["guard-demo-phish.example".into()];
    store
        .set_policy(
            GUILD_A,
            "phishing",
            phishing.enabled,
            &serde_json::to_value(&phishing)?,
            Some(OPERATOR),
        )
        .await?;

    let mut verification = VerificationPolicy::default();
    verification.enabled = true;
    verification.method = VerificationMethod::Progressive;
    verification.verified_role_id = Some(900_000_000_000_000_201);
    verification.quarantine_role_id = Some(900_000_000_000_000_202);
    verification.challenge_below_age_days = 30;
    verification.title = "Welcome to Guard Demo Guild".into();
    verification.body = "Press Verify to confirm you are human and unlock the server. New accounts solve a short image challenge.".into();
    store
        .set_policy(
            GUILD_A,
            "verification",
            verification.enabled,
            &serde_json::to_value(&verification)?,
            Some(OPERATOR),
        )
        .await?;

    let mut impersonation = ImpersonationPolicy::default();
    impersonation.protected_identities = vec![
        ProtectedIdentity {
            label: "Server Owner".into(),
            names: vec!["Nova".into(), "nova_owner".into()],
            role_ids: vec![900_000_000_000_000_201],
        },
        ProtectedIdentity {
            label: "Guard Staff".into(),
            names: vec!["Guard Staff".into()],
            role_ids: vec![900_000_000_000_000_203],
        },
    ];
    impersonation.exempt_roles = vec![900_000_000_000_000_203];
    store
        .set_policy(
            GUILD_A,
            "impersonation",
            impersonation.enabled,
            &serde_json::to_value(&impersonation)?,
            Some(OPERATOR),
        )
        .await?;

    let mut antibot = AntiBotPolicy::default();
    antibot.allowlist_user_ids = vec![900_000_000_000_000_301];
    antibot.on_unauthorized = UnauthorizedBotAction::Notify;
    store
        .set_policy(
            GUILD_A,
            "antibot",
            antibot.enabled,
            &serde_json::to_value(&antibot)?,
            Some(OPERATOR),
        )
        .await?;

    let antinuke = AntiNukePolicy::default();
    store
        .set_policy(
            GUILD_A,
            "antinuke",
            antinuke.enabled,
            &serde_json::to_value(&antinuke)?,
            Some(OPERATOR),
        )
        .await?;
    let antispam = AntiSpamPolicy::default();
    store
        .set_policy(
            GUILD_A,
            "antispam",
            antispam.enabled,
            &serde_json::to_value(&antispam)?,
            Some(OPERATOR),
        )
        .await?;

    // ------------------------------------------------- trust & protection --
    store
        .add_trusted_admin(GUILD_A, OPERATOR, Some(OPERATOR), "Server owner")
        .await?;
    store
        .add_trusted_admin(
            GUILD_A,
            900_000_000_000_000_012,
            Some(OPERATOR),
            "Head moderator",
        )
        .await?;
    store
        .add_trusted_admin(
            GUILD_A,
            900_000_000_000_000_011,
            Some(OPERATOR),
            "Moderator lead",
        )
        .await?;
    store
        .add_protected_resource(GUILD_A, "role", 900_000_000_000_000_201, "Owner role")
        .await?;
    store
        .add_protected_resource(GUILD_A, "role", 900_000_000_000_000_203, "Guard Staff role")
        .await?;
    store
        .add_protected_resource(GUILD_A, "channel", 900_000_000_000_000_401, "#mod-logs")
        .await?;
    store
        .add_protected_resource(GUILD_A, "category", 900_000_000_000_000_403, "Staff area")
        .await?;
    store
        .add_exemption(
            GUILD_A,
            "role",
            900_000_000_000_000_205,
            &["antispam".into(), "automod".into()],
        )
        .await?;
    store
        .add_exemption(
            GUILD_A,
            "channel",
            900_000_000_000_000_404,
            &["antispam".into()],
        )
        .await?;

    // ----------------------------------------------------- threat intel --
    for (indicator, desc) in [
        (
            "steam-gift.example",
            "Seeded example: fake Steam gift campaign",
        ),
        (
            "discord-nitro.example",
            "Seeded example: fake Nitro giveaway domain",
        ),
        ("free-robux.example", "Seeded example: fake Robux generator"),
        (
            "claim-reward.example",
            "Seeded example: generic reward scam",
        ),
    ] {
        store
            .add_intel(indicator, "domain", "seed", "high", desc, None)
            .await?;
    }
    store
        .add_intel(
            "guard-demo-phish.example",
            "domain",
            &format!("guild:{GUILD_A}"),
            "high",
            "Local demo-server blocklist entry",
            None,
        )
        .await?;

    // -------------------------------------------------- incidents & detections --
    let gauge = |id: Uuid| id;
    let raid_id = Uuid::new_v4();
    let nuke_id = Uuid::new_v4();
    let phish_id = Uuid::new_v4();
    let bot_id = Uuid::new_v4();
    let spam_id = Uuid::new_v4();
    let fp_id = Uuid::new_v4();
    let _ = gauge;

    insert_incident(&store.pool, raid_id, GUILD_A, "anti_raid", "Raid activity detected", "Coordinated wave of young accounts joined within 70 seconds. Lockdown and verification escalation contained the raid; incident resolved after review.", Severity::High, 0.91, 82, "resolved", Some(OPERATOR), Some("Contained by automatic lockdown. 37 suspicious accounts quarantined and reviewed; no legitimate members were removed."), 5, 37, t(6, 2, 0), t(6, 1, 15)).await?;
    insert_incident(&store.pool, nuke_id, GUILD_A, "anti_nuke", "Destructive administrative activity", "A compromised moderator account deleted four channels within 40 seconds. Guard removed dangerous roles automatically.", Severity::Critical, 0.94, 95, "resolved", Some(OPERATOR), Some("Roles stripped and session owner notified. Deleted channels were restored from backup."), 3, 1, t(11, 5, 0), t(11, 4, 10)).await?;
    insert_incident(&store.pool, phish_id, GUILD_A, "phishing", "Phishing or scam campaign", "Two lookalike Discord gift domains were posted by fresh accounts. Messages removed and senders timed out.", Severity::High, 0.89, 86, "investigating", Some(OPERATOR), None, 2, 2, t(1, 3, 0), t(1, 2, 40)).await?;
    insert_incident(&store.pool, bot_id, GUILD_A, "anti_bot", "Unauthorized bot activity", "A bot that is not on the allowlist was added with Manage Roles and Manage Channels. Guard notified administrators and recommended review.", Severity::Medium, 0.9, 71, "open", None, None, 1, 0, t(2, 1, 0), t(2, 1, 0)).await?;
    insert_incident(
        &store.pool,
        spam_id,
        GUILD_A,
        "anti_spam",
        "Spam incident",
        "Repeated duplicate messages and mention spam in #general were deleted automatically.",
        Severity::Low,
        0.82,
        48,
        "resolved",
        None,
        Some("No further activity after a 10 minute timeout."),
        4,
        2,
        t(3, 4, 0),
        t(3, 3, 30),
    )
    .await?;
    insert_incident(&store.pool, fp_id, GUILD_A, "phishing", "Phishing or scam campaign", "A URL shortener link was reported and later confirmed to be a legitimate community event page.", Severity::Low, 0.55, 42, "false_positive", Some(OPERATOR), Some("Reviewed with the community team. Link was legitimate; domain added to the allowlist and threshold kept."), 1, 1, t(8, 0, 0), t(7, 23, 0)).await?;

    let det_raid = Detection::new(
        Category::AntiRaid,
        "young_account_wave",
        "Coordinated young-account wave",
        "14 of 19 recent joins (74%) were accounts younger than 7 days; policy threshold is 60%.",
    )
    .severity(Severity::Critical)
    .confidence(0.93)
    .risk(84)
    .blocked(true)
    .evidence(Evidence::new(
        "young_account_ratio",
        "14/19 accounts below minimum age",
    ))
    .evidence(
        Evidence::new("account", "raider_0001 (0 days old)")
            .with_data(json!({ "user_id": 900000000000000013_i64, "account_age_days": 0 })),
    )
    .respond(ResponseAction::Lockdown {
        duration_minutes: 30,
    })
    .respond(ResponseAction::RequireVerification {
        method: Some("captcha".into()),
    })
    .respond(ResponseAction::Quarantine {
        reason: "New account during raid".into(),
    });
    seed_detection(
        &store.pool,
        GUILD_A,
        Some(raid_id),
        &det_raid,
        "executed",
        Some(900_000_000_000_000_013),
        Some(900_000_000_000_000_501),
        t(6, 2, 1),
    )
    .await?;
    for (i, (kind, title, severity, conf, risk, blocked)) in [
        (
            "join_burst",
            "Severe join spike detected",
            Severity::High,
            0.72,
            66,
            true,
        ),
        (
            "similar_account_pattern",
            "Similar account naming pattern",
            Severity::High,
            0.8,
            70,
            false,
        ),
        (
            "join_leave_churn",
            "Repeated join-and-leave churn",
            Severity::Medium,
            0.66,
            55,
            false,
        ),
        (
            "join_burst",
            "Join spike detected",
            Severity::Medium,
            0.55,
            41,
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let d = Detection::new(
            Category::AntiRaid,
            kind,
            title,
            format!("Seeded raid signal #{i}: {title} correlated with the raid incident."),
        )
        .severity(severity)
        .confidence(conf)
        .risk(risk)
        .blocked(blocked)
        .evidence(Evidence::new(
            "raid_signal",
            format!("{title} observed during the raid window"),
        ))
        .respond(ResponseAction::NotifyAdmins {
            message: "Raid activity detected.".into(),
        });
        seed_detection(
            &store.pool,
            GUILD_A,
            Some(raid_id),
            &d,
            if blocked { "executed" } else { "review" },
            None,
            None,
            t(6, 2, 2 + i as i64),
        )
        .await?;
    }

    let nuke_det = Detection::new(Category::AntiNuke, "mass_channel_delete", "Suspicious administrative activity: Channel deletion", "An administrator performed 4 Channel deletion action(s) within 60 seconds (configured limit 3). A protected resource was targeted.")
        .severity(Severity::High).confidence(0.9).risk(85).blocked(true).user(900_000_000_000_000_011)
        .evidence(Evidence::new("audit_actions", "4 channel deletion actions in 60s by user 900000000000000011").with_data(json!({ "count": 4, "window_seconds": 60, "threshold": 3 })))
        .evidence(Evidence::new("protected_resource", "Target \"#mod-logs\" is a protected resource"))
        .respond(ResponseAction::StripRoles { role_ids: vec![], reason: "Automatic containment for Channel deletion".into() })
        .respond(ResponseAction::NotifyAdmins { message: "Anti-nuke containment applied.".into() });
    seed_detection(
        &store.pool,
        GUILD_A,
        Some(nuke_id),
        &nuke_det,
        "executed",
        Some(900_000_000_000_000_011),
        Some(900_000_000_000_000_401),
        t(11, 5, 0),
    )
    .await?;
    let nuke_perm = Detection::new(
        Category::AntiNuke,
        "permission_abuse",
        "Suspicious administrative activity: Permission changes",
        "Permission overwrites were changed on 7 channels within 60 seconds.",
    )
    .severity(Severity::High)
    .confidence(0.82)
    .risk(72)
    .blocked(true)
    .user(900_000_000_000_000_011)
    .evidence(Evidence::new(
        "audit_actions",
        "7 permission overwrites in 60s",
    ))
    .respond(ResponseAction::StripRoles {
        role_ids: vec![],
        reason: "Automatic containment".into(),
    });
    seed_detection(
        &store.pool,
        GUILD_A,
        Some(nuke_id),
        &nuke_perm,
        "executed",
        Some(900_000_000_000_000_011),
        None,
        t(11, 5, 1),
    )
    .await?;
    let nuke_prot = Detection::new(
        Category::AntiNuke,
        "protected_resource_targeted",
        "Protected resource modified: Channel deletion",
        "Target \"#mod-logs\" is a protected resource.",
    )
    .severity(Severity::High)
    .confidence(0.82)
    .risk(75)
    .blocked(true)
    .user(900_000_000_000_000_011)
    .evidence(Evidence::new(
        "protected_resource",
        "Target \"#mod-logs\" is a protected resource",
    ));
    seed_detection(
        &store.pool,
        GUILD_A,
        Some(nuke_id),
        &nuke_prot,
        "executed",
        Some(900_000_000_000_000_011),
        Some(900_000_000_000_000_401),
        t(11, 5, 2),
    )
    .await?;

    for (i, (user_id, url, kind, score, sev, conf)) in [
        (
            900_000_000_000_000_015_i64,
            "https://dlscord-gift.example/claim",
            "lookalike_domain",
            86,
            Severity::Critical,
            0.92,
        ),
        (
            900_000_000_000_000_015,
            "https://steam-gift.example/free",
            "known_phishing_url",
            100,
            Severity::Critical,
            0.95,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let d = Detection::new(
            Category::Phishing,
            kind,
            "Phishing or scam link detected",
            format!("Message contained a flagged link: {url}"),
        )
        .severity(sev)
        .confidence(conf)
        .risk(score)
        .blocked(true)
        .user(user_id)
        .channel(900_000_000_000_000_501)
        .evidence(
            Evidence::new("suspicious_url", format!("{url} (score {score}/100)"))
                .with_data(json!({ "url": url, "score": score })),
        )
        .evidence(Evidence::new(
            "lookalike",
            "Registrable domain closely resembles a protected brand",
        ))
        .respond(ResponseAction::DeleteMessages {
            count: Some(1),
            channel_id: Some(900_000_000_000_000_501),
        })
        .respond(ResponseAction::Timeout {
            duration_minutes: 60,
            reason: "Posted a flagged link".into(),
        });
        seed_detection(
            &store.pool,
            GUILD_A,
            Some(phish_id),
            &d,
            "executed",
            Some(user_id),
            Some(900_000_000_000_000_501),
            t(1, 3, i as i64 * 25),
        )
        .await?;
    }
    // Recent standalone phishing detection (today) for the dashboard.
    let recent_phish = Detection::new(Category::Phishing, "lookalike_domain", "Suspicious link detected", "Top finding: https://disc0rd-nitro.example/gift (score 87/100). Message contains scam wording: nitro, giveaway.")
        .severity(Severity::Critical).confidence(0.93).risk(87).blocked(true).user(900_000_000_000_000_015).channel(900_000_000_000_000_501)
        .evidence(Evidence::new("suspicious_url", "https://disc0rd-nitro.example/gift (score 87/100)"))
        .evidence(Evidence::new("scam_keywords", "message contains scam wording: nitro, giveaway"))
        .respond(ResponseAction::DeleteMessages { count: Some(1), channel_id: Some(900_000_000_000_000_501) })
        .respond(ResponseAction::Timeout { duration_minutes: 60, reason: "Posted a flagged link".into() });
    seed_detection(
        &store.pool,
        GUILD_A,
        Some(phish_id),
        &recent_phish,
        "executed",
        Some(900_000_000_000_000_015),
        Some(900_000_000_000_000_501),
        t(0, 1, 10),
    )
    .await?;

    let bot_det = Detection::new(Category::AntiBot, "unauthorized_bot", "Unauthorized bot added", "Bot \"Helper Utility\" is not on the allowlist and the server requires approval for new bots. Permission risk: 78/100 (critical).")
        .severity(Severity::Critical).confidence(0.9).risk(78)
        .evidence(Evidence::new("bot_addition", "Bot \"Helper Utility\" joined the server"))
        .evidence(Evidence::new("dangerous_permissions", "Dangerous permissions: MANAGE_ROLES, MANAGE_CHANNELS"))
        .evidence(Evidence::new("permission_combination", "Manage Roles + Manage Channels: can rewrite channel permissions and escalate access"))
        .respond(ResponseAction::NotifyAdmins { message: "Unauthorized bot was added. Approval is required by policy.".into() })
        .respond(ResponseAction::Review);
    seed_detection(
        &store.pool,
        GUILD_A,
        Some(bot_id),
        &bot_det,
        "review",
        None,
        None,
        t(2, 1, 0),
    )
    .await?;

    for (i, (kind, title, user_id, blocked)) in [
        (
            "message_flood",
            "Message flooding",
            900_000_000_000_000_014_i64,
            true,
        ),
        (
            "mention_spam",
            "Mention spam",
            900_000_000_000_000_014,
            true,
        ),
        (
            "duplicate_spam",
            "Repeated duplicate messages",
            900_000_000_000_000_014,
            true,
        ),
        (
            "message_flood",
            "Message flooding",
            900_000_000_000_000_016,
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let d = Detection::new(
            Category::AntiSpam,
            kind,
            title,
            format!("{title}: messages deleted automatically, timeout duration 10 minutes."),
        )
        .severity(if i < 2 {
            Severity::High
        } else {
            Severity::Medium
        })
        .confidence(0.85)
        .risk(if i < 2 { 62 } else { 50 })
        .blocked(blocked)
        .user(user_id)
        .channel(900_000_000_000_000_501)
        .evidence(Evidence::new("message_rate", "7 messages in 8s, limit 5"))
        .respond(ResponseAction::DeleteMessages {
            count: Some(6),
            channel_id: Some(900_000_000_000_000_501),
        });
        seed_detection(
            &store.pool,
            GUILD_A,
            Some(spam_id),
            &d,
            "executed",
            Some(user_id),
            Some(900_000_000_000_000_501),
            t(3, 4, i as i64 * 12),
        )
        .await?;
    }
    let auto_rule = Detection::new(
        Category::AutoMod,
        "automod:scam-phrases",
        "AutoMod: Scam and giveaway bait",
        "Matched \"Scam and giveaway bait\": contains a scam keyword; contains a link",
    )
    .severity(Severity::High)
    .confidence(0.95)
    .risk(66)
    .blocked(true)
    .user(900_000_000_000_000_015)
    .channel(900_000_000_000_000_501)
    .evidence(Evidence::new(
        "rule",
        "Rule \"Scam and giveaway bait\" matched",
    ))
    .respond(ResponseAction::DeleteMessages {
        count: Some(1),
        channel_id: Some(900_000_000_000_000_501),
    })
    .respond(ResponseAction::Warn {
        reason: "Scam wording combined with a link".into(),
    });
    seed_detection(
        &store.pool,
        GUILD_A,
        None,
        &auto_rule,
        "executed",
        Some(900_000_000_000_000_015),
        Some(900_000_000_000_000_501),
        t(0, 5, 0),
    )
    .await?;

    // Spread background detections over the past 14 days so charts have real shape.
    let categories = [
        (Category::AntiSpam, "message_flood", "Message flooding"),
        (
            Category::AntiSpam,
            "duplicate_spam",
            "Repeated duplicate messages",
        ),
        (
            Category::AutoMod,
            "automod:discord-invites",
            "AutoMod: Unsolicited Discord invites",
        ),
        (
            Category::Phishing,
            "suspicious_url",
            "Suspicious link detected",
        ),
        (
            Category::Impersonation,
            "impersonation_similar",
            "Possible impersonation of Server Owner",
        ),
        (Category::AntiRaid, "join_burst", "Join spike detected"),
        (
            Category::AccountSecurity,
            "high_risk_join",
            "High-risk account joined",
        ),
        (
            Category::AutoMod,
            "automod:slurs",
            "AutoMod: Slurs and harassment",
        ),
    ];
    for day in (0..14).rev() {
        let count = if day % 3 == 0 { 3 } else { 2 };
        for i in 0..count {
            let (cat, kind, title) = categories[((day as usize * 3 + i) % categories.len())];
            let sev = match (day + i as i64) % 5 {
                0 => Severity::Critical,
                1 | 2 => Severity::High,
                3 => Severity::Medium,
                _ => Severity::Low,
            };
            let blocked = (day + i as i64) % 4 != 0;
            let d = Detection::new(
                cat,
                kind,
                title,
                format!("Seeded background detection for {title}."),
            )
            .severity(sev)
            .confidence(0.6 + ((day % 4) as f32) * 0.08)
            .risk((30 + sev.weight() * 14) as u8)
            .blocked(blocked)
            .user(900_000_000_000_000_014)
            .channel(900_000_000_000_000_501)
            .evidence(Evidence::new(
                "seeded",
                "Background record created by guard-seed for analytics",
            ))
            .respond(if blocked {
                ResponseAction::DeleteMessages {
                    count: Some(1),
                    channel_id: Some(900_000_000_000_000_501),
                }
            } else {
                ResponseAction::Review
            });
            seed_detection(
                &store.pool,
                GUILD_A,
                None,
                &d,
                if blocked { "executed" } else { "review" },
                Some(900_000_000_000_000_014),
                Some(900_000_000_000_000_501),
                t(day, (i * 3) as i64, 15),
            )
            .await?;
        }
    }

    // Events (structured log). Joins + detections + moderation + config.
    let mut join_day = 0i64;
    for day in (0..14).rev() {
        let joins = 4 + ((day * 7) % 6);
        for j in 0..joins {
            let ev = SecurityEvent::new(
                GUILD_A,
                Category::AntiRaid,
                "member_join",
                Severity::Info,
                format!("Member joined the server (seed #{day}-{j})"),
            )
            .user(900_000_000_000_000_016 + (j % 2))
            .payload(json!({ "seeded": true, "account_age_days": 30 + (day * 11 + j * 7) % 800 }));
            insert_event_at(&store.pool, &ev, t(day, j as i64, 0)).await?;
            join_day += 1;
        }
        let ev = SecurityEvent::new(
            GUILD_A,
            Category::ConfigChange,
            "policy_updated",
            Severity::Low,
            "Anti-spam policy reviewed by an administrator (seed)",
        )
        .actor(OPERATOR)
        .payload(json!({ "seeded": true, "policy": "antispam" }));
        insert_event_at(&store.pool, &ev, t(day, 6, 0)).await?;
    }
    let _ = join_day;
    for (days_ago, cat, etype, sev, msg, user) in [
        (
            0,
            Category::AntiRaid,
            "raid_lockdown_activated",
            Severity::High,
            "Temporary lockdown activated after a join spike (seed)",
            None,
        ),
        (
            0,
            Category::Phishing,
            "phishing_blocked",
            Severity::High,
            "Phishing link removed from #general (seed)",
            Some(900_000_000_000_000_015_i64),
        ),
        (
            0,
            Category::Verification,
            "verification_passed",
            Severity::Info,
            "Member completed progressive verification (seed)",
            Some(900_000_000_000_000_016),
        ),
        (
            1,
            Category::AntiBot,
            "bot_added",
            Severity::High,
            "Unauthorized bot detected during join review (seed)",
            None,
        ),
        (
            2,
            Category::Impersonation,
            "nickname_reset",
            Severity::Medium,
            "Nickname reset after impersonation signal (seed)",
            Some(900_000_000_000_000_014),
        ),
        (
            5,
            Category::AntiNuke,
            "roles_stripped",
            Severity::High,
            "Dangerous roles removed from an administrator after mass channel deletion (seed)",
            Some(900_000_000_000_000_011),
        ),
    ] {
        let ev =
            SecurityEvent::new(GUILD_A, cat, etype, sev, msg).payload(json!({ "seeded": true }));
        let ev = if let Some(u) = user { ev.user(u) } else { ev };
        insert_event_at(&store.pool, &ev, t(days_ago, 2, 30)).await?;
    }
    // Link recent seeded events to the phishing incident where relevant.
    sqlx::query("UPDATE security_events SET incident_id = $1 WHERE guild_id = $2 AND event_type = 'phishing_blocked'")
        .bind(phish_id)
        .bind(GUILD_A)
        .execute(&store.pool)
        .await?;

    // Incident timeline entries.
    for (id, actor, kind, action, detail, days, hours) in [
        (
            raid_id,
            None,
            "automated",
            "lockdown",
            "Temporary lockdown activated for 30 minutes; verification escalated to CAPTCHA.",
            6,
            2,
        ),
        (
            raid_id,
            Some(OPERATOR),
            "administrator",
            "Status changed from open to resolved",
            "Reviewed 37 quarantined accounts. No legitimate members removed.",
            6,
            1,
        ),
        (
            nuke_id,
            None,
            "automated",
            "roles_stripped",
            "Dangerous roles removed from the actor account.",
            11,
            5,
        ),
        (
            nuke_id,
            Some(OPERATOR),
            "administrator",
            "Status changed from open to resolved",
            "Channels restored from backup.",
            11,
            4,
        ),
        (
            phish_id,
            None,
            "automated",
            "message_deleted",
            "Two phishing messages deleted and senders timed out for 60 minutes.",
            1,
            3,
        ),
        (
            phish_id,
            Some(OPERATOR),
            "administrator",
            "Incident assigned",
            "Investigating whether the lookalike domain is linked to the earlier raid.",
            1,
            2,
        ),
        (
            fp_id,
            Some(OPERATOR),
            "administrator",
            "Marked as false positive",
            "Link was a legitimate community event page.",
            7,
            23,
        ),
    ] {
        sqlx::query("INSERT INTO incident_actions (incident_id, actor_id, kind, action, detail, created_at) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(id)
            .bind(actor)
            .bind(kind)
            .bind(action)
            .bind(detail)
            .bind(t(days, hours, 0))
            .execute(&store.pool)
            .await?;
    }

    // ------------------------------------------------- moderation cases --
    let cases: Vec<(i32, i64, &str, i64, &str, &str, Option<i64>, i64)> = vec![
        (
            1001,
            900_000_000_000_000_015,
            "free_nitro_winner",
            900_000_000_000_000_012,
            "timeout",
            "Posted a phishing link in #general",
            Some(3600),
            6,
        ),
        (
            1002,
            900_000_000_000_000_013,
            "raider_0001",
            900_000_000_000_000_012,
            "quarantine",
            "Joined during a coordinated raid wave",
            None,
            6,
        ),
        (
            1003,
            900_000_000_000_000_014,
            "raider_0002",
            900_000_000_000_000_012,
            "quarantine",
            "Joined during a coordinated raid wave",
            None,
            6,
        ),
        (
            1004,
            900_000_000_000_000_016,
            "quiet_member",
            900_000_000_000_000_011,
            "warn",
            "Repeated duplicate messages after a warning",
            None,
            5,
        ),
        (
            1005,
            900_000_000_000_000_014,
            "raider_0002",
            900_000_000_000_000_011,
            "timeout",
            "Mention spam in #general",
            Some(600),
            3,
        ),
        (
            1006,
            900_000_000_000_000_016,
            "quiet_member",
            900_000_000_000_000_011,
            "warn",
            "Off-topic links after a reminder",
            None,
            3,
        ),
        (
            1007,
            900_000_000_000_000_011,
            "marcus_mod",
            900_000_000_000_000_012,
            "ban",
            "Compromised account performed mass channel deletion",
            None,
            11,
        ),
        (
            1008,
            900_000_000_000_000_013,
            "raider_0001",
            900_000_000_000_000_011,
            "kick",
            "Repeated join-and-leave probing",
            None,
            2,
        ),
        (
            1009,
            900_000_000_000_000_015,
            "free_nitro_winner",
            900_000_000_000_000_012,
            "ban",
            "Second phishing offence after timeout",
            None,
            1,
        ),
        (
            1010,
            900_000_000_000_000_014,
            "raider_0002",
            900_000_000_000_000_011,
            "warn",
            "Fake staff nickname",
            None,
            0,
        ),
    ];
    let mut case_ids: Vec<Uuid> = Vec::new();
    for (number, target, target_name, moderator, action, reason, duration, days_ago) in &cases {
        let id = Uuid::new_v4();
        case_ids.push(id);
        let status = if *number == 1009 {
            "appealed"
        } else if *number == 1003 {
            "resolved"
        } else {
            "open"
        };
        sqlx::query(
            "INSERT INTO moderation_cases (id, guild_id, case_number, target_id, target_username, moderator_id, action, reason, duration_seconds, evidence, previous_offenses, status, expires_at, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
        )
        .bind(id)
        .bind(GUILD_A)
        .bind(number)
        .bind(target)
        .bind(target_name)
        .bind(moderator)
        .bind(action)
        .bind(reason)
        .bind(duration)
        .bind(json!([{ "kind": "seed_evidence", "summary": "Record created by guard-seed" }]))
        .bind(((number - 1001) % 3) as i32)
        .bind(status)
        .bind(duration.map(|d| t(*days_ago, 0, 0) + Duration::seconds(d)))
        .bind(t(*days_ago, 1, 0))
        .execute(&store.pool)
        .await?;
    }
    sqlx::query("UPDATE guild_counters SET value = 1010 WHERE guild_id = $1 AND name = 'case'")
        .bind(GUILD_A)
        .execute(&store.pool)
        .await?;
    sqlx::query("INSERT INTO guild_counters (guild_id, name, value) VALUES ($1, 'case', 1010) ON CONFLICT (guild_id, name) DO UPDATE SET value = 1010").bind(GUILD_A).execute(&store.pool).await?;
    sqlx::query(
        "INSERT INTO case_notes (case_id, author_id, content, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(case_ids[0])
    .bind(900_000_000_000_000_012_i64)
    .bind("Sender was timed out and the message evidence was preserved in the incident.")
    .bind(t(6, 1, 50))
    .execute(&store.pool)
    .await?;
    sqlx::query("INSERT INTO case_notes (case_id, author_id, content, created_at) VALUES ($1, $2, $3, $4)")
        .bind(case_ids[6])
        .bind(OPERATOR)
        .bind("Confirmed compromise with the account owner. Password reset completed. Ban can be lifted after review.")
        .bind(t(11, 3, 0))
        .execute(&store.pool)
        .await?;
    // First appeal: pending and linked to case 1009.
    sqlx::query("INSERT INTO appeals (guild_id, case_id, user_id, username, reason, status, created_at) VALUES ($1,$2,$3,$4,$5,'pending',$6)")
        .bind(GUILD_A)
        .bind(case_ids[8])
        .bind(900_000_000_000_000_015_i64)
        .bind("free_nitro_winner")
        .bind("My account was compromised and someone else posted the link. Please review the case.")
        .bind(t(0, 8, 0))
        .execute(&store.pool)
        .await?;
    sqlx::query("INSERT INTO appeals (guild_id, case_id, user_id, username, reason, status, resolution, resolved_by, created_at, resolved_at) VALUES ($1,$2,$3,$4,$5,'accepted',$6,$7,$8,$9)")
        .bind(GUILD_A)
        .bind(case_ids[3])
        .bind(900_000_000_000_000_016_i64)
        .bind("quiet_member")
        .bind("I did not realise the messages were duplicates. I will not repeat it.")
        .bind("Warning upheld, case marked resolved after the member acknowledged the rules.")
        .bind(OPERATOR)
        .bind(t(4, 5, 0))
        .bind(t(4, 2, 0))
        .execute(&store.pool)
        .await?;

    // -------------------------------------------------------- verification --
    let mut attempts_sql = String::new();
    let mut idx = 0;
    for day in (0..14).rev() {
        for k in 0..3 {
            let status = match (day + k) % 7 {
                0 => "failed",
                1 => "expired",
                5 => "verified",
                _ => "verified",
            };
            let method = if (day + k) % 3 == 0 {
                "captcha"
            } else {
                "button"
            };
            let created = t(day, (k * 2) as i64, 0);
            let completed = if status == "expired" {
                None
            } else {
                Some(created + Duration::seconds(35 + ((day * 13 + k * 7) % 120)))
            };
            sqlx::query(
                "INSERT INTO verification_records (guild_id, user_id, username, method, status, attempts, created_at, completed_at, expires_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            )
            .bind(GUILD_A)
            .bind(900_000_000_000_000_016_i64 + (k as i64 % 2))
            .bind(if k % 2 == 0 { "quiet_member" } else { "new_join_" })
            .bind(method)
            .bind(status)
            .bind(if status == "failed" { 3 } else { 1 + k as i32 % 2 })
            .bind(created)
            .bind(completed)
            .bind(created + Duration::minutes(5))
            .execute(&store.pool)
            .await?;
            idx += 1;
        }
    }
    // One pending verification for today.
    sqlx::query("INSERT INTO verification_records (guild_id, user_id, username, method, status, attempts, created_at, expires_at) VALUES ($1,$2,$3,'captcha','pending',0,now(),now() + interval '4 minutes')")
        .bind(GUILD_A)
        .bind(900_000_000_000_000_016_i64)
        .bind("new_member")
        .execute(&store.pool)
        .await?;
    // Member snapshots for lookup.
    store
        .upsert_member_snapshot(
            GUILD_A,
            900_000_000_000_000_015,
            "free_nitro_winner",
            Some("Free Nitro Winner"),
            Some(t(20, 0, 0)),
            t(6, 2, 0),
            88,
            "critical",
        )
        .await?;
    store
        .upsert_member_snapshot(
            GUILD_A,
            900_000_000_000_000_016,
            "quiet_member",
            Some("Quiet Member"),
            Some(t(800, 0, 0)),
            t(40, 0, 0),
            22,
            "low",
        )
        .await?;
    store
        .upsert_member_snapshot(
            GUILD_A,
            900_000_000_000_000_013,
            "raider_0001",
            None,
            Some(t(2, 0, 0)),
            t(6, 2, 0),
            81,
            "critical",
        )
        .await?;
    store
        .upsert_member_snapshot(
            GUILD_A,
            900_000_000_000_000_014,
            "raider_0002",
            None,
            Some(t(3, 0, 0)),
            t(6, 2, 0),
            76,
            "critical",
        )
        .await?;
    store
        .upsert_member_snapshot(
            GUILD_A,
            900_000_000_000_000_011,
            "marcus_mod",
            Some("Marcus"),
            Some(t(1400, 0, 0)),
            t(700, 0, 0),
            35,
            "medium",
        )
        .await?;

    // ------------------------------------------------------------ automations --
    let tpls = templates();
    let mut automation_ids: Vec<Uuid> = Vec::new();
    for (i, tpl) in tpls.iter().enumerate() {
        if tpl.id == "raid-response" && i == 1 {
            // keep raid-response too; all five templates are useful in the demo
        }
        let row = store
            .create_automation(
                GUILD_A,
                &NewAutomation {
                    name: tpl.name.clone(),
                    description: tpl.description.clone(),
                    enabled: true,
                    priority: 100 + i as i32 * 10,
                    cooldown_seconds: if i == 1 { 300 } else { 30 },
                    trigger: json!({ "type": tpl.trigger.as_str() }),
                    definition: serde_json::to_value(&tpl.definition)?,
                    created_by: Some(OPERATOR),
                },
            )
            .await?;
        automation_ids.push(row.id);
    }
    for day in (0..7).rev() {
        for i in 0..2 {
            let automation_id = automation_ids[(day as usize + i) % automation_ids.len()];
            let status = if (day + i as i64) % 5 == 4 {
                "failed"
            } else {
                "success"
            };
            store
                .record_execution(&NewExecution {
                    automation_id,
                    guild_id: GUILD_A,
                    status: status.into(),
                    dry_run: false,
                    trigger_event_id: None,
                    result: json!({ "steps_executed": if status == "success" { 2 } else { 0 }, "seeded": true }),
                    error: if status == "failed" { Some("Missing permissions to edit member roles".into()) } else { None },
                    duration_ms: 40 + ((day * 17 + i as i64 * 9) % 120) as i32,
                })
                .await?;
        }
    }

    // --------------------------------------------------------- notifications --
    store
        .create_notification(
            Some(GUILD_A),
            Some(OPERATOR),
            "incident",
            "Phishing campaign is investigating",
            "Two lookalike domains were posted. Review the incident and confirm resolution.",
        )
        .await?;
    store
        .create_notification(
            Some(GUILD_A),
            Some(OPERATOR),
            "anti_bot",
            "Unauthorized bot needs review",
            "A bot that is not on the allowlist was added with Manage Roles and Manage Channels.",
        )
        .await?;
    store
        .create_notification(
            Some(GUILD_A),
            Some(OPERATOR),
            "appeal",
            "New appeal on case #1009",
            "The member says their account was compromised. The appeal is pending.",
        )
        .await?;

    // ----------------------------------------------------------- Guild B (free) --
    store
        .add_trusted_admin(GUILD_B, OPERATOR, Some(OPERATOR), "Server owner")
        .await?;
    let b_events = [
        (
            2,
            Category::AntiSpam,
            "spam_blocked",
            Severity::Medium,
            "Duplicate messages removed from #general (seed)",
        ),
        (
            1,
            Category::Verification,
            "verification_passed",
            Severity::Info,
            "Member completed button verification (seed)",
        ),
        (
            0,
            Category::AutoMod,
            "automod_triggered",
            Severity::Medium,
            "AutoMod rule \"Unsolicited Discord invites\" removed an invite (seed)",
        ),
    ];
    for (days, cat, etype, sev, msg) in b_events {
        let ev =
            SecurityEvent::new(GUILD_B, cat, etype, sev, msg).payload(json!({ "seeded": true }));
        insert_event_at(&store.pool, &ev, t(days, 3, 0)).await?;
    }
    let b_det = Detection::new(
        Category::AntiSpam,
        "duplicate_spam",
        "Repeated duplicate messages",
        "5 identical messages in 20s (threshold 3).",
    )
    .severity(Severity::Medium)
    .confidence(0.8)
    .risk(48)
    .blocked(true)
    .user(900_000_000_000_000_016)
    .channel(900_000_000_000_000_601)
    .evidence(Evidence::new("duplicates", "5 identical messages in 20s"))
    .respond(ResponseAction::DeleteMessages {
        count: Some(5),
        channel_id: Some(900_000_000_000_000_601),
    });
    seed_detection(
        &store.pool,
        GUILD_B,
        None,
        &b_det,
        "executed",
        Some(900_000_000_000_000_016),
        Some(900_000_000_000_000_601),
        t(2, 3, 0),
    )
    .await?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn insert_incident(
    pool: &sqlx::PgPool,
    id: Uuid,
    guild_id: i64,
    category: &str,
    title: &str,
    summary: &str,
    severity: Severity,
    confidence: f32,
    risk_score: i32,
    status: &str,
    assigned_to: Option<i64>,
    resolution_notes: Option<&str>,
    detection_count: i32,
    affected_users: i32,
    started_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let ended_at = if matches!(status, "resolved" | "false_positive") {
        Some(updated_at)
    } else {
        None
    };
    sqlx::query(
        "INSERT INTO incidents (id, guild_id, category, title, summary, severity, confidence, risk_score, status, assigned_to, resolution_notes, detection_count, affected_users, started_at, updated_at, ended_at, metadata)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
    )
    .bind(id)
    .bind(guild_id)
    .bind(category)
    .bind(title)
    .bind(summary)
    .bind(severity.as_str())
    .bind(confidence)
    .bind(risk_score)
    .bind(status)
    .bind(assigned_to)
    .bind(resolution_notes)
    .bind(detection_count)
    .bind(affected_users)
    .bind(started_at)
    .bind(updated_at)
    .bind(ended_at)
    .bind(json!({ "seeded": true }))
    .execute(pool)
    .await?;
    Ok(())
}

async fn seed_detection(
    pool: &sqlx::PgPool,
    guild_id: i64,
    incident_id: Option<Uuid>,
    det: &Detection,
    execution_status: &str,
    user_id: Option<i64>,
    channel_id: Option<i64>,
    created_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO threat_detections (guild_id, incident_id, category, kind, title, reason, severity, confidence, risk_score, evidence, recommended, execution_status, blocked, user_id, channel_id, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(guild_id)
    .bind(incident_id)
    .bind(det.category.as_str())
    .bind(&det.kind)
    .bind(&det.title)
    .bind(&det.reason)
    .bind(det.severity.as_str())
    .bind(det.confidence)
    .bind(det.risk_score as i32)
    .bind(serde_json::to_value(&det.evidence).unwrap_or_else(|_| json!([])))
    .bind(serde_json::to_value(&det.recommended).unwrap_or_else(|_| json!([])))
    .bind(execution_status)
    .bind(det.blocked)
    .bind(det.user_id.or(user_id))
    .bind(det.channel_id.or(channel_id))
    .bind(created_at)
    .execute(pool)
    .await?;
    Ok(())
}

async fn insert_event_at(
    pool: &sqlx::PgPool,
    ev: &SecurityEvent,
    created_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO security_events (guild_id, category, event_type, severity, user_id, actor_id, channel_id, message, payload, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(ev.guild_id)
    .bind(ev.category.as_str())
    .bind(&ev.event_type)
    .bind(ev.severity.as_str())
    .bind(ev.user_id)
    .bind(ev.actor_id)
    .bind(ev.channel_id)
    .bind(&ev.message)
    .bind(&ev.payload)
    .bind(created_at)
    .execute(pool)
    .await?;
    Ok(())
}
