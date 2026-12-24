//! Anti-bot: reviews bot additions against an allowlist, analyses requested
//! permissions and dangerous permission combinations, and recommends or
//! applies the configured workflow. Legitimate integrations are never removed
//! unless the administrator explicitly configures removal.

use guard_core::policy::{AntiBotPolicy, UnauthorizedBotAction};
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};

pub struct BotInput<'a> {
    pub bot_user_id: i64,
    pub bot_name: &'a str,
    pub permissions: &'a [String],
    pub added_by: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct PermissionAnalysis {
    pub dangerous: Vec<String>,
    pub combinations: Vec<String>,
    pub risk: u8,
    pub level: Severity,
}

fn norm_perms(perms: &[String]) -> Vec<String> {
    let mut out: Vec<String> = perms
        .iter()
        .map(|p| p.trim().to_ascii_uppercase().replace(' ', "_"))
        .filter(|p| !p.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn has(perms: &[String], name: &str) -> bool {
    perms.iter().any(|p| p == name)
}

/// Analyses a bot's permission set for dangerous grants and risky combinations.
pub fn analyze_permissions(policy: &AntiBotPolicy, permissions: &[String]) -> PermissionAnalysis {
    let perms = norm_perms(permissions);
    let dangerous: Vec<String> = perms
        .iter()
        .filter(|p| {
            policy
                .dangerous_permissions
                .iter()
                .any(|d| d.eq_ignore_ascii_case(p))
        })
        .cloned()
        .collect();
    let mut combinations = Vec::new();
    if has(&perms, "ADMINISTRATOR") {
        combinations.push(
            "Administrator grants every permission, including bypassing channel overwrites".into(),
        );
    }
    if has(&perms, "MANAGE_ROLES") && has(&perms, "MANAGE_CHANNELS") {
        combinations.push(
            "Manage Roles + Manage Channels: can rewrite channel permissions and escalate access"
                .into(),
        );
    }
    if has(&perms, "MANAGE_WEBHOOKS") && has(&perms, "MANAGE_GUILD") {
        combinations.push("Manage Webhooks + Manage Guild: can post persistent messages and change server settings".into());
    }
    if has(&perms, "MANAGE_ROLES") && has(&perms, "MANAGE_GUILD") {
        combinations.push(
            "Manage Roles + Manage Guild: can assign itself privileged roles and alter the server"
                .into(),
        );
    }
    if has(&perms, "BAN_MEMBERS") && has(&perms, "KICK_MEMBERS") {
        combinations.push("Ban Members + Kick Members: broad member removal capability".into());
    }
    if has(&perms, "MANAGE_CHANNELS") && has(&perms, "MANAGE_WEBHOOKS") {
        combinations.push(
            "Manage Channels + Manage Webhooks: can hide channels and impersonate via webhooks"
                .into(),
        );
    }
    if has(&perms, "MENTION_EVERYONE")
        && (has(&perms, "MANAGE_MESSAGES") || has(&perms, "SEND_MESSAGES"))
    {
        combinations.push(
            "Mention Everyone + message permissions: can mass-ping and clean up evidence".into(),
        );
    }
    let risk = (dangerous.len() as u32 * 15 + combinations.len() as u32 * 25).min(100) as u8;
    let level = if risk >= 70 {
        Severity::Critical
    } else if risk >= 45 {
        Severity::High
    } else if risk >= 20 {
        Severity::Medium
    } else if risk > 0 {
        Severity::Low
    } else {
        Severity::Info
    };
    PermissionAnalysis {
        dangerous,
        combinations,
        risk,
        level,
    }
}

pub fn is_allowlisted(policy: &AntiBotPolicy, bot_user_id: i64) -> bool {
    policy.allowlist_user_ids.contains(&bot_user_id)
}

/// Evaluates a bot joining the guild. Returns `None` for allowlisted bots and
/// when the approval policy does not require a detection.
pub fn evaluate_bot_addition(policy: &AntiBotPolicy, input: &BotInput<'_>) -> Option<Detection> {
    if !policy.enabled || is_allowlisted(policy, input.bot_user_id) {
        return None;
    }
    let analysis = analyze_permissions(policy, input.permissions);
    let has_danger = !analysis.dangerous.is_empty() || !analysis.combinations.is_empty();

    if !policy.require_approval && !has_danger {
        return None;
    }

    let mut evidence = vec![Evidence::new(
        "bot_addition",
        format!("Bot \"{}\" (id {}) joined the server{}", input.bot_name, input.bot_user_id, input.added_by.map(|a| format!(", added by user {a}")).unwrap_or_default()),
    )
    .with_data(serde_json::json!({ "bot_user_id": input.bot_user_id, "added_by": input.added_by, "permissions": input.permissions }))];
    if !analysis.dangerous.is_empty() {
        evidence.push(Evidence::new(
            "dangerous_permissions",
            format!("Dangerous permissions: {}", analysis.dangerous.join(", ")),
        ));
    }
    for c in &analysis.combinations {
        evidence.push(Evidence::new("permission_combination", c.clone()));
    }
    if analysis.dangerous.is_empty() && analysis.combinations.is_empty() {
        evidence.push(Evidence::new(
            "permissions",
            "No dangerous permissions detected".to_string(),
        ));
    }

    if !policy.require_approval {
        // Approval is not required: only alert administrators to risky grants,
        // never remove the bot automatically.
        let mut d = Detection::new(
            Category::AntiBot,
            "bot_dangerous_permissions",
            "Unapproved bot joined with dangerous permissions",
            format!("Bot \"{}\" is not on the allowlist and requested risky permissions (risk {}/100). Approval is not required by policy, so no removal was taken.", input.bot_name, analysis.risk),
        )
        .severity(analysis.level.max(Severity::Low))
        .confidence(0.85)
        .risk(analysis.risk.max(35));
        for e in evidence {
            d = d.evidence(e);
        }
        d = d.respond(ResponseAction::NotifyAdmins {
            message: format!(
                "Review the bot \"{}\" (<@{}>): it holds risky permissions.",
                input.bot_name, input.bot_user_id
            ),
        });
        d = d.respond(ResponseAction::Review);
        return Some(d);
    }

    let severity = if analysis.risk >= 45 {
        Severity::Critical
    } else {
        Severity::High
    };
    let risk = analysis.risk.max(60);
    let mut d = Detection::new(
        Category::AntiBot,
        "unauthorized_bot",
        "Unauthorized bot added",
        format!(
            "Bot \"{}\" is not on the allowlist and the server requires approval for new bots. Permission risk: {}/100 ({}).",
            input.bot_name, analysis.risk, analysis.level.as_str()
        ),
    )
    .severity(severity)
    .confidence(0.9)
    .risk(risk);
    for e in evidence {
        d = d.evidence(e);
    }
    if policy.notify_admins {
        d = d.respond(ResponseAction::NotifyAdmins {
            message: format!(
                "Unauthorized bot \"{}\" (<@{}>) was added. Approval is required by policy.",
                input.bot_name, input.bot_user_id
            ),
        });
    }
    let reason = format!("Unauthorized bot \"{}\": approval required", input.bot_name);
    match policy.on_unauthorized {
        UnauthorizedBotAction::Kick => {
            d = d.respond(ResponseAction::Kick { reason });
            d = d.blocked(true);
        }
        UnauthorizedBotAction::Quarantine => {
            d = d.respond(ResponseAction::Quarantine { reason });
        }
        UnauthorizedBotAction::Notify => {
            d = d.respond(ResponseAction::Review);
        }
    }
    d = d.respond(ResponseAction::CreateIncident {
        title: "Unauthorized bot added".into(),
    });
    Some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perms(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn allowlisted_bot_passes() {
        let policy = AntiBotPolicy {
            allowlist_user_ids: vec![77],
            ..Default::default()
        };
        let input = BotInput {
            bot_user_id: 77,
            bot_name: "Trusted",
            permissions: &perms(&["ADMINISTRATOR"]),
            added_by: Some(1),
        };
        assert!(evaluate_bot_addition(&policy, &input).is_none());
    }

    #[test]
    fn unauthorized_bot_kick_policy_blocks() {
        let policy = AntiBotPolicy {
            on_unauthorized: UnauthorizedBotAction::Kick,
            ..Default::default()
        };
        let input = BotInput {
            bot_user_id: 5,
            bot_name: "BadBot",
            permissions: &perms(&["MANAGE_ROLES", "MANAGE_CHANNELS", "BAN_MEMBERS"]),
            added_by: Some(9),
        };
        let d = evaluate_bot_addition(&policy, &input).expect("detection");
        assert_eq!(d.kind, "unauthorized_bot");
        assert!(d.blocked);
        assert!(d
            .recommended
            .iter()
            .any(|a| matches!(a, ResponseAction::Kick { .. })));
        assert!(d.risk_score >= 70);
    }

    #[test]
    fn notify_policy_never_removes() {
        let policy = AntiBotPolicy::default();
        let input = BotInput {
            bot_user_id: 5,
            bot_name: "NewBot",
            permissions: &perms(&[]),
            added_by: None,
        };
        let d = evaluate_bot_addition(&policy, &input).expect("detection");
        assert!(!d.blocked);
        assert!(!d
            .recommended
            .iter()
            .any(|a| matches!(a, ResponseAction::Kick { .. })));
    }

    #[test]
    fn no_approval_policy_only_alerts_for_danger() {
        let policy = AntiBotPolicy {
            require_approval: false,
            ..Default::default()
        };
        let safe = BotInput {
            bot_user_id: 5,
            bot_name: "Safe",
            permissions: &perms(&["SEND_MESSAGES", "VIEW_CHANNEL"]),
            added_by: None,
        };
        assert!(evaluate_bot_addition(&policy, &safe).is_none());
        let risky = BotInput {
            bot_user_id: 6,
            bot_name: "Risky",
            permissions: &perms(&["ADMINISTRATOR"]),
            added_by: None,
        };
        let d = evaluate_bot_addition(&policy, &risky).expect("detection");
        assert_eq!(d.kind, "bot_dangerous_permissions");
        assert!(!d.recommended.iter().any(|a| matches!(
            a,
            ResponseAction::Kick { .. } | ResponseAction::Quarantine { .. }
        )));
    }

    #[test]
    fn permission_analysis_combinations() {
        let a = analyze_permissions(
            &AntiBotPolicy::default(),
            &perms(&["MANAGE_ROLES", "MANAGE_CHANNELS", "SEND_MESSAGES"]),
        );
        assert_eq!(a.dangerous.len(), 2);
        assert!(a
            .combinations
            .iter()
            .any(|c| c.contains("Manage Roles + Manage Channels")));
        assert!(a.risk >= 50);
    }
}
