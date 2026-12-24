//! Moderation helpers: canonical action names and customizable punishment
//! escalation driven by prior offense counts.

use guard_core::policy::{EscalationStep, ModerationPolicy};

/// Canonical moderation actions stored in `moderation_cases.action`.
pub const ACTIONS: [&str; 15] = [
    "ban",
    "unban",
    "kick",
    "timeout",
    "untimeout",
    "warn",
    "purge",
    "softban",
    "lock",
    "unlock",
    "slowmode",
    "nickname",
    "role",
    "quarantine",
    "unquarantine",
];

/// Maps user input aliases to a canonical action name.
pub fn canonical_action(input: &str) -> Option<&'static str> {
    let s = input.trim().to_ascii_lowercase();
    Some(match s.as_str() {
        "ban" => "ban",
        "unban" => "unban",
        "kick" => "kick",
        "timeout" | "mute" => "timeout",
        "untimeout" | "unmute" | "remove_timeout" => "untimeout",
        "warn" | "warning" => "warn",
        "purge" | "clear" => "purge",
        "softban" => "softban",
        "lock" | "lock_channel" => "lock",
        "unlock" | "unlock_channel" => "unlock",
        "slowmode" => "slowmode",
        "nickname" | "nick" => "nickname",
        "role" | "roles" | "role_add" | "role_remove" => "role",
        "quarantine" => "quarantine",
        "unquarantine" => "unquarantine",
        _ => return None,
    })
}

/// Actions that count as an "offense" for escalation purposes.
pub fn is_offense(action: &str) -> bool {
    matches!(
        action,
        "warn" | "timeout" | "kick" | "ban" | "softban" | "quarantine"
    )
}

/// Returns the escalation step that fires when a member reaches
/// `offense_number` offenses. Steps with `after_offenses <= offense_number` are
/// considered; the highest matching one wins. Only one step fires per offense
/// (use exact thresholds in policy).
pub fn escalation_for(policy: &ModerationPolicy, offense_number: u32) -> Option<&EscalationStep> {
    if !policy.escalation_enabled || offense_number == 0 {
        return None;
    }
    policy
        .escalation_steps
        .iter()
        .filter(|s| s.after_offenses == offense_number)
        .max_by_key(|s| s.after_offenses)
}

/// Validates an escalation policy. Returns a description of the first problem.
pub fn validate_escalation(policy: &ModerationPolicy) -> Result<(), String> {
    if policy.escalation_steps.len() > 10 {
        return Err("at most 10 escalation steps are allowed".into());
    }
    let mut seen: Vec<u32> = Vec::new();
    for (i, step) in policy.escalation_steps.iter().enumerate() {
        if step.after_offenses == 0 || step.after_offenses > 100 {
            return Err(format!(
                "step {}: after_offenses must be between 1 and 100",
                i + 1
            ));
        }
        if seen.contains(&step.after_offenses) {
            return Err(format!(
                "step {}: duplicate threshold {} offenses",
                i + 1,
                step.after_offenses
            ));
        }
        seen.push(step.after_offenses);
        match step.action.as_str() {
            "timeout" => {
                let d = step.duration_minutes.unwrap_or(0);
                if d == 0 || d > 40_320 {
                    return Err(format!(
                        "step {}: timeout duration must be between 1 and 40320 minutes",
                        i + 1
                    ));
                }
            }
            "kick" | "ban" => {}
            other => {
                return Err(format!(
                    "step {}: unsupported escalation action \"{other}\" (use timeout, kick or ban)",
                    i + 1
                ))
            }
        }
    }
    if policy.escalation_window_days == 0 || policy.escalation_window_days > 3650 {
        return Err("escalation_window_days must be between 1 and 3650".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_actions_and_aliases() {
        assert_eq!(canonical_action("Mute"), Some("timeout"));
        assert_eq!(canonical_action("unmute"), Some("untimeout"));
        assert_eq!(canonical_action("nope"), None);
        assert!(is_offense("warn"));
        assert!(!is_offense("purge"));
    }

    #[test]
    fn escalation_fires_at_thresholds() {
        let p = ModerationPolicy::default();
        assert!(escalation_for(&p, 1).is_none());
        let s2 = escalation_for(&p, 2).expect("step");
        assert_eq!(s2.action, "timeout");
        assert_eq!(s2.duration_minutes, Some(60));
        let s3 = escalation_for(&p, 3).expect("step");
        assert_eq!(s3.duration_minutes, Some(1440));
        assert!(escalation_for(&p, 4).is_none());
        let mut disabled = p.clone();
        disabled.escalation_enabled = false;
        assert!(escalation_for(&disabled, 2).is_none());
    }

    #[test]
    fn validation_rejects_bad_steps() {
        let mut p = ModerationPolicy::default();
        assert!(validate_escalation(&p).is_ok());
        p.escalation_steps.push(EscalationStep {
            after_offenses: 2,
            action: "timeout".into(),
            duration_minutes: Some(5),
        });
        assert!(validate_escalation(&p).is_err());
        let mut p2 = ModerationPolicy::default();
        p2.escalation_steps[0].action = "banish".into();
        assert!(validate_escalation(&p2).is_err());
    }
}
