//! Anti-nuke: correlates audit-log entries into per-actor action counters and
//! flags destructive administrative bursts and changes to protected resources.
//! Trusted administrators, the guild owner and Guard itself are never flagged.

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use guard_core::policy::{AntiNukePolicy, NukeActionKind};
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};

#[derive(Clone, Debug)]
pub struct NukeAction {
    pub actor_id: i64,
    pub kind: NukeActionKind,
    pub target_id: Option<i64>,
    pub target_label: Option<String>,
    /// True when the target is a registered protected resource.
    pub protected: bool,
    pub at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ActorTrust {
    pub is_owner: bool,
    pub is_trusted_admin: bool,
    pub is_bot: bool,
    pub is_self: bool,
}

#[derive(Default)]
pub struct NukeTracker {
    actions: HashMap<i64, VecDeque<NukeAction>>,
}

impl NukeTracker {
    pub fn record(&mut self, action: NukeAction, retention_secs: u64) {
        let cutoff = action.at - Duration::seconds(retention_secs as i64);
        let queue = self.actions.entry(action.actor_id).or_default();
        while queue.front().is_some_and(|a| a.at < cutoff) {
            queue.pop_front();
        }
        queue.push_back(action);
    }

    /// Count of actions of `kind` by `actor_id` inside the window ending at `at`.
    pub fn count(
        &self,
        actor_id: i64,
        kind: NukeActionKind,
        at: DateTime<Utc>,
        window_secs: u64,
    ) -> usize {
        let cutoff = at - Duration::seconds(window_secs as i64);
        self.actions
            .get(&actor_id)
            .map(|q| {
                q.iter()
                    .filter(|a| a.kind == kind && a.at >= cutoff && a.at <= at)
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn prune(&mut self, now: DateTime<Utc>, retention_secs: u64) {
        let cutoff = now - Duration::seconds(retention_secs as i64);
        for q in self.actions.values_mut() {
            while q.front().is_some_and(|a| a.at < cutoff) {
                q.pop_front();
            }
        }
        self.actions.retain(|_, q| !q.is_empty());
    }

    pub fn actor_count(&self) -> usize {
        self.actions.len()
    }
}

/// Actions against a protected resource that are considered destructive.
fn is_destructive(kind: NukeActionKind) -> bool {
    matches!(
        kind,
        NukeActionKind::ChannelDelete
            | NukeActionKind::ChannelCreate
            | NukeActionKind::RoleDelete
            | NukeActionKind::RoleCreate
            | NukeActionKind::MemberBan
            | NukeActionKind::MemberKick
            | NukeActionKind::WebhookChange
            | NukeActionKind::PermissionChange
    )
}

/// Evaluates one audit-log action. `tracker.record` must already include the
/// current action so counts include it.
pub fn evaluate_nuke(
    policy: &AntiNukePolicy,
    tracker: &NukeTracker,
    action: &NukeAction,
    trust: &ActorTrust,
) -> Option<Detection> {
    if !policy.enabled || trust.is_self || trust.is_trusted_admin || trust.is_owner {
        return None;
    }
    if trust.is_bot && policy.ignore_bots {
        return None;
    }
    if action.kind == NukeActionKind::ProtectedResource {
        return None;
    }

    let window = policy.window_seconds.clamp(5, 3600);
    let count = tracker.count(action.actor_id, action.kind, action.at, window);
    let limit = policy.thresholds.limit(action.kind) as usize;

    let protected_hit = action.protected && is_destructive(action.kind);
    let threshold_hit = limit > 0 && count >= limit;
    if !protected_hit && !threshold_hit {
        return None;
    }

    let target = action
        .target_label
        .clone()
        .or_else(|| action.target_id.map(|t| t.to_string()))
        .unwrap_or_else(|| "unknown".into());
    let mut evidence = vec![Evidence::new(
        "audit_actions",
        format!(
            "{} performed {} {} action(s) in {window}s",
            action.actor_id,
            count,
            action.kind.label()
        ),
    )
    .with_data(serde_json::json!({
        "actor_id": action.actor_id,
        "count": count,
        "window_seconds": window,
        "threshold": limit,
        "action": format!("{:?}", action.kind),
    }))];

    let (kind, title, severity, confidence) = if protected_hit && count < limit.max(1) {
        evidence.push(Evidence::new(
            "protected_resource",
            format!("Target \"{target}\" is a protected resource"),
        ));
        (
            "protected_resource_targeted",
            format!("Protected resource modified: {}", action.kind.label()),
            Severity::High,
            0.82,
        )
    } else {
        evidence.push(Evidence::new(
            "protected_resource",
            format!(
                "Target \"{target}\"{}",
                if action.protected {
                    " is protected"
                } else {
                    ""
                }
            ),
        ));
        let severe = count >= limit.saturating_mul(2).max(limit + 1)
            || (protected_hit && count >= limit)
            || (matches!(
                action.kind,
                NukeActionKind::ChannelDelete
                    | NukeActionKind::RoleDelete
                    | NukeActionKind::MemberBan
            ) && count >= limit);
        let severity = if severe {
            Severity::High
        } else {
            Severity::Medium
        };
        let confidence = (0.65 + 0.05 * count.saturating_sub(limit) as f32).min(0.95);
        let slug = match action.kind {
            NukeActionKind::ChannelDelete => "mass_channel_delete",
            NukeActionKind::ChannelCreate => "mass_channel_create",
            NukeActionKind::RoleDelete => "mass_role_delete",
            NukeActionKind::RoleCreate => "mass_role_create",
            NukeActionKind::MemberBan => "mass_ban",
            NukeActionKind::MemberKick => "mass_kick",
            NukeActionKind::WebhookChange => "webhook_manipulation",
            NukeActionKind::PermissionChange => "permission_abuse",
            NukeActionKind::BotAdd => "mass_bot_add",
            NukeActionKind::IntegrationChange => "integration_change",
            NukeActionKind::ProtectedResource => "protected_resource",
        };
        (
            slug,
            format!(
                "Suspicious administrative activity: {}",
                action.kind.label()
            ),
            severity,
            confidence,
        )
    };

    let reason =
        format!(
        "{} performed {count} {} action(s) within {window} seconds (configured limit {limit}).{}",
        if trust.is_bot { "A bot" } else { "An administrator" },
        action.kind.label(),
        if protected_hit { " A protected resource was targeted." } else { "" }
    );

    let mut d = Detection::new(Category::AntiNuke, kind, title, reason)
        .severity(severity)
        .confidence(confidence)
        .risk((40 + severity.weight() * 15).min(95) as u8)
        .user(action.actor_id);
    for e in evidence {
        d = d.evidence(e);
    }

    d = d.respond(ResponseAction::NotifyAdmins {
        message: format!(
            "Anti-nuke alert: {} action by <@{}>. Automatic containment was applied.",
            action.kind.label(),
            action.actor_id
        ),
    });
    if policy.notify_only {
        d = d.respond(ResponseAction::Review);
    } else {
        // Empty role_ids means: the bot resolves every role below its own
        // highest role that carries dangerous permissions and is not protected.
        d = d.respond(ResponseAction::StripRoles {
            role_ids: Vec::new(),
            reason: format!("Automatic containment for {}", action.kind.label()),
        });
        if policy.lockdown_on_containment {
            d = d.respond(ResponseAction::Lockdown {
                duration_minutes: 15,
            });
        }
    }
    if !policy.notify_only {
        d = d.respond(ResponseAction::CreateIncident {
            title: "Destructive administrative activity".into(),
        });
    }
    Some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn act(actor: i64, kind: NukeActionKind, now: DateTime<Utc>, protected: bool) -> NukeAction {
        NukeAction {
            actor_id: actor,
            kind,
            target_id: Some(42),
            target_label: Some("#general".into()),
            protected,
            at: now,
        }
    }

    #[test]
    fn mass_channel_delete_triggers_and_trusted_is_ignored() {
        let now = Utc::now();
        let mut t = NukeTracker::default();
        let mut last = None;
        for i in 0..3 {
            let a = act(
                7,
                NukeActionKind::ChannelDelete,
                now - Duration::seconds(2 - i),
                false,
            );
            t.record(a.clone(), 600);
            last = Some(a);
        }
        let last = last.unwrap();
        let d = evaluate_nuke(
            &AntiNukePolicy::default(),
            &t,
            &last,
            &ActorTrust::default(),
        )
        .expect("detection");
        assert_eq!(d.kind, "mass_channel_delete");
        assert!(d
            .recommended
            .iter()
            .any(|r| matches!(r, ResponseAction::StripRoles { .. })));
        let trusted = ActorTrust {
            is_trusted_admin: true,
            ..Default::default()
        };
        assert!(evaluate_nuke(&AntiNukePolicy::default(), &t, &last, &trusted).is_none());
        let owner = ActorTrust {
            is_owner: true,
            ..Default::default()
        };
        assert!(evaluate_nuke(&AntiNukePolicy::default(), &t, &last, &owner).is_none());
    }

    #[test]
    fn single_action_below_threshold_is_not_flagged() {
        let now = Utc::now();
        let mut t = NukeTracker::default();
        let a = act(9, NukeActionKind::MemberKick, now, false);
        t.record(a.clone(), 600);
        assert!(
            evaluate_nuke(&AntiNukePolicy::default(), &t, &a, &ActorTrust::default()).is_none()
        );
    }

    #[test]
    fn protected_resource_is_flagged_immediately() {
        let now = Utc::now();
        let mut t = NukeTracker::default();
        let a = act(9, NukeActionKind::ChannelDelete, now, true);
        t.record(a.clone(), 600);
        let d = evaluate_nuke(&AntiNukePolicy::default(), &t, &a, &ActorTrust::default())
            .expect("detection");
        assert_eq!(d.kind, "protected_resource_targeted");
    }

    #[test]
    fn window_expires_old_actions() {
        let now = Utc::now();
        let mut t = NukeTracker::default();
        t.record(
            act(
                1,
                NukeActionKind::ChannelDelete,
                now - Duration::seconds(120),
                false,
            ),
            600,
        );
        t.record(
            act(
                1,
                NukeActionKind::ChannelDelete,
                now - Duration::seconds(100),
                false,
            ),
            600,
        );
        let a = act(1, NukeActionKind::ChannelDelete, now, false);
        t.record(a.clone(), 600);
        assert_eq!(t.count(1, NukeActionKind::ChannelDelete, now, 60), 1);
        assert!(
            evaluate_nuke(&AntiNukePolicy::default(), &t, &a, &ActorTrust::default()).is_none()
        );
    }
}
