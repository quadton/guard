//! Anti-spam: flooding, duplicate messages, mention spam, link/invite spam,
//! attachment spam, emoji spam and shouty caps. Supports per-channel overrides,
//! role/channel exemptions and repeat-offender escalation.

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use guard_core::policy::AntiSpamPolicy;
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};

use crate::text;
use crate::url;

const HISTORY_RETENTION_SECS: u64 = 600;

#[derive(Clone, Debug)]
pub struct SpamMessage {
    pub at: DateTime<Utc>,
    pub canonical: String,
    pub has_link: bool,
    pub has_invite: bool,
    pub attachments: u32,
}

#[derive(Default)]
pub struct SpamTracker {
    messages: HashMap<i64, VecDeque<SpamMessage>>,
    warnings: HashMap<i64, VecDeque<DateTime<Utc>>>,
}

impl SpamTracker {
    pub fn record(&mut self, user_id: i64, msg: SpamMessage) {
        let cutoff = msg.at - Duration::seconds(HISTORY_RETENTION_SECS as i64);
        let q = self.messages.entry(user_id).or_default();
        while q.front().is_some_and(|m| m.at < cutoff) {
            q.pop_front();
        }
        q.push_back(msg);
    }

    pub fn record_warning(&mut self, user_id: i64, at: DateTime<Utc>) {
        self.warnings.entry(user_id).or_default().push_back(at);
    }

    pub fn warnings_in_window(&self, user_id: i64, now: DateTime<Utc>, hours: u32) -> u32 {
        let cutoff = now - Duration::hours(hours.max(1) as i64);
        self.warnings
            .get(&user_id)
            .map(|q| q.iter().filter(|at| **at >= cutoff && **at <= now).count() as u32)
            .unwrap_or(0)
    }

    fn messages_in_window(&self, user_id: i64, now: DateTime<Utc>, secs: u64) -> Vec<&SpamMessage> {
        let cutoff = now - Duration::seconds(secs as i64);
        self.messages
            .get(&user_id)
            .map(|q| q.iter().filter(|m| m.at >= cutoff && m.at <= now).collect())
            .unwrap_or_default()
    }

    pub fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now - Duration::seconds(HISTORY_RETENTION_SECS as i64);
        for q in self.messages.values_mut() {
            while q.front().is_some_and(|m| m.at < cutoff) {
                q.pop_front();
            }
        }
        self.messages.retain(|_, q| !q.is_empty());
        let warn_cutoff = now - Duration::days(7);
        for q in self.warnings.values_mut() {
            while q.front().is_some_and(|at| *at < warn_cutoff) {
                q.pop_front();
            }
        }
        self.warnings.retain(|_, q| !q.is_empty());
    }
}

pub struct SpamInput<'a> {
    pub user_id: i64,
    pub channel_id: i64,
    pub content: &'a str,
    pub author_roles: &'a [i64],
    pub attachments: u32,
}

fn has_discord_invite(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("discord.gg/")
        || lower.contains("discord.com/invite/")
        || lower.contains("discordapp.com/invite/")
        || lower.contains("discord.me/")
}

/// Records the message and evaluates it. Returns a detection when spam is found.
pub fn evaluate_spam(
    policy: &AntiSpamPolicy,
    tracker: &mut SpamTracker,
    input: &SpamInput<'_>,
    now: DateTime<Utc>,
) -> Option<Detection> {
    if !policy.effective_enabled(input.channel_id) {
        return None;
    }
    if input
        .author_roles
        .iter()
        .any(|r| policy.exempt_roles.contains(r))
    {
        return None;
    }
    let ov = policy.override_for(input.channel_id);
    let max_messages = ov
        .and_then(|o| o.max_messages)
        .unwrap_or(policy.max_messages)
        .max(1);
    let window = ov
        .and_then(|o| o.window_seconds)
        .unwrap_or(policy.window_seconds)
        .clamp(1, 600);
    let mention_limit = ov
        .and_then(|o| o.mention_limit)
        .unwrap_or(policy.mention_limit);

    let canonical = text::canonical_message(input.content);
    let has_link = !url::extract_urls(input.content).is_empty();
    let has_invite = has_discord_invite(input.content);
    tracker.record(
        input.user_id,
        SpamMessage {
            at: now,
            canonical: canonical.clone(),
            has_link,
            has_invite,
            attachments: input.attachments,
        },
    );

    let recent = tracker.messages_in_window(input.user_id, now, window);
    let message_count = recent.len();
    let dup_window = policy.duplicate_window_seconds.clamp(window, 3600);
    let dup_cutoff = now - Duration::seconds(dup_window as i64);
    let dup_count = if canonical.is_empty() {
        0
    } else {
        recent
            .iter()
            .filter(|m| m.at >= dup_cutoff && m.canonical == canonical)
            .count()
    };
    let link_count = recent.iter().filter(|m| m.has_link).count();
    let invite_count = recent.iter().filter(|m| m.has_invite).count();
    let attachment_count: u32 = recent.iter().map(|m| m.attachments).sum();

    let (users, roles, everyone) = text::count_mentions(input.content);
    let effective_mentions = users + roles + everyone.saturating_mul(mention_limit.max(1));
    let (caps, letters) = text::caps_ratio(input.content);
    let emoji = text::count_emoji(input.content);

    let flood = message_count >= max_messages as usize;
    let duplicates =
        policy.duplicate_threshold > 0 && dup_count >= policy.duplicate_threshold as usize;
    let mention_spam = mention_limit > 0 && effective_mentions > mention_limit;
    let link_spam = policy.link_limit > 0 && link_count >= policy.link_limit as usize;
    let invite_spam = policy.invite_limit > 0 && invite_count >= policy.invite_limit as usize;
    let attachment_spam =
        policy.attachment_limit > 0 && attachment_count >= policy.attachment_limit;
    let caps_signal = policy.caps_ratio > 0.0
        && policy.caps_ratio < 1.0
        && letters >= policy.caps_min_length.max(1) as usize
        && caps >= policy.caps_ratio;
    let emoji_spam = policy.emoji_limit > 0 && emoji > policy.emoji_limit;

    // Caps and emoji only reinforce stronger signals; on their own they cause
    // too many false positives.
    let primary =
        flood || duplicates || mention_spam || link_spam || invite_spam || attachment_spam;
    if !primary {
        return None;
    }

    let mut score = 0u32;
    if flood {
        score += 35;
    }
    if duplicates {
        score += 20;
    }
    if mention_spam {
        score += 20;
    }
    if invite_spam {
        score += 15;
    }
    if link_spam {
        score += 10;
    }
    if attachment_spam {
        score += 10;
    }
    if caps_signal {
        score += 8;
    }
    if emoji_spam {
        score += 8;
    }
    let score = score.min(100) as u8;

    let signals = [
        flood,
        duplicates,
        mention_spam,
        link_spam,
        invite_spam,
        attachment_spam,
    ]
    .iter()
    .filter(|b| **b)
    .count();
    let prior_warnings = tracker.warnings_in_window(input.user_id, now, policy.repeat_decay_hours);
    let escalate_after = policy.escalate_after.max(1);
    let repeat_offender = prior_warnings + 1 >= escalate_after;
    let severe = score >= 55 || message_count >= max_messages as usize * 2;
    let timeout_minutes = (policy.timeout_minutes.max(1) as u64
        * (1 + prior_warnings as u64 / escalate_after as u64))
        .min(1440) as u32;

    let (kind, title) = if flood {
        ("message_flood", "Message flooding")
    } else if duplicates {
        ("duplicate_spam", "Repeated duplicate messages")
    } else if mention_spam {
        ("mention_spam", "Mention spam")
    } else if invite_spam {
        ("invite_spam", "Discord invite spam")
    } else if link_spam {
        ("link_spam", "Link spam")
    } else {
        ("attachment_spam", "Attachment spam")
    };

    let mut severity = if severe || repeat_offender {
        Severity::High
    } else {
        Severity::Medium
    };
    if score >= 75 && repeat_offender {
        severity = Severity::Critical;
    }
    let confidence = (0.6
        + 0.08 * (signals.saturating_sub(1)) as f32
        + if repeat_offender { 0.05 } else { 0.0 })
    .min(0.95);

    let mut reason = format!("{message_count} message(s) in {window}s (limit {max_messages})");
    if duplicates {
        reason.push_str(&format!(
            "; {dup_count} identical message(s) within {dup_window}s"
        ));
    }
    if mention_spam {
        reason.push_str(&format!(
            "; {effective_mentions} mentions (limit {mention_limit})"
        ));
    }
    if link_spam {
        reason.push_str(&format!("; {link_count} messages with links"));
    }
    if invite_spam {
        reason.push_str(&format!("; {invite_count} Discord invite(s)"));
    }
    if attachment_spam {
        reason.push_str(&format!("; {attachment_count} attachment(s)"));
    }
    if caps_signal {
        reason.push_str(&format!("; {:.0}% capital letters", caps * 100.0));
    }
    if emoji_spam {
        reason.push_str(&format!("; {emoji} emoji"));
    }
    if prior_warnings > 0 {
        reason.push_str(&format!("; {prior_warnings} prior warning(s)"));
    }

    let mut d = Detection::new(Category::AntiSpam, kind, title, reason)
        .severity(severity)
        .confidence(confidence)
        .risk(score)
        .user(input.user_id)
        .channel(input.channel_id)
        .evidence(Evidence::new(
            "message_rate",
            format!("{message_count} messages in {window}s, limit {max_messages}"),
        ))
        .evidence(Evidence::new(
            "signals",
            format!("{signals} independent spam signal(s) fired"),
        ));
    if duplicates {
        d = d.evidence(Evidence::new(
            "duplicates",
            format!(
                "{dup_count} identical messages within {dup_window}s (threshold {})",
                policy.duplicate_threshold
            ),
        ));
    }
    if mention_spam {
        d = d.evidence(Evidence::new(
            "mentions",
            format!("{effective_mentions} mentions (limit {mention_limit})"),
        ));
    }
    if prior_warnings > 0 {
        d = d.evidence(Evidence::new(
            "repeat_offender",
            format!(
                "{prior_warnings} warning(s) in the last {}h",
                policy.repeat_decay_hours
            ),
        ));
    }

    if policy.delete_messages {
        d = d.respond(ResponseAction::DeleteMessages {
            count: Some(message_count.min(50) as u32),
            channel_id: Some(input.channel_id),
        });
    }
    if policy.warn_on_first || repeat_offender {
        d = d.respond(ResponseAction::Warn {
            reason: format!("Spam detected: {title}"),
        });
    }
    if severe || repeat_offender {
        d = d.respond(ResponseAction::Timeout {
            duration_minutes: timeout_minutes,
            reason: format!("Spam detected: {title}"),
        });
    }
    if prior_warnings >= escalate_after * 3 {
        d = d.respond(ResponseAction::Quarantine {
            reason: "Repeated spam after multiple warnings".into(),
        });
    }
    d = d.respond(ResponseAction::NotifyAdmins {
        message: format!(
            "Spam blocked from <@{}> in <#{}>: {title}.",
            input.user_id, input.channel_id
        ),
    });
    Some(d.blocked(policy.delete_messages || severe || repeat_offender))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(user: i64, content: &'a str, roles: &'a [i64]) -> SpamInput<'a> {
        SpamInput {
            user_id: user,
            channel_id: 10,
            content,
            author_roles: roles,
            attachments: 0,
        }
    }

    #[test]
    fn flood_is_detected_and_messages_deleted() {
        let now = Utc::now();
        let mut t = SpamTracker::default();
        let policy = AntiSpamPolicy::default();
        let mut last = None;
        for i in 0..10 {
            last = evaluate_spam(
                &policy,
                &mut t,
                &input(1, &format!("message number {i}"), &[]),
                now - Duration::seconds(10 - i),
            );
        }
        let d = last.expect("detection");
        assert_eq!(d.kind, "message_flood");
        assert!(d
            .recommended
            .iter()
            .any(|a| matches!(a, ResponseAction::DeleteMessages { .. })));
        assert!(d
            .recommended
            .iter()
            .any(|a| matches!(a, ResponseAction::Timeout { .. })));
    }

    #[test]
    fn duplicate_messages_detected() {
        let now = Utc::now();
        let mut t = SpamTracker::default();
        let policy = AntiSpamPolicy::default();
        let mut last = None;
        for i in 0..3 {
            last = evaluate_spam(
                &policy,
                &mut t,
                &input(2, "Buy cheap coins now", &[]),
                now - Duration::seconds(3 - i),
            );
        }
        let d = last.expect("detection");
        assert_eq!(d.kind, "duplicate_spam");
    }

    #[test]
    fn exempt_roles_and_normal_chat_pass() {
        let now = Utc::now();
        let mut t = SpamTracker::default();
        let mut policy = AntiSpamPolicy::default();
        policy.exempt_roles = vec![99];
        assert!(evaluate_spam(&policy, &mut t, &input(3, "hello everyone", &[99]), now).is_none());
        let mut last = None;
        for i in 0..8 {
            last = evaluate_spam(
                &policy,
                &mut t,
                &input(4, &format!("normal chat {i}"), &[]),
                now - Duration::seconds((8 - i) * 15),
            );
        }
        assert!(last.is_none());
    }

    #[test]
    fn mention_spam_detected() {
        let now = Utc::now();
        let mut t = SpamTracker::default();
        let policy = AntiSpamPolicy::default();
        let d = evaluate_spam(
            &policy,
            &mut t,
            &input(5, "<@1> <@2> <@3> <@4> <@5> <@6> <@7> hi", &[]),
            now,
        )
        .expect("detection");
        assert_eq!(d.kind, "mention_spam");
    }

    #[test]
    fn repeat_offender_escalates_timeout() {
        let now = Utc::now();
        let mut t = SpamTracker::default();
        let policy = AntiSpamPolicy {
            escalate_after: 2,
            timeout_minutes: 5,
            ..Default::default()
        };
        for _ in 0..3 {
            t.record_warning(6, now - Duration::minutes(5));
        }
        let mut last = None;
        for i in 0..5 {
            last = evaluate_spam(
                &policy,
                &mut t,
                &input(6, &format!("flood {i}"), &[]),
                now - Duration::seconds(5 - i),
            );
        }
        let d = last.expect("detection");
        assert_eq!(d.severity, Severity::High);
        let timeout = d
            .recommended
            .iter()
            .find_map(|a| match a {
                ResponseAction::Timeout {
                    duration_minutes, ..
                } => Some(*duration_minutes),
                _ => None,
            })
            .unwrap();
        assert!(timeout > policy.timeout_minutes);
    }
}
