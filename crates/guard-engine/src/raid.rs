//! Anti-raid: detects join floods, coordinated young-account waves, mass bot
//! joins, join/leave churn and similar-account patterns. The evaluator also
//! deliberately distinguishes legitimate growth spikes (many established
//! accounts, no bots, no churn) from attacks.

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use guard_core::policy::AntiRaidPolicy;
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};

#[derive(Clone, Debug)]
pub struct JoinRecord {
    pub user_id: i64,
    pub username: String,
    pub account_age_days: i64,
    pub is_bot: bool,
    pub has_avatar: bool,
    pub joined_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RaidLevel {
    None,
    Suspicious,
    Raid,
    Severe,
}

impl RaidLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            RaidLevel::None => "none",
            RaidLevel::Suspicious => "suspicious",
            RaidLevel::Raid => "raid",
            RaidLevel::Severe => "severe",
        }
    }
}

#[derive(Default)]
pub struct RaidTracker {
    joins: VecDeque<JoinRecord>,
    /// Leave events by users who joined recently (join/leave churn).
    churn: VecDeque<(i64, DateTime<Utc>)>,
    last_join_at: Option<DateTime<Utc>>,
}

impl RaidTracker {
    pub fn record_join(&mut self, record: JoinRecord) {
        self.last_join_at = Some(record.joined_at);
        self.joins.push_back(record);
    }

    pub fn record_leave(&mut self, user_id: i64, at: DateTime<Utc>) {
        let joined_recently = self.joins.iter().rev().any(|j| j.user_id == user_id);
        if joined_recently {
            self.churn.push_back((user_id, at));
        }
    }

    /// Drops records older than `max_age_secs` at `now`.
    pub fn prune(&mut self, now: DateTime<Utc>, max_age_secs: u64) {
        let cutoff = now - Duration::seconds(max_age_secs as i64);
        while self.joins.front().is_some_and(|j| j.joined_at < cutoff) {
            self.joins.pop_front();
        }
        while self.churn.front().is_some_and(|(_, at)| *at < cutoff) {
            self.churn.pop_front();
        }
    }

    pub fn joins_in_window(&self, now: DateTime<Utc>, window_secs: u64) -> Vec<&JoinRecord> {
        let cutoff = now - Duration::seconds(window_secs as i64);
        self.joins
            .iter()
            .filter(|j| j.joined_at >= cutoff && j.joined_at <= now)
            .collect()
    }

    pub fn churn_in_window(&self, now: DateTime<Utc>, window_secs: u64) -> usize {
        let cutoff = now - Duration::seconds(window_secs as i64);
        let mut users: Vec<i64> = self
            .churn
            .iter()
            .filter(|(_, at)| *at >= cutoff && *at <= now)
            .map(|(u, _)| *u)
            .collect();
        users.sort_unstable();
        users.dedup();
        users.len()
    }

    pub fn last_join_at(&self) -> Option<DateTime<Utc>> {
        self.last_join_at
    }

    pub fn len(&self) -> usize {
        self.joins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.joins.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct RaidAssessment {
    pub level: RaidLevel,
    pub score: u8,
    pub confidence: f32,
    pub joins_in_window: usize,
    pub young_accounts: usize,
    pub bot_joins: usize,
    pub churn: usize,
    pub detections: Vec<Detection>,
    /// Recommended responses shared by the whole raid event.
    pub recommended: Vec<ResponseAction>,
    /// Members that should be held in quarantine while the raid is active.
    pub quarantine_user_ids: Vec<i64>,
}

impl Default for RaidAssessment {
    fn default() -> Self {
        Self {
            level: RaidLevel::None,
            score: 0,
            confidence: 0.0,
            joins_in_window: 0,
            young_accounts: 0,
            bot_joins: 0,
            churn: 0,
            detections: Vec::new(),
            recommended: Vec::new(),
            quarantine_user_ids: Vec::new(),
        }
    }
}

/// Generic name stems that legitimate members commonly share (`member_123`).
const GENERIC_NAME_BASES: &[&str] = &[
    "member",
    "user",
    "guest",
    "newmember",
    "account",
    "player",
    "person",
    "human",
    "test",
    "discord",
    "admin",
    "moderator",
    "staff",
    "friend",
    "gamer",
];

/// Groups accounts whose name is a shared stem plus a numeric suffix, e.g.
/// `raider0001`, `raider0002`. Generic stems are ignored to avoid flagging
/// legitimate member-123 style names.
fn clustered_usernames<'a>(joins: &[&'a JoinRecord]) -> Option<(usize, String)> {
    let mut groups: HashMap<String, usize> = HashMap::new();
    for j in joins {
        // Deliberately raw lowercase (not leet-normalised): digits here are real
        // numeric suffixes, not obfuscation.
        let norm = j.username.trim().to_ascii_lowercase();
        let trimmed =
            norm.trim_end_matches(|c: char| c.is_ascii_digit() || c == '_' || c == '-' || c == '.');
        let has_suffix = norm.len() > trimmed.len();
        let base: String = trimmed.chars().filter(|c| c.is_alphabetic()).collect();
        if base.chars().count() >= 5 && has_suffix && !GENERIC_NAME_BASES.contains(&base.as_str()) {
            *groups.entry(base).or_default() += 1;
        }
    }
    groups
        .into_iter()
        .filter(|(_, count)| *count >= 3)
        .max_by_key(|(_, count)| *count)
        .map(|(base, count)| (count, base))
}

/// Evaluates the current join state against the anti-raid policy.
pub fn evaluate_raid(
    policy: &AntiRaidPolicy,
    tracker: &RaidTracker,
    now: DateTime<Utc>,
) -> RaidAssessment {
    if !policy.enabled {
        return RaidAssessment::default();
    }
    let window = policy.window_seconds.clamp(5, 3600);
    let joins = tracker.joins_in_window(now, window);
    let count = joins.len();
    if count == 0 {
        return RaidAssessment::default();
    }

    let young_accounts = if policy.min_account_age_days > 0 {
        joins
            .iter()
            .filter(|j| j.account_age_days < policy.min_account_age_days as i64)
            .count()
    } else {
        0
    };
    let bot_joins = joins.iter().filter(|j| j.is_bot).count();
    let churn = tracker.churn_in_window(now, window);
    let young_ratio = young_accounts as f32 / count as f32;
    let cluster = clustered_usernames(&joins);

    let threshold = policy.join_threshold.max(1) as usize;
    let severe_count =
        ((policy.join_threshold.max(1) as f32) * policy.severe_multiplier.max(1.0)).ceil() as usize;

    let velocity = count >= threshold;
    let severe_velocity = count >= severe_count;
    let ratio_signal = policy.min_account_age_days > 0
        && count >= policy.min_joins_for_ratio.max(1) as usize
        && young_ratio >= policy.suspicious_join_ratio;
    let bot_signal =
        policy.bot_join_threshold > 0 && bot_joins >= policy.bot_join_threshold as usize;
    let churn_signal = policy.churn_threshold > 0 && churn >= policy.churn_threshold as usize;
    let pattern_signal = cluster.is_some();
    let coordinated = ratio_signal || bot_signal || churn_signal || pattern_signal;

    if !velocity && !coordinated {
        return RaidAssessment {
            joins_in_window: count,
            young_accounts,
            bot_joins,
            churn,
            ..Default::default()
        };
    }

    let mut score = 0f32;
    score += (35.0 * count as f32 / threshold as f32).min(40.0);
    if policy.min_account_age_days > 0 {
        score += young_ratio * 25.0;
    }
    if bot_signal {
        score += 15.0;
    }
    if churn_signal {
        score += 10.0;
    }
    if pattern_signal {
        score += 10.0;
    }
    let score = score.round().clamp(0.0, 100.0) as u8;

    let mut confidence: f32 = 0.45;
    if velocity {
        confidence += 0.12;
    }
    if ratio_signal {
        confidence += 0.2;
    }
    if bot_signal {
        confidence += 0.12;
    }
    if churn_signal {
        confidence += 0.08;
    }
    if pattern_signal {
        confidence += 0.13;
    }
    if !coordinated {
        confidence = 0.5;
    }
    let confidence = confidence.clamp(0.0, 0.97);

    let overwhelming = ratio_signal && velocity && (young_ratio >= 0.8 || bot_signal);
    let level = if (severe_velocity && (coordinated || young_ratio >= 0.3)) || overwhelming {
        RaidLevel::Severe
    } else if coordinated {
        RaidLevel::Raid
    } else if severe_velocity || velocity {
        RaidLevel::Suspicious
    } else {
        RaidLevel::None
    };

    let mut detections: Vec<Detection> = Vec::new();

    if velocity || severe_velocity {
        let evidence = vec![
            Evidence::new("join_velocity", format!("{count} joins in {window}s (threshold {threshold})"))
                .with_data(serde_json::json!({ "joins": count, "window_seconds": window, "threshold": threshold })),
            Evidence::new(
                "account_ages",
                format!("{young_accounts} of {count} accounts are younger than {} days", policy.min_account_age_days),
            )
            .with_data(serde_json::json!({ "young": young_accounts, "total": count, "young_ratio": young_ratio })),
        ];
        let legit_note = if coordinated {
            "Additional signals confirm coordinated behaviour."
        } else {
            "No coordinated signals were found; this may be legitimate growth and needs review before lock down."
        };
        let title = if severe_velocity {
            "Severe join spike detected"
        } else {
            "Join spike detected"
        };
        let reason = format!(
            "{count} members joined in {window} seconds, {} the configured threshold of {threshold}. {legit_note}",
            if velocity { "reaching" } else { "approaching" }
        );
        let mut d = Detection::new(Category::AntiRaid, "join_burst", title, reason)
            .severity(if severe_velocity {
                Severity::High
            } else {
                Severity::Medium
            })
            .confidence(if severe_velocity { 0.7 } else { 0.55 })
            .risk(score);
        for e in evidence {
            d = d.evidence(e);
        }
        detections.push(d);
    }

    if ratio_signal {
        let mut d = Detection::new(
            Category::AntiRaid,
            "young_account_wave",
            "Coordinated young-account wave",
            format!(
                "{young_accounts} of {count} recent joins ({:.0}%) are accounts younger than {} days; policy threshold is {:.0}%.",
                young_ratio * 100.0,
                policy.min_account_age_days,
                policy.suspicious_join_ratio * 100.0
            ),
        )
        .severity(if severe_velocity { Severity::Critical } else { Severity::High })
        .confidence(confidence)
        .risk(score)
        .evidence(Evidence::new("young_account_ratio", format!("{young_accounts}/{count} accounts below minimum age")));
        for j in joins
            .iter()
            .filter(|j| j.account_age_days < policy.min_account_age_days as i64)
        {
            d = d.evidence(
                Evidence::new("account", format!("{} ({} days old)", j.username, j.account_age_days))
                    .with_data(serde_json::json!({ "user_id": j.user_id, "account_age_days": j.account_age_days })),
            );
        }
        detections.push(d);
    }

    if bot_signal {
        let d = Detection::new(
            Category::AntiRaid,
            "mass_bot_join",
            "Mass bot joining",
            format!(
                "{bot_joins} bots joined in {window} seconds (threshold {}).",
                policy.bot_join_threshold
            ),
        )
        .severity(if bot_joins >= policy.bot_join_threshold as usize * 2 {
            Severity::Critical
        } else {
            Severity::High
        })
        .confidence(confidence.max(0.8))
        .risk(score.max(70))
        .evidence(Evidence::new(
            "bot_joins",
            format!("{bot_joins} bot accounts joined in the window"),
        ));
        detections.push(d);
    }

    if churn_signal {
        let d = Detection::new(
            Category::AntiRaid,
            "join_leave_churn",
            "Repeated join-and-leave churn",
            format!(
                "{churn} accounts joined and left within {window} seconds (threshold {}).",
                policy.churn_threshold
            ),
        )
        .severity(Severity::Medium)
        .confidence(confidence)
        .risk(score)
        .evidence(Evidence::new(
            "churn",
            format!("{churn} join/leave cycles in the window"),
        ));
        detections.push(d);
    }

    if let Some((cluster_count, base)) = &cluster {
        let d = Detection::new(
            Category::AntiRaid,
            "similar_account_pattern",
            "Similar account naming pattern",
            format!("{cluster_count} accounts joined in the window with near-identical names based on \"{base}\"."),
        )
        .severity(Severity::High)
        .confidence(confidence.max(0.7))
        .risk(score.max(65))
        .evidence(Evidence::new("username_cluster", format!("{cluster_count} accounts share the name base \"{base}\"")));
        detections.push(d);
    }

    let mut recommended: Vec<ResponseAction> = Vec::new();
    match level {
        RaidLevel::Severe => {
            if policy.lockdown_on_severe {
                recommended.push(ResponseAction::Lockdown {
                    duration_minutes: policy.lockdown_minutes.max(1),
                });
            }
            recommended.push(ResponseAction::NotifyAdmins {
                message: format!("Severe raid detected: {count} joins in {window}s. Lockdown and verification escalation are in effect."),
            });
            recommended.push(ResponseAction::CreateIncident {
                title: "Raid detected".into(),
            });
            if policy.verification_escalation {
                recommended.push(ResponseAction::RequireVerification {
                    method: Some("captcha".into()),
                });
            }
        }
        RaidLevel::Raid => {
            recommended.push(ResponseAction::NotifyAdmins {
                message: format!(
                    "Raid behaviour detected: {count} joins in {window}s with coordinated signals."
                ),
            });
            if policy.verification_escalation {
                recommended.push(ResponseAction::RequireVerification {
                    method: Some("captcha".into()),
                });
            }
            recommended.push(ResponseAction::CreateIncident {
                title: "Coordinated joining detected".into(),
            });
        }
        RaidLevel::Suspicious => {
            recommended.push(ResponseAction::Review);
            recommended.push(ResponseAction::NotifyAdmins {
                message: format!("Unusual join activity: {count} joins in {window}s without coordinated signals. Review before containment."),
            });
        }
        RaidLevel::None => {}
    }

    let quarantine_user_ids = if policy.quarantine_suspicious_accounts && level >= RaidLevel::Raid {
        joins
            .iter()
            .filter(|j| {
                !j.is_bot
                    && (policy.min_account_age_days == 0
                        || j.account_age_days < policy.min_account_age_days as i64)
            })
            .map(|j| j.user_id)
            .collect()
    } else {
        Vec::new()
    };

    RaidAssessment {
        level,
        score,
        confidence,
        joins_in_window: count,
        young_accounts,
        bot_joins,
        churn,
        detections,
        recommended,
        quarantine_user_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join(id: i64, name: &str, age: i64, bot: bool, at: DateTime<Utc>) -> JoinRecord {
        JoinRecord {
            user_id: id,
            username: name.into(),
            account_age_days: age,
            is_bot: bot,
            has_avatar: true,
            joined_at: at,
        }
    }

    #[test]
    fn mass_young_accounts_is_severe_raid() {
        let now = Utc::now();
        let mut t = RaidTracker::default();
        for i in 0..12 {
            t.record_join(join(
                i,
                &format!("raider{i:04}"),
                1,
                false,
                now - Duration::seconds(i),
            ));
        }
        let a = evaluate_raid(&AntiRaidPolicy::default(), &t, now);
        assert_eq!(a.level, RaidLevel::Severe);
        assert!(a
            .recommended
            .iter()
            .any(|r| matches!(r, ResponseAction::Lockdown { .. })));
        assert!(a.detections.iter().any(|d| d.kind == "young_account_wave"));
        assert!(a
            .detections
            .iter()
            .any(|d| d.kind == "similar_account_pattern"));
        assert_eq!(a.quarantine_user_ids.len(), 12);
    }

    #[test]
    fn legitimate_growth_is_not_lockdown() {
        let now = Utc::now();
        let mut t = RaidTracker::default();
        for i in 0..30 {
            t.record_join(join(
                i,
                &format!("member_{i}"),
                800 + i,
                false,
                now - Duration::seconds(i),
            ));
        }
        let a = evaluate_raid(&AntiRaidPolicy::default(), &t, now);
        assert_eq!(a.level, RaidLevel::Suspicious);
        assert!(!a
            .recommended
            .iter()
            .any(|r| matches!(r, ResponseAction::Lockdown { .. })));
        assert!(a.recommended.contains(&ResponseAction::Review));
    }

    #[test]
    fn bot_wave_is_raid() {
        let now = Utc::now();
        let mut t = RaidTracker::default();
        for i in 0..4 {
            t.record_join(join(
                i,
                &format!("bot{i}"),
                400,
                true,
                now - Duration::seconds(i),
            ));
        }
        let a = evaluate_raid(&AntiRaidPolicy::default(), &t, now);
        assert_eq!(a.level, RaidLevel::Raid);
        assert!(a.detections.iter().any(|d| d.kind == "mass_bot_join"));
    }

    #[test]
    fn churn_detected() {
        let now = Utc::now();
        let mut t = RaidTracker::default();
        for i in 0..9 {
            t.record_join(join(
                i,
                &format!("user{i:03}"),
                100 + i,
                false,
                now - Duration::seconds(20),
            ));
            t.record_leave(i, now - Duration::seconds(10));
        }
        let a = evaluate_raid(&AntiRaidPolicy::default(), &t, now);
        assert!(a.detections.iter().any(|d| d.kind == "join_leave_churn"));
        assert!(a.level >= RaidLevel::Raid);
    }

    #[test]
    fn quiet_hour_has_no_assessment() {
        let now = Utc::now();
        let mut t = RaidTracker::default();
        for i in 0..5 {
            t.record_join(join(i, "steady", 900, false, now - Duration::seconds(3000)));
        }
        let a = evaluate_raid(&AntiRaidPolicy::default(), &t, now);
        assert_eq!(a.level, RaidLevel::None);
        assert!(a.detections.is_empty());
    }
}
