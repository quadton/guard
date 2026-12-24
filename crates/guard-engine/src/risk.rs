//! Explainable risk scoring. Each signal contributes bounded points and an
//! explanation. Scores are never proof: serious automatic actions need both a
//! high score and a confidence built from multiple independent signals.

use guard_core::policy::{AccountSecurityPolicy, RiskWeights};
use guard_core::{Evidence, ResponseAction, RiskBand};

#[derive(Clone, Debug, PartialEq)]
pub enum RiskSignal {
    NewAccount { age_days: i64, threshold_days: u32 },
    NoAvatar,
    JoinBurst { joins: usize, window_seconds: u64 },
    UsernameSimilarity { protected: String, distance: u32 },
    ThreatIntel { indicator: String, source: String },
    PreviousIncidents { count: usize },
    VerificationFailed { count: usize },
    UnauthorizedBot,
    UnsafeBotPermissions { count: usize },
    Phishing { urls: usize },
    Spam { kind: String },
    NukeSignal { actions: usize },
    JoinLeaveChurn { cycles: usize },
}

impl RiskSignal {
    pub fn kind(&self) -> &'static str {
        match self {
            RiskSignal::NewAccount { .. } => "new_account",
            RiskSignal::NoAvatar => "no_avatar",
            RiskSignal::JoinBurst { .. } => "join_burst",
            RiskSignal::UsernameSimilarity { .. } => "username_similarity",
            RiskSignal::ThreatIntel { .. } => "threat_intel",
            RiskSignal::PreviousIncidents { .. } => "previous_incidents",
            RiskSignal::VerificationFailed { .. } => "verification_failed",
            RiskSignal::UnauthorizedBot => "unauthorized_bot",
            RiskSignal::UnsafeBotPermissions { .. } => "unsafe_bot_permissions",
            RiskSignal::Phishing { .. } => "phishing",
            RiskSignal::Spam { .. } => "spam",
            RiskSignal::NukeSignal { .. } => "nuke_signal",
            RiskSignal::JoinLeaveChurn { .. } => "join_leave_churn",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RiskAssessment {
    pub score: u8,
    pub band: RiskBand,
    pub confidence: f32,
    pub signals: Vec<String>,
    pub explanations: Vec<Evidence>,
    pub recommended: Vec<ResponseAction>,
}

/// Each signal yields `(points, confidence, explanation)`.
fn contribution(signal: &RiskSignal, w: &RiskWeights) -> (f32, f32, String) {
    match signal {
        RiskSignal::NewAccount {
            age_days,
            threshold_days,
        } => {
            let youngest = (*age_days <= 1) as u8 as f32 * 0.05;
            (
                w.new_account,
                (0.4 + youngest).min(0.6),
                format!(
                    "Account is {age_days} days old (minimum expected age {threshold_days} days)."
                ),
            )
        }
        RiskSignal::NoAvatar => (w.no_avatar, 0.15, "Account has no avatar.".into()),
        RiskSignal::JoinBurst {
            joins,
            window_seconds,
        } => (
            w.join_burst,
            0.5,
            format!("Joined during a burst of {joins} joins within {window_seconds} seconds."),
        ),
        RiskSignal::UsernameSimilarity {
            protected,
            distance,
        } => (
            w.username_similarity,
            0.55,
            format!(
                "Name is similar to protected identity \"{protected}\" (edit distance {distance})."
            ),
        ),
        RiskSignal::ThreatIntel { indicator, source } => (
            w.threat_intel,
            0.85,
            format!("Matches threat intelligence ({source}): {indicator}."),
        ),
        RiskSignal::PreviousIncidents { count } => {
            let weight = w.previous_incidents * (*count as f32).min(3.0);
            (
                weight,
                0.5,
                format!("Involved in {count} previous security incident(s)."),
            )
        }
        RiskSignal::VerificationFailed { count } => (
            w.verification_failed * (*count as f32).min(3.0),
            0.35,
            format!("Failed verification {count} time(s)."),
        ),
        RiskSignal::UnauthorizedBot => {
            (w.unauthorized_bot, 0.7, "Added an unauthorized bot.".into())
        }
        RiskSignal::UnsafeBotPermissions { count } => (
            w.unsafe_bot_permissions,
            0.6,
            format!("Bot holds {count} dangerous permission(s)."),
        ),
        RiskSignal::Phishing { urls } => {
            (w.phishing, 0.85, format!("Posted {urls} flagged link(s)."))
        }
        RiskSignal::Spam { kind } => (w.spam, 0.6, format!("Detected spam pattern ({kind}).")),
        RiskSignal::NukeSignal { actions } => (
            w.nuke_signal,
            0.75,
            format!("Performed {actions} destructive admin action(s)."),
        ),
        RiskSignal::JoinLeaveChurn { cycles } => (
            w.join_leave_churn,
            0.35,
            format!("Joined and left {cycles} time(s) in a short window."),
        ),
    }
}

fn is_strong(signal: &RiskSignal) -> bool {
    matches!(
        signal,
        RiskSignal::ThreatIntel { .. }
            | RiskSignal::Phishing { .. }
            | RiskSignal::UsernameSimilarity { .. }
            | RiskSignal::UnauthorizedBot
            | RiskSignal::NukeSignal { .. }
    )
}

/// Combines signals into an explainable assessment.
pub fn assess(
    signals: &[RiskSignal],
    weights: &RiskWeights,
    policy: &AccountSecurityPolicy,
) -> RiskAssessment {
    let mut points = 0f32;
    let mut noise = 1.0f32; // product of (1 - confidence)
    let mut explanations = Vec::new();
    for signal in signals {
        let (p, c, text) = contribution(signal, weights);
        let p = p.max(0.0);
        points += p;
        noise *= 1.0 - c.clamp(0.0, 0.99);
        explanations.push(
            Evidence::new(signal.kind(), text)
                .with_data(serde_json::json!({ "points": p.round(), "signal": signal.kind() })),
        );
    }
    let score = points.round().clamp(0.0, 100.0) as u8;
    let band = RiskBand::from_score(score);
    let confidence = if signals.is_empty() {
        0.0
    } else {
        (1.0 - noise).clamp(0.0, 0.98)
    };
    let has_strong = signals.iter().any(is_strong);

    let mut recommended = Vec::new();
    if score >= policy.auto_quarantine_score
        && confidence >= 0.55
        && signals.len() >= 2
        && has_strong
    {
        recommended.push(ResponseAction::Quarantine {
            reason: format!(
                "High risk score ({score}/100) with {:.0}% confidence",
                confidence * 100.0
            ),
        });
        recommended.push(ResponseAction::RequireVerification {
            method: Some("captcha".into()),
        });
        recommended.push(ResponseAction::NotifyAdmins {
            message: format!(
                "High-risk member flagged: score {score}/100, confidence {:.0}%.",
                confidence * 100.0
            ),
        });
    } else if score >= 50 {
        recommended.push(ResponseAction::RequireVerification {
            method: Some("captcha".into()),
        });
        recommended.push(ResponseAction::NotifyAdmins {
            message: format!("Member risk score {score}/100 needs review."),
        });
        recommended.push(ResponseAction::Review);
    } else if score >= 25 {
        recommended.push(ResponseAction::RequireVerification { method: None });
    }
    // Risk scores never recommend bans or kicks on their own.

    RiskAssessment {
        score,
        band,
        confidence,
        signals: signals.iter().map(|s| s.kind().to_string()).collect(),
        explanations,
        recommended,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> AccountSecurityPolicy {
        AccountSecurityPolicy::default()
    }

    #[test]
    fn weak_single_signal_stays_low_and_never_punishes() {
        let a = assess(
            &[RiskSignal::NewAccount {
                age_days: 3,
                threshold_days: 7,
            }],
            &RiskWeights::default(),
            &policy(),
        );
        assert!(a.score < 50);
        assert!(a.band == RiskBand::Low || a.band == RiskBand::Medium);
        assert!(!a.recommended.iter().any(|r| matches!(
            r,
            ResponseAction::Quarantine { .. }
                | ResponseAction::Ban { .. }
                | ResponseAction::Kick { .. }
        )));
    }

    #[test]
    fn strong_multiple_signals_quarantine() {
        let signals = [
            RiskSignal::NewAccount {
                age_days: 1,
                threshold_days: 7,
            },
            RiskSignal::UsernameSimilarity {
                protected: "Alice".into(),
                distance: 1,
            },
            RiskSignal::ThreatIntel {
                indicator: "evil.example".into(),
                source: "manual".into(),
            },
        ];
        let a = assess(&signals, &RiskWeights::default(), &policy());
        assert!(a.score >= 75);
        assert_eq!(a.band, RiskBand::Critical);
        assert!(a
            .recommended
            .iter()
            .any(|r| matches!(r, ResponseAction::Quarantine { .. })));
        assert_eq!(a.explanations.len(), 3);
        assert!(a.confidence >= 0.55);
    }

    #[test]
    fn threat_intel_alone_requires_review_not_quarantine() {
        let a = assess(
            &[RiskSignal::ThreatIntel {
                indicator: "bad.example".into(),
                source: "test".into(),
            }],
            &RiskWeights::default(),
            &policy(),
        );
        assert!(a.score >= 50);
        assert!(a
            .recommended
            .iter()
            .any(|r| matches!(r, ResponseAction::Review)));
        assert!(!a
            .recommended
            .iter()
            .any(|r| matches!(r, ResponseAction::Quarantine { .. })));
    }

    #[test]
    fn empty_signals_are_zero() {
        let a = assess(&[], &RiskWeights::default(), &policy());
        assert_eq!(a.score, 0);
        assert_eq!(a.confidence, 0.0);
        assert!(a.recommended.is_empty());
    }
}
