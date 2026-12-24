//! Incident correlation helpers. Related detections in the same category within
//! a category-specific window are attached to one open incident.

use guard_core::{Category, Detection, Severity};

/// How long a detection of `category` can attach to an open incident.
pub fn correlation_window_seconds(category: Category) -> i64 {
    match category {
        Category::AntiRaid => 900,
        Category::AntiNuke => 600,
        Category::AntiSpam => 300,
        Category::AutoMod => 300,
        Category::Verification => 900,
        Category::Phishing => 600,
        Category::Impersonation => 900,
        Category::AntiBot => 600,
        Category::AccountSecurity => 900,
        _ => 300,
    }
}

/// `open` is the most recent open incident for the same guild and category as
/// `(category, age_seconds)`. Returns true when the detection belongs to it.
pub fn should_attach(open: Option<(&str, i64)>, detection: &Detection) -> bool {
    match open {
        Some((category, age_seconds)) => {
            category == detection.category.as_str()
                && age_seconds >= 0
                && age_seconds <= correlation_window_seconds(detection.category)
        }
        None => false,
    }
}

pub fn title_for(detection: &Detection) -> String {
    match detection.category {
        Category::AntiRaid => "Raid activity detected".into(),
        Category::AntiNuke => "Destructive administrative activity".into(),
        Category::Phishing => "Phishing or scam campaign".into(),
        Category::Impersonation => "Impersonation attempt".into(),
        Category::AntiBot => "Unauthorized bot activity".into(),
        Category::AntiSpam => "Spam incident".into(),
        Category::AutoMod => "AutoMod incident".into(),
        Category::Verification => "Verification abuse".into(),
        Category::AccountSecurity => "Suspicious account activity".into(),
        other => format!("{} incident", other.label()),
    }
}

/// Short plain-language summary for an incident created/updated by `detections`.
pub fn summarize(detections: &[Detection]) -> String {
    if detections.is_empty() {
        return String::new();
    }
    let mut counts: std::collections::BTreeMap<&'static str, usize> =
        std::collections::BTreeMap::new();
    for d in detections {
        *counts.entry(d.category.label()).or_default() += 1;
    }
    let parts: Vec<String> = counts
        .into_iter()
        .map(|(k, v)| format!("{v} {k} event(s)"))
        .collect();
    let top = detections
        .iter()
        .max_by_key(|d| d.severity.weight())
        .map(|d| d.title.clone())
        .unwrap_or_default();
    format!(
        "{} correlated: {}. Most severe finding: {top}.",
        parts.join(", "),
        detections.len()
    )
}

/// Returns the highest severity across detections (Info for an empty list).
pub fn highest_severity(detections: &[Detection]) -> Severity {
    detections
        .iter()
        .map(|d| d.severity)
        .max()
        .unwrap_or(Severity::Info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attaches_related_detection_within_window() {
        let d = Detection::new(Category::AntiRaid, "join_burst", "t", "r");
        assert!(should_attach(Some(("anti_raid", 120)), &d));
        assert!(!should_attach(Some(("anti_raid", 2000)), &d));
        assert!(!should_attach(Some(("anti_nuke", 10)), &d));
        assert!(!should_attach(None, &d));
    }

    #[test]
    fn summaries_and_titles() {
        let d1 = Detection::new(Category::AntiRaid, "join_burst", "Join spike", "r")
            .severity(Severity::High);
        let d2 = Detection::new(Category::AntiRaid, "mass_bot_join", "Bots", "r")
            .severity(Severity::Critical);
        assert_eq!(title_for(&d1), "Raid activity detected");
        assert_eq!(highest_severity(&[d1.clone(), d2]), Severity::Critical);
        assert!(summarize(&[d1]).contains("2 Anti-Raid event(s)") == false);
        assert!(summarize(&[
            Detection::new(Category::AntiRaid, "x", "A", "r"),
            Detection::new(Category::AntiRaid, "y", "B", "r")
        ])
        .contains("2 Anti-Raid"));
    }
}
