//! Configurable AutoMod engine with word, phrase, regex, category, link,
//! invite, domain, mention, length, caps, emoji, attachment and name filters.
//! Every rule can carry several actions and per-channel / per-role exemptions.

use guard_core::policy::{AutoModPolicy, AutoModRule, RuleAction, RuleMatcher, RuleScope};
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};
use regex::RegexBuilder;

use crate::text;
use crate::url;
use crate::wordlists;

#[derive(Clone, Debug)]
pub struct AttachmentInfo {
    pub filename: String,
    pub content_type: Option<String>,
    pub size: u64,
}

pub struct AutoModInput<'a> {
    pub user_id: i64,
    pub channel_id: i64,
    pub content: &'a str,
    pub username: &'a str,
    pub nickname: Option<&'a str>,
    pub author_roles: &'a [i64],
    pub attachments: &'a [AttachmentInfo],
}

fn contains_word(haystack_raw: &str, word: &str) -> bool {
    let needle = text::normalize(word);
    if needle.is_empty() {
        return false;
    }
    let hay = text::normalize(haystack_raw);
    if needle.contains(' ') {
        return hay.contains(&needle);
    }
    // Boundary-aware scan on the normalised text.
    let mut start = 0;
    while let Some(pos) = hay[start..].find(&needle) {
        let abs = start + pos;
        let before_ok = hay[..abs]
            .chars()
            .next_back()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true);
        let after = hay[abs + needle.len()..].chars().next();
        let after_ok = after.map(|c| !c.is_alphanumeric()).unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len().max(1);
        if start >= hay.len() {
            break;
        }
    }
    // Compact fallback catches "f r e e" / "f.r.e.e" style padding.
    if needle.chars().count() >= 5 {
        let compact_hay: String = hay.chars().filter(|c| c.is_alphanumeric()).collect();
        let compact_needle: String = needle.chars().filter(|c| c.is_alphanumeric()).collect();
        if compact_hay.contains(&compact_needle) {
            return true;
        }
    }
    false
}

fn contains_any_phrase(haystack: &str, phrases: &[&str]) -> Option<String> {
    for p in phrases {
        let matched = if p.contains(' ') {
            text::contains_normalized(haystack, p)
        } else {
            contains_word(haystack, p)
        };
        if matched {
            return Some((*p).to_string());
        }
    }
    None
}

fn file_ext(filename: &str) -> String {
    filename
        .rsplit('.')
        .next()
        .filter(|e| e.len() <= 8)
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_image(att: &AttachmentInfo) -> bool {
    if att
        .content_type
        .as_deref()
        .is_some_and(|c| c.starts_with("image/"))
    {
        return true;
    }
    matches!(
        file_ext(&att.filename).as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "avif"
    )
}

/// Returns the matched matcher description when `matcher` triggers.
fn matcher_hit(
    matcher: &RuleMatcher,
    text_for_scope: &str,
    input: &AutoModInput<'_>,
) -> Option<String> {
    match matcher {
        RuleMatcher::ContainsWord { word } => {
            contains_word(text_for_scope, word).then(|| format!("contains word \"{word}\""))
        }
        RuleMatcher::ContainsPhrase { phrase } => text::contains_normalized(text_for_scope, phrase)
            .then(|| format!("contains phrase \"{phrase}\"")),
        RuleMatcher::Regex { pattern } => RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .build()
            .ok()
            .filter(|re| re.is_match(text_for_scope))
            .map(|_| format!("matches regex /{pattern}/")),
        RuleMatcher::Profanity => contains_any_phrase(text_for_scope, wordlists::PROFANITY)
            .map(|w| format!("profanity \"{w}\"")),
        RuleMatcher::Slur => {
            contains_any_phrase(text_for_scope, wordlists::SLURS).map(|w| format!("slur \"{w}\""))
        }
        RuleMatcher::ScamKeyword => contains_any_phrase(text_for_scope, wordlists::SCAM_PHRASES)
            .map(|w| format!("scam phrase \"{w}\"")),
        RuleMatcher::Link => {
            let urls = url::extract_urls(text_for_scope);
            (!urls.is_empty()).then(|| format!("contains link {}", truncate(&urls[0], 80)))
        }
        RuleMatcher::DiscordInvite => {
            let lower = text_for_scope.to_ascii_lowercase();
            (lower.contains("discord.gg/")
                || lower.contains("discord.com/invite/")
                || lower.contains("discordapp.com/invite/")
                || lower.contains("discord.me/"))
            .then(|| "contains a Discord invite".to_string())
        }
        RuleMatcher::DomainBlocklist { domains } => {
            for raw in url::extract_urls(text_for_scope) {
                if let Some(host) = url::host_of(&raw) {
                    if let Some(d) = domains.iter().find(|d| url::host_matches(&host, d)) {
                        return Some(format!("links to blocked domain {d}"));
                    }
                }
            }
            None
        }
        RuleMatcher::DomainNotInAllowlist { allowlist } => {
            let urls = url::extract_urls(text_for_scope);
            if urls.is_empty() {
                return None;
            }
            let mut offending = None;
            for raw in &urls {
                if let Some(host) = url::host_of(raw) {
                    if !allowlist.iter().any(|a| url::host_matches(&host, a)) {
                        offending = Some(format!("link to non-allowlisted domain {host}"));
                        break;
                    }
                }
            }
            offending
        }
        RuleMatcher::MentionLimit { max } => {
            let (u, r, e) = text::count_mentions(text_for_scope);
            let total = u + r + e;
            (total > *max).then(|| format!("{total} mentions (limit {max})"))
        }
        RuleMatcher::EmojiLimit { max } => {
            let count = text::count_emoji(text_for_scope);
            (count > *max).then(|| format!("{count} emoji (limit {max})"))
        }
        RuleMatcher::MaxLength { max } => {
            let len = text_for_scope.chars().count();
            (len > *max as usize).then(|| format!("{len} characters (limit {max})"))
        }
        RuleMatcher::Caps { ratio, min_length } => {
            let (r, letters) = text::caps_ratio(text_for_scope);
            (letters >= *min_length as usize && *ratio > 0.0 && r >= *ratio)
                .then(|| format!("{:.0}% capital letters", r * 100.0))
        }
        RuleMatcher::AttachmentNotAllowed { allow_images } => {
            for att in input.attachments {
                let ext = file_ext(&att.filename);
                let risky = wordlists::RISKY_EXTENSIONS.contains(&ext.as_str());
                if risky {
                    return Some(format!("risky attachment .{ext} ({})", att.filename));
                }
                if !(*allow_images && is_image(att)) {
                    return Some(format!("disallowed attachment {}", att.filename));
                }
            }
            None
        }
        RuleMatcher::SimilarToName {
            names,
            max_distance,
        } => {
            let candidate = text::skeleton(text_for_scope);
            if candidate.chars().count() < 4 {
                return None;
            }
            for name in names {
                let target = text::skeleton(name);
                if target.is_empty() {
                    continue;
                }
                let dist = text::levenshtein(&candidate, &target);
                if dist <= *max_distance as usize {
                    return Some(format!("name similar to \"{name}\" (distance {dist})"));
                }
            }
            None
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

fn map_actions(rule: &AutoModRule, user_id: i64, channel_id: i64) -> Vec<ResponseAction> {
    let mut out = Vec::new();
    for a in &rule.actions {
        match a {
            RuleAction::Delete => out.push(ResponseAction::DeleteMessages {
                count: Some(1),
                channel_id: Some(channel_id),
            }),
            RuleAction::Warn => out.push(ResponseAction::Warn {
                reason: rule
                    .reason
                    .clone()
                    .unwrap_or_else(|| format!("AutoMod rule: {}", rule.name)),
            }),
            RuleAction::Timeout { minutes } => out.push(ResponseAction::Timeout {
                duration_minutes: (*minutes).clamp(1, 40320),
                reason: rule
                    .reason
                    .clone()
                    .unwrap_or_else(|| format!("AutoMod rule: {}", rule.name)),
            }),
            RuleAction::Quarantine => out.push(ResponseAction::Quarantine {
                reason: rule
                    .reason
                    .clone()
                    .unwrap_or_else(|| format!("AutoMod rule: {}", rule.name)),
            }),
            RuleAction::NotifyAdmins => out.push(ResponseAction::NotifyAdmins {
                message: format!(
                    "AutoMod rule \"{}\" matched for <@{user_id}> in <#{channel_id}>.",
                    rule.name
                ),
            }),
            RuleAction::Log => {}
        }
    }
    out
}

fn text_for_scope<'a>(scope: RuleScope, input: &'a AutoModInput<'a>) -> &'a str {
    match scope {
        RuleScope::Content => input.content,
        RuleScope::Username => input.username,
        RuleScope::Nickname => input.nickname.unwrap_or(""),
    }
}

#[derive(Clone, Debug)]
pub struct RuleTest {
    pub rule_id: String,
    pub rule_name: String,
    pub matched: bool,
    pub matched_matchers: Vec<String>,
    pub reason: Option<String>,
    pub actions: Vec<ResponseAction>,
}

/// Tests a single rule against sample input without saving anything.
pub fn test_rule(rule: &AutoModRule, input: &AutoModInput<'_>) -> RuleTest {
    let text_for = text_for_scope(rule.scope, input);
    let mut matched = Vec::new();
    for m in &rule.matchers {
        if !m.applies_to_scope(rule.scope) {
            continue;
        }
        if let Some(hit) = matcher_hit(m, text_for, input) {
            matched.push(hit);
            if !rule.match_all {
                break;
            }
        }
    }
    let applicable = rule
        .matchers
        .iter()
        .filter(|m| m.applies_to_scope(rule.scope))
        .count();
    let triggered = rule.enabled
        && applicable > 0
        && !matched.is_empty()
        && (!rule.match_all || matched.len() == applicable);
    RuleTest {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        matched: triggered,
        reason: if triggered {
            Some(
                rule.reason.clone().unwrap_or_else(|| {
                    format!("Matched \"{}\": {}", rule.name, matched.join("; "))
                }),
            )
        } else {
            None
        },
        actions: if triggered {
            map_actions(rule, input.user_id, input.channel_id)
        } else {
            Vec::new()
        },
        matched_matchers: matched,
    }
}

/// Evaluates every enabled AutoMod rule. Returns one detection per matching rule.
pub fn evaluate_automod(policy: &AutoModPolicy, input: &AutoModInput<'_>) -> Vec<Detection> {
    if !policy.enabled {
        return Vec::new();
    }
    let mut detections = Vec::new();
    for rule in policy.rules.iter().filter(|r| r.enabled) {
        if rule.exempt_channels.contains(&input.channel_id) {
            continue;
        }
        if input
            .author_roles
            .iter()
            .any(|r| rule.exempt_roles.contains(r))
        {
            continue;
        }
        let test = test_rule(rule, input);
        if !test.matched {
            continue;
        }
        let matched = test.matched_matchers.join("; ");
        let reason = test.reason.unwrap_or_default();
        let actions = map_actions(rule, input.user_id, input.channel_id);
        let has_delete = actions
            .iter()
            .any(|a| matches!(a, ResponseAction::DeleteMessages { .. }));
        let fuzzy = rule.matchers.iter().any(|m| {
            matches!(
                m,
                RuleMatcher::SimilarToName { .. } | RuleMatcher::Caps { .. }
            )
        });
        let mut d = Detection::new(
            Category::AutoMod,
            format!("automod:{}", rule.id),
            format!("AutoMod: {}", rule.name),
            reason.clone(),
        )
        .severity(rule.severity)
        .confidence(if fuzzy { 0.75 } else { 0.95 })
        .risk((30 + rule.severity.weight() * 14).min(92) as u8)
        .user(input.user_id)
        .channel(input.channel_id)
        .evidence(Evidence::new(
            "rule",
            format!("Rule \"{}\" ({}) matched: {matched}", rule.name, rule.id),
        ))
        .blocked(has_delete);
        let excerpt: String = text_for_scope(rule.scope, input)
            .chars()
            .take(160)
            .collect();
        if !excerpt.is_empty() {
            d = d.evidence(Evidence::new("content_excerpt", excerpt));
        }
        for a in actions {
            d = d.respond(a);
        }
        detections.push(d);
    }
    detections
}

/// Validates all rules: regex compilation, non-empty matchers/actions, unique ids,
/// bounded sizes. Returns a list of human-readable problems.
pub fn validate_policy(policy: &AutoModPolicy) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if policy.rules.len() > 200 {
        errors.push("too many AutoMod rules (max 200)".into());
    }
    let mut ids = std::collections::HashSet::new();
    for (i, rule) in policy.rules.iter().enumerate() {
        let label = if rule.name.is_empty() {
            format!("rule #{i}")
        } else {
            format!("rule \"{}\"", rule.name)
        };
        if rule.id.trim().is_empty() {
            errors.push(format!("{label}: id must not be empty"));
        } else if !ids.insert(rule.id.clone()) {
            errors.push(format!("{label}: duplicate rule id \"{}\"", rule.id));
        }
        if rule.name.trim().is_empty() {
            errors.push(format!("{label}: name must not be empty"));
        }
        if rule.matchers.is_empty() {
            errors.push(format!("{label}: add at least one matcher"));
        }
        if rule.matchers.len() > 25 {
            errors.push(format!("{label}: too many matchers (max 25)"));
        }
        if rule.actions.is_empty() {
            errors.push(format!("{label}: add at least one action"));
        }
        if rule
            .matchers
            .iter()
            .filter(|m| m.applies_to_scope(rule.scope))
            .count()
            == 0
        {
            errors.push(format!(
                "{label}: no matcher applies to scope {:?}",
                rule.scope
            ));
        }
        for m in &rule.matchers {
            match m {
                RuleMatcher::Regex { pattern } => {
                    if let Err(e) = guard_core::policy::validate_regex(pattern) {
                        errors.push(format!("{label}: {e}"));
                    } else if let Err(e) = RegexBuilder::new(pattern).size_limit(1 << 20).build() {
                        errors.push(format!("{label}: invalid regex /{pattern}/: {e}"));
                    }
                }
                RuleMatcher::ContainsWord { word }
                | RuleMatcher::ContainsPhrase { phrase: word } => {
                    if word.trim().is_empty() {
                        errors.push(format!("{label}: empty word or phrase"));
                    }
                }
                RuleMatcher::SimilarToName { names, .. } => {
                    if names.iter().all(|n| n.trim().is_empty()) {
                        errors.push(format!("{label}: SimilarToName needs at least one name"));
                    }
                }
                _ => {}
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(content: &'a str, username: &'a str) -> AutoModInput<'a> {
        AutoModInput {
            user_id: 1,
            channel_id: 2,
            content,
            username,
            nickname: None,
            author_roles: &[],
            attachments: &[],
        }
    }

    fn rule(id: &str, matchers: Vec<RuleMatcher>, actions: Vec<RuleAction>) -> AutoModRule {
        AutoModRule {
            id: id.into(),
            name: id.into(),
            matchers,
            actions,
            ..Default::default()
        }
    }

    #[test]
    fn word_rule_with_multiple_actions() {
        let policy = AutoModPolicy {
            enabled: true,
            rules: vec![rule(
                "slur",
                vec![RuleMatcher::Slur],
                vec![
                    RuleAction::Delete,
                    RuleAction::Timeout { minutes: 30 },
                    RuleAction::Warn,
                ],
            )],
        };
        let ds = evaluate_automod(&policy, &input("you are a f4gg0t", "x"));
        assert_eq!(ds.len(), 1);
        assert!(ds[0].blocked);
        assert!(ds[0].recommended.iter().any(|a| matches!(
            a,
            ResponseAction::Timeout {
                duration_minutes: 30,
                ..
            }
        )));
    }

    #[test]
    fn regex_and_all_combination() {
        let mut r = rule(
            "combo",
            vec![
                RuleMatcher::Regex {
                    pattern: r"https?://\S+".into(),
                },
                RuleMatcher::ContainsWord { word: "buy".into() },
            ],
            vec![RuleAction::Delete],
        );
        r.match_all = true;
        let policy = AutoModPolicy {
            enabled: true,
            rules: vec![r],
        };
        assert!(evaluate_automod(&policy, &input("buy now", "x")).is_empty());
        assert_eq!(
            evaluate_automod(&policy, &input("buy at https://x.example", "x")).len(),
            1
        );
    }

    #[test]
    fn domain_lists_and_allowlist() {
        let policy = AutoModPolicy {
            enabled: true,
            rules: vec![
                rule(
                    "block",
                    vec![RuleMatcher::DomainBlocklist {
                        domains: vec!["bad.example".into()],
                    }],
                    vec![RuleAction::Delete],
                ),
                rule(
                    "allow",
                    vec![RuleMatcher::DomainNotInAllowlist {
                        allowlist: vec!["trusted.example".into()],
                    }],
                    vec![RuleAction::Delete],
                ),
            ],
        };
        let ds = evaluate_automod(&policy, &input("visit https://cdn.bad.example/x", "u"));
        assert!(ds.iter().any(|d| d.kind == "automod:block"));
        assert!(ds.iter().any(|d| d.kind == "automod:allow"));
        let clean = evaluate_automod(&policy, &input("visit https://trusted.example/page", "u"));
        assert!(clean.is_empty());
    }

    #[test]
    fn attachment_rules() {
        let policy = AutoModPolicy {
            enabled: true,
            rules: vec![rule(
                "att",
                vec![RuleMatcher::AttachmentNotAllowed { allow_images: true }],
                vec![RuleAction::Delete],
            )],
        };
        let exe = [AttachmentInfo {
            filename: "free_nitro.exe".into(),
            content_type: Some("application/x-msdownload".into()),
            size: 100,
        }];
        let png = [AttachmentInfo {
            filename: "cat.png".into(),
            content_type: Some("image/png".into()),
            size: 100,
        }];
        let mut inp = input("look", "u");
        inp.attachments = &exe;
        assert_eq!(evaluate_automod(&policy, &inp).len(), 1);
        inp.attachments = &png;
        assert!(evaluate_automod(&policy, &inp).is_empty());
    }

    #[test]
    fn exemptions_and_validation() {
        let mut r = rule(
            "e",
            vec![RuleMatcher::ContainsWord {
                word: "scam".into(),
            }],
            vec![RuleAction::Delete],
        );
        r.exempt_channels = vec![2];
        let policy = AutoModPolicy {
            enabled: true,
            rules: vec![r],
        };
        assert!(evaluate_automod(&policy, &input("scam", "u")).is_empty());

        let bad = AutoModPolicy {
            enabled: true,
            rules: vec![rule(
                "bad",
                vec![RuleMatcher::Regex {
                    pattern: "(".into(),
                }],
                vec![RuleAction::Delete],
            )],
        };
        assert!(validate_policy(&bad).is_err());
        assert!(validate_policy(&policy).is_ok());
    }

    #[test]
    fn username_scope_similarity() {
        let mut r = rule(
            "imp",
            vec![RuleMatcher::SimilarToName {
                names: vec!["alice".into()],
                max_distance: 1,
            }],
            vec![RuleAction::Warn],
        );
        r.scope = RuleScope::Username;
        let policy = AutoModPolicy {
            enabled: true,
            rules: vec![r],
        };
        assert_eq!(
            evaluate_automod(&policy, &input("hello", "alice_")).len(),
            1
        );
        assert!(evaluate_automod(&policy, &input("hello", "bob")).is_empty());
    }
}
