//! Anti-phishing and anti-scam. Analysis is purely lexical: Guard never visits
//! or fetches a suspicious URL. Optional threat intelligence providers are
//! queried separately (see `intel.rs`) and their hits are passed in here.

use guard_core::policy::PhishingPolicy;
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};

use crate::text;
use crate::url;
use crate::wordlists;

/// A hit from an external reputation provider, already resolved by `intel.rs`.
#[derive(Clone, Debug)]
pub struct ProviderHit {
    pub url: String,
    pub provider: String,
    pub threat: String,
}

#[derive(Clone, Debug)]
pub struct UrlAnalysis {
    pub url: String,
    pub host: String,
    pub score: u8,
    pub confidence: f32,
    pub intel_match: bool,
    pub reasons: Vec<Evidence>,
}

fn protected_brand(domain: &str) -> String {
    domain.split('.').next().unwrap_or(domain).to_string()
}

/// Finds protected domains that the host imitates. Returns `(protected_domain, explanation, weight)`.
fn lookalike_reasons(host: &str, policy: &PhishingPolicy) -> Vec<(String, String, u32)> {
    let mut out = Vec::new();
    for protected in &policy.lookalike_protected_domains {
        let p = protected.to_ascii_lowercase();
        let p = p.trim_matches('.');
        if p.is_empty() || url::host_matches(host, p) {
            continue;
        }
        // "discord.com.evil.example" — brand domain buried as a subdomain prefix.
        if let Some(idx) = host.find(&format!("{p}.")) {
            if idx + p.len() < host.len() {
                out.push((p.to_string(), format!("host \"{host}\" embeds the protected domain \"{p}\" in front of another domain"), 88));
                continue;
            }
        }
        let brand = protected_brand(p);
        let brand_skel = text::skeleton(&brand);
        if brand_skel.len() < 4 {
            continue;
        }
        let brand_label = p.split('.').next().unwrap_or("").to_string();
        let reg = url::registrable_domain(host);
        let reg_label = reg.split('.').next().unwrap_or("");
        let reg_label_skel = text::skeleton(reg_label);
        // Exact brand label in a different registrable domain, e.g. "discord.xyz" or "discord-login.com".
        if reg_label_skel == brand_skel && reg != p {
            out.push((
                p.to_string(),
                format!("registrable domain \"{reg}\" uses the brand label of \"{p}\""),
                90,
            ));
            continue;
        }
        if reg_label_skel.contains(&brand_skel)
            && reg_label_skel.len() > brand_skel.len()
            && reg != p
        {
            out.push((p.to_string(), format!("registrable domain \"{reg}\" combines the brand \"{brand_label}\" with extra words"), 82));
            continue;
        }
        if reg_label_skel.len() >= 5
            && text::levenshtein(&reg_label_skel, &brand_skel) <= 2
            && reg != p
        {
            out.push((
                p.to_string(),
                format!("registrable domain \"{reg}\" closely resembles \"{p}\""),
                80,
            ));
            continue;
        }
        // Split the registrable label into tokens: `dlscord-gift` -> `dlscord`, `gift`.
        let mut token_hit = false;
        for token in reg_label.split(|c: char| !c.is_alphabetic()) {
            let t = text::skeleton(token);
            if t.len() < 5 || t == brand_skel {
                continue;
            }
            let allowed = if brand_skel.len() >= 7 { 2 } else { 1 };
            if t.len() >= brand_skel.len().saturating_sub(2)
                && text::levenshtein(&t, &brand_skel) <= allowed
            {
                out.push((p.to_string(), format!("registrable domain \"{reg}\" contains the lookalike token \"{token}\" resembling \"{brand_label}\""), 80));
                token_hit = true;
                break;
            }
        }
        if token_hit {
            continue;
        }
        // Brand label buried in a subdomain, e.g. "discord.login.evil.example".
        let host_labels: Vec<&str> = host.split('.').collect();
        if host_labels.iter().any(|l| text::skeleton(l) == brand_skel)
            && !out.iter().any(|(d, _, _)| d == p)
        {
            out.push((
                p.to_string(),
                format!(
                    "subdomain of \"{host}\" uses the brand label \"{brand_label}\" of \"{p}\""
                ),
                70,
            ));
        }
    }
    out
}

/// Analyzes one URL. Returns `None` when the URL is allowlisted or has no
/// suspicious characteristic.
pub fn analyze_url(
    raw: &str,
    policy: &PhishingPolicy,
    local_intel: &[String],
) -> Option<UrlAnalysis> {
    let host = url::host_of(raw)?;
    let registrable = url::registrable_domain(&host);
    let canonical = url::canonical_url(raw);

    let mut intel_hit: Option<String> = None;
    for entry in local_intel.iter().chain(policy.extra_blocklist.iter()) {
        let e = entry.trim().trim_matches('.').to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        if e.contains('/') {
            if canonical == e || canonical.starts_with(&format!("{e}/")) {
                intel_hit = Some(e);
                break;
            }
        } else if url::host_matches(&host, &e) || registrable == e || host == e {
            intel_hit = Some(e);
            break;
        }
    }

    if intel_hit.is_none()
        && policy
            .allowlist_domains
            .iter()
            .any(|d| url::host_matches(&host, d))
    {
        return None;
    }

    let mut score: u32 = 0;
    let mut reasons: Vec<Evidence> = Vec::new();
    let mut intel_match = false;

    if let Some(entry) = &intel_hit {
        intel_match = true;
        score = 100;
        reasons.push(
            Evidence::new(
                "threat_intel",
                format!("host matches blocked indicator \"{entry}\""),
            )
            .with_data(serde_json::json!({ "indicator": entry })),
        );
    }

    if url::has_userinfo_trick(raw) {
        score += 70;
        reasons.push(Evidence::new(
            "url_userinfo",
            "URL contains an @ that hides the real destination host",
        ));
    }
    if url::is_ip_host(&host) {
        score += 70;
        reasons.push(Evidence::new(
            "ip_host",
            format!("URL uses a raw IP address ({host}) instead of a domain"),
        ));
    }
    if url::is_punycode(&host) || url::has_non_ascii(&host) {
        if policy.block_punycode {
            score += 75;
            reasons.push(Evidence::new("punycode", format!("host \"{host}\" uses internationalised characters that can imitate other scripts")));
        }
    }
    if policy.block_shorteners && url::is_shortener(&host) {
        score += 30;
        reasons.push(Evidence::new(
            "shortener",
            format!("URL uses a link shortener ({host}) that hides the destination"),
        ));
    }
    if policy.block_suspicious_tlds && url::has_suspicious_tld(&host) {
        score += 40;
        reasons.push(Evidence::new(
            "tld",
            format!(
                "host uses the frequently abused TLD .{}",
                url::tld_of(&host)
            ),
        ));
    }
    if url::subdomain_depth(&host) >= 4 {
        score += 15;
        reasons.push(Evidence::new(
            "subdomains",
            format!("host has an unusually deep subdomain chain ({host})"),
        ));
    }
    if url::looks_like_oauth_path(raw)
        && !(url::host_matches(&host, "discord.com") || url::host_matches(&host, "discord.gg"))
    {
        score += 35;
        reasons.push(Evidence::new(
            "oauth_lure",
            "URL imitates an OAuth or login endpoint on a non-Discord domain",
        ));
    }
    // Hosts that belong to a protected domain (e.g. discord.gg) are official
    // domains and are never treated as lookalikes of their sibling brands.
    let is_official_domain = policy
        .lookalike_protected_domains
        .iter()
        .any(|d| url::host_matches(&host, d));
    if !is_official_domain {
        for (protected, why, weight) in lookalike_reasons(&host, policy) {
            score += weight;
            reasons.push(Evidence::new(
                "lookalike",
                format!("Resembles {protected}: {why}"),
            ));
        }
    }
    if raw.contains('@')
        && raw.split("://").nth(1).unwrap_or(raw).contains('@')
        && !reasons.iter().any(|r| r.kind == "url_userinfo")
    {
        score += 40;
        reasons.push(Evidence::new(
            "url_userinfo",
            "URL contains an @ that can hide the real destination",
        ));
    }

    if reasons.is_empty() {
        return None;
    }
    let score = score.min(100) as u8;
    let confidence = if intel_match {
        0.95
    } else {
        (0.4 + score as f32 / 200.0).min(0.94)
    };
    Some(UrlAnalysis {
        url: raw.to_string(),
        host,
        score,
        confidence,
        intel_match,
        reasons,
    })
}

fn message_keyword_hits(content: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for kw in wordlists::PHISHING_KEYWORDS {
        if text::contains_normalized(content, kw) {
            hits.push((*kw).to_string());
            if hits.len() >= 4 {
                break;
            }
        }
    }
    hits
}

/// Analyzes a message body and returns a detection when any link is malicious
/// or suspicious enough for the configured policy.
pub fn analyze_message(
    content: &str,
    policy: &PhishingPolicy,
    local_intel: &[String],
    provider_hits: &[ProviderHit],
) -> Option<Detection> {
    if !policy.enabled {
        return None;
    }
    let urls = url::extract_urls(content);
    if urls.is_empty() {
        return None;
    }
    let keywords = message_keyword_hits(content);
    let threshold = (policy.min_confidence_report.clamp(0.1, 1.0) * 100.0) as u32;

    let mut flagged: Vec<UrlAnalysis> = Vec::new();
    let mut any_intel = false;
    for raw in &urls {
        let mut analysis = analyze_url(raw, policy, local_intel);
        let canonical = url::canonical_url(raw);
        for hit in provider_hits {
            if url::canonical_url(&hit.url) == canonical
                || url::host_of(&hit.url) == url::host_of(raw)
            {
                let a = analysis.get_or_insert_with(|| UrlAnalysis {
                    url: raw.clone(),
                    host: url::host_of(raw).unwrap_or_default(),
                    score: 0,
                    confidence: 0.0,
                    intel_match: false,
                    reasons: Vec::new(),
                });
                a.intel_match = true;
                a.score = 100;
                a.confidence = 0.95;
                a.reasons.push(Evidence::new(
                    "provider",
                    format!("{} flagged this URL: {}", hit.provider, hit.threat),
                ));
            }
        }
        if let Some(a) = analysis.as_mut() {
            if !keywords.is_empty() && !a.intel_match {
                a.score = (a.score as u32 + 15).min(100) as u8;
                a.confidence = (a.confidence + 0.05).min(0.94);
                a.reasons.push(Evidence::new(
                    "scam_keywords",
                    format!("message contains scam wording: {}", keywords.join(", ")),
                ));
            }
            let report = a.intel_match || (a.score as u32 >= threshold && a.score >= 40);
            if report {
                if a.intel_match {
                    any_intel = true;
                }
                flagged.push(a.clone());
            }
        }
    }
    if flagged.is_empty() {
        return None;
    }
    flagged.sort_by(|a, b| b.score.cmp(&a.score));
    let top = &flagged[0];
    let max_score = top.score;
    let confidence = flagged.iter().map(|a| a.confidence).fold(0.0f32, f32::max);
    let severity = if any_intel || max_score >= 85 {
        Severity::Critical
    } else if max_score >= 65 {
        Severity::High
    } else {
        Severity::Medium
    };
    let kind = if any_intel {
        "known_phishing_url"
    } else if top.reasons.iter().any(|r| r.kind == "lookalike") {
        "lookalike_domain"
    } else {
        "suspicious_url"
    };
    let title = if any_intel {
        "Known phishing or scam link detected"
    } else {
        "Suspicious link detected"
    };
    let reason = format!(
        "Message contains {} flagged link(s). Top finding: {} ({}, score {}/100).",
        flagged.len(),
        top.url,
        top.reasons
            .iter()
            .map(|r| r.summary.clone())
            .collect::<Vec<_>>()
            .join("; "),
        top.score
    );
    let mut d = Detection::new(Category::Phishing, kind, title, reason)
        .severity(severity)
        .confidence(confidence)
        .risk(max_score);
    for a in &flagged {
        d = d.evidence(
            Evidence::new(
                if a.intel_match {
                    "malicious_url"
                } else {
                    "suspicious_url"
                },
                format!("{} (host {}, score {}/100)", a.url, a.host, a.score),
            )
            .with_data(
                serde_json::json!({ "host": a.host, "score": a.score, "intel": a.intel_match }),
            ),
        );
        for r in &a.reasons {
            d = d.evidence(r.clone());
        }
    }
    for kw in &keywords {
        d = d.evidence(Evidence::new("keyword", format!("scam wording: \"{kw}\"")));
    }
    d = d.respond(ResponseAction::NotifyAdmins {
        message: format!(
            "Phishing link removed or flagged: {} ({})",
            top.url, top.reasons[0].summary
        ),
    });
    if policy.action_delete {
        d = d.respond(ResponseAction::DeleteMessages {
            count: Some(1),
            channel_id: None,
        });
    }
    if policy.action_warn {
        d = d.respond(ResponseAction::Warn {
            reason: format!("Malicious or suspicious link: {}", top.host),
        });
    }
    if policy.action_timeout {
        d = d.respond(ResponseAction::Timeout {
            duration_minutes: policy.timeout_minutes.clamp(1, 40320),
            reason: format!("Posted a flagged link ({})", top.host),
        });
    }
    if any_intel || max_score >= 85 {
        d = d.respond(ResponseAction::CreateIncident {
            title: "Phishing link posted".into(),
        });
    }
    Some(d.blocked(policy.action_delete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_known_blocklist_domain() {
        let policy = PhishingPolicy::default();
        let intel = vec!["evil.example".to_string()];
        let d = analyze_message(
            "free nitro https://evil.example/claim",
            &policy,
            &intel,
            &[],
        )
        .expect("detection");
        assert_eq!(d.kind, "known_phishing_url");
        assert_eq!(d.severity, Severity::Critical);
        assert!(d
            .recommended
            .iter()
            .any(|a| matches!(a, ResponseAction::Timeout { .. })));
    }

    #[test]
    fn flags_lookalike_domain() {
        let d = analyze_message(
            "gift for you https://dlscord-gift.com/claim",
            &PhishingPolicy::default(),
            &[],
            &[],
        )
        .expect("detection");
        assert_eq!(d.kind, "lookalike_domain");
        assert!(d.risk_score >= 70);
    }

    #[test]
    fn flags_punycode_ip_and_shortener() {
        let policy = PhishingPolicy::default();
        assert!(analyze_message("https://xn--dscrd-4na.com/login", &policy, &[], &[]).is_some());
        assert!(analyze_message("http://185.10.10.10/verify", &policy, &[], &[]).is_some());
        let short = analyze_message("https://bit.ly/abc123", &policy, &[], &[]);
        assert!(
            short.is_none(),
            "a bare shortener alone stays below the reporting threshold"
        );
    }

    #[test]
    fn normal_links_pass() {
        let policy = PhishingPolicy::default();
        assert!(analyze_message(
            "look at https://github.com/quadton/guard",
            &policy,
            &[],
            &[]
        )
        .is_none());
        assert!(analyze_message("join https://discord.gg/guard", &policy, &[], &[]).is_none());
        assert!(analyze_message(
            "docs at https://discord.com/developers/docs",
            &policy,
            &[],
            &[]
        )
        .is_none());
        assert!(analyze_message("no links here at all", &policy, &[], &[]).is_none());
    }

    #[test]
    fn provider_hit_flags_even_without_local_signal() {
        let hit = ProviderHit {
            url: "https://quiet-looking.example/x".into(),
            provider: "safe_browsing".into(),
            threat: "SOCIAL_ENGINEERING".into(),
        };
        let d = analyze_message(
            "check https://quiet-looking.example/x",
            &PhishingPolicy::default(),
            &[],
            &[hit],
        )
        .expect("detection");
        assert_eq!(d.severity, Severity::Critical);
        assert!(d.evidence.iter().any(|e| e.kind == "provider"));
    }

    #[test]
    fn userinfo_trick() {
        let d = analyze_message(
            "https://discord.com@evil.example/claim",
            &PhishingPolicy::default(),
            &[],
            &[],
        )
        .expect("detection");
        assert!(d.evidence.iter().any(|e| e.kind == "url_userinfo"));
    }
}
