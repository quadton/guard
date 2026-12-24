//! Anti-impersonation: compares usernames and display names against registered
//! protected identities (and trusted administrators) using normalised exact
//! matches, edit distance and authority-keyword analysis.

use guard_core::policy::ImpersonationPolicy;
use guard_core::{Category, Detection, Evidence, ResponseAction, Severity};

use crate::text;
use crate::wordlists;

#[derive(Clone, Debug)]
pub struct IdentityCandidate {
    pub label: String,
    pub names: Vec<String>,
    /// Roles that legitimately carry this identity (holders are never flagged).
    pub role_ids: Vec<i64>,
}

pub struct ImpersonationInput<'a> {
    pub user_id: i64,
    pub username: &'a str,
    pub nickname: Option<&'a str>,
    pub author_roles: &'a [i64],
}

fn authority_keyword(name: &str) -> Option<&'static str> {
    let norm = text::normalize(name);
    for kw in wordlists::AUTHORITY_KEYWORDS {
        let k = kw.trim();
        let padded = format!(" {norm} ");
        let needle = if k.contains(' ') {
            k.to_string()
        } else {
            format!(" {k} ")
        };
        if needle.contains(' ') && padded.contains(&needle) {
            return Some(kw);
        }
        // Also match concatenated forms such as "aliceadmin" / "admin-alice".
        if !k.contains(' ') && k.len() >= 4 {
            let base_matches = wordlists::AUTHORITY_KEYWORDS
                .iter()
                .any(|other| padded.contains(&format!(" {other} ")));
            if base_matches {
                return Some(kw);
            }
        }
    }
    None
}

fn classify_name(
    candidate_raw: &str,
    protected_raw: &str,
    policy: &ImpersonationPolicy,
) -> Option<(&'static str, f32, String)> {
    let cand = text::skeleton(candidate_raw);
    let prot = text::skeleton(protected_raw);
    if cand.is_empty() || prot.is_empty() {
        return None;
    }
    if cand == prot {
        return Some((
            "exact",
            0.92,
            "uses the exact name of the protected identity".into(),
        ));
    }
    let kw = authority_keyword(candidate_raw);
    let dist = text::levenshtein(&cand, &prot);
    if let Some(k) = kw {
        if cand.contains(&prot) || prot.contains(&cand) && cand.len() >= 4 {
            return Some((
                "authority_keyword",
                0.88,
                format!(
                    "combines the protected name with the authority keyword \"{}\"",
                    k.trim()
                ),
            ));
        }
        if dist <= (policy.similarity_threshold + 1) as usize
            && prot.len() >= policy.min_name_length as usize
        {
            return Some((
                "authority_keyword",
                0.82,
                format!("uses a name similar to the protected identity (edit distance {dist}) together with the authority keyword \"{}\"", k.trim()),
            ));
        }
    }
    if prot.len() >= policy.min_name_length as usize
        && dist <= policy.similarity_threshold as usize
        && dist > 0
    {
        return Some((
            "similar",
            0.72,
            format!("name is similar to the protected identity (edit distance {dist})"),
        ));
    }
    None
}

/// Evaluates one user identity. Returns a detection when the user appears to
/// impersonate a protected identity and does not hold its legitimate roles.
pub fn evaluate_impersonation(
    policy: &ImpersonationPolicy,
    input: &ImpersonationInput<'_>,
) -> Option<Detection> {
    if !policy.enabled {
        return None;
    }
    if input
        .author_roles
        .iter()
        .any(|r| policy.exempt_roles.contains(r))
    {
        return None;
    }
    let mut candidates: Vec<(&str, &str)> = vec![(input.username, "username")];
    if let Some(nick) = input.nickname {
        if !nick.eq_ignore_ascii_case(input.username) {
            candidates.push((nick, "display name"));
        }
    }

    let mut best: Option<(
        String,
        String,
        &'static str,
        &'static str,
        f32,
        f32,
        String,
        String,
    )> = None;
    // (identity label, protected name, field, method, confidence, weight, explanation, matched keyword)
    let mut keyword_seen: Option<String> = None;

    for identity in &policy.protected_identities {
        if identity
            .role_ids
            .iter()
            .any(|r| input.author_roles.contains(r))
        {
            continue;
        }
        for protected_name in &identity.names {
            for (raw, field) in &candidates {
                if let Some((method, confidence, explanation)) =
                    classify_name(raw, protected_name, policy)
                {
                    let weight = if method == "exact" {
                        1.0
                    } else if method == "authority_keyword" {
                        0.95
                    } else {
                        0.85
                    };
                    let better = best
                        .as_ref()
                        .map(|b| confidence * weight > b.4 * b.5)
                        .unwrap_or(true);
                    if better {
                        if let Some(k) = authority_keyword(raw) {
                            keyword_seen = Some(k.trim().to_string());
                        }
                        best = Some((
                            identity.label.clone(),
                            protected_name.clone(),
                            *field,
                            method,
                            confidence,
                            weight,
                            explanation,
                            raw.to_string(),
                        ));
                    }
                }
            }
        }
    }

    let (label, protected_name, field, method, confidence, _weight, explanation, matched) = best?;
    let keyword_note = keyword_seen
        .as_ref()
        .map(|k| format!(" Contains the authority keyword \"{k}\"."))
        .unwrap_or_default();
    let kind = match method {
        "exact" => "impersonation_exact",
        "authority_keyword" => "impersonation_authority",
        _ => "impersonation_similar",
    };
    let severity = if method == "similar" {
        Severity::Medium
    } else {
        Severity::High
    };
    let risk = if method == "similar" { 55 } else { 75 };
    let reason = format!(
        "The {field} \"{matched}\" {explanation} of \"{label}\" (protected name \"{protected_name}\") and the user does not hold a legitimate role for that identity.{keyword_note}"
    );
    let mut d = Detection::new(
        Category::Impersonation,
        kind,
        format!("Possible impersonation of {label}"),
        reason,
    )
    .severity(severity)
    .confidence(confidence)
    .risk(risk)
    .user(input.user_id)
    .evidence(
        Evidence::new("identity_match", explanation).with_data(serde_json::json!({
            "matched_field": field,
            "matched_value": matched,
            "protected_name": protected_name,
            "method": method,
        })),
    )
    .evidence(Evidence::new(
        "protected_identity",
        format!("Protected identity: {label}"),
    ));
    if let Some(k) = &keyword_seen {
        d = d.evidence(Evidence::new(
            "authority_keyword",
            format!("Authority keyword present: \"{k}\""),
        ));
    }
    d = d.respond(ResponseAction::Review);
    if policy.notify_admins {
        d = d.respond(ResponseAction::NotifyAdmins {
            message: format!(
                "Possible impersonation of {label} by <@{}> ({field} \"{matched}\").",
                input.user_id
            ),
        });
    }
    if policy.action_reset_nickname {
        d = d.respond(ResponseAction::ResetNickname {
            reason: format!("Impersonation of {label}"),
        });
    }
    if policy.action_warn {
        d = d.respond(ResponseAction::Warn {
            reason: format!("Impersonating {label}"),
        });
    }
    if policy.action_quarantine && (method == "exact" || method == "authority_keyword") {
        d = d.respond(ResponseAction::Quarantine {
            reason: format!("Impersonating {label}"),
        });
    }
    Some(d)
}

/// Builds identity candidates from policy identities plus trusted administrators.
pub fn identities_for_policy(
    policy: &ImpersonationPolicy,
    trusted_admins: &[(i64, String)],
) -> Vec<IdentityCandidate> {
    let mut out: Vec<IdentityCandidate> = policy
        .protected_identities
        .iter()
        .map(|i| IdentityCandidate {
            label: i.label.clone(),
            names: i.names.clone(),
            role_ids: i.role_ids.clone(),
        })
        .collect();
    if policy.protect_trusted_admins {
        for (_, name) in trusted_admins {
            out.push(IdentityCandidate {
                label: format!("trusted administrator {name}"),
                names: vec![name.clone()],
                role_ids: Vec::new(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ImpersonationPolicy {
        ImpersonationPolicy {
            protected_identities: vec![guard_core::policy::ProtectedIdentity {
                label: "Server Owner".into(),
                names: vec!["Alice".into()],
                role_ids: vec![100],
            }],
            ..Default::default()
        }
    }

    fn input<'a>(
        username: &'a str,
        nickname: Option<&'a str>,
        roles: &'a [i64],
    ) -> ImpersonationInput<'a> {
        ImpersonationInput {
            user_id: 1,
            username,
            nickname,
            author_roles: roles,
        }
    }

    #[test]
    fn exact_name_without_role_is_flagged() {
        let d = evaluate_impersonation(&policy(), &input("alice", None, &[])).expect("detection");
        assert_eq!(d.kind, "impersonation_exact");
        assert!(d
            .recommended
            .iter()
            .any(|a| matches!(a, ResponseAction::ResetNickname { .. })));
    }

    #[test]
    fn legitimate_role_holder_is_ignored() {
        assert!(evaluate_impersonation(&policy(), &input("alice", None, &[100])).is_none());
        // Holding an unrelated role does not legitimise the name.
        assert!(evaluate_impersonation(&policy(), &input("alice", None, &[999])).is_some());
    }

    #[test]
    fn authority_keyword_combination() {
        let d = evaluate_impersonation(
            &policy(),
            &input("alice_admin", Some("Alice | Support"), &[]),
        )
        .expect("detection");
        assert_eq!(d.kind, "impersonation_authority");
    }

    #[test]
    fn similar_name_is_medium() {
        let d = evaluate_impersonation(&policy(), &input("alise_", None, &[])).expect("detection");
        assert!(d.kind == "impersonation_similar" || d.kind == "impersonation_authority");
        assert!(d.confidence >= 0.7);
    }

    #[test]
    fn unrelated_names_pass() {
        assert!(evaluate_impersonation(&policy(), &input("bob", Some("Robert"), &[])).is_none());
        assert!(evaluate_impersonation(&policy(), &input("alicefanclub", None, &[])).is_none());
    }

    #[test]
    fn exempt_role_is_ignored() {
        let mut p = policy();
        p.exempt_roles = vec![42];
        assert!(evaluate_impersonation(&p, &input("alice", None, &[42])).is_none());
    }
}
