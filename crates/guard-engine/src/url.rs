//! URL extraction and host helpers. Guard never visits a link to analyse it;
//! everything here is pure string analysis.

use url::Url;

/// Domains used by link shorteners. Unknown shorteners hide the destination,
/// so they contribute to the suspicion score.
pub const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "v.gd",
    "ow.ly",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "adf.ly",
    "bit.do",
    "s.id",
    "shrtco.de",
    "bl.ink",
    "trib.al",
    "lnkd.in",
    "db.tt",
    "qr.ae",
    "mcaf.ee",
    "su.pr",
    "x.co",
    "clck.ru",
    "u.to",
    "dlvr.it",
    "soo.gd",
    "linktr.ee",
];

/// TLDs with historically high abuse rates. Unknown TLDs are not blocked.
pub const SUSPICIOUS_TLDS: &[&str] = &[
    "zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "work", "quest", "cam",
    "rest", "buzz", "monster", "sbs", "lol", "icu", "cyou", "bond", "bar", "cfd", "fit", "life",
    "online", "site", "website", "space", "store", "shop", "live", "win", "bid", "loan",
    "download", "racing", "stream", "gift", "date", "review", "country", "science", "party", "men",
    "cricket",
];

/// Multi-label public suffixes handled by the approximate registrable-domain helper.
const MULTI_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "com.br",
    "com.mx", "com.ar", "com.sg", "com.tr", "co.in", "co.za", "co.nz", "com.cn", "com.hk",
    "com.tw", "com.my", "com.ph", "com.vn", "com.pk", "com.ng", "com.eg", "com.ua", "co.kr",
    "co.id", "com.co", "com.pe", "com.ve", "com.pl", "com.ru", "co.il",
];

/// Extracts candidate URLs: full `http(s)://` links and bare `domain.tld/path`
/// strings. Trailing punctuation is trimmed.
pub fn extract_urls(content: &str) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for raw in content.split(|c: char| {
        c.is_whitespace() || matches!(c, '<' | '>' | '"' | '`' | '|' | '(' | ')' | '[' | ']')
    }) {
        let candidate = raw
            .trim_matches(|c: char| {
                matches!(
                    c,
                    ',' | '.' | ';' | ':' | '!' | '?' | '\'' | '*' | '_' | '~'
                )
            })
            .trim();
        if candidate.len() < 4 {
            continue;
        }
        let lower = candidate.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            if !urls.iter().any(|u| u.eq_ignore_ascii_case(candidate)) {
                urls.push(candidate.to_string());
            }
            continue;
        }
        // Bare host like "discord-gift.com/claim" or "free-nitro.xyz".
        if candidate.contains('.') && !candidate.contains(' ') && host_like(candidate) {
            if !urls.iter().any(|u| u.eq_ignore_ascii_case(candidate)) {
                urls.push(candidate.to_string());
            }
        }
    }
    urls
}

fn host_like(candidate: &str) -> bool {
    let host_part = candidate.split('/').next().unwrap_or(candidate);
    let host_part = host_part.split('?').next().unwrap_or(host_part);
    let host_part = host_part.split(':').next().unwrap_or(host_part);
    if !host_part.contains('.') {
        return false;
    }
    let tld = host_part.rsplit('.').next().unwrap_or("");
    tld.len() >= 2
        && tld.len() <= 24
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && !candidate.contains("{{")
        && !candidate.contains("..")
}

/// Parses a host from a URL or bare host, lowercased without a trailing dot.
/// Returns `None` for unparseable input. Never performs network I/O.
pub fn host_of(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    if let Ok(parsed) = Url::parse(&with_scheme) {
        if let Some(h) = parsed.host_str() {
            let host = h.trim_end_matches('.').to_ascii_lowercase();
            return if host.contains('.') { Some(host) } else { None };
        }
    }
    // Fallback for URLs the WHATWG parser rejects, such as malformed punycode
    // labels. Rejected URLs are exactly the kind we still want to inspect.
    let after = with_scheme.split("://").nth(1)?;
    let authority = after.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()?
            .trim_start_matches('[')
            .to_string()
    } else {
        host_port.split(':').next()?.to_string()
    };
    let host = host.trim_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host)
}

/// Normalised form of a URL for dedupe and intel comparison.
pub fn canonical_url(raw: &str) -> String {
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    match Url::parse(&with_scheme) {
        Ok(u) => {
            let host = u
                .host_str()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let path = u.path().trim_end_matches('/');
            format!("{host}{path}")
        }
        Err(_) => raw.trim().to_ascii_lowercase(),
    }
}

/// True when `host` equals `domain` or is a subdomain of it.
pub fn host_matches(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Approximate registrable domain, e.g. `a.b.example.co.uk` -> `example.co.uk`.
pub fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return host.to_ascii_lowercase();
    }
    let last_two = labels[labels.len() - 2..].join(".");
    if MULTI_SUFFIXES.contains(&last_two.as_str()) && labels.len() >= 3 {
        return labels[labels.len() - 3..].join(".");
    }
    last_two
}

/// The top-level domain label.
pub fn tld_of(host: &str) -> &str {
    host.trim_end_matches('.').rsplit('.').next().unwrap_or("")
}

/// True when the host is an IPv4 or IPv6 literal (often used to bypass filters).
pub fn is_ip_host(host: &str) -> bool {
    if host.starts_with('[') || host.contains(':') {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
}

/// True when any label is punycode (an IDN that may contain lookalike glyphs).
pub fn is_punycode(host: &str) -> bool {
    host.split('.').any(|label| label.starts_with("xn--"))
}

/// True when the host is non-ASCII after parsing (IDN).
pub fn has_non_ascii(host: &str) -> bool {
    !host.is_ascii()
}

pub fn is_shortener(host: &str) -> bool {
    SHORTENERS.iter().any(|s| host_matches(host, s))
}

pub fn has_suspicious_tld(host: &str) -> bool {
    SUSPICIOUS_TLDS.contains(&tld_of(host))
}

/// True when the URL embeds credentials or an `@` that hides the real host,
/// e.g. `https://discord.com@evil.example/`.
pub fn has_userinfo_trick(raw: &str) -> bool {
    let after_scheme = raw.split("://").nth(1).unwrap_or(raw);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    authority.contains('@')
}

/// True when a URL has an unusual number of subdomains, often used to bury a
/// brand name, e.g. `discord.com.login.verify.account.evil.example`.
pub fn subdomain_depth(host: &str) -> usize {
    host.split('.').count().saturating_sub(2)
}

/// Whether the URL path looks like an OAuth / authorization endpoint.
pub fn looks_like_oauth_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("oauth")
        || lower.contains("authorize")
        || lower.contains("authorization")
        || lower.contains("/login")
        || lower.contains("access_token")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_urls_from_text() {
        let urls = extract_urls("join https://discord.gg/abc now, or visit free-nitro.xyz/claim!");
        assert!(urls.iter().any(|u| u == "https://discord.gg/abc"));
        assert!(urls.iter().any(|u| u == "free-nitro.xyz/claim"));
    }

    #[test]
    fn host_helpers() {
        assert_eq!(
            host_of("https://Example.COM./path").as_deref(),
            Some("example.com")
        );
        assert!(host_matches("cdn.discord.com", "discord.com"));
        assert!(!host_matches("notdiscord.com", "discord.com"));
        assert_eq!(registrable_domain("a.b.example.co.uk"), "example.co.uk");
        assert!(is_punycode("xn--dscrd-4na.com"));
        assert!(is_ip_host("127.0.0.1"));
        assert!(is_shortener("bit.ly"));
        assert!(has_suspicious_tld("claim-now.xyz"));
        assert!(has_userinfo_trick("https://discord.com@evil.example/"));
    }
}
