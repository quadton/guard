//! Optional threat-intelligence providers for URL reputation.
//!
//! Design rules:
//! - Guard sends only the URL string to the provider; it never visits the page
//!   and never downloads attachments.
//! - Providers are optional and enabled by policy + API key.
//! - Queries have short timeouts, an in-process TTL cache, per-provider
//!   rate-limit cooldowns and automatic failover to the next provider.
//! - A provider error is never treated as "safe"; results simply stay local.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use guard_core::policy::PhishingPolicy;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::phishing::ProviderHit;

#[derive(Clone, Debug, Default)]
pub struct IntelConfig {
    pub safe_browsing_key: Option<String>,
    pub urlhaus_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderStatus {
    pub provider: String,
    pub configured: bool,
    pub enabled_by_policy: bool,
    pub cooling_down: bool,
}

struct CacheEntry {
    expires_at: Instant,
    hit: Option<ProviderHit>,
}

pub struct ThreatIntelClient {
    http: reqwest::Client,
    cfg: IntelConfig,
    cache: Mutex<HashMap<String, CacheEntry>>,
    cooldown_until: Mutex<HashMap<String, Instant>>,
}

const POSITIVE_TTL: Duration = Duration::from_secs(30 * 60);
const NEGATIVE_TTL: Duration = Duration::from_secs(10 * 60);
const RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(120);
const MAX_URLHAUS_PER_MESSAGE: usize = 4;

impl ThreatIntelClient {
    pub fn new(cfg: IntelConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .connect_timeout(Duration::from_secs(2))
            .user_agent("Guard/1.0 (Quadton; Discord security platform)")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            cfg,
            cache: Mutex::new(HashMap::new()),
            cooldown_until: Mutex::new(HashMap::new()),
        }
    }

    pub fn configured_providers(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.cfg.safe_browsing_key.is_some() {
            out.push("safe_browsing");
        }
        if self.cfg.urlhaus_key.is_some() {
            out.push("urlhaus");
        }
        out
    }

    pub fn status(&self, policy: &PhishingPolicy) -> Vec<ProviderStatus> {
        let now = Instant::now();
        let cooldown = self
            .cooldown_until
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        vec![
            ProviderStatus {
                provider: "safe_browsing".into(),
                configured: self.cfg.safe_browsing_key.is_some(),
                enabled_by_policy: policy.use_safe_browsing,
                cooling_down: cooldown.get("safe_browsing").is_some_and(|t| *t > now),
            },
            ProviderStatus {
                provider: "urlhaus".into(),
                configured: self.cfg.urlhaus_key.is_some(),
                enabled_by_policy: policy.use_urlhaus,
                cooling_down: cooldown.get("urlhaus").is_some_and(|t| *t > now),
            },
        ]
    }

    fn in_cooldown(&self, provider: &str) -> bool {
        let now = Instant::now();
        let mut guard = self
            .cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(until) = guard.get(provider) {
            if *until > now {
                return true;
            }
            guard.remove(provider);
        }
        false
    }

    fn set_cooldown(&self, provider: &str) {
        let mut guard = self
            .cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(provider.to_string(), Instant::now() + RATE_LIMIT_COOLDOWN);
    }

    fn cache_get(&self, url: &str) -> Option<Option<ProviderHit>> {
        let now = Instant::now();
        let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(url)
            .and_then(|e| (e.expires_at > now).then(|| e.hit.clone()))
    }

    fn cache_put(&self, url: &str, hit: Option<ProviderHit>) {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 4096 {
            let now = Instant::now();
            guard.retain(|_, e| e.expires_at > now);
            if guard.len() > 4096 {
                guard.clear();
            }
        }
        let ttl = if hit.is_some() {
            POSITIVE_TTL
        } else {
            NEGATIVE_TTL
        };
        guard.insert(
            url.to_string(),
            CacheEntry {
                expires_at: Instant::now() + ttl,
                hit,
            },
        );
    }

    /// Looks up up to a small number of URLs across enabled providers in
    /// priority order. Returns the hits found. Never panics or blocks long.
    pub async fn lookup(&self, policy: &PhishingPolicy, urls: &[String]) -> Vec<ProviderHit> {
        if !policy.enabled {
            return Vec::new();
        }
        let sb = policy.use_safe_browsing && self.cfg.safe_browsing_key.is_some();
        let uh = policy.use_urlhaus && self.cfg.urlhaus_key.is_some();
        if !sb && !uh {
            return Vec::new();
        }
        let urls: Vec<String> = urls.iter().take(8).cloned().collect();

        // Cache first.
        let mut hits: Vec<ProviderHit> = Vec::new();
        let mut pending: Vec<String> = Vec::new();
        for url in urls {
            match self.cache_get(&url) {
                Some(Some(hit)) => hits.push(hit),
                Some(None) => {}
                None => pending.push(url),
            }
        }
        if pending.is_empty() {
            return hits;
        }

        let mut resolved = false;
        if sb && !self.in_cooldown("safe_browsing") {
            match self.safe_browsing(&pending).await {
                Ok(found) => {
                    let found_urls: Vec<String> = found.iter().map(|(u, _)| u.clone()).collect();
                    for (url, threat) in found {
                        hits.push(ProviderHit {
                            url: url.clone(),
                            provider: "safe_browsing".into(),
                            threat,
                        });
                    }
                    for url in &pending {
                        if found_urls.iter().any(|f| f == url) {
                            if let Some(h) = hits.iter().find(|h| &h.url == url).cloned() {
                                self.cache_put(url, Some(h));
                            }
                        } else {
                            self.cache_put(url, None);
                        }
                    }
                    resolved = true;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "safe browsing lookup failed, failing over");
                }
            }
        }
        // URLhaus only runs for URLs not already flagged; it is the failover
        // and second opinion provider.
        if uh && !self.in_cooldown("urlhaus") && !(resolved && sb) {
            let remaining: Vec<String> = pending
                .iter()
                .take(MAX_URLHAUS_PER_MESSAGE)
                .cloned()
                .collect();
            match self.urlhaus(&remaining).await {
                Ok(found) => {
                    for (url, threat) in found {
                        let hit = ProviderHit {
                            url: url.clone(),
                            provider: "urlhaus".into(),
                            threat,
                        };
                        self.cache_put(&url, Some(hit.clone()));
                        hits.push(hit);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "urlhaus lookup failed");
                }
            }
        }
        for url in &pending {
            if !hits.iter().any(|h| &h.url == url) && resolved {
                // Already cached negative above.
            }
        }
        hits
    }

    async fn safe_browsing(&self, urls: &[String]) -> Result<Vec<(String, String)>, String> {
        let key = self
            .cfg
            .safe_browsing_key
            .as_ref()
            .ok_or("not configured")?;
        let body = json!({
            "client": { "clientId": "quadton-guard", "clientVersion": "1.0.0" },
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": urls.iter().map(|u| json!({ "url": u })).collect::<Vec<_>>()
            }
        });
        let resp = self
            .http
            .post(format!(
                "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"
            ))
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().as_u16() == 429 {
            self.set_cooldown("safe_browsing");
            return Err("rate limited (429)".into());
        }
        if !resp.status().is_success() {
            return Err(format!("http {}", resp.status().as_u16()));
        }
        let data: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        if let Some(matches) = data.get("matches").and_then(|m| m.as_array()) {
            for m in matches {
                let url = m
                    .pointer("/threat/url")
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();
                let threat = m
                    .get("threatType")
                    .and_then(|t| t.as_str())
                    .unwrap_or("THREAT")
                    .to_string();
                if !url.is_empty() {
                    out.push((url, threat));
                }
            }
        }
        Ok(out)
    }

    async fn urlhaus(&self, urls: &[String]) -> Result<Vec<(String, String)>, String> {
        let key = self.cfg.urlhaus_key.as_ref().ok_or("not configured")?;
        let mut out = Vec::new();
        for url in urls {
            let resp = self
                .http
                .post("https://urlhaus-api.abuse.ch/v1/url/")
                .header("Auth-Key", key)
                .form(&[("url", url.as_str())])
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if resp.status().as_u16() == 429 {
                self.set_cooldown("urlhaus");
                return Err("rate limited (429)".into());
            }
            if !resp.status().is_success() {
                return Err(format!("http {}", resp.status().as_u16()));
            }
            let data: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            let status = data
                .get("query_status")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if status == "ok" {
                let threat = data
                    .get("threat")
                    .and_then(|t| t.as_str())
                    .unwrap_or("malware");
                out.push((url.clone(), format!("URLhaus lists this URL ({threat})")));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_providers_means_no_requests() {
        let client = ThreatIntelClient::new(IntelConfig::default());
        assert!(client.configured_providers().is_empty());
        let status = client.status(&PhishingPolicy::default());
        assert!(status.iter().all(|s| !s.configured));
        let hits = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                client
                    .lookup(&PhishingPolicy::default(), &["https://example.com".into()])
                    .await
            });
        assert!(hits.is_empty());
    }
}
