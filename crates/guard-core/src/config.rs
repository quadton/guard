//! Environment driven configuration shared by the API and the bot.

use std::net::SocketAddr;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    Missing(&'static str),
    #[error("invalid value for {0}: {1}")]
    Invalid(&'static str, String),
    #[error("bot configuration is required for this binary: {0}")]
    Bot(&'static str),
}

fn var(name: &'static str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    var(name).ok_or(ConfigError::Missing(name))
}

fn truthy(v: Option<String>) -> bool {
    matches!(
        v.as_deref(),
        Some("1" | "true" | "TRUE" | "True" | "yes" | "on")
    )
}

fn parse_addr(name: &'static str, default: &str) -> Result<SocketAddr, ConfigError> {
    let raw = var(name).unwrap_or_else(|| default.to_string());
    raw.parse()
        .map_err(|e: std::net::AddrParseError| ConfigError::Invalid(name, e.to_string()))
}

#[derive(Clone, Debug)]
pub struct AiConfig {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub redis_url: Option<String>,
    pub api_bind: SocketAddr,
    pub bot_metrics_bind: SocketAddr,
    pub web_url: String,
    pub api_public_url: String,
    pub discord_client_id: String,
    pub discord_client_secret: String,
    pub discord_bot_token: String,
    pub oauth_redirect_url: String,
    pub dev_guild_id: Option<i64>,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,
    pub cookie_domain: Option<String>,
    pub dev_login: bool,
    pub retention_interval_secs: u64,
    pub safe_browsing_key: Option<String>,
    pub urlhaus_key: Option<String>,
    pub phishing_blocklist: Vec<String>,
    pub ai: Option<AiConfig>,
    pub log_format: String,
}

impl Config {
    /// Loads the common configuration. Discord credentials are optional here so
    /// that the API can start for local UI work without them; routes that need
    /// Discord return a clear 503 until the credentials exist.
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = required("DATABASE_URL")?;
        let web_url = var("GUARD_WEB_URL").unwrap_or_else(|| "http://localhost:3000".into());
        let api_public_url =
            var("GUARD_API_PUBLIC_URL").unwrap_or_else(|| "http://localhost:8080".into());
        let api_public_url = api_public_url.trim_end_matches('/').to_string();
        let oauth_redirect_url = var("DISCORD_OAUTH_REDIRECT_URL")
            .unwrap_or_else(|| format!("{api_public_url}/api/v1/auth/callback"));
        let cookie_secure = match var("GUARD_COOKIE_SECURE") {
            Some(v) => truthy(Some(v)),
            None => web_url.starts_with("https://"),
        };
        let session_ttl_hours = var("GUARD_SESSION_TTL_HOURS")
            .map(|v| {
                v.parse::<i64>()
                    .map_err(|e| ConfigError::Invalid("GUARD_SESSION_TTL_HOURS", e.to_string()))
            })
            .transpose()?
            .unwrap_or(168);
        let retention_interval_secs = var("GUARD_RETENTION_INTERVAL_SECS")
            .map(|v| {
                v.parse::<u64>().map_err(|e| {
                    ConfigError::Invalid("GUARD_RETENTION_INTERVAL_SECS", e.to_string())
                })
            })
            .transpose()?
            .unwrap_or(3600);
        let dev_guild_id = var("DISCORD_DEV_GUILD_ID")
            .map(|v| {
                v.parse::<i64>()
                    .map_err(|e| ConfigError::Invalid("DISCORD_DEV_GUILD_ID", e.to_string()))
            })
            .transpose()?;
        let ai = match (var("GUARD_AI_API_KEY"), var("GUARD_AI_MODEL")) {
            (Some(api_key), Some(model)) => Some(AiConfig {
                base_url: var("GUARD_AI_BASE_URL")
                    .unwrap_or_else(|| "https://api.openai.com/v1".into())
                    .trim_end_matches('/')
                    .to_string(),
                api_key,
                model,
            }),
            _ => None,
        };
        Ok(Self {
            database_url,
            redis_url: var("REDIS_URL"),
            api_bind: parse_addr("GUARD_API_BIND", "0.0.0.0:8080")?,
            bot_metrics_bind: parse_addr("GUARD_BOT_METRICS_BIND", "0.0.0.0:9100")?,
            web_url,
            api_public_url,
            discord_client_id: var("DISCORD_CLIENT_ID").unwrap_or_default(),
            discord_client_secret: var("DISCORD_CLIENT_SECRET").unwrap_or_default(),
            discord_bot_token: var("DISCORD_BOT_TOKEN").unwrap_or_default(),
            oauth_redirect_url,
            dev_guild_id,
            session_ttl_hours,
            cookie_secure,
            cookie_domain: var("GUARD_COOKIE_DOMAIN"),
            dev_login: truthy(var("GUARD_DEV_LOGIN")),
            retention_interval_secs,
            safe_browsing_key: var("GUARD_SAFE_BROWSING_KEY"),
            urlhaus_key: var("GUARD_URLHAUS_KEY"),
            phishing_blocklist: var("GUARD_PHISHING_BLOCKLIST")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            ai,
            log_format: var("GUARD_LOG_FORMAT").unwrap_or_else(|| "pretty".into()),
        })
    }

    /// OAuth login is available only when both client credentials are set.
    pub fn oauth_configured(&self) -> bool {
        !self.discord_client_id.is_empty() && !self.discord_client_secret.is_empty()
    }

    /// Bot token is required by the bot binary.
    pub fn require_bot_token(&self) -> Result<String, ConfigError> {
        if self.discord_bot_token.is_empty() {
            return Err(ConfigError::Bot("DISCORD_BOT_TOKEN"));
        }
        Ok(self.discord_bot_token.clone())
    }
}

/// Initializes tracing from `GUARD_LOG_FORMAT` and `RUST_LOG`.
pub fn init_tracing(format: &str) {
    use tracing_subscriber::fmt;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = fmt().with_env_filter(filter);
    if format == "json" {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.try_init();
    }
}
