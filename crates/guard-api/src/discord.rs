//! Minimal, typed Discord OAuth2 client (authorization code flow + identify + guilds).

use guard_db::auth::DiscordGuildInfo;
use serde::Deserialize;
use std::time::Duration;

use crate::error::{ApiError, ApiResult};

const DISCORD_API: &str = "https://discord.com/api/v10";

#[derive(Debug, Deserialize)]
pub struct DiscordUser {
    pub id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscordPartialGuild {
    id: String,
    name: String,
    icon: Option<String>,
    owner: Option<bool>,
    permissions: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Clone)]
pub struct DiscordOAuth {
    client: reqwest::Client,
    pub client_id: String,
    client_secret: String,
    pub redirect_uri: String,
}

impl DiscordOAuth {
    pub fn new(
        client: reqwest::Client,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
    ) -> Self {
        Self {
            client,
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            redirect_uri: redirect_uri.to_string(),
        }
    }

    pub fn configured(&self) -> bool {
        !self.client_id.is_empty() && !self.client_secret.is_empty()
    }

    /// Builds the Discord authorization URL.
    pub fn authorize_url(&self, state: &str) -> String {
        let mut url = url::Url::parse("https://discord.com/oauth2/authorize").expect("static url");
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", "identify guilds")
            .append_pair("state", state)
            .append_pair("prompt", "none");
        url.to_string()
    }

    pub async fn exchange_code(&self, code: &str) -> ApiResult<String> {
        let resp = self
            .client
            .post("https://discord.com/api/oauth2/token")
            .timeout(Duration::from_secs(10))
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
            ])
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "discord token exchange failed");
                ApiError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "oauth_unavailable",
                    "Discord could not be reached. Try again.",
                )
            })?;
        if !resp.status().is_success() {
            tracing::warn!(status = %resp.status(), "discord token exchange rejected");
            return Err(ApiError::bad_request(
                "oauth_failed",
                "Discord rejected the sign-in. Please try again.",
            ));
        }
        let token: TokenResponse = resp.json().await.map_err(|_| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "oauth_unavailable",
                "Discord returned an unexpected response.",
            )
        })?;
        Ok(token.access_token)
    }

    pub async fn fetch_user(&self, access_token: &str) -> ApiResult<DiscordUser> {
        let resp = self
            .client
            .get(format!("{DISCORD_API}/users/@me"))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|_| {
                ApiError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "oauth_unavailable",
                    "Discord could not be reached.",
                )
            })?;
        if !resp.status().is_success() {
            return Err(ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "oauth_failed",
                "Could not load your Discord profile.",
            ));
        }
        resp.json().await.map_err(|_| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "oauth_failed",
                "Discord returned an unexpected profile.",
            )
        })
    }

    /// Fetches the user's guilds, following Discord's `after` pagination until
    /// fewer than 200 guilds are returned (capped at 2000 for safety).
    pub async fn fetch_guilds(&self, access_token: &str) -> ApiResult<Vec<DiscordGuildInfo>> {
        let mut out: Vec<DiscordGuildInfo> = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..10 {
            let mut req = self
                .client
                .get(format!("{DISCORD_API}/users/@me/guilds"))
                .query(&[("limit", "200")])
                .bearer_auth(access_token);
            if let Some(a) = &after {
                req = req.query(&[("after", a)]);
            }
            let resp = req.send().await.map_err(|_| {
                ApiError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "oauth_unavailable",
                    "Discord could not be reached.",
                )
            })?;
            if !resp.status().is_success() {
                return Err(ApiError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "oauth_failed",
                    "Could not load your Discord servers.",
                ));
            }
            let page: Vec<DiscordPartialGuild> = resp.json().await.map_err(|_| {
                ApiError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "oauth_failed",
                    "Discord returned an unexpected server list.",
                )
            })?;
            let count = page.len();
            let last_id = page.last().map(|g| g.id.clone());
            for g in page {
                if let Ok(id) = g.id.parse::<i64>() {
                    out.push(DiscordGuildInfo {
                        id,
                        name: g.name,
                        icon: g.icon,
                        owner: g.owner.unwrap_or(false),
                        permissions: g
                            .permissions
                            .as_deref()
                            .and_then(|p| p.parse::<i64>().ok())
                            .unwrap_or(0),
                    });
                }
            }
            if count < 200 {
                break;
            }
            match last_id {
                Some(id) if after.as_deref() != Some(id.as_str()) => after = Some(id),
                _ => break,
            }
        }
        Ok(out)
    }
}
