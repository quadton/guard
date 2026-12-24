//! Shared application state: database, HTTP client, real-time bus, rate limiter.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use guard_core::Config;
use guard_db::Store;
use guard_engine::intel::{IntelConfig, ThreatIntelClient};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct AppState {
    pub store: Store,
    pub cfg: Config,
    pub http: reqwest::Client,
    pub realtime: Realtime,
    pub intel: Arc<ThreatIntelClient>,
    pub rate: RateLimiter,
    pub tickets: WsTickets,
    pub boot_time: DateTime<Utc>,
    pub request_count: AtomicU64,
    pub error_count: AtomicU64,
    pub redis_ok: AtomicBool,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub async fn new(cfg: Config, store: Store) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(format!("Guard-API/{VERSION}"))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let (realtime, redis_manager) = Realtime::new(cfg.redis_url.as_deref()).await;
        let intel = Arc::new(ThreatIntelClient::new(IntelConfig {
            safe_browsing_key: cfg.safe_browsing_key.clone(),
            urlhaus_key: cfg.urlhaus_key.clone(),
        }));
        let rate = RateLimiter::new(redis_manager.clone());
        Arc::new(Self {
            store,
            cfg,
            http,
            realtime,
            intel,
            rate,
            tickets: WsTickets::default(),
            boot_time: Utc::now(),
            request_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            redis_ok: AtomicBool::new(redis_manager.is_some()),
        })
    }
}

// ------------------------------------------------------------------- crypto --
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time comparison for tokens.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ----------------------------------------------------------------- realtime --
/// Fan-out bus for dashboard WebSocket events.
///
/// With Redis configured, the API publishes to the `guard:events` channel and a
/// background task subscribes to it. The bot also publishes there, so events
/// flow between processes and between API replicas. Without Redis, events are
/// delivered in-process only and the bot's events are not relayed.
#[derive(Clone)]
pub struct Realtime {
    tx: broadcast::Sender<Value>,
    redis: Option<redis::aio::ConnectionManager>,
}

impl Realtime {
    pub async fn new(redis_url: Option<&str>) -> (Self, Option<redis::aio::ConnectionManager>) {
        let (tx, _) = broadcast::channel::<Value>(2048);
        let mut manager = None;
        if let Some(url) = redis_url {
            match redis::Client::open(url) {
                Ok(client) => match redis::aio::ConnectionManager::new(client.clone()).await {
                    Ok(conn) => {
                        manager = Some(conn.clone());
                        let tx_clone = tx.clone();
                        let url_owned = url.to_string();
                        tokio::spawn(async move {
                            redis_subscriber_loop(client, url_owned, tx_clone).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "redis unavailable; real-time fan-out runs in-process only")
                    }
                },
                Err(e) => tracing::warn!(error = %e, "invalid REDIS_URL; continuing without Redis"),
            }
        }
        (
            Self {
                tx,
                redis: manager.clone(),
            },
            manager,
        )
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.tx.subscribe()
    }

    pub fn redis_available(&self) -> bool {
        self.redis.is_some()
    }

    /// Publishes an event. Falls back to local delivery when Redis is absent or fails.
    pub async fn publish(&self, event: Value) {
        if let Some(conn) = &self.redis {
            let mut conn = conn.clone();
            let payload = event.to_string();
            let result: Result<i64, redis::RedisError> = redis::cmd("PUBLISH")
                .arg("guard:events")
                .arg(payload)
                .query_async(&mut conn)
                .await;
            if result.is_ok() {
                return;
            }
            tracing::warn!("redis publish failed; delivering locally");
        }
        let _ = self.tx.send(event);
    }

    /// Publishes a control command for the bot on the `guard:control` channel.
    pub async fn publish_control(&self, command: Value) -> bool {
        if let Some(conn) = &self.redis {
            let mut conn = conn.clone();
            let payload = command.to_string();
            let result: Result<i64, redis::RedisError> = redis::cmd("PUBLISH")
                .arg("guard:control")
                .arg(payload)
                .query_async(&mut conn)
                .await;
            return result.is_ok();
        }
        false
    }
}

async fn redis_subscriber_loop(client: redis::Client, url: String, tx: broadcast::Sender<Value>) {
    loop {
        match client.get_async_pubsub().await {
            Ok(mut pubsub) => {
                if let Err(e) = pubsub.subscribe("guard:events").await {
                    tracing::warn!(error = %e, "redis subscribe failed");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
                tracing::info!("subscribed to Redis channel guard:events");
                let mut stream = pubsub.on_message();
                use futures_util::StreamExt;
                while let Some(msg) = stream.next().await {
                    if let Ok(payload) = msg.get_payload::<String>() {
                        if let Ok(value) = serde_json::from_str::<Value>(&payload) {
                            let _ = tx.send(value);
                        }
                    }
                }
                tracing::warn!("redis event stream ended; reconnecting in 2s");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => {
                tracing::debug!(error = %e, url = %redact_url(&url), "redis connect failed; retrying");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

fn redact_url(url: &str) -> String {
    // Hide credentials in logs: scheme://host
    match url::Url::parse(url) {
        Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("redis")),
        Err(_) => "redis".into(),
    }
}

// -------------------------------------------------------------- rate limits --
pub enum RateDecision {
    Allowed { remaining: u32 },
    Denied { retry_after: u64 },
}

pub struct RateLimiter {
    buckets: DashMap<String, VecDeque<Instant>>,
    redis: Option<redis::aio::ConnectionManager>,
}

impl RateLimiter {
    pub fn new(redis: Option<redis::aio::ConnectionManager>) -> Self {
        Self {
            buckets: DashMap::new(),
            redis,
        }
    }

    /// Fixed-window counter in Redis when available, sliding window in memory otherwise.
    pub async fn check(
        &self,
        bucket: &str,
        key: &str,
        limit: u32,
        window_secs: u64,
    ) -> RateDecision {
        if let Some(conn) = &self.redis {
            let mut conn = conn.clone();
            let rkey = format!("guard:rl:{bucket}:{key}:{}", window_secs);
            let result: Result<(i64, i64), redis::RedisError> = redis::pipe()
                .atomic()
                .cmd("INCR")
                .arg(&rkey)
                .cmd("EXPIRE")
                .arg(&rkey)
                .arg(window_secs as i64)
                .arg("NX")
                .query_async(&mut conn)
                .await;
            if let Ok((count, _)) = result {
                if count > limit as i64 {
                    return RateDecision::Denied {
                        retry_after: window_secs,
                    };
                }
                return RateDecision::Allowed {
                    remaining: limit.saturating_sub(count as u32),
                };
            }
        }
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);
        let map_key = format!("{bucket}:{key}");
        let mut entry = self.buckets.entry(map_key).or_default();
        while entry
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            entry.pop_front();
        }
        if entry.len() >= limit as usize {
            let retry = entry
                .front()
                .map(|t| {
                    window
                        .saturating_sub(now.duration_since(*t))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(window_secs);
            return RateDecision::Denied { retry_after: retry };
        }
        entry.push_back(now);
        RateDecision::Allowed {
            remaining: limit.saturating_sub(entry.len() as u32),
        }
    }

    /// Periodic cleanup of idle in-memory buckets.
    pub fn cleanup(&self) {
        let now = Instant::now();
        self.buckets.retain(|_, q| {
            q.back()
                .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(900))
        });
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

// -------------------------------------------------------------- ws tickets --
/// Short-lived single-use tickets for WebSocket authentication. This lets the
/// browser connect cross-origin without exposing the session cookie.
#[derive(Default)]
pub struct WsTickets {
    tickets: DashMap<String, (i64, Instant)>,
}

impl WsTickets {
    pub fn issue(&self, user_id: i64) -> String {
        let now = Instant::now();
        self.tickets
            .retain(|_, (_, created)| now.duration_since(*created) < Duration::from_secs(60));
        // Bound memory against abuse.
        if self.tickets.len() > 50_000 {
            self.tickets.clear();
        }
        let ticket = random_token(24);
        self.tickets.insert(ticket.clone(), (user_id, now));
        ticket
    }

    pub fn redeem(&self, ticket: &str) -> Option<i64> {
        let (_, (user_id, created)) = self.tickets.remove(ticket)?;
        if created.elapsed() <= Duration::from_secs(60) {
            Some(user_id)
        } else {
            None
        }
    }
}

pub fn incr(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}
