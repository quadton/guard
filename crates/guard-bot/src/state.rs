//! Shared bot state, cached guild policy bundles and real-time publishing.
//!
//! Policy bundles are read from PostgreSQL and cached for a few seconds so a
//! busy server does not hit the database on every message. Dashboard updates
//! arrive over Redis (`guard:control`) and invalidate the cache immediately.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use guard_core::policy::*;
use guard_core::{Config, Detection, Plan, SecurityEvent};
use guard_db::models::*;
use guard_db::Store;
use guard_engine::intel::{IntelConfig, ThreatIntelClient};
use guard_engine::nuke::NukeTracker;
use guard_engine::raid::RaidTracker;
use guard_engine::spam::SpamTracker;
use serde_json::{json, Value};
use serenity::model::channel::PermissionOverwrite;
use serenity::model::id::ChannelId;
use uuid::Uuid;

const BUNDLE_TTL: Duration = Duration::from_secs(10);

/// Everything the bot needs to evaluate one guild, loaded in a single pass.
pub struct GuildBundle {
    pub settings: GuildSettings,
    pub plan: Plan,
    pub enabled: HashMap<String, bool>,
    pub antiraid: AntiRaidPolicy,
    pub antinuke: AntiNukePolicy,
    pub antispam: AntiSpamPolicy,
    pub automod: AutoModPolicy,
    pub verification: VerificationPolicy,
    pub phishing: PhishingPolicy,
    pub impersonation: ImpersonationPolicy,
    pub antibot: AntiBotPolicy,
    pub account: AccountSecurityPolicy,
    pub moderation: ModerationPolicy,
    pub trusted: Vec<i64>,
    pub protected: Vec<ProtectedResourceRow>,
    pub exemptions: Vec<ExemptionRow>,
    pub intel: Vec<String>,
}

impl GuildBundle {
    /// True when the policy row is enabled (the typed config's own `enabled`
    /// flag is already folded in by `load_bundle`).
    pub fn on(&self, key: &str) -> bool {
        *self.enabled.get(key).unwrap_or(&false)
    }

    /// True when a role or channel is exempt from `system` (antispam, automod,
    /// impersonation, phishing, antibot, antinuke).
    pub fn exempt(&self, system: &str, role_ids: &[i64], channel_id: Option<i64>) -> bool {
        self.exemptions.iter().any(|e| {
            e.systems.iter().any(|s| s == system)
                && ((e.kind == "role" && role_ids.contains(&e.target_id))
                    || (e.kind == "channel" && channel_id == Some(e.target_id)))
        })
    }

    pub fn is_protected(&self, kind: &str, target_id: i64) -> bool {
        self.protected
            .iter()
            .any(|p| p.kind == kind && p.target_id == target_id)
    }
}

#[derive(Default)]
pub struct GuildTrackers {
    pub raid: RaidTracker,
    pub nuke: NukeTracker,
    pub spam: SpamTracker,
    /// Automation cooldown: (automation id, member id) -> last real run.
    pub cooldowns: HashMap<(Uuid, i64), DateTime<Utc>>,
    pub last_join_at: Option<DateTime<Utc>>,
    pub last_raid_alert: Option<DateTime<Utc>>,
    /// Last impersonation check per member (checked at most every 30 minutes).
    pub impersonation_checked: HashMap<i64, DateTime<Utc>>,
}

pub struct Lockdown {
    pub started_at: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub minutes: u32,
    pub reason: String,
    pub source: String,
    /// Channels that were locked: (channel id, previous @everyone overwrite).
    pub previous: Vec<(ChannelId, Option<PermissionOverwrite>)>,
}

#[derive(Clone)]
pub struct PendingChallenge {
    pub record_id: Uuid,
    pub method: String,
    pub expires_at: DateTime<Utc>,
    pub guild_id: i64,
    pub user_id: i64,
}

pub struct BotState {
    pub store: Store,
    pub cfg: Config,
    pub intel: Arc<ThreatIntelClient>,
    pub redis: Option<redis::aio::ConnectionManager>,
    pub bundles: Mutex<HashMap<i64, (Instant, Arc<GuildBundle>)>>,
    pub owners: Mutex<HashMap<i64, i64>>,
    pub trackers: Mutex<HashMap<i64, GuildTrackers>>,
    pub lockdowns: Mutex<HashMap<i64, Lockdown>>,
    pub challenges: Mutex<HashMap<(i64, i64), PendingChallenge>>,
    pub bot_id: AtomicU64,
    pub guild_count: AtomicUsize,
    pub events_processed: AtomicU64,
    pub errors: AtomicU64,
    pub workers_started: AtomicBool,
    pub started_at: DateTime<Utc>,
    pub shard: Mutex<Option<(u32, u32)>>,
    pub redis_ok: AtomicBool,
}

impl BotState {
    pub async fn new(store: Store, cfg: Config) -> Arc<Self> {
        let redis = match cfg.redis_url.as_deref() {
            Some(url) => match redis::Client::open(url) {
                Ok(client) => match redis::aio::ConnectionManager::new(client).await {
                    Ok(conn) => Some(conn),
                    Err(e) => {
                        tracing::warn!(error = %e, "Redis unavailable; real-time fan-out and control channel are disabled");
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "Invalid REDIS_URL; continuing without Redis");
                    None
                }
            },
            None => None,
        };
        let redis_ok = AtomicBool::new(redis.is_some());
        let intel = Arc::new(ThreatIntelClient::new(IntelConfig {
            safe_browsing_key: cfg.safe_browsing_key.clone(),
            urlhaus_key: cfg.urlhaus_key.clone(),
        }));
        Arc::new(Self {
            store,
            cfg,
            intel,
            redis,
            bundles: Mutex::new(HashMap::new()),
            owners: Mutex::new(HashMap::new()),
            trackers: Mutex::new(HashMap::new()),
            lockdowns: Mutex::new(HashMap::new()),
            challenges: Mutex::new(HashMap::new()),
            bot_id: AtomicU64::new(0),
            guild_count: AtomicUsize::new(0),
            events_processed: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            workers_started: AtomicBool::new(false),
            started_at: Utc::now(),
            shard: Mutex::new(None),
            redis_ok,
        })
    }

    pub fn bot_user_id(&self) -> i64 {
        self.bot_id.load(Ordering::Relaxed) as i64
    }

    pub fn owner_of(&self, guild_id: i64) -> Option<i64> {
        self.owners.lock().unwrap().get(&guild_id).copied()
    }

    pub fn invalidate(&self, guild_id: i64) {
        self.bundles.lock().unwrap().remove(&guild_id);
    }

    /// Publishes a dashboard event on Redis `guard:events`.
    pub async fn publish(&self, guild_id: i64, kind: &str, data: Value) {
        let Some(conn) = self.redis.clone() else {
            return;
        };
        let mut conn = conn;
        let payload = json!({ "type": kind, "guild_id": guild_id, "data": data, "ts": Utc::now() })
            .to_string();
        let result: Result<i64, redis::RedisError> = redis::cmd("PUBLISH")
            .arg("guard:events")
            .arg(payload)
            .query_async(&mut conn)
            .await;
        match result {
            Ok(n) => {
                self.redis_ok.store(true, Ordering::Relaxed);
                if n == 0 {
                    tracing::trace!(kind, "published event with no current subscribers");
                }
            }
            Err(e) => {
                self.redis_ok.store(false, Ordering::Relaxed);
                tracing::warn!(error = %e, kind, "redis publish failed");
            }
        }
    }
}

pub type Shared = Arc<BotState>;

pub fn err_str(e: impl std::fmt::Display) -> String {
    e.to_string()
}

macro_rules! policy {
    ($configs:expr, $key:literal, $ty:ty) => {{
        let cfg = $configs
            .remove($key)
            .or_else(|| default_policy_config($key))
            .unwrap_or_else(|| json!({}));
        serde_json::from_value::<$ty>(cfg).unwrap_or_default()
    }};
}

/// Loads the cached policy bundle for a guild, refreshing it when stale.
pub async fn load_bundle(state: &BotState, guild_id: i64) -> Result<Arc<GuildBundle>, String> {
    {
        let cache = state.bundles.lock().unwrap();
        if let Some((at, bundle)) = cache.get(&guild_id) {
            if at.elapsed() < BUNDLE_TTL {
                return Ok(bundle.clone());
            }
        }
    }

    let settings = state
        .store
        .get_settings(guild_id)
        .await
        .map_err(err_str)?
        .to_settings();
    let subscription = state
        .store
        .get_subscription(guild_id)
        .await
        .map_err(err_str)?;
    let plan = Plan::parse(&subscription.plan);
    let rows = state.store.list_policies(guild_id).await.map_err(err_str)?;
    let mut enabled: HashMap<String, bool> = HashMap::new();
    let mut configs: HashMap<String, Value> = HashMap::new();
    for row in rows {
        enabled.insert(row.policy_key.clone(), row.enabled);
        configs.insert(row.policy_key, row.config);
    }
    let row_on = |key: &str| *enabled.get(key).unwrap_or(&true);

    let mut antiraid = policy!(configs, "antiraid", AntiRaidPolicy);
    antiraid.enabled = antiraid.enabled && row_on("antiraid");
    let mut antinuke = policy!(configs, "antinuke", AntiNukePolicy);
    antinuke.enabled = antinuke.enabled && row_on("antinuke");
    let mut antispam = policy!(configs, "antispam", AntiSpamPolicy);
    antispam.enabled = antispam.enabled && row_on("antispam");
    let mut automod = policy!(configs, "automod", AutoModPolicy);
    automod.enabled = automod.enabled && row_on("automod");
    let mut verification = policy!(configs, "verification", VerificationPolicy);
    verification.enabled = verification.enabled && row_on("verification");
    let mut phishing = policy!(configs, "phishing", PhishingPolicy);
    phishing.enabled = phishing.enabled && row_on("phishing");
    let mut impersonation = policy!(configs, "impersonation", ImpersonationPolicy);
    impersonation.enabled = impersonation.enabled && row_on("impersonation");
    let mut antibot = policy!(configs, "antibot", AntiBotPolicy);
    antibot.enabled = antibot.enabled && row_on("antibot");
    let mut account = policy!(configs, "account_security", AccountSecurityPolicy);
    account.enabled = account.enabled && row_on("account_security");
    let moderation = policy!(configs, "moderation", ModerationPolicy);

    let trusted: Vec<i64> = state
        .store
        .list_trusted_admins(guild_id)
        .await
        .map_err(err_str)?
        .into_iter()
        .map(|t| t.user_id)
        .collect();
    let protected = state
        .store
        .list_protected_resources(guild_id)
        .await
        .map_err(err_str)?;
    let exemptions = state
        .store
        .list_exemptions(guild_id)
        .await
        .map_err(err_str)?;
    let mut intel = state.store.known_bad_indicators().await.unwrap_or_default();
    intel.extend(state.cfg.phishing_blocklist.iter().cloned());

    let bundle = Arc::new(GuildBundle {
        settings,
        plan,
        enabled,
        antiraid,
        antinuke,
        antispam,
        automod,
        verification,
        phishing,
        impersonation,
        antibot,
        account,
        moderation,
        trusted,
        protected,
        exemptions,
        intel,
    });
    let mut cache = state.bundles.lock().unwrap();
    if cache.len() > 20_000 {
        cache.retain(|_, (at, _)| at.elapsed() < BUNDLE_TTL * 6);
    }
    cache.insert(guild_id, (Instant::now(), bundle.clone()));
    Ok(bundle)
}

/// Stores a structured event and pushes a lightweight frame to the dashboard.
pub async fn emit(state: &BotState, ev: SecurityEvent) -> Option<Uuid> {
    let guild_id = ev.guild_id;
    let frame = json!({
        "category": ev.category.as_str(),
        "event_type": ev.event_type,
        "severity": ev.severity.as_str(),
        "message": ev.message,
        "user_id": ev.user_id,
        "channel_id": ev.channel_id,
    });
    match state.store.insert_event(&ev).await {
        Ok(id) => {
            state.events_processed.fetch_add(1, Ordering::Relaxed);
            state.publish(guild_id, "event.created", frame).await;
            Some(id)
        }
        Err(e) => {
            state.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, guild_id, event_type = %ev.event_type, "could not store security event");
            None
        }
    }
}

/// Fire-and-forget dashboard push for a detection frame.
pub async fn publish_detection(
    state: &BotState,
    guild_id: i64,
    det: &Detection,
    incident_id: Uuid,
) {
    state
        .publish(
            guild_id,
            "detection.created",
            json!({
                "detection_id": incident_id.to_string(),
                "incident_id": incident_id,
                "category": det.category.as_str(),
                "kind": det.kind,
                "severity": det.severity.as_str(),
                "title": det.title,
            }),
        )
        .await;
    state
        .publish(
            guild_id,
            "incident.updated",
            json!({ "incident_id": incident_id }),
        )
        .await;
}
