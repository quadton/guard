# Architecture

Guard is made of five Rust crates and one Next.js application that share a single PostgreSQL database and Redis pub/sub.

## Components

### `guard-core`
- `config.rs` — `Config::from_env()` loads every setting from environment variables with validation, tracing initialisation helpers and `require_bot_token()`.
- `policy.rs` — strongly typed policies with defaults: `AntiRaidPolicy`, `AntiNukePolicy` (+ `NukeThresholds`, `NukeActionKind`), `AntiSpamPolicy`, `AutoModPolicy` (+ `AutoModRule`, `RuleMatcher`, `RuleAction`, `RuleScope`), `VerificationPolicy`, `PhishingPolicy`, `ImpersonationPolicy`, `AntiBotPolicy`, `AccountSecurityPolicy`, `ModerationPolicy`, plus `GuildSettings`, `Plan`/`PlanLimits`, `POLICY_KEYS`, `policy_label`, `default_policy_config`, `default_policy_enabled`.
- `model.rs` — `Detection`, `Evidence`, `ResponseAction`, `SecurityEvent`, `Incident`, `Severity`, `Category`, `RiskBand`, `Page<T>`.
- `idstring.rs` — serializes Discord snowflake IDs as JSON strings (JavaScript cannot represent 64-bit integers exactly) while the internal/WS representation can still stay numeric.

### `guard-engine`
Pure functions and pure state machines with no network or database access, which makes them fast and unit-testable:

| Module | Responsibility |
| --- | --- |
| `raid` | `RaidTracker` (sliding window of joins and leaves, deduplicated by user) and `evaluate_raid` → severity level, score, confidence, detections, recommended actions, quarantine candidates. Distinguishes growth from attacks using join velocity, young-account ratio, bot joins, churn and username similarity. |
| `nuke` | `NukeTracker` with per-actor action retention and `evaluate_nuke`, taking `ActorTrust` (owner, trusted admin, bot, self) and protected resources into account. Never assumes an admin action is malicious: thresholds, window, confidence and trust apply. |
| `spam` | `SpamTracker` and `evaluate_spam` covering flood, duplicates, caps, mentions, emoji, links, invites, attachments, repeated embeds and solicitation, with per-channel overrides. |
| `automod` | `evaluate_automod`, `test_rule` and `AutoModInput`: word/phrase/regex matchers, built-in profanity, scam, slur, invite, link, domain block/allow lists, mention/length/attachment limits. |
| `phishing` | `extract_urls`, `analyze_url`, `analyze_message`: hostname/IP checks, punycode and homoglyph detection, lookalike-domain scoring, suspicious TLDs, credential and OAuth lure keywords, fake Nitro/giveaway patterns, local blocklist, optional provider hits. **No HTTP request is ever made to the analysed URL.** |
| `intel` | `ThreatIntelClient`: Google Safe Browsing v4 (`POST :lookup`? no — `GET`/`POST` threatMatches:find), abuse.ch URLhaus (`POST /v1/urls/`), per-provider cooldown, in-process TTL cache (30 min positive, 10 min negative), short timeouts, ordered failover. Provider failure never means "safe". |
| `impersonation` | `identities_for_policy` + `evaluate_impersonation`: normalised similarity (Levenshtein-style + token containment), confusable-character folding, role context. |
| `antibot` | `evaluate_bot_addition`, `analyze_permissions`: allowlist, dangerous permission combinations, names, approval policy. |
| `risk` | `assess(signals, weights, policy)` → score 0–100, band, confidence, explanations. Signals are observable facts only. |
| `captcha` | `generate(len)` renders a PNG challenge with noise and returns the code; only the SHA-256 hash is stored. |
| `moderation` | `canonical_action`, `is_offense`, `escalation_for`. |
| `automation` | `Workflow`, `WorkflowNode`, condition tree (`all`/`any`/`not` with field/operator comparisons), `plan_workflow` (evaluates conditions and flattens matched branches into delayed steps), `validate_workflow`, `templates`, `TriggerType`. |
| `url` | URL extraction, canonicalisation and host parsing. |

All engine modules return `Detection` values with title, description, severity, confidence, risk score, evidence, recommended `ResponseAction`s and a `Category`.

### `guard-db`
A `Store` wrapping a `sqlx::PgPool` (PostgreSQL, compile-time-independent runtime queries). It owns:
- guilds/users/subscriptions/settings/policies/trusted admins/protected resources/exemptions
- security events, detections, incidents, incident actions
- moderation cases (transactional per-guild case numbers), notes, appeals, member snapshots
- verification records, automation workflows and executions
- audit log, threat intelligence, notifications, dashboard sessions, heartbeats, rate-limit/WS ticket state
- analytics queries and retention

### `guard-api`
Axum 0.7 with `tower-http`:
- **Auth**: Discord OAuth2 authorization-code flow with `state`, session tokens stored hashed in PostgreSQL, HttpOnly SameSite=Lax cookies, CSRF token in `x-csrf-token` for mutating requests, WebSocket one-time tickets, logout / logout-all.
- **Authorization**: every `/guilds/:guild_id/*` handler calls a shared `require_guild_access(user, guild_id, required permission)` helper that checks the user's stored guild permissions (refreshed from Discord when needed) and plan. Missing access returns 404/403 without revealing whether the guild exists.
- **Validation**: request bodies use `validator`-style manual validation returning standard error envelopes.
- **Rate limits**: in-process token bucket + Redis when available, stricter on auth and AI endpoints.
- **WebSocket** `/api/v1/ws`: ticket-authenticated, per-guild subscription filtering, Redis pub/sub fan-out bridged into in-process broadcast; publishes control messages (`guard:control`) when policies/settings change so the bot invalidates its cache.
- **AI proxy**: `/api/v1/guilds/:guild_id/ai` builds a read-only summary of stored data and calls the configured OpenAI-compatible chat completions endpoint. It can only return text — it never invokes bot actions.

### `guard-bot`
Serenity 0.12 gateway client:
- `events.rs` — `Handler` for `ready`, `guild_create`, `guild_delete`, `guild_member_addition`, `guild_member_removal`, `guild_member_update`, `message`, `guild_audit_log_entry_create`, `channel_delete`, `interaction_create`.
- `actions.rs` — executes `ResponseAction`s (delete, warn, timeout, quarantine, nickname reset, kick, ban, strip roles, channel lock, lockdown, notify, verification), records detections/incidents, updates execution status, emits structured events, publishes live frames and posts log embeds.
- `verification.rs` — verification sessions, components (`guard:verify:*`), CAPTCHA modal grading, expiry.
- `automation.rs` — trigger firing, cooldown, background execution with delays, execution recording, failure logging.
- `commands.rs` — all 21 slash-command groups, permission checks, validation, ephemeral responses.
- `workers.rs` — verification expiry (10 s), lockdown expiry + raid auto-recovery (15 s), timed punishments (30 s), heartbeat (15 s, TTL 45 s), retention, and an Axum `/healthz` + `/metrics` server.
- `state.rs` — `BotState` with a 10-second bundle cache (settings + plans + policies + trusted + protected + exemptions + intel), per-guild trackers, active lockdowns, pending challenges, and a Redis `PUBLISH guard:events` helper.

## Event flow

1. Discord event arrives at the bot.
2. The bot loads (or reuses the cached) `GuildBundle`, applies exemptions and enabled flags, and feeds the relevant engine module.
3. Each `Detection` goes to `actions::process_detection`:
   - `store.record_detection` stores the detection and attaches it to an incident (correlated by guild/category/time window).
   - Recommended actions are executed in order, respecting Discord hierarchy and bot permissions.
   - The detection's execution status becomes `executed`, `partial`, `failed`, `advised` (notify-only/review) or `observed` (no action required).
   - A `SecurityEvent` is stored and published on `guard:events`; a log embed is posted to the configured log channel.
4. Matching automations are fired asynchronously; their executions are stored and published.
5. The API's WebSocket bridge forwards published frames to subscribed dashboard sessions.

## Design decisions

- **Rust for bot + engine**, as required. Serenity 0.12 with rustls; SQLx with rustls; no OpenSSL dependency.
- **PostgreSQL is the source of truth.** In-memory trackers only hold short sliding windows that can be rebuilt from events if the process restarts.
- **Graceful degradation**: without Redis the bot still works (no cross-process cache invalidation or live frames); without provider keys phishing detection falls back to local heuristics.
- **The dashboard never computes security verdicts**; it displays stored records and engine explanations.
- **No destructive AI authority**: the AI endpoint has no tools and cannot mutate state.
