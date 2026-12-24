# Guard

**The ultimate Discord security platform — a Quadton flagship product.**

Guard is a complete Discord security ecosystem: a Rust Discord bot and detection engine, a Rust/Axum API, a PostgreSQL data layer, Redis real-time fan-out, and a Next.js dashboard and public website. It detects and contains raids, nukes, spam, phishing, impersonation and unauthorized bots, runs a full moderation and case system, offers a visual automation builder, and keeps every decision explainable and auditable.

---

## Highlights

| Area | What Guard does |
| --- | --- |
| **Anti-raid** | Join-velocity windows, young-account ratios, churn tracking, bot-join waves, severity levels, quarantine, verification escalation, timed lockdown with raid auto-recovery. |
| **Anti-nuke** | Audit-log correlation for channel, role, permission, webhook, integration, ban, kick and bot-add actions. Trusted admins, protected resources, action thresholds, automatic containment (strip roles, lockdown), notify-only mode. |
| **Anti-spam** | Flood, duplicates, mentions, emoji, caps, links, invites, attachments, channel overrides, per-role exemptions, warning escalation, timeouts, quarantine. |
| **AutoMod** | Custom word/phrase/regex/profanity/scam/slur/link/domain/discord-invite/username/nickname/mention/length/attachment rules, multiple actions per rule, per-channel and per-role exemptions, live rule tester. |
| **Anti-phishing** | Lexical URL analysis (homoglyphs, lookalike domains, suspicious TLDs, OAuth and Nitro lure patterns, redirects) plus optional Google Safe Browsing and abuse.ch URLhaus providers with caching, rate limits, cooldowns and failover. **Guard never visits a URL or downloads attachments.** |
| **Anti-impersonation** | Protected identities (owner, staff, support, custom names) and trusted-admin name protection via similarity matching on usernames and nicknames. |
| **Anti-bot** | Bot add allowlist, dangerous-permission analysis, approval policy, notify-only default; removal only when explicitly configured. |
| **Account security** | Explainable risk scoring from observable Discord signals only (account age, avatar, join bursts, prior offenses). |
| **Verification** | Button, CAPTCHA (image challenge with attempt limits), progressive method, account-age thresholds, quarantine role, custom embed/button text, timeouts, statistics, dashboard preview. |
| **Moderation** | 19 moderation actions, numbered cases with evidence, notes, statuses, appeals, active punishments, repeat-offense tracking and configurable escalation. |
| **Incidents** | Detections correlated into incidents with timeline, affected users, response history, assignment, resolution notes and Markdown/JSON export. |
| **Automation** | Event-driven workflows with triggers, nested AND/OR/NOT conditions, branching, delays, cooldowns, priorities, templates, dry-run testing, execution history and a visual builder. |
| **Logs & audit** | PostgreSQL-backed structured events are the source of truth; Discord channels are a presentation layer. Search, filter, expand payloads, export CSV/JSONL, audit trail. |
| **Emergency** | One-command lockdown (locks channels for `@everyone`, optional timed), raid auto-recovery, full audit trail and alerts. |
| **Dashboard** | Premium dark/light UI with accent colours: overview, security center, protection configuration, moderation, incidents, automation builder, logs, verification, analytics, settings. |
| **AI assistant** | Optional, bring-your-own OpenAI-compatible key. Explains data and recommends configuration; it has **no authority** to execute any action. |

Every visible control in the dashboard calls a real API endpoint backed by PostgreSQL and the engine. There are no fake payments, no fabricated testimonials or statistics, and no placeholder handlers.

---

## Architecture

```
                         ┌──────────────────────────────────────────────┐
                         │                 Next.js (apps/web)           │
                         │  Public website · Dashboard · OAuth login    │
                         └───────────────┬──────────────────────────────┘
                                REST /api/v1 │ WebSocket /api/v1/ws
┌──────────────┐   Redis    ┌──────────────▼──────────────┐   SQL   ┌────────────┐
│  guard-bot   │◄──────────►│        guard-api (Axum)      │◄───────►│ PostgreSQL │
│  (Serenity)  │ guard:events│ auth · RBAC · rate limits    │         │  SQLx      │
│  gateway     │ guard:control│ REST · WS · AI proxy        │         └────────────┘
└──────┬───────┘            └──────────────────────────────┘               ▲
       │ uses                                                                │
       ▼                                                                     │
┌──────────────────────────────────────────────────────────────────────────┴───┐
│  guard-core (policy, models, config)   ·   guard-engine (detection modules)  │
│  guard-db (migrations, store, queries)                                        │
└───────────────────────────────────────────────────────────────────────────────┘
```

- **`crates/guard-core`** — shared configuration (`Config::from_env`), policy structs and defaults, detection/event/action models, snowflake-ID JSON serialization.
- **`crates/guard-engine`** — pure Rust detection modules: raid, nuke, spam, automod, phishing, impersonation, antibot, intel providers, risk scoring, captcha, moderation escalation, automation planning, URL heuristics. Fully unit-tested without Discord or a database.
- **`crates/guard-db`** — SQLx store over PostgreSQL with one idempotent migration (`migrations/0001_init.sql`), transactional case-number generation, retention, analytics queries and audit logging.
- **`crates/guard-api`** — Axum API server: Discord OAuth2 with server-side sessions, CSRF protection, per-route rate limits, tenant isolation on every guild-scoped route, WebSocket fan-out, incident export, AI proxy, health/metrics.
- **`crates/guard-bot`** — Serenity gateway client: event handlers, audit-log correlation, 21 slash-command groups, 7 verification/automation/action modules, background workers (verification expiry, lockdown expiry + raid auto-recovery, timed punishment cleanup, heartbeat, retention), health/metrics endpoint.
- **`apps/web`** — Next.js 15 App Router + TypeScript + Tailwind dashboard and marketing site.

More detail: [docs/architecture.md](docs/architecture.md).

---

## Repository layout

```
guard/
├── apps/web/                 Next.js public site + dashboard
├── crates/
│   ├── guard-core/           Policies, models, config
│   ├── guard-engine/         Detection engine (63 unit tests)
│   ├── guard-db/             SQLx store + migrations
│   ├── guard-api/            Axum API (+ guard-seed demo binary)
│   └── guard-bot/            Serenity bot
├── migrations/0001_init.sql  Complete normalised schema
├── docs/                     Full documentation set
├── .github/workflows/ci.yml  CI: fmt-less check, clippy, tests, web build, Docker
├── docker-compose.yml        Postgres, Redis, API, bot, web
├── Dockerfile.api / Dockerfile.bot / apps/web/Dockerfile
└── .env.example              Every supported environment variable
```

---

## Quick start

### 1. Docker Compose (recommended)

```bash
cp .env.example .env
# Fill in DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, DISCORD_BOT_TOKEN and a strong POSTGRES_PASSWORD
docker compose up --build
```

This starts PostgreSQL, Redis, the API (`:8080`), the bot, and the website (`:3000`). The API applies migrations at startup. For a local demo without Discord credentials, set `GUARD_DEV_LOGIN=true` (never in production) and run `docker compose run --rm api guard-seed` to insert the demo operator and demo guilds.

### 2. Manual development

Prerequisites: Rust 1.82+ (toolchain pinned in `rust-toolchain.toml`), Node.js 20+, PostgreSQL 14+, Redis 6+ (optional but recommended).

```bash
# Backend
cp .env.example .env
export $(grep -v '^#' .env | xargs)
cargo run -p guard-api                     # API on :8080
cargo run -p guard-bot                     # Discord bot (needs DISCORD_BOT_TOKEN)

# Frontend
cd apps/web && npm ci && npm run dev       # http://localhost:3000
```

Guides: [local development](docs/local-development.md) · [installation](docs/installation.md) · [Discord bot setup](docs/discord-bot-setup.md) · [OAuth2 setup](docs/oauth2.md) · [deployment with Docker](docs/deployment.md).

---

## Configuration

All configuration is environment based. See [`.env.example`](.env.example) and the reference in [docs/environment.md](docs/environment.md). Required variables:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string |
| `REDIS_URL` | Redis connection string (optional; degrades gracefully) |
| `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` | Discord OAuth2 application credentials |
| `DISCORD_BOT_TOKEN` | Bot token (bot only) |
| `DISCORD_OAUTH_REDIRECT_URL` | Must match the redirect registered in the Discord portal |
| `GUARD_WEB_URL` / `GUARD_API_PUBLIC_URL` / `BACKEND_URL` | Public URLs and the Next.js → API proxy target |

Optional: `GUARD_SAFE_BROWSING_KEY`, `GUARD_URLHAUS_KEY`, `GUARD_PHISHING_BLOCKLIST`, `GUARD_AI_BASE_URL`, `GUARD_AI_API_KEY`, `GUARD_AI_MODEL`.

Secrets are read from the environment only; nothing is hardcoded or committed.

---

## Testing and checks

```bash
cargo test --workspace                     # engine unit tests + db/api tests (DB tests skip without DATABASE_URL)
cargo check --workspace --all-targets
cd apps/web && npx tsc --noEmit && npm run build
```

The engine test-suite covers raid bursts and false-positive guards, nuke thresholds/trust/protected resources, spam patterns, AutoMod matchers and rule testing, phishing URL heuristics and provider failover, impersonation similarity, bot permission analysis, risk scoring, captcha generation, escalation and workflow planning. See the final delivery report for the exact results observed in the build environment.

---

## Documentation

| Document | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Components, data flow, design decisions |
| [Installation](docs/installation.md) | Requirements and installation steps |
| [Local development](docs/local-development.md) | Running everything locally |
| [Discord bot setup](docs/discord-bot-setup.md) | Application, intents, permissions, invite URL |
| [OAuth2 configuration](docs/oauth2.md) | Redirect URLs, sessions, CSRF, dev login |
| [Environment reference](docs/environment.md) | Every variable and default |
| [Database](docs/database.md) | Schema, migrations, retention, backups |
| [Deployment](docs/deployment.md) | Docker Compose and production notes |
| [API reference](docs/api.md) | REST endpoints, WebSocket frames, errors, rate limits |
| [Commands](docs/commands.md) | All 21 slash-command groups |
| [Dashboard guide](docs/dashboard.md) | Every dashboard page and what it does |
| [Security](docs/security.md) | Threat model and implemented controls |
| [Troubleshooting](docs/troubleshooting.md) | Common problems and fixes |
| [Contributing](docs/CONTRIBUTING.md) | Workflow, conventions, tests |

---

## Plans (monetization readiness)

Guard defines three tiers — **Free**, **Pro**, **Enterprise** — with real limits enforced in the API and bot (automation count, workflow steps, analytics window, retention, threat-intel providers, AI assistant, incident export window). Plans are stored as subscription rows and are assigned by Quadton. **No payment processing is implemented and no payment is simulated anywhere in the product.**

---

## Security and privacy

- Discord OAuth2 with `state` validation, HttpOnly/SameSite session cookies, server-side session storage, CSRF tokens on mutating requests, WebSocket tickets.
- Strict per-guild tenant isolation on every API route; permission checks against the user's Discord permissions at request time.
- Parameterised SQL only; rate limiting on auth and sensitive routes; security headers and CSP on the website.
- Guard collects only what the Discord API exposes: IDs, usernames, nicknames, roles, account creation time, messages and audit-log entries needed for moderation and security. It never requests Discord passwords or user tokens and performs no fingerprinting.
- Data retention is configurable per guild; full export and deletion are available from Settings.

See [docs/security.md](docs/security.md).

---

## Known limitations

- Guard has not been run against a live Discord gateway or a live PostgreSQL/Redis instance in the build environment; it compiles cleanly and the engine suite passes, but live gateway behaviour, Discord API rate limits and database queries must be verified in your deployment.
- Slash commands are registered globally at startup; Discord may take up to an hour to propagate them.
- CAPTCHA challenges are image-based and stored hashed with an expiration and attempt limit.
- The brand mark on the website is a vector re-creation of the supplied Quadton logo (`apps/web/public/brand/guard-mark.svg`, `app/src/components/brand.tsx`); replace those files with the official asset if a different rendering is preferred.
- AI features require your own OpenAI-compatible endpoint and key; without it the AI panel is disabled.

---

## License

Proprietary. © Quadton. All rights reserved.
