# Environment variable reference

Everything is configured through environment variables. The template is [`.env.example`](../.env.example).

## Core

| Variable | Default | Used by | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | — (required) | api, bot, seed | PostgreSQL connection string, e.g. `postgres://guard:pass@db:5432/guard` |
| `REDIS_URL` | — (optional) | api, bot | Redis URL. Without it: no live WebSocket fan-out, no cross-process cache invalidation, rate limits stay in-process. |
| `GUARD_LOG_FORMAT` | `pretty` | api, bot | `pretty` or `json` structured logs |
| `RUST_LOG` | `info` | api, bot | Tracing filter |

## URLs and bindings

| Variable | Default | Used by | Description |
| --- | --- | --- | --- |
| `GUARD_WEB_URL` | `http://localhost:3000` | api | Public website/dashboard URL (CORS origin, links in bot messages, redirect after login) |
| `GUARD_API_PUBLIC_URL` | `http://localhost:8080` | api, bot | Public base URL of the API (no trailing slash) |
| `GUARD_API_BIND` | `0.0.0.0:8080` | api | API listen address |
| `GUARD_BOT_METRICS_BIND` | `0.0.0.0:9100` | bot | Bot health/metrics listen address |

## Discord

| Variable | Default | Description |
| --- | --- | --- |
| `DISCORD_CLIENT_ID` | — | Application ID (OAuth2) |
| `DISCORD_CLIENT_SECRET` | — | OAuth2 client secret |
| `DISCORD_BOT_TOKEN` | — (required for bot) | Bot token |
| `DISCORD_OAUTH_REDIRECT_URL` | `${GUARD_API_PUBLIC_URL}/api/v1/auth/callback` | Must match the Discord portal redirect exactly |
| `DISCORD_DEV_GUILD_ID` | — | Reserved for development command registration |

## Sessions and cookies

| Variable | Default | Description |
| --- | --- | --- |
| `GUARD_SESSION_TTL_HOURS` | `168` | Dashboard session lifetime |
| `GUARD_COOKIE_SECURE` | auto (`true` if `GUARD_WEB_URL` is https) | Force the `Secure` cookie flag |
| `GUARD_COOKIE_DOMAIN` | — | Optional `Domain` attribute |
| `GUARD_DEV_LOGIN` | `false` | Enables `POST /api/v1/auth/dev-login` for the seeded demo operator. **Never enable in production.** |

## Data retention

| Variable | Default | Description |
| --- | --- | --- |
| `GUARD_RETENTION_INTERVAL_SECS` | `3600` | How often the bot's retention worker runs (minimum 60) |

Per-guild retention days are set in Settings and bounded by the plan's `max_retention_days`.

## Threat intelligence (optional)

| Variable | Default | Description |
| --- | --- | --- |
| `GUARD_SAFE_BROWSING_KEY` | — | Google Safe Browsing v4 API key (`threatMatches:find`) |
| `GUARD_URLHAUS_KEY` | — | abuse.ch URLhaus Auth-Key |
| `GUARD_PHISHING_BLOCKLIST` | — | Comma-separated domains always treated as malicious |

Providers also need to be enabled in the phishing policy (`use_safe_browsing`, `use_urlhaus`) and the guild must be on a plan with threat-intelligence providers. Results are cached (30 min positive / 10 min negative) and each provider has a cooldown after rate limits or errors; the other provider is tried as failover. A provider failure is never treated as "safe".

## AI security assistant (optional)

| Variable | Default | Description |
| --- | --- | --- |
| `GUARD_AI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base URL |
| `GUARD_AI_API_KEY` | — | API key. Without it the AI endpoint returns a clear "not configured" error and the dashboard disables the panel. |
| `GUARD_AI_MODEL` | `gpt-4o-mini` | Model name |

The assistant only receives read-only summaries of stored security data and returns text. It has no tools and cannot change settings or run actions.

## Frontend (`apps/web`)

| Variable | Default | Description |
| --- | --- | --- |
| `BACKEND_URL` | `http://localhost:8080` | Server-side target for Next.js `/api/*` and `/ws` rewrites |
| `NEXT_PUBLIC_API_BASE` | empty | Browser-side base URL; empty means same-origin `/api` (recommended) |
| `NEXT_PUBLIC_WS_URL` | empty | Explicit WebSocket URL; empty uses `/ws` on the current host (proxied to the API) |
| `NEXT_PUBLIC_SUPPORT_URL` | empty | Optional Discord invite shown on the Support page |

## Docker Compose only

| Variable | Description |
| --- | --- |
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | Database bootstrap; the API/bot `DATABASE_URL` is derived from them in `docker-compose.yml` |
