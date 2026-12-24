# API reference

Base URL: `GUARD_API_PUBLIC_URL` (default `http://localhost:8080`). All REST endpoints are under `/api/v1`. Responses are JSON.

## Authentication

- Browser login: `GET /api/v1/auth/login` → Discord OAuth2 → `GET /api/v1/auth/callback`.
- Session cookie: HttpOnly, SameSite=Lax (`guard_session`). Mutating requests must also send `x-csrf-token` (value from `GET /api/v1/auth/me`).
- WebSocket: `POST /api/v1/auth/ws-ticket` → `{ "ticket": "...", "expires_in": 60 }`, then connect to `/api/v1/ws?ticket=...`. Tickets are single-use and short-lived.
- Unauthenticated errors return `401`. CSRF failure returns `403`.

### Error envelope

```json
{ "error": { "code": "not_found", "message": "Guild not found", "details": null } }
```

| Status | Meaning |
| --- | --- |
| 400 | Validation error |
| 401 | Not authenticated / session expired |
| 403 | Authenticated but not allowed (permissions, plan limit, CSRF) |
| 404 | Resource does not exist or is not visible to the caller |
| 409 | Conflict (duplicate, stale state) |
| 413 | Payload too large |
| 429 | Rate limited (`Retry-After` header) |
| 500 | Internal error |
| 503 | Dependency unavailable (database, AI provider) |

### Pagination

List endpoints accept `limit` (1–100, default 25) and `offset` (default 0) and return:

```json
{ "items": [], "total": 0, "limit": 25, "offset": 0 }
```

Snowflake IDs (`guild_id`, `user_id`, `channel_id`, `role_id`, case target, etc.) are serialized as JSON **strings**; UUIDs are strings; timestamps are RFC 3339 UTC.

### Rate limits

Auth endpoints (`/auth/login`, `/auth/callback`, `/auth/dev-login`) and the AI endpoint have strict per-IP/per-user limits. Other endpoints use a generous per-session bucket. When Redis is configured, limits are shared across API replicas.

## Public endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Liveness |
| GET | `/ready` | Readiness (database/Redis) |
| GET | `/metrics` | Prometheus metrics |
| GET | `/status` | Public component status for the website Status page |
| GET | `/api/v1/auth/config` | Public auth configuration (`oauth_enabled`, `dev_login`, `client_id`) |

## Auth & session

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/auth/login` | Start OAuth2 |
| GET | `/api/v1/auth/callback` | OAuth2 redirect target |
| POST | `/api/v1/auth/dev-login` | Only when `GUARD_DEV_LOGIN=true`; creates a session for the seeded dev operator |
| GET | `/api/v1/auth/me` | Current user, CSRF token, manageable guilds |
| POST | `/api/v1/auth/logout` | Revoke current session |
| POST | `/api/v1/auth/logout-all` | Revoke all sessions of the user |
| POST | `/api/v1/auth/ws-ticket` | Create a WebSocket ticket |

## Notifications

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/notifications` | List notifications for the current user |
| POST | `/api/v1/notifications/:id/read` | Mark one read |
| POST | `/api/v1/notifications/read-all` | Mark all read |

## Guild-scoped endpoints

Every route below requires access to `:guild_id` (owner or Manage Server).

### Guild, overview, analytics

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/guilds` | Servers Guard is installed in that the user can manage |
| GET | `/api/v1/guilds/:guild_id` | Guild detail, plan, limits, settings, counts |
| GET | `/api/v1/guilds/:guild_id/overview` | `{ overview }` — members, security status/score, 24h detections, active incidents, raid attempts, verification stats, recent events, trend series |
| GET | `/api/v1/guilds/:guild_id/analytics?days=` | `{ analytics, plan }` — daily series, categories, severities, top kinds, moderation by action, verification, automation, false-positive rate, detection effectiveness |

### Settings and policies

| Method | Path | Description |
| --- | --- | --- |
| GET / PUT | `/api/v1/guilds/:guild_id/settings` | Guild settings (channels, timezone, locale, accent, retention, notifications, verification prompt) |
| GET | `/api/v1/guilds/:guild_id/policies` | All policies with enabled state |
| GET / PUT | `/api/v1/guilds/:guild_id/policies/:key` | One policy (`antiraid`, `antinuke`, `antispam`, `automod`, `verification`, `phishing`, `impersonation`, `antibot`, `account`, `moderation`). PUT body `{ "enabled": bool, "config": {...} }` is validated against the policy struct and plan limits |
| POST | `/api/v1/guilds/:guild_id/automod/test` | Test draft AutoMod rules/text through the engine without saving |

### Trust, protection, exemptions, intel

| Method | Path | Description |
| --- | --- | --- |
| GET / POST | `/api/v1/guilds/:guild_id/trusted` | List / add trusted administrators |
| DELETE | `/api/v1/guilds/:guild_id/trusted/:user_id` | Remove |
| GET / POST | `/api/v1/guilds/:guild_id/protected` | List / add protected resources (`role`, `channel`, `category`, `webhook`) |
| DELETE | `/api/v1/guilds/:guild_id/protected/:kind/:target_id` | Remove |
| GET / POST | `/api/v1/guilds/:guild_id/exemptions` | List / add exemptions |
| DELETE | `/api/v1/guilds/:guild_id/exemptions/:kind/:target_id` | Remove |
| GET | `/api/v1/guilds/:guild_id/threats` | `{ summary, indicators, total, providers, policy, plan, guild_source }` |
| POST | `/api/v1/guilds/:guild_id/intel` | Add a guild-scoped indicator (`indicator`, `kind`, `description`) |
| DELETE | `/api/v1/guilds/:guild_id/intel/:id` | Delete a guild-scoped indicator |

### Incidents and detections

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/guilds/:guild_id/detections` | List detections (filters: category, severity, status, user, search, days) |
| GET | `/api/v1/guilds/:guild_id/incidents` | List incidents (filters: status, severity, category, search, days) |
| GET | `/api/v1/guilds/:guild_id/incidents/:id` | `{ incident, detections, events, actions }` |
| PATCH | `/api/v1/guilds/:guild_id/incidents/:id` | `{ status?, assigned_to?, clear_assignee?, resolution_notes? }` |
| GET | `/api/v1/guilds/:guild_id/incidents/:id/export?format=markdown\|json` | Export an investigation report |

### Moderation

| Method | Path | Description |
| --- | --- | --- |
| GET / POST | `/api/v1/guilds/:guild_id/cases` | List (filters: target, moderator, action, status, search, from, to) / create a case |
| GET / PATCH | `/api/v1/guilds/:guild_id/cases/:id` | Case detail with notes; update `status` |
| POST | `/api/v1/guilds/:guild_id/cases/:id/notes` | Add a moderator note |
| GET | `/api/v1/guilds/:guild_id/moderation/active` | Active punishments |
| GET | `/api/v1/guilds/:guild_id/moderation/analytics?days=` | `{ days, total_cases, moderator_stats, by_action }` |
| GET | `/api/v1/guilds/:guild_id/members?q=` | Search member snapshots |
| GET | `/api/v1/guilds/:guild_id/members/:user_id` | Member lookup: snapshot, cases, appeals, active punishments |
| GET | `/api/v1/guilds/:guild_id/appeals?status=` | List appeals |
| POST | `/api/v1/guilds/:guild_id/appeals/:id/resolve` | `{ decision: "accepted" \| "denied", resolution? }` |

Moderation actions themselves (ban, kick, timeout, …) are executed by the bot through slash commands; the dashboard records cases, notes and appeal decisions directly.

### Automation

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/guilds/:guild_id/automations` | `{ items, templates, count, plan, triggers }` |
| POST | `/api/v1/guilds/:guild_id/automations` | Create `{ name, description, enabled, priority, cooldown_seconds, trigger: { type }, definition: { nodes } }` |
| GET / PUT / DELETE | `/api/v1/guilds/:guild_id/automations/:id` | Read, update, delete |
| POST | `/api/v1/guilds/:guild_id/automations/test` | Dry-run a draft workflow (`{ trigger, definition, context? }`) → `{ trigger, matched, steps, dry_run }` |
| POST | `/api/v1/guilds/:guild_id/automations/:id/test` | Dry-run a saved workflow and record the execution |
| GET | `/api/v1/guilds/:guild_id/automations/executions` | Execution history (filter by automation, status) |

Plan limits enforced: number of workflows and steps per workflow; the engine validates conditions and actions.

### Logs, audit, verification

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/guilds/:guild_id/logs` | Structured events (filters: category, severity, search, user, incident, from, to) |
| GET | `/api/v1/guilds/:guild_id/logs/export?format=csv\|jsonl` | Export matching events (bounded by plan retention) |
| GET | `/api/v1/guilds/:guild_id/audit` | Audit trail of configuration and security actions |
| GET | `/api/v1/guilds/:guild_id/verification` | `{ policy, stats_30d, records, plan }` |
| GET | `/api/v1/guilds/:guild_id/verification/records?status=` | Verification records |

### Billing, data, AI

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/guilds/:guild_id/billing` | Current plan, limits and `billing_enabled: false` (no payments are processed) |
| GET | `/api/v1/guilds/:guild_id/export` | Export all stored guild data as JSON |
| DELETE | `/api/v1/guilds/:guild_id/data` | Delete all stored guild data; body must be `{ "confirm": "DELETE" }` |
| POST | `/api/v1/guilds/:guild_id/ai` | Ask the AI security assistant a question about stored data. Returns `503` if `GUARD_AI_API_KEY` is not configured |

## WebSocket

`GET /api/v1/ws?ticket=<ticket>` upgrades to a WebSocket. The server sends JSON frames:

```json
{ "type": "incident.updated", "guild_id": "900000000000000101", "data": { }, "ts": "2026-01-01T00:00:00Z" }
```

Frame types include: `policy.updated`, `incident.updated`, `case.created`, `case.updated`, `appeal.resolved`, `appeal.created`, `automation.updated`, `trusted.updated`, `protected.updated`, `exemptions.updated`, `intel.updated`, `settings.updated`, `data.deleted`, `detection.created`, `event.created`, `verification.updated`, `member.joined`, `raid.detected`, `admin.action`, `lockdown.updated`, `bot.status`, `guild.updated`.

The client sends `{ "type": "subscribe", "guild_id": "..." }` to scope frames to the selected guild; the server enforces access. The dashboard refreshes the affected view when a relevant frame arrives.
