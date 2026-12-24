# Database

Guard uses PostgreSQL 14+ through SQLx (`crates/guard-db`). The complete schema is one idempotent migration: [`migrations/0001_init.sql`](../migrations/0001_init.sql) (356 lines). The API and bot apply migrations at startup with `sqlx::migrate!`.

## Tables

| Table | Purpose |
| --- | --- |
| `users` | Discord users who signed in (id, username, global name, avatar, admin flag) |
| `guilds` | Servers Guard is installed in (name, icon, owner, member count, bot presence, timestamps) |
| `user_guilds` | Which user can manage which guild, and with which permissions (from Discord OAuth) |
| `guild_settings` | Per-guild settings: log/alert channels, timezone, locale, accent, retention, notifications, verification prompt content |
| `security_policies` | One row per policy key per guild: `enabled` + JSON `config` (validated against `guard-core::policy` structs) |
| `trusted_admins` | Administrators exempt from anti-nuke |
| `protected_resources` | Protected roles, channels, categories and webhooks |
| `guild_exemptions` | Role or channel × system exemptions (`antispam`, `automod`, `impersonation`, `phishing`, `antibot`, `antinuke`) |
| `guild_counters` | Monotonic per-guild counters (moderation case numbers) — incremented inside the case transaction |
| `member_snapshots` | Last-seen member data: username, display name, account creation, join date, risk score/band |
| `moderation_cases` | Numbered cases: target, moderator, action, reason, duration, evidence JSON, previous offenses, status, expiry |
| `case_notes` | Moderator notes attached to cases |
| `appeals` | Appeals per case/user: reason, status, resolution, resolver, timestamps |
| `incidents` | Correlated incident records: category, severity, status, false-positive flag, affected users, detection/event counts, assignee, resolution notes, start/end |
| `security_events` | Structured security log (the source of truth): category, event type, severity, message, actor/target/channel/incident, JSON payload |
| `threat_detections` | Every detection: kind, category, severity, confidence, risk score, title, explanation, evidence JSON, recommended actions, execution status, incident link |
| `incident_actions` | Automated responses and administrator actions recorded on an incident |
| `verification_records` | Verification attempts: method, status, attempts, challenge hash, expiry, completion time |
| `automations` | Workflow definitions per guild: trigger JSON, definition JSON (nodes), priority, cooldown, enabled |
| `automation_executions` | Every run (real or dry-run): status, result JSON, error, duration, trigger event |
| `dashboard_sessions` | Hashed session tokens, CSRF token, expiry, user agent/IP |
| `notifications` | In-dashboard notifications per user |
| `subscriptions` | Guild plan (`free`, `pro`, `enterprise`), status, period end — no payment data |
| `threat_intel` | Indicators: global (`source != guild:*`) and guild-scoped (`source = guild:<id>`) |
| `audit_logs` | Dashboard/bot/API configuration and security audit trail with actor, target, IP, metadata |
| `service_heartbeats` | Component heartbeats (API, bot, workers) with TTL |

Indexes cover every access path used by the dashboard: guild + time on events/detections/cases/incidents/executions, guild + category, guild + user, incident foreign keys, case notes by case, pending verifications (partial index), lowercased usernames for member search, sessions by user and expiry, audit by guild/time and actor.

## Migrations

- Files live in `migrations/` and are embedded into the binaries at compile time.
- They are idempotent (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`), so restarts are safe.
- To add a change, create `migrations/0002_<description>.sql`. Never edit an applied migration in production.

## Transactions and concurrency

- Case creation runs in a transaction: it locks/increments the guild counter and inserts the case with `case_number = counter`, so numbers are unique and gap-free per guild even under concurrent moderation.
- Appeals, incident updates and data deletion use explicit transactions where multiple rows change.
- All queries use bound parameters (`$1`, `$2`, …); there is no string-built SQL.

## Retention

`Store::run_retention()` iterates guilds and deletes rows older than each guild's `retention_days` from:

- `security_events`
- `threat_detections`
- `incidents` (only `resolved` / `false_positive`)
- `automation_executions`
- `verification_records`
- `audit_logs`

It also prunes expired sessions, expired one-time state, stale heartbeats and expired indicators. The bot runs it every `GUARD_RETENTION_INTERVAL_SECS` (minimum 60 s). Guild deletion (`DELETE /api/v1/guilds/:guild_id/data` with `{"confirm":"DELETE"}`) removes all guild data and is recorded in the audit log.

## Backups and recovery

Guard stores everything in PostgreSQL, so standard PostgreSQL tooling applies:

```bash
# Logical backup
pg_dump "$DATABASE_URL" -Fc -f guard-$(date +%F).dump

# Restore
pg_restore --clean --if-exists -d "$DATABASE_URL" guard-YYYY-MM-DD.dump
```

Recommendations: daily `pg_dump` plus WAL archiving or managed point-in-time recovery; keep backups encrypted; test restores regularly. Redis is a cache/transport only and holds no required state — losing Redis loses nothing durable.
