# Security and privacy

## Security model

Guard is multi-tenant: one deployment serves many Discord servers. Every stored record is scoped by `guild_id`, and every API request for a guild is checked against the signed-in user's Discord permissions for that guild.

### Authentication and session security

- Discord OAuth2 authorization-code flow with random `state` validated against an HttpOnly cookie.
- Session tokens are 256-bit random values; only SHA-256 hashes are stored in `dashboard_sessions`. Cookies are `HttpOnly`, `SameSite=Lax` and `Secure` in production.
- CSRF: every mutating request requires `x-csrf-token` matching the session's CSRF token. Login and logout are protected by `state` and session checks.
- WebSocket access requires a single-use, short-lived ticket created by an authenticated request.
- Logout revokes the current session; "log out everywhere" revokes all sessions of the user. Sessions expire after `GUARD_SESSION_TTL_HOURS`.
- The development login (`GUARD_DEV_LOGIN`) is disabled by default, creates a real session for the seeded demo operator only, and must never be enabled in production.

### Authorization and tenant isolation

- Access to a guild requires ownership or `MANAGE_GUILD`/`ADMINISTRATOR` as recorded from Discord and refreshed through OAuth. The guild list comes from Discord's `/users/@me/guilds`, so users cannot enumerate servers they cannot access.
- Routes for a guild the user cannot access return `404` or `403` without leaking guild metadata (no IDOR).
- Bot slash commands re-check Discord permissions at execution time (owner, Manage Server for configuration; moderator permissions for moderation) and never trust cached role state alone.
- Destructive or unusual bot operations (mass-ban, quarantine, lockdown) require explicit confirmation or elevated permissions; Guard never actions the server owner or itself.

### Injection and input handling

- All SQL uses bound parameters through SQLx; no dynamic SQL is built from user input.
- All policy payloads are deserialized into typed Rust structs and validated (ranges, allowed enum values, plan limits) before storage. Invalid payloads return `400` with details.
- The website sets a strict Content-Security-Policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and a restrictive `Permissions-Policy`. React escapes rendered text; no `dangerouslySetInnerHTML` is used for user data.
- URLs submitted to `/threats check` and message URLs are parsed and analysed as text only. **Guard never makes an HTTP request to a URL found in a message, never opens attachments, and never executes files.** The only outbound provider calls go to the configured Safe Browsing and URLhaus endpoints.
- Discord output (log embeds, command replies) uses `allowed_mentions` with users and roles disabled for replies; user-controlled text is truncated and placed in code spans/descriptions. Moderation reasons are truncated.

### Rate limiting and abuse resistance

- Auth, AI and general APIs are rate-limited per IP/session, with Redis-backed counters when Redis is configured. Exceeding a limit returns `429` with `Retry-After`.
- Request bodies are size-limited by the Axum router.
- The bot bounds all loops: purge ≤ 100 messages, mass-ban ≤ 25 ids, AutoMod ≤ 100 rules, workflow steps per plan, workflow delays ≤ 24 h, one CAPTCHA challenge per member with attempt limits and expiry.

### Secrets and auditability

- All secrets come from environment variables. Nothing sensitive is committed; `.env` files are git-ignored. Tokens are never logged.
- Configuration changes, moderation actions, appeal resolutions, trust/protection changes, mass bans, lockdowns and data deletions are written to `audit_logs` with actor, target and metadata.
- Dependency scanning: GitHub Actions runs `cargo audit`-style checks via `rustsec/audit-check` in the CI workflow; Dependabot can be enabled on the repository.

## Detection integrity

- A risk score or single weak signal is never proof. Serious automatic punishments require a configured threshold and, for nuke actions, multiple correlated signals unless a protected resource is touched.
- Anti-nuke trusts the owner, configured trusted administrators, Guard itself and (by default) other bots. Owner and trusted-admin actions are logged but never contained.
- Anti-bot defaults to notifying administrators; automatic removal happens only when the policy explicitly selects removal.
- Every detection stores its reason, evidence, confidence and the status of the recommended action, so administrators can review false positives in the Incident Center and Analytics.
- Anti-raid compares young-account ratios, churn and absolute velocity against the configured thresholds and records which signals fired; legitimate large joins with established accounts do not trip the young-account ratio rule.

## Privacy

Guard collects only data Discord exposes to bots and OAuth clients:

- User IDs, usernames, global names, nicknames, avatars, role IDs, account creation time and join time.
- Message content and attachments metadata **only** for messages in servers where Guard is installed and only for real-time detection (AutoMod, spam, phishing, impersonation). Stored detection evidence contains the matched reason and bounded excerpts, not full message archives.
- Moderation cases, notes, appeals, verification records, automation executions and security events needed to operate the product.
- The dashboard user's Discord ID, username, avatar and guild permissions from OAuth (`identify`, `guilds`).

Guard does **not**:
- request Discord passwords, user tokens or email addresses,
- use browser or device fingerprinting,
- track members across servers,
- sell or share data with third parties.

Third-party processing disclosures:
- Optional Google Safe Browsing and abuse.ch URLhaus receive the URL being checked (never the message author).
- Optional AI assistant sends a bounded, read-only summary of stored security data (guild name, counts, recent incident/detection summaries) to the OpenAI-compatible endpoint you configure.

Rights and controls:
- **Retention**: each server sets retention days (bounded by plan); a worker deletes older events, detections, resolved incidents, executions, verification records and audit logs.
- **Export**: full guild data export as JSON from Settings or `GET /guilds/:id/export`.
- **Deletion**: delete all stored data for a server from Settings (type `DELETE` to confirm) or `DELETE /guilds/:id/data`; the deletion is audited. Deleting a guild's data does not remove it from Discord.
- **Guild removal**: when Guard is removed from a server, its data remains until the retention policy or deletion request removes it.

## Reporting vulnerabilities

Report security issues privately to Quadton (do not open a public issue with exploit details). Include reproduction steps and the affected component. We aim to acknowledge reports within a few business days.
