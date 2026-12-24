# OAuth2 configuration

Guard signs dashboard users in with Discord OAuth2 (authorization code flow).

## Discord Developer Portal

1. **OAuth2 → Redirects** → add:
   - `http://localhost:8080/api/v1/auth/callback` for local development
   - `https://api.your-domain.com/api/v1/auth/callback` for production
2. Set the same URL in `DISCORD_OAUTH_REDIRECT_URL`.
3. Scopes requested by Guard: `identify`, `guilds` (to list the servers the user can manage). Guard never asks for `email` or any private account data beyond the Discord user ID, username, global name and avatar.

## Flow

1. `GET /api/v1/auth/login` generates a random `state`, stores it in a short-lived HttpOnly cookie and redirects to Discord.
2. Discord redirects back to `GET /api/v1/auth/callback?code=…&state=…`.
3. The API verifies the `state` cookie, exchanges the code for a token, fetches `/users/@me` and `/users/@me/guilds`, upserts the user and their manageable guilds, creates a session, sets cookies and redirects to the dashboard.
4. `POST /api/v1/auth/logout` revokes the current session. `POST /api/v1/auth/logout-all` revokes every session of the user.
5. `POST /api/v1/auth/ws-ticket` returns a single-use, short-lived ticket for the WebSocket at `/api/v1/ws`.

## Sessions and cookies

| Setting | Variable | Notes |
| --- | --- | --- |
| Lifetime | `GUARD_SESSION_TTL_HOURS` (default 168) | Expired sessions are rejected and can be pruned |
| Secure flag | `GUARD_COOKIE_SECURE` | Defaults to `true` when `GUARD_WEB_URL` starts with `https://`; set `false` for local HTTP |
| Cookie domain | `GUARD_COOKIE_DOMAIN` | Optional; leave empty for host-only cookies |

- Session tokens are random 256-bit values. Only a SHA-256 hash is stored in the `sessions` table, so a database leak does not expose usable cookies.
- Cookies are `HttpOnly`, `SameSite=Lax`, and set `Secure` per configuration.
- Every mutating API request (`POST`, `PUT`, `PATCH`, `DELETE`) must include the `x-csrf-token` header matching the session's CSRF token. The dashboard reads the token from `GET /api/v1/auth/me` and attaches it automatically.

## Authorization model

- A user sees a guild only if they are the owner or have `MANAGE_GUILD` (or `ADMINISTRATOR`) in that guild **and** Guard is installed there.
- The API re-checks stored permissions on every guild-scoped request. If Discord returns 403 for the user's guild list, the user's access is reduced accordingly on the next refresh; the owner of the guild is always allowed.
- If the bot token is configured, the API verifies "Guard is installed" against the guilds table populated by the bot.
- Routes never reveal whether a guild exists to a user who cannot access it (404/403 without metadata).

## Troubleshooting login

| Symptom | Cause / fix |
| --- | --- |
| `redirect_uri` error from Discord | `DISCORD_OAUTH_REDIRECT_URL` does not match the portal entry exactly (scheme, host, port, path). |
| `state` mismatch | Cookies blocked, or the login page was open longer than the state cookie lifetime. Try again. |
| Login succeeds but no servers appear | Guard is not installed on your servers, or you lack Manage Server on them. Re-invite Guard and use `/trusted`/the dashboard as the owner. |
| Cookies not sent in production | Set `GUARD_COOKIE_SECURE=true` and serve the dashboard over HTTPS through the same site as the API (or set `NEXT_PUBLIC_API_BASE` and CORS correctly). |
| API redirects to login in a loop | The browser is calling the API on a different origin than the cookie domain. Use the provided Next.js rewrites (`/api/*` and `/ws` proxied to `BACKEND_URL`) so cookies stay same-origin. |
