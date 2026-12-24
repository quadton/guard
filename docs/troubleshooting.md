# Troubleshooting

## API

| Symptom | Cause | Fix |
| --- | --- | --- |
| Startup exits with "could not connect to PostgreSQL" | Wrong `DATABASE_URL` or database not ready | Check credentials/network; with Compose the API waits for the Postgres health check. |
| `migration failed` | DB user lacks DDL rights | Grant ownership of the database/schema to the app user or run migrations as a privileged user. |
| `/ready` returns 503 | Database or Redis unreachable | Inspect `/ready` body (`database`, `redis`). Redis is optional for the API? No — `/ready` reports degraded if a configured dependency is down; check `REDIS_URL`. |
| All API calls return 401 | Session cookie missing/expired, or calling API cross-origin | Use the website's `/api` proxy or set `NEXT_PUBLIC_API_BASE` and CORS correctly. Sign in again. |
| Mutating requests return 403 "csrf" | `x-csrf-token` header missing | The dashboard sends it automatically from `/auth/me`; custom clients must too. |
| Login redirects back with an error | Redirect URL mismatch or state cookie blocked | See [oauth2.md](oauth2.md). |
| 429 responses | Rate limit | Wait for `Retry-After`; adjust limits for trusted deployments. |
| `503 AI assistant is not configured` | `GUARD_AI_API_KEY` missing | Set the key (and optional base URL/model) and restart the API. |

## Bot

| Symptom | Cause | Fix |
| --- | --- | --- |
| `configuration error: ...` on start | Missing required env var | Check `DATABASE_URL`, `DISCORD_BOT_TOKEN` and other values against `docs/environment.md`. |
| `could not create the Discord client` | Invalid token | Reset the token in the Developer Portal and update `DISCORD_BOT_TOKEN`. |
| Slash commands do not appear | Global commands have not propagated yet, or the bot was invited without `applications.commands` | Re-invite with both scopes; wait up to an hour. Check logs for `slash commands registered`. |
| Join/leave events never arrive | Privileged intents disabled | Enable Server Members and Message Content intents in the portal. |
| AutoMod/spam/phishing never triggers | Message Content intent disabled, or the channel/role is exempt, or the module is disabled in `/security health` | Check intents, exemptions (`/config view`), and module state. |
| Anti-nuke does nothing | Actor is owner/trusted/admin/Guard, action is below thresholds, notify-only mode, or the audit event was not received | Check `/trusted list`, `/antinuke status`, and the event log. |
| Actions fail with "Missing Permissions" | Guard's role is below the target role, or it lacks the permission | Move Guard's role above the roles it manages and grant the required permissions. |
| `Redis unavailable` warnings | `REDIS_URL` unset or wrong | Optional but recommended. Verify the URL and that Redis is reachable. |
| Bot heartbeat missing on Status page | Bot never reached `READY` or cannot write the database | Check bot logs and `GET :9100/healthz`. |

## Website

| Symptom | Cause | Fix |
| --- | --- | --- |
| Dashboard shows "Could not load" or 502 | `BACKEND_URL` wrong or API down | Verify the API is reachable from the web container and `BACKEND_URL` is set at build/run time. |
| Login button does nothing / "OAuth is not configured" | `DISCORD_CLIENT_ID`/`SECRET` missing on the API | Configure the API environment. |
| Live updates never arrive | WebSocket blocked by a proxy or the API is on another host without WS support | Allow WebSocket upgrades in the reverse proxy; optionally set `NEXT_PUBLIC_WS_URL` to the API's public `wss://…/api/v1/ws` URL (and configure CORS/cookies accordingly). |
| Styles missing or dark theme flashes | Stale build cache | `rm -rf apps/web/.next && npm run build`. |

## Docker Compose

| Symptom | Fix |
| --- | --- |
| `api` restarts repeatedly | `docker compose logs api` — usually `DATABASE_URL`/`POSTGRES_PASSWORD` mismatch. |
| `web` cannot reach API | Confirm the `BACKEND_URL=http://api:8080` env is present in the web service. |
| Port already in use | Change the host port mapping for 3000/8080 or stop the conflicting service. |
| Bot exits with code 2 | Missing or invalid configuration; see the logged message. |

## Diagnostics

- API: `curl -s localhost:8080/health`, `/ready`, `/status`, `/metrics`.
- Bot: `curl -s localhost:9100/healthz` and `/metrics`.
- Database: `SELECT * FROM service_heartbeats;`, `SELECT count(*) FROM security_events;`.
- Dashboard: open `/dashboard/security` to see module state and event timeline; `/dashboard/logs` shows stored events even if Discord log channels are misconfigured.
