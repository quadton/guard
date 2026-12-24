# Deployment

## Docker Compose (single host)

`docker-compose.yml` defines five services: `postgres`, `redis`, `api`, `bot`, `web`.

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD, DISCORD_*, GUARD_* URLs and secrets
docker compose up --build -d
docker compose ps
docker compose logs -f api bot web
```

What happens:

- `postgres` and `redis` are private to the Compose network (only Postgres/Redis ports are optionally published for administration; remove the `ports` entries in production).
- `api` waits for Postgres/Redis health checks, then runs migrations on startup.
- `bot` waits for the API and database, connects to the Discord gateway and serves `/healthz` and `/metrics` on port 9100 (published only if you choose to).
- `web` serves the Next.js production build and proxies `/api/*` and `/ws` to the API container (`BACKEND_URL=http://api:8080`).

### Required settings for production

| Variable | Notes |
| --- | --- |
| `POSTGRES_PASSWORD` | Long random value |
| `GUARD_WEB_URL` | `https://guard.example.com` |
| `GUARD_API_PUBLIC_URL` | `https://guard.example.com` if the API is reverse-proxied under the same host, otherwise the API subdomain |
| `DISCORD_OAUTH_REDIRECT_URL` | `https://<api-host>/api/v1/auth/callback` (registered in the Discord portal) |
| `GUARD_COOKIE_SECURE` | `true` (default when `GUARD_WEB_URL` is https) |
| `GUARD_DEV_LOGIN` | **`false`** |
| `REDIS_URL` | `redis://redis:6379` |

## Reverse proxy and TLS

Terminate TLS at a reverse proxy (Caddy, nginx, Traefik or a cloud load balancer) in front of the `web` container. Forward:

- `/` → `web:3000`
- Everything else is handled by Next.js rewrites: the browser calls `/api/*` and `/ws` on the web origin, and Next.js proxies them to `BACKEND_URL`. This keeps cookies same-origin and avoids CORS entirely.

If you instead expose the API on its own host, set `NEXT_PUBLIC_API_BASE=https://api.example.com/api/v1` (or your proxy path) and `NEXT_PUBLIC_WS_URL=wss://api.example.com/api/v1/ws`, and allow the web origin in the API's CORS configuration (`GUARD_WEB_URL`).

Example nginx location (same-host setup):

```nginx
server {
    listen 443 ssl http2;
    server_name guard.example.com;
    # ssl_certificate ...
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 3600s;
    }
}
```

The long `proxy_read_timeout` keeps WebSocket connections alive.

## Scaling

- **API**: stateless except for the in-process rate limiter and WebSocket bridges. Run multiple replicas behind a load balancer; Redis pub/sub fans events out to every replica so any WebSocket client receives events regardless of which replica the bot's event reached. Sticky sessions are not required.
- **Bot**: `start_autosharded()` lets Serenity manage shards for large bot accounts. Run one bot process per shard range (or a single autosharded process); Redis `guard:control` keeps bundle caches consistent across processes. Trackers are per-process sliding windows; a restart clears only in-flight windows, not stored data.
- **PostgreSQL**: enable connection pooling sizing with the `Store::connect(url, max_connections)` argument (10 in the bot), and monitor slow queries with `pg_stat_statements`.
- **Redis**: optional for a single API replica; recommended in production for live updates.

## Health and monitoring

| Endpoint | Service | Purpose |
| --- | --- | --- |
| `GET /health` | API (`:8080`) | Liveness: process + version |
| `GET /ready` | API | Readiness: database and Redis connectivity |
| `GET /metrics` | API | Prometheus text metrics |
| `GET /status` | API | Public status summary used by the website Status page |
| `GET /healthz` | Bot (`:9100`) | Database, Redis, guild count, worker state |
| `GET /metrics` | Bot | `guard_bot_guilds`, `guard_bot_events_processed_total`, `guard_bot_errors_total`, `guard_bot_workers_started`, `guard_bot_redis_up`, `guard_bot_uptime_seconds` |

Heartbeats are written to `service_heartbeats` (bot every 15 s with a 45 s TTL) and shown on the Status page and in the dashboard's bot status indicator.

Logs are structured: set `GUARD_LOG_FORMAT=json` in production and ship stdout to your log platform. `RUST_LOG` controls verbosity. Never log tokens; Guard does not print secrets.

## Backup and upgrade procedure

1. Back up PostgreSQL (`pg_dump -Fc`).
2. Pull/build the new images: `docker compose build --pull`.
3. `docker compose up -d` — the API applies any new migrations at startup.
4. Verify `/ready`, `/healthz`, a dashboard login and `/security status` in Discord.

## Zero-downtime notes

- Migrations are additive and idempotent; for breaking schema changes use expand/contract across two releases.
- The API and bot can be restarted independently; WebSocket clients reconnect automatically and the dashboard reloads data on reconnect.
