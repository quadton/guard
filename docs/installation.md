# Installation

## Requirements

| Component | Minimum | Notes |
| --- | --- | --- |
| Rust | 1.82 (pinned by `rust-toolchain.toml`) | Bot, engine, API, DB crates |
| Node.js | 20 LTS | Next.js 15 dashboard and website |
| PostgreSQL | 14 | Primary data store |
| Redis | 6 | Optional; real-time fan-out, cached invalidation |
| Docker | 24 + Compose v2 | Recommended for production |

## Option A — Docker Compose

1. Copy the environment template and fill in values:

   ```bash
   cp .env.example .env
   ```

   At minimum set `POSTGRES_PASSWORD`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_BOT_TOKEN` and `DISCORD_OAUTH_REDIRECT_URL`.

2. Build and start:

   ```bash
   docker compose up --build -d
   docker compose logs -f api bot
   ```

3. Verify:

   - API health: `curl http://localhost:8080/health`
   - Website: `http://localhost:3000`
   - Bot metrics: `curl http://localhost:9100/healthz`

The API applies `migrations/0001_init.sql` at startup.

### Seeding demo data (optional, local only)

```bash
docker compose run --rm api guard-seed
```

This inserts the demo operator (`900000000000000001`), two demo guilds and sample records for exploring the dashboard. With `GUARD_DEV_LOGIN=true` you can sign in as the demo operator from `/login`.

## Option B — Native processes

1. Install PostgreSQL and Redis, create a database and user.
2. `cp .env.example .env` and set `DATABASE_URL`, `REDIS_URL` and Discord credentials.
3. Build everything:

   ```bash
   cargo build --workspace --release
   ```

   Binaries: `target/release/guard-api`, `target/release/guard-bot`, `target/release/guard-seed`.

4. Run the API (migrates on start): `./target/release/guard-api`
5. Run the bot: `./target/release/guard-bot`
6. Build and run the website:

   ```bash
   cd apps/web
   npm ci
   npm run build
   npm start
   ```

## Verifying the installation

| Check | Expected |
| --- | --- |
| `GET /health` on the API | `200` with status/database info |
| `GET /healthz` on the bot metrics port | `200`, `"database": true` |
| Bot logs | `slash commands registered (21 groups)` and `Guard is connected to Discord` |
| Discord | `/help` responds ephemerally with the command overview |
| Dashboard | Discord login → server list → Overview shows stored data |

If the bot logs a command registration error, confirm the bot token belongs to the same application as `DISCORD_CLIENT_ID` and that the bot has the `applications.commands` scope on its invite.
