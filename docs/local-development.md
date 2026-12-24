# Local development

## Prerequisites

- Rust toolchain from `rust-toolchain.toml` (install with `rustup`)
- Node.js 20+ and npm
- PostgreSQL 14+ and Redis 6+ (Docker is fine)

## Database and cache

```bash
docker run -d --name guard-pg -e POSTGRES_USER=guard -e POSTGRES_PASSWORD=guard -e POSTGRES_DB=guard -p 5432:5432 postgres:16-alpine
docker run -d --name guard-redis -p 6379:6379 redis:7-alpine
```

## Environment

```bash
cp .env.example .env
set -a; source .env; set +a
```

For local work without Discord credentials you can set `GUARD_DEV_LOGIN=true`. `POST /api/v1/auth/dev-login` then creates a real database session for the seeded dev operator. Run the seed once:

```bash
cargo run -p guard-api --bin guard-seed
```

## Backend

```bash
cargo check --workspace --all-targets        # fast type check
cargo test --workspace                       # engine tests; DB/API tests skip cleanly if DATABASE_URL is unreachable
cargo run -p guard-api                       # http://localhost:8080
cargo run -p guard-bot                       # requires DISCORD_BOT_TOKEN
```

### Working on the engine

`guard-engine` has no I/O. Run its tests quickly:

```bash
cargo test -p guard-engine
```

When you change a detection heuristic, add a positive and a negative case to the module's `#[cfg(test)]` tests.

### Working on the bot

The bot compiles without a token; starting it requires `DISCORD_BOT_TOKEN`, `DATABASE_URL`, and ideally `REDIS_URL`. Global slash commands can take up to an hour to appear in Discord. During development you can point the bot at a test server by adding the `guilds` intent plus the `applications.commands` scope. (Guard registers global commands so the same build works for every server.)

Useful logs: `RUST_LOG=debug,guard_bot=trace`.

## Frontend

```bash
cd apps/web
npm ci
npm run dev                                  # http://localhost:3000
```

- `BACKEND_URL` (default `http://localhost:8080`) is used by Next.js rewrites: browser calls to `/api/*` and `/ws` are proxied to the API. `npm run dev` reads it from the shell environment.
- `npx tsc --noEmit` type-checks; `npm run build` produces the production build.
- Theme and accent live in `src/components/providers.tsx`; UI primitives in `src/components/ui.tsx`; dashboard-specific widgets in `src/components/dashboard/ui.tsx`.

## Common tasks

| Task | Command |
| --- | --- |
| Add a policy field | `guard-core::policy` struct + default → `policy-forms.tsx` field → engine use → docs |
| Add a slash command | `guard-bot/src/commands.rs` (`build_commands` + handler) → `apps/web/src/lib/commands.ts` → `docs/commands.md` |
| Add an automation action | `guard-engine::automation` (`WorkflowAction`) → `guard-bot/src/actions.rs::execute_workflow_action` → builder `ActionEditor` |
| Add an API route | `guard-api/src/routes/mod.rs` + handler module → `apps/web/src/lib/types.ts` → dashboard page |
| Add a dashboard event | publish via `state.publish(guild_id, "type", data)` / `publish_control` → handle in `providers.tsx` live refresh |
