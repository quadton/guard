import type { Metadata } from "next";
import Link from "next/link";
import { PageHero } from "@/components/marketing";

export const metadata: Metadata = { title: "Documentation" };

const toc = [
  { id: "overview", label: "Overview" },
  { id: "quickstart", label: "Quickstart" },
  { id: "architecture", label: "Architecture" },
  { id: "bot", label: "Discord bot setup" },
  { id: "oauth", label: "OAuth2 & login" },
  { id: "environment", label: "Environment variables" },
  { id: "api", label: "API & WebSocket" },
  { id: "plans", label: "Plans & limits" },
  { id: "operations", label: "Operations" },
  { id: "structure", label: "Repository layout" },
];

function H2({ id, children }: { id: string; children: React.ReactNode }) {
  return (
    <h2 id={id} className="scroll-mt-24 border-b border-line pb-3 text-xl font-semibold tracking-[-0.02em]">
      {children}
    </h2>
  );
}

function Pre({ children }: { children: string }) {
  return <pre className="code-block scroll-slim mt-3 p-4 text-fg/90">{children}</pre>;
}

const envVars: Array<[string, string, string]> = [
  ["DATABASE_URL", "postgres://guard:guard@localhost:5432/guard", "PostgreSQL connection string (required for the API, bot and seed tool)."],
  ["REDIS_URL", "redis://localhost:6379", "Optional. Enables cross-process pub/sub and shared rate limiting. Without it Guard falls back to in-process delivery."],
  ["GUARD_API_BIND", "0.0.0.0:8080", "Listen address of the Rust API."],
  ["GUARD_BOT_METRICS_BIND", "0.0.0.0:9100", "Listen address of the bot's health and Prometheus metrics endpoint."],
  ["GUARD_WEB_URL", "http://localhost:3000", "Public URL of the dashboard. Used for CORS, OAuth redirects and cookie settings."],
  ["GUARD_API_PUBLIC_URL", "http://localhost:8080", "Public base URL of the API (written into OAuth redirect URLs and docs)."],
  ["DISCORD_TOKEN", "—", "Bot token from the Discord Developer Portal."],
  ["DISCORD_CLIENT_ID", "—", "OAuth2 client / application id."],
  ["DISCORD_CLIENT_SECRET", "—", "OAuth2 client secret. Server-side only."],
  ["DISCORD_REDIRECT_URL", "http://localhost:3000/api/v1/auth/callback", "OAuth2 redirect URL. Must match the Developer Portal exactly."],
  ["GUARD_DEV_LOGIN", "false", "Development only: enables POST /api/v1/auth/dev-login for the seeded operator. Never enable in production."],
  ["GUARD_SESSION_TTL_HOURS", "8", "Dashboard session lifetime in hours."],
  ["GUARD_COOKIE_SECURE", "false", "Set to true behind HTTPS so cookies carry the Secure flag."],
  ["GUARD_RETENTION_INTERVAL_SECS", "3600", "How often the API's retention worker prunes expired records."],
  ["GUARD_SAFE_BROWSING_KEY", "—", "Optional Google Safe Browsing API key (Pro/Enterprise)."],
  ["GUARD_URLHAUS_KEY", "—", "Optional URLhaus API key (Pro/Enterprise)."],
  ["GUARD_AI_BASE_URL", "https://api.openai.com/v1", "OpenAI-compatible base URL for the optional AI assistant."],
  ["GUARD_AI_API_KEY", "—", "API key for the AI assistant. Leave unset to disable the feature."],
  ["GUARD_AI_MODEL", "—", "Chat-completions model name."],
  ["BACKEND_URL", "http://localhost:8080", "Web app only: where Next.js proxies /api/* requests."],
];

export default function DocsPage() {
  return (
    <>
      <PageHero
        eyebrow="Documentation"
        title="Everything you need to run Guard."
        lead="Guard ships as a Rust workspace (engine, database layer, API, bot, seed tool) and a Next.js web app. The same guides are available as Markdown in the repository's docs/ directory."
      />

      <div className="mx-auto grid max-w-6xl gap-10 px-5 py-12 sm:px-8 lg:grid-cols-[220px_1fr]">
        <aside className="hidden lg:block">
          <nav className="sticky top-24 space-y-1" aria-label="On this page">
            <p className="eyebrow mb-3">On this page</p>
            {toc.map((t) => (
              <a key={t.id} href={`#${t.id}`} className="block rounded-md px-2 py-1.5 text-sm text-muted transition-colors hover:bg-surface-2 hover:text-fg">
                {t.label}
              </a>
            ))}
          </nav>
        </aside>

        <div className="min-w-0 space-y-14">
          <section className="space-y-4">
            <H2 id="overview">Overview</H2>
            <div className="markdown">
              <p>
                Guard is a Discord security platform made by Quadton. A Rust bot listens to Discord gateway events and audit-log entries, runs them through a modular Rust security engine, executes policy-authorised responses, and writes structured records to PostgreSQL. A Rust API serves the Next.js dashboard and public website, and a WebSocket pushes live updates.
              </p>
              <ul>
                <li><strong>guard-core</strong> — domain models, plan limits, typed policy schemas, configuration.</li>
                <li><strong>guard-engine</strong> — pure detection logic: anti-raid, anti-nuke, anti-spam, AutoMod, phishing, impersonation, anti-bot, risk, incidents, automation, moderation, CAPTCHA, threat intel.</li>
                <li><strong>guard-db</strong> — SQLx-backed store with tenant-scoped queries and migrations.</li>
                <li><strong>guard-api</strong> — Axum REST + WebSocket API, OAuth2 sessions, realtime pub/sub, retention worker, <code>guard-seed</code> utility.</li>
                <li><strong>guard-bot</strong> — Serenity bot, command handlers, verification, action executor, workers and metrics.</li>
                <li><strong>apps/web</strong> — Next.js public site and dashboard.</li>
              </ul>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="quickstart">Quickstart</H2>
            <div className="markdown">
              <p>Requirements: Docker with Compose (recommended), or Rust 1.75+, Node.js 20+, PostgreSQL 14+ and optionally Redis 6+. Create a Discord application first (see <a href="#bot">bot setup</a>).</p>
              <p><strong>Option A — Docker Compose</strong> (Postgres, Redis, API, bot, web):</p>
            </div>
            <Pre>{`cp .env.example .env
# fill in DISCORD_TOKEN, DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET and secrets
docker compose up --build -d
docker compose logs -f api bot`}</Pre>
            <div className="markdown">
              <p>The API runs migrations on start. The web app is on <code>http://localhost:3000</code>; sign in with Discord as a server administrator.</p>
              <p><strong>Option B — local development</strong> (run services yourself):</p>
            </div>
            <Pre>{`# infrastructure
docker compose up -d postgres redis

# Rust workspace
export DATABASE_URL=postgres://guard:guard@localhost:5432/guard
cargo run -p guard-api --bin guard-api        # :8080, migrates on start
cargo run -p guard-api --bin guard-seed       # optional demo data
cargo run -p guard-bot                        # gateway bot

# web
cd apps/web && npm install && npm run dev     # :3000, proxies /api to BACKEND_URL`}</Pre>
            <div className="markdown">
              <p>For a local demo without Discord OAuth, set <code>GUARD_DEV_LOGIN=true</code>, run <code>guard-seed</code>, then use the <em>Dev login</em> button on the login page. Never enable it in production.</p>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="architecture">Architecture</H2>
            <Pre>{`Discord Gateway ──► guard-bot (Serenity, Rust) ──► guard-engine (detectors, risk, automation)
                         │                                  │
                         │ actions (delete, timeout, ...)   │ Detection + ResponseAction
                         ▼                                  ▼
                     Discord API                        guard-db (SQLx) ──► PostgreSQL
                                                            ▲
Dashboard (Next.js) ── HTTP /api/v1/* ──► guard-api (Axum) ──┘
        │                                     │
        └──── WebSocket /api/v1/ws ◄── Redis pub/sub "guard:events" ◄── bot & API events`}</Pre>
            <div className="markdown">
              <ul>
                <li><strong>Event flow.</strong> The bot records joins, leaves and messages, evaluates the relevant detector, stores a detection (with evidence, confidence, recommended actions), and executes only the actions the policy and Discord permissions allow.</li>
                <li><strong>Incident correlation.</strong> Detections of the same category within a time window are attached to one incident, which aggregates events, responses and administrator actions.</li>
                <li><strong>Structured logs are the source of truth.</strong> Discord log embeds are a presentation copy of durable rows in <code>security_events</code>.</li>
                <li><strong>Real-time.</strong> The bot and API publish JSON events to Redis <code>guard:events</code> (or an in-process broadcast channel when Redis is absent). The API forwards them to subscribed WebSocket clients; <code>guard:control</code> carries control messages to the bot.</li>
              </ul>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="bot">Discord bot setup</H2>
            <div className="markdown">
              <ol>
                <li>Create an application in the <a href="https://discord.com/developers/applications" target="_blank" rel="noreferrer">Discord Developer Portal</a> and add it as a Bot.</li>
                <li>Copy the bot token into <code>DISCORD_TOKEN</code>. Never commit it.</li>
                <li>Under <em>Privileged Gateway Intents</em> enable <strong>Server Members Intent</strong> and <strong>Message Content Intent</strong> (required for join detection, member tracking and message analysis). Presence intent is not needed.</li>
                <li>Under <em>OAuth2</em> copy the Client ID and Client Secret into <code>DISCORD_CLIENT_ID</code> and <code>DISCORD_CLIENT_SECRET</code>. Add the redirect <code>https://your-dashboard/api/v1/auth/callback</code> (local: <code>http://localhost:3000/api/v1/auth/callback</code>).</li>
                <li>Invite Guard with the <code>bot</code> and <code>applications.commands</code> scopes. Guard requests the permissions it needs for moderation and protection: Manage Roles, Manage Channels, Manage Messages, Manage Nicknames, Kick Members, Ban Members, Moderate Members (timeout), View Audit Log, View Channels, Send Messages, Embed Links, Read Message History, Manage Webhooks (optional), Manage Server (for lockdown checks).</li>
                <li>Place Guard&apos;s role above the roles it should manage; Discord hierarchy rules are always enforced.</li>
                <li>Start the bot. Slash commands are registered automatically and the first run creates default policies for each server.</li>
              </ol>
              <p><strong>Configuration tip:</strong> in each server, set the log channel and alert channel (<code>/logs channel</code>, <code>/logs alerts</code>), configure verification (<code>/verification setup</code>) and add your protected resources (<code>/protect add</code>).</p>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="oauth">OAuth2 & login</H2>
            <div className="markdown">
              <p>Guard uses the Discord authorization-code flow with the <code>identify</code> and <code>guilds</code> scopes. After login, Guard calls Discord&apos;s current-user and current-user-guilds endpoints to learn which servers you can manage (owner, Administrator or Manage Guild).</p>
              <ul>
                <li>Redirect URL: <code>{"{GUARD_WEB_URL}"}/api/v1/auth/callback</code>. The Next.js app proxies <code>/api/*</code> to the Rust API so the session cookie is first-party.</li>
                <li>Session cookie <code>guard_session</code> is httpOnly, SameSite=Lax, and stored server-side as a SHA-256 hash.</li>
                <li>CSRF: state-changing requests must send the <code>guard_csrf</code> cookie value in the <code>X-CSRF-Token</code> header (the dashboard does this automatically).</li>
                <li>Set <code>GUARD_COOKIE_SECURE=true</code> and serve over HTTPS in production.</li>
              </ul>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="environment">Environment variables</H2>
            <div className="panel overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-xs text-faint">
                    <th className="px-4 py-3 font-medium">Variable</th>
                    <th className="px-4 py-3 font-medium">Example</th>
                    <th className="px-4 py-3 font-medium">Purpose</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {envVars.map(([name, example, purpose]) => (
                    <tr key={name} className="align-top">
                      <td className="mono whitespace-nowrap px-4 py-3 text-xs text-fg">{name}</td>
                      <td className="mono whitespace-nowrap px-4 py-3 text-xs text-muted">{example}</td>
                      <td className="px-4 py-3 text-xs leading-relaxed text-muted">{purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-faint">The complete list with comments lives in <code className="mono">.env.example</code>. Discord IDs are serialised as strings in API responses so JavaScript clients never lose precision.</p>
          </section>

          <section className="space-y-4">
            <H2 id="api">API & WebSocket</H2>
            <div className="markdown">
              <p>Base path <code>/api/v1</code>. All responses are JSON. Errors use a consistent envelope:</p>
            </div>
            <Pre>{`{ "error": { "code": "guild_access_denied", "message": "You do not have permission to manage this server in Guard.", "details": null } }`}</Pre>
            <div className="markdown">
              <p><strong>Authentication:</strong> session cookie + CSRF header on mutations. <strong>Rate limits:</strong> per-IP and per-session fixed windows; exceeded limits return <code>429</code> with retry information. <strong>IDs:</strong> snowflakes are strings in JSON and accepted as strings or numbers in requests.</p>
            </div>
            <div className="panel overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-xs text-faint">
                    <th className="px-4 py-3 font-medium">Endpoint</th>
                    <th className="px-4 py-3 font-medium">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {[
                    ["GET /health, /ready, /metrics, /status", "Public health, readiness, Prometheus metrics and status snapshot."],
                    ["GET /auth/login → /auth/callback", "Discord OAuth2 flow. POST /auth/dev-login (dev only), POST /auth/logout, POST /auth/logout-all."],
                    ["GET /auth/me", "Current user, CSRF token, accessible guilds and feature flags."],
                    ["POST /auth/ws-ticket", "Single-use WebSocket ticket (60 s)."],
                    ["GET /guilds · /guilds/:id", "Accessible servers and one server's plan, settings and policy summary."],
                    ["GET /guilds/:id/overview · /analytics?days=", "Dashboard overview and time-series analytics."],
                    ["GET/PUT /guilds/:id/policies/:key", "Read and update any of the ten protection policies (typed validation)."],
                    ["GET/PUT /guilds/:id/settings", "Logging channels, timezone, locale, retention, accent and notifications."],
                    ["CRUD /guilds/:id/trusted · /protected · /exemptions", "Trusted administrators, protected resources and role/channel exemptions."],
                    ["GET /guilds/:id/threats · POST /intel · DELETE /intel/:id", "Threat-intel overview, providers and server-scoped indicators."],
                    ["GET /guilds/:id/detections · /incidents · /incidents/:id", "Detection search, incident list and full investigation bundle."],
                    ["PATCH /incidents/:id · GET /incidents/:id/export?format=markdown|json", "Update status/assignee/notes; export an incident report."],
                    ["GET/POST /cases · GET/PATCH /cases/:id · POST /cases/:id/notes", "Case management with notes."],
                    ["GET /moderation/active · /moderation/analytics", "Active punishments and moderator statistics."],
                    ["GET /members?q= · /members/:user_id", "Member snapshot lookup with cases, detections and offenses."],
                    ["GET /appeals · POST /appeals/:id/resolve", "Appeal queue and resolution."],
                    ["CRUD /automations · POST /automations/test · /automations/:id/test", "Workflow CRUD, draft dry-run and saved dry-run."],
                    ["GET /automations/executions?automation_id=", "Execution history."],
                    ["GET /logs · /logs/export?format=csv|jsonl", "Structured event search and export (up to 5,000 rows)."],
                    ["GET /audit", "Administrative audit trail."],
                    ["GET /verification · /verification/records", "Verification policy, statistics and records."],
                    ["POST /ai", "Optional read-only AI assistant (plan-gated)."],
                    ["GET /billing · GET /export · DELETE /data", "Plan info (read-only), JSON export, verified deletion."],
                  ].map(([ep, desc]) => (
                    <tr key={ep} className="align-top">
                      <td className="mono px-4 py-3 text-xs text-fg">{ep}</td>
                      <td className="px-4 py-3 text-xs leading-relaxed text-muted">{desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="markdown">
              <p><strong>WebSocket protocol</strong> (<code>/api/v1/ws?ticket=…</code>): the server sends <code>{"{type:\"hello\"}"}</code>. The client sends <code>{"{type:\"subscribe\", guild_id}"}</code> and receives <code>{"{type:\"subscribed\", guild_id}"}</code> or <code>{"{type:\"error\", code:\"access_denied\"}"}</code>. Event frames look like <code>{"{type:\"incident.updated\", guild_id, data, ts}"}</code>. Ping with <code>{"{type:\"ping\"}"}</code> → <code>{"{type:\"pong\"}"}</code>.</p>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="plans">Plans & limits</H2>
            <div className="panel overflow-x-auto">
              <table className="w-full min-w-[560px] text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-xs text-faint">
                    <th className="px-4 py-3 font-medium">Limit</th>
                    <th className="px-4 py-3 font-medium">Free</th>
                    <th className="px-4 py-3 font-medium">Pro</th>
                    <th className="px-4 py-3 font-medium">Enterprise</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line text-xs text-muted">
                  {[
                    ["Automations", "3", "25", "100"],
                    ["Steps per workflow", "6", "20", "50"],
                    ["Data retention", "30 days", "180 days", "730 days"],
                    ["Threat-intel providers", "—", "Included", "Included"],
                    ["AI assistant", "—", "Included", "Included"],
                    ["Analytics window", "14 days", "90 days", "90 days"],
                  ].map((row) => (
                    <tr key={row[0]}>
                      {row.map((c, i) => (
                        <td key={i} className={i === 0 ? "px-4 py-3 font-medium text-fg" : "px-4 py-3"}>
                          {c}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-faint">
              Plans are stored per server and assigned by Quadton. Guard does not process payments in this release and does not pretend a payment happened. Essential moderation, basic anti-raid and anti-spam, verification and logging are always available on Free.
            </p>
          </section>

          <section className="space-y-4">
            <H2 id="operations">Operations</H2>
            <div className="markdown">
              <ul>
                <li><strong>Health:</strong> API <code>GET /api/v1/health</code> (liveness + DB + realtime) and <code>/ready</code> (DB only). Bot: <code>GET :9100/health</code> and <code>/metrics</code> on <code>GUARD_BOT_METRICS_BIND</code>.</li>
                <li><strong>Metrics:</strong> Prometheus text format at <code>/api/v1/metrics</code> and the bot&apos;s metrics port.</li>
                <li><strong>Heartbeat:</strong> the bot writes a <code>service_heartbeats</code> row every 15 seconds; the public status page shows <code>Bot: operational</code> only when that heartbeat is fresh.</li>
                <li><strong>Backups:</strong> back up PostgreSQL on your normal schedule (<code>pg_dump -Fc guard &gt; guard.dump</code>). Redis holds only transient state and can be emptied.</li>
                <li><strong>Scaling:</strong> the API is stateless apart from sessions in PostgreSQL and short-lived WebSocket tickets; run several replicas behind a load balancer. Run a single bot process per shard set. Redis is recommended for multi-replica realtime.</li>
                <li><strong>Retention:</strong> the API prunes expired records every <code>GUARD_RETENTION_INTERVAL_SECS</code>, respecting each server&apos;s retention window.</li>
              </ul>
            </div>
          </section>

          <section className="space-y-4">
            <H2 id="structure">Repository layout</H2>
            <Pre>{`guard/
├── crates/
│   ├── guard-core/      models, plans, policy schemas, config, id helpers
│   ├── guard-engine/    detectors, risk, incidents, automation, moderation, intel, captcha
│   ├── guard-db/        SQLx store, row models, migrations embed
│   ├── guard-api/       Axum API, auth, realtime, routes, guard-seed binary
│   └── guard-bot/       Serenity bot, commands, actions, verification, workers
├── apps/web/            Next.js public site + dashboard
├── migrations/          PostgreSQL schema (0001_init.sql)
├── docs/                architecture, installation, deployment, API, security, ...
├── docker-compose.yml   postgres, redis, api, bot, web
└── .github/workflows/   CI: fmt, clippy, tests, web build, Docker build`}</Pre>
            <div className="markdown">
              <p>
                More guides: <Link href="/commands">command reference</Link>, <Link href="/security">security model</Link>, <Link href="/faq">FAQ</Link>, and the Markdown files under <code>docs/</code> in the repository.
              </p>
            </div>
          </section>
        </div>
      </div>
    </>
  );
}
