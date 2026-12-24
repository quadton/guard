import type { Metadata } from "next";
import { Badge } from "@/components/ui";
import { PageHero } from "@/components/marketing";

export const metadata: Metadata = { title: "Changelog" };

const releases = [
  {
    version: "1.0.0",
    date: "2026-12-24",
    tag: "Initial release",
    summary: "First complete release of Guard: Rust bot and security engine, Rust API, Next.js dashboard and public site, PostgreSQL schema, Redis integration, Docker and CI.",
    sections: [
      {
        title: "Security engine",
        items: [
          "Anti-raid tracker: join velocity, young-account ratio, churn, bot waves, clustered names, automatic recovery policy.",
          "Anti-nuke audit-log correlation with thresholds, protected resources, trusted admins and owner protection.",
          "Anti-spam and AutoMod rule engine with AND/OR matchers, regex validation and a rule tester.",
          "Anti-phishing URL analysis (lookalike domains and labels, punycode, IP hosts, userinfo tricks, shorteners, suspicious TLDs, OAuth lures, scam keywords) with optional Safe Browsing and URLhaus providers, caching, cooldowns and failover.",
          "Anti-impersonation, anti-bot permission analysis and account risk scoring with explainable evidence.",
          "Incident correlation, automation workflow planner with branching and delays, moderation escalation, CAPTCHA image generator.",
        ],
      },
      {
        title: "Discord bot",
        items: [
          "Serenity-based bot handling joins, leaves, messages, member updates, audit-log entries and interactions.",
          "All ten protection policies enforced with Discord hierarchy and permission checks.",
          "Verification with button, image CAPTCHA and progressive methods, plus expiry worker.",
          "21 slash command groups covering security, moderation, cases, appeals, logs, threats, config and more.",
          "Structured event logging, action execution records, Redis event/control channels and health metrics endpoint.",
        ],
      },
      {
        title: "API & real-time",
        items: [
          "Versioned REST API at /api/v1 with Discord OAuth2 sessions, CSRF protection and rate limiting.",
          "WebSocket gateway with single-use tickets and per-guild subscriptions.",
          "Health, readiness, Prometheus metrics and public status endpoints.",
          "Read-only billing endpoint exposing plan limits; no payments are processed.",
          "Optional AI assistant (explain, investigate, summarize, recommend, report, ask) with no action authority.",
        ],
      },
      {
        title: "Dashboard & website",
        items: [
          "Overview, Security Center, Protection configuration for all modules, Moderation Center, Incident Center, Automation builder with tester, Logs & Audit, Verification manager, Analytics, Settings.",
          "Dark and light themes, five accent colours, live updates over WebSockets.",
          "Public website: home, features, security, docs, commands, changelog, status, FAQ, support, privacy, terms and login.",
        ],
      },
      {
        title: "Platform",
        items: [
          "PostgreSQL schema with 24 tables, indexes and tenant-scoped queries via SQLx.",
          "Redis integration for pub/sub, rate limiting and optional coordination with graceful in-process fallback.",
          "Data retention worker, JSON export, permanent deletion.",
          "Dockerfiles, docker-compose, GitHub Actions CI and full documentation set.",
        ],
      },
    ],
    notes: [
      "Known scope limits at release: the Discord bot requires your bot token and privileged gateway intents; threat-intelligence providers, Redis, and the AI assistant require their own credentials; plans are assigned by Quadton and no payment processing is included.",
    ],
  },
];

export default function ChangelogPage() {
  return (
    <>
      <PageHero
        eyebrow="Changelog"
        title="What changed in Guard."
        lead="Release notes are written from the actual implementation. If something is not done, it is listed as a limitation — not as a feature."
      />
      <div className="mx-auto max-w-4xl px-5 py-16 sm:px-8">
        {releases.map((r) => (
          <article key={r.version} className="relative border-l border-line pb-4 pl-7">
            <span className="absolute -left-[0.3125rem] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-bg bg-accent" />
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="mono text-xl font-semibold tracking-tight">v{r.version}</h2>
              <Badge tone="accent">{r.tag}</Badge>
              <span className="text-xs text-faint">{r.date}</span>
            </div>
            <p className="mt-3 max-w-2xl text-sm leading-relaxed text-muted">{r.summary}</p>
            <div className="mt-7 space-y-7">
              {r.sections.map((s) => (
                <section key={s.title}>
                  <h3 className="text-sm font-semibold tracking-[-0.01em]">{s.title}</h3>
                  <ul className="mt-3 space-y-2">
                    {s.items.map((item) => (
                      <li key={item} className="flex items-start gap-2.5 text-sm leading-relaxed text-muted">
                        <span className="mt-[0.45rem] h-1.5 w-1.5 shrink-0 rounded-sm bg-line" />
                        {item}
                      </li>
                    ))}
                  </ul>
                </section>
              ))}
              <section className="rounded-xl border border-line bg-surface/60 p-4">
                <h3 className="eyebrow mb-2">Scope notes</h3>
                <ul className="space-y-2">
                  {r.notes.map((n) => (
                    <li key={n} className="text-xs leading-relaxed text-muted">
                      {n}
                    </li>
                  ))}
                </ul>
              </section>
            </div>
          </article>
        ))}
      </div>
    </>
  );
}
