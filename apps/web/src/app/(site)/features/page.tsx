import type { Metadata } from "next";
import Link from "next/link";
import { ArrowRight, Bot, Fingerprint, Gauge, GitBranch, Link2, Lock, MessagesSquare, Radar, Scale, ScrollText, ShieldAlert, Siren, Sparkles, UserCheck } from "lucide-react";
import { CtaBand, PageHero } from "@/components/marketing";
import { Button } from "@/components/ui";

export const metadata: Metadata = { title: "Features" };

const modules = [
  {
    id: "anti-raid",
    icon: Radar,
    name: "Anti-Raid",
    lead: "Detect coordinated joins in real time — and tell them apart from a good day.",
    body: "Guard tracks joins, leaves, account ages and naming patterns in a sliding window. A simple spike raises an alert; a coordinated wave of young accounts, bot accounts or churned accounts escalates to a raid with containment.",
    bullets: [
      "Join velocity, severe-multiplier and churn thresholds",
      "Young-account ratio and minimum account age",
      "Bot-join waves and clustered username patterns",
      "Automatic lockdown on severe raids, with configurable minutes",
      "Quarantine of suspicious accounts and verification escalation",
      "Automatic recovery after a quiet period, or manual /unlockdown",
    ],
  },
  {
    id: "anti-nuke",
    icon: ShieldAlert,
    name: "Anti-Nuke",
    lead: "Contain compromised or rogue administrators before the server is emptied.",
    body: "Guard reads Discord audit-log entries and correlates destructive actions per actor inside a configurable window. It never assumes every admin action is malicious: owner and trusted administrators are always respected, bots can be ignored, and thresholds decide when a pattern becomes an incident.",
    bullets: [
      "Thresholds for channel and role deletion/creation, bans, kicks, webhook, permission, bot and integration changes",
      "Protected roles, channels, categories and webhooks flagged immediately",
      "Trusted administrator list and owner protection",
      "Automatic containment: strip dangerous roles, optional lockdown, notify admins",
      "Hierarchy-safe: Guard never attempts actions it cannot perform",
    ],
  },
  {
    id: "anti-spam",
    icon: MessagesSquare,
    name: "Anti-Spam",
    lead: "Stop flooding, mention storms and copy-paste spam without muting normal chat.",
    body: "Per-user message tracking detects floods, duplicates, mention/emoji/link/invite/attachment spam, excessive caps and solicitation. Role and channel exemptions plus per-channel overrides keep busy channels and staff out of the way.",
    bullets: [
      "Configurable message, duplicate and per-content limits",
      "Warnings that escalate to longer timeouts for repeat offenders",
      "First-offence warning, message deletion and timeout actions",
      "Repeat-offender decay window",
    ],
  },
  {
    id: "automod",
    icon: ScrollText,
    name: "AutoMod",
    lead: "A rule engine that is actually a rule engine.",
    body: "Build rules from matchers — words, phrases, regex, profanity, slurs, scam keywords, links, invites, domain lists, mention/emoji/length limits, caps and attachments — combined with AND/OR logic and multiple actions per rule.",
    bullets: [
      "Content, username and nickname scopes",
      "Domain blocklists and allowlists",
      "Multiple actions per rule: delete, warn, timeout, quarantine, notify, log",
      "Rule tester in the dashboard before you enable anything",
      "Per-rule role and channel exemptions",
    ],
  },
  {
    id: "anti-phishing",
    icon: Link2,
    name: "Anti-Phishing & Anti-Scam",
    lead: "Catch lookalike domains, scam lures and dangerous links — without ever clicking them.",
    body: "Guard parses URLs locally and scores them with heuristics: lookalike registrable domains and label tokens, punycode and non-ASCII hosts, raw IP hosts, userinfo tricks, shorteners, abused TLDs, OAuth lures and scam keywords. Optional reputation providers add another layer.",
    bullets: [
      "Google Safe Browsing and URLhaus providers with caching, timeouts, rate-limit cooldown and failover",
      "Local and per-server blocklists, plus an allowlist for trusted domains",
      "Scam keyword and fake Nitro / giveaway / OAuth lure patterns",
      "Guard never fetches the URL or executes attachments",
      "An unlisted link is not declared safe — only not flagged",
    ],
  },
  {
    id: "impersonation",
    icon: Fingerprint,
    name: "Anti-Impersonation",
    lead: "Fake owners, admins and support accounts stand out when you know the real names.",
    body: "Register protected identities with their names and the roles that legitimately carry them. Guard normalises leetspeak and homoglyphs, then compares usernames, display names and nicknames exactly and fuzzily — with a check for authority keywords like “admin” or “support”.",
    bullets: [
      "Protected identities with names and authorised roles",
      "Automatic protection of trusted administrators' names",
      "Warn, reset nickname, optional quarantine, admin notification",
      "Exempt roles for staff whose titles look similar",
    ],
  },
  {
    id: "anti-bot",
    icon: Bot,
    name: "Anti-Bot",
    lead: "Know what was added to your server and what it can do.",
    body: "When a bot joins, Guard checks the allowlist, analyses the permissions it holds (including dangerous combinations such as Manage Roles + Manage Channels) and follows your configured approval policy.",
    bullets: [
      "Allowlisted bot user IDs",
      "Permission analysis with dangerous-combination detection",
      "Notify, quarantine or kick — only as explicitly configured",
      "Never removes legitimate integrations when policy says notify-only",
    ],
  },
  {
    id: "verification",
    icon: UserCheck,
    name: "Verification",
    lead: "Friction for bots, not for your community.",
    body: "Button, image CAPTCHA and progressive verification (button for established accounts, CAPTCHA for young ones) with account-age gates, attempt limits, timeouts and escalation. Customise the embed text, button label and messages, and preview it in the dashboard.",
    bullets: [
      "Custom title, body, button label, success and failure messages",
      "DM or prompt-channel delivery",
      "Quarantine role while unverified, verified role on success",
      "Expiry worker that marks records expired and applies your timeout policy",
      "Full verification statistics and failed-attempt history",
    ],
  },
  {
    id: "moderation",
    icon: Scale,
    name: "Moderation & Cases",
    lead: "Every action is a case. Every case has a record.",
    body: "Ban, unban, kick, timeout, warn, purge, softban, lock, slowmode, nickname, roles and quarantine — from Discord or the dashboard. Each action creates a numbered case with reason, duration, evidence, previous offenses and moderator.",
    bullets: [
      "Case notes, evidence attachments and status tracking",
      "Appeals: members can submit an appeal, moderators resolve it",
      "Active punishment tracking and duplicate-action guard",
      "Customisable escalation steps (e.g. 2nd offense → 60m timeout, 3rd → 24h)",
      "Moderator analytics",
    ],
  },
  {
    id: "incidents",
    icon: Siren,
    name: "Incident Management",
    lead: "An investigation workspace, not a log dump.",
    body: "Related detections are correlated into incidents by category within a time window. Each incident gathers the detections, supporting events, automated responses and administrator actions into one timeline.",
    bullets: [
      "Status workflow: open, investigating, contained, resolved, false positive, closed",
      "Assignee, resolution notes, affected users and risk score",
      "Mark false positives — they feed the false-positive rate in analytics",
      "Export as Markdown report or JSON for your records",
    ],
  },
  {
    id: "automation",
    icon: GitBranch,
    name: "Automation Engine",
    lead: "Your server's incident playbooks, without code.",
    body: "Compose workflows from actions and conditional branches with delays. Triggers cover joins, suspicious joins, raids, spam, malicious links, permission changes, unauthorized bots, failed verification and moderation actions.",
    bullets: [
      "Conditions on account age, risk score, roles, channel, severity, previous offenses and event fields",
      "Actions: delete messages, warn, timeout, quarantine, notify admins, create incident, lockdown, require verification, add role, log",
      "Delays, priorities and cooldowns",
      "Five starter templates and a dry-run tester with a custom context",
      "Execution history with status, error and duration",
    ],
  },
  {
    id: "ai",
    icon: Sparkles,
    name: "AI Security Assistant (optional)",
    lead: "Explanations on demand. No authority to act.",
    body: "On plans that include it, connect any OpenAI-compatible chat-completions endpoint. The assistant explains incidents, summarises trends, recommends configuration changes and drafts reports from stored Guard data — and it has no tools, so it cannot execute anything.",
    bullets: [
      "Modes: explain incident, investigate, summarize, recommend, report, ask",
      "Context is limited to stored records, with prompt-injection guidance for stored text",
      "Every call is written to the audit log",
      "Disabled unless you configure an API key and model",
    ],
  },
  {
    id: "logs",
    icon: Gauge,
    name: "Logs, Analytics & Live Updates",
    lead: "Persistent structured logs are the source of truth.",
    body: "Discord log channels present a human-readable copy; the database keeps the durable record. Search and filter by category, severity, user, incident and date range, then export CSV or JSONL. Live events stream to the dashboard over an authenticated WebSocket.",
    bullets: [
      "Configurable log channel and alert channel",
      "Search, category and severity filters, date ranges, incident lookup",
      "Export up to 5,000 events per request",
      "Charts for incidents, threat categories, joins, moderation, verification conversion, false positives and automation performance",
    ],
  },
];

export default function FeaturesPage() {
  return (
    <>
      <PageHero
        eyebrow="Features"
        title="Everything a server needs to stay secure. Connected."
        lead="Guard is built as one platform: thirteen capability areas share the same detections, incidents, cases and audit trail. Use what you need and tune the rest to your community."
      >
        <div className="flex flex-wrap gap-2">
          {modules.map((m) => (
            <a key={m.id} href={`#${m.id}`} className="rounded-full border border-line bg-surface/70 px-3 py-1.5 text-xs text-muted transition-colors hover:border-accent/40 hover:text-fg">
              {m.name}
            </a>
          ))}
        </div>
      </PageHero>

      <div className="mx-auto max-w-6xl space-y-20 px-5 py-16 sm:px-8 sm:py-20">
        {modules.map((m, i) => (
          <section key={m.id} id={m.id} className="scroll-mt-24 grid gap-8 lg:grid-cols-[0.9fr_1.1fr]">
            <div>
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-line bg-surface text-accent">
                  <m.icon className="h-4.5 w-4.5" />
                </div>
                <span className="mono text-xs text-faint">{String(i + 1).padStart(2, "0")} / 13</span>
              </div>
              <h2 className="mt-5 text-2xl font-semibold tracking-[-0.025em]">{m.name}</h2>
              <p className="mt-2 text-sm font-medium text-fg/90">{m.lead}</p>
              <p className="mt-3 text-sm leading-relaxed text-muted">{m.body}</p>
            </div>
            <div className="panel p-6">
              <p className="eyebrow mb-4">What you get</p>
              <ul className="grid gap-3 sm:grid-cols-2">
                {m.bullets.map((b) => (
                  <li key={b} className="flex items-start gap-2.5 text-sm leading-relaxed text-muted">
                    <span className="mt-[0.45rem] h-1.5 w-1.5 shrink-0 rounded-sm bg-accent" />
                    {b}
                  </li>
                ))}
              </ul>
            </div>
          </section>
        ))}

        <section className="panel flex flex-col items-start justify-between gap-6 p-8 sm:flex-row sm:items-center">
          <div className="flex items-start gap-4">
            <Lock className="mt-1 h-5 w-5 text-accent" />
            <div>
              <h2 className="text-lg font-semibold tracking-[-0.01em]">Plans without surprises</h2>
              <p className="mt-1.5 max-w-xl text-sm leading-relaxed text-muted">
                Free includes essential moderation, anti-raid, anti-spam, verification, structured logging and the core dashboard. Pro and Enterprise add advanced automation, threat-intelligence providers, AI, extended analytics and longer retention. Guard does not process payments in this release.
              </p>
            </div>
          </div>
          <Link href="/docs#plans" className="shrink-0">
            <Button variant="outline">
              Compare plans <ArrowRight className="h-4 w-4" />
            </Button>
          </Link>
        </section>
      </div>

      <CtaBand />
    </>
  );
}
