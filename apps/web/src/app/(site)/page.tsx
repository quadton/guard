import Link from "next/link";
import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  FileSearch,
  Fingerprint,
  Gauge,
  GitBranch,
  Link2,
  Lock,
  MessagesSquare,
  Radar,
  Scale,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Sparkles,
  UserCheck,
  Users,
  Zap,
} from "lucide-react";
import { GuardMark } from "@/components/brand";
import { Button, SeverityBadge } from "@/components/ui";
import { CtaBand } from "@/components/marketing";

const capabilities = [
  {
    icon: Radar,
    title: "Anti-Raid",
    text: "Join-wave velocity, young-account ratios, churn, bot waves and naming patterns analysed in a sliding window. Legitimate growth is told apart from coordinated attacks.",
  },
  {
    icon: ShieldAlert,
    title: "Anti-Nuke",
    text: "Audit-log correlation catches mass channel and role deletion, bans, kicks, webhook changes and permission abuse — and contains compromised admins.",
  },
  {
    icon: MessagesSquare,
    title: "Anti-Spam",
    text: "Flooding, duplicates, mentions, emoji, invites, links, attachments and caps. Warnings escalate to timeouts for repeat offenders.",
  },
  {
    icon: ScrollText,
    title: "AutoMod",
    text: "Word, phrase and regex rules, scam keywords, slurs, domain lists, mention limits and name rules — with multiple actions per rule and a tester.",
  },
  {
    icon: Link2,
    title: "Anti-Phishing",
    text: "Lookalike domains, homographs, punycode, URL tricks, shorteners and scam patterns. Pluggable reputation providers with caching and failover.",
  },
  {
    icon: Fingerprint,
    title: "Anti-Impersonation",
    text: "Fake owners, admins and support accounts detected by exact and fuzzy name similarity against your protected identities.",
  },
  {
    icon: Bot,
    title: "Anti-Bot",
    text: "Unauthorized bot additions, dangerous permission combinations and allowlists. Removal only happens under an explicitly configured policy.",
  },
  {
    icon: UserCheck,
    title: "Verification",
    text: "Button, image CAPTCHA and progressive verification with age gates, timeouts, attempt limits and escalation.",
  },
  {
    icon: Scale,
    title: "Moderation & Cases",
    text: "Every action creates a structured case with evidence, notes, appeals, active punishment tracking and configurable escalation.",
  },
  {
    icon: Siren,
    title: "Incident Response",
    text: "Related detections are correlated into incidents with timelines, assignment, resolution notes and exportable reports.",
  },
  {
    icon: GitBranch,
    title: "Automation Engine",
    text: "Build workflows with triggers, conditions, branches, delays and cooldowns in a visual editor. Dry-run them before they run for real.",
  },
  {
    icon: Gauge,
    title: "Logs & Analytics",
    text: "Structured events are the source of truth. Search, filter, export, and see incident, moderation and verification trends.",
  },
];

const steps = [
  { n: "01", title: "Observe", text: "The Rust bot streams gateway events and audit-log entries into Guard's security engine." },
  { n: "02", title: "Detect", text: "Modular detectors score each signal against your policies. Every detection carries evidence, severity and confidence." },
  { n: "03", title: "Decide", text: "Risk and policy rules choose a response. Weak signals never trigger serious punishment on their own." },
  { n: "04", title: "Respond & record", text: "Actions execute only where Discord permissions allow. Everything is stored, shown live in the dashboard and written to the audit trail." },
];

export default function HomePage() {
  return (
    <>
      {/* Hero */}
      <section className="relative overflow-hidden border-b border-line">
        <div className="dot-grid dot-fade pointer-events-none absolute inset-0 opacity-60" aria-hidden />
        <div className="relative mx-auto grid max-w-6xl items-center gap-12 px-5 py-16 sm:px-8 sm:py-24 lg:grid-cols-[1.05fr_1fr]">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-line bg-surface/70 py-1 pl-1.5 pr-3 text-xs text-muted">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-accent px-2 py-0.5 text-[0.6875rem] font-semibold text-accent-fg">
                <GuardMark className="h-3 w-3" /> Guard
              </span>
              A Quadton flagship product
            </div>
            <h1 className="mt-6 text-4xl font-semibold leading-[1.05] tracking-[-0.035em] sm:text-6xl">
              A raid starts.
              <br />
              <span className="text-gradient">Guard has already responded.</span>
            </h1>
            <p className="mt-6 max-w-xl text-base leading-relaxed text-muted sm:text-lg">
              Guard is a complete Discord security platform: anti-raid, anti-nuke, anti-spam, AutoMod, phishing protection, verification, moderation and incident response — one Rust engine, one control plane.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link href="/login">
                <Button variant="primary" size="lg">
                  Sign in with Discord <ArrowRight className="h-4 w-4" />
                </Button>
              </Link>
              <Link href="/features">
                <Button variant="outline" size="lg">
                  Explore the platform
                </Button>
              </Link>
            </div>
            <ul className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-xs text-muted">
              {["Rust security engine", "Structured logs as source of truth", "Essential protection on Free"].map((t) => (
                <li key={t} className="flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 text-accent" /> {t}
                </li>
              ))}
            </ul>
          </div>

          {/* Product console illustration */}
          <div className="relative">
            <div className="pointer-events-none absolute -inset-8 rounded-full bg-accent/[0.06] blur-3xl" aria-hidden />
            <div className="panel relative overflow-hidden shadow-pop">
              <div className="flex items-center justify-between border-b border-line bg-surface-2/60 px-4 py-2.5">
                <div className="flex items-center gap-2 text-xs text-muted">
                  <span className="flex gap-1" aria-hidden>
                    <span className="h-2 w-2 rounded-full bg-line" />
                    <span className="h-2 w-2 rounded-full bg-line" />
                    <span className="h-2 w-2 rounded-full bg-line" />
                  </span>
                  <span className="mono ml-1 text-[0.6875rem]">guard / security-center</span>
                </div>
                <span className="mono flex items-center gap-1.5 text-[0.625rem] text-ok">
                  <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-ok" /> LIVE
                </span>
              </div>
              <div className="space-y-3 p-4">
                <div className="flex items-center justify-between rounded-xl border border-warn/25 bg-warn/[0.06] px-3.5 py-3">
                  <div className="flex items-center gap-2.5">
                    <ShieldAlert className="h-4 w-4 text-warn" />
                    <div>
                      <p className="text-xs font-semibold">Elevated activity</p>
                      <p className="text-[0.6875rem] text-muted">Join pattern matches a raid signature</p>
                    </div>
                  </div>
                  <SeverityBadge severity="high" />
                </div>
                <div className="space-y-2">
                  {[
                    { icon: Radar, sev: "critical", title: "Coordinated young-account wave", reason: "Accounts younger than 7 days exceeded 60% of recent joins", action: "Lockdown · Quarantine" },
                    { icon: Link2, sev: "high", title: "Lookalike domain posted", reason: "Registrable domain closely resembles a protected brand", action: "Delete · Timeout" },
                    { icon: Fingerprint, sev: "medium", title: "Impersonation attempt", reason: "Display name similar to a protected identity", action: "Reset nickname" },
                  ].map((row) => (
                    <div key={row.title} className="rounded-xl border border-line bg-surface-2/50 px-3.5 py-3">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 items-start gap-2.5">
                          <row.icon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" />
                          <div className="min-w-0">
                            <p className="truncate text-xs font-medium">{row.title}</p>
                            <p className="mt-0.5 text-[0.6875rem] leading-relaxed text-muted">{row.reason}</p>
                          </div>
                        </div>
                        <SeverityBadge severity={row.sev} />
                      </div>
                      <div className="mt-2.5 flex items-center gap-2 pl-6">
                        <span className="mono text-[0.625rem] uppercase tracking-wider text-faint">Response</span>
                        <span className="mono text-[0.625rem] text-accent">{row.action}</span>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="flex items-center justify-between border-t border-line pt-3 text-[0.6875rem] text-faint">
                  <span>Every detection carries evidence, confidence and execution status.</span>
                  <span className="mono">illustration</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Fact strip */}
      <section className="border-b border-line bg-surface/30">
        <div className="mx-auto grid max-w-6xl grid-cols-2 divide-line px-5 sm:grid-cols-4 sm:divide-x sm:px-8">
          {[
            { k: "10", l: "Protection policies" },
            { k: "21", l: "Slash command groups" },
            { k: "100%", l: "Rust bot & engine" },
            { k: "v1", l: "REST + WebSocket API" },
          ].map((s) => (
            <div key={s.l} className="px-2 py-6 sm:px-6">
              <p className="mono text-2xl font-semibold tracking-tight text-fg">{s.k}</p>
              <p className="mt-1 text-xs text-muted">{s.l}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Capabilities */}
      <section className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
        <div className="mb-10 max-w-2xl">
          <p className="eyebrow mb-3">The platform</p>
          <h2 className="text-3xl font-semibold tracking-[-0.025em]">One security stack, not a pile of commands.</h2>
          <p className="mt-4 text-sm leading-relaxed text-muted">
            Every module feeds the same event pipeline, the same incident timeline and the same audit trail. Configure them in the dashboard, tune them from Discord, and let automations connect them.
          </p>
        </div>
        <div className="grid gap-px overflow-hidden rounded-2xl border border-line bg-line sm:grid-cols-2 lg:grid-cols-3">
          {capabilities.map((c) => (
            <div key={c.title} className="group bg-bg p-6 transition-colors hover:bg-surface">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-line bg-surface-2 text-fg transition-colors group-hover:border-accent/40 group-hover:text-accent">
                <c.icon className="h-4 w-4" />
              </div>
              <h3 className="mt-4 text-sm font-semibold tracking-[-0.01em]">{c.title}</h3>
              <p className="mt-2 text-xs leading-relaxed text-muted">{c.text}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How it works */}
      <section className="border-y border-line bg-surface/30">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <div className="mb-10 max-w-2xl">
            <p className="eyebrow mb-3">How Guard works</p>
            <h2 className="text-3xl font-semibold tracking-[-0.025em]">From gateway event to recorded decision in milliseconds.</h2>
          </div>
          <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {steps.map((s) => (
              <div key={s.n} className="relative">
                <span className="mono text-xs text-accent">{s.n}</span>
                <h3 className="mt-3 text-base font-semibold tracking-[-0.01em]">{s.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-muted">{s.text}</p>
              </div>
            ))}
          </div>
          <div className="mt-10 flex flex-wrap gap-2">
            {["Anti-Raid", "Anti-Nuke", "Anti-Spam", "AutoMod", "Anti-Phishing", "Anti-Impersonation", "Anti-Bot", "Verification", "Moderation", "Automation"].map((t) => (
              <Link key={t} href="/features" className="rounded-full border border-line bg-bg px-3 py-1.5 text-xs text-muted transition-colors hover:border-accent/40 hover:text-fg">
                {t}
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* Explainable */}
      <section className="mx-auto grid max-w-6xl items-center gap-12 px-5 py-20 sm:px-8 lg:grid-cols-2">
        <div>
          <p className="eyebrow mb-3">Explainable by design</p>
          <h2 className="text-3xl font-semibold tracking-[-0.025em]">A risk score is a signal. Never proof.</h2>
          <p className="mt-4 text-sm leading-relaxed text-muted">
            Guard shows you exactly why it flagged something: the rule that fired, the evidence it used, how confident it is and what it did about it. Serious punishments require multiple strong signals or policy authority — one weak signal stays a review item.
          </p>
          <ul className="mt-6 space-y-3">
            {[
              { icon: FileSearch, t: "Structured evidence on every detection", d: "Kind, summary and machine-readable data — inspectable in the incident timeline." },
              { icon: Activity, t: "Confidence separate from severity", d: "A low-confidence match can be informational; a high-confidence match can act." },
              { icon: Lock, t: "Discord permissions respected", d: "Role hierarchy and bot permissions are checked before any action executes." },
              { icon: ShieldCheck, t: "No automatic destructive overreach", d: "Owner and trusted administrators are respected; bot removals need an explicit policy." },
            ].map((f) => (
              <li key={f.t} className="flex gap-3">
                <f.icon className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                <div>
                  <p className="text-sm font-medium">{f.t}</p>
                  <p className="mt-0.5 text-xs leading-relaxed text-muted">{f.d}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
        <div className="panel overflow-hidden">
          <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
            <div className="flex items-center gap-2">
              <Zap className="h-3.5 w-3.5 text-accent" />
              <span className="text-xs font-semibold">Detection record</span>
            </div>
            <SeverityBadge severity="critical" />
          </div>
          <div className="space-y-4 p-5">
            <div>
              <p className="eyebrow mb-1.5 text-[0.625rem]">Signal</p>
              <p className="text-sm font-medium">Coordinated young-account wave</p>
              <p className="mt-1 text-xs leading-relaxed text-muted">14 of 19 recent joins (74%) were accounts younger than 7 days; policy threshold is 60%.</p>
            </div>
            <div className="grid grid-cols-3 gap-3">
              {[
                { l: "Severity", v: "Critical" },
                { l: "Confidence", v: "93%" },
                { l: "Risk", v: "84 / 100" },
              ].map((x) => (
                <div key={x.l} className="rounded-lg border border-line bg-surface-2/60 px-3 py-2.5">
                  <p className="eyebrow text-[0.5625rem] text-faint">{x.l}</p>
                  <p className="mono mt-1 text-xs font-medium">{x.v}</p>
                </div>
              ))}
            </div>
            <div>
              <p className="eyebrow mb-2 text-[0.625rem]">Evidence</p>
              <div className="space-y-1.5">
                {["young_account_ratio — 14/19 accounts below minimum age", "account — raider_0001 (0 days old)", "coordinated — 12 accounts share the same name pattern"].map((e) => (
                  <p key={e} className="mono rounded-md border border-line bg-surface-2/40 px-2.5 py-1.5 text-[0.6875rem] text-muted">
                    {e}
                  </p>
                ))}
              </div>
            </div>
            <div>
              <p className="eyebrow mb-2 text-[0.625rem]">Response plan</p>
              <div className="flex flex-wrap gap-1.5">
                {["Lockdown 30m", "Require CAPTCHA", "Quarantine", "Notify admins"].map((a) => (
                  <span key={a} className="rounded-md border border-accent/25 bg-accent/[0.08] px-2 py-1 text-[0.6875rem] text-accent">
                    {a}
                  </span>
                ))}
              </div>
              <p className="mono mt-3 text-[0.625rem] text-faint">execution_status: executed · blocked: true</p>
            </div>
          </div>
          <div className="border-t border-line bg-surface-2/40 px-5 py-2.5 text-[0.625rem] text-faint">Example record rendered with Guard&apos;s detection schema.</div>
        </div>
      </section>

      {/* Control plane */}
      <section className="border-y border-line bg-surface/30">
        <div className="mx-auto grid max-w-6xl gap-12 px-5 py-20 sm:px-8 lg:grid-cols-[1fr_1.1fr]">
          <div>
            <p className="eyebrow mb-3">The dashboard</p>
            <h2 className="text-3xl font-semibold tracking-[-0.025em]">A real control plane, not a settings dump.</h2>
            <p className="mt-4 text-sm leading-relaxed text-muted">
              Sign in with Discord and manage only the servers you administer. The dashboard reads live data from Guard&apos;s PostgreSQL store and receives incident, moderation and automation updates over a WebSocket in real time.
            </p>
            <div className="mt-6 grid grid-cols-2 gap-3">
              {[
                { icon: ShieldCheck, t: "Security Center" },
                { icon: Users, t: "Moderation Center" },
                { icon: Siren, t: "Incident Investigation" },
                { icon: GitBranch, t: "Visual Automation Builder" },
                { icon: ScrollText, t: "Logs & Audit Trail" },
                { icon: Sparkles, t: "Optional AI Assistant" },
              ].map((m) => (
                <div key={m.t} className="flex items-center gap-2.5 rounded-xl border border-line bg-bg px-3.5 py-3 text-sm">
                  <m.icon className="h-4 w-4 text-muted" />
                  {m.t}
                </div>
              ))}
            </div>
            <div className="mt-7">
              <Link href="/login">
                <Button variant="primary">
                  Open the dashboard <ArrowRight className="h-4 w-4" />
                </Button>
              </Link>
            </div>
          </div>
          <div className="space-y-3">
            {[
              { icon: ShieldAlert, title: "Protection", body: "Ten policy modules with typed, validated configuration: anti-raid, anti-nuke, anti-spam, AutoMod, verification, phishing, impersonation, anti-bot, account security and moderation escalation." },
              { icon: GitBranch, title: "Automation", body: "Trigger blocks, condition branches, delays and cooldowns. Dry-run any workflow with a test context and inspect every execution." },
              { icon: FileSearch, title: "Investigation", body: "Each incident collects related detections, events, automated responses and administrator actions — exportable as Markdown or JSON." },
              { icon: Bot, title: "Bot & API health", body: "Heartbeats, gateway status, readiness checks and Prometheus metrics for the API, bot and workers." },
            ].map((c) => (
              <div key={c.title} className="rounded-2xl border border-line bg-bg p-5">
                <div className="flex items-center gap-2.5">
                  <c.icon className="h-4 w-4 text-accent" />
                  <h3 className="text-sm font-semibold">{c.title}</h3>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-muted">{c.body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Trust */}
      <section className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
        <div className="mb-10 max-w-2xl">
          <p className="eyebrow mb-3">Trust & privacy</p>
          <h2 className="text-3xl font-semibold tracking-[-0.025em]">Security software should hold itself to the same standard.</h2>
        </div>
        <div className="grid gap-6 md:grid-cols-3">
          {[
            { icon: Lock, t: "Least privilege", d: "OAuth2 sessions are httpOnly and CSRF-protected. Every guild route checks that you can actually manage that server. Guard never asks for your Discord password or token." },
            { icon: Link2, t: "Suspicious links are never visited", d: "Phishing analysis inspects the URL itself and queries reputation providers. Guard never opens a suspicious page, runs an attachment or executes submitted content." },
            { icon: ScrollText, t: "Your data, your controls", d: "Configurable retention, full JSON export and verified deletion of a server's data from the dashboard. Evidence and audit records live in your Guard database." },
          ].map((x) => (
            <div key={x.t} className="panel p-6">
              <x.icon className="h-5 w-5 text-accent" />
              <h3 className="mt-4 text-base font-semibold">{x.t}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted">{x.d}</p>
            </div>
          ))}
        </div>
        <p className="mt-6 text-xs text-faint">
          Guard reports what its data supports — it does not claim certifications, customers or accuracy it cannot prove.{" "}
          <Link href="/security" className="text-muted underline underline-offset-4 hover:text-fg">
            Read the security model
          </Link>
          .
        </p>
      </section>

      <CtaBand />
    </>
  );
}
