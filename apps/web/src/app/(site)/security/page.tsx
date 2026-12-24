import type { Metadata } from "next";
import Link from "next/link";
import { Database, Eye, FileCheck2, KeyRound, Link2, Lock, Scale, Server, ShieldCheck, Trash2 } from "lucide-react";
import { CtaBand, PageHero } from "@/components/marketing";

export const metadata: Metadata = { title: "Security" };

const pillars = [
  {
    icon: KeyRound,
    title: "Authentication & sessions",
    points: [
      "Discord OAuth2 authorization-code flow with the identify and guilds scopes — Guard never sees your Discord password or token.",
      "Sessions are 256-bit random tokens. Only a SHA-256 hash is stored in PostgreSQL; the raw token lives in an httpOnly, SameSite=Lax cookie.",
      "Every mutating request requires a CSRF token from a readable cookie in the X-CSRF-Token header (double-submit pattern).",
      "Logout deletes the session server-side; “log out everywhere” invalidates all sessions for your account.",
      "Sessions expire automatically (default 8 hours, configurable).",
    ],
  },
  {
    icon: Scale,
    title: "Authorization & tenant isolation",
    points: [
      "A user can only see and manage a server if they are the owner or hold Administrator / Manage Guild there. The same check protects every REST route, WebSocket subscription and exported file.",
      "Object ids from other servers are rejected — every query is scoped by guild_id, so there is no IDOR path across tenants.",
      "The real-time WebSocket requires a single-use, 60-second ticket, then re-checks guild access on every subscribe message.",
      "Guild-scoped threat-intel entries can only be deleted by members of that guild; global entries are read-only for everyone.",
    ],
  },
  {
    icon: Lock,
    title: "Application security",
    points: [
      "All SQL uses bound parameters through SQLx — no string-built queries; dynamic filters use QueryBuilder bindings.",
      "React escapes output by default; no dangerously-injected HTML from user data is rendered.",
      "Strict security headers on the web app: Content-Security-Policy, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy.",
      "Login, session creation and sensitive endpoints are rate-limited (Redis fixed window with an in-memory fallback).",
      "Request bodies are capped at 512 KB; policies, IDs, reasons and settings are validated server-side against typed schemas and range rules.",
      "Secrets come from environment variables only — nothing sensitive is committed or returned to the browser.",
    ],
  },
  {
    icon: Eye,
    title: "Link & file safety",
    points: [
      "Guard never opens, visits, downloads or executes a suspicious URL or attachment.",
      "URL checks are purely lexical: host parsing, lookalike comparison, punycode/IP/userinfo detection, shortener and TLD heuristics.",
      "Reputation lookups (optional) send only the URL string to Google Safe Browsing or URLhaus over HTTPS.",
      "An unflagged link is reported as “not flagged”, never as guaranteed safe.",
    ],
  },
  {
    icon: Database,
    title: "Data we collect",
    points: [
      "From Discord: guild identity and member count, member IDs, usernames, display names, account creation and join timestamps, role IDs, and message metadata needed for moderation (author, channel, content snippet for the triggering message).",
      "From your dashboard use: Discord profile (ID, username, avatar), server list with permissions, and an audit trail of administrative actions including IP address and user agent of the request.",
      "Operational data: detections, incidents, cases, appeals, verification records, automation executions, automation results and service heartbeats.",
    ],
  },
  {
    icon: Trash2,
    title: "Data we never collect",
    points: [
      "Discord passwords, user tokens, email addresses or payment details.",
      "Fingerprints, device identifiers or cross-site tracking.",
      "Private messages, or messages from channels Guard is not configured to protect.",
      "Contents of files or links posted in your server.",
    ],
  },
];

export default function SecurityPage() {
  return (
    <>
      <PageHero
        eyebrow="Security & privacy"
        title="Built secure by design. Documented the same way."
        lead="Guard is security software, so the platform itself follows least privilege, strict tenant isolation, validated input and durable audit logs. This page describes what Guard does — and what it deliberately does not do."
      />
      <div className="mx-auto max-w-6xl px-5 py-16 sm:px-8">
        <div className="grid gap-6 lg:grid-cols-2">
          {pillars.map((p) => (
            <section key={p.title} className="panel p-6">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-line bg-surface-2 text-accent">
                  <p.icon className="h-4 w-4" />
                </div>
                <h2 className="text-base font-semibold tracking-[-0.01em]">{p.title}</h2>
              </div>
              <ul className="mt-4 space-y-2.5">
                {p.points.map((x) => (
                  <li key={x} className="flex items-start gap-2.5 text-sm leading-relaxed text-muted">
                    <span className="mt-[0.45rem] h-1.5 w-1.5 shrink-0 rounded-sm bg-accent" />
                    {x}
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>

        <section className="mt-10 grid gap-6 lg:grid-cols-3">
          <div className="panel p-6">
            <FileCheck2 className="h-5 w-5 text-accent" />
            <h2 className="mt-3 text-base font-semibold">Retention, export & deletion</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Every server chooses a retention window within its plan (Free 30 days, Pro 180, Enterprise 730). A worker prunes expired events, detections, incidents, executions, verification records, audit logs and sessions. Administrators can export all stored data for their server as JSON, or delete it permanently by typing DELETE to confirm.
            </p>
            <p className="mt-3 text-xs text-faint">Retention applies to stored records, not to Discord&apos;s own audit-log history or backup snapshots you keep yourself.</p>
          </div>
          <div className="panel p-6">
            <Server className="h-5 w-5 text-accent" />
            <h2 className="mt-3 text-base font-semibold">Third-party integrations</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Guard only contacts third parties you configure: Discord (required), Redis (optional, real-time and rate limiting), Google Safe Browsing and URLhaus (optional threat intelligence, if keys are set and the server&apos;s plan allows), and an OpenAI-compatible AI endpoint (optional, only when an administrator uses the assistant).
            </p>
            <p className="mt-3 text-xs text-faint">No analytics trackers, ad networks or data brokers are integrated into Guard.</p>
          </div>
          <div className="panel p-6">
            <ShieldCheck className="h-5 w-5 text-accent" />
            <h2 className="mt-3 text-base font-semibold">Audit & accountability</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Administrative changes, exports, data deletion, AI assistant calls, automation edits and moderation decisions are written to the audit log. Automated security actions are stored with the policy and evidence that authorised them, and every emergency action is attributed and explained.
            </p>
            <p className="mt-3 text-xs text-faint">No security product can guarantee zero risk. Guard reports what it detects and why; it does not claim certifications or penetration-test results it has not obtained.</p>
          </div>
        </section>

        <section className="panel mt-10 flex flex-col items-start justify-between gap-5 p-6 sm:flex-row sm:items-center">
          <div className="flex items-start gap-4">
            <Link2 className="mt-0.5 h-5 w-5 text-accent" />
            <div>
              <h2 className="text-base font-semibold">Responsible disclosure</h2>
              <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-muted">
                Found a vulnerability in Guard? Report it privately to Quadton through GitHub security advisories on the Guard repository, or through the support channel. Please include reproduction steps and avoid testing against servers you do not own.
              </p>
            </div>
          </div>
          <Link href="/support" className="text-sm text-accent underline underline-offset-4 hover:text-fg">
            Contact & support
          </Link>
        </section>
      </div>
      <CtaBand />
    </>
  );
}
