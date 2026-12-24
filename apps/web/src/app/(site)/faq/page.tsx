import type { Metadata } from "next";
import Link from "next/link";
import { ChevronDown } from "lucide-react";
import { CtaBand, PageHero } from "@/components/marketing";

export const metadata: Metadata = { title: "FAQ" };

const faqs: Array<{ q: string; a: React.ReactNode }> = [
  {
    q: "What is Guard?",
    a: "Guard is a Discord security platform by Quadton. A Rust bot and security engine detect raids, nukes, spam, scam links, impersonation and unauthorized bots; respond automatically within your policies; and record every detection, action and case in a database you control. A Next.js dashboard and public API sit on top.",
  },
  {
    q: "How is Guard different from Discord's built-in AutoMod?",
    a: "Guard complements Discord AutoMod. It adds cross-event analysis (join waves, account ages, churn, audit-log correlation), risk scoring with evidence, incident correlation, moderation cases with appeals and escalation, verification, automation workflows, a threat-intel pipeline and a full audit trail. Your own AutoMod rules keep working independently.",
  },
  {
    q: "Is Guard free?",
    a: "Essential moderation, basic anti-raid and anti-spam, verification, structured logging and the core dashboard are designed to stay accessible on the Free plan. Pro and Enterprise add advanced automation, threat-intelligence providers, the AI assistant, extended analytics and longer retention. In this release plans are assigned by Quadton and no payments are processed.",
  },
  {
    q: "Does Guard read every message?",
    a: "Guard processes messages in channels it is configured to protect so it can evaluate anti-spam, AutoMod and phishing rules. It stores message metadata and a short excerpt for triggering messages in detections and cases; it does not archive your chat history, and it never stores attachment contents. Private messages are not read. Message Content Intent is required in Discord for this analysis to work.",
  },
  {
    q: "Does Guard visit suspicious links?",
    a: "No. URL analysis is purely lexical, plus optional reputation lookups that send only the URL string to Google Safe Browsing or URLhaus. Guard never opens a suspicious page, downloads attachments or executes content. An unflagged URL means “not flagged”, not “guaranteed safe”.",
  },
  {
    q: "What permissions does Guard need?",
    a: "The bot asks for the permissions required for moderation and protection: Manage Roles, Manage Channels, Manage Messages, Manage Nicknames, Kick Members, Ban Members, Moderate Members, View Audit Log, View Channels, Send Messages, Embed Links, Read Message History, and optionally Manage Webhooks and Manage Server. Discord's role hierarchy is always respected: Guard never attempts an action it cannot legally perform.",
  },
  {
    q: "Will Guard accidentally punish legitimate members?",
    a: "Guard is designed to reduce false positives: weak single signals are review items, not punishments; trusted administrators and the owner are respected; explicit exemptions exist for roles and channels; AutoMod rules can be dry-run before enabling; and incidents can be marked as false positives, which feeds the false-positive rate in analytics. No automated system is perfect — review high-severity incidents.",
  },
  {
    q: "What can the AI assistant do?",
    a: "It explains incidents, summarises trends, recommends configuration changes and drafts security reports from stored Guard data. It has no tools and cannot execute or change anything. It is optional, plan-gated, disabled unless you configure an OpenAI-compatible endpoint, and every call is audit-logged.",
  },
  {
    q: "What happens if Redis is unavailable?",
    a: "Guard degrades gracefully. Without Redis, real-time events are delivered in-process (fine for a single API instance) and rate limiting uses an in-memory fallback. With multiple API replicas, configure Redis so all replicas see the bot's events.",
  },
  {
    q: "Can I export or delete my server's data?",
    a: "Yes. Server administrators can export all stored Guard data for their server as JSON, and delete it permanently from Settings by typing DELETE to confirm. Data retention also prunes records automatically according to the server's retention window and plan.",
  },
  {
    q: "Does Guard sell data or use trackers?",
    a: "No. There are no ad networks, analytics trackers or data brokers in Guard. Third-party calls are limited to the integrations you configure: Discord, optional threat-intel providers and the optional AI endpoint.",
  },
  {
    q: "How do I self-host Guard?",
    a: "Use Docker Compose (Postgres, Redis, API, bot, web) or run the Rust workspace and Next.js app directly. You need a Discord application with a bot token, OAuth2 credentials and the members/message-content intents. See the documentation quickstart and bot setup guide.",
  },
  {
    q: "Where do I report a bug or a vulnerability?",
    a: "Use the Guard repository's issue tracker for bugs and GitHub security advisories for vulnerabilities. The Support page has the details.",
  },
];

export default function FaqPage() {
  return (
    <>
      <PageHero
        eyebrow="FAQ"
        title="Questions, answered honestly."
        lead="Straight answers about what Guard does, what it needs and what it deliberately does not do."
      />
      <div className="mx-auto max-w-3xl px-5 py-14 sm:px-8">
        <div className="divide-y divide-line overflow-hidden rounded-2xl border border-line bg-surface">
          {faqs.map((f) => (
            <details key={f.q} className="group px-5 py-4 open:bg-surface-2/40">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-4 text-sm font-medium [&::-webkit-details-marker]:hidden">
                {f.q}
                <ChevronDown className="h-4 w-4 shrink-0 text-faint transition-transform group-open:rotate-180" />
              </summary>
              <div className="mt-3 text-sm leading-relaxed text-muted">{f.a}</div>
            </details>
          ))}
        </div>
        <p className="mt-6 text-xs text-faint">
          Still stuck? Visit <Link href="/support" className="text-muted underline underline-offset-4 hover:text-fg">Support</Link> or read the <Link href="/docs" className="text-muted underline underline-offset-4 hover:text-fg">documentation</Link>.
        </p>
      </div>
      <CtaBand />
    </>
  );
}
