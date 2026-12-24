import type { Metadata } from "next";
import Link from "next/link";
import { Terminal } from "lucide-react";
import { Badge } from "@/components/ui";
import { PageHero } from "@/components/marketing";
import { COMMAND_GROUPS } from "@/lib/commands";

export const metadata: Metadata = { title: "Commands" };

export default function CommandsPage() {
  return (
    <>
      <PageHero
        eyebrow="Command reference"
        title="21 slash command groups. Same engine as the dashboard."
        lead="Every command validates input, checks your Discord permissions and replies ephemerally where the output is sensitive. Destructive actions require confirmation. Options in [brackets] are optional."
      >
        <div className="flex flex-wrap gap-2">
          {COMMAND_GROUPS.map((g) => (
            <a key={g.name} href={`#${g.name}`} className="mono rounded-full border border-line bg-surface/70 px-2.5 py-1 text-[0.6875rem] text-muted transition-colors hover:border-accent/40 hover:text-fg">
              /{g.name}
            </a>
          ))}
        </div>
      </PageHero>

      <div className="mx-auto max-w-6xl space-y-6 px-5 py-14 sm:px-8">
        <div className="panel flex flex-wrap items-center justify-between gap-4 px-5 py-4">
          <div className="flex items-start gap-3">
            <Terminal className="mt-0.5 h-4 w-4 text-accent" />
            <p className="max-w-3xl text-xs leading-relaxed text-muted">
              Type <code className="mono rounded bg-surface-3 px-1.5 py-0.5 text-fg">/</code> in Discord and pick a group. Commands marked with a confirmation show a summary first; moderation actions create cases and respect role hierarchy. Slash commands require the bot to be re-invited after <code className="mono rounded bg-surface-3 px-1.5 py-0.5 text-fg">application.commands</code> scope changes.
            </p>
          </div>
          <Link href="/docs#bot" className="text-xs text-accent underline underline-offset-4 hover:text-fg">
            Bot setup guide
          </Link>
        </div>

        <div className="grid gap-5 lg:grid-cols-2">
          {COMMAND_GROUPS.map((g) => (
            <section key={g.name} id={g.name} className="panel scroll-mt-24 overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
                <div className="flex items-center gap-2">
                  <span className="mono rounded-md border border-accent/25 bg-accent/[0.08] px-2 py-0.5 text-sm font-medium text-accent">/{g.name}</span>
                </div>
                <Badge tone="neutral">{g.access}</Badge>
              </div>
              <div className="px-5 py-3">
                <p className="text-xs text-muted">{g.description}</p>
                <ul className="mt-3 divide-y divide-line/70">
                  {g.subcommands.map((s) => (
                    <li key={s.name} className="py-2.5">
                      <p className="mono text-xs text-fg">
                        {s.name === "/help" ? "/help" : `/${g.name} ${s.name}`}
                        {s.args && <span className="text-faint"> {s.args}</span>}
                      </p>
                      <p className="mt-1 text-xs leading-relaxed text-muted">{s.desc}</p>
                    </li>
                  ))}
                </ul>
              </div>
            </section>
          ))}
        </div>

        <div className="panel px-5 py-4 text-xs leading-relaxed text-muted">
          <span className="font-medium text-fg">Permissions.</span> Guard checks the invoking member&apos;s Discord permissions and its own role position before it acts. If Guard cannot perform an action because of hierarchy or missing permissions, the command explains why and records the attempted action; it never silently claims success.
        </div>
      </div>
    </>
  );
}
