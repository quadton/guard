import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight, BookOpen, Bug, LifeBuoy, ShieldAlert } from "lucide-react";
import { PageHero } from "@/components/marketing";
import { Button } from "@/components/ui";

export const metadata: Metadata = { title: "Support" };

const REPO = "https://github.com/quadton/guard";
const supportUrl = process.env.NEXT_PUBLIC_SUPPORT_URL;

export default function SupportPage() {
  return (
    <>
      <PageHero
        eyebrow="Support"
        title="Get help with Guard."
        lead="Quadton supports Guard through the repository's issue tracker, security advisories and the documentation. We do not publish a support phone line or a fake ticket portal."
      />
      <div className="mx-auto grid max-w-5xl gap-5 px-5 py-14 sm:px-8 md:grid-cols-2">
        <section className="panel p-6">
          <BookOpen className="h-5 w-5 text-accent" />
          <h2 className="mt-4 text-base font-semibold">Read the documentation first</h2>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            The quickstart, bot setup, OAuth2 configuration, environment reference, API overview and troubleshooting steps answer most setup questions.
          </p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Link href="/docs">
              <Button size="sm" variant="secondary">
                Documentation
              </Button>
            </Link>
            <Link href="/faq">
              <Button size="sm" variant="outline">
                FAQ
              </Button>
            </Link>
          </div>
        </section>

        <section className="panel p-6">
          <Bug className="h-5 w-5 text-accent" />
          <h2 className="mt-4 text-base font-semibold">Report a bug or request a feature</h2>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            Open an issue on the Guard repository. Include your Guard version (shown on the status page and in <code className="mono rounded bg-surface-3 px-1.5 py-0.5">/help</code>), what you expected, what happened, and any error message. Never paste tokens, secrets or personal data.
          </p>
          <a href={`${REPO}/issues/new`} target="_blank" rel="noreferrer" className="mt-4 inline-block">
            <Button size="sm">
              Open an issue <ArrowUpRight className="h-3.5 w-3.5" />
            </Button>
          </a>
        </section>

        <section className="panel p-6">
          <ShieldAlert className="h-5 w-5 text-accent" />
          <h2 className="mt-4 text-base font-semibold">Report a security vulnerability</h2>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            Please report vulnerabilities privately through GitHub security advisories on the Guard repository. Include reproduction steps and the potential impact. Do not test against servers you do not own, and do not open a public issue for an exploitable flaw.
          </p>
          <a href={`${REPO}/security/advisories/new`} target="_blank" rel="noreferrer" className="mt-4 inline-block">
            <Button size="sm" variant="outline">
              Security advisory <ArrowUpRight className="h-3.5 w-3.5" />
            </Button>
          </a>
        </section>

        <section className="panel p-6">
          <LifeBuoy className="h-5 w-5 text-accent" />
          <h2 className="mt-4 text-base font-semibold">Service status</h2>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            Before reporting an outage, check the status page. It reports the live state of the API, database, real-time layer, bot heartbeat and threat-intelligence configuration for this deployment.
          </p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Link href="/status">
              <Button size="sm" variant="secondary">
                Open status page
              </Button>
            </Link>
            {supportUrl && (
              <a href={supportUrl} target="_blank" rel="noreferrer">
                <Button size="sm" variant="outline">
                  Contact Quadton support <ArrowUpRight className="h-3.5 w-3.5" />
                </Button>
              </a>
            )}
          </div>
        </section>

        <p className="text-xs leading-relaxed text-faint md:col-span-2">
          Support is provided on a best-effort basis through the channels above. Enterprise plan discussions are handled directly by Quadton. Guard never asks for your Discord password, bot token or session cookie — anyone who does is not acting for Quadton.
        </p>
      </div>
    </>
  );
}
