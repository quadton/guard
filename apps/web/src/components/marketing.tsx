"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ArrowRight, ExternalLink, Menu, X } from "lucide-react";
import { GuardLogo, GuardMark } from "@/components/brand";
import { Button } from "@/components/ui";
import { cn } from "@/lib/format";

const nav = [
  { href: "/features", label: "Features" },
  { href: "/security", label: "Security" },
  { href: "/docs", label: "Docs" },
  { href: "/commands", label: "Commands" },
  { href: "/changelog", label: "Changelog" },
  { href: "/status", label: "Status" },
];

export function SiteHeader() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  return (
    <header className="sticky top-0 z-40 border-b border-line/80 bg-bg/85 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-6 px-5 sm:px-8">
        <GuardLogo href="/" />
        <nav className="hidden items-center gap-1 lg:flex" aria-label="Main navigation">
          {nav.map((item) => {
            const active = pathname === item.href || pathname?.startsWith(item.href + "/");
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn("rounded-lg px-3 py-2 text-sm transition-colors", active ? "text-fg" : "text-muted hover:text-fg")}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
        <div className="hidden items-center gap-2 lg:flex">
          <Link href="/login" className="px-2 text-sm text-muted transition-colors hover:text-fg">
            Sign in
          </Link>
          <Link href="/dashboard">
            <Button variant="primary" size="sm">
              Open dashboard <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </Link>
        </div>
        <button
          className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-line text-fg lg:hidden"
          onClick={() => setOpen((v) => !v)}
          aria-label={open ? "Close menu" : "Open menu"}
          aria-expanded={open}
        >
          {open ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </div>
      {open && (
        <div className="border-t border-line bg-bg px-5 pb-5 pt-3 lg:hidden">
          <div className="flex flex-col">
            {nav.map((item) => (
              <Link key={item.href} href={item.href} onClick={() => setOpen(false)} className="rounded-lg px-2 py-2.5 text-sm text-muted hover:bg-surface-2 hover:text-fg">
                {item.label}
              </Link>
            ))}
            <Link href="/faq" onClick={() => setOpen(false)} className="rounded-lg px-2 py-2.5 text-sm text-muted hover:bg-surface-2 hover:text-fg">
              FAQ
            </Link>
            <Link href="/support" onClick={() => setOpen(false)} className="rounded-lg px-2 py-2.5 text-sm text-muted hover:bg-surface-2 hover:text-fg">
              Support
            </Link>
          </div>
          <div className="mt-3 flex gap-2 border-t border-line pt-4">
            <Link href="/login" className="flex-1" onClick={() => setOpen(false)}>
              <Button className="w-full">Sign in</Button>
            </Link>
            <Link href="/dashboard" className="flex-1" onClick={() => setOpen(false)}>
              <Button variant="primary" className="w-full">
                Open dashboard
              </Button>
            </Link>
          </div>
        </div>
      )}
    </header>
  );
}

export function SiteFooter() {
  return (
    <footer className="mt-24 border-t border-line bg-surface/40">
      <div className="mx-auto grid max-w-6xl gap-10 px-5 py-12 sm:px-8 md:grid-cols-[1.4fr_repeat(3,1fr)]">
        <div>
          <GuardLogo href="/" />
          <p className="mt-4 max-w-xs text-sm leading-relaxed text-muted">
            The Discord security platform by Quadton. Detect raids, nukes, spam, scams and impersonation — and respond automatically, with every decision on the record.
          </p>
          <p className="mono mt-4 text-[0.6875rem] text-faint">Rust engine · PostgreSQL · Redis · WebSockets</p>
        </div>
        <FooterCol
          title="Product"
          links={[
            { href: "/features", label: "Features" },
            { href: "/security", label: "Security model" },
            { href: "/commands", label: "Commands" },
            { href: "/changelog", label: "Changelog" },
            { href: "/status", label: "Status" },
          ]}
        />
        <FooterCol
          title="Resources"
          links={[
            { href: "/docs", label: "Documentation" },
            { href: "/docs#quickstart", label: "Quickstart" },
            { href: "/docs#api", label: "API reference" },
            { href: "/faq", label: "FAQ" },
            { href: "/support", label: "Support" },
          ]}
        />
        <FooterCol
          title="Company"
          links={[
            { href: "/privacy", label: "Privacy policy" },
            { href: "/terms", label: "Terms of service" },
            { href: "/login", label: "Dashboard login" },
            { href: "https://github.com/quadton/guard", label: "GitHub", external: true },
          ]}
        />
      </div>
      <div className="border-t border-line">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-5 py-5 text-xs text-faint sm:px-8">
          <p>© {new Date().getFullYear()} Quadton. Guard is a Quadton product.</p>
          <p className="flex items-center gap-2">
            <GuardMark className="h-3.5 w-3.5 text-faint" /> Guard v1.0
          </p>
        </div>
      </div>
    </footer>
  );
}

function FooterCol({ title, links }: { title: string; links: Array<{ href: string; label: string; external?: boolean }> }) {
  return (
    <div>
      <p className="eyebrow mb-3">{title}</p>
      <ul className="space-y-2">
        {links.map((l) => (
          <li key={l.href + l.label}>
            {l.external ? (
              <a href={l.href} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm text-muted transition-colors hover:text-fg">
                {l.label} <ExternalLink className="h-3 w-3" />
              </a>
            ) : (
              <Link href={l.href} className="text-sm text-muted transition-colors hover:text-fg">
                {l.label}
              </Link>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function CtaBand({
  title = "Put Guard between your community and the next attack.",
  text = "Sign in with Discord, pick a server, and Guard's protection modules are ready to configure. Essential security is available on the Free plan.",
}: {
  title?: string;
  text?: string;
}) {
  return (
    <section className="mx-auto max-w-6xl px-5 sm:px-8">
      <div className="relative overflow-hidden rounded-2xl border border-line bg-surface px-6 py-10 sm:px-10 sm:py-12">
        <div className="dot-grid dot-fade pointer-events-none absolute inset-0 opacity-60" aria-hidden />
        <div className="relative flex flex-col items-start justify-between gap-6 md:flex-row md:items-center">
          <div className="max-w-2xl">
            <p className="eyebrow mb-3">Get started</p>
            <h2 className="text-2xl font-semibold tracking-[-0.02em] sm:text-3xl">{title}</h2>
            <p className="mt-3 text-sm leading-relaxed text-muted">{text}</p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <Link href="/login">
              <Button variant="primary" size="lg">
                Sign in with Discord <ArrowRight className="h-4 w-4" />
              </Button>
            </Link>
            <Link href="/docs">
              <Button variant="outline" size="lg">
                Read the docs
              </Button>
            </Link>
          </div>
        </div>
      </div>
    </section>
  );
}

export function PageHero({ eyebrow, title, lead, children }: { eyebrow: string; title: string; lead?: string; children?: React.ReactNode }) {
  return (
    <section className="relative overflow-hidden border-b border-line">
      <div className="dot-grid dot-fade pointer-events-none absolute inset-0 opacity-50" aria-hidden />
      <div className="relative mx-auto max-w-6xl px-5 py-14 sm:px-8 sm:py-20">
        <p className="eyebrow mb-4">{eyebrow}</p>
        <h1 className="max-w-3xl text-3xl font-semibold tracking-[-0.03em] sm:text-5xl">{title}</h1>
        {lead && <p className="mt-5 max-w-2xl text-base leading-relaxed text-muted">{lead}</p>}
        {children && <div className="mt-7">{children}</div>}
      </div>
    </section>
  );
}

export function Prose({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("markdown max-w-3xl", className)}>{children}</div>;
}
