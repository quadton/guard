"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  BarChart3,
  Bell,
  BookOpen,
  BadgeCheck,
  Check,
  ChevronDown,
  ExternalLink,
  Gauge,
  GitBranch,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Radio,
  Scale,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
  Sun,
  X,
} from "lucide-react";
import { GuardLogo, GuardMark } from "@/components/brand";
import { useGuild, useSession, useTheme } from "@/components/providers";
import { Badge, Button, EmptyState, LoadError, Spinner, StatusDot } from "@/components/ui";
import { get, post, errorMessage } from "@/lib/api";
import { cn, fmtRelative, guildIcon, initials } from "@/lib/format";
import type { NotificationRow, Page } from "@/lib/types";

const NAV = [
  { href: "/dashboard", label: "Overview", icon: LayoutDashboard, exact: true },
  { href: "/dashboard/security", label: "Security Center", icon: ShieldCheck },
  { href: "/dashboard/protection", label: "Protection", icon: SlidersHorizontal },
  { href: "/dashboard/incidents", label: "Incidents", icon: Siren },
  { href: "/dashboard/moderation", label: "Moderation", icon: Scale },
  { href: "/dashboard/automation", label: "Automation", icon: GitBranch },
  { href: "/dashboard/verification", label: "Verification", icon: BadgeCheck },
  { href: "/dashboard/logs", label: "Logs & Audit", icon: ScrollText },
  { href: "/dashboard/analytics", label: "Analytics", icon: BarChart3 },
  { href: "/dashboard/settings", label: "Settings", icon: Settings },
];

function useClickOutside(onOutside: () => void) {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onOutside();
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [onOutside]);
  return ref;
}

function GuildSwitcher() {
  const { guilds, guildId, setGuildId, detail } = useGuild();
  const [open, setOpen] = useState(false);
  const ref = useClickOutside(() => setOpen(false));
  const active = guilds.find((g) => g.guild_id === guildId);

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex h-9 max-w-[15rem] items-center gap-2 rounded-lg border border-line bg-surface px-2.5 text-sm transition-colors hover:bg-surface-2"
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <GuildAvatar name={active?.name ?? "No server"} icon={active?.icon ?? null} guildId={active?.guild_id ?? ""} size="sm" />
        <span className="truncate font-medium">{active?.name ?? "Select server"}</span>
        <ChevronDown className="ml-0.5 h-3.5 w-3.5 shrink-0 text-faint" />
      </button>
      {open && (
        <div className="absolute left-0 top-11 z-50 w-80 overflow-hidden rounded-xl border border-line bg-surface shadow-pop animate-fade-in" role="listbox">
          <div className="border-b border-line px-3.5 py-2.5">
            <p className="eyebrow text-[0.5625rem] text-faint">Your servers</p>
          </div>
          <div className="scroll-slim max-h-80 overflow-y-auto p-1.5">
            {guilds.length === 0 && <p className="px-2.5 py-3 text-xs text-muted">No manageable servers found.</p>}
            {guilds.map((g) => (
              <button
                key={g.guild_id}
                type="button"
                role="option"
                aria-selected={g.guild_id === guildId}
                onClick={() => {
                  setGuildId(g.guild_id);
                  setOpen(false);
                }}
                className={cn("flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm transition-colors hover:bg-surface-2", g.guild_id === guildId && "bg-surface-2")}
              >
                <GuildAvatar name={g.name} icon={g.icon} guildId={g.guild_id} size="sm" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{g.name}</span>
                  <span className="block text-[0.6875rem] text-faint">{g.owner ? "Owner" : "Administrator"} · {g.bot_present ? "Guard active" : "Guard not added"}</span>
                </span>
                {g.guild_id === guildId && <Check className="h-4 w-4 shrink-0 text-accent" />}
              </button>
            ))}
          </div>
          {detail && (
            <div className="flex items-center justify-between border-t border-line bg-surface-2/40 px-3.5 py-2.5 text-[0.6875rem] text-muted">
              <span>Plan</span>
              <Badge tone="accent">{detail.plan.label}</Badge>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function GuildAvatar({ name, icon, guildId, size = "md" }: { name: string; icon: string | null; guildId: string; size?: "sm" | "md" }) {
  const url = guildId ? guildIcon(guildId, icon) : null;
  const cls = size === "sm" ? "h-6 w-6 rounded-md text-[0.5625rem]" : "h-8 w-8 rounded-lg text-xs";
  if (url) {
    // Discord CDN icons are static remote images; a plain img avoids Next image domain config.
    // eslint-disable-next-line @next/next/no-img-element
    return <img src={url} alt="" className={cn(cls, "shrink-0 object-cover")} />;
  }
  return <span className={cn(cls, "flex shrink-0 items-center justify-center bg-surface-3 font-semibold text-muted")}>{initials(name)}</span>;
}

function NotificationsMenu() {
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<NotificationRow[]>([]);
  const [unread, setUnread] = useState(0);
  const [loading, setLoading] = useState(false);
  const ref = useClickOutside(() => setOpen(false));

  const load = async () => {
    setLoading(true);
    try {
      const d = await get<{ items: NotificationRow[]; unread: number }>("/notifications");
      setItems(d.items);
      setUnread(d.unread);
    } catch {
      /* ignore */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, []);

  const markAll = async () => {
    try {
      await post("/notifications/read-all");
      setItems((list) => list.map((n) => ({ ...n, read_at: n.read_at ?? new Date().toISOString() })));
      setUnread(0);
    } catch {
      /* ignore */
    }
  };

  const markOne = async (n: NotificationRow) => {
    if (n.read_at) return;
    try {
      await post(`/notifications/${n.id}/read`);
      setItems((list) => list.map((x) => (x.id === n.id ? { ...x, read_at: new Date().toISOString() } : x)));
      setUnread((u) => Math.max(0, u - 1));
    } catch {
      /* ignore */
    }
  };

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => {
          setOpen((v) => !v);
          if (!open) load();
        }}
        className="relative flex h-9 w-9 items-center justify-center rounded-lg border border-line bg-surface text-muted transition-colors hover:text-fg"
        aria-label="Notifications"
      >
        <Bell className="h-4 w-4" />
        {unread > 0 && <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-accent px-1 text-[0.5625rem] font-bold text-accent-fg">{unread > 9 ? "9+" : unread}</span>}
      </button>
      {open && (
        <div className="absolute right-0 top-11 z-50 w-[22rem] overflow-hidden rounded-xl border border-line bg-surface shadow-pop animate-fade-in">
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <p className="text-sm font-semibold">Notifications</p>
            <button onClick={markAll} disabled={unread === 0} className="text-xs text-muted hover:text-fg disabled:opacity-40">
              Mark all read
            </button>
          </div>
          <div className="scroll-slim max-h-96 overflow-y-auto">
            {loading && items.length === 0 && <div className="flex items-center gap-2 px-4 py-5 text-xs text-muted"><Spinner /> Loading…</div>}
            {!loading && items.length === 0 && <p className="px-4 py-6 text-center text-xs text-muted">No notifications yet. Incident and raid alerts for your account will appear here.</p>}
            {items.map((n) => (
              <button
                key={n.id}
                onClick={() => markOne(n)}
                className={cn("flex w-full gap-2.5 border-b border-line/60 px-4 py-3 text-left transition-colors last:border-0 hover:bg-surface-2", !n.read_at && "bg-accent/[0.04]")}
              >
                <span className={cn("mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full", n.read_at ? "bg-line" : "bg-accent")} />
                <span className="min-w-0 flex-1">
                  <span className="block text-xs font-medium">{n.title}</span>
                  <span className="mt-0.5 block text-[0.6875rem] leading-relaxed text-muted">{n.body}</span>
                  <span className="mt-1 block text-[0.625rem] text-faint">{fmtRelative(n.created_at)}</span>
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function UserMenu() {
  const { me, logout } = useSession();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const ref = useClickOutside(() => setOpen(false));
  if (!me) return null;
  const name = me.user.global_name || me.user.username;
  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex h-9 items-center gap-2 rounded-lg border border-line bg-surface px-2 text-sm transition-colors hover:bg-surface-2"
        aria-label="Account menu"
      >
        <span className="flex h-6 w-6 items-center justify-center rounded-full bg-accent/15 text-[0.625rem] font-semibold text-accent">{initials(name)}</span>
        <span className="hidden max-w-[8rem] truncate font-medium sm:block">{name}</span>
        <ChevronDown className="h-3.5 w-3.5 text-faint" />
      </button>
      {open && (
        <div className="absolute right-0 top-11 z-50 w-60 overflow-hidden rounded-xl border border-line bg-surface shadow-pop animate-fade-in">
          <div className="border-b border-line px-3.5 py-3">
            <p className="truncate text-sm font-medium">{name}</p>
            <p className="truncate text-xs text-muted">@{me.user.username}</p>
          </div>
          <div className="p-1.5">
            <Link href="/dashboard/settings" onClick={() => setOpen(false)} className="flex items-center gap-2 rounded-lg px-2.5 py-2 text-sm text-muted hover:bg-surface-2 hover:text-fg">
              <Settings className="h-4 w-4" /> Server settings
            </Link>
            <Link href="/" onClick={() => setOpen(false)} className="flex items-center gap-2 rounded-lg px-2.5 py-2 text-sm text-muted hover:bg-surface-2 hover:text-fg">
              <ExternalLink className="h-4 w-4" /> Public website
            </Link>
            <button
              onClick={async () => {
                setOpen(false);
                await logout();
                router.replace("/login");
              }}
              className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-sm text-muted hover:bg-surface-2 hover:text-fg"
            >
              <LogOut className="h-4 w-4" /> Log out
            </button>
          </div>
          <p className="border-t border-line px-3.5 py-2 text-[0.625rem] leading-relaxed text-faint">Session expires {fmtRelative(me.expires_at)}. CSRF protection active.</p>
        </div>
      )}
    </div>
  );
}

export function DashboardShell({ children }: { children: React.ReactNode }) {
  const { me, loading } = useSession();
  const { guilds, guildId, detail, detailError, refreshDetail, live } = useGuild();
  const { theme, toggleTheme } = useTheme();
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  if (loading) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4">
        <GuardMark className="h-10 w-10 text-fg" />
        <div className="flex items-center gap-2 text-sm text-muted">
          <Spinner /> Loading your Guard session…
        </div>
      </div>
    );
  }

  if (!me) {
    return (
      <div className="relative flex min-h-screen items-center justify-center overflow-hidden px-5">
        <div className="dot-grid dot-fade pointer-events-none absolute inset-0 opacity-50" aria-hidden />
        <div className="panel relative w-full max-w-md p-7 text-center shadow-pop">
          <GuardMark className="mx-auto h-10 w-10 text-fg" />
          <h1 className="mt-4 text-xl font-semibold tracking-[-0.02em]">Sign in to open the dashboard</h1>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            The Guard dashboard shows security data for servers you manage. Sign in with Discord to continue.
          </p>
          <div className="mt-6 flex flex-col gap-2">
            <Link href="/login">
              <Button variant="primary" className="w-full" size="lg">
                Go to sign in
              </Button>
            </Link>
            <Link href="/">
              <Button variant="ghost" className="w-full">
                Back to website
              </Button>
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const sidebar = (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center justify-between border-b border-line px-4">
        <GuardLogo href="/dashboard" size="sm" />
        <button className="rounded-md p-1.5 text-muted hover:bg-surface-2 lg:hidden" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
          <X className="h-4 w-4" />
        </button>
      </div>
      <nav className="scroll-slim flex-1 space-y-0.5 overflow-y-auto px-3 py-4" aria-label="Dashboard navigation">
        <p className="eyebrow px-2.5 pb-2 text-[0.5625rem] text-faint">Console</p>
        {NAV.map((item) => {
          const active = item.exact ? pathname === item.href : pathname === item.href || pathname?.startsWith(item.href + "/");
          return (
            <Link
              key={item.href}
              href={item.href}
              className={cn(
                "flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors",
                active ? "bg-surface-2 font-medium text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
              )}
            >
              <item.icon className={cn("h-4 w-4 shrink-0", active ? "text-accent" : "text-faint")} />
              {item.label}
            </Link>
          );
        })}
        <p className="eyebrow px-2.5 pb-2 pt-5 text-[0.5625rem] text-faint">Resources</p>
        <Link href="/docs" className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-muted transition-colors hover:bg-surface-2/60 hover:text-fg">
          <BookOpen className="h-4 w-4 shrink-0 text-faint" /> Documentation
        </Link>
        <Link href="/commands" className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-muted transition-colors hover:bg-surface-2/60 hover:text-fg">
          <Gauge className="h-4 w-4 shrink-0 text-faint" /> Command reference
        </Link>
        <Link href="/status" className="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-muted transition-colors hover:bg-surface-2/60 hover:text-fg">
          <Radio className="h-4 w-4 shrink-0 text-faint" /> Service status
        </Link>
      </nav>
      <div className="border-t border-line p-3">
        <div className="rounded-xl border border-line bg-surface-2/40 p-3">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 text-xs font-medium">
              <StatusDot tone={live.connected ? "ok" : "warn"} pulse={live.connected} /> {live.connected ? "Live updates" : "Reconnecting"}
            </span>
            <span className="mono text-[0.625rem] text-faint">v1.0</span>
          </div>
          <p className="mt-1.5 text-[0.6875rem] leading-relaxed text-muted">
            {live.connected ? "Incidents, cases and automation events stream in over WebSocket." : "Real-time stream is offline. Data still refreshes when you reload a page."}
          </p>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-bg">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-line bg-surface/40 lg:block">{sidebar}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setMobileOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-line bg-surface shadow-pop">{sidebar}</aside>
        </div>
      )}

      <div className="lg:pl-60">
        <header className="sticky top-0 z-20 border-b border-line bg-bg/85 backdrop-blur-md">
          <div className="flex h-16 items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
            <div className="flex min-w-0 items-center gap-2">
              <button className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line bg-surface text-muted lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
                <Menu className="h-4 w-4" />
              </button>
              <GuildSwitcher />
              {detail?.guild && (
                <span className="hidden items-center gap-1.5 text-xs text-faint xl:flex">
                  <span className="h-1 w-1 rounded-full bg-faint" /> {guildId}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <span className={cn("mr-1 hidden items-center gap-1.5 text-[0.6875rem] sm:flex", live.connected ? "text-ok" : "text-warn")}>
                <StatusDot tone={live.connected ? "ok" : "warn"} pulse={live.connected} /> {live.connected ? "Live" : "Offline"}
              </span>
              <NotificationsMenu />
              <button
                type="button"
                onClick={toggleTheme}
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-line bg-surface text-muted transition-colors hover:text-fg"
                aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              >
                {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>
              <UserMenu />
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          {detailError && (
            <LoadError className="mb-5" message={detailError} onRetry={refreshDetail} />
          )}
          {guilds.length === 0 ? (
            <div className="panel mx-auto mt-10 max-w-lg">
              <EmptyState
                icon={<ShieldAlert className="h-5 w-5" />}
                title="No manageable servers yet"
                description="Guard only shows servers where you are the owner or hold Administrator / Manage Server. Invite Guard to a server you manage — once it joins, refresh this page. If you just invited the bot, reconnect your Discord session so Guard can re-read your permissions."
                action={
                  <div className="flex flex-wrap justify-center gap-2">
                    <Button variant="primary" onClick={() => window.location.reload()}>
                      Refresh
                    </Button>
                    <Link href="/docs#bot">
                      <Button variant="outline">Bot setup guide</Button>
                    </Link>
                  </div>
                }
              />
            </div>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}

/** Small helper hook: returns an async action wrapper with loading + toast on error. */
export function useAction() {
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } finally {
      setBusy(null);
    }
  };
  return { busy, run };
}

export function errorText(e: unknown): string {
  return errorMessage(e);
}

export type { Page };
