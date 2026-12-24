"use client";

import Link from "next/link";
import { Activity, ArrowUpRight, BadgeCheck, Siren, ShieldAlert, ShieldCheck, UserPlus, Users, Gavel, Radar } from "lucide-react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useGuild } from "@/components/providers";
import { Badge, Button, Card, CardHeader, EmptyState, LoadError, PageHeader, Skeleton, StatusDot } from "@/components/ui";
import { ChartTooltip, DaysToggle, DetectionCard, EventLine, IncidentRowItem, StatCard } from "@/components/dashboard/ui";
import { useApi } from "@/lib/hooks";
import { cn, fmtDate, fmtRelative, pct } from "@/lib/format";
import type { Analytics, OverviewStats } from "@/lib/types";
import { useState } from "react";

export default function OverviewPage() {
  const { guildId, detail, live } = useGuild();
  const [days, setDays] = useState(7);
  const overview = useApi<{ overview: OverviewStats }>(guildId ? `/guilds/${guildId}/overview?days=${days}` : null, [guildId, live.version, days]);
  const analytics = useApi<{ analytics: Analytics }>(guildId ? `/guilds/${guildId}/analytics?days=14` : null, [guildId, live.version]);

  if (!guildId) return null;
  const o = overview.data?.overview;
  const status = o?.security_status ?? "healthy";
  const statusTone = status === "critical" ? "danger" : status === "elevated" ? "warn" : "ok";
  const statusCopy: Record<string, string> = {
    healthy: "No critical open incidents. Guard is monitoring with your configured policies.",
    elevated: "Open incidents need review. Check the incident queue below.",
    critical: "A critical incident is open. Review and contain it now.",
  };

  return (
    <>
      <PageHeader
        eyebrow={detail?.guild?.name ?? "Server"}
        title="Overview"
        description="Live security posture, recent threats and activity for this server, computed from stored Guard records."
        actions={
          <>
            <DaysToggle value={days} onChange={setDays} options={[7, 14, 30]} />
            <Link href="/dashboard/protection">
              <Button variant="secondary" size="sm">
                Protection settings
              </Button>
            </Link>
          </>
        }
      />

      {overview.error && !overview.data && <LoadError className="mb-5" message={overview.error} onRetry={overview.reload} />}

      {/* Security status */}
      <Card className="mb-5 overflow-hidden">
        <div className="flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-4">
            <div
              className={cn(
                "flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border",
                statusTone === "danger" && "border-danger/30 bg-danger/10 text-danger",
                statusTone === "warn" && "border-warn/30 bg-warn/10 text-warn",
                statusTone === "ok" && "border-ok/30 bg-ok/10 text-ok",
              )}
            >
              {statusTone === "ok" ? <ShieldCheck className="h-5 w-5" /> : <ShieldAlert className="h-5 w-5" />}
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-base font-semibold capitalize">{status} security status</p>
                <Badge tone={o?.plan === "pro" ? "accent" : o?.plan === "enterprise" ? "accent" : "neutral"}>{detail?.plan.label ?? o?.plan ?? "Free"} plan</Badge>
                {detail?.guild && (
                  <span className="text-[0.6875rem] text-faint">
                    <StatusDot tone={detail.guild.member_count > 0 ? "ok" : "muted"} className="mr-1" /> Guard {detail.guild.bot_joined_at ? `joined ${fmtRelative(detail.guild.bot_joined_at)}` : ""}
                  </span>
                )}
              </div>
              <p className="mt-1 max-w-xl text-xs leading-relaxed text-muted">{o ? statusCopy[status] ?? statusCopy.healthy : "Loading…"}</p>
            </div>
          </div>
          <div className="min-w-[190px] rounded-xl border border-line bg-surface-2/50 px-4 py-3">
            <div className="flex items-center justify-between text-[0.6875rem] text-muted">
              <span className="eyebrow text-[0.5625rem] text-faint">Posture score</span>
              <span className="mono font-medium text-fg">{o ? `${o.security_score}/100` : "—"}</span>
            </div>
            <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-surface-3">
              <div className={cn("h-full rounded-full transition-all", statusTone === "danger" ? "bg-danger" : statusTone === "warn" ? "bg-warn" : "bg-ok")} style={{ width: `${o?.security_score ?? 0}%` }} />
            </div>
            <p className="mt-2 text-[0.625rem] leading-relaxed text-faint">Derived from stored incidents and detections. Not a guarantee.</p>
          </div>
        </div>
      </Card>

      {/* Stats */}
      <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Members" value={o ? o.member_count.toLocaleString() : "—"} hint={o ? `${o.recent_joins} joins in 7 days` : undefined} icon={<Users className="h-4 w-4" />} loading={overview.loading && !o} />
        <StatCard
          label={`Threats · ${days}d`}
          value={o ? o.threats_detected : "—"}
          hint={o ? `${o.threats_blocked} blocked · ${o.detections_24h} in 24h` : undefined}
          icon={<Radar className="h-4 w-4" />}
          tone={o && o.threats_detected > 0 ? "warn" : "default"}
          loading={overview.loading && !o}
        />
        <StatCard
          label="Active incidents"
          value={o ? o.active_incidents : "—"}
          hint={o ? `${o.critical_incidents} critical open` : undefined}
          icon={<Siren className="h-4 w-4" />}
          tone={o && o.active_incidents > 0 ? (o.critical_incidents > 0 ? "danger" : "warn") : "ok"}
          loading={overview.loading && !o}
        />
        <StatCard label="Raid attempts" value={o ? o.raid_attempts : "—"} hint={`Anti-raid incidents · ${days}d`} icon={<ShieldAlert className="h-4 w-4" />} loading={overview.loading && !o} />
        <StatCard label="Moderation" value={o ? o.moderation_actions : "—"} hint={`Cases created · ${days}d`} icon={<Gavel className="h-4 w-4" />} loading={overview.loading && !o} />
        <StatCard
          label="Verification"
          value={o ? pct(o.verification.conversion_rate) : "—"}
          hint={o ? `${o.verification.verified} verified · ${o.verification.pending} pending` : undefined}
          icon={<BadgeCheck className="h-4 w-4" />}
          loading={overview.loading && !o}
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.35fr_1fr]">
        {/* Trend chart */}
        <Card className="overflow-hidden">
          <CardHeader
            title="Security trend"
            description="Daily detections and blocked threats over the last 14 days."
            actions={
              <Badge tone="neutral" className="mono">
                {analytics.data ? `${analytics.data.analytics.daily.length} days` : "14d"}
              </Badge>
            }
          />
          <div className="p-4">
            {analytics.error && !analytics.data ? (
              <EmptyState title="Trend data unavailable" description={analytics.error} action={<Button size="sm" variant="outline" onClick={analytics.reload}>Retry</Button>} />
            ) : !analytics.data ? (
              <Skeleton className="h-[240px] w-full" />
            ) : analytics.data.analytics.daily.every((d) => d.detections === 0 && d.events === 0) ? (
              <EmptyState icon={<Activity className="h-5 w-5" />} title="No activity recorded yet" description="Once Guard starts detecting issues, daily detections and blocked threats will appear here." />
            ) : (
              <ResponsiveContainer width="100%" height={240}>
                <AreaChart data={analytics.data.analytics.daily} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
                  <defs>
                    <linearGradient id="ovDet" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="hsl(var(--accent))" stopOpacity={0.32} />
                      <stop offset="95%" stopColor="hsl(var(--accent))" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--line))" vertical={false} />
                  <XAxis dataKey="date" tick={{ fontSize: 10, fill: "hsl(var(--faint))" }} tickFormatter={(d: string) => d.slice(5)} tickLine={false} axisLine={false} minTickGap={28} />
                  <YAxis tick={{ fontSize: 10, fill: "hsl(var(--faint))" }} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip content={<ChartTooltip />} cursor={{ stroke: "hsl(var(--line))" }} />
                  <Area type="monotone" dataKey="detections" name="Detections" stroke="hsl(var(--accent))" fill="url(#ovDet)" strokeWidth={2} />
                  <Area type="monotone" dataKey="blocked" name="Blocked" stroke="hsl(var(--info))" fill="transparent" strokeWidth={1.5} strokeDasharray="4 3" />
                  <Area type="monotone" dataKey="incidents" name="Incidents" stroke="hsl(var(--warn))" fill="transparent" strokeWidth={1.5} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-5 py-3 text-xs text-muted">
            <span className="flex flex-wrap items-center gap-3">
              <span className="flex items-center gap-1.5"><span className="h-1.5 w-4 rounded-full bg-accent" /> Detections</span>
              <span className="flex items-center gap-1.5"><span className="h-1.5 w-4 rounded-full bg-info" /> Blocked</span>
              <span className="flex items-center gap-1.5"><span className="h-1.5 w-4 rounded-full bg-warn" /> Incidents</span>
            </span>
            <Link href="/dashboard/analytics" className="inline-flex items-center gap-1 text-accent hover:underline">
              Full analytics <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </Card>

        {/* Open incidents */}
        <Card className="flex flex-col overflow-hidden">
          <CardHeader
            title="Active incidents"
            description="Open, investigating or contained incidents that need attention."
            actions={
              <Link href="/dashboard/incidents">
                <Button size="sm" variant="outline">
                  All incidents
                </Button>
              </Link>
            }
          />
          <div className="scroll-slim flex-1 space-y-2.5 overflow-y-auto p-4">
            {overview.loading && !o && (
              <>
                <Skeleton className="h-20 w-full" />
                <Skeleton className="h-20 w-full" />
              </>
            )}
            {o && o.open_incidents.length === 0 && (
              <EmptyState icon={<ShieldCheck className="h-5 w-5" />} title="No active incidents" description="Nothing currently needs review. Resolved incidents stay available in the Incident Center." />
            )}
            {o?.open_incidents.map((i) => (
              <IncidentRowItem key={i.id} incident={i} />
            ))}
          </div>
        </Card>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[1fr_1fr]">
        {/* Recent events */}
        <Card className="overflow-hidden">
          <CardHeader
            title="Recent security events"
            description="The structured event log is the source of truth; Discord channels only present a copy."
            actions={
              <Link href="/dashboard/logs">
                <Button size="sm" variant="outline">
                  Open logs
                </Button>
              </Link>
            }
          />
          {overview.loading && !o ? (
            <div className="space-y-3 p-5">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : o && o.recent_events.length === 0 ? (
            <EmptyState title="No events recorded yet" description="Guard writes an event for every join, detection, moderation action and configuration change." />
          ) : (
            <ul className="divide-y divide-line/60 px-5 py-1">
              {o?.recent_events.map((e) => (
                <EventLine key={e.id} e={e} />
              ))}
            </ul>
          )}
        </Card>

        {/* Recent detections */}
        <Card className="overflow-hidden">
          <CardHeader
            title="Recent detections"
            description="Each detection carries its reason, confidence, evidence and execution status."
            actions={
              <Link href="/dashboard/security">
                <Button size="sm" variant="outline">
                  Security Center
                </Button>
              </Link>
            }
          />
          <div className="space-y-2.5 p-4">
            {overview.loading && !o && (
              <>
                <Skeleton className="h-28 w-full" />
                <Skeleton className="h-28 w-full" />
              </>
            )}
            {o && o.recent_detections.length === 0 && <EmptyState icon={<Radar className="h-5 w-5" />} title="No detections yet" description="When Guard flags spam, phishing, raids or other threats, the detection appears here." />}
            {o?.recent_detections.slice(0, 4).map((d) => (
              <DetectionCard key={d.id} d={d} />
            ))}
          </div>
        </Card>
      </div>

      <div className="mt-5 grid gap-3 sm:grid-cols-3">
        {[
          { href: "/dashboard/protection", icon: ShieldCheck, title: "Tune protection", text: "Anti-raid, anti-nuke, AutoMod, phishing and more." },
          { href: "/dashboard/moderation", icon: Gavel, title: "Moderation Center", text: "Cases, appeals, member lookup and active punishments." },
          { href: "/dashboard/automation", icon: UserPlus, title: "Automation", text: "Build a workflow, dry-run it and review executions." },
        ].map((q) => (
          <Link key={q.href} href={q.href} className="panel flex items-center gap-3 p-4 transition-colors hover:border-accent/30 hover:bg-surface-2/50">
            <q.icon className="h-4 w-4 text-accent" />
            <div className="min-w-0">
              <p className="text-sm font-medium">{q.title}</p>
              <p className="mt-0.5 text-xs text-muted">{q.text}</p>
            </div>
            <ArrowUpRight className="ml-auto h-4 w-4 shrink-0 text-faint" />
          </Link>
        ))}
      </div>
      <p className="mt-4 text-[0.625rem] text-faint">Last refreshed {fmtDate(new Date().toISOString())}. All values come from stored Guard records for this server.</p>
    </>
  );
}
