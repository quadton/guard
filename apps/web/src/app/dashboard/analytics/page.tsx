"use client";

import { useState } from "react";
import { Activity, BarChart3, BadgeCheck, Bot, Gavel, Info, Siren, Target } from "lucide-react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useGuild } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, LoadError, PageHeader, Skeleton } from "@/components/ui";
import { CHART_COLORS, ChartTooltip, DaysToggle, StatCard } from "@/components/dashboard/ui";
import { useApi } from "@/lib/hooks";
import { CATEGORY_LABELS, fmtDuration, pct, titleCase } from "@/lib/format";
import type { Analytics } from "@/lib/types";

const SEVERITY_COLORS: Record<string, string> = {
  info: "hsl(var(--faint))",
  low: "hsl(var(--info))",
  medium: "hsl(var(--warn))",
  high: "hsl(var(--danger))",
  critical: "hsl(0 80% 45%)",
};

export default function AnalyticsPage() {
  const { guildId, live } = useGuild();
  const [days, setDays] = useState(14);
  const { data, error, loading, reload } = useApi<{ analytics: Analytics; plan: { id: string; limits: Record<string, unknown> } }>(
    guildId ? `/guilds/${guildId}/analytics?days=${days}` : null,
    [guildId, live.version, days],
  );

  if (!guildId) return null;
  const a = data?.analytics;
  const totalDetections = a ? a.by_category.reduce((s, c) => s + c.count, 0) : 0;
  const blockedDetections = a ? a.by_category.reduce((s, c) => s + c.blocked, 0) : 0;

  return (
    <>
      <PageHeader
        eyebrow="Analytics"
        title="Analytics"
        description="Trends for detections, incidents, joins, moderation, verification and automation — computed from stored records only."
        actions={<DaysToggle value={days} onChange={setDays} options={[7, 14, 30, 90]} />}
      />

      {error && !data && (
        <div className="space-y-3">
          <LoadError message={error} onRetry={reload} />
          {days > 14 && (
            <Alert tone="info" title="Analytics beyond 14 days is a Pro feature">
              Your current plan limits the analytics window to 14 days.{" "}
              <button className="underline underline-offset-2" onClick={() => setDays(14)}>
                Show the last 14 days
              </button>{" "}
              or see Settings → Plan.
            </Alert>
          )}
        </div>
      )}

      {!a && !error && (
        <div className="grid gap-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-24 w-full rounded-xl" />
            ))}
          </div>
          <Skeleton className="h-72 w-full rounded-2xl" />
        </div>
      )}

      {a && (
        <>
          <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
            <StatCard label={`Detections · ${days}d`} value={totalDetections} hint={`${blockedDetections} blocked by automatic response`} icon={<Activity className="h-4 w-4" />} loading={loading && !data} />
            <StatCard label="Incidents" value={a.incidents_total} hint={`${a.incidents_false_positive} marked false positive`} icon={<Siren className="h-4 w-4" />} loading={loading && !data} />
            <StatCard label="Detection effectiveness" value={pct(a.detection_effectiveness)} hint="Share of detections marked blocked" icon={<Target className="h-4 w-4" />} tone="accent" loading={loading && !data} />
            <StatCard label="False-positive rate" value={pct(a.false_positive_rate)} hint="Incidents reviewed as false positives" icon={<Info className="h-4 w-4" />} tone={a.false_positive_rate > 0.25 ? "warn" : "default"} loading={loading && !data} />
            <StatCard label="Verification conversion" value={pct(a.verification.conversion_rate)} hint={`${a.verification.verified} verified · ${a.verification.failed} failed`} icon={<BadgeCheck className="h-4 w-4" />} loading={loading && !data} />
            <StatCard label="Automation runs" value={a.automation.executions} hint={`${a.automation.dry_runs} dry runs · ${a.automation.failed} failed`} icon={<Bot className="h-4 w-4" />} loading={loading && !data} />
          </div>

          {/* Activity trend */}
          <Card className="mb-5 overflow-hidden">
            <CardHeader title="Daily activity" description="Detections, blocked threats, moderation cases, joins and verifications per day." />
            <div className="p-4">
              {a.daily.every((d) => d.detections === 0 && d.events === 0 && d.joins === 0) ? (
                <EmptyState icon={<BarChart3 className="h-5 w-5" />} title="No activity in this window" description="Daily points will appear as Guard records events, detections, joins and cases." />
              ) : (
                <ResponsiveContainer width="100%" height={280}>
                  <AreaChart data={a.daily} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
                    <defs>
                      <linearGradient id="anDet" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="hsl(var(--accent))" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="hsl(var(--accent))" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--line))" vertical={false} />
                    <XAxis dataKey="date" tick={{ fontSize: 10, fill: "hsl(var(--faint))" }} tickFormatter={(d: string) => d.slice(5)} tickLine={false} axisLine={false} minTickGap={28} />
                    <YAxis tick={{ fontSize: 10, fill: "hsl(var(--faint))" }} tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip content={<ChartTooltip />} cursor={{ stroke: "hsl(var(--line))" }} />
                    <Area type="monotone" dataKey="detections" name="Detections" stroke="hsl(var(--accent))" fill="url(#anDet)" strokeWidth={2} />
                    <Area type="monotone" dataKey="blocked" name="Blocked" stroke="hsl(var(--info))" fill="transparent" strokeWidth={1.5} strokeDasharray="4 3" />
                    <Area type="monotone" dataKey="moderation" name="Moderation" stroke="hsl(var(--warn))" fill="transparent" strokeWidth={1.5} />
                    <Area type="monotone" dataKey="joins" name="Joins" stroke="hsl(var(--muted))" fill="transparent" strokeWidth={1.5} />
                    <Area type="monotone" dataKey="verifications" name="Verifications" stroke="hsl(var(--ok))" fill="transparent" strokeWidth={1.5} />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-line px-5 py-3 text-[0.6875rem] text-muted">
              {[
                ["Detections", "bg-accent"],
                ["Blocked", "bg-info"],
                ["Moderation", "bg-warn"],
                ["Joins", "bg-muted"],
                ["Verifications", "bg-ok"],
              ].map(([label, cls]) => (
                <span key={label} className="flex items-center gap-1.5">
                  <span className={`h-1.5 w-4 rounded-full ${cls}`} /> {label}
                </span>
              ))}
            </div>
          </Card>

          <div className="mb-5 grid gap-5 xl:grid-cols-2">
            {/* Categories */}
            <Card className="overflow-hidden">
              <CardHeader title="Threat categories" description="Detections by policy category, including how many were blocked." />
              <div className="p-4">
                {a.by_category.length === 0 ? (
                  <EmptyState title="No detections in this window" description="Threat categories appear once detections are recorded." />
                ) : (
                  <ResponsiveContainer width="100%" height={Math.max(200, a.by_category.length * 34 + 30)}>
                    <BarChart data={a.by_category.map((c) => ({ ...c, label: CATEGORY_LABELS[c.category] ?? titleCase(c.category) }))} layout="vertical" margin={{ top: 0, right: 16, left: 8, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--line))" horizontal={false} />
                      <XAxis type="number" tick={{ fontSize: 10, fill: "hsl(var(--faint))" }} tickLine={false} axisLine={false} allowDecimals={false} />
                      <YAxis type="category" dataKey="label" width={118} tick={{ fontSize: 11, fill: "hsl(var(--muted))" }} tickLine={false} axisLine={false} />
                      <Tooltip content={<ChartTooltip />} cursor={{ fill: "hsl(var(--surface-2))" }} />
                      <Bar dataKey="count" name="Detections" fill="hsl(var(--accent))" radius={[0, 4, 4, 0]} barSize={14} />
                      <Bar dataKey="blocked" name="Blocked" fill="hsl(var(--info))" radius={[0, 4, 4, 0]} barSize={14} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </Card>

            {/* Severities */}
            <Card className="overflow-hidden">
              <CardHeader title="Severity mix" description="How severe the recorded detections were." />
              <div className="p-4">
                {a.by_severity.length === 0 ? (
                  <EmptyState title="No detections in this window" description="Severity distribution appears once detections are recorded." />
                ) : (
                  <div className="grid items-center gap-4 sm:grid-cols-[220px_1fr]">
                    <ResponsiveContainer width="100%" height={220}>
                      <PieChart>
                        <Pie data={a.by_severity} dataKey="count" nameKey="severity" innerRadius={58} outerRadius={90} paddingAngle={2} stroke="none">
                          {a.by_severity.map((s) => (
                            <Cell key={s.severity} fill={SEVERITY_COLORS[s.severity] ?? CHART_COLORS[0]} />
                          ))}
                        </Pie>
                        <Tooltip content={<ChartTooltip />} />
                      </PieChart>
                    </ResponsiveContainer>
                    <ul className="space-y-2.5">
                      {a.by_severity.map((s) => (
                        <li key={s.severity} className="flex items-center gap-2.5 text-sm">
                          <span className="h-2.5 w-2.5 rounded-sm" style={{ background: SEVERITY_COLORS[s.severity] ?? CHART_COLORS[0] }} />
                          <span className="capitalize text-muted">{s.severity}</span>
                          <span className="mono ml-auto font-medium">{s.count}</span>
                          <span className="mono w-12 text-right text-xs text-faint">{totalDetections ? `${Math.round((s.count / totalDetections) * 100)}%` : "—"}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </Card>
          </div>

          <div className="mb-5 grid gap-5 xl:grid-cols-2">
            {/* Top kinds */}
            <Card className="overflow-hidden">
              <CardHeader title="Top detection signals" description="The specific signals that fired most often." />
              <div className="space-y-3 p-5">
                {a.top_kinds.length === 0 && <EmptyState title="No signals yet" description="Signals such as join_burst, message_flood or lookalike_domain appear here." />}
                {a.top_kinds.slice(0, 10).map((k) => {
                  const max = Math.max(...a.top_kinds.map((x) => x.count), 1);
                  return (
                    <div key={`${k.category}:${k.kind}`} className="flex items-center gap-3">
                      <span className="mono w-[11rem] shrink-0 truncate text-xs" title={k.kind}>{k.kind}</span>
                      <div className="h-2 flex-1 overflow-hidden rounded-full bg-surface-3">
                        <div className="h-full rounded-full bg-accent" style={{ width: `${(k.count / max) * 100}%` }} />
                      </div>
                      <span className="mono w-8 text-right text-xs">{k.count}</span>
                    </div>
                  );
                })}
              </div>
            </Card>

            {/* Moderation */}
            <Card className="overflow-hidden">
              <CardHeader title="Moderation activity" description="Moderation cases by action in this window." icon={<Gavel className="h-4 w-4" />} />
              <div className="p-4">
                {a.moderation_by_action.length === 0 ? (
                  <EmptyState icon={<Gavel className="h-5 w-5" />} title="No moderation cases" description="Cases created from Discord commands or the dashboard appear here." />
                ) : (
                  <ResponsiveContainer width="100%" height={Math.max(200, a.moderation_by_action.length * 34 + 30)}>
                    <BarChart data={a.moderation_by_action.map((m) => ({ ...m, label: titleCase(m.action) }))} layout="vertical" margin={{ top: 0, right: 16, left: 8, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--line))" horizontal={false} />
                      <XAxis type="number" tick={{ fontSize: 10, fill: "hsl(var(--faint))" }} tickLine={false} axisLine={false} allowDecimals={false} />
                      <YAxis type="category" dataKey="label" width={104} tick={{ fontSize: 11, fill: "hsl(var(--muted))" }} tickLine={false} axisLine={false} />
                      <Tooltip content={<ChartTooltip />} cursor={{ fill: "hsl(var(--surface-2))" }} />
                      <Bar dataKey="count" name="Cases" fill="hsl(var(--warn))" radius={[0, 4, 4, 0]} barSize={14} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </Card>
          </div>

          <div className="grid gap-5 lg:grid-cols-2">
            {/* Verification */}
            <Card className="overflow-hidden">
              <CardHeader title="Verification conversion" description="Members who started verification and completed it in this window." icon={<BadgeCheck className="h-4 w-4" />} />
              <div className="p-5">
                <div className="flex items-end justify-between gap-4">
                  <div>
                    <p className="mono text-4xl font-semibold tracking-[-0.03em]">{pct(a.verification.conversion_rate)}</p>
                    <p className="mt-1 text-xs text-muted">conversion rate</p>
                  </div>
                  <Badge tone="neutral" className="mono">{a.verification.total} started</Badge>
                </div>
                <div className="mt-4 h-2 overflow-hidden rounded-full bg-surface-3">
                  <div className="h-full rounded-full bg-accent" style={{ width: `${Math.min(100, a.verification.conversion_rate * 100)}%` }} />
                </div>
                <dl className="mt-5 grid grid-cols-3 gap-3 sm:grid-cols-5">
                  {[
                    ["Verified", a.verification.verified, "text-ok"],
                    ["Pending", a.verification.pending, "text-warn"],
                    ["Failed", a.verification.failed, "text-danger"],
                    ["Expired", a.verification.expired, "text-muted"],
                    ["Escalated", a.verification.escalated, "text-info"],
                  ].map(([label, val, cls]) => (
                    <div key={String(label)} className="rounded-lg border border-line bg-surface-2/40 px-2.5 py-2">
                      <dt className="eyebrow text-[0.5625rem] text-faint">{label}</dt>
                      <dd className={`mono mt-0.5 text-lg font-semibold ${cls}`}>{val}</dd>
                    </div>
                  ))}
                </dl>
                <p className="mt-3 text-xs text-muted">Average completion time: <span className="mono text-fg">{fmtDuration(a.verification.avg_completion_seconds)}</span></p>
              </div>
            </Card>

            {/* Automation */}
            <Card className="overflow-hidden">
              <CardHeader title="Automated response effectiveness" description="Automation executions and automated responses recorded in this window." icon={<Bot className="h-4 w-4" />} />
              <div className="space-y-4 p-5">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {[
                    ["Runs", a.automation.executions],
                    ["Succeeded", a.automation.succeeded],
                    ["Failed", a.automation.failed],
                    ["Dry runs", a.automation.dry_runs],
                  ].map(([label, val]) => (
                    <div key={String(label)} className="rounded-lg border border-line bg-surface-2/40 px-3 py-2.5">
                      <p className="eyebrow text-[0.5625rem] text-faint">{label}</p>
                      <p className="mono mt-1 text-xl font-semibold">{val}</p>
                    </div>
                  ))}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                  <span>Automated responses executed: <span className="mono text-fg">{a.automation.automated_responses}</span></span>
                  <span>Average run time: <span className="mono text-fg">{a.automation.avg_duration_ms != null ? `${Math.round(a.automation.avg_duration_ms)} ms` : "—"}</span></span>
                </div>
                <div className="rounded-xl border border-line bg-surface-2/30 p-3.5 text-[0.6875rem] leading-relaxed text-faint">
                  Detection effectiveness is the share of detections whose response fully blocked the threat ({pct(a.detection_effectiveness)}). The false-positive rate is the share of incidents administrators marked as false positives ({pct(a.false_positive_rate)}). Both are computed from stored records and are only as complete as your review.
                </div>
                <div className="flex items-center justify-between gap-3 rounded-xl border border-line bg-surface-2/30 px-3.5 py-2.5 text-xs">
                  <span className="text-muted">Want a written summary or configuration recommendations?</span>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      window.location.href = "/dashboard/security";
                    }}
                  >
                    Open AI assistant
                  </Button>
                </div>
              </div>
            </Card>
          </div>

          <p className="mt-4 text-center text-[0.625rem] text-faint">Window: last {a.days} days · analytics periods are local time of the database server (UTC).</p>
        </>
      )}
    </>
  );
}
