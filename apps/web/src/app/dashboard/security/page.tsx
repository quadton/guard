"use client";

import Link from "next/link";
import { Activity, ArrowUpRight, CheckCircle2, ChevronRight, Lightbulb, Link2, Radar, ShieldAlert, ShieldCheck, Siren } from "lucide-react";
import { useGuild } from "@/components/providers";
import { Badge, Button, Card, CardHeader, EmptyState, LoadError, PageHeader, Skeleton, StatusDot } from "@/components/ui";
import { AiAssistant, EventLine, IncidentRowItem } from "@/components/dashboard/ui";
import { useApi } from "@/lib/hooks";
import { cn, fmtRelative, titleCase } from "@/lib/format";
import type { IncidentRow, OverviewStats, Page, PolicyDetail, PolicySummary, ThreatOverview } from "@/lib/types";

export default function SecurityCenterPage() {
  const { guildId, detail, live } = useGuild();
  const overview = useApi<{ overview: OverviewStats }>(guildId ? `/guilds/${guildId}/overview?days=14` : null, [guildId, live.version]);
  const incidents = useApi<{ incidents: Page<IncidentRow> }>(guildId ? `/guilds/${guildId}/incidents?limit=5` : null, [guildId, live.version]);
  const threats = useApi<ThreatOverview>(guildId ? `/guilds/${guildId}/threats` : null, [guildId, live.version]);
  const policies = useApi<{ policies: PolicySummary[] }>(guildId ? `/guilds/${guildId}/policies` : null, [guildId, live.version]);

  if (!guildId) return null;
  const o = overview.data?.overview;
  const status = o?.security_status ?? "healthy";

  // Recommendations derived strictly from stored configuration and records.
  const recs: Array<{ text: string; href: string }> = [];
  const pol = policies.data?.policies ?? [];
  const disabled = pol.filter((p) => !p.enabled);
  if (o && o.critical_incidents > 0) recs.push({ text: `${o.critical_incidents} critical incident${o.critical_incidents === 1 ? " is" : "s are"} open. Review and contain before resolving.`, href: "/dashboard/incidents?status=open" });
  if (pol.length > 0 && !pol.find((p) => p.key === "verification")?.enabled) recs.push({ text: "Verification is disabled. Turn it on to gate new members with a button or CAPTCHA challenge.", href: "/dashboard/protection?module=verification" });
  if (detail && !detail.settings.log_channel_id) recs.push({ text: "No Discord log channel is set. Choose one so administrators see detections as they happen.", href: "/dashboard/settings#logging" });
  if (detail && detail.counts.trusted_admins === 0) recs.push({ text: "No trusted administrators are registered. Anti-nuke respects trusted admins so it never acts against your core team.", href: "/dashboard/settings#trusted" });
  if (threats.data && threats.data.providers.every((p) => !p.configured)) recs.push({ text: "No external threat-intelligence providers are configured. Guard is using local heuristics and blocklists only.", href: "/dashboard/settings#intel" });
  if (disabled.length > 0) recs.push({ text: `${disabled.length} protection module${disabled.length === 1 ? " is" : "s are"} disabled: ${disabled.map((p) => p.label).join(", ")}.`, href: "/dashboard/protection" });

  return (
    <>
      <PageHeader
        eyebrow="Security Center"
        title="Security Center"
        description="Overall posture, active threats, threat intelligence, detection settings and the event timeline — all from stored records."
        actions={
          <>
            <Link href="/dashboard/incidents">
              <Button variant="secondary" size="sm">
                <Siren className="h-3.5 w-3.5" /> Incident queue
              </Button>
            </Link>
            <Link href="/dashboard/protection">
              <Button variant="primary" size="sm">
                Protection settings
              </Button>
            </Link>
          </>
        }
      />

      {(overview.error || threats.error) && !overview.data && <LoadError className="mb-5" message={overview.error ?? threats.error ?? ""} onRetry={overview.reload} />}

      {/* Status + AI */}
      <div className="grid gap-5 xl:grid-cols-[1.1fr_1fr]">
        <div className="space-y-5">
          <Card className="overflow-hidden">
            <CardHeader
              title="Security status"
              description="Derived from open incidents and recent detections. A posture indicator, not a guarantee."
              actions={
                <Badge tone={status === "critical" ? "danger" : status === "elevated" ? "warn" : "ok"} className="capitalize">
                  {status}
                </Badge>
              }
            />
            <div className="space-y-5 p-5">
              {!o ? (
                <Skeleton className="h-16 w-full" />
              ) : (
                <div className="grid gap-4 sm:grid-cols-3">
                  <div className="rounded-xl border border-line bg-surface-2/40 p-4">
                    <p className="eyebrow text-[0.5625rem] text-faint">Posture score</p>
                    <p className="mono mt-1.5 text-3xl font-semibold tracking-tight">{o.security_score}<span className="text-base text-faint">/100</span></p>
                    <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-surface-3">
                      <div className={cn("h-full rounded-full", status === "critical" ? "bg-danger" : status === "elevated" ? "bg-warn" : "bg-ok")} style={{ width: `${o.security_score}%` }} />
                    </div>
                  </div>
                  <div className="rounded-xl border border-line bg-surface-2/40 p-4">
                    <p className="eyebrow text-[0.5625rem] text-faint">Detections · 14d</p>
                    <p className="mono mt-1.5 text-3xl font-semibold tracking-tight">{o.threats_detected}</p>
                    <p className="mt-1.5 text-xs text-muted">{o.threats_blocked} blocked · {o.detections_24h} in last 24h</p>
                  </div>
                  <div className="rounded-xl border border-line bg-surface-2/40 p-4">
                    <p className="eyebrow text-[0.5625rem] text-faint">Active incidents</p>
                    <p className="mono mt-1.5 text-3xl font-semibold tracking-tight">{o.active_incidents}</p>
                    <p className="mt-1.5 text-xs text-muted">{o.critical_incidents} critical · {o.raid_attempts} raid attempts</p>
                  </div>
                </div>
              )}

              <div>
                <div className="mb-2.5 flex items-center gap-2">
                  <Lightbulb className="h-4 w-4 text-accent" />
                  <h3 className="text-sm font-semibold">Recommendations</h3>
                  <span className="text-[0.6875rem] text-faint">from your stored configuration</span>
                </div>
                {!policies.data || !threats.data || !o ? (
                  <Skeleton className="h-16 w-full" />
                ) : recs.length === 0 ? (
                  <p className="flex items-start gap-2 rounded-xl border border-ok/20 bg-ok/[0.05] px-3.5 py-3 text-xs leading-relaxed text-muted">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-ok" /> No configuration gaps found in the stored records: verification is on, a log channel and trusted admins are configured, and no critical incident is open.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {recs.map((r) => (
                      <li key={r.text}>
                        <Link href={r.href} className="flex items-start justify-between gap-3 rounded-xl border border-line bg-surface-2/30 px-3.5 py-2.5 text-xs leading-relaxed text-muted transition-colors hover:border-accent/30 hover:text-fg">
                          <span>{r.text}</span>
                          <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-faint" />
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </Card>

          <Card className="overflow-hidden">
            <CardHeader
              title="Protection status"
              description="Each policy is enforced by the bot and configurable in the dashboard."
              actions={
                <Link href="/dashboard/protection">
                  <Button size="sm" variant="outline">
                    Configure
                  </Button>
                </Link>
              }
            />
            <div className="grid gap-px bg-line sm:grid-cols-2">
              {(policies.data?.policies ?? Array.from({ length: 10 })).map((p, i) => {
                const row = p as PolicySummary | undefined;
                if (!row) return <div key={i} className="bg-surface p-4"><Skeleton className="h-5 w-32" /></div>;
                return (
                  <Link key={row.key} href={`/dashboard/protection?module=${row.key}`} className="flex items-center justify-between gap-2 bg-surface px-4 py-3.5 transition-colors hover:bg-surface-2/60">
                    <div className="flex items-center gap-2.5">
                      <StatusDot tone={row.enabled ? "ok" : "muted"} />
                      <span className="text-sm font-medium">{row.label}</span>
                    </div>
                    <span className="flex items-center gap-1.5 text-[0.6875rem] text-faint">
                      {row.enabled ? "Enabled" : "Disabled"} <ArrowUpRight className="h-3 w-3" />
                    </span>
                  </Link>
                );
              })}
            </div>
          </Card>
        </div>

        <div className="space-y-5">
          <AiAssistant guildId={guildId} />

          <Card className="overflow-hidden">
            <CardHeader
              title="Active threats"
              description="Open incidents ordered by most recently updated."
              actions={
                <Link href="/dashboard/incidents?status=open">
                  <Button size="sm" variant="outline">
                    View all
                  </Button>
                </Link>
              }
            />
            <div className="space-y-2.5 p-4">
              {!o && <Skeleton className="h-20 w-full" />}
              {o && o.open_incidents.length === 0 && <EmptyState icon={<ShieldCheck className="h-5 w-5" />} title="No active threats" description="No open, investigating or contained incidents right now." />}
              {o?.open_incidents.slice(0, 4).map((i) => (
                <IncidentRowItem key={i.id} incident={i} />
              ))}
            </div>
          </Card>
        </div>
      </div>

      {/* Threat intel + timeline */}
      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <Card className="overflow-hidden">
          <CardHeader
            title="Threat intelligence"
            description="Local blocklists, server indicators and optional reputation providers. Guard never visits a link to check it."
            icon={<Link2 className="h-4 w-4" />}
            actions={
              <Link href="/dashboard/settings#intel">
                <Button size="sm" variant="outline">
                  Manage intel
                </Button>
              </Link>
            }
          />
          <div className="space-y-4 p-5">
            {!threats.data ? (
              <Skeleton className="h-28 w-full" />
            ) : (
              <>
                <div className="grid gap-2 sm:grid-cols-2">
                  {threats.data.providers.map((p) => (
                    <div key={p.provider} className="flex items-start justify-between gap-2 rounded-xl border border-line bg-surface-2/40 px-3.5 py-3">
                      <div>
                        <p className="text-sm font-medium capitalize">{p.provider.replace(/_/g, " ")}</p>
                        <p className="mt-0.5 text-[0.6875rem] text-muted">
                          {p.configured ? (p.enabled_by_policy ? "Configured and enabled by policy" : "Configured, disabled by policy") : "No API key configured"}
                        </p>
                      </div>
                      <Badge tone={p.configured && p.enabled_by_policy ? "ok" : !p.configured ? "neutral" : "warn"}>{p.cooling_down ? "cooldown" : p.configured ? (p.enabled_by_policy ? "active" : "off") : "local"}</Badge>
                    </div>
                  ))}
                </div>
                <div>
                  <p className="eyebrow mb-2 text-[0.625rem] text-faint">Indicator sources · {threats.data.summary.total} total</p>
                  <div className="flex flex-wrap gap-1.5">
                    {threats.data.summary.sources.map((s) => (
                      <Badge key={s.source} tone={s.source === threats.data?.guild_source ? "accent" : "neutral"} className="mono">
                        {s.source === threats.data?.guild_source ? "this server" : s.source} · {s.count}
                      </Badge>
                    ))}
                    {threats.data.summary.sources.length === 0 && <span className="text-xs text-faint">No indicators loaded yet.</span>}
                  </div>
                </div>
                <div>
                  <p className="eyebrow mb-2 text-[0.625rem] text-faint">Latest matching indicators for this server</p>
                  {threats.data.indicators.length === 0 ? (
                    <p className="text-xs text-faint">No global or server-scoped indicators exist. Add domains, URLs or keywords in Settings → Threat intelligence.</p>
                  ) : (
                    <ul className="divide-y divide-line/60">
                      {threats.data.indicators.slice(0, 6).map((ind) => (
                        <li key={ind.id} className="flex items-center justify-between gap-3 py-2">
                          <span className="mono min-w-0 truncate text-xs">{ind.indicator}</span>
                          <span className="flex shrink-0 items-center gap-1.5">
                            <Badge tone="neutral">{ind.kind}</Badge>
                            <Badge tone={ind.source === threats.data?.guild_source ? "accent" : "outline"}>{ind.source === threats.data?.guild_source ? "this server" : ind.source}</Badge>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </>
            )}
          </div>
        </Card>

        <Card className="overflow-hidden">
          <CardHeader
            title="Event timeline"
            description="The latest structured security events."
            icon={<Activity className="h-4 w-4" />}
            actions={
              <Link href="/dashboard/logs">
                <Button size="sm" variant="outline">
                  Open logs
                </Button>
              </Link>
            }
          />
          {!o ? (
            <div className="space-y-3 p-5">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : o.recent_events.length === 0 ? (
            <EmptyState title="No events yet" description="Events appear as members join, messages are analysed, policies change and moderators act." />
          ) : (
            <ul className="divide-y divide-line/60 px-5 py-1">
              {o.recent_events.slice(0, 10).map((e) => (
                <EventLine key={e.id} e={e} />
              ))}
            </ul>
          )}
        </Card>
      </div>

      {/* Recent incidents */}
      <Card className="mt-5 overflow-hidden">
        <CardHeader
          title="Recent incidents"
          description="All incidents, newest first."
          icon={<Radar className="h-4 w-4" />}
          actions={
            <Link href="/dashboard/incidents">
              <Button size="sm" variant="outline">
                Incident Center
              </Button>
            </Link>
          }
        />
        <div className="space-y-2.5 p-4">
          {incidents.loading && !incidents.data && <Skeleton className="h-20 w-full" />}
          {incidents.data && incidents.data.incidents.items.length === 0 && (
            <EmptyState icon={<ShieldAlert className="h-5 w-5" />} title="No incidents recorded" description="Incidents are opened automatically when Guard correlates related detections." />
          )}
          {incidents.data?.incidents.items.map((i) => (
            <IncidentRowItem key={i.id} incident={i} />
          ))}
        </div>
      </Card>

      <p className="mt-4 text-xs leading-relaxed text-faint">
        Detection policies: {pol.map((p) => `${p.label} ${p.enabled ? "on" : "off"}`).join(" · ") || "loading"} · {detail ? `Log channel ${detail.settings.log_channel_id ? "configured" : "not set"}` : ""} · refreshed {fmtRelative(new Date().toISOString())}
      </p>
    </>
  );
}
