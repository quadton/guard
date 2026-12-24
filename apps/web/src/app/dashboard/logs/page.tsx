"use client";

import { Fragment, useState } from "react";
import { Download, FileJson, FileSpreadsheet, ScrollText, Search, ShieldCheck } from "lucide-react";
import { useGuild, useToast } from "@/components/providers";
import { Badge, Button, Card, EmptyState, Field, Input, LoadError, PageHeader, Select, SeverityBadge, Skeleton, Tabs } from "@/components/ui";
import { Pagination } from "@/components/dashboard/ui";
import { useApi, useDebounced } from "@/lib/hooks";
import { downloadBlob, errorMessage, saveBlob } from "@/lib/api";
import { CATEGORY_LABELS, EVENT_CATEGORIES, fmtDate, fmtRelative, SEVERITIES, titleCase } from "@/lib/format";
import type { AuditLogRow, EventRow, Page } from "@/lib/types";

const LIMIT = 25;

function buildQuery(filters: Record<string, string>, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...filters, ...extra })) {
    if (v && v.trim()) p.set(k, v.trim());
  }
  return p.toString();
}

function EventsTab({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const { success, failure } = useToast();
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);
  const q = useDebounced(search, 300);

  const filters = { search: q, category, severity, from, to };
  const qs = buildQuery(filters, { limit: String(LIMIT), offset: String(offset) });
  const { data, error, loading, reload } = useApi<{ events: Page<EventRow> }>(`/guilds/${guildId}/logs?${qs}`, [guildId, liveVersion, q, category, severity, from, to, offset]);
  const items = data?.events.items ?? [];

  const doExport = async (format: "csv" | "jsonl") => {
    setExporting(format);
    try {
      const qstr = buildQuery(filters, { format });
      const { blob, filename } = await downloadBlob(`/guilds/${guildId}/logs/export?${qstr}`);
      saveBlob(blob, filename || `guard-${guildId}-logs.${format}`);
      success(`Exported as ${format.toUpperCase()}`, "The export contains up to 5,000 events matching the current filters.");
    } catch (e) {
      failure("Export failed", e);
    } finally {
      setExporting(null);
    }
  };

  const clear = () => {
    setSearch("");
    setCategory("");
    setSeverity("");
    setFrom("");
    setTo("");
    setOffset(0);
  };
  const active = !!(search || category || severity || from || to);

  return (
    <>
      <Card className="mb-4 p-4">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-[1.6fr_1fr_1fr_auto_auto]">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input className="pl-9" placeholder="Search messages, event types, user ids, incident ids…" value={search} onChange={(e) => { setSearch(e.target.value); setOffset(0); }} aria-label="Search events" />
          </div>
          <Select value={category} onChange={(e) => { setCategory(e.target.value); setOffset(0); }} aria-label="Category">
            <option value="">All categories</option>
            {EVENT_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {CATEGORY_LABELS[c] ?? titleCase(c)}
              </option>
            ))}
          </Select>
          <Select value={severity} onChange={(e) => { setSeverity(e.target.value); setOffset(0); }} aria-label="Severity">
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {titleCase(s)}
              </option>
            ))}
          </Select>
          <Input type="date" value={from} max={to || undefined} onChange={(e) => { setFrom(e.target.value); setOffset(0); }} aria-label="From date" />
          <Input type="date" value={to} min={from || undefined} onChange={(e) => { setTo(e.target.value); setOffset(0); }} aria-label="To date" />
        </div>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-[0.6875rem] text-faint">
            {active && (
              <Button size="sm" variant="ghost" onClick={clear}>
                Clear filters
              </Button>
            )}
            <span>Dates are interpreted as UTC days. Export applies the same filters.</span>
          </div>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" loading={exporting === "csv"} onClick={() => doExport("csv")}>
              <FileSpreadsheet className="h-3.5 w-3.5" /> Export CSV
            </Button>
            <Button size="sm" variant="outline" loading={exporting === "jsonl"} onClick={() => doExport("jsonl")}>
              <FileJson className="h-3.5 w-3.5" /> Export JSONL
            </Button>
          </div>
        </div>
      </Card>

      {error && !data && <LoadError className="mb-4" message={error} onRetry={reload} />}

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="space-y-3 p-5">{Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
        ) : items.length === 0 ? (
          <EmptyState icon={<ScrollText className="h-5 w-5" />} title="No events match" description={active ? "Try widening the filters or clearing the search." : "Structured events will appear here as Guard records joins, detections, moderation actions, configuration changes and automation runs."} action={active ? <Button size="sm" variant="outline" onClick={clear}>Clear filters</Button> : undefined} />
        ) : (
          <div className="scroll-slim overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead>
                <tr className="border-b border-line text-[0.6875rem] uppercase tracking-wide text-faint">
                  <th className="px-4 py-3 font-medium">Time</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Category</th>
                  <th className="px-4 py-3 font-medium">Event</th>
                  <th className="px-4 py-3 font-medium">Message</th>
                  <th className="px-4 py-3 font-medium">Actor</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {items.map((e) => (
                  <Fragment key={e.id}>
                    <tr onClick={() => setExpanded(expanded === e.id ? null : e.id)} className="cursor-pointer align-top transition-colors hover:bg-surface-2/50">
                      <td className="whitespace-nowrap px-4 py-3 text-xs text-muted" title={fmtDate(e.created_at)}>
                        {fmtRelative(e.created_at)}
                      </td>
                      <td className="px-4 py-3">
                        <SeverityBadge severity={e.severity} />
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone="neutral">{CATEGORY_LABELS[e.category] ?? titleCase(e.category)}</Badge>
                      </td>
                      <td className="mono px-4 py-3 text-[0.6875rem] text-muted">{e.event_type}</td>
                      <td className="max-w-[24rem] px-4 py-3">
                        <p className={expanded === e.id ? "text-xs leading-relaxed" : "line-clamp-2 text-xs leading-relaxed"}>{e.message}</p>
                      </td>
                      <td className="px-4 py-3">
                        <p className="mono text-[0.625rem] text-faint">{e.actor_id ? `actor ${e.actor_id}` : e.user_id ? `user ${e.user_id}` : "—"}</p>
                        {e.incident_id && <p className="mono text-[0.625rem] text-accent">incident {e.incident_id.slice(0, 8)}</p>}
                      </td>
                    </tr>
                    {expanded === e.id && (
                      <tr className="bg-surface-2/30">
                        <td colSpan={6} className="px-4 py-3">
                          <div className="grid gap-3 text-[0.6875rem] text-muted sm:grid-cols-2">
                            <div>
                              <p className="eyebrow mb-1 text-[0.5625rem] text-faint">Identifiers</p>
                              <p className="mono break-all">event: {e.id}</p>
                              <p className="mono">timestamp: {fmtDate(e.created_at)}</p>
                              {e.user_id && <p className="mono">user: {e.user_id}</p>}
                              {e.actor_id && <p className="mono">actor: {e.actor_id}</p>}
                              {e.channel_id && <p className="mono">channel: {e.channel_id}</p>}
                              {e.incident_id && (
                                <a href={`/dashboard/incidents/${e.incident_id}`} className="mt-1 inline-block text-accent underline underline-offset-2">
                                  Open incident
                                </a>
                              )}
                            </div>
                            <div>
                              <p className="eyebrow mb-1 text-[0.5625rem] text-faint">Payload</p>
                              <pre className="scroll-slim mono max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-bg/50 p-2.5 text-[0.625rem]">{JSON.stringify(e.payload, null, 2)}</pre>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && <Pagination total={data.events.total} limit={LIMIT} offset={offset} onOffset={setOffset} />}
      </Card>
    </>
  );
}

function AuditTab({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const [offset, setOffset] = useState(0);
  const { data, error, loading, reload } = useApi<{ audit: Page<AuditLogRow> }>(`/guilds/${guildId}/audit?limit=${LIMIT}&offset=${offset}`, [guildId, liveVersion, offset]);
  const items = data?.audit.items ?? [];
  return (
    <>
      {error && !data && <LoadError className="mb-4" message={error} onRetry={reload} />}
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold">Administrative audit trail</h3>
            <p className="mt-1 text-xs text-muted">Dashboard and API actions for this server: policy edits, trust changes, exports, data deletion, appeal decisions, AI calls and automation changes.</p>
          </div>
          <Badge tone="neutral" className="mono">{data?.audit.total ?? 0} records</Badge>
        </div>
        {loading && !data ? (
          <div className="space-y-3 p-5">{Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
        ) : items.length === 0 ? (
          <EmptyState icon={<ShieldCheck className="h-5 w-5" />} title="No audit records yet" description="Administrative actions performed in the dashboard are written here with actor, target, IP address and metadata." />
        ) : (
          <div className="scroll-slim overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead>
                <tr className="border-b border-line text-[0.6875rem] uppercase tracking-wide text-faint">
                  <th className="px-4 py-3 font-medium">Time</th>
                  <th className="px-4 py-3 font-medium">Action</th>
                  <th className="px-4 py-3 font-medium">Actor</th>
                  <th className="px-4 py-3 font-medium">Target</th>
                  <th className="px-4 py-3 font-medium">IP</th>
                  <th className="px-4 py-3 font-medium">Metadata</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {items.map((a) => (
                  <tr key={a.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-muted" title={fmtDate(a.created_at)}>{fmtRelative(a.created_at)}</td>
                    <td className="mono px-4 py-3 text-xs text-fg">{a.action}</td>
                    <td className="mono px-4 py-3 text-[0.6875rem] text-muted">{a.actor_id ?? "system"}</td>
                    <td className="mono max-w-[12rem] truncate px-4 py-3 text-[0.6875rem] text-muted" title={a.target ?? ""}>{a.target ?? "—"}</td>
                    <td className="mono px-4 py-3 text-[0.6875rem] text-faint">{a.ip ?? "—"}</td>
                    <td className="max-w-[16rem] px-4 py-3">
                      <p className="mono truncate text-[0.625rem] text-faint" title={JSON.stringify(a.metadata)}>{JSON.stringify(a.metadata)}</p>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && <Pagination total={data.audit.total} limit={LIMIT} offset={offset} onOffset={setOffset} />}
      </Card>
    </>
  );
}

export default function LogsPage() {
  const { guildId, live } = useGuild();
  const [tab, setTab] = useState<"events" | "audit">("events");
  if (!guildId) return null;
  return (
    <>
      <PageHeader
        eyebrow="Logs & Audit"
        title="Logs and audit center"
        description="Persistent, structured logs are Guard's source of truth. Discord log channels are a presentation copy of these records."
        actions={
          <span className="flex items-center gap-1.5 text-[0.6875rem] text-faint">
            <Download className="h-3.5 w-3.5" /> Exports include up to 5,000 events per request
          </span>
        }
      />
      <div className="mb-5">
        <Tabs
          tabs={[
            { id: "events", label: "Security events" },
            { id: "audit", label: "Audit trail" },
          ]}
          value={tab}
          onChange={(v) => setTab(v as "events" | "audit")}
        />
      </div>
      {tab === "events" ? <EventsTab guildId={guildId} liveVersion={live.version} /> : <AuditTab guildId={guildId} liveVersion={live.version} />}
    </>
  );
}
