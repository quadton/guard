"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Bot, ChevronRight, Clock, Download, FileText, Save, UserCheck } from "lucide-react";
import { useGuild, useSession, useToast } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, KV, LoadError, PageHeader, Select, Skeleton, Textarea } from "@/components/ui";
import { AiAssistant, DetectionCard, EventLine, IncidentStatusBadge, RiskMeter } from "@/components/dashboard/ui";
import { useApi } from "@/lib/hooks";
import { downloadBlob, errorMessage, patch, saveBlob } from "@/lib/api";
import { fmtDate, fmtRelative, INCIDENT_STATUSES, titleCase } from "@/lib/format";
import type { IncidentDetail, IncidentRow } from "@/lib/types";

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const id = Array.isArray(params.id) ? params.id[0] : params.id;
  const { guildId, live, refreshDetail } = useGuild();
  const { me } = useSession();
  const { success, failure, toast } = useToast();
  const { data, error, loading, reload, setData } = useApi<IncidentDetail>(guildId && id ? `/guilds/${guildId}/incidents/${id}` : null, [guildId, id, live.version]);

  const [status, setStatus] = useState("");
  const [notes, setNotes] = useState("");
  const [notesDirty, setNotesDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [exporting, setExporting] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    if (data?.incident && !notesDirty) {
      setStatus(data.incident.status);
      setNotes(data.incident.resolution_notes ?? "");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data?.incident?.id, data?.incident?.status, data?.incident?.resolution_notes]);

  if (!guildId || !id) return null;

  const updateIncident = async (body: Record<string, unknown>, message: string) => {
    setSaving(true);
    setSaveError(null);
    try {
      const res = await patch<{ incident: IncidentRow }>(`/guilds/${guildId}/incidents/${id}`, body);
      setData((prev) => (prev ? { ...prev, incident: res.incident } : prev));
      setStatus(res.incident.status);
      setNotes(res.incident.resolution_notes ?? "");
      setNotesDirty(false);
      success(message);
      refreshDetail();
      reload();
    } catch (e) {
      setSaveError(errorMessage(e));
      failure("Incident was not updated", e);
    } finally {
      setSaving(false);
    }
  };

  const exportReport = async (format: "markdown" | "json") => {
    setExporting(format);
    try {
      const { blob, filename } = await downloadBlob(`/guilds/${guildId}/incidents/${id}/export?format=${format}`);
      saveBlob(blob, filename || `guard-incident-${id.slice(0, 8)}.${format === "markdown" ? "md" : "json"}`);
      toast({ title: "Report exported", description: `The incident report was downloaded as ${format === "markdown" ? "Markdown" : "JSON"}.`, tone: "ok" });
    } catch (e) {
      failure("Export failed", e);
    } finally {
      setExporting(null);
    }
  };

  if (error && !data) {
    return (
      <>
        <Link href="/dashboard/incidents" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
          <ArrowLeft className="h-4 w-4" /> All incidents
        </Link>
        <LoadError message={error} onRetry={reload} />
      </>
    );
  }

  if (!data) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-56" />
        <Skeleton className="h-32 w-full rounded-2xl" />
        <div className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
          <Skeleton className="h-80 w-full rounded-2xl" />
          <Skeleton className="h-80 w-full rounded-2xl" />
        </div>
      </div>
    );
  }

  const inc = data.incident;
  const changed = status !== inc.status || notes !== (inc.resolution_notes ?? "");

  return (
    <>
      <Link href="/dashboard/incidents" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="h-4 w-4" /> All incidents
      </Link>

      <PageHeader
        eyebrow={`Incident · ${inc.id}`}
        title={inc.title}
        description={inc.summary || "No summary was recorded for this incident."}
        actions={
          <>
            <Button variant="outline" size="sm" loading={exporting === "markdown"} onClick={() => exportReport("markdown")}>
              <FileText className="h-3.5 w-3.5" /> Markdown report
            </Button>
            <Button variant="outline" size="sm" loading={exporting === "json"} onClick={() => exportReport("json")}>
              <Download className="h-3.5 w-3.5" /> JSON
            </Button>
          </>
        }
      />

      <div className="mb-5 flex flex-wrap items-center gap-2">
        <IncidentStatusBadge status={inc.status} />
        <Badge tone="neutral" className="mono">{inc.category.replace(/_/g, " ")}</Badge>
        <Badge tone={inc.severity === "critical" || inc.severity === "high" ? "danger" : inc.severity === "medium" ? "warn" : "neutral"} className="uppercase">{inc.severity}</Badge>
        <span className="ml-1 flex items-center gap-2 text-xs text-muted">
          <RiskMeter score={inc.risk_score} /> <span className="text-faint">risk score</span>
        </span>
        <span className="text-xs text-faint">confidence {Math.round(inc.confidence * 100)}%</span>
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
        <div className="space-y-5">
          {/* Summary */}
          <Card className="overflow-hidden">
            <CardHeader title="Incident summary" description="What Guard observed and how it was handled." />
            <div className="space-y-4 p-5">
              <p className="text-sm leading-relaxed text-fg/90">{inc.summary || "No summary recorded."}</p>
              <dl className="grid grid-cols-2 gap-x-6 border-t border-line pt-4 sm:grid-cols-4">
                <KV label="Started">{fmtDate(inc.started_at)}</KV>
                <KV label="Last updated">{fmtDate(inc.updated_at)}</KV>
                <KV label="Ended">{inc.ended_at ? fmtDate(inc.ended_at) : "Still open"}</KV>
                <KV label="Detections">{inc.detection_count}</KV>
                <KV label="Affected members">{inc.affected_users}</KV>
                <KV label="Assignee">{inc.assigned_to ?? "Unassigned"}</KV>
                <KV label="Category">{titleCase(inc.category)}</KV>
                <KV label="Incident id" className="col-span-2 sm:col-span-1">
                  <span className="mono break-all text-xs">{inc.id}</span>
                </KV>
              </dl>
              {inc.resolution_notes && (
                <div className="rounded-xl border border-line bg-surface-2/40 p-4">
                  <p className="eyebrow mb-1.5 text-[0.625rem] text-faint">Resolution notes</p>
                  <p className="whitespace-pre-wrap text-sm leading-relaxed text-muted">{inc.resolution_notes}</p>
                </div>
              )}
            </div>
          </Card>

          {/* Detections */}
          <Card className="overflow-hidden">
            <CardHeader title={`Detections · ${data.detections.length}`} description="Every detection includes its reason, confidence, evidence and the response plan." />
            <div className="space-y-3 p-4">
              {data.detections.length === 0 && <EmptyState title="No detections attached" description="This incident has no correlated detection records." />}
              {data.detections.map((d) => (
                <DetectionCard key={d.id} d={d} showIncidentLink={false} />
              ))}
            </div>
          </Card>

          {/* Related events */}
          <Card className="overflow-hidden">
            <CardHeader title={`Related security events · ${data.events.length}`} description="Structured events recorded around the time of the incident." />
            {data.events.length === 0 ? (
              <EmptyState title="No related events" description="No structured events are linked to this incident." />
            ) : (
              <ul className="scroll-slim max-h-[26rem] divide-y divide-line/60 overflow-y-auto px-5 py-1">
                {data.events.map((e) => (
                  <EventLine key={e.id} e={e} />
                ))}
              </ul>
            )}
          </Card>
        </div>

        <div className="space-y-5">
          {/* Manage */}
          <Card className="overflow-hidden">
            <CardHeader title="Investigation status" description="Update the workflow state, assignee and resolution notes. Every change is audit-logged." />
            <div className="space-y-4 p-5">
              {saveError && <Alert tone="danger">{saveError}</Alert>}
              <div>
                <label className="mb-1.5 block text-xs font-medium">Status</label>
                <Select value={status} onChange={(e) => setStatus(e.target.value)}>
                  {INCIDENT_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {titleCase(s)}
                    </option>
                  ))}
                </Select>
                <p className="mt-1.5 text-[0.6875rem] leading-relaxed text-faint">
                  {status === "false_positive"
                    ? "Marking an incident as a false positive feeds the false-positive rate in analytics. Explain the review in the resolution notes."
                    : status === "resolved" || status === "closed"
                      ? "Resolved and closed incidents no longer count as active. Add resolution notes so the record is complete."
                      : "Open and investigating incidents count as active; critical ones raise the security status to critical."}
                </p>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium">Resolution / investigation notes</label>
                <Textarea rows={4} maxLength={4000} placeholder="What was found, what was done, what to watch next…" value={notes} onChange={(e) => { setNotes(e.target.value); setNotesDirty(true); }} />
                <p className="mt-1 text-right text-[0.625rem] text-faint">{notes.length}/4000</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button variant="primary" loading={saving} disabled={!changed} onClick={() => updateIncident({ status, resolution_notes: notes }, "Incident updated")}>
                  <Save className="h-3.5 w-3.5" /> Save changes
                </Button>
                {me && inc.assigned_to !== me.user.id && (
                  <Button variant="outline" loading={saving} onClick={() => updateIncident({ assigned_to: me.user.id }, "Incident assigned to you")}>
                    <UserCheck className="h-3.5 w-3.5" /> Assign to me
                  </Button>
                )}
                {me && inc.assigned_to && (
                  <Button variant="ghost" loading={saving} onClick={() => updateIncident({ clear_assignee: true }, "Assignee cleared")}>
                    Unassign
                  </Button>
                )}
              </div>
              {me && inc.assigned_to === me.user.id && <p className="text-[0.6875rem] text-faint">You are the assignee of this incident.</p>}
            </div>
          </Card>

          {/* Response history */}
          <Card className="overflow-hidden">
            <CardHeader
              title={`Response history · ${data.actions.length}`}
              description="Automated responses and administrator actions recorded in the timeline."
              icon={<Clock className="h-4 w-4" />}
            />
            {data.actions.length === 0 ? (
              <EmptyState icon={<Bot className="h-5 w-5" />} title="No actions recorded" description="No automated or administrator actions were linked to this incident yet." />
            ) : (
              <ol className="relative space-y-4 p-5">
                {[...data.actions]
                  .sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
                  .map((a) => (
                    <li key={a.id} className="relative flex gap-3 pl-1">
                      <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-accent" />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={a.kind === "automation" || a.kind === "system" ? "accent" : "neutral"}>{a.kind}</Badge>
                          <span className="mono text-[0.6875rem] text-faint">{a.action}</span>
                        </div>
                        <p className="mt-1 text-sm leading-snug text-fg/90">{a.detail}</p>
                        <p className="mt-1 text-[0.6875rem] text-faint">
                          {fmtDate(a.created_at)} · {fmtRelative(a.created_at)} {a.actor_id ? `· actor ${a.actor_id}` : "· system"}
                        </p>
                      </div>
                    </li>
                  ))}
              </ol>
            )}
          </Card>

          <AiAssistant guildId={guildId} incidentId={id} />
        </div>
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-2 text-[0.6875rem] text-faint">
        <ChevronRight className="h-3 w-3" /> Exported reports contain stored records and state that they do not guarantee an unlisted risk is absent.
      </div>
    </>
  );
}
