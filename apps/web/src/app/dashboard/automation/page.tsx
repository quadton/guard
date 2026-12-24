"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, Clock, GitBranch, Play, Plus, Sparkles, Trash2, Workflow as WorkflowIcon, Zap } from "lucide-react";
import { useGuild, useToast } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, LoadError, Modal, PageHeader, Skeleton, Switch } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import { del, errorDetails, errorMessage, post, put } from "@/lib/api";
import { fmtDate, fmtDuration, fmtRelative, titleCase } from "@/lib/format";
import type { AutomationExecution, AutomationRow, Page, PlanLimits, WorkflowTemplate } from "@/lib/types";

interface AutomationList {
  items: AutomationRow[];
  templates: WorkflowTemplate[];
  count: number;
  plan: { id: string; limits: PlanLimits };
  triggers: Array<{ type: string; label: string }>;
}

function triggerOf(trigger: AutomationRow["trigger"]): string {
  if (typeof trigger === "string") return trigger;
  return trigger?.type ?? "unknown";
}

function execTone(status: string): "ok" | "warn" | "danger" | "info" | "neutral" {
  if (status === "succeeded" || status === "success") return "ok";
  if (status === "failed" || status === "error") return "danger";
  if (status === "dry_run") return "info";
  if (status === "skipped" || status === "partial") return "warn";
  return "neutral";
}

function countSteps(def: unknown): number {
  const nodes = (def as { nodes?: unknown[] } | null)?.nodes;
  if (!Array.isArray(nodes)) return 0;
  let n = 0;
  for (const node of nodes as Array<{ type?: string; then?: unknown[]; otherwise?: unknown[] }>) {
    if (node.type === "action") n += 1;
    if (node.type === "branch") {
      n += 1 + countSteps({ nodes: node.then ?? [] }) + countSteps({ nodes: node.otherwise ?? [] });
    }
  }
  return n;
}

export default function AutomationListPage() {
  const { guildId, live, refreshDetail } = useGuild();
  const { success, failure } = useToast();
  const router = useRouter();
  const [deleting, setDeleting] = useState<AutomationRow | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [tplBusy, setTplBusy] = useState<string | null>(null);
  const [tplError, setTplError] = useState<{ message: string; details: string[] } | null>(null);
  const [listError, setListError] = useState<string | null>(null);

  const { data, error, loading, reload } = useApi<AutomationList>(guildId ? `/guilds/${guildId}/automations` : null, [guildId, live.version]);
  const executions = useApi<{ executions: Page<AutomationExecution> }>(guildId ? `/guilds/${guildId}/automations/executions?limit=12` : null, [guildId, live.version]);

  if (!guildId) return null;
  const items = data?.items ?? [];
  const limit = data?.plan.limits.max_automations ?? 0;
  const atLimit = !!data && items.length >= limit;
  const triggerLabel = (t: string) => data?.triggers.find((x) => x.type === t)?.label ?? titleCase(t);

  const toggle = async (row: AutomationRow, enabled: boolean) => {
    setBusy(row.id);
    setListError(null);
    try {
      await put(`/guilds/${guildId}/automations/${row.id}`, { enabled });
      success(enabled ? "Automation enabled" : "Automation paused", row.name);
      reload();
      executions.reload();
    } catch (e) {
      setListError(errorMessage(e));
      failure("Automation was not updated", e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async () => {
    if (!deleting) return;
    setBusy(deleting.id);
    try {
      await del(`/guilds/${guildId}/automations/${deleting.id}`);
      success("Automation deleted", deleting.name);
      setDeleting(null);
      reload();
      refreshDetail();
    } catch (e) {
      failure("Automation was not deleted", e);
    } finally {
      setBusy(null);
    }
  };

  const useTemplate = async (tpl: WorkflowTemplate) => {
    setTplBusy(tpl.id);
    setTplError(null);
    try {
      const res = await post<{ item: AutomationRow }>(`/guilds/${guildId}/automations`, {
        name: tpl.name,
        description: tpl.description,
        enabled: false,
        priority: 100,
        cooldown_seconds: 0,
        trigger: { type: tpl.trigger },
        definition: tpl.definition,
      });
      success("Workflow created from template", "It starts paused — review it, test it, then enable it.");
      router.push(`/dashboard/automation/${res.item.id}`);
    } catch (e) {
      setTplError({ message: errorMessage(e), details: errorDetails(e) });
      failure("Template was not applied", e);
    } finally {
      setTplBusy(null);
    }
  };

  return (
    <>
      <PageHeader
        eyebrow="Automation"
        title="Automation workflows"
        description="Event-driven workflows with conditions, branching, delays and cooldowns. Guard runs them in the bot after the policy detections and never lets AI create or run them."
        actions={
          <Link href="/dashboard/automation/new">
            <Button variant="primary" size="sm">
              <Plus className="h-4 w-4" /> New workflow
            </Button>
          </Link>
        }
      />

      {error && !data && <LoadError className="mb-5" message={error} onRetry={reload} />}
      {listError && <Alert tone="danger" className="mb-4">{listError}</Alert>}

      <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-2xl border border-line bg-surface p-4">
          <p className="eyebrow text-[0.5625rem] text-faint">Workflows</p>
          <p className="mt-1 text-2xl font-semibold tracking-tight">{data ? `${data.count} / ${limit}` : "—"}</p>
          <p className="mt-0.5 text-[0.6875rem] text-faint">{data?.plan.id ?? ""} plan limit</p>
        </div>
        <div className="rounded-2xl border border-line bg-surface p-4">
          <p className="eyebrow text-[0.5625rem] text-faint">Enabled</p>
          <p className="mt-1 text-2xl font-semibold tracking-tight">{data ? items.filter((i) => i.enabled).length : "—"}</p>
          <p className="mt-0.5 text-[0.6875rem] text-faint">running on events</p>
        </div>
        <div className="rounded-2xl border border-line bg-surface p-4">
          <p className="eyebrow text-[0.5625rem] text-faint">Executions</p>
          <p className="mt-1 text-2xl font-semibold tracking-tight">{executions.data?.executions.total ?? "—"}</p>
          <p className="mt-0.5 text-[0.6875rem] text-faint">all time, including dry runs</p>
        </div>
        <div className="rounded-2xl border border-line bg-surface p-4">
          <p className="eyebrow text-[0.5625rem] text-faint">Step budget</p>
          <p className="mt-1 text-2xl font-semibold tracking-tight">{data?.plan.limits.max_workflow_steps ?? "—"}</p>
          <p className="mt-0.5 text-[0.6875rem] text-faint">actions per workflow</p>
        </div>
      </div>

      <Card className="mb-6 overflow-hidden">
        <CardHeader
          title="Your workflows"
          description="Ordered by priority (lower numbers are evaluated first). Disabled workflows are skipped entirely."
          icon={<WorkflowIcon className="h-4 w-4" />}
        />
        {loading && !data ? (
          <div className="space-y-3 p-5">{Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-16 w-full" />)}</div>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<GitBranch className="h-5 w-5" />}
            title="No workflows yet"
            description="Start from a template below or build one from scratch. Workflows run when the bot records a matching trigger event."
            action={
              <Link href="/dashboard/automation/new">
                <Button variant="primary" size="sm">
                  <Plus className="h-4 w-4" /> Build a workflow
                </Button>
              </Link>
            }
          />
        ) : (
          <ul className="divide-y divide-line/70">
            {items.map((row) => (
              <li key={row.id} className="flex flex-wrap items-center gap-3 px-5 py-4">
                <Switch checked={row.enabled} onChange={(v) => toggle(row, v)} disabled={busy === row.id} label={`Enable ${row.name}`} />
                <div className="min-w-0 flex-1 basis-56">
                  <Link href={`/dashboard/automation/${row.id}`} className="truncate text-sm font-semibold hover:text-accent">
                    {row.name}
                  </Link>
                  <p className="mt-0.5 line-clamp-1 text-xs text-muted">{row.description || "No description"}</p>
                  <p className="mt-1 text-[0.6875rem] text-faint">
                    updated {fmtRelative(row.updated_at)} · priority {row.priority} · cooldown {fmtDuration(row.cooldown_seconds)}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="accent">
                    <Zap className="h-3 w-3" /> {triggerLabel(triggerOf(row.trigger))}
                  </Badge>
                  <Badge tone="neutral">{countSteps(row.definition)} steps</Badge>
                </div>
                <div className="flex items-center gap-1">
                  <Link href={`/dashboard/automation/${row.id}`}>
                    <Button size="sm" variant="outline">
                      <Play className="h-3.5 w-3.5" /> Open builder
                    </Button>
                  </Link>
                  <Button size="sm" variant="ghost" onClick={() => setDeleting(row)} aria-label={`Delete ${row.name}`}>
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Card className="mb-6 overflow-hidden">
        <CardHeader
          title="Workflow templates"
          description="Templates create a paused workflow you can review, test and adapt. They are starting points, not hidden defaults."
          icon={<Sparkles className="h-4 w-4" />}
        />
        {tplError && (
          <div className="px-5 pt-4">
            <Alert tone="danger" title={tplError.message}>
              {tplError.details.length > 0 && (
                <ul className="mt-1 list-disc pl-4">
                  {tplError.details.map((d, i) => (
                    <li key={i}>{d}</li>
                  ))}
                </ul>
              )}
            </Alert>
          </div>
        )}
        <div className="grid gap-4 p-5 md:grid-cols-2 xl:grid-cols-3">
          {(data?.templates ?? []).map((tpl) => (
            <div key={tpl.id} className="flex flex-col rounded-2xl border border-line bg-surface-2/30 p-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold leading-snug">{tpl.name}</h3>
              </div>
              <Badge tone="accent" className="mt-2 w-fit">
                <Zap className="h-3 w-3" /> {triggerLabel(tpl.trigger)}
              </Badge>
              <p className="mt-2 flex-1 text-xs leading-relaxed text-muted">{tpl.description}</p>
              <div className="mt-3 flex items-center justify-between">
                <span className="text-[0.625rem] text-faint">{countSteps(tpl.definition)} steps</span>
                <Button size="sm" variant="secondary" loading={tplBusy === tpl.id} disabled={atLimit} onClick={() => useTemplate(tpl)}>
                  Use template <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ))}
          {!data &&
            Array.from({ length: 3 }).map((_, i) => (
              <div key={i} className="rounded-2xl border border-line p-4">
                <Skeleton className="h-5 w-3/4" />
                <Skeleton className="mt-3 h-5 w-1/3" />
                <Skeleton className="mt-3 h-14 w-full" />
              </div>
            ))}
        </div>
        {atLimit && (
          <div className="border-t border-line px-5 py-3">
            <p className="text-xs text-muted">You have reached the {limit}-workflow limit of the {data?.plan.id} plan. Delete a workflow or change the server plan to add more.</p>
          </div>
        )}
      </Card>

      <Card className="overflow-hidden">
        <CardHeader
          title="Recent executions"
          description="Every real run and recorded dry run, newest first, with error details when a step failed."
          icon={<Clock className="h-4 w-4" />}
          actions={
            <Button size="sm" variant="ghost" onClick={executions.reload}>
              Refresh
            </Button>
          }
        />
        {executions.error && !executions.data && <div className="p-5"><LoadError message={executions.error} onRetry={executions.reload} /></div>}
        {executions.loading && !executions.data ? (
          <div className="space-y-3 p-5">{Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
        ) : (executions.data?.executions.items.length ?? 0) === 0 ? (
          <EmptyState title="No executions yet" description="Enable a workflow or run a test from the builder. Real executions appear here as matching events arrive from Discord." />
        ) : (
          <ul className="divide-y divide-line/70">
            {executions.data?.executions.items.map((ex) => {
              const row = items.find((i) => i.id === ex.automation_id);
              const stepCount = Array.isArray(ex.result?.steps) ? ex.result.steps.length : null;
              return (
                <li key={ex.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                  <Badge tone={execTone(ex.status)}>{ex.dry_run ? "Dry run" : titleCase(ex.status)}</Badge>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-xs font-medium">{row?.name ?? `Automation ${ex.automation_id.slice(0, 8)}`}</p>
                    {ex.error ? (
                      <p className="mt-0.5 line-clamp-2 text-[0.6875rem] text-danger">{ex.error}</p>
                    ) : (
                      <p className="mt-0.5 text-[0.6875rem] text-faint">
                        {stepCount != null ? `${stepCount} planned step${stepCount === 1 ? "" : "s"}` : "completed"} · {ex.duration_ms} ms
                        {ex.trigger_event_id ? ` · event ${ex.trigger_event_id.slice(0, 8)}` : ""}
                      </p>
                    )}
                  </div>
                  <span className="whitespace-nowrap text-[0.6875rem] text-faint" title={fmtDate(ex.created_at)}>
                    {fmtRelative(ex.created_at)}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
        {executions.data && <div className="border-t border-line px-5 py-3 text-[0.6875rem] text-faint">Showing the latest {executions.data.executions.items.length} of {executions.data.executions.total} executions. Each workflow shows its own last 10 runs in the builder.</div>}
      </Card>

      <Modal
        open={!!deleting}
        onClose={() => setDeleting(null)}
        title="Delete this workflow?"
        description={deleting ? `“${deleting.name}” and its execution history will be removed. This cannot be undone.` : undefined}
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeleting(null)}>
              Cancel
            </Button>
            <Button variant="danger" loading={busy === deleting?.id} onClick={remove}>
              <Trash2 className="h-4 w-4" /> Delete workflow
            </Button>
          </>
        }
      >
        <Alert tone="warn" title="The workflow stops running immediately">
          In-flight steps of an execution that is already running are not undone. The action is recorded in the audit trail as <span className="mono">automation.deleted</span>.
        </Alert>
      </Modal>
    </>
  );
}
