"use client";

import { useState } from "react";
import Link from "next/link";
import { AlertTriangle, ArrowRight, Bot, ChevronDown, ChevronLeft, ChevronRight, Sparkles } from "lucide-react";
import type { ReactNode } from "react";
import { Alert, Badge, Button, Card, SeverityBadge, Skeleton, Spinner } from "@/components/ui";
import { post, errorMessage, ApiError } from "@/lib/api";
import { cn, fmtDate, fmtRelative, titleCase } from "@/lib/format";
import type { AiAnswer, DetectionRow, EventRow, IncidentRow } from "@/lib/types";

// ------------------------------------------------------------------ helpers --
export function MarkdownLite({ text, className }: { text: string; className?: string }) {
  const lines = text.split("\n");
  const out: ReactNode[] = [];
  let list: string[] = [];
  let ordered = false;
  let key = 0;

  const inline = (s: string): ReactNode[] =>
    s.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((p, i) => {
      if (p.startsWith("**") && p.endsWith("**") && p.length > 4) return <strong key={i}>{p.slice(2, -2)}</strong>;
      if (p.startsWith("`") && p.endsWith("`") && p.length > 2) return <code key={i}>{p.slice(1, -1)}</code>;
      return <span key={i}>{p}</span>;
    });

  const flush = () => {
    if (list.length === 0) return;
    const items = list.map((li, i) => <li key={i}>{inline(li)}</li>);
    out.push(
      ordered ? (
        <ol key={key++} className="mb-3 list-decimal space-y-1 pl-5 text-muted">
          {items}
        </ol>
      ) : (
        <ul key={key++} className="mb-3 list-disc space-y-1 pl-5 text-muted">
          {items}
        </ul>
      ),
    );
    list = [];
  };

  for (const raw of lines) {
    const line = raw.trimEnd();
    if (/^\s*[-*•]\s+/.test(line)) {
      if (ordered) flush();
      ordered = false;
      list.push(line.replace(/^\s*[-*•]\s+/, ""));
      continue;
    }
    if (/^\s*\d+[.)]\s+/.test(line)) {
      if (!ordered) flush();
      ordered = true;
      list.push(line.replace(/^\s*\d+[.)]\s+/, ""));
      continue;
    }
    flush();
    if (!line.trim() || /^\s*```/.test(line)) continue;
    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    if (h) {
      const level = Math.min(h[1].length + 1, 4);
      const cls = level === 2 ? "mt-3 mb-1.5 text-base font-semibold text-fg" : level === 3 ? "mt-3 mb-1 text-sm font-semibold text-fg" : "mt-2 mb-1 text-xs font-semibold uppercase tracking-wide text-fg";
      out.push(
        <p key={key++} className={cls}>
          {inline(h[2])}
        </p>,
      );
      continue;
    }
    if (/^\s*([-*_])\1{2,}\s*$/.test(line)) continue;
    out.push(
      <p key={key++} className="mb-2 text-sm leading-relaxed text-muted">
        {inline(line)}
      </p>,
    );
  }
  flush();
  return <div className={cn("markdown max-w-none", className)}>{out}</div>;
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "default",
  loading,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: "default" | "ok" | "warn" | "danger" | "accent";
  loading?: boolean;
}) {
  const tones = {
    default: "text-fg",
    ok: "text-ok",
    warn: "text-warn",
    danger: "text-danger",
    accent: "text-accent",
  };
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-2">
        <p className="eyebrow text-[0.625rem] text-faint">{label}</p>
        {icon && <span className="text-faint">{icon}</span>}
      </div>
      {loading ? (
        <Skeleton className="mt-2.5 h-7 w-20" />
      ) : (
        <p className={cn("mono mt-2 text-2xl font-semibold tracking-[-0.03em]", tones[tone])}>{value}</p>
      )}
      {hint && <p className="mt-1 text-[0.6875rem] leading-relaxed text-muted">{hint}</p>}
    </Card>
  );
}

export function DaysToggle({ value, onChange, options = [7, 14, 30, 90] }: { value: number; onChange: (d: number) => void; options?: number[] }) {
  return (
    <div className="inline-flex rounded-lg border border-line bg-surface p-0.5" role="group" aria-label="Time range">
      {options.map((d) => (
        <button
          key={d}
          type="button"
          onClick={() => onChange(d)}
          className={cn("rounded-md px-2.5 py-1 text-xs transition-colors", value === d ? "bg-surface-3 font-medium text-fg" : "text-muted hover:text-fg")}
        >
          {d}d
        </button>
      ))}
    </div>
  );
}

export function ChartTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ name?: string; value?: number | string; color?: string; dataKey?: string }>; label?: string }) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-lg border border-line bg-surface px-3 py-2 shadow-pop">
      {label && <p className="mono mb-1 text-[0.625rem] text-faint">{label}</p>}
      {payload.map((p, i) => (
        <p key={i} className="flex items-center gap-2 text-xs">
          <span className="h-2 w-2 rounded-sm" style={{ background: p.color || "hsl(var(--accent))" }} />
          <span className="text-muted">{titleCase(String(p.name || p.dataKey || ""))}</span>
          <span className="mono ml-auto pl-3 font-medium">{p.value}</span>
        </p>
      ))}
    </div>
  );
}

export const CHART_COLORS = ["hsl(var(--accent))", "hsl(var(--info))", "hsl(var(--warn))", "hsl(var(--danger))", "hsl(var(--ok))", "hsl(258 80% 70%)", "hsl(188 70% 55%)"];

export function execTone(status: string): "ok" | "warn" | "danger" | "neutral" | "info" | "accent" {
  switch (status) {
    case "executed":
    case "success":
    case "succeeded":
    case "ok":
      return "ok";
    case "partial":
    case "skipped":
      return "warn";
    case "failed":
    case "error":
      return "danger";
    case "dry_run":
    case "dry-run":
      return "info";
    default:
      return "neutral";
  }
}

export function actionLabel(a: { type: string; [k: string]: unknown }): string {
  const detailKeys = ["reason", "message", "title", "minutes", "duration_minutes", "count", "role_id", "method"];
  const detail = detailKeys.map((k) => a[k]).find((v) => v !== undefined && v !== null && v !== "");
  return detail !== undefined ? `${titleCase(a.type)} · ${String(detail)}` : titleCase(a.type);
}

export function DetectionCard({ d, showIncidentLink = true, className }: { d: DetectionRow; showIncidentLink?: boolean; className?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={cn("rounded-xl border border-line bg-surface-2/40 p-4", className)}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-sm font-medium leading-snug">{d.title}</p>
          <p className="mt-1 text-xs leading-relaxed text-muted">{d.reason}</p>
        </div>
        <SeverityBadge severity={d.severity} />
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <Badge tone="neutral" className="mono">
          {d.category.replace(/_/g, " ")}
        </Badge>
        <Badge tone="neutral" className="mono">
          {d.kind}
        </Badge>
        <Badge tone="outline" className="mono">
          confidence {Math.round(d.confidence * 100)}%
        </Badge>
        <Badge tone={d.risk_score >= 75 ? "danger" : d.risk_score >= 50 ? "warn" : "neutral"} className="mono">
          risk {d.risk_score}/100
        </Badge>
        <Badge tone={execTone(d.execution_status)}>{d.execution_status.replace(/_/g, " ")}</Badge>
        {d.blocked && <Badge tone="ok">blocked</Badge>}
      </div>
      {d.recommended.length > 0 && (
        <div className="mt-3">
          <p className="eyebrow mb-1.5 text-[0.5625rem] text-faint">Recommended response</p>
          <div className="flex flex-wrap gap-1.5">
            {d.recommended.map((a, i) => (
              <span key={i} className="rounded-md border border-accent/20 bg-accent/[0.06] px-2 py-0.5 text-[0.6875rem] text-accent">
                {actionLabel(a)}
              </span>
            ))}
          </div>
        </div>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[0.6875rem] text-faint">
        <span title={fmtDate(d.created_at)}>{fmtRelative(d.created_at)}</span>
        {d.user_id && <span className="mono">user {d.user_id}</span>}
        {d.channel_id && <span className="mono">channel {d.channel_id}</span>}
        {d.evidence.length > 0 && (
          <button type="button" onClick={() => setOpen((v) => !v)} className="inline-flex items-center gap-1 text-muted hover:text-fg">
            {d.evidence.length} evidence item{d.evidence.length === 1 ? "" : "s"}
            <ChevronDown className={cn("h-3 w-3 transition-transform", open && "rotate-180")} />
          </button>
        )}
        {showIncidentLink && d.incident_id && (
          <Link href={`/dashboard/incidents/${d.incident_id}`} className="inline-flex items-center gap-1 text-accent hover:underline">
            View incident <ArrowRight className="h-3 w-3" />
          </Link>
        )}
      </div>
      {open && (
        <ul className="mt-2.5 space-y-1.5 border-t border-line pt-2.5">
          {d.evidence.map((e, i) => (
            <li key={i} className="rounded-lg border border-line bg-bg/50 px-2.5 py-2 text-[0.6875rem] leading-relaxed">
              <span className="mono text-accent">{e.kind}</span>
              <span className="text-muted"> — {e.summary}</span>
              {e.data !== undefined && e.data !== null && (
                <pre className="mono mt-1.5 overflow-x-auto whitespace-pre-wrap break-all text-[0.625rem] text-faint">{JSON.stringify(e.data, null, 2)}</pre>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function EventLine({ e, showCategory = true }: { e: EventRow; showCategory?: boolean }) {
  const dot: Record<string, string> = { info: "bg-faint", low: "bg-info", medium: "bg-warn", high: "bg-danger", critical: "bg-danger" };
  return (
    <li className="flex items-start gap-3 py-3">
      <span className="mt-1.5 flex h-4 w-4 shrink-0 items-center justify-center">
        <span className={cn("h-2 w-2 rounded-full", dot[e.severity] ?? "bg-faint", e.severity === "critical" && "ring-2 ring-danger/30")} />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-sm leading-snug">{e.message}</p>
        <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[0.6875rem] text-faint">
          <span title={fmtDate(e.created_at)}>{fmtRelative(e.created_at)}</span>
          {showCategory && <Badge tone="neutral" className="mono">{e.category.replace(/_/g, " ")}</Badge>}
          <span className="mono">{e.event_type}</span>
          {e.user_id && <span className="mono">user {e.user_id}</span>}
          {e.actor_id && e.actor_id !== e.user_id && <span className="mono">actor {e.actor_id}</span>}
          {e.incident_id && (
            <Link href={`/dashboard/incidents/${e.incident_id}`} className="text-accent hover:underline">
              incident
            </Link>
          )}
        </div>
      </div>
      <SeverityBadge severity={e.severity} className="mt-0.5 shrink-0" />
    </li>
  );
}

export function IncidentStatusBadge({ status }: { status: string }) {
  const tone = status === "resolved" || status === "closed" ? "ok" : status === "false_positive" ? "info" : status === "open" ? "danger" : status === "contained" ? "accent" : "warn";
  return <Badge tone={tone}>{status.replace(/_/g, " ")}</Badge>;
}

export function RiskMeter({ score, className }: { score: number; className?: string }) {
  const color = score >= 75 ? "bg-danger" : score >= 50 ? "bg-warn" : score >= 25 ? "bg-info" : "bg-ok";
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-surface-3">
        <div className={cn("h-full rounded-full", color)} style={{ width: `${Math.max(0, Math.min(100, score))}%` }} />
      </div>
      <span className="mono text-xs">{score}</span>
    </div>
  );
}

export function Pagination({
  total,
  limit,
  offset,
  onOffset,
}: {
  total: number;
  limit: number;
  offset: number;
  onOffset: (next: number) => void;
}) {
  if (total <= limit && offset === 0) return null;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(total, offset + limit);
  return (
    <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-3 text-xs text-muted">
      <span className="mono">
        {from}–{to} of {total}
      </span>
      <div className="flex gap-1.5">
        <Button size="sm" variant="outline" disabled={offset <= 0} onClick={() => onOffset(Math.max(0, offset - limit))}>
          <ChevronLeft className="h-3.5 w-3.5" /> Prev
        </Button>
        <Button size="sm" variant="outline" disabled={offset + limit >= total} onClick={() => onOffset(offset + limit)}>
          Next <ChevronRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}

export function IncidentRowItem({ incident }: { incident: IncidentRow }) {
  return (
    <Link
      href={`/dashboard/incidents/${incident.id}`}
      className="flex flex-col gap-2.5 rounded-xl border border-line bg-surface-2/30 p-4 transition-colors hover:border-accent/30 hover:bg-surface-2/60 sm:flex-row sm:items-center"
    >
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={incident.severity} />
          <IncidentStatusBadge status={incident.status} />
          <Badge tone="neutral" className="mono">
            {incident.category.replace(/_/g, " ")}
          </Badge>
        </div>
        <p className="mt-2 text-sm font-medium leading-snug">{incident.title}</p>
        {incident.summary && <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-muted">{incident.summary}</p>}
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[0.6875rem] text-faint">
          <span title={fmtDate(incident.started_at)}>started {fmtRelative(incident.started_at)}</span>
          <span>{incident.detection_count} detection{incident.detection_count === 1 ? "" : "s"}</span>
          <span>{incident.affected_users} affected member{incident.affected_users === 1 ? "" : "s"}</span>
          {incident.assigned_to && <span className="mono">assignee {incident.assigned_to}</span>}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-4 sm:flex-col sm:items-end sm:gap-1">
        <RiskMeter score={incident.risk_score} />
        <span className="mono text-[0.625rem] text-faint">{incident.id.slice(0, 8)}</span>
      </div>
    </Link>
  );
}

/** Optional, read-only AI assistant panel. Calls POST /guilds/:id/ai. */
export function AiAssistant({ guildId, incidentId, className }: { guildId: string; incidentId?: string; className?: string }) {
  const modes = incidentId
    ? [
        { id: "explain_incident", label: "Explain incident" },
        { id: "investigate", label: "Investigation brief" },
        { id: "summarize", label: "Summarize server" },
        { id: "recommend", label: "Recommend changes" },
      ]
    : [
        { id: "summarize", label: "Summarize security situation" },
        { id: "recommend", label: "Recommend improvements" },
        { id: "report", label: "Draft security report" },
        { id: "ask", label: "Ask a question" },
      ];
  const [mode, setMode] = useState(modes[0].id);
  const [question, setQuestion] = useState("");
  const [days, setDays] = useState(14);
  const [answer, setAnswer] = useState<AiAnswer | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [needPlan, setNeedPlan] = useState(false);
  const [loading, setLoading] = useState(false);

  const run = async () => {
    setLoading(true);
    setError(null);
    setNeedPlan(false);
    try {
      const res = await post<AiAnswer>(`/guilds/${guildId}/ai`, {
        mode,
        incident_id: incidentId && (mode === "explain_incident" || mode === "investigate") ? incidentId : undefined,
        question: mode === "ask" ? question : undefined,
        days,
      });
      setAnswer(res);
    } catch (e) {
      if (e instanceof ApiError && e.code === "plan_required") setNeedPlan(true);
      setError(errorMessage(e));
      setAnswer(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Card className={cn("overflow-hidden", className)}>
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4">
        <div className="flex items-start gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-surface-2 text-accent">
            <Sparkles className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm font-semibold">AI security assistant</h3>
            <p className="mt-0.5 text-xs leading-relaxed text-muted">Read-only. Explains and summarises stored records; it cannot execute actions. Optional and plan-gated.</p>
          </div>
        </div>
        <Badge tone="outline" className="gap-1">
          <Bot className="h-3 w-3" /> no tools
        </Badge>
      </div>
      <div className="space-y-3 px-5 py-4">
        <div className="flex flex-wrap items-end gap-2">
          <label className="min-w-[12rem] flex-1 space-y-1.5">
            <span className="block text-xs font-medium">Mode</span>
            <select className="input-base h-9 cursor-pointer" value={mode} onChange={(e) => setMode(e.target.value)}>
              {modes.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.label}
                </option>
              ))}
            </select>
          </label>
          {mode !== "explain_incident" && mode !== "investigate" && (
            <label className="w-28 space-y-1.5">
              <span className="block text-xs font-medium">Window</span>
              <select className="input-base h-9 cursor-pointer" value={days} onChange={(e) => setDays(Number(e.target.value))}>
                {[7, 14, 30].map((d) => (
                  <option key={d} value={d}>
                    {d} days
                  </option>
                ))}
              </select>
            </label>
          )}
          <Button variant="primary" loading={loading} onClick={run} disabled={mode === "ask" && question.trim().length === 0}>
            {loading ? "Thinking…" : "Run assistant"}
          </Button>
        </div>
        {mode === "ask" && (
          <input
            className="input-base h-9"
            placeholder="Ask about your stored security data, e.g. “Which members were quarantined this week?”"
            value={question}
            maxLength={1000}
            onChange={(e) => setQuestion(e.target.value)}
          />
        )}
        {needPlan && (
          <Alert tone="warn" title="Pro plan required">
            The AI security assistant is available on the Pro and Enterprise plans. Plans are assigned by Quadton; see Settings → Plan.
          </Alert>
        )}
        {error && !needPlan && <Alert tone="warn">{error}</Alert>}
        {answer && (
          <div className="rounded-xl border border-line bg-surface-2/40 p-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[0.6875rem] text-faint">
              <span className="mono">model: {answer.model}</span>
              <span className="mono">{fmtDate(answer.generated_at)}</span>
            </div>
            <MarkdownLite text={answer.answer} />
            <p className="mt-3 flex items-start gap-2 border-t border-line pt-3 text-[0.6875rem] leading-relaxed text-faint">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> {answer.disclaimer}
            </p>
          </div>
        )}
        {!answer && !error && !loading && (
          <p className="flex items-center gap-1.5 text-[0.6875rem] text-faint">
            <Spinner className="h-3 w-3" /> The assistant stays disabled until an operator configures GUARD_AI_API_KEY and GUARD_AI_MODEL; otherwise the request returns a clear error.
          </p>
        )}
      </div>
    </Card>
  );
}
