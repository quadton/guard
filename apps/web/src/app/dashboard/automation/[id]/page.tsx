"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, CheckCircle2, Clock, FlaskConical, GitBranch, Play, Plus, Save, Trash2, X, Zap } from "lucide-react";
import { useGuild, useToast } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, Field, Input, LoadError, Modal, PageHeader, Select, Skeleton, Switch, Textarea } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import { del, errorDetails, errorMessage, post, put } from "@/lib/api";
import { fmtDate, fmtDuration, fmtRelative, SEVERITIES, titleCase } from "@/lib/format";
import type { AutomationExecution, AutomationRow, CompareOp, Condition, Severity, TestResult, Workflow, WorkflowAction, WorkflowNode } from "@/lib/types";

// ----------------------------------------------------------------- constants --
const TRIGGERS: Array<{ type: string; label: string; description: string }> = [
  { type: "member_join", label: "Member joins", description: "Fires when a member joins the server, after join tracking and risk scoring." },
  { type: "suspicious_account_join", label: "Suspicious account joins", description: "Fires when a joining account exceeds the account risk threshold (young account, raid join, no avatar, suspicious name)." },
  { type: "raid_detected", label: "Raid detected", description: "Fires when anti-raid raises a raid detection for a join wave." },
  { type: "spam_detected", label: "Spam detected", description: "Fires when anti-spam or AutoMod flags a message as spam." },
  { type: "malicious_link_detected", label: "Malicious link detected", description: "Fires when the anti-phishing engine flags a URL or invite as malicious." },
  { type: "permission_change", label: "Permission change", description: "Fires when a role gains an administrative or dangerous permission." },
  { type: "unauthorized_bot_added", label: "Unauthorized bot added", description: "Fires when a bot that is not on the allowlist joins the server." },
  { type: "verification_failed", label: "Verification failed", description: "Fires when a member fails a verification attempt or times out." },
  { type: "moderation_action", label: "Moderation action performed", description: "Fires when a moderation case is created by a moderator or Guard." },
];

const ACTION_TYPES: Array<{ type: WorkflowAction["type"]; label: string }> = [
  { type: "delete_messages", label: "Delete messages" },
  { type: "warn", label: "Warn member (creates a case)" },
  { type: "timeout", label: "Timeout member" },
  { type: "quarantine", label: "Quarantine member" },
  { type: "notify_admins", label: "Notify administrators" },
  { type: "create_incident", label: "Create incident" },
  { type: "activate_lockdown", label: "Activate lockdown" },
  { type: "require_verification", label: "Require verification" },
  { type: "add_role", label: "Add role" },
  { type: "log", label: "Write log entry" },
];

const CONDITION_TYPES: Array<{ type: Condition["type"]; label: string }> = [
  { type: "account_age_days", label: "Account age (days)" },
  { type: "risk_score", label: "Risk score" },
  { type: "has_role", label: "Member has role" },
  { type: "in_channel", label: "In channel" },
  { type: "severity_at_least", label: "Event severity at least" },
  { type: "previous_offenses", label: "Previous offenses" },
  { type: "field", label: "Event field" },
  { type: "all", label: "All of (AND)" },
  { type: "any", label: "Any of (OR)" },
  { type: "not", label: "Not (negate)" },
];

const NUMERIC_OPS: CompareOp[] = ["eq", "ne", "lt", "lte", "gt", "gte"];
const ALL_OPS: CompareOp[] = ["eq", "ne", "lt", "lte", "gt", "gte", "contains", "not_contains", "in"];

const OP_LABELS: Record<CompareOp, string> = {
  eq: "equals",
  ne: "not equals",
  lt: "less than",
  lte: "less or equal",
  gt: "greater than",
  gte: "greater or equal",
  contains: "contains",
  not_contains: "does not contain",
  in: "is one of",
};

function triggerOf(trigger: AutomationRow["trigger"]): string {
  if (typeof trigger === "string") return trigger;
  return trigger?.type ?? "member_join";
}

function defaultAction(type: WorkflowAction["type"]): WorkflowAction {
  switch (type) {
    case "delete_messages":
      return { type: "delete_messages", count: 1 };
    case "warn":
      return { type: "warn", reason: "" };
    case "timeout":
      return { type: "timeout", minutes: 10 };
    case "quarantine":
      return { type: "quarantine", reason: "" };
    case "notify_admins":
      return { type: "notify_admins", message: "" };
    case "create_incident":
      return { type: "create_incident", title: "" };
    case "activate_lockdown":
      return { type: "activate_lockdown", minutes: 30 };
    case "require_verification":
      return { type: "require_verification" };
    case "add_role":
      return { type: "add_role", role_id: "" };
    case "log":
      return { type: "log", message: "" };
  }
}

function defaultCondition(type: Condition["type"]): Condition {
  switch (type) {
    case "all":
      return { type: "all", conditions: [] };
    case "any":
      return { type: "any", conditions: [] };
    case "not":
      return { type: "not", condition: { type: "risk_score", op: "gte", value: 60 } };
    case "account_age_days":
      return { type: "account_age_days", op: "lt", value: 7 };
    case "risk_score":
      return { type: "risk_score", op: "gte", value: 60 };
    case "has_role":
      return { type: "has_role", role_id: "" };
    case "in_channel":
      return { type: "in_channel", channel_id: "" };
    case "severity_at_least":
      return { type: "severity_at_least", severity: "high" };
    case "previous_offenses":
      return { type: "previous_offenses", op: "gte", value: 2 };
    case "field":
      return { type: "field", path: "event.kind", op: "eq", value: "" };
  }
}

function describeAction(a: WorkflowAction): string {
  switch (a.type) {
    case "delete_messages":
      return `Delete ${a.count ? `up to ${a.count}` : "the triggering"} message${a.count === 1 ? "" : "s"}`;
    case "warn":
      return `Warn member${a.reason ? `: ${a.reason}` : ""}`;
    case "timeout":
      return `Timeout member for ${a.minutes} minute${a.minutes === 1 ? "" : "s"}`;
    case "quarantine":
      return `Quarantine member${a.reason ? `: ${a.reason}` : ""}`;
    case "notify_admins":
      return `Notify administrators: ${a.message || "(empty message)"}`;
    case "create_incident":
      return `Create incident: ${a.title || "(empty title)"}`;
    case "activate_lockdown":
      return `Activate lockdown for ${a.minutes} minute${a.minutes === 1 ? "" : "s"}`;
    case "require_verification":
      return "Require verification";
    case "add_role":
      return `Add role ${a.role_id || "(role id missing)"}`;
    case "log":
      return `Log: ${a.message || "(empty message)"}`;
  }
}

// -------------------------------------------------------------- Action editor --
function ActionEditor({ action, onChange }: { action: WorkflowAction; onChange: (a: WorkflowAction) => void }) {
  const num = (v: string, fallback: number) => {
    const n = Math.trunc(Number(v));
    return Number.isFinite(n) ? n : fallback;
  };
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="Action">
        <Select value={action.type} onChange={(e) => onChange(defaultAction(e.target.value as WorkflowAction["type"]))} aria-label="Action type">
          {ACTION_TYPES.map((a) => (
            <option key={a.type} value={a.type}>
              {a.label}
            </option>
          ))}
        </Select>
      </Field>
      {action.type === "delete_messages" && (
        <Field label="Messages to delete" hint="1–100 recent messages from the same author. Leave empty for the bot default.">
          <Input
            type="number"
            min={1}
            max={100}
            value={action.count ?? ""}
            placeholder="default"
            onChange={(e) => onChange({ type: "delete_messages", count: e.target.value === "" ? null : Math.min(100, Math.max(1, num(e.target.value, 1))) })}
          />
        </Field>
      )}
      {action.type === "warn" && (
        <Field label="Warning reason" hint="Stored in the moderation case. Required.">
          <Input value={action.reason} maxLength={400} placeholder="e.g. Spam is not allowed on this server" onChange={(e) => onChange({ type: "warn", reason: e.target.value })} />
        </Field>
      )}
      {action.type === "timeout" && (
        <Field label="Minutes" hint="Between 1 and 40320 (28 days). Respects Discord hierarchy and role checks.">
          <Input type="number" min={1} max={40320} value={action.minutes} onChange={(e) => onChange({ type: "timeout", minutes: Math.min(40320, Math.max(1, num(e.target.value, 10))) })} />
        </Field>
      )}
      {action.type === "quarantine" && (
        <Field label="Quarantine reason" hint="Shown in the quarantine record and log.">
          <Input value={action.reason} maxLength={400} placeholder="e.g. Suspicious account" onChange={(e) => onChange({ type: "quarantine", reason: e.target.value })} />
        </Field>
      )}
      {action.type === "notify_admins" && (
        <Field label="Message" className="sm:col-span-2" hint="Sent to the server's alert channel when one is configured. Required.">
          <Textarea rows={2} maxLength={1500} value={action.message} placeholder="What administrators should know." onChange={(e) => onChange({ type: "notify_admins", message: e.target.value })} />
        </Field>
      )}
      {action.type === "create_incident" && (
        <Field label="Incident title" hint="A new incident is opened in the incident center unless an open one with this title already exists. Required.">
          <Input value={action.title} maxLength={160} placeholder="e.g. Suspicious account pattern" onChange={(e) => onChange({ type: "create_incident", title: e.target.value })} />
        </Field>
      )}
      {action.type === "activate_lockdown" && (
        <Field label="Minutes" hint="Emergency lockdown duration, 1–1440. Lifts automatically unless extended.">
          <Input type="number" min={1} max={1440} value={action.minutes} onChange={(e) => onChange({ type: "activate_lockdown", minutes: Math.min(1440, Math.max(1, num(e.target.value, 30))) })} />
        </Field>
      )}
      {action.type === "add_role" && (
        <Field label="Role id" hint="Discord role id. The bot can only add roles below its own highest role.">
          <Input className="mono" value={action.role_id} placeholder="Role id" onChange={(e) => onChange({ type: "add_role", role_id: e.target.value.trim() })} />
        </Field>
      )}
      {action.type === "log" && (
        <Field label="Log message" className="sm:col-span-2" hint="Written to the structured event log and the security log channel. Required.">
          <Input value={action.message} maxLength={1000} placeholder="e.g. Phishing strike executed" onChange={(e) => onChange({ type: "log", message: e.target.value })} />
        </Field>
      )}
      {action.type === "require_verification" && (
        <p className="self-end text-xs leading-relaxed text-muted sm:col-span-2">
          Marks the member as requiring verification: the bot creates a pending verification record and sends the configured verification prompt. No additional settings are needed.
        </p>
      )}
    </div>
  );
}

// ----------------------------------------------------------- Condition editor --
function ConditionEditor({ condition, onChange, depth = 0 }: { condition: Condition; onChange: (c: Condition) => void; depth?: number }) {
  const label = depth > 0 ? undefined : "Condition";

  if (condition.type === "all" || condition.type === "any") {
    const list = condition.conditions;
    const setList = (next: Condition[]) => onChange({ type: condition.type, conditions: next } as Condition);
    return (
      <div className="space-y-2.5">
        <Field label={label} className="w-48">
          <Select value={condition.type} onChange={(e) => onChange(defaultCondition(e.target.value as Condition["type"]))} aria-label="Condition type">
            {CONDITION_TYPES.map((c) => (
              <option key={c.type} value={c.type}>
                {c.label}
              </option>
            ))}
          </Select>
        </Field>
        <div className="space-y-2 rounded-xl border border-dashed border-line bg-surface-2/30 p-3">
          {list.length === 0 && <p className="text-xs text-faint">{condition.type === "all" ? "No sub-conditions yet — add at least one. An empty ALL is false." : "No sub-conditions yet — add at least one. An empty ANY is false."}</p>}
          {list.map((sub, i) => (
            <div key={i} className="relative rounded-xl border border-line bg-surface p-3 pr-9">
              <button
                type="button"
                onClick={() => setList(list.filter((_, j) => j !== i))}
                className="absolute right-2 top-2 rounded-md p-1 text-faint hover:bg-surface-2 hover:text-danger"
                aria-label="Remove sub-condition"
              >
                <X className="h-3.5 w-3.5" />
              </button>
              <ConditionEditor condition={sub} onChange={(next) => setList(list.map((x, j) => (j === i ? next : x)))} depth={depth + 1} />
            </div>
          ))}
          {depth < 3 && (
            <Button size="sm" variant="outline" onClick={() => setList([...list, { type: "risk_score", op: "gte", value: 60 }])}>
              <Plus className="h-3.5 w-3.5" /> Add sub-condition
            </Button>
          )}
        </div>
      </div>
    );
  }

  if (condition.type === "not") {
    return (
      <div className="space-y-2.5">
        <Field label={label} className="w-48">
          <Select value={condition.type} onChange={(e) => onChange(defaultCondition(e.target.value as Condition["type"]))} aria-label="Condition type">
            {CONDITION_TYPES.map((c) => (
              <option key={c.type} value={c.type}>
                {c.label}
              </option>
            ))}
          </Select>
        </Field>
        <div className="rounded-xl border border-dashed border-line bg-surface-2/30 p-3">
          {depth < 3 ? (
            <ConditionEditor condition={condition.condition} onChange={(next) => onChange({ type: "not", condition: next })} depth={depth + 1} />
          ) : (
            <p className="text-xs text-faint">Nesting limit reached. Remove a level to edit deeper.</p>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-end gap-2.5">
      <Field label={label} className="w-48">
        <Select value={condition.type} onChange={(e) => onChange(defaultCondition(e.target.value as Condition["type"]))} aria-label="Condition type">
          {CONDITION_TYPES.map((c) => (
            <option key={c.type} value={c.type}>
              {c.label}
            </option>
          ))}
        </Select>
      </Field>

      {condition.type === "account_age_days" && (
        <>
          <Field label="Operator" className="w-32">
            <Select value={condition.op} onChange={(e) => onChange({ type: "account_age_days", op: e.target.value as CompareOp, value: condition.value })}>
              {NUMERIC_OPS.map((op) => (
                <option key={op} value={op}>
                  {OP_LABELS[op]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Days" className="w-28">
            <Input type="number" min={0} value={condition.value} onChange={(e) => onChange({ type: "account_age_days", op: condition.op, value: Math.max(0, Math.trunc(Number(e.target.value)) || 0) })} />
          </Field>
        </>
      )}

      {condition.type === "risk_score" && (
        <>
          <Field label="Operator" className="w-32">
            <Select value={condition.op} onChange={(e) => onChange({ type: "risk_score", op: e.target.value as CompareOp, value: condition.value })}>
              {NUMERIC_OPS.map((op) => (
                <option key={op} value={op}>
                  {OP_LABELS[op]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Score (0–100)" className="w-28">
            <Input type="number" min={0} max={100} value={condition.value} onChange={(e) => onChange({ type: "risk_score", op: condition.op, value: Math.min(100, Math.max(0, Math.trunc(Number(e.target.value)) || 0)) })} />
          </Field>
        </>
      )}

      {condition.type === "previous_offenses" && (
        <>
          <Field label="Operator" className="w-32">
            <Select value={condition.op} onChange={(e) => onChange({ type: "previous_offenses", op: e.target.value as CompareOp, value: condition.value })}>
              {NUMERIC_OPS.map((op) => (
                <option key={op} value={op}>
                  {OP_LABELS[op]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Offenses" className="w-28">
            <Input type="number" min={0} value={condition.value} onChange={(e) => onChange({ type: "previous_offenses", op: condition.op, value: Math.max(0, Math.trunc(Number(e.target.value)) || 0) })} />
          </Field>
        </>
      )}

      {condition.type === "has_role" && (
        <Field label="Role id" className="w-64" hint="The context member must have this role.">
          <Input className="mono" value={condition.role_id} placeholder="Discord role id" onChange={(e) => onChange({ type: "has_role", role_id: e.target.value.trim() })} />
        </Field>
      )}

      {condition.type === "in_channel" && (
        <Field label="Channel id" className="w-64" hint="The event must have happened in this channel.">
          <Input className="mono" value={condition.channel_id} placeholder="Discord channel id" onChange={(e) => onChange({ type: "in_channel", channel_id: e.target.value.trim() })} />
        </Field>
      )}

      {condition.type === "severity_at_least" && (
        <Field label="Severity" className="w-40">
          <Select value={condition.severity} onChange={(e) => onChange({ type: "severity_at_least", severity: e.target.value as Severity })}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {titleCase(s)}
              </option>
            ))}
          </Select>
        </Field>
      )}

      {condition.type === "field" && (
        <>
          <Field label="Field path" className="w-52" hint="Dot path into the automation context, e.g. event.kind or account_age_days.">
            <Input className="mono" value={condition.path} placeholder="event.kind" onChange={(e) => onChange({ type: "field", path: e.target.value, op: condition.op, value: condition.value })} />
          </Field>
          <Field label="Operator" className="w-36">
            <Select value={condition.op} onChange={(e) => onChange({ type: "field", path: condition.path, op: e.target.value as CompareOp, value: condition.value })}>
              {ALL_OPS.map((op) => (
                <option key={op} value={op}>
                  {OP_LABELS[op]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={condition.op === "in" ? "Values (comma separated)" : "Value"} className="min-w-44 flex-1">
            <Input
              value={Array.isArray(condition.value) ? (condition.value as unknown[]).join(", ") : String(condition.value ?? "")}
              placeholder={condition.op === "in" ? "spam, phishing, raid" : "value"}
              onChange={(e) => {
                const raw = e.target.value;
                let value: unknown = raw;
                if (condition.op === "in") value = raw.split(",").map((s) => s.trim()).filter(Boolean);
                else if (raw.trim() !== "" && !Number.isNaN(Number(raw)) && condition.op !== "contains" && condition.op !== "not_contains") value = Number(raw);
                onChange({ type: "field", path: condition.path, op: condition.op, value });
              }}
            />
          </Field>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- Node editor --
function NodeList({
  nodes,
  onChange,
  depth,
  pathLabel,
}: {
  nodes: WorkflowNode[];
  onChange: (next: WorkflowNode[]) => void;
  depth: number;
  pathLabel?: string;
}) {
  const replaceAt = (i: number, next: WorkflowNode) => onChange(nodes.map((n, j) => (j === i ? next : n)));
  const removeAt = (i: number) => onChange(nodes.filter((_, j) => j !== i));

  return (
    <div className="space-y-3">
      {nodes.length === 0 && (
        <div className="rounded-xl border border-dashed border-line bg-surface-2/20 px-4 py-5 text-center">
          <p className="text-xs text-faint">{depth === 0 ? "No blocks yet. Add an action, or a branch to decide between actions." : "Nothing runs in this path. Add blocks to give the branch something to do."}</p>
        </div>
      )}

      {nodes.map((node, i) => {
        if (node.type === "action") {
          return (
            <div key={i} className="rounded-2xl border border-line bg-surface p-4 shadow-subtle">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-accent/12 text-accent">
                    <Play className="h-3.5 w-3.5" />
                  </span>
                  <Badge tone="accent">Action</Badge>
                </div>
                <div className="flex items-center gap-2">
                  <label className="flex items-center gap-2 text-[0.6875rem] text-muted">
                    <Clock className="h-3.5 w-3.5 text-faint" /> Delay before
                    <Input
                      type="number"
                      min={0}
                      max={86400}
                      className="h-8 w-20 text-xs"
                      value={node.delay_seconds}
                      onChange={(e) => replaceAt(i, { type: "action", action: node.action, delay_seconds: Math.min(86400, Math.max(0, Math.trunc(Number(e.target.value)) || 0)) })}
                      aria-label="Delay before this action in seconds"
                    />
                    <span>s</span>
                  </label>
                  <button type="button" onClick={() => removeAt(i)} className="rounded-md p-1.5 text-faint transition-colors hover:bg-surface-2 hover:text-danger" aria-label="Remove action block">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
              <ActionEditor action={node.action} onChange={(action) => replaceAt(i, { type: "action", action, delay_seconds: node.delay_seconds })} />
            </div>
          );
        }
        return (
          <div key={i} className={`rounded-2xl border border-info/25 bg-surface p-4 shadow-subtle ${depth > 0 ? "border-l-2 border-l-info/50" : ""}`}>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-info/12 text-info">
                  <GitBranch className="h-3.5 w-3.5" />
                </span>
                <Badge tone="info">Branch</Badge>
                <span className="text-[0.6875rem] text-faint">if the condition matches, run Then; otherwise run Otherwise</span>
              </div>
              <button type="button" onClick={() => removeAt(i)} className="rounded-md p-1.5 text-faint transition-colors hover:bg-surface-2 hover:text-danger" aria-label="Remove branch block">
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="rounded-xl border border-line bg-surface-2/30 p-3.5">
              <ConditionEditor condition={node.condition} onChange={(condition) => replaceAt(i, { type: "branch", condition, then: node.then, otherwise: node.otherwise })} />
            </div>
            <div className="mt-3 grid gap-3 lg:grid-cols-2">
              <div className="rounded-xl border border-ok/25 bg-ok/[0.03] p-3">
                <p className="eyebrow mb-2 text-[0.5625rem] text-ok">Then · condition is true</p>
                <NodeList nodes={node.then} onChange={(then) => replaceAt(i, { type: "branch", condition: node.condition, then, otherwise: node.otherwise })} depth={depth + 1} />
              </div>
              <div className="rounded-xl border border-line bg-surface-2/25 p-3">
                <p className="eyebrow mb-2 text-[0.5625rem] text-faint">Otherwise · condition is false</p>
                <NodeList nodes={node.otherwise} onChange={(otherwise) => replaceAt(i, { type: "branch", condition: node.condition, then: node.then, otherwise })} depth={depth + 1} />
              </div>
            </div>
          </div>
        );
      })}

      {depth < 4 && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => onChange([...nodes, { type: "action", action: defaultAction("notify_admins"), delay_seconds: 0 }])}>
            <Plus className="h-3.5 w-3.5" /> Add action
          </Button>
          {depth < 3 && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => onChange([...nodes, { type: "branch", condition: { type: "risk_score", op: "gte", value: 60 }, then: [], otherwise: [] }])}
            >
              <GitBranch className="h-3.5 w-3.5" /> Add branch
            </Button>
          )}
        </div>
      )}
      {depth >= 4 && <p className="text-[0.6875rem] text-faint">Maximum nesting depth reached for this path.</p>}
      {pathLabel && <span className="sr-only">{pathLabel}</span>}
    </div>
  );
}

// ------------------------------------------------------------- Execution list --
function ExecutionList({ items }: { items: AutomationExecution[] }) {
  if (items.length === 0) {
    return <p className="px-5 py-6 text-center text-xs text-faint">No executions recorded yet. Save the workflow, then run a dry run or wait for matching events.</p>;
  }
  return (
    <ul className="divide-y divide-line/70">
      {items.map((ex) => (
        <li key={ex.id} className="px-5 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={ex.dry_run ? "info" : ex.status === "succeeded" || ex.status === "success" ? "ok" : ex.status === "failed" || ex.status === "error" ? "danger" : "warn"}>
              {ex.dry_run ? "Dry run" : titleCase(ex.status)}
            </Badge>
            <span className="text-[0.6875rem] text-faint" title={fmtDate(ex.created_at)}>
              {fmtRelative(ex.created_at)}
            </span>
            <span className="mono ml-auto text-[0.625rem] text-faint">{ex.duration_ms} ms</span>
          </div>
          {ex.error && <p className="mt-1.5 whitespace-pre-wrap break-words text-[0.6875rem] leading-relaxed text-danger">{ex.error}</p>}
          {!ex.error && Array.isArray(ex.result?.steps) && (
            <p className="mt-1 text-[0.6875rem] text-faint">
              {(ex.result.steps as unknown[]).length} planned step{(ex.result.steps as unknown[]).length === 1 ? "" : "s"}
              {ex.result.matched === false ? " · not matched" : ""}
            </p>
          )}
        </li>
      ))}
    </ul>
  );
}

// ----------------------------------------------------------------------- Page --
export default function AutomationBuilderPage() {
  const params = useParams<{ id: string }>();
  const rawId = Array.isArray(params?.id) ? params.id[0] : (params?.id ?? "");
  const isNew = rawId === "new";
  const router = useRouter();
  const { guildId, live } = useGuild();
  const { success, failure } = useToast();

  const { data, error, loading, setData } = useApi<{ item: AutomationRow; recent_executions: AutomationExecution[] }>(
    guildId && !isNew ? `/guilds/${guildId}/automations/${rawId}` : null,
    [guildId, rawId, live.version],
  );

  const [loadedFor, setLoadedFor] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [priority, setPriority] = useState("100");
  const [cooldown, setCooldown] = useState("0");
  const [trigger, setTrigger] = useState("member_join");
  const [nodes, setNodes] = useState<WorkflowNode[]>([]);
  const [dirty, setDirty] = useState(false);

  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<{ message: string; details: string[] } | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const [ctxAge, setCtxAge] = useState("3");
  const [ctxRisk, setCtxRisk] = useState("70");
  const [ctxSeverity, setCtxSeverity] = useState<Severity>("high");
  const [ctxOffenses, setCtxOffenses] = useState("0");
  const [ctxRoles, setCtxRoles] = useState("");
  const [ctxChannel, setCtxChannel] = useState("");
  const [ctxEvent, setCtxEvent] = useState("");
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const [testNote, setTestNote] = useState<string | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  useEffect(() => {
    if (isNew) {
      if (loadedFor !== "new") {
        setLoadedFor("new");
        setName("");
        setDescription("");
        setEnabled(true);
        setPriority("100");
        setCooldown("0");
        setTrigger("member_join");
        setNodes([]);
        setDirty(false);
        setSaveError(null);
        setTest(null);
      }
      return;
    }
    if (data && loadedFor !== data.item.id) {
      const it = data.item;
      setLoadedFor(it.id);
      setName(it.name);
      setDescription(it.description);
      setEnabled(it.enabled);
      setPriority(String(it.priority));
      setCooldown(String(it.cooldown_seconds));
      setTrigger(triggerOf(it.trigger));
      setNodes(it.definition?.nodes ?? []);
      setDirty(false);
      setSaveError(null);
      setTest(null);
    }
  }, [isNew, data, loadedFor]);

  if (!guildId) return null;

  const touchNodes = (next: WorkflowNode[]) => {
    setNodes(next);
    setDirty(true);
  };
  const mark = () => setDirty(true);

  const validateLocal = (): string | null => {
    if (!name.trim()) return "Give the workflow a name.";
    if (name.trim().length > 100) return "The name must be at most 100 characters.";
    if (description.length > 500) return "The description must be at most 500 characters.";
    if (nodes.length === 0) return "Add at least one action or branch before saving.";
    const p = Number(priority);
    if (!Number.isFinite(p) || p < -1000 || p > 1000) return "Priority must be a number between -1000 and 1000.";
    const c = Number(cooldown);
    if (!Number.isFinite(c) || c < 0 || c > 86400) return "Cooldown must be a number between 0 and 86400 seconds.";
    return null;
  };

  const save = async () => {
    setSaveError(null);
    const local = validateLocal();
    if (local) {
      setSaveError({ message: local, details: [] });
      return;
    }
    setSaving(true);
    const payload = {
      name: name.trim(),
      description: description.trim(),
      enabled,
      priority: Math.trunc(Number(priority)),
      cooldown_seconds: Math.trunc(Number(cooldown)),
      trigger: { type: trigger },
      definition: { nodes } as Workflow,
    };
    try {
      if (isNew) {
        const res = await post<{ item: AutomationRow }>(`/guilds/${guildId}/automations`, payload);
        setLoadedFor(res.item.id);
        setDirty(false);
        success("Workflow created", enabled ? "It is enabled and will run on matching events." : "It is saved but paused until you enable it.");
        router.push(`/dashboard/automation/${res.item.id}`);
      } else {
        const res = await put<{ item: AutomationRow }>(`/guilds/${guildId}/automations/${rawId}`, payload);
        setData((prev) => (prev ? { ...prev, item: res.item } : prev));
        setDirty(false);
        success("Workflow saved", "Changes apply to new events immediately.");
      }
    } catch (e) {
      setSaveError({ message: errorMessage(e), details: errorDetails(e) });
      failure("Workflow was not saved", e);
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    setDeleting(true);
    setDeleteError(null);
    try {
      await del(`/guilds/${guildId}/automations/${rawId}`);
      success("Workflow deleted");
      router.push("/dashboard/automation");
    } catch (e) {
      setDeleteError(errorMessage(e));
      failure("Workflow was not deleted", e);
    } finally {
      setDeleting(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    setTestError(null);
    setTestNote(null);
    setTest(null);
    let event: unknown = {};
    if (ctxEvent.trim()) {
      try {
        event = JSON.parse(ctxEvent);
      } catch {
        setTestError("Event payload is not valid JSON.");
        setTesting(false);
        return;
      }
    }
    const context = {
      account_age_days: ctxAge.trim() === "" ? null : Math.max(0, Math.trunc(Number(ctxAge)) || 0),
      risk_score: Math.min(100, Math.max(0, Math.trunc(Number(ctxRisk)) || 0)),
      severity: ctxSeverity,
      previous_offenses: Math.max(0, Math.trunc(Number(ctxOffenses)) || 0),
      user_roles: ctxRoles.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
      channel_id: ctxChannel.trim() || null,
      event,
    };
    try {
      if (!isNew && !dirty) {
        const res = await post<TestResult>(`/guilds/${guildId}/automations/${rawId}/test`, { context });
        setTest(res);
        if (res.execution) {
          setData((prev) => (prev ? { ...prev, recent_executions: [res.execution as AutomationExecution, ...prev.recent_executions].slice(0, 10) } : prev));
        }
        setTestNote("Dry run recorded in the execution history. No real action was taken.");
      } else {
        const res = await post<TestResult>(`/guilds/${guildId}/automations/test`, { trigger, definition: { nodes }, context });
        setTest(res);
        setTestNote(!isNew ? "The current unsaved draft was tested. Save, then test again to record a dry run." : "Draft test only — nothing is recorded until the workflow is saved.");
      }
      success("Dry run complete");
    } catch (e) {
      const details = errorDetails(e);
      setTestError(details.length > 0 ? `${errorMessage(e)} ${details.join(" ")}` : errorMessage(e));
      failure("Dry run failed", e);
    } finally {
      setTesting(false);
    }
  };

  const triggerInfo = TRIGGERS.find((t) => t.type === trigger);
  const showFetchError = !isNew && error && !data;
  const showLoading = !isNew && loading && !data;
  const title = name.trim() || (isNew ? "New workflow" : "Automation");
  const executions = data?.recent_executions ?? [];

  return (
    <>
      <div className="mb-4">
        <Link href="/dashboard/automation" className="inline-flex items-center gap-1.5 text-xs text-muted transition-colors hover:text-fg">
          <ArrowLeft className="h-3.5 w-3.5" /> All workflows
        </Link>
      </div>
      <PageHeader
        eyebrow="Automation builder"
        title={title}
        description={
          isNew
            ? "Build a workflow from scratch. It starts disabled-by-default only if you turn it off below; test it before enabling."
            : `Priority ${priority} · cooldown ${fmtDuration(Number(cooldown) || 0)} · updated ${data ? fmtRelative(data.item.updated_at) : "—"}`
        }
        actions={
          <>
            {dirty && <Badge tone="warn">Unsaved changes</Badge>}
            {!isNew && (
              <Button variant="ghost" size="sm" onClick={() => { setDeleteOpen(true); setDeleteError(null); }}>
                <Trash2 className="h-3.5 w-3.5" /> Delete
              </Button>
            )}
            <Button variant="primary" size="sm" loading={saving} onClick={save}>
              <Save className="h-3.5 w-3.5" /> {isNew ? "Create workflow" : "Save changes"}
            </Button>
          </>
        }
      />

      {showFetchError && <LoadError className="mb-5" message={error ?? "Could not load this workflow."} />}
      {showLoading && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
          <Card className="p-5"><Skeleton className="h-64 w-full" /></Card>
          <Card className="p-5"><Skeleton className="h-64 w-full" /></Card>
        </div>
      )}
      {!showFetchError && !showLoading && (
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
          {/* ---------------------------------------------------------- canvas */}
          <div className="min-w-0 space-y-5">
            {saveError && (
              <Alert tone="danger" title={saveError.message}>
                {saveError.details.length > 0 && (
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {saveError.details.map((d, i) => (
                      <li key={i}>{d}</li>
                    ))}
                  </ul>
                )}
              </Alert>
            )}

            <Card className="overflow-hidden">
              <CardHeader
                title="Workflow canvas"
                description="Blocks run from top to bottom. A branch evaluates its condition and runs either the Then or the Otherwise blocks. Delays pause before the following action; branch conditions never delay."
                icon={<GitBranch className="h-4 w-4" />}
                actions={
                  <Badge tone="neutral">
                    {triggerInfo?.label ?? titleCase(trigger)}
                  </Badge>
                }
              />
              <div className="p-4 sm:p-5">
                <NodeList nodes={nodes} onChange={touchNodes} depth={0} />
              </div>
              <div className="border-t border-line bg-surface-2/30 px-5 py-3 text-[0.6875rem] leading-relaxed text-faint">
                Actions execute through the bot&apos;s normal authorization: Discord role hierarchy, bot permissions, protected members and policy checks all still apply. A failed step is reported in the execution history and never silently retried into a destructive loop.
              </div>
            </Card>
          </div>

          {/* ---------------------------------------------------------- sidebar */}
          <div className="min-w-0 space-y-5">
            <Card className="overflow-hidden">
              <CardHeader title="Workflow settings" description="Identity, trigger and rate control." icon={<Zap className="h-4 w-4" />} />
              <div className="space-y-4 p-5">
                <Field label="Name" hint="Shown in the workflow list and execution history. 1–100 characters.">
                  <Input value={name} maxLength={100} placeholder="e.g. Hold new accounts" onChange={(e) => { setName(e.target.value); mark(); }} />
                </Field>
                <Field label="Description (optional)" hint="At most 500 characters.">
                  <Textarea rows={2} maxLength={500} value={description} placeholder="What this workflow is for." onChange={(e) => { setDescription(e.target.value); mark(); }} />
                </Field>
                <Field label="Trigger" hint={triggerInfo?.description}>
                  <Select value={trigger} onChange={(e) => { setTrigger(e.target.value); mark(); }}>
                    {TRIGGERS.map((t) => (
                      <option key={t.type} value={t.type}>
                        {t.label}
                      </option>
                    ))}
                  </Select>
                </Field>
                <div className="flex items-center justify-between rounded-xl border border-line bg-surface-2/30 px-3.5 py-3">
                  <div>
                    <p className="text-sm font-medium">Enabled</p>
                    <p className="mt-0.5 text-xs text-muted">Disabled workflows never run. Dry-run tests still work.</p>
                  </div>
                  <Switch checked={enabled} onChange={(v) => { setEnabled(v); mark(); }} label="Enabled" />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Priority" hint="−1000 to 1000. Lower runs first.">
                    <Input type="number" min={-1000} max={1000} value={priority} onChange={(e) => { setPriority(e.target.value); mark(); }} />
                  </Field>
                  <Field label="Cooldown (seconds)" hint="0 to 86400. Minimum gap per member between runs.">
                    <Input type="number" min={0} max={86400} value={cooldown} onChange={(e) => { setCooldown(e.target.value); mark(); }} />
                  </Field>
                </div>
                <p className="text-[0.6875rem] leading-relaxed text-faint">
                  Cooldown is enforced per guild, workflow and member by the bot: after a real execution for a member, the workflow is skipped for that member until the cooldown passes. Dry runs never consume the cooldown.
                </p>
              </div>
            </Card>

            <Card className="overflow-hidden">
              <CardHeader title="Test mode" description="Dry-run the workflow against a simulated context. Nothing is executed in Discord." icon={<FlaskConical className="h-4 w-4" />} />
              <div className="space-y-3.5 p-5">
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Account age (days)" hint="Empty = unknown">
                    <Input type="number" min={0} value={ctxAge} onChange={(e) => setCtxAge(e.target.value)} />
                  </Field>
                  <Field label="Risk score (0–100)">
                    <Input type="number" min={0} max={100} value={ctxRisk} onChange={(e) => setCtxRisk(e.target.value)} />
                  </Field>
                  <Field label="Severity">
                    <Select value={ctxSeverity} onChange={(e) => setCtxSeverity(e.target.value as Severity)}>
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>
                          {titleCase(s)}
                        </option>
                      ))}
                    </Select>
                  </Field>
                  <Field label="Previous offenses">
                    <Input type="number" min={0} value={ctxOffenses} onChange={(e) => setCtxOffenses(e.target.value)} />
                  </Field>
                </div>
                <Field label="Member role ids (optional)" hint="Separated by commas or spaces.">
                  <Input className="mono text-xs" value={ctxRoles} placeholder="123456789012345678, 987654321098765432" onChange={(e) => setCtxRoles(e.target.value)} />
                </Field>
                <Field label="Channel id (optional)">
                  <Input className="mono text-xs" value={ctxChannel} placeholder="Discord channel id" onChange={(e) => setCtxChannel(e.target.value)} />
                </Field>
                <Field label="Event payload (optional JSON)" hint='Available to "Event field" conditions under event.*, e.g. {"kind":"spam"}.'>
                  <Textarea rows={2} className="mono text-xs" value={ctxEvent} placeholder='{"kind":"spam"}' onChange={(e) => setCtxEvent(e.target.value)} />
                </Field>
                <Button variant="secondary" className="w-full" loading={testing} onClick={runTest}>
                  <FlaskConical className="h-3.5 w-3.5" /> Run dry-run test
                </Button>
                <p className="text-[0.6875rem] leading-relaxed text-faint">
                  {!isNew && !dirty
                    ? "The saved workflow is tested and the dry run is stored in its execution history."
                    : isNew
                      ? "The unsaved draft is tested. Nothing is stored."
                      : "Your unsaved draft is tested. Save first to record a dry run in the history."}
                </p>

                {testError && <Alert tone="danger">{testError}</Alert>}
                {test && (
                  <div className="space-y-2.5 rounded-xl border border-line bg-surface-2/30 p-3.5">
                    <div className="flex items-center gap-2">
                      {test.matched ? (
                        <Badge tone="ok">
                          <CheckCircle2 className="h-3 w-3" /> Matched · {test.steps.length} step{test.steps.length === 1 ? "" : "s"}
                        </Badge>
                      ) : (
                        <Badge tone="neutral">Not matched · nothing would run</Badge>
                      )}
                      <span className="mono ml-auto text-[0.625rem] text-faint">trigger {test.trigger}</span>
                    </div>
                    {test.steps.length > 0 && (
                      <ol className="space-y-2">
                        {test.steps.map((s, i) => (
                          <li key={i} className="rounded-lg border border-line bg-surface px-3 py-2">
                            <p className="text-xs font-medium">{describeAction(s.action)}</p>
                            <p className="mt-0.5 text-[0.625rem] text-faint">
                              step {i + 1} · {s.branch_path} · {s.delay_seconds > 0 ? `runs after ${s.delay_seconds}s delay` : "no delay"}
                            </p>
                          </li>
                        ))}
                      </ol>
                    )}
                    {testNote && <p className="text-[0.6875rem] leading-relaxed text-faint">{testNote}</p>}
                  </div>
                )}
              </div>
            </Card>

            {!isNew && (
              <Card className="overflow-hidden">
                <CardHeader title="Recent executions" description="Last 10 runs of this workflow, including dry runs." icon={<Clock className="h-4 w-4" />} />
                <ExecutionList items={executions} />
              </Card>
            )}

            {isNew && (
              <Card className="p-5">
                <p className="text-xs leading-relaxed text-muted">
                  New to workflows? Start from a tested template on the{" "}
                  <Link href="/dashboard/automation" className="text-accent underline underline-offset-2">
                    workflows page
                  </Link>{" "}
                  and adapt it here. Templates create paused workflows with a trigger, conditions and actions already wired.
                </p>
              </Card>
            )}
          </div>
        </div>
      )}

      <Modal
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        title="Delete this workflow?"
        description={`“${title}” and its execution history will be removed. This cannot be undone.`}
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeleteOpen(false)}>
              Cancel
            </Button>
            <Button variant="danger" loading={deleting} onClick={remove}>
              <Trash2 className="h-4 w-4" /> Delete workflow
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {deleteError && <Alert tone="danger">{deleteError}</Alert>}
          <Alert tone="warn" title="The workflow stops running immediately">
            Steps that are already in progress are not undone. The action is recorded in the audit trail as <span className="mono">automation.deleted</span>.
          </Alert>
        </div>
      </Modal>
    </>
  );
}
