"use client";

import { useEffect, useState } from "react";
import { Braces, RotateCcw, Save, ShieldCheck } from "lucide-react";
import { useGuild, useToast } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, LoadError, PageHeader, Skeleton, StatusDot, Switch, Tabs } from "@/components/ui";
import { PolicyFields } from "@/components/dashboard/policy-forms";
import { useApi } from "@/lib/hooks";
import { errorDetails, errorMessage, put } from "@/lib/api";
import type { PolicyDetail, PolicySummary } from "@/lib/types";

const MODULES: Array<{ key: string; label: string; blurb: string }> = [
  { key: "antiraid", label: "Anti-Raid", blurb: "Detect coordinated join waves, young-account raids, bot waves and churn — and contain them." },
  { key: "antinuke", label: "Anti-Nuke", blurb: "Correlate audit-log entries per actor and contain destructive administrative activity." },
  { key: "antispam", label: "Anti-Spam", blurb: "Floods, duplicates, mentions, emoji, invites, links, attachments and caps — with repeat-offender escalation." },
  { key: "automod", label: "AutoMod", blurb: "Word, phrase and regex rules, scam keywords, slurs, domain lists and name rules with a rule tester." },
  { key: "verification", label: "Verification", blurb: "Button, image CAPTCHA and progressive verification with a live prompt preview." },
  { key: "phishing", label: "Anti-Phishing", blurb: "Lookalike domains, punycode, URL tricks, shorteners, scam patterns and optional reputation providers." },
  { key: "impersonation", label: "Anti-Impersonation", blurb: "Protect real owners, admins and support identities against exact and lookalike names." },
  { key: "antibot", label: "Anti-Bot", blurb: "Unauthorized bot additions, dangerous permission combinations and allowlists." },
  { key: "account_security", label: "Account Security", blurb: "Explainable risk scoring from available Discord signals — a signal, never proof." },
  { key: "moderation", label: "Moderation", blurb: "Escalation steps, DM notices, ban safeguards and duplicate-action guard." },
];

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

function PolicyEditor({ guildId, policyKey, onSaved, liveVersion, enabledHint }: { guildId: string; policyKey: string; onSaved: () => void; liveVersion: number; enabledHint?: boolean }) {
  const { success, failure } = useToast();
  const state = useApi<PolicyDetail>(`/guilds/${guildId}/policies/${policyKey}`, [guildId, policyKey, liveVersion]);
  const [draft, setDraft] = useState<Record<string, any> | null>(null);
  const [dirty, setDirty] = useState(false);
  const [mode, setMode] = useState<"form" | "json">("form");
  const [jsonText, setJsonText] = useState("");
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveDetails, setSaveDetails] = useState<string[]>([]);

  useEffect(() => {
    if (state.data && !dirty) {
      setDraft(clone(state.data.policy));
      setJsonText(JSON.stringify(state.data.policy, null, 2));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.data]);

  const meta = MODULES.find((m) => m.key === policyKey);
  const label = state.data?.label ?? meta?.label ?? policyKey;
  const blurb = meta?.blurb ?? "";

  const set = (patch: Record<string, any>) => {
    setDraft((d) => (d ? { ...d, ...patch } : d));
    setDirty(true);
  };

  const toJson = () => {
    if (!draft) return;
    setJsonText(JSON.stringify(draft, null, 2));
    setJsonError(null);
    setMode("json");
  };

  const toForm = () => {
    try {
      const parsed = JSON.parse(jsonText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("The policy must be a JSON object.");
      if (JSON.stringify(parsed) !== JSON.stringify(draft)) {
        setDraft(parsed);
        setDirty(true);
      }
      setJsonError(null);
      setMode("form");
    } catch (e) {
      setJsonError(e instanceof Error ? e.message : "Invalid JSON");
    }
  };

  const revert = () => {
    if (!state.data) return;
    setDraft(clone(state.data.policy));
    setJsonText(JSON.stringify(state.data.policy, null, 2));
    setDirty(false);
    setSaveError(null);
    setSaveDetails([]);
    setJsonError(null);
  };

  const save = async () => {
    let payload: Record<string, any> | null = draft;
    if (mode === "json") {
      try {
        payload = JSON.parse(jsonText);
      } catch (e) {
        setJsonError(e instanceof Error ? e.message : "Invalid JSON");
        return;
      }
    }
    if (!payload) return;
    setSaving(true);
    setSaveError(null);
    setSaveDetails([]);
    setJsonError(null);
    try {
      const res = await put<PolicyDetail>(`/guilds/${guildId}/policies/${policyKey}`, payload);
      state.setData(res);
      setDraft(clone(res.policy));
      setJsonText(JSON.stringify(res.policy, null, 2));
      setDirty(false);
      success(`${res.label} policy saved`, res.enabled ? "The change applies to the bot immediately." : "The policy is saved in a disabled state.");
      onSaved();
    } catch (e) {
      setSaveError(errorMessage(e));
      setSaveDetails(errorDetails(e));
      failure("Policy was not saved", e);
    } finally {
      setSaving(false);
    }
  };

  if (state.error && !state.data) return <LoadError message={state.error} onRetry={state.reload} />;
  if (!draft) {
    return (
      <Card className="overflow-hidden">
        <div className="border-b border-line px-5 py-4">
          <Skeleton className="h-5 w-40" />
          <Skeleton className="mt-2 h-3 w-72" />
        </div>
        <div className="grid gap-4 p-5 sm:grid-cols-2">
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-16 w-full" />
          ))}
        </div>
      </Card>
    );
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            {label} <Badge tone={draft.enabled ? "ok" : "neutral"}>{draft.enabled ? "Enabled" : "Disabled"}</Badge>
            {dirty && <Badge tone="warn">Unsaved changes</Badge>}
          </span>
        }
        description={blurb}
        actions={
          <>
            <label className="mr-1 flex cursor-pointer items-center gap-2 text-xs text-muted">
              <Switch checked={!!draft.enabled} onChange={(v) => set({ enabled: v })} label={`Enable ${label}`} />
              {draft.enabled ? "On" : "Off"}
            </label>
            <Button size="sm" variant="outline" onClick={mode === "form" ? toJson : toForm}>
              <Braces className="h-3.5 w-3.5" /> {mode === "form" ? "JSON" : "Form"}
            </Button>
            <Button size="sm" variant="ghost" onClick={revert} disabled={!dirty || saving}>
              <RotateCcw className="h-3.5 w-3.5" /> Revert
            </Button>
            <Button size="sm" variant="primary" loading={saving} onClick={save} disabled={!dirty && mode === "form"}>
              <Save className="h-3.5 w-3.5" /> Save changes
            </Button>
          </>
        }
      />

      {state.data?.updated_at && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line bg-surface-2/30 px-5 py-2.5 text-[0.6875rem] text-faint">
          <span>Last updated {new Date(state.data.updated_at).toLocaleString("en-GB", { timeZone: "UTC", dateStyle: "medium", timeStyle: "short" })} UTC</span>
          {state.data.updated_by && <span className="mono">by {state.data.updated_by}</span>}
          <span className="ml-auto">Server-side validation and plan limits apply when you save.</span>
        </div>
      )}

      {(saveError || saveDetails.length > 0 || jsonError) && (
        <div className="space-y-2 border-b border-line px-5 py-4">
          {(saveError || jsonError) && (
            <Alert tone="danger" title={jsonError && !saveError ? "JSON is not valid" : "The policy could not be saved"}>
              {saveError || jsonError}
            </Alert>
          )}
          {saveDetails.length > 0 && (
            <Alert tone="warn" title="Validation details">
              <ul className="mt-1 list-disc pl-4">
                {saveDetails.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            </Alert>
          )}
        </div>
      )}

      {enabledHint && !draft.enabled && (
        <div className="border-b border-line px-5 py-3">
          <Alert tone="info">This module is configured but currently disabled. Switch it on above and save to let the bot enforce it.</Alert>
        </div>
      )}

      {mode === "json" ? (
        <div className="p-5">
          <p className="mb-2 text-xs leading-relaxed text-muted">
            Raw policy JSON. Discord IDs are strings. Saving runs the same typed validation as the form; unknown or out-of-range values are rejected with details.
          </p>
          <textarea
            className="input-base scroll-slim mono min-h-[420px] resize-y text-xs leading-relaxed"
            spellCheck={false}
            value={jsonText}
            onChange={(e) => {
              setJsonText(e.target.value);
              setDirty(true);
              setJsonError(null);
            }}
          />
        </div>
      ) : (
        <PolicyFields policyKey={policyKey} p={draft} set={set} guildId={guildId} />
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-surface-2/30 px-5 py-3 text-[0.6875rem] text-faint">
        <span className="flex items-center gap-1.5">
          <ShieldCheck className="h-3.5 w-3.5 text-accent" /> Policy changes are validated server-side, written to the event log and broadcast to connected dashboards.
        </span>
        <span className="mono">key: {policyKey}</span>
      </div>
    </Card>
  );
}

export default function ProtectionPage() {
  const { guildId, detail, live, refreshDetail } = useGuild();
  const [moduleKey, setModuleKey] = useState("antiraid");
  const policies = useApi<{ policies: PolicySummary[] }>(guildId ? `/guilds/${guildId}/policies` : null, [guildId, live.version]);

  useEffect(() => {
    const m = new URLSearchParams(window.location.search).get("module");
    if (m && MODULES.some((x) => x.key === m)) setModuleKey(m);
  }, []);

  if (!guildId) return null;

  const select = (k: string) => {
    setModuleKey(k);
    const url = new URL(window.location.href);
    url.searchParams.set("module", k);
    window.history.replaceState(null, "", url.toString());
  };

  const enabledOf = (key: string) => policies.data?.policies.find((p) => p.key === key)?.enabled;

  return (
    <>
      <PageHeader
        eyebrow="Protection"
        title="Protection configuration"
        description="Ten protection policies enforced by the Rust engine. Changes are validated against typed schemas, range rules and your plan before they take effect."
        actions={
          detail ? (
            <Badge tone="accent" className="h-7 px-2.5 text-xs">
              {detail.plan.label} plan · retention {detail.plan.limits.max_retention_days} days
            </Badge>
          ) : undefined
        }
      />

      {policies.error && !policies.data && <LoadError className="mb-5" message={policies.error} onRetry={policies.reload} />}

      <div className="mb-4 lg:hidden">
        <Tabs tabs={MODULES.map((m) => ({ id: m.key, label: m.label }))} value={moduleKey} onChange={select} />
      </div>

      <div className="grid gap-5 lg:grid-cols-[220px_1fr]">
        <aside className="hidden lg:block">
          <nav className="sticky top-24 space-y-0.5" aria-label="Protection modules">
            <p className="eyebrow mb-2 px-2.5 text-[0.5625rem] text-faint">Modules</p>
            {MODULES.map((m) => {
              const en = enabledOf(m.key);
              const active = m.key === moduleKey;
              return (
                <button
                  key={m.key}
                  type="button"
                  onClick={() => select(m.key)}
                  className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm transition-colors ${active ? "bg-surface-2 font-medium text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg"}`}
                >
                  {en === undefined ? <span className="h-2 w-2 rounded-full bg-line" /> : <StatusDot tone={en ? "ok" : "muted"} />}
                  <span className="flex-1 truncate">{m.label}</span>
                </button>
              );
            })}
            <div className="mt-4 rounded-xl border border-line bg-surface/50 p-3 text-[0.6875rem] leading-relaxed text-muted">
              <p className="font-medium text-fg">How thresholds work</p>
              <p className="mt-1">Detectors raise a detection with evidence and confidence. Only actions authorised by the policy and permitted by Discord execute.</p>
            </div>
          </nav>
        </aside>

        <div className="min-w-0">
          <PolicyEditor key={moduleKey} guildId={guildId} policyKey={moduleKey} onSaved={() => { refreshDetail(); policies.reload(); }} liveVersion={live.version} />
        </div>
      </div>
    </>
  );
}
