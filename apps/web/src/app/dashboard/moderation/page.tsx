"use client";

import { useState } from "react";
import Link from "next/link";
import { Gavel, MessageSquarePlus, Plus, Scale, Search, UserSearch, X } from "lucide-react";
import { useGuild, useToast } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, Field, Input, LoadError, Modal, PageHeader, Select, SeverityBadge, Skeleton, Tabs, Textarea } from "@/components/ui";
import { DaysToggle, DetectionCard, Pagination, RiskMeter } from "@/components/dashboard/ui";
import { useApi, useDebounced } from "@/lib/hooks";
import { errorMessage, get, patch, post } from "@/lib/api";
import { fmtDate, fmtRelative, MOD_ACTIONS, titleCase } from "@/lib/format";
import type { AppealRow, CaseNote, CaseRow, DetectionRow, EventRow, MemberLookup, MemberSnapshot, ModActorStat, Page } from "@/lib/types";

type TabKey = "cases" | "active" | "appeals" | "members" | "analytics";

function caseStatusTone(status: string): "ok" | "warn" | "danger" | "neutral" | "info" {
  if (status === "resolved" || status === "closed") return "ok";
  if (status === "open") return "warn";
  if (status === "appealed") return "info";
  return "neutral";
}

// --------------------------------------------------------------------- Cases --
function CaseDetailModal({ guildId, caseId, onClose, onChanged }: { guildId: string; caseId: string; onClose: () => void; onChanged: () => void }) {
  const { success, failure } = useToast();
  const { data, error, loading, reload, setData } = useApi<{ case: CaseRow; notes: CaseNote[] }>(`/guilds/${guildId}/cases/${caseId}`, [guildId, caseId]);
  const [note, setNote] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const c = data?.case;
  const saveNote = async () => {
    if (!note.trim()) return;
    setBusy("note");
    setActionError(null);
    try {
      const res = await post<{ note: CaseNote }>(`/guilds/${guildId}/cases/${caseId}/notes`, { content: note.trim() });
      setData((prev) => (prev ? { ...prev, notes: [...prev.notes, res.note] } : prev));
      setNote("");
      success("Note added");
    } catch (e) {
      setActionError(errorMessage(e));
      failure("Note was not added", e);
    } finally {
      setBusy(null);
    }
  };

  const saveStatus = async (next: string) => {
    if (!c || !next) return;
    setBusy("status");
    setActionError(null);
    try {
      const res = await patch<{ case: CaseRow }>(`/guilds/${guildId}/cases/${caseId}`, { status: next });
      setData((prev) => (prev ? { ...prev, case: res.case } : prev));
      setStatus("");
      success("Case status updated", `Case #${res.case.case_number} is now ${res.case.status}.`);
      onChanged();
    } catch (e) {
      setActionError(errorMessage(e));
      failure("Case status was not updated", e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Modal open onClose={onClose} title={c ? `Case #${c.case_number} · ${titleCase(c.action)}` : "Case"} description={c ? `Target ${c.target_username ?? c.target_id} · created ${fmtDate(c.created_at)}` : undefined} size="lg">
      {error && <Alert tone="danger">{error}</Alert>}
      {loading && !data && (
        <div className="space-y-3">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-24 w-full" />
        </div>
      )}
      {c && data && (
        <div className="space-y-5">
          {actionError && <Alert tone="danger">{actionError}</Alert>}
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={caseStatusTone(c.status)}>{titleCase(c.status)}</Badge>
            <Badge tone="neutral" className="mono">action: {c.action}</Badge>
            {c.expires_at && <Badge tone="outline">expires {fmtDate(c.expires_at)}</Badge>}
            <Badge tone="outline">previous offenses: {c.previous_offenses}</Badge>
          </div>
          <dl className="grid grid-cols-2 gap-x-5 gap-y-3 text-sm sm:grid-cols-3">
            <div>
              <dt className="eyebrow text-[0.5625rem] text-faint">Target</dt>
              <dd className="mono mt-0.5 break-all text-xs">{c.target_id}</dd>
            </div>
            <div>
              <dt className="eyebrow text-[0.5625rem] text-faint">Moderator</dt>
              <dd className="mono mt-0.5 break-all text-xs">{c.moderator_id}</dd>
            </div>
            <div>
              <dt className="eyebrow text-[0.5625rem] text-faint">Duration</dt>
              <dd className="mono mt-0.5 text-xs">{c.duration_seconds != null ? `${c.duration_seconds}s` : "—"}</dd>
            </div>
            <div>
              <dt className="eyebrow text-[0.5625rem] text-faint">Case id</dt>
              <dd className="mono mt-0.5 break-all text-xs">{c.id}</dd>
            </div>
            <div>
              <dt className="eyebrow text-[0.5625rem] text-faint">Created</dt>
              <dd className="mt-0.5 text-xs">{fmtDate(c.created_at)}</dd>
            </div>
          </dl>
          <div>
            <p className="eyebrow mb-1.5 text-[0.5625rem] text-faint">Reason</p>
            <p className="whitespace-pre-wrap rounded-xl border border-line bg-surface-2/40 p-3.5 text-sm leading-relaxed">{c.reason || "No reason recorded."}</p>
          </div>
          <div>
            <p className="eyebrow mb-1.5 text-[0.5625rem] text-faint">Evidence</p>
            <pre className="scroll-slim mono max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-line bg-surface-2/40 p-3.5 text-[0.6875rem] leading-relaxed text-muted">
              {typeof c.evidence === "string" ? c.evidence : JSON.stringify(c.evidence, null, 2)}
            </pre>
          </div>

          <div className="flex flex-wrap items-end gap-2 rounded-xl border border-line bg-surface-2/30 p-3.5">
            <Field label="Update status" className="w-48">
              <Select value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">Keep “{c.status}”</option>
                {["open", "resolved", "appealed", "closed"].filter((s) => s !== c.status).map((s) => (
                  <option key={s} value={s}>
                    {titleCase(s)}
                  </option>
                ))}
              </Select>
            </Field>
            <Button variant="secondary" loading={busy === "status"} disabled={!status} onClick={() => saveStatus(status)}>
              Update status
            </Button>
          </div>

          <div>
            <p className="eyebrow mb-2 text-[0.5625rem] text-faint">Moderator notes · {data.notes.length}</p>
            {data.notes.length === 0 ? (
              <p className="text-xs text-faint">No notes yet. Notes are visible in the dashboard and stored with the case.</p>
            ) : (
              <ul className="space-y-2">
                {data.notes.map((n) => (
                  <li key={n.id} className="rounded-xl border border-line bg-surface-2/30 px-3.5 py-2.5">
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">{n.content}</p>
                    <p className="mt-1.5 text-[0.625rem] text-faint">
                      {fmtDate(n.created_at)} · <span className="mono">author {n.author_id}</span>
                    </p>
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-3 flex items-end gap-2">
              <Field label="Add a note" className="flex-1">
                <Textarea rows={2} maxLength={2000} placeholder="Investigation detail, context, follow-up…" value={note} onChange={(e) => setNote(e.target.value)} />
              </Field>
              <Button variant="primary" loading={busy === "note"} disabled={!note.trim()} onClick={saveNote}>
                <MessageSquarePlus className="h-3.5 w-3.5" /> Add note
              </Button>
            </div>
          </div>
        </div>
      )}
      {!loading && !c && !error && <EmptyState title="Case not found" />}
      <div className="mt-4 text-center">
        <button type="button" onClick={reload} className="text-[0.6875rem] text-faint hover:text-fg">
          Refresh case
        </button>
      </div>
    </Modal>
  );
}

function NewCaseModal({ guildId, onClose, onCreated }: { guildId: string; onClose: () => void; onCreated: () => void }) {
  const { success, failure } = useToast();
  const [action, setAction] = useState("warn");
  const [targetId, setTargetId] = useState("");
  const [targetUsername, setTargetUsername] = useState("");
  const [reason, setReason] = useState("");
  const [duration, setDuration] = useState("");
  const [evidence, setEvidence] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<string | null>(null);

  const submit = async () => {
    setError(null);
    setFieldError(null);
    if (!/^\d{5,25}$/.test(targetId.trim())) {
      setFieldError("Enter a valid Discord user id (digits only).");
      return;
    }
    if (["ban"].includes(action) && !reason.trim()) {
      setFieldError("A reason is required for bans by the moderation policy.");
      return;
    }
    setBusy(true);
    try {
      const res = await post<{ case: CaseRow }>(`/guilds/${guildId}/cases`, {
        action,
        target_id: targetId.trim(),
        target_username: targetUsername.trim() || null,
        reason: reason.trim(),
        duration_seconds: duration.trim() === "" ? null : Math.max(0, parseInt(duration, 10) || 0),
        evidence: evidence.trim() ? evidence.trim() : [],
      });
      success(`Case #${res.case.case_number} recorded`, "The case is stored in Guard. Discord enforcement happens through the bot commands.");
      onCreated();
      onClose();
    } catch (e) {
      setError(errorMessage(e));
      failure("Case was not recorded", e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title="Record a moderation case"
      description="Cases created here are stored in Guard's database for your records. They do not enforce an action in Discord — use the bot's /moderation commands for that."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={submit} disabled={!targetId.trim()}>
            Record case
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {fieldError && <Alert tone="warn">{fieldError}</Alert>}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Action">
            <Select value={action} onChange={(e) => setAction(e.target.value)}>
              {MOD_ACTIONS.map((a) => (
                <option key={a} value={a}>
                  {titleCase(a)}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Target user id" hint="Discord snowflake, digits only.">
            <Input className="mono" value={targetId} placeholder="e.g. 123456789012345678" onChange={(e) => setTargetId(e.target.value)} />
          </Field>
          <Field label="Target username (optional)">
            <Input value={targetUsername} maxLength={100} onChange={(e) => setTargetUsername(e.target.value)} />
          </Field>
          <Field label="Duration in seconds (optional)" hint="Used for timeout, ban and quarantine records.">
            <Input type="number" min={0} max={31536000} value={duration} placeholder="e.g. 3600" onChange={(e) => setDuration(e.target.value)} />
          </Field>
        </div>
        <Field label="Reason" hint="At most 1000 characters.">
          <Textarea rows={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="What happened and why this action was taken." />
        </Field>
        <Field label="Evidence (optional)" hint="Free text or JSON — stored with the case and shown to moderators.">
          <Textarea rows={2} className="mono text-xs" value={evidence} onChange={(e) => setEvidence(e.target.value)} placeholder='e.g. ["message screenshot id"] or {"message_id": "..."}' />
        </Field>
      </div>
    </Modal>
  );
}

function CasesTab({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const [status, setStatus] = useState("");
  const [action, setAction] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [newOpen, setNewOpen] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const q = useDebounced(search, 300);
  const LIMIT = 15;

  const params = new URLSearchParams();
  if (status) params.set("status", status);
  if (action) params.set("action", action);
  if (q.trim()) params.set("search", q.trim());
  params.set("limit", String(LIMIT));
  params.set("offset", String(offset));

  const { data, error, loading, reload } = useApi<{ cases: Page<CaseRow> }>(`/guilds/${guildId}/cases?${params.toString()}`, [guildId, liveVersion, status, action, q, offset]);
  const items = data?.cases.items ?? [];

  return (
    <>
      <Card className="mb-4 p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input className="pl-9" placeholder="Search case number, user id, username or reason…" value={search} onChange={(e) => { setSearch(e.target.value); setOffset(0); }} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select className="w-36" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
              <option value="">All statuses</option>
              {["open", "resolved", "appealed", "closed"].map((s) => (
                <option key={s} value={s}>
                  {titleCase(s)}
                </option>
              ))}
            </Select>
            <Select className="w-40" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }}>
              <option value="">All actions</option>
              {MOD_ACTIONS.map((a) => (
                <option key={a} value={a}>
                  {titleCase(a)}
                </option>
              ))}
            </Select>
            <Button variant="primary" onClick={() => setNewOpen(true)}>
              <Plus className="h-4 w-4" /> New case
            </Button>
          </div>
        </div>
      </Card>

      {error && !data && <LoadError className="mb-4" message={error} onRetry={reload} />}

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <EmptyState icon={<Gavel className="h-5 w-5" />} title="No cases found" description="Moderation actions taken with Guard's bot commands create cases automatically. You can also record a case manually." action={<Button variant="outline" size="sm" onClick={() => setNewOpen(true)}>Record a case</Button>} />
        ) : (
          <div className="scroll-slim overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-sm">
              <thead>
                <tr className="border-b border-line text-[0.6875rem] uppercase tracking-wide text-faint">
                  <th className="px-4 py-3 font-medium">Case</th>
                  <th className="px-4 py-3 font-medium">Action</th>
                  <th className="px-4 py-3 font-medium">Target</th>
                  <th className="px-4 py-3 font-medium">Reason</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {items.map((c) => (
                  <tr key={c.id} onClick={() => setSelected(c.id)} className="cursor-pointer transition-colors hover:bg-surface-2/50">
                    <td className="mono px-4 py-3 text-xs">#{c.case_number}</td>
                    <td className="px-4 py-3">
                      <Badge tone="neutral">{titleCase(c.action)}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <p className="text-xs font-medium">{c.target_username || "—"}</p>
                      <p className="mono text-[0.625rem] text-faint">{c.target_id}</p>
                    </td>
                    <td className="max-w-[18rem] px-4 py-3">
                      <p className="line-clamp-2 text-xs text-muted">{c.reason || "—"}</p>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={caseStatusTone(c.status)}>{titleCase(c.status)}</Badge>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-muted">{fmtRelative(c.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && <Pagination total={data.cases.total} limit={LIMIT} offset={offset} onOffset={setOffset} />}
      </Card>

      {newOpen && <NewCaseModal guildId={guildId} onClose={() => setNewOpen(false)} onCreated={reload} />}
      {selected && <CaseDetailModal guildId={guildId} caseId={selected} onClose={() => setSelected(null)} onChanged={reload} />}
    </>
  );
}

// -------------------------------------------------------------------- Active --
function ActiveTab({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const { data, error, loading, reload } = useApi<{ items: CaseRow[] }>(`/guilds/${guildId}/moderation/active`, [guildId, liveVersion]);
  if (error && !data) return <LoadError message={error} onRetry={reload} />;
  if (loading && !data) return <Card className="p-5"><Skeleton className="h-32 w-full" /></Card>;
  const items = data?.items ?? [];
  return (
    <Card className="overflow-hidden">
      <CardHeader title={`Active punishments · ${items.length}`} description="Open timeout, ban and quarantine cases whose duration has not expired." />
      {items.length === 0 ? (
        <EmptyState icon={<Scale className="h-5 w-5" />} title="No active punishments" description="Open timeout, ban and quarantine cases appear here until they expire or are marked resolved." />
      ) : (
        <ul className="divide-y divide-line/70">
          {items.map((c) => (
            <li key={c.id} className="flex flex-wrap items-center gap-3 px-5 py-3.5">
              <Badge tone="warn">{titleCase(c.action)}</Badge>
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium">
                  {c.target_username || "Member"} <span className="mono text-xs font-normal text-faint">{c.target_id}</span>
                </p>
                <p className="mt-0.5 line-clamp-1 text-xs text-muted">{c.reason || "No reason recorded"}</p>
              </div>
              <div className="text-right text-[0.6875rem] text-faint">
                <p className="mono">case #{c.case_number}</p>
                <p>{c.expires_at ? `expires ${fmtDate(c.expires_at)}` : "no expiry set"}</p>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

// ------------------------------------------------------------------- Appeals --
function AppealsTab({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const { success, failure } = useToast();
  const [status, setStatus] = useState("pending");
  const [offset, setOffset] = useState(0);
  const [resolving, setResolving] = useState<AppealRow | null>(null);
  const [decision, setDecision] = useState<"accepted" | "denied">("accepted");
  const [resolution, setResolution] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const LIMIT = 15;
  const params = new URLSearchParams();
  if (status) params.set("status", status);
  params.set("limit", String(LIMIT));
  params.set("offset", String(offset));
  const { data, error, loading, reload } = useApi<{ appeals: Page<AppealRow> }>(`/guilds/${guildId}/appeals?${params.toString()}`, [guildId, liveVersion, status, offset]);
  const items = data?.appeals.items ?? [];

  const resolve = async () => {
    if (!resolving) return;
    setBusy(true);
    setErr(null);
    try {
      await post(`/guilds/${guildId}/appeals/${resolving.id}/resolve`, { decision, resolution: resolution.trim() });
      success(`Appeal ${decision}`, "The decision is recorded with the appeal and written to the event log.");
      setResolving(null);
      setResolution("");
      reload();
    } catch (e) {
      setErr(errorMessage(e));
      failure("Appeal was not resolved", e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Card className="mb-4 flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex items-center gap-2">
          {["pending", "accepted", "denied", ""].map((s) => (
            <button
              key={s || "all"}
              type="button"
              onClick={() => { setStatus(s); setOffset(0); }}
              className={`rounded-lg px-3 py-1.5 text-xs transition-colors ${status === s ? "bg-surface-3 font-medium text-fg" : "text-muted hover:text-fg"}`}
            >
              {s ? titleCase(s) : "All"}
            </button>
          ))}
        </div>
        <p className="text-[0.6875rem] text-faint">Members submit appeals with the bot command <span className="mono">/appeals submit</span>.</p>
      </Card>
      {error && !data && <LoadError className="mb-4" message={error} onRetry={reload} />}
      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="space-y-3 p-5">{Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-16 w-full" />)}</div>
        ) : items.length === 0 ? (
          <EmptyState title={status === "pending" ? "No pending appeals" : "No appeals found"} description="When a member appeals a moderation case, it appears here for review." />
        ) : (
          <ul className="divide-y divide-line/70">
            {items.map((ap) => (
              <li key={ap.id} className="space-y-2 px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={ap.status === "pending" ? "warn" : ap.status === "accepted" ? "ok" : "danger"}>{titleCase(ap.status)}</Badge>
                  <span className="text-sm font-medium">{ap.username || "Member"}</span>
                  <span className="mono text-[0.6875rem] text-faint">user {ap.user_id}</span>
                  {ap.case_id && <span className="mono text-[0.6875rem] text-faint">case {ap.case_id.slice(0, 8)}</span>}
                  <span className="ml-auto text-[0.6875rem] text-faint">{fmtRelative(ap.created_at)}</span>
                </div>
                <p className="whitespace-pre-wrap rounded-lg border border-line bg-surface-2/40 px-3.5 py-2.5 text-sm leading-relaxed text-muted">{ap.reason}</p>
                {ap.resolution && (
                  <p className="text-xs leading-relaxed text-muted">
                    <span className="font-medium text-fg">Resolution:</span> {ap.resolution} <span className="text-faint">· {ap.resolved_at ? fmtDate(ap.resolved_at) : ""}</span>
                  </p>
                )}
                {ap.status === "pending" && (
                  <div className="flex gap-2">
                    <Button size="sm" variant="primary" onClick={() => { setResolving(ap); setDecision("accepted"); setResolution(""); setErr(null); }}>
                      Accept
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => { setResolving(ap); setDecision("denied"); setResolution(""); setErr(null); }}>
                      Deny
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        {data && <Pagination total={data.appeals.total} limit={LIMIT} offset={offset} onOffset={setOffset} />}
      </Card>

      {resolving && (
        <Modal
          open
          onClose={() => setResolving(null)}
          title={decision === "accepted" ? "Accept appeal" : "Deny appeal"}
          description={`Appeal from ${resolving.username || resolving.user_id}. Resolving records the decision in Guard; adjust any punishment in Discord separately.`}
          footer={
            <>
              <Button variant="ghost" onClick={() => setResolving(null)}>
                Cancel
              </Button>
              <Button variant={decision === "accepted" ? "primary" : "danger"} loading={busy} onClick={resolve}>
                {decision === "accepted" ? "Accept appeal" : "Deny appeal"}
              </Button>
            </>
          }
        >
          <div className="space-y-4">
            {err && <Alert tone="danger">{err}</Alert>}
            <div className="flex gap-2">
              <button type="button" onClick={() => setDecision("accepted")} className={`flex-1 rounded-xl border px-3 py-2.5 text-sm ${decision === "accepted" ? "border-accent/50 bg-accent/10 text-fg" : "border-line text-muted"}`}>
                Accept
              </button>
              <button type="button" onClick={() => setDecision("denied")} className={`flex-1 rounded-xl border px-3 py-2.5 text-sm ${decision === "denied" ? "border-danger/50 bg-danger/10 text-fg" : "border-line text-muted"}`}>
                Deny
              </button>
            </div>
            <Field label="Resolution notes (optional)" hint="Shared with the moderation record; at most 2000 characters.">
              <Textarea rows={3} maxLength={2000} value={resolution} onChange={(e) => setResolution(e.target.value)} placeholder={decision === "accepted" ? "Why the appeal is accepted and what happens next." : "Why the appeal is denied."} />
            </Field>
          </div>
        </Modal>
      )}
    </>
  );
}

// ------------------------------------------------------------------- Members --
function MembersTab({ guildId }: { guildId: string }) {
  const [query, setQuery] = useState("");
  const q = useDebounced(query, 300);
  const [selected, setSelected] = useState<string | null>(null);
  const search = useApi<{ members: MemberSnapshot[] }>(guildId && q.trim() ? `/guilds/${guildId}/members?q=${encodeURIComponent(q.trim())}&limit=20` : null, [guildId, q]);
  const lookup = useApi<MemberLookup>(guildId && selected ? `/guilds/${guildId}/members/${selected}` : null, [guildId, selected]);

  return (
    <div className="grid gap-5 xl:grid-cols-[1fr_1.3fr]">
      <div>
        <Card className="mb-4 p-4">
          <div className="relative">
            <UserSearch className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input className="pl-9" placeholder="Search members by username, display name or user id…" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          <p className="mt-2 text-[0.6875rem] leading-relaxed text-faint">Searches Guard&apos;s member snapshots, which are recorded as members join or interact with the bot. A member who joined before Guard was added may not have a snapshot yet.</p>
        </Card>
        <Card className="overflow-hidden">
          {!q.trim() && <EmptyState icon={<UserSearch className="h-5 w-5" />} title="Search for a member" description="Look up a username or user id to see their snapshot, cases, detections and offenses in the escalation window." />}
          {q.trim() && search.loading && !search.data && <div className="space-y-2 p-4"><Skeleton className="h-12 w-full" /><Skeleton className="h-12 w-full" /></div>}
          {search.data && search.data.members.length === 0 && <EmptyState title="No members matched" description="Try a different username or paste the full Discord user id." />}
          {search.data && search.data.members.length > 0 && (
            <ul className="divide-y divide-line/70">
              {search.data.members.map((m) => (
                <li key={m.user_id}>
                  <button type="button" onClick={() => setSelected(m.user_id)} className={`flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-2/50 ${selected === m.user_id ? "bg-surface-2/70" : ""}`}>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">{m.display_name || m.username}</p>
                      <p className="mono truncate text-[0.625rem] text-faint">@{m.username} · {m.user_id}</p>
                    </div>
                    <RiskMeter score={m.risk_score} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div>
        {!selected && (
          <Card>
            <EmptyState icon={<Search className="h-5 w-5" />} title="Select a member" description="Choose a search result to see moderation history, active punishments and recent detections." />
          </Card>
        )}
        {selected && lookup.error && !lookup.data && <LoadError message={lookup.error} onRetry={lookup.reload} />}
        {selected && lookup.loading && !lookup.data && <Card className="p-5"><Skeleton className="h-64 w-full" /></Card>}
        {selected && lookup.data && (
          <div className="space-y-5">
            <Card className="overflow-hidden">
              <CardHeader
                title={
                  <span className="flex flex-wrap items-center gap-2">
                    {lookup.data.snapshot?.display_name || lookup.data.snapshot?.username || "Member"}
                    <Badge tone={lookup.data.offenses_in_window >= 2 ? "danger" : lookup.data.offenses_in_window === 1 ? "warn" : "ok"}>
                      {lookup.data.offenses_in_window} offense{lookup.data.offenses_in_window === 1 ? "" : "s"} in {lookup.data.escalation_window_days}d
                    </Badge>
                  </span>
                }
                description={<span className="mono break-all">{lookup.data.user_id}</span>}
                actions={lookup.data.snapshot ? <RiskMeter score={lookup.data.snapshot.risk_score} /> : undefined}
              />
              <div className="grid gap-4 p-5 sm:grid-cols-2">
                {lookup.data.snapshot ? (
                  <>
                    <div>
                      <p className="eyebrow text-[0.5625rem] text-faint">Risk band</p>
                      <p className="mt-1 text-sm capitalize">{lookup.data.snapshot.risk_band}</p>
                    </div>
                    <div>
                      <p className="eyebrow text-[0.5625rem] text-faint">Joined</p>
                      <p className="mt-1 text-sm">{fmtDate(lookup.data.snapshot.joined_at)}</p>
                    </div>
                    <div>
                      <p className="eyebrow text-[0.5625rem] text-faint">Account created</p>
                      <p className="mt-1 text-sm">{lookup.data.snapshot.account_created_at ? fmtDate(lookup.data.snapshot.account_created_at) : "—"}</p>
                    </div>
                    <div>
                      <p className="eyebrow text-[0.5625rem] text-faint">Last seen</p>
                      <p className="mt-1 text-sm">{fmtRelative(lookup.data.snapshot.last_seen_at)}</p>
                    </div>
                  </>
                ) : (
                  <p className="text-xs text-muted sm:col-span-2">No member snapshot is stored for this user id. History below comes from cases, detections and events.</p>
                )}
              </div>
              {lookup.data.active_punishments.length > 0 && (
                <div className="border-t border-line bg-warn/[0.04] px-5 py-3.5">
                  <p className="eyebrow mb-2 text-[0.5625rem] text-warn">Active punishments</p>
                  <div className="flex flex-wrap gap-2">
                    {lookup.data.active_punishments.map((c) => (
                      <Badge key={c.id} tone="warn">
                        {titleCase(c.action)} · #{c.case_number} {c.expires_at ? `· expires ${fmtDate(c.expires_at)}` : ""}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </Card>

            <Card className="overflow-hidden">
              <CardHeader title={`Cases · ${lookup.data.cases.total}`} description="Moderation history for this member." />
              {lookup.data.cases.items.length === 0 ? (
                <EmptyState title="No cases" description="This member has no moderation cases." />
              ) : (
                <ul className="divide-y divide-line/70">
                  {lookup.data.cases.items.map((c) => (
                    <li key={c.id} className="flex flex-wrap items-center gap-2 px-5 py-3">
                      <span className="mono text-xs text-faint">#{c.case_number}</span>
                      <Badge tone="neutral">{titleCase(c.action)}</Badge>
                      <Badge tone={caseStatusTone(c.status)}>{titleCase(c.status)}</Badge>
                      <span className="min-w-0 flex-1 truncate text-xs text-muted">{c.reason || "No reason"}</span>
                      <span className="text-[0.6875rem] text-faint">{fmtRelative(c.created_at)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <Card className="overflow-hidden">
              <CardHeader title={`Detections · ${lookup.data.detections.total}`} description="Recent security detections involving this member." />
              <div className="space-y-2.5 p-4">
                {lookup.data.detections.items.length === 0 ? (
                  <EmptyState icon={<Search className="h-5 w-5" />} title="No detections" description="Guard has not flagged this member." />
                ) : (
                  lookup.data.detections.items.map((d: DetectionRow) => <DetectionCard key={d.id} d={d} />)
                )}
              </div>
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ Analytics --
function ModAnalyticsTab({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const [days, setDays] = useState(30);
  const { data, error, loading, reload } = useApi<{ days: number; total_cases: number; moderator_stats: ModActorStat[]; by_action: Array<{ action: string; count: number }> }>(
    `/guilds/${guildId}/moderation/analytics?days=${days}`,
    [guildId, liveVersion, days],
  );
  if (error && !data) return <LoadError message={error} onRetry={reload} />;
  if (loading && !data) return <Card className="p-5"><Skeleton className="h-48 w-full" /></Card>;
  const d = data;
  const max = Math.max(...(d?.moderator_stats ?? []).map((s) => s.count), 1);
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted">
          <span className="mono text-lg font-semibold text-fg">{d?.total_cases ?? 0}</span> cases in the last {d?.days ?? days} days
        </p>
        <DaysToggle value={days} onChange={setDays} options={[7, 14, 30, 90]} />
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <Card className="overflow-hidden">
          <CardHeader title="Moderator activity" description="Cases created per moderator and action." />
          <div className="space-y-3 p-5">
            {(d?.moderator_stats.length ?? 0) === 0 && <EmptyState title="No moderation activity" description="No cases were recorded in this window." />}
            {d?.moderator_stats.map((s) => (
              <div key={`${s.moderator_id}:${s.action}`} className="flex items-center gap-3">
                <span className="mono w-36 shrink-0 truncate text-xs" title={s.moderator_id}>{s.moderator_id}</span>
                <Badge tone="neutral">{titleCase(s.action)}</Badge>
                <div className="h-2 flex-1 overflow-hidden rounded-full bg-surface-3">
                  <div className="h-full rounded-full bg-accent" style={{ width: `${(s.count / max) * 100}%` }} />
                </div>
                <span className="mono w-8 text-right text-xs">{s.count}</span>
              </div>
            ))}
          </div>
        </Card>
        <Card className="overflow-hidden">
          <CardHeader title="Actions by type" description="Which moderation actions were used." />
          <div className="p-5">
            {(d?.by_action.length ?? 0) === 0 ? (
              <EmptyState title="No actions recorded" description="Action breakdown appears once cases exist." />
            ) : (
              <div className="grid grid-cols-2 gap-2.5">
                {d?.by_action.map((a) => (
                  <div key={a.action} className="flex items-center justify-between rounded-xl border border-line bg-surface-2/40 px-3.5 py-2.5">
                    <span className="text-sm">{titleCase(a.action)}</span>
                    <span className="mono text-sm font-semibold">{a.count}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------- Page --
export default function ModerationPage() {
  const { guildId, live } = useGuild();
  const [tab, setTab] = useState<TabKey>("cases");
  if (!guildId) return null;

  return (
    <>
      <PageHeader
        eyebrow="Moderation Center"
        title="Moderation Center"
        description="Member lookup, moderation history, case management, active punishments, appeals, notes, evidence and moderator analytics."
        actions={
          <Link href="/dashboard/protection?module=moderation">
            <Button variant="outline" size="sm">
              Escalation settings
            </Button>
          </Link>
        }
      />
      <div className="mb-5">
        <Tabs
          tabs={[
            { id: "cases", label: "Cases" },
            { id: "active", label: "Active punishments" },
            { id: "appeals", label: "Appeals" },
            { id: "members", label: "Member lookup" },
            { id: "analytics", label: "Moderator analytics" },
          ]}
          value={tab}
          onChange={(v) => setTab(v as TabKey)}
        />
      </div>
      {tab === "cases" && <CasesTab guildId={guildId} liveVersion={live.version} />}
      {tab === "active" && <ActiveTab guildId={guildId} liveVersion={live.version} />}
      {tab === "appeals" && <AppealsTab guildId={guildId} liveVersion={live.version} />}
      {tab === "members" && <MembersTab guildId={guildId} />}
      {tab === "analytics" && <ModAnalyticsTab guildId={guildId} liveVersion={live.version} />}
    </>
  );
}
