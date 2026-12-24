"use client";

import { useEffect, useState } from "react";
import { Bell, CreditCard, Database, Download, Link2, Palette, Plus, Save, Shield, ShieldAlert, SlidersHorizontal, Trash2, UserCheck } from "lucide-react";
import { ACCENTS, useGuild, useSession, useTheme, useToast } from "@/components/providers";
import { Alert, Badge, Button, Card, CardHeader, Checkbox, EmptyState, Field, Input, LoadError, Modal, PageHeader, Select, Skeleton, Switch, Textarea, ToggleRow } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import { del, downloadBlob, errorMessage, post, put, saveBlob } from "@/lib/api";
import { EXEMPTION_SYSTEMS, fmtDate, fmtRelative, titleCase } from "@/lib/format";
import type { BillingInfo, ExemptionRow, GuildSettings, ProtectedResource, ThreatOverview, TrustedAdmin } from "@/lib/types";

const SECTIONS = [
  { id: "logging", label: "General & logging", icon: SlidersHorizontal },
  { id: "trusted", label: "Trusted admins", icon: UserCheck },
  { id: "protected", label: "Protected resources", icon: Shield },
  { id: "exemptions", label: "Exemptions", icon: ShieldAlert },
  { id: "intel", label: "Threat intelligence", icon: Link2 },
  { id: "plan", label: "Plan & billing", icon: CreditCard },
  { id: "data", label: "Export & deletion", icon: Database },
];

function ErrorLine({ error }: { error: string | null }) {
  if (!error) return null;
  return <Alert tone="danger" className="mb-4">{error}</Alert>;
}

// ----------------------------------------------------------- General settings --
function GeneralSettings({ guildId, onSaved }: { guildId: string; onSaved: () => void }) {
  const { success, failure } = useToast();
  const { detail, refreshDetail } = useGuild();
  const { setAccent } = useTheme();
  const [draft, setDraft] = useState<GuildSettings | null>(null);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (detail?.settings && !dirty) setDraft(JSON.parse(JSON.stringify(detail.settings)) as GuildSettings);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detail?.settings]);

  if (!detail || !draft) return <Skeleton className="h-72 w-full rounded-2xl" />;
  const limits = detail.plan.limits;

  const set = (patch: Partial<GuildSettings>) => {
    setDraft((d) => (d ? { ...d, ...patch } : d));
    setDirty(true);
    if (patch.accent_color) setAccent(patch.accent_color);
  };
  const setNotif = (key: keyof GuildSettings["notifications"], v: boolean) => {
    setDraft((d) => (d ? { ...d, notifications: { ...d.notifications, [key]: v } } : d));
    setDirty(true);
  };
  const normId = (v: string) => {
    const t = v.trim();
    return t === "" ? null : t;
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await put<{ settings: GuildSettings; updated_at: string }>(`/guilds/${guildId}/settings`, draft);
      setDraft(JSON.parse(JSON.stringify(res.settings)) as GuildSettings);
      setDirty(false);
      success("Server settings saved", "Logging channels, retention and preferences are updated.");
      refreshDetail();
      onSaved();
    } catch (e) {
      setError(errorMessage(e));
      failure("Settings were not saved", e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card id="logging" className="scroll-mt-24 overflow-hidden">
      <CardHeader
        title="General & logging"
        description="Discord log destinations, timezone, accent colour, notification preferences and data retention."
        actions={
          <>
            <Button variant="ghost" size="sm" disabled={!dirty || saving} onClick={() => { setDraft(JSON.parse(JSON.stringify(detail.settings))); setDirty(false); setError(null); setAccent(detail.settings.accent_color); }}>
              Revert
            </Button>
            <Button variant="primary" size="sm" loading={saving} disabled={!dirty} onClick={save}>
              <Save className="h-3.5 w-3.5" /> Save settings
            </Button>
          </>
        }
      />
      <div className="p-5">
        <ErrorLine error={error} />
        <div className="grid gap-5 sm:grid-cols-2">
          <Field label="Security log channel id" hint="Channel that receives human-readable security log embeds. Leave empty to disable Discord log embeds.">
            <Input className="mono" value={draft.log_channel_id ?? ""} placeholder="Discord channel id" onChange={(e) => set({ log_channel_id: normId(e.target.value) })} />
          </Field>
          <Field label="Alert channel id" hint="Channel for urgent administrator alerts (raids, nukes, unauthorized bots).">
            <Input className="mono" value={draft.alert_channel_id ?? ""} placeholder="Discord channel id" onChange={(e) => set({ alert_channel_id: normId(e.target.value) })} />
          </Field>
          <Field label="Timezone" hint="IANA name, e.g. UTC or Europe/Berlin. Used in reports and scheduling.">
            <Input value={draft.timezone} onChange={(e) => set({ timezone: e.target.value })} placeholder="UTC" />
          </Field>
          <Field label="Language / locale" hint="Language code such as en or de. Stored for Guard messages.">
            <Input value={draft.locale} maxLength={10} onChange={(e) => set({ locale: e.target.value })} placeholder="en" />
          </Field>
          <Field label="Data retention" hint={`Days to keep events, detections, incidents, executions, verification records and audit logs. Your plan allows up to ${limits.max_retention_days} days.`}>
            <div className="flex items-center gap-2">
              <Input type="number" min={1} max={limits.max_retention_days} value={draft.retention_days} onChange={(e) => set({ retention_days: Math.max(1, parseInt(e.target.value || "1", 10) || 1) })} className="w-32" />
              <span className="text-xs text-muted">days · max {limits.max_retention_days}</span>
            </div>
          </Field>
          <div>
            <p className="mb-1.5 flex items-center gap-1.5 text-xs font-medium"><Palette className="h-3.5 w-3.5 text-faint" /> Dashboard accent</p>
            <div className="flex flex-wrap gap-2">
              {ACCENTS.map((a) => (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => set({ accent_color: a.id })}
                  className={`flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors ${draft.accent_color === a.id ? "border-accent/60 bg-surface-2 text-fg" : "border-line text-muted hover:text-fg"}`}
                  aria-pressed={draft.accent_color === a.id}
                >
                  <span className="h-3.5 w-3.5 rounded-full border border-black/20" style={{ background: a.swatch }} />
                  {a.label}
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-[0.6875rem] text-faint">Saved with your server settings and applied immediately for everyone who opens this server.</p>
          </div>
        </div>

        <div className="mt-6 border-t border-line pt-2">
          <p className="mb-1 mt-3 flex items-center gap-1.5 text-xs font-medium"><Bell className="h-3.5 w-3.5 text-faint" /> Dashboard notifications</p>
          <p className="text-[0.6875rem] text-faint">Stored preferences for notification delivery. In-app notifications for incidents are generated when incidents are opened.</p>
          <div className="mt-2 divide-y divide-line/70">
            <ToggleRow title="Incidents" description="Notify when a new security incident is opened." checked={draft.notifications.incidents} onChange={(v) => setNotif("incidents", v)} />
            <ToggleRow title="Raids" description="Notify when a raid is detected." checked={draft.notifications.raids} onChange={(v) => setNotif("raids", v)} />
            <ToggleRow title="Nukes" description="Notify when destructive administrative activity is contained." checked={draft.notifications.nukes} onChange={(v) => setNotif("nukes", v)} />
            <ToggleRow title="Verification" description="Notify about verification escalation events." checked={draft.notifications.verifications} onChange={(v) => setNotif("verifications", v)} />
            <ToggleRow title="Automations" description="Notify when an automation fails." checked={draft.notifications.automations} onChange={(v) => setNotif("automations", v)} />
            <ToggleRow title="Weekly digest" description="Reserved for a scheduled weekly summary." checked={draft.notifications.weekly_digest} onChange={(v) => setNotif("weekly_digest", v)} />
          </div>
        </div>
      </div>
    </Card>
  );
}

// ------------------------------------------------------------- Trusted admins --
function TrustedSection({ guildId }: { guildId: string }) {
  const { success, failure } = useToast();
  const { me } = useSession();
  const user = me?.user ?? null;
  const { data, error, loading, reload } = useApi<{ items: TrustedAdmin[] }>(`/guilds/${guildId}/trusted`, [guildId]);
  const [userId, setUserId] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const add = async (idToAdd?: string) => {
    const target = (idToAdd ?? userId).trim();
    if (!/^\d{5,25}$/.test(target)) {
      setFormError("Enter a Discord user id (digits only).");
      return;
    }
    setBusy("add");
    setFormError(null);
    try {
      await post(`/guilds/${guildId}/trusted`, { user_id: target, note: idToAdd ? "" : note.trim() });
      setUserId("");
      setNote("");
      success("Trusted administrator added", "Anti-nuke will never treat this member's actions as nuke activity.");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not add trusted administrator", e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (id: string) => {
    setBusy(id);
    setFormError(null);
    try {
      await del(`/guilds/${guildId}/trusted/${id}`);
      success("Trusted administrator removed");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not remove trusted administrator", e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card id="trusted" className="scroll-mt-24 overflow-hidden">
      <CardHeader
        title="Trusted administrators"
        description="Members whose administrative actions anti-nuke must never act against. The server owner and Guard itself are always trusted."
        icon={<UserCheck className="h-4 w-4" />}
        actions={<Badge tone="neutral" className="mono">{data?.items.length ?? 0} trusted</Badge>}
      />
      <div className="space-y-4 p-5">
        {formError && <Alert tone="danger">{formError}</Alert>}
        <div className="grid items-end gap-3 sm:grid-cols-[1fr_1.2fr_auto]">
          <Field label="User id">
            <Input className="mono" placeholder="Discord user id" value={userId} onChange={(e) => setUserId(e.target.value)} />
          </Field>
          <Field label="Note (optional)">
            <Input placeholder="e.g. Lead administrator" maxLength={300} value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <Button variant="secondary" loading={busy === "add"} onClick={() => add()}>
            <Plus className="h-4 w-4" /> Add
          </Button>
        </div>
        {user && !(data?.items ?? []).some((t) => t.user_id === user.id) && (
          <Button size="sm" variant="ghost" onClick={() => add(user.id)} loading={busy === "add"}>
            Add yourself ({user.username})
          </Button>
        )}
        {error && !data && <LoadError message={error} onRetry={reload} />}
        {loading && !data ? (
          <Skeleton className="h-16 w-full" />
        ) : (data?.items.length ?? 0) === 0 ? (
          <EmptyState title="No trusted administrators" description="Add your core admin team here so anti-nuke never contains them by mistake." />
        ) : (
          <ul className="divide-y divide-line/70 rounded-xl border border-line">
            {data?.items.map((t) => (
              <li key={t.user_id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <p className="mono text-sm">{t.user_id}</p>
                  <p className="mt-0.5 text-xs text-muted">
                    {t.note || "No note"} · added {fmtRelative(t.created_at)}
                    {t.added_by ? ` by ${t.added_by}` : ""}
                  </p>
                </div>
                <Button size="sm" variant="ghost" loading={busy === t.user_id} onClick={() => remove(t.user_id)}>
                  <Trash2 className="h-3.5 w-3.5" /> Remove
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

// -------------------------------------------------------- Protected resources --
function ProtectedSection({ guildId }: { guildId: string }) {
  const { success, failure } = useToast();
  const { data, error, loading, reload } = useApi<{ items: ProtectedResource[] }>(`/guilds/${guildId}/protected`, [guildId]);
  const [kind, setKind] = useState("channel");
  const [targetId, setTargetId] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const add = async () => {
    if (!/^\d{5,25}$/.test(targetId.trim())) {
      setFormError("Enter a Discord id (digits only).");
      return;
    }
    setBusy("add");
    setFormError(null);
    try {
      await post(`/guilds/${guildId}/protected`, { kind, target_id: targetId.trim(), label: label.trim() });
      setTargetId("");
      setLabel("");
      success("Resource protected", "Any destructive action against it now raises an immediate anti-nuke detection.");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not add protected resource", e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (r: ProtectedResource) => {
    setBusy(`${r.kind}:${r.target_id}`);
    setFormError(null);
    try {
      await del(`/guilds/${guildId}/protected/${r.kind}/${r.target_id}`);
      success("Protected resource removed");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not remove protected resource", e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card id="protected" className="scroll-mt-24 overflow-hidden">
      <CardHeader
        title="Protected resources"
        description="Roles, channels, categories and webhooks that must never be deleted or modified without an immediate incident — even below the mass-action threshold."
        icon={<Shield className="h-4 w-4" />}
        actions={<Badge tone="neutral" className="mono">{data?.items.length ?? 0} protected</Badge>}
      />
      <div className="space-y-4 p-5">
        {formError && <Alert tone="danger">{formError}</Alert>}
        <div className="grid items-end gap-3 sm:grid-cols-[9rem_1fr_1fr_auto]">
          <Field label="Kind">
            <Select value={kind} onChange={(e) => setKind(e.target.value)}>
              {["channel", "role", "category", "webhook"].map((k) => (
                <option key={k} value={k}>
                  {titleCase(k)}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Target id">
            <Input className="mono" placeholder="Discord id" value={targetId} onChange={(e) => setTargetId(e.target.value)} />
          </Field>
          <Field label="Label (optional)">
            <Input placeholder="e.g. #announcements" maxLength={120} value={label} onChange={(e) => setLabel(e.target.value)} />
          </Field>
          <Button variant="secondary" loading={busy === "add"} onClick={add}>
            <Plus className="h-4 w-4" /> Protect
          </Button>
        </div>
        {error && !data && <LoadError message={error} onRetry={reload} />}
        {loading && !data ? (
          <Skeleton className="h-16 w-full" />
        ) : (data?.items.length ?? 0) === 0 ? (
          <EmptyState title="Nothing protected yet" description="Protect your announcement channel, staff role and logging channels first." />
        ) : (
          <ul className="divide-y divide-line/70 rounded-xl border border-line">
            {data?.items.map((r) => (
              <li key={`${r.kind}:${r.target_id}`} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <Badge tone="neutral">{titleCase(r.kind)}</Badge>
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">{r.label || "Unnamed resource"}</p>
                  <p className="mono mt-0.5 text-[0.6875rem] text-faint">{r.target_id} · added {fmtRelative(r.created_at)}</p>
                </div>
                <Button size="sm" variant="ghost" loading={busy === `${r.kind}:${r.target_id}`} onClick={() => remove(r)}>
                  <Trash2 className="h-3.5 w-3.5" /> Remove
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

// ----------------------------------------------------------------- Exemptions --
function ExemptionsSection({ guildId }: { guildId: string }) {
  const { success, failure } = useToast();
  const { data, error, loading, reload } = useApi<{ items: ExemptionRow[] }>(`/guilds/${guildId}/exemptions`, [guildId]);
  const [kind, setKind] = useState("role");
  const [targetId, setTargetId] = useState("");
  const [systems, setSystems] = useState<string[]>(["antispam", "automod"]);
  const [busy, setBusy] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const toggleSystem = (s: string, on: boolean) => setSystems((cur) => (on ? [...new Set([...cur, s])] : cur.filter((x) => x !== s)));

  const add = async () => {
    if (!/^\d{5,25}$/.test(targetId.trim())) {
      setFormError("Enter a Discord id (digits only).");
      return;
    }
    if (systems.length === 0) {
      setFormError("Choose at least one system to exempt.");
      return;
    }
    setBusy("add");
    setFormError(null);
    try {
      await post(`/guilds/${guildId}/exemptions`, { kind, target_id: targetId.trim(), systems });
      setTargetId("");
      success("Exemption added");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not add exemption", e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (r: ExemptionRow) => {
    setBusy(`${r.kind}:${r.target_id}`);
    setFormError(null);
    try {
      await del(`/guilds/${guildId}/exemptions/${r.kind}/${r.target_id}`);
      success("Exemption removed");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not remove exemption", e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card id="exemptions" className="scroll-mt-24 overflow-hidden">
      <CardHeader
        title="Exemptions"
        description="Roles or channels that selected systems should ignore — useful for staff channels, bots and announcement feeds."
        icon={<ShieldAlert className="h-4 w-4" />}
        actions={<Badge tone="neutral" className="mono">{data?.items.length ?? 0} exemptions</Badge>}
      />
      <div className="space-y-4 p-5">
        {formError && <Alert tone="danger">{formError}</Alert>}
        <div className="grid items-end gap-3 sm:grid-cols-[8rem_1fr_auto]">
          <Field label="Kind">
            <Select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="role">Role</option>
              <option value="channel">Channel</option>
            </Select>
          </Field>
          <Field label="Target id">
            <Input className="mono" placeholder="Discord role or channel id" value={targetId} onChange={(e) => setTargetId(e.target.value)} />
          </Field>
          <Button variant="secondary" loading={busy === "add"} onClick={add}>
            <Plus className="h-4 w-4" /> Add exemption
          </Button>
        </div>
        <div className="flex flex-wrap gap-x-5 gap-y-2">
          {EXEMPTION_SYSTEMS.map((s) => (
            <Checkbox key={s} checked={systems.includes(s)} onChange={(v) => toggleSystem(s, v)} label={<span className="text-xs">{titleCase(s)}</span>} />
          ))}
        </div>
        <p className="text-[0.6875rem] leading-relaxed text-faint">
          Exemptions are evaluated by the bot during detection (spam, AutoMod, impersonation, phishing, anti-bot) and anti-nuke. Anti-raid uses trusted administrators instead. Per-rule exemptions in AutoMod and per-policy exemptions (anti-spam, impersonation) also apply.
        </p>
        {error && !data && <LoadError message={error} onRetry={reload} />}
        {loading && !data ? (
          <Skeleton className="h-16 w-full" />
        ) : (data?.items.length ?? 0) === 0 ? (
          <EmptyState title="No exemptions" description="Exemptions are optional. Add them when a role or channel should be ignored by specific systems." />
        ) : (
          <ul className="divide-y divide-line/70 rounded-xl border border-line">
            {data?.items.map((r) => (
              <li key={`${r.kind}:${r.target_id}`} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <Badge tone="neutral">{titleCase(r.kind)}</Badge>
                <div className="min-w-0 flex-1">
                  <p className="mono text-sm">{r.target_id}</p>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {r.systems.map((s) => (
                      <Badge key={s} tone="outline">
                        {titleCase(s)}
                      </Badge>
                    ))}
                  </div>
                </div>
                <Button size="sm" variant="ghost" loading={busy === `${r.kind}:${r.target_id}`} onClick={() => remove(r)}>
                  <Trash2 className="h-3.5 w-3.5" /> Remove
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

// ----------------------------------------------------------- Threat intel ----
function IntelSection({ guildId, liveVersion }: { guildId: string; liveVersion: number }) {
  const { success, failure } = useToast();
  const { data, error, loading, reload } = useApi<ThreatOverview>(`/guilds/${guildId}/threats`, [guildId, liveVersion]);
  const [indicator, setIndicator] = useState("");
  const [kind, setKind] = useState("domain");
  const [description, setDescription] = useState("");
  const [expires, setExpires] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const add = async () => {
    if (!indicator.trim()) {
      setFormError("Enter an indicator to block.");
      return;
    }
    setBusy("add");
    setFormError(null);
    try {
      await post(`/guilds/${guildId}/intel`, {
        indicator: indicator.trim(),
        kind,
        description: description.trim(),
        expires_at: expires ? new Date(expires + "T23:59:59Z").toISOString() : null,
      });
      setIndicator("");
      setDescription("");
      setExpires("");
      success("Indicator added", "It applies to this server only and is checked against links and content.");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not add indicator", e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (id: number) => {
    setBusy(String(id));
    setFormError(null);
    try {
      await del(`/guilds/${guildId}/intel/${id}`);
      success("Indicator removed");
      reload();
    } catch (e) {
      setFormError(errorMessage(e));
      failure("Could not remove indicator", e);
    } finally {
      setBusy(null);
    }
  };

  const guildSource = data?.guild_source ?? `guild:${guildId}`;

  return (
    <Card id="intel" className="scroll-mt-24 overflow-hidden">
      <CardHeader
        title="Threat intelligence"
        description="Providers, global indicators and server-scoped blocklist entries. Guard never visits a URL to check it."
        icon={<Link2 className="h-4 w-4" />}
        actions={<Badge tone="neutral" className="mono">{data?.summary.total ?? 0} indicators</Badge>}
      />
      <div className="space-y-5 p-5">
        {formError && <Alert tone="danger">{formError}</Alert>}
        {error && !data && <LoadError message={error} onRetry={reload} />}
        {!data ? (
          <Skeleton className="h-40 w-full" />
        ) : (
          <>
            <div>
              <p className="eyebrow mb-2 text-[0.625rem] text-faint">Reputation providers</p>
              <div className="grid gap-2 sm:grid-cols-2">
                {data.providers.map((p) => (
                  <div key={p.provider} className="flex items-start justify-between gap-2 rounded-xl border border-line bg-surface-2/40 px-3.5 py-3">
                    <div>
                      <p className="text-sm font-medium capitalize">{p.provider.replace(/_/g, " ")}</p>
                      <p className="mt-0.5 text-[0.6875rem] leading-relaxed text-muted">
                        {p.configured ? (p.enabled_by_policy ? "API key configured · enabled by this server's phishing policy" : "API key configured · disabled by this server's phishing policy") : "No API key on the API (set GUARD_SAFE_BROWSING_KEY / GUARD_URLHAUS_KEY)"}
                      </p>
                    </div>
                    <Badge tone={p.configured && p.enabled_by_policy ? "ok" : "neutral"}>{p.cooling_down ? "cooldown" : p.configured ? (p.enabled_by_policy ? "active" : "off") : "not set"}</Badge>
                  </div>
                ))}
              </div>
              <p className="mt-2 text-[0.6875rem] text-faint">Providers require a Pro or Enterprise plan; on Free the toggles are rejected by policy validation.</p>
            </div>

            <div className="grid items-end gap-3 sm:grid-cols-[1fr_9rem_1.2fr_10rem_auto]">
              <Field label="Indicator">
                <Input className="mono" placeholder="bad-domain.example or URL or sha256" value={indicator} onChange={(e) => setIndicator(e.target.value)} />
              </Field>
              <Field label="Kind">
                <Select value={kind} onChange={(e) => setKind(e.target.value)}>
                  {["domain", "url", "sha256", "keyword"].map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Description (optional)">
                <Input maxLength={500} placeholder="Why this is blocked" value={description} onChange={(e) => setDescription(e.target.value)} />
              </Field>
              <Field label="Expires (optional)">
                <Input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
              </Field>
              <Button variant="secondary" loading={busy === "add"} onClick={add}>
                <Plus className="h-4 w-4" /> Add
              </Button>
            </div>

            <div>
              <p className="eyebrow mb-2 text-[0.625rem] text-faint">Indicators visible to this server · {data.indicators.length} of {data.total}</p>
              {data.indicators.length === 0 ? (
                <EmptyState title="No indicators yet" description="Add a domain, URL, file hash or keyword above. Global indicators managed by Quadton appear here too." />
              ) : (
                <ul className="divide-y divide-line/70 rounded-xl border border-line">
                  {data.indicators.map((ind) => {
                    const own = ind.source === guildSource;
                    return (
                      <li key={ind.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                        <div className="min-w-0 flex-1">
                          <p className="mono truncate text-sm">{ind.indicator}</p>
                          <p className="mt-0.5 text-xs text-muted">
                            {ind.description || "No description"} · {fmtRelative(ind.created_at)}
                            {ind.expires_at ? ` · expires ${fmtDate(ind.expires_at, false)}` : ""}
                          </p>
                        </div>
                        <Badge tone="neutral">{ind.kind}</Badge>
                        <Badge tone={own ? "accent" : "outline"}>{own ? "this server" : ind.source}</Badge>
                        {own ? (
                          <Button size="sm" variant="ghost" loading={busy === String(ind.id)} onClick={() => remove(ind.id)}>
                            <Trash2 className="h-3.5 w-3.5" /> Remove
                          </Button>
                        ) : (
                          <span className="px-2 text-[0.625rem] text-faint">read-only</span>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
              <p className="mt-2 text-[0.6875rem] text-faint">Global entries are managed by Quadton and cannot be deleted from a server. Server-scoped entries can only be removed by administrators of this server.</p>
            </div>
          </>
        )}
      </div>
    </Card>
  );
}

// ----------------------------------------------------------------- Plan ------
function PlanSection({ guildId }: { guildId: string }) {
  const { success, failure } = useToast();
  const { data, error, loading, reload } = useApi<BillingInfo>(`/guilds/${guildId}/billing`, [guildId]);
  if (error && !data) return <LoadError message={error} onRetry={reload} />;
  if (loading && !data) return <Skeleton className="h-72 w-full rounded-2xl" />;
  if (!data) return null;

  return (
    <Card id="plan" className="scroll-mt-24 overflow-hidden">
      <CardHeader
        title="Plan & billing"
        description="Your server's plan and limits. Guard does not process payments in this release; plans are assigned by Quadton."
        icon={<CreditCard className="h-4 w-4" />}
        actions={<Badge tone="accent">{data.plan.label} plan</Badge>}
      />
      <div className="space-y-5 p-5">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {[
            ["Automations", `${data.plan.limits.max_automations}`],
            ["Steps per workflow", `${data.plan.limits.max_workflow_steps}`],
            ["Retention", `${data.plan.limits.max_retention_days} days`],
            ["Analytics window", data.plan.limits.extended_analytics ? "90 days" : "14 days"],
            ["Threat-intel providers", data.plan.limits.threat_intel_providers ? "Included" : "Not included"],
            ["AI assistant", data.plan.limits.ai_assistant ? "Included" : "Not included"],
            ["Incident export window", `${data.plan.limits.max_incident_export_days} days`],
            ["Subscription status", titleCase(data.subscription.status)],
          ].map(([k, v]) => (
            <div key={k} className="rounded-xl border border-line bg-surface-2/40 px-3.5 py-3">
              <p className="eyebrow text-[0.5625rem] text-faint">{k}</p>
              <p className="mt-1 text-sm font-medium">{v}</p>
            </div>
          ))}
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          {data.tiers.map((t) => {
            const current = t.id === data.plan.id;
            return (
              <div key={t.id} className={`rounded-2xl border p-5 ${current ? "border-accent/50 bg-accent/[0.04]" : "border-line bg-surface-2/30"}`}>
                <div className="flex items-center justify-between">
                  <h3 className="text-base font-semibold">{t.label}</h3>
                  {current && <Badge tone="accent">Current plan</Badge>}
                </div>
                <p className="mono mt-1 text-xs text-faint">
                  {t.limits.max_automations} automations · {t.limits.max_workflow_steps} steps · {t.limits.max_retention_days}d retention
                </p>
                <ul className="mt-4 space-y-2">
                  {t.highlights.map((h) => (
                    <li key={h} className="flex items-start gap-2 text-xs leading-relaxed text-muted">
                      <span className="mt-[0.4rem] h-1.5 w-1.5 shrink-0 rounded-sm bg-accent" />
                      {h}
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>

        <Alert tone="info" title="How plan changes work">
          {data.note} {data.billing_enabled ? "" : "No checkout, card form or payment button exists in Guard — and none is simulated."}
        </Alert>
      </div>
    </Card>
  );
}

// ----------------------------------------------------------------- Data ------
function DataSection({ guildId, onChanged }: { guildId: string; onChanged: () => void }) {
  const { success, failure } = useToast();
  const [exporting, setExporting] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmText, setConfirmText] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const doExport = async () => {
    setExporting(true);
    try {
      const { blob, filename } = await downloadBlob(`/guilds/${guildId}/export`);
      saveBlob(blob, filename || `guard-${guildId}-export.json`);
      success("Export downloaded", "The file contains this server's stored Guard data as JSON.");
    } catch (e) {
      failure("Export failed", e);
    } finally {
      setExporting(false);
    }
  };

  const doDelete = async () => {
    setDeleting(true);
    setDeleteError(null);
    try {
      await del(`/guilds/${guildId}/data`, { confirm: confirmText });
      success("Server data deleted", "Stored Guard records for this server were permanently removed.");
      setConfirmOpen(false);
      setConfirmText("");
      onChanged();
    } catch (e) {
      setDeleteError(errorMessage(e));
      failure("Data was not deleted", e);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <Card id="data" className="scroll-mt-24 overflow-hidden">
        <CardHeader title="Export & deletion" description="Your data controls. Both actions are written to the audit log." icon={<Database className="h-4 w-4" />} />
        <div className="grid gap-5 p-5 md:grid-cols-2">
          <div className="rounded-xl border border-line bg-surface-2/30 p-5">
            <div className="flex items-center gap-2">
              <Download className="h-4 w-4 text-accent" />
              <h3 className="text-sm font-semibold">Export server data</h3>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-muted">
              Download every stored Guard record for this server as a JSON file: policies, settings, trust lists, cases, notes, appeals, incidents, detections, events, verification records, automations and executions.
            </p>
            <Button variant="secondary" className="mt-4" loading={exporting} onClick={doExport}>
              <Download className="h-4 w-4" /> Download JSON export
            </Button>
          </div>
          <div className="rounded-xl border border-danger/25 bg-danger/[0.04] p-5">
            <div className="flex items-center gap-2">
              <Trash2 className="h-4 w-4 text-danger" />
              <h3 className="text-sm font-semibold">Delete server data</h3>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-muted">
              Permanently deletes this server&apos;s Guard records from the database: events, detections, incidents, cases, notes, appeals, verification records, automations and executions, trust lists, exemptions, protected resources, custom intel, counters, notifications and policies. The server itself, its plan and its settings row remain so Guard keeps working and recreates defaults. This cannot be undone.
            </p>
            <Button variant="danger" className="mt-4" onClick={() => { setConfirmOpen(true); setConfirmText(""); setDeleteError(null); }}>
              <Trash2 className="h-4 w-4" /> Delete server data…
            </Button>
          </div>
        </div>
      </Card>

      <Modal
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title="Delete this server's Guard data?"
        description="This permanently removes the stored security records for this server. Export a copy first if you need one."
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmOpen(false)}>
              Cancel
            </Button>
            <Button variant="danger" loading={deleting} disabled={confirmText !== "DELETE"} onClick={doDelete}>
              <Trash2 className="h-4 w-4" /> Permanently delete
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {deleteError && <Alert tone="danger">{deleteError}</Alert>}
          <Alert tone="warn" title="Irreversible">
            Events, detections, incidents, cases, appeals, verification records, automation workflows and executions will be permanently deleted. This action is recorded in the audit log.
          </Alert>
          <Field label={<>Type <span className="mono text-danger">DELETE</span> to confirm</>} hint="The server refuses the request unless the confirmation matches exactly.">
            <Input autoFocus className="mono" value={confirmText} placeholder="DELETE" onChange={(e) => setConfirmText(e.target.value)} />
          </Field>
        </div>
      </Modal>
    </>
  );
}

export default function SettingsPage() {
  const { guildId, live, refreshDetail } = useGuild();
  const [active, setActive] = useState("logging");

  useEffect(() => {
    const hash = window.location.hash.replace("#", "");
    if (hash && SECTIONS.some((s) => s.id === hash)) {
      setActive(hash);
      setTimeout(() => {
        const el = document.getElementById(hash);
        el?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 120);
    }
  }, []);

  if (!guildId) return null;

  return (
    <>
      <PageHeader
        eyebrow="Settings"
        title="Server settings"
        description="Logging, trusted administrators, protected resources, exemptions, threat intelligence, plan details and data controls."
      />
      <div className="grid gap-5 lg:grid-cols-[210px_1fr]">
        <aside className="hidden lg:block">
          <nav className="sticky top-24 space-y-0.5" aria-label="Settings sections">
            <p className="eyebrow mb-2 px-2.5 text-[0.5625rem] text-faint">Sections</p>
            {SECTIONS.map((s) => (
              <a
                key={s.id}
                href={`#${s.id}`}
                onClick={() => setActive(s.id)}
                className={`flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors ${active === s.id ? "bg-surface-2 font-medium text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg"}`}
              >
                <s.icon className={`h-4 w-4 ${active === s.id ? "text-accent" : "text-faint"}`} />
                {s.label}
              </a>
            ))}
          </nav>
        </aside>
        <div className="min-w-0 space-y-6">
          <GeneralSettings guildId={guildId} onSaved={refreshDetail} />
          <TrustedSection guildId={guildId} />
          <ProtectedSection guildId={guildId} />
          <ExemptionsSection guildId={guildId} />
          <IntelSection guildId={guildId} liveVersion={live.version} />
          <PlanSection guildId={guildId} />
          <DataSection guildId={guildId} onChanged={() => { refreshDetail(); window.location.reload(); }} />
        </div>
      </div>
    </>
  );
}
