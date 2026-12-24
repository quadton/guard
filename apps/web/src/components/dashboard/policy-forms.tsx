"use client";

import { useState } from "react";
import { Plus, Trash2, FlaskConical, CheckCircle2, XCircle } from "lucide-react";
import { Badge, Button, Checkbox, Field, Input, Select, Switch, Textarea, ToggleRow } from "@/components/ui";
import { Alert as Notice } from "@/components/ui";
import { post, errorDetails, errorMessage } from "@/lib/api";
import { linesToList, SEVERITIES } from "@/lib/format";

type P = Record<string, any>;
interface SetPatch {
  (patch: P): void;
}

// ------------------------------------------------------------ field helpers --
function Num({ label, hint, value, onChange, step = 1, min, max, suffix }: { label: string; hint?: string; value: any; onChange: (n: number) => void; step?: number; min?: number; max?: number; suffix?: string; }) {
  return (
    <Field label={label} hint={hint}>
      <div className="relative">
        <Input
          type="number"
          step={step}
          min={min}
          max={max}
          value={value ?? ""}
          onChange={(e) => {
            const raw = e.target.value;
            const n = step === 1 ? parseInt(raw, 10) : parseFloat(raw);
            onChange(Number.isFinite(n) ? n : 0);
          }}
          className={suffix ? "pr-12" : undefined}
        />
        {suffix && <span className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-[0.6875rem] text-faint">{suffix}</span>}
      </div>
    </Field>
  );
}

function Txt({ label, hint, value, onChange, placeholder, textarea, rows }: { label: string; hint?: string; value: any; onChange: (v: string) => void; placeholder?: string; textarea?: boolean; rows?: number; }) {
  return (
    <Field label={label} hint={hint}>
      {textarea ? <Textarea rows={rows ?? 3} value={value ?? ""} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} /> : <Input value={value ?? ""} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  );
}

function Lines({ label, hint, value, onChange, placeholder }: { label: string; hint?: string; value: any; onChange: (v: string[]) => void; placeholder?: string; }) {
  const list: string[] = Array.isArray(value) ? value : [];
  return (
    <Field label={label} hint={hint ?? "One entry per line."}>
      <Textarea rows={Math.min(6, Math.max(2, list.length + 1))} className="mono text-xs" placeholder={placeholder} value={list.join("\n")} onChange={(e) => onChange(linesToList(e.target.value))} />
    </Field>
  );
}

function Sel({ label, hint, value, onChange, options }: { label: string; hint?: string; value: any; onChange: (v: string) => void; options: Array<{ value: string; label: string }>; }) {
  return (
    <Field label={label} hint={hint}>
      <Select value={value ?? ""} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </Select>
    </Field>
  );
}

function Sw({ label, hint, value, onChange }: { label: string; hint?: string; value: any; onChange: (v: boolean) => void; }) {
  return <ToggleRow title={label} description={hint} checked={!!value} onChange={onChange} />;
}

function Group({ title, description, children, cols = 2 }: { title: string; description?: string; children: React.ReactNode; cols?: 2 | 3 | 4 }) {
  const grid = cols === 4 ? "sm:grid-cols-2 lg:grid-cols-4" : cols === 3 ? "sm:grid-cols-3" : "sm:grid-cols-2";
  return (
    <section className="border-b border-line px-5 py-5 last:border-0">
      <h3 className="text-sm font-semibold tracking-[-0.01em]">{title}</h3>
      {description && <p className="mt-1 max-w-2xl text-xs leading-relaxed text-muted">{description}</p>}
      <div className={`mt-4 grid gap-x-5 gap-y-4 ${grid}`}>{children}</div>
    </section>
  );
}

function ToggleGroup({ children }: { children: React.ReactNode }) {
  return (
    <section className="border-b border-line px-5 py-2 last:border-0">
      <div className="divide-y divide-line/70">{children}</div>
    </section>
  );
}

// ------------------------------------------------------------------ AutoMod --
const MATCHER_TYPES: Array<{ value: string; label: string }> = [
  { value: "contains_word", label: "Contains word" },
  { value: "contains_phrase", label: "Contains phrase" },
  { value: "regex", label: "Matches regex" },
  { value: "profanity", label: "Profanity" },
  { value: "slur", label: "Slur" },
  { value: "scam_keyword", label: "Scam keyword" },
  { value: "link", label: "Any link" },
  { value: "discord_invite", label: "Discord invite" },
  { value: "domain_blocklist", label: "Domain blocklist" },
  { value: "domain_not_in_allowlist", label: "Domain not in allowlist" },
  { value: "mention_limit", label: "Mention limit" },
  { value: "emoji_limit", label: "Emoji limit" },
  { value: "max_length", label: "Maximum length" },
  { value: "caps", label: "Excessive caps" },
  { value: "attachment_not_allowed", label: "Disallowed attachment" },
  { value: "similar_to_name", label: "Name similar to protected names" },
];

const ACTION_TYPES: Array<{ value: string; label: string }> = [
  { value: "delete", label: "Delete message" },
  { value: "warn", label: "Warn member" },
  { value: "timeout", label: "Timeout" },
  { value: "quarantine", label: "Quarantine" },
  { value: "notify_admins", label: "Notify admins" },
  { value: "log", label: "Log event" },
];

function defaultMatcher(type: string): P {
  switch (type) {
    case "contains_word": return { type, word: "" };
    case "contains_phrase": return { type, phrase: "" };
    case "regex": return { type, pattern: "" };
    case "domain_blocklist": return { type, domains: [] };
    case "domain_not_in_allowlist": return { type, allowlist: [] };
    case "mention_limit":
    case "emoji_limit":
    case "max_length": return { type, max: 5 };
    case "caps": return { type, ratio: 0.7, min_length: 12 };
    case "attachment_not_allowed": return { type, allow_images: true };
    case "similar_to_name": return { type, names: [], max_distance: 2 };
    default: return { type };
  }
}

function newRule(): P {
  return {
    id: `rule_${Math.random().toString(36).slice(2, 8)}`,
    name: "New rule",
    enabled: true,
    scope: "content",
    match_all: false,
    matchers: [{ type: "scam_keyword" }],
    actions: [{ type: "delete" }, { type: "warn" }],
    severity: "medium",
    reason: null,
    exempt_roles: [],
    exempt_channels: [],
  };
}

function MatcherRow({ matcher, onChange, onRemove, canRemove }: { matcher: P; onChange: (m: P) => void; onRemove: () => void; canRemove: boolean }) {
  const type = matcher.type as string;
  return (
    <div className="rounded-lg border border-line bg-bg/40 p-3">
      <div className="flex items-center gap-2">
        <Select
          value={type}
          onChange={(e) => onChange(defaultMatcher(e.target.value))}
          className="h-8 max-w-[16rem] text-xs"
        >
          {MATCHER_TYPES.map((m) => (
            <option key={m.value} value={m.value}>
              {m.label}
            </option>
          ))}
        </Select>
        <button type="button" onClick={onRemove} disabled={!canRemove} className="ml-auto rounded-md p-1.5 text-faint hover:bg-surface-2 hover:text-danger disabled:opacity-30" aria-label="Remove matcher">
          <Trash2 className="h-3.5 w-3.5" />
        </button>
      </div>
      <div className="mt-2.5">
        {type === "contains_word" && <Input className="h-8 text-xs" placeholder="word or phrase" value={matcher.word ?? ""} onChange={(e) => onChange({ ...matcher, word: e.target.value })} />}
        {type === "contains_phrase" && <Input className="h-8 text-xs" placeholder="phrase" value={matcher.phrase ?? ""} onChange={(e) => onChange({ ...matcher, phrase: e.target.value })} />}
        {type === "regex" && <Input className="mono h-8 text-xs" placeholder="e.g. (?i)free\\s+nitro" value={matcher.pattern ?? ""} onChange={(e) => onChange({ ...matcher, pattern: e.target.value })} />}
        {(type === "profanity" || type === "slur" || type === "scam_keyword" || type === "link" || type === "discord_invite") && (
          <p className="text-[0.6875rem] text-faint">Uses Guard&apos;s built-in wordlists and pattern detection. No extra settings.</p>
        )}
        {type === "domain_blocklist" && <Textarea rows={2} className="mono text-xs" placeholder="bad-domain.example (one per line)" value={(matcher.domains ?? []).join("\n")} onChange={(e) => onChange({ ...matcher, domains: linesToList(e.target.value) })} />}
        {type === "domain_not_in_allowlist" && <Textarea rows={2} className="mono text-xs" placeholder="trusted.example (one per line)" value={(matcher.allowlist ?? []).join("\n")} onChange={(e) => onChange({ ...matcher, allowlist: linesToList(e.target.value) })} />}
        {(type === "mention_limit" || type === "emoji_limit" || type === "max_length") && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted">{type === "max_length" ? "Max characters" : type === "mention_limit" ? "Max mentions" : "Max emoji"}</span>
            <Input type="number" min={1} className="h-8 w-28 text-xs" value={matcher.max ?? 0} onChange={(e) => onChange({ ...matcher, max: Math.max(0, parseInt(e.target.value || "0", 10) || 0) })} />
          </div>
        )}
        {type === "caps" && (
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2 text-xs text-muted">
              Caps ratio
              <Input type="number" step={0.05} min={0} max={1} className="h-8 w-24 text-xs" value={matcher.ratio ?? 0} onChange={(e) => onChange({ ...matcher, ratio: parseFloat(e.target.value) || 0 })} />
            </label>
            <label className="flex items-center gap-2 text-xs text-muted">
              Min length
              <Input type="number" min={1} className="h-8 w-24 text-xs" value={matcher.min_length ?? 0} onChange={(e) => onChange({ ...matcher, min_length: parseInt(e.target.value || "0", 10) || 0 })} />
            </label>
          </div>
        )}
        {type === "attachment_not_allowed" && (
          <Checkbox checked={matcher.allow_images !== false} onChange={(v) => onChange({ ...matcher, allow_images: v })} label={<span className="text-xs text-muted">Allow image attachments (files and archives are still flagged)</span>} />
        )}
        {type === "similar_to_name" && (
          <div className="space-y-2">
            <Textarea rows={2} className="mono text-xs" placeholder="protected names, one per line" value={(matcher.names ?? []).join("\n")} onChange={(e) => onChange({ ...matcher, names: linesToList(e.target.value) })} />
            <label className="flex items-center gap-2 text-xs text-muted">
              Max edit distance
              <Input type="number" min={0} max={5} className="h-8 w-24 text-xs" value={matcher.max_distance ?? 2} onChange={(e) => onChange({ ...matcher, max_distance: parseInt(e.target.value || "0", 10) || 0 })} />
            </label>
          </div>
        )}
      </div>
    </div>
  );
}

function RuleCard({ rule, index, onChange, onRemove }: { rule: P; index: number; onChange: (r: P) => void; onRemove: () => void }) {
  const actions: P[] = Array.isArray(rule.actions) ? rule.actions : [];
  const has = (t: string) => actions.some((a) => a.type === t);
  const timeout = actions.find((a) => a.type === "timeout");
  const toggle = (t: string, on: boolean) => {
    let next = actions.filter((a) => a.type !== t);
    if (on) next = [...next, t === "timeout" ? { type: "timeout", minutes: 10 } : { type: t }];
    onChange({ ...rule, actions: next });
  };
  const matchers: P[] = Array.isArray(rule.matchers) ? rule.matchers : [];

  return (
    <div className="overflow-hidden rounded-xl border border-line bg-surface-2/30">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3">
        <span className="mono text-[0.625rem] text-faint">#{index + 1}</span>
        <Input className="h-8 min-w-[10rem] flex-1 text-sm" value={rule.name ?? ""} onChange={(e) => onChange({ ...rule, name: e.target.value })} aria-label="Rule name" />
        <span className="flex items-center gap-2 text-xs text-muted">
          <Switch checked={!!rule.enabled} onChange={(v) => onChange({ ...rule, enabled: v })} label="Rule enabled" /> {rule.enabled ? "Enabled" : "Disabled"}
        </span>
        <button type="button" onClick={onRemove} className="rounded-md p-1.5 text-faint hover:bg-surface-2 hover:text-danger" aria-label="Delete rule">
          <Trash2 className="h-4 w-4" />
        </button>
      </div>
      <div className="space-y-4 p-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Rule id">
            <Input className="mono h-8 text-xs" value={rule.id ?? ""} onChange={(e) => onChange({ ...rule, id: e.target.value.replace(/\s+/g, "_") })} />
          </Field>
          <Field label="Scope">
            <Select className="h-8 text-xs" value={rule.scope ?? "content"} onChange={(e) => onChange({ ...rule, scope: e.target.value })}>
              <option value="content">Message content</option>
              <option value="username">Usernames</option>
              <option value="nickname">Nicknames</option>
            </Select>
          </Field>
          <Field label="Severity">
            <Select className="h-8 text-xs" value={rule.severity ?? "medium"} onChange={(e) => onChange({ ...rule, severity: e.target.value })}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Reason (optional)">
            <Input className="h-8 text-xs" placeholder="Shown in detections" value={rule.reason ?? ""} onChange={(e) => onChange({ ...rule, reason: e.target.value || null })} />
          </Field>
        </div>

        <div className="flex flex-wrap items-center gap-4">
          <Checkbox checked={!!rule.match_all} onChange={(v) => onChange({ ...rule, match_all: v })} label={<span className="text-xs text-muted">{rule.match_all ? "Every matcher must match (AND)" : "Any matcher can match (OR)"}</span>} />
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between">
            <p className="eyebrow text-[0.625rem] text-faint">Matchers</p>
            <Button size="sm" variant="outline" onClick={() => onChange({ ...rule, matchers: [...matchers, defaultMatcher("contains_word")] })}>
              <Plus className="h-3.5 w-3.5" /> Add matcher
            </Button>
          </div>
          {matchers.length === 0 && <p className="rounded-lg border border-dashed border-line px-3 py-2.5 text-xs text-faint">No matchers yet. A rule needs at least one matcher to fire.</p>}
          <div className="space-y-2">
            {matchers.map((m, i) => (
              <MatcherRow
                key={i}
                matcher={m}
                canRemove={matchers.length > 1}
                onChange={(next) => onChange({ ...rule, matchers: matchers.map((x, j) => (j === i ? next : x)) })}
                onRemove={() => onChange({ ...rule, matchers: matchers.filter((_, j) => j !== i) })}
              />
            ))}
          </div>
        </div>

        <div>
          <p className="eyebrow mb-2 text-[0.625rem] text-faint">Actions when the rule fires</p>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2.5">
            {ACTION_TYPES.map((a) => (
              <div key={a.value} className="flex items-center gap-2">
                <Checkbox checked={has(a.value)} onChange={(v) => toggle(a.value, v)} label={<span className="text-xs">{a.label}</span>} />
                {a.value === "timeout" && has("timeout") && (
                  <Input
                    type="number"
                    min={1}
                    max={40320}
                    className="h-7 w-20 text-xs"
                    value={timeout?.minutes ?? 10}
                    onChange={(e) =>
                      onChange({
                        ...rule,
                        actions: actions.map((x) => (x.type === "timeout" ? { ...x, minutes: Math.max(1, parseInt(e.target.value || "1", 10) || 1) } : x)),
                      })
                    }
                    aria-label="Timeout minutes"
                  />
                )}
                {a.value === "timeout" && has("timeout") && <span className="text-[0.6875rem] text-faint">min</span>}
              </div>
            ))}
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Exempt role IDs" hint="One Discord role ID per line.">
            <Textarea rows={2} className="mono text-xs" value={(rule.exempt_roles ?? []).join("\n")} onChange={(e) => onChange({ ...rule, exempt_roles: linesToList(e.target.value) })} />
          </Field>
          <Field label="Exempt channel IDs" hint="One Discord channel ID per line.">
            <Textarea rows={2} className="mono text-xs" value={(rule.exempt_channels ?? []).join("\n")} onChange={(e) => onChange({ ...rule, exempt_channels: linesToList(e.target.value) })} />
          </Field>
        </div>
      </div>
    </div>
  );
}

interface TestRuleResult {
  rule_id: string;
  rule_name: string;
  enabled: boolean;
  matched: boolean;
  matched_matchers: string[];
  reason: string | null;
  actions: string[];
}

function AutoModTester({ guildId, policy }: { guildId: string; policy: P }) {
  const [content, setContent] = useState("");
  const [username, setUsername] = useState("");
  const [nickname, setNickname] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [details, setDetails] = useState<string[]>([]);
  const [result, setResult] = useState<{ policy_enabled: boolean; matched: boolean; detection_count: number; results: TestRuleResult[] } | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    setDetails([]);
    setResult(null);
    try {
      const res = await post<{ policy_enabled: boolean; matched: boolean; detection_count: number; results: TestRuleResult[] }>(`/guilds/${guildId}/automod/test`, {
        content,
        username,
        nickname: nickname || null,
        policy,
      });
      setResult(res);
    } catch (e) {
      setError(errorMessage(e));
      setDetails(errorDetails(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Group title="Rule tester" description="Dry-runs your rules — including unsaved changes — against sample input. Nothing is executed or stored." cols={2}>
      <div className="sm:col-span-2 space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Sample message content" hint="Required. Tested against content rules.">
            <Textarea rows={3} value={content} placeholder="e.g. Free Nitro! Claim it at dlscord-gift.example" onChange={(e) => setContent(e.target.value)} />
          </Field>
          <div className="grid gap-3">
            <Field label="Sample username (optional)" hint="Tested against username rules.">
              <Input value={username} placeholder="tester" onChange={(e) => setUsername(e.target.value)} />
            </Field>
            <Field label="Sample nickname (optional)" hint="Tested against nickname rules.">
              <Input value={nickname} onChange={(e) => setNickname(e.target.value)} />
            </Field>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" loading={busy} onClick={run} disabled={content.trim().length === 0}>
            <FlaskConical className="h-4 w-4" /> Test content
          </Button>
          <span className="text-[0.6875rem] text-faint">Uses the rules in the editor, not only the saved version.</span>
        </div>
        {error && (
          <Notice tone="warn" title="Test could not run">
            {error}
            {details.length > 0 && (
              <ul className="mt-1 list-disc pl-4">
                {details.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            )}
          </Notice>
        )}
        {result && (
          <div className="space-y-2">
            <p className="text-xs text-muted">
              {!result.policy_enabled ? "AutoMod is disabled for this policy, so no rules are active." : result.matched ? `${result.detection_count} rule${result.detection_count === 1 ? "" : "s"} would fire.` : "No rule would fire for this input."}
            </p>
            {result.results.length === 0 && <p className="text-xs text-faint">There are no rules to test yet.</p>}
            <ul className="space-y-1.5">
              {result.results.map((r) => (
                <li key={r.rule_id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg/40 px-3 py-2 text-xs">
                  {r.matched ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-ok" /> : <XCircle className="h-3.5 w-3.5 shrink-0 text-faint" />}
                  <span className="font-medium">{r.rule_name || r.rule_id}</span>
                  {!r.enabled && <Badge tone="neutral">disabled</Badge>}
                  {r.matched ? <Badge tone="warn">would fire</Badge> : <span className="text-faint">no match</span>}
                  {r.matched && r.actions.length > 0 && <span className="text-muted">→ {r.actions.join(", ")}</span>}
                  {r.matched && r.matched_matchers.length > 0 && <span className="mono w-full text-[0.6875rem] text-faint">{r.matched_matchers.join(" · ")}</span>}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Group>
  );
}

function AutoModSection({ p, set, guildId }: { p: P; set: SetPatch; guildId: string }) {
  const rules: P[] = Array.isArray(p.rules) ? p.rules : [];
  return (
    <>
      <div className="border-b border-line px-5 py-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold">Rules · {rules.length}</h3>
            <p className="mt-1 text-xs text-muted">Rules run in order and are evaluated by Guard&apos;s Rust AutoMod engine. Up to 200 rules are allowed.</p>
          </div>
          <Button size="sm" variant="secondary" onClick={() => set({ rules: [...rules, newRule()] })}>
            <Plus className="h-3.5 w-3.5" /> Add rule
          </Button>
        </div>
      </div>
      <div className="space-y-4 p-5">
        {rules.length === 0 && (
          <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-xs leading-relaxed text-muted">
            No AutoMod rules yet. Add a rule, or use a quick start below. Rules can target message content, usernames or nicknames.
          </p>
        )}
        {rules.map((rule, i) => (
          <RuleCard
            key={i}
            rule={rule}
            index={i}
            onChange={(next) => set({ rules: rules.map((r, j) => (j === i ? next : r)) })}
            onRemove={() => set({ rules: rules.filter((_, j) => j !== i) })}
          />
        ))}
        {rules.length === 0 && (
          <div className="flex flex-wrap gap-2">
            {[
              { name: "Block scam keywords", matcher: { type: "scam_keyword" }, actions: [{ type: "delete" }, { type: "warn" }], severity: "medium" },
              { name: "Block Discord invites", matcher: { type: "discord_invite" }, actions: [{ type: "delete" }, { type: "warn" }], severity: "low" },
              { name: "Rate-limit mentions", matcher: { type: "mention_limit", max: 6 }, actions: [{ type: "delete" }, { type: "timeout", minutes: 10 }], severity: "medium" },
            ].map((t) => (
              <Button
                key={t.name}
                size="sm"
                variant="outline"
                onClick={() =>
                  set({
                    rules: [
                      ...rules,
                      {
                        id: `rule_${Math.random().toString(36).slice(2, 8)}`,
                        name: t.name,
                        enabled: true,
                        scope: "content",
                        match_all: false,
                        matchers: [t.matcher],
                        actions: t.actions,
                        severity: t.severity,
                        reason: null,
                        exempt_roles: [],
                        exempt_channels: [],
                      },
                    ],
                  })
                }
              >
                <Plus className="h-3.5 w-3.5" /> {t.name}
              </Button>
            ))}
          </div>
        )}
      </div>
      <AutoModTester guildId={guildId} policy={p} />
    </>
  );
}

// -------------------------------------------------------------- Verification --
export function VerificationPreview({ p }: { p: P }) {
  const kind = p.method === "captcha" ? "Image CAPTCHA" : p.method === "progressive" ? "Button or CAPTCHA (age-based)" : "Button";
  return (
    <section className="border-b border-line px-5 py-5">
      <h3 className="text-sm font-semibold">Prompt preview</h3>
      <p className="mt-1 text-xs text-muted">How the verification message will look when a member joins. Method: {kind}.</p>
      <div className="mt-4 max-w-xl rounded-xl border border-line bg-[#313338] p-4 text-[#dbdee1]">
        <div className="flex gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent text-xs font-bold text-accent-fg">G</div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-semibold text-white">Guard</span>
              <span className="rounded bg-[#5865f2] px-1 py-px text-[0.5625rem] font-semibold uppercase text-white">App</span>
            </div>
            <div className="mt-1.5 rounded-md border-l-4 border-accent bg-[#2b2d31] p-3.5">
              <p className="text-sm font-semibold text-white">{p.title || "Verification title"}</p>
              <p className="mt-1.5 whitespace-pre-wrap text-[0.8125rem] leading-relaxed text-[#dbdee1]">{p.body || "Verification instructions appear here."}</p>
              {p.method === "captcha" && <div className="mt-3 flex h-16 w-40 items-center justify-center rounded border border-[#3f4147] bg-[#1e1f22] font-mono text-xs tracking-[0.3em] text-[#949ba4]">CAPTCHA IMAGE</div>}
              <p className="mt-2 text-[0.625rem] text-[#949ba4]">Expires after {p.timeout_seconds ?? 300} seconds · {p.max_attempts ?? 3} attempt(s) · {p.send_in_dm ? "sent by direct message" : "posted in the prompt channel"}</p>
            </div>
            <div className="mt-2 inline-flex items-center rounded-[3px] bg-[#4e5058] px-3 py-1.5 text-[0.8125rem] font-medium text-white">{p.button_label || "Verify"}</div>
            <p className="mt-3 text-[0.6875rem] leading-relaxed text-[#949ba4]">On success: {p.success_message || "—"}</p>
            <p className="mt-1 text-[0.6875rem] leading-relaxed text-[#949ba4]">On failure: {p.failure_message || "—"}</p>
          </div>
        </div>
      </div>
      <p className="mt-2 text-[0.625rem] text-faint">Illustration of the Discord message using Discord&apos;s dark palette. The actual message is sent by the bot with these values.</p>
    </section>
  );
}

// -------------------------------------------------------------- Impersonation --
function IdentitiesEditor({ identities, onChange }: { identities: P[]; onChange: (v: P[]) => void }) {
  return (
    <section className="border-b border-line px-5 py-5 last:border-0">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold">Protected identities</h3>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-muted">Names that belong to real owners, admins, moderators or support staff. Members holding one of the listed roles are never flagged. Up to 100 identities, 20 names each.</p>
        </div>
        <Button size="sm" variant="secondary" onClick={() => onChange([...identities, { label: "", names: [], role_ids: [] }])}>
          <Plus className="h-3.5 w-3.5" /> Add identity
        </Button>
      </div>
      {identities.length === 0 && <p className="mt-4 rounded-xl border border-dashed border-line px-4 py-5 text-center text-xs text-muted">No protected identities yet. Trusted administrators are still protected when “Protect trusted admins” is on.</p>}
      <div className="mt-4 space-y-3">
        {identities.map((id, i) => (
          <div key={i} className="rounded-xl border border-line bg-surface-2/30 p-4">
            <div className="flex items-center gap-2">
              <Input placeholder="Label, e.g. Server Owner" value={id.label ?? ""} onChange={(e) => onChange(identities.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)))} className="h-8 max-w-xs text-sm" />
              <button type="button" onClick={() => onChange(identities.filter((_, j) => j !== i))} className="ml-auto rounded-md p-1.5 text-faint hover:bg-surface-2 hover:text-danger" aria-label="Remove identity">
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field label="Names" hint="Usernames and display names, one per line.">
                <Textarea rows={2} className="mono text-xs" value={(id.names ?? []).join("\n")} onChange={(e) => onChange(identities.map((x, j) => (j === i ? { ...x, names: linesToList(e.target.value) } : x)))} />
              </Field>
              <Field label="Authorised role IDs" hint="Members with these roles are legitimate. One ID per line.">
                <Textarea rows={2} className="mono text-xs" value={(id.role_ids ?? []).join("\n")} onChange={(e) => onChange(identities.map((x, j) => (j === i ? { ...x, role_ids: linesToList(e.target.value) } : x)))} />
              </Field>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- Moderation --
function EscalationEditor({ steps, onChange }: { steps: P[]; onChange: (v: P[]) => void }) {
  return (
    <section className="border-b border-line px-5 py-5 last:border-0">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold">Escalation steps · {steps.length}</h3>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-muted">When a member reaches the listed offense number inside the escalation window, Guard applies the step in addition to the moderation action. Up to 10 steps.</p>
        </div>
        <Button size="sm" variant="secondary" disabled={steps.length >= 10} onClick={() => onChange([...steps, { after_offenses: (steps.length ? Math.max(...steps.map((s) => s.after_offenses || 0)) + 1 : 2), action: "timeout", duration_minutes: 60 }])}>
          <Plus className="h-3.5 w-3.5" /> Add step
        </Button>
      </div>
      {steps.length === 0 && <p className="mt-4 rounded-xl border border-dashed border-line px-4 py-5 text-center text-xs text-muted">No escalation steps. Repeat offenses will not add extra punishment automatically.</p>}
      <div className="mt-4 space-y-2">
        {steps.map((s, i) => (
          <div key={i} className="flex flex-wrap items-end gap-3 rounded-xl border border-line bg-surface-2/30 p-3.5">
            <Field label="At offense #" className="w-28">
              <Input type="number" min={1} max={100} className="h-8 text-xs" value={s.after_offenses ?? 1} onChange={(e) => onChange(steps.map((x, j) => (j === i ? { ...x, after_offenses: Math.max(0, parseInt(e.target.value || "0", 10) || 0) } : x)))} />
            </Field>
            <Field label="Action" className="w-40">
              <Select className="h-8 text-xs" value={s.action ?? "timeout"} onChange={(e) => onChange(steps.map((x, j) => (j === i ? { ...x, action: e.target.value, duration_minutes: e.target.value === "timeout" ? x.duration_minutes ?? 60 : null } : x)))}>
                <option value="timeout">Timeout</option>
                <option value="kick">Kick</option>
                <option value="ban">Ban</option>
              </Select>
            </Field>
            {s.action === "timeout" && (
              <Field label="Duration (minutes)" className="w-40">
                <Input type="number" min={1} max={40320} className="h-8 text-xs" value={s.duration_minutes ?? 60} onChange={(e) => onChange(steps.map((x, j) => (j === i ? { ...x, duration_minutes: Math.max(1, parseInt(e.target.value || "1", 10) || 1) } : x)))} />
              </Field>
            )}
            <button type="button" onClick={() => onChange(steps.filter((_, j) => j !== i))} className="ml-auto rounded-md p-2 text-faint hover:bg-surface-2 hover:text-danger" aria-label="Remove escalation step">
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}

// ------------------------------------------------------------------- weights --
const WEIGHT_FIELDS: Array<[string, string, string]> = [
  ["new_account", "New account", "Younger than the minimum account age"],
  ["no_avatar", "No avatar", "Account has no avatar image"],
  ["join_burst", "Join burst", "Part of a join spike"],
  ["username_similarity", "Name similarity", "Looks like a protected identity"],
  ["threat_intel", "Threat intel match", "Listed in intel or flagged by a provider"],
  ["previous_incidents", "Previous incidents", "Past incidents involving the member"],
  ["verification_failed", "Verification failed", "Failed a verification challenge"],
  ["unauthorized_bot", "Unauthorized bot", "Bot that is not on the allowlist"],
  ["unsafe_bot_permissions", "Unsafe bot permissions", "Dangerous bot permission combination"],
  ["phishing", "Phishing", "Posted a malicious link"],
  ["spam", "Spam", "Detected spamming"],
  ["nuke_signal", "Nuke signal", "Destructive administrative activity"],
  ["join_leave_churn", "Join/leave churn", "Repeated join-and-leave cycles"],
];

// ---------------------------------------------------------------- main switch --
export function PolicyFields({ policyKey, p, set, guildId }: { policyKey: string; p: P; set: SetPatch; guildId: string }) {
  switch (policyKey) {
    case "antiraid":
      return (
        <>
          <Group title="Join wave detection" description="A raid alert fires when more than join_threshold joins occur inside the window. Reaching join_threshold × severe_multiplier raises a severe raid.">
            <Num label="Join threshold" value={p.join_threshold} onChange={(v) => set({ join_threshold: v })} min={1} hint="Joins inside the window that raise an alert." />
            <Num label="Detection window" value={p.window_seconds} onChange={(v) => set({ window_seconds: v })} min={5} max={3600} suffix="sec" />
            <Num label="Severe multiplier" value={p.severe_multiplier} onChange={(v) => set({ severe_multiplier: v })} step={0.1} min={1} max={10} suffix="×" hint="Threshold multiplier for a severe raid." />
            <Num label="Lockdown duration" value={p.lockdown_minutes} onChange={(v) => set({ lockdown_minutes: v })} min={1} max={1440} suffix="min" />
          </Group>
          <Group title="Account signals" description="Young accounts are legitimate in normal growth, so the ratio check only applies once enough joins happened inside the window.">
            <Num label="Minimum account age" value={p.min_account_age_days} onChange={(v) => set({ min_account_age_days: v })} min={0} max={3650} suffix="days" hint="Accounts younger than this are suspicious. 0 disables the age check." />
            <Num label="Suspicious join ratio" value={p.suspicious_join_ratio} onChange={(v) => set({ suspicious_join_ratio: v })} step={0.05} min={0} max={1} hint="Share of young accounts that suggests a coordinated raid (0–1)." />
            <Num label="Minimum joins for ratio" value={p.min_joins_for_ratio} onChange={(v) => set({ min_joins_for_ratio: v })} min={1} max={1000} />
            <Num label="Bot-join threshold" value={p.bot_join_threshold} onChange={(v) => set({ bot_join_threshold: v })} min={0} max={1000} suffix="bots" />
            <Num label="Churn threshold" value={p.churn_threshold} onChange={(v) => set({ churn_threshold: v })} min={0} max={1000} suffix="cycles" />
            <Num label="Recovery quiet period" value={p.recovery_quiet_seconds} onChange={(v) => set({ recovery_quiet_seconds: v })} min={0} max={86400} suffix="sec" hint="Quiet time after which an automatic temporary lockdown lifts." />
          </Group>
          <ToggleGroup>
            <Sw label="Lockdown on severe raid" hint="Restrict protected channels and raise verification when a severe raid is confirmed." value={p.lockdown_on_severe} onChange={(v) => set({ lockdown_on_severe: v })} />
            <Sw label="Quarantine suspicious accounts" hint="Apply the quarantine role to young accounts that join during a raid." value={p.quarantine_suspicious_accounts} onChange={(v) => set({ quarantine_suspicious_accounts: v })} />
            <Sw label="Verification escalation" hint="Require CAPTCHA verification for new members while a raid is active." value={p.verification_escalation} onChange={(v) => set({ verification_escalation: v })} />
            <Sw label="Automatic recovery" hint="Lift a temporary raid lockdown after the quiet period without manual action." value={p.auto_recovery} onChange={(v) => set({ auto_recovery: v })} />
          </ToggleGroup>
        </>
      );

    case "antinuke":
      return (
        <>
          <Group title="Detection window">
            <Num label="Correlation window" value={p.window_seconds} onChange={(v) => set({ window_seconds: v })} min={5} max={3600} suffix="sec" hint="Destructive actions by one actor inside this window are counted together." />
          </Group>
          <Group title="Action thresholds" description="Number of actions by one actor inside the window that triggers containment. Set a value above 1000 to effectively monitor only protected resources for non-destructive actions." cols={3}>
            {(
              [
                ["channel_delete", "Channel deletions"],
                ["channel_create", "Channel creations"],
                ["role_delete", "Role deletions"],
                ["role_create", "Role creations"],
                ["ban", "Member bans"],
                ["kick", "Member kicks"],
                ["webhook_change", "Webhook changes"],
                ["permission_change", "Permission changes"],
                ["bot_add", "Bot additions"],
                ["integration_change", "Integration changes"],
              ] as Array<[string, string]>
            ).map(([k, label]) => (
              <Num key={k} label={label} value={p.thresholds?.[k]} onChange={(v) => set({ thresholds: { ...(p.thresholds ?? {}), [k]: v } })} min={0} max={1000} />
            ))}
          </Group>
          <ToggleGroup>
            <Sw label="Strip dangerous roles on containment" hint="Remove roles with dangerous permissions from a confirmed malicious actor when Guard's role is above them." value={p.strip_roles_on_containment} onChange={(v) => set({ strip_roles_on_containment: v })} />
            <Sw label="Lockdown on containment" hint="Also start a lockdown when nuke activity is confirmed." value={p.lockdown_on_containment} onChange={(v) => set({ lockdown_on_containment: v })} />
            <Sw label="Notify only" hint="Detect and alert, but never contain automatically. Recommended only while tuning." value={p.notify_only} onChange={(v) => set({ notify_only: v })} />
            <Sw label="Ignore bot actors" hint="Never treat actions performed by other bots as nuke activity." value={p.ignore_bots} onChange={(v) => set({ ignore_bots: v })} />
            <Sw label="Trust the server owner" hint="The owner is always respected by Guard. Keep this on." value={p.trust_owner} onChange={(v) => set({ trust_owner: v })} />
          </ToggleGroup>
        </>
      );

    case "antispam":
      return (
        <>
          <Group title="Flood and duplicates">
            <Num label="Max messages" value={p.max_messages} onChange={(v) => set({ max_messages: v })} min={1} max={100} hint="Messages per user inside the window before it counts as flooding." />
            <Num label="Message window" value={p.window_seconds} onChange={(v) => set({ window_seconds: v })} min={1} max={600} suffix="sec" />
            <Num label="Duplicate threshold" value={p.duplicate_threshold} onChange={(v) => set({ duplicate_threshold: v })} min={1} max={100} suffix="msgs" />
            <Num label="Duplicate window" value={p.duplicate_window_seconds} onChange={(v) => set({ duplicate_window_seconds: v })} min={1} max={3600} suffix="sec" />
            <Num label="Mention limit" value={p.mention_limit} onChange={(v) => set({ mention_limit: v })} min={0} max={100} hint="Users + roles mentioned in one message." />
            <Num label="Emoji limit" value={p.emoji_limit} onChange={(v) => set({ emoji_limit: v })} min={0} max={500} />
            <Num label="Link limit" value={p.link_limit} onChange={(v) => set({ link_limit: v })} min={0} max={100} hint="Links per message." />
            <Num label="Invite limit" value={p.invite_limit} onChange={(v) => set({ invite_limit: v })} min={0} max={100} hint="Discord invites per message." />
            <Num label="Attachment limit" value={p.attachment_limit} onChange={(v) => set({ attachment_limit: v })} min={0} max={100} />
            <Num label="Caps ratio" value={p.caps_ratio} onChange={(v) => set({ caps_ratio: v })} step={0.05} min={0} max={1} hint="Share of uppercase letters that counts as excessive (0–1)." />
            <Num label="Caps minimum length" value={p.caps_min_length} onChange={(v) => set({ caps_min_length: v })} min={1} max={200} suffix="chars" />
          </Group>
          <Group title="Response and repeat offenders">
            <Num label="Timeout duration" value={p.timeout_minutes} onChange={(v) => set({ timeout_minutes: v })} min={1} max={40320} suffix="min" />
            <Num label="Escalate after" value={p.escalate_after} onChange={(v) => set({ escalate_after: v })} min={1} max={50} suffix="warnings" hint="Repeat offenders get longer timeouts from this count on." />
            <Num label="Repeat decay" value={p.repeat_decay_hours} onChange={(v) => set({ repeat_decay_hours: v })} min={1} max={720} suffix="hours" hint="Warnings older than this no longer count." />
            <Lines label="Exempt role IDs" value={p.exempt_roles} onChange={(v) => set({ exempt_roles: v })} placeholder="role id per line" />
            <Lines label="Exempt channel IDs" value={p.exempt_channels} onChange={(v) => set({ exempt_channels: v })} placeholder="channel id per line" />
          </Group>
          <ToggleGroup>
            <Sw label="Delete spam messages" hint="Remove the messages that triggered the detection." value={p.delete_messages} onChange={(v) => set({ delete_messages: v })} />
            <Sw label="Warn on first offense" hint="Issue a warning before escalating to timeouts." value={p.warn_on_first} onChange={(v) => set({ warn_on_first: v })} />
          </ToggleGroup>
          <div className="px-5 py-4 text-[0.6875rem] leading-relaxed text-faint">
            Per-channel overrides (<span className="mono">channel_overrides</span>) can be edited in the JSON tab — for example to disable anti-spam in one busy channel or raise its mention limit.
          </div>
        </>
      );

    case "automod":
      return <AutoModSection p={p} set={set} guildId={guildId} />;

    case "verification":
      return (
        <>
          <VerificationPreview p={p} />
          <Group title="Method and roles">
            <Sel
              label="Verification method"
              value={p.method}
              onChange={(v) => set({ method: v })}
              options={[
                { value: "button", label: "Button — one click" },
                { value: "captcha", label: "Image CAPTCHA — type the code" },
                { value: "progressive", label: "Progressive — button, or CAPTCHA for young accounts" },
              ]}
              hint="Progressive requires the CAPTCHA step for accounts younger than the challenge age."
            />
            <Txt label="Verified role ID" value={p.verified_role_id ?? ""} onChange={(v) => set({ verified_role_id: v.trim() || null })} placeholder="Discord role ID" hint="Role granted when verification succeeds." />
            <Txt label="Quarantine role ID" value={p.quarantine_role_id ?? ""} onChange={(v) => set({ quarantine_role_id: v.trim() || null })} placeholder="Optional role ID" hint="Role applied while unverified and removed on success." />
            <Txt label="Prompt channel ID" value={p.prompt_channel_id ?? ""} onChange={(v) => set({ prompt_channel_id: v.trim() || null })} placeholder="Channel ID" hint="Used when prompts are not sent by DM." />
          </Group>
          <Group title="Timing and limits">
            <Num label="Timeout" value={p.timeout_seconds} onChange={(v) => set({ timeout_seconds: v })} min={30} max={86400} suffix="sec" hint="How long a pending verification stays valid." />
            <Num label="Minimum account age" value={p.min_account_age_days} onChange={(v) => set({ min_account_age_days: v })} min={0} max={3650} suffix="days" hint="Accounts younger than this cannot verify and are rejected." />
            <Num label="CAPTCHA below age" value={p.challenge_below_age_days} onChange={(v) => set({ challenge_below_age_days: v })} min={0} max={3650} suffix="days" hint="Progressive mode uses CAPTCHA for accounts younger than this. Must be below the minimum age." />
            <Num label="Challenge length" value={p.challenge_length} onChange={(v) => set({ challenge_length: v })} min={4} max={8} suffix="chars" hint="CAPTCHA code length (4–8)." />
            <Num label="Max attempts" value={p.max_attempts} onChange={(v) => set({ max_attempts: v })} min={1} max={10} />
          </Group>
          <Group title="Custom message" description="Text shown in the verification prompt. Keep it short and clear.">
            <Txt label="Title" value={p.title} onChange={(v) => set({ title: v })} />
            <Txt label="Button label" value={p.button_label} onChange={(v) => set({ button_label: v })} />
            <div className="sm:col-span-2">
              <Txt label="Body" value={p.body} onChange={(v) => set({ body: v })} textarea rows={3} />
            </div>
            <Txt label="Success message" value={p.success_message} onChange={(v) => set({ success_message: v })} textarea />
            <Txt label="Failure message" value={p.failure_message} onChange={(v) => set({ failure_message: v })} textarea />
          </Group>
          <ToggleGroup>
            <Sw label="Send prompt in direct messages" hint="When off, the prompt is posted in the prompt channel instead." value={p.send_in_dm} onChange={(v) => set({ send_in_dm: v })} />
            <Sw label="Kick on timeout" hint="Remove members who do not finish verification in time. Leave off to only expire the record." value={p.kick_on_timeout} onChange={(v) => set({ kick_on_timeout: v })} />
          </ToggleGroup>
        </>
      );

    case "phishing":
      return (
        <>
          <Group title="Response">
            <Num label="Timeout duration" value={p.timeout_minutes} onChange={(v) => set({ timeout_minutes: v })} min={1} max={40320} suffix="min" />
            <Num label="Reporting threshold" value={p.min_confidence_report} onChange={(v) => set({ min_confidence_report: v })} step={0.05} min={0.1} max={1} hint="Minimum confidence (0.1–1.0) for reporting a heuristic-only suspicious link." />
          </Group>
          <Group title="URL heuristics">
            <Sw label="Block punycode and non-ASCII hosts" value={p.block_punycode} onChange={(v) => set({ block_punycode: v })} />
            <Sw label="Flag link shorteners" value={p.block_shorteners} onChange={(v) => set({ block_shorteners: v })} />
            <Sw label="Flag frequently abused TLDs" value={p.block_suspicious_tlds} onChange={(v) => set({ block_suspicious_tlds: v })} />
          </Group>
          <Group title="Domain lists">
            <Lines label="Lookalike-protected domains" hint="Brands whose names must not be imitated. One domain per line." value={p.lookalike_protected_domains} onChange={(v) => set({ lookalike_protected_domains: v })} placeholder="discord.com" />
            <Lines label="Allowlisted domains" hint="Trusted domains that are never flagged by heuristics. One per line." value={p.allowlist_domains} onChange={(v) => set({ allowlist_domains: v })} placeholder="github.com" />
            <div className="sm:col-span-2">
              <Lines label="Extra blocklist" hint="Server-specific domains, URLs or keywords treated as known malicious. One per line." value={p.extra_blocklist} onChange={(v) => set({ extra_blocklist: v })} placeholder="bad-domain.example" />
            </div>
          </Group>
          <ToggleGroup>
            <Sw label="Delete malicious messages" value={p.action_delete} onChange={(v) => set({ action_delete: v })} />
            <Sw label="Timeout the sender" value={p.action_timeout} onChange={(v) => set({ action_timeout: v })} />
            <Sw label="Warn the sender" value={p.action_warn} onChange={(v) => set({ action_warn: v })} />
            <Sw label="Use Google Safe Browsing" hint="Requires GUARD_SAFE_BROWSING_KEY on the API and a Pro or Enterprise plan." value={p.use_safe_browsing} onChange={(v) => set({ use_safe_browsing: v })} />
            <Sw label="Use URLhaus" hint="Requires GUARD_URLHAUS_KEY on the API and a Pro or Enterprise plan." value={p.use_urlhaus} onChange={(v) => set({ use_urlhaus: v })} />
          </ToggleGroup>
          <div className="px-5 py-4 text-[0.6875rem] leading-relaxed text-faint">Guard never visits, downloads or executes links to inspect them. An unflagged link is not guaranteed safe.</div>
        </>
      );

    case "impersonation":
      return (
        <>
          <Group title="Matching">
            <Num label="Similarity threshold" value={p.similarity_threshold} onChange={(v) => set({ similarity_threshold: v })} min={0} max={4} hint="Maximum edit distance for fuzzy name matches (0–4)." />
            <Num label="Minimum name length" value={p.min_name_length} onChange={(v) => set({ min_name_length: v })} min={3} max={32} hint="Short protected names are only matched exactly." />
            <Lines label="Exempt role IDs" hint="Roles whose members are never flagged. One per line." value={p.exempt_roles} onChange={(v) => set({ exempt_roles: v })} />
            <div className="space-y-1.5 sm:col-span-2">
              <ToggleRow title="Protect trusted administrators' names" description="Automatically protect the names of every trusted administrator in this server." checked={!!p.protect_trusted_admins} onChange={(v) => set({ protect_trusted_admins: v })} />
            </div>
          </Group>
          <ToggleGroup>
            <Sw label="Warn the member" value={p.action_warn} onChange={(v) => set({ action_warn: v })} />
            <Sw label="Reset nickname" hint="Remove an impersonating nickname when Guard can edit the member." value={p.action_reset_nickname} onChange={(v) => set({ action_reset_nickname: v })} />
            <Sw label="Quarantine the member" value={p.action_quarantine} onChange={(v) => set({ action_quarantine: v })} />
            <Sw label="Notify administrators" value={p.notify_admins} onChange={(v) => set({ notify_admins: v })} />
          </ToggleGroup>
          <IdentitiesEditor identities={Array.isArray(p.protected_identities) ? p.protected_identities : []} onChange={(v) => set({ protected_identities: v })} />
        </>
      );

    case "antibot":
      return (
        <>
          <Group title="Approval policy">
            <Sel
              label="Action on unauthorized bot"
              value={p.on_unauthorized}
              onChange={(v) => set({ on_unauthorized: v })}
              options={[
                { value: "notify", label: "Notify administrators only" },
                { value: "quarantine", label: "Quarantine (remove dangerous permissions)" },
                { value: "kick", label: "Kick the bot" },
              ]}
              hint="Applied only when the bot is not allowlisted and the confidence threshold is met."
            />
            <Num label="Minimum confidence for action" value={p.min_confidence_for_action} onChange={(v) => set({ min_confidence_for_action: v })} step={0.05} min={0} max={1} hint="0–1. Higher values act only on clear-cut cases." />
          </Group>
          <ToggleGroup>
            <Sw label="Require approval" hint="Bots that are not allowlisted are treated as unauthorized." value={p.require_approval} onChange={(v) => set({ require_approval: v })} />
            <Sw label="Notify administrators" value={p.notify_admins} onChange={(v) => set({ notify_admins: v })} />
          </ToggleGroup>
          <Group title="Lists">
            <Lines label="Allowlisted bot user IDs" hint="Bots that may join without review. One user ID per line." value={p.allowlist_user_ids} onChange={(v) => set({ allowlist_user_ids: v })} />
            <Lines label="Dangerous permissions" hint="Discord permission names considered dangerous for a bot, one per line." value={p.dangerous_permissions} onChange={(v) => set({ dangerous_permissions: v })} placeholder="ADMINISTRATOR" />
          </Group>
          <div className="px-5 py-4 text-[0.6875rem] leading-relaxed text-faint">Guard never removes legitimate integrations unless this policy explicitly tells it to, and it always respects its own role hierarchy.</div>
        </>
      );

    case "account_security":
      return (
        <>
          <Group title="Signals">
            <Num label="Minimum account age" value={p.min_account_age_days} onChange={(v) => set({ min_account_age_days: v })} min={0} max={3650} suffix="days" />
            <Num label="Auto-quarantine score" value={p.auto_quarantine_score} onChange={(v) => set({ auto_quarantine_score: v })} min={50} max={100} hint="Risk score (50–100) at which a new member is quarantined. Strong signals are still required." />
            <div className="sm:col-span-2">
              <ToggleRow title="Flag missing avatar" description="Adds a small weight when an account has no avatar." checked={!!p.flag_missing_avatar} onChange={(v) => set({ flag_missing_avatar: v })} />
            </div>
          </Group>
          <Group title="Risk weights" description="Each signal contributes its weight to a 0–100 score. A risk score is a signal for review — never proof on its own." cols={3}>
            {WEIGHT_FIELDS.map(([k, label, hint]) => (
              <Num key={k} label={label} hint={hint} value={p.weights?.[k]} onChange={(v) => set({ weights: { ...(p.weights ?? {}), [k]: v } })} min={0} max={100} />
            ))}
          </Group>
        </>
      );

    case "moderation":
      return (
        <>
          <Group title="Moderation policy">
            <Num label="Escalation window" value={p.escalation_window_days} onChange={(v) => set({ escalation_window_days: v })} min={1} max={3650} suffix="days" hint="Offenses older than this do not count toward escalation." />
            <Num label="Max ban delete window" value={p.max_ban_delete_seconds} onChange={(v) => set({ max_ban_delete_seconds: v })} min={0} max={604800} suffix="sec" hint="Upper bound for delete_message_seconds on bans (Discord allows up to 604800)." />
            <Num label="Duplicate action guard" value={p.duplicate_action_guard_seconds} onChange={(v) => set({ duplicate_action_guard_seconds: v })} min={0} max={3600} suffix="sec" hint="Minimum gap between identical automated actions against the same member." />
          </Group>
          <ToggleGroup>
            <Sw label="Enable punishment escalation" hint="Apply escalation steps automatically from the list below." value={p.escalation_enabled} onChange={(v) => set({ escalation_enabled: v })} />
            <Sw label="Direct message on action" hint="Tell the member what action was taken and why, when possible." value={p.dm_on_action} onChange={(v) => set({ dm_on_action: v })} />
            <Sw label="Require a reason for bans" value={p.require_reason_for_ban} onChange={(v) => set({ require_reason_for_ban: v })} />
          </ToggleGroup>
          <EscalationEditor steps={Array.isArray(p.escalation_steps) ? p.escalation_steps : []} onChange={(v) => set({ escalation_steps: v })} />
        </>
      );

    default:
      return <div className="p-6 text-sm text-muted">No editor is available for this policy. Use the JSON tab.</div>;
  }
}

