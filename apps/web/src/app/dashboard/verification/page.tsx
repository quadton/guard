"use client";

import { useState } from "react";
import Link from "next/link";
import { BadgeCheck, Clock, Settings2, ShieldQuestion, UserCheck, XCircle } from "lucide-react";
import { useGuild } from "@/components/providers";
import { Badge, Button, Card, CardHeader, EmptyState, LoadError, PageHeader, Select, Skeleton, StatusDot } from "@/components/ui";
import { Pagination, StatCard } from "@/components/dashboard/ui";
import { VerificationPreview } from "@/components/dashboard/policy-forms";
import { useApi } from "@/lib/hooks";
import { fmtDate, fmtDuration, fmtRelative, pct, titleCase } from "@/lib/format";
import type { Page, VerificationOverview, VerificationRecord } from "@/lib/types";

const LIMIT = 20;

function recordTone(status: string): "ok" | "warn" | "danger" | "neutral" | "info" {
  if (status === "verified") return "ok";
  if (status === "pending") return "warn";
  if (status === "failed") return "danger";
  if (status === "escalated") return "info";
  return "neutral";
}

export default function VerificationPage() {
  const { guildId, live } = useGuild();
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const overview = useApi<VerificationOverview>(guildId ? `/guilds/${guildId}/verification` : null, [guildId, live.version]);
  const params = new URLSearchParams();
  if (status) params.set("status", status);
  params.set("limit", String(LIMIT));
  params.set("offset", String(offset));
  const records = useApi<{ records: Page<VerificationRecord> }>(guildId ? `/guilds/${guildId}/verification/records?${params.toString()}` : null, [guildId, live.version, status, offset]);

  if (!guildId) return null;
  const o = overview.data;
  const s = o?.stats_30d;
  const p = o?.policy ?? {};
  const list = records.data?.records.items ?? [];

  return (
    <>
      <PageHeader
        eyebrow="Verification"
        title="Verification manager"
        description="Verification settings, statistics, failed attempts and a preview of the prompt members receive."
        actions={
          <Link href="/dashboard/protection?module=verification">
            <Button variant="primary" size="sm">
              <Settings2 className="h-3.5 w-3.5" /> Edit verification policy
            </Button>
          </Link>
        }
      />

      {(overview.error || records.error) && !overview.data && <LoadError className="mb-5" message={overview.error ?? records.error ?? ""} onRetry={overview.reload} />}

      <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-4 xl:grid-cols-7">
        <StatCard label="Started · 30d" value={s ? s.total : "—"} icon={<ShieldQuestion className="h-4 w-4" />} loading={!s} />
        <StatCard label="Verified" value={s ? s.verified : "—"} tone="ok" icon={<BadgeCheck className="h-4 w-4" />} loading={!s} />
        <StatCard label="Pending" value={s ? s.pending : "—"} tone="warn" icon={<Clock className="h-4 w-4" />} loading={!s} />
        <StatCard label="Failed" value={s ? s.failed : "—"} tone="danger" icon={<XCircle className="h-4 w-4" />} loading={!s} />
        <StatCard label="Expired" value={s ? s.expired : "—"} loading={!s} />
        <StatCard label="Escalated" value={s ? s.escalated : "—"} loading={!s} />
        <StatCard label="Conversion" value={s ? pct(s.conversion_rate) : "—"} hint={s?.avg_completion_seconds != null ? `avg ${fmtDuration(s.avg_completion_seconds)}` : undefined} tone="accent" icon={<UserCheck className="h-4 w-4" />} loading={!s} />
      </div>

      <div className="mb-5 grid gap-5 xl:grid-cols-[1fr_1.15fr]">
        <Card className="overflow-hidden">
          <CardHeader
            title="Current configuration"
            description="The live verification policy for this server."
            actions={
              <Badge tone={o?.policy?.enabled ? "ok" : "neutral"}>
                <StatusDot tone={o?.policy?.enabled ? "ok" : "muted"} /> {o?.policy?.enabled ? "Enabled" : "Disabled"}
              </Badge>
            }
          />
          {!o ? (
            <div className="space-y-3 p-5">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : (
            <dl className="divide-y divide-line/70 px-5">
              {[
                ["Method", p.method === "progressive" ? "Progressive (button or CAPTCHA by account age)" : p.method === "captcha" ? "Image CAPTCHA" : "Button"],
                ["Verified role", p.verified_role_id ?? "Not set"],
                ["Quarantine role", p.quarantine_role_id ?? "Not set"],
                ["Prompt delivery", p.send_in_dm ? "Direct message" : `Prompt channel ${p.prompt_channel_id ?? "(not set)"}`],
                ["Timeout", `${p.timeout_seconds ?? 0} seconds`],
                ["Attempts / challenge", `${p.max_attempts ?? 0} attempts · ${p.challenge_length ?? 0}-character code`],
                ["Account age", p.min_account_age_days > 0 ? `Accounts younger than ${p.min_account_age_days} days are rejected` : "No minimum age"],
                ["Progressive CAPTCHA below", `${p.challenge_below_age_days ?? 0} days`],
                ["On timeout", p.kick_on_timeout ? "Kick the member" : "Expire the record only"],
                ["Title", p.title || "—"],
                ["Button label", p.button_label || "—"],
              ].map(([k, v]) => (
                <div key={String(k)} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm">
                  <dt className="text-xs text-muted">{k}</dt>
                  <dd className="max-w-[65%] break-words text-right text-xs text-fg">{String(v)}</dd>
                </div>
              ))}
            </dl>
          )}
          {o && !o.policy?.enabled && (
            <div className="border-t border-line bg-surface-2/40 px-5 py-3 text-xs leading-relaxed text-muted">
              Verification is currently disabled, so new members are not prompted. Enable it in the policy editor; a verified role is required when verification is enabled.
            </div>
          )}
        </Card>

        <Card className="overflow-hidden">
          <CardHeader title="Customization preview" description="Rendered from the stored policy values. Edit them in the verification policy." />
          {!o ? (
            <div className="p-5">
              <Skeleton className="h-56 w-full" />
            </div>
          ) : (
            <VerificationPreview p={p} />
          )}
        </Card>
      </div>

      <Card className="overflow-hidden">
        <CardHeader
          title="Verification records"
          description="Recent verification attempts, failures and escalations. Failed CAPTCHA answers are stored only as a SHA-256 hash and are never kept in clear text."
          actions={
            <Select
              className="h-8 w-40 text-xs"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                setOffset(0);
              }}
              aria-label="Filter records by status"
            >
              <option value="">All statuses</option>
              {["pending", "verified", "failed", "expired", "escalated"].map((x) => (
                <option key={x} value={x}>
                  {titleCase(x)}
                </option>
              ))}
            </Select>
          }
        />
        {records.error && !records.data && <div className="p-5"><LoadError message={records.error} onRetry={records.reload} /></div>}
        {records.loading && !records.data ? (
          <div className="space-y-3 p-5">{Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
        ) : list.length === 0 ? (
          <EmptyState icon={<BadgeCheck className="h-5 w-5" />} title={status ? `No ${status} records` : "No verification records yet"} description="Records are created when a member starts verification. Make sure verification is enabled and the bot can send the prompt." />
        ) : (
          <div className="scroll-slim overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead>
                <tr className="border-b border-line text-[0.6875rem] uppercase tracking-wide text-faint">
                  <th className="px-4 py-3 font-medium">Member</th>
                  <th className="px-4 py-3 font-medium">Method</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Attempts</th>
                  <th className="px-4 py-3 font-medium">Started</th>
                  <th className="px-4 py-3 font-medium">Completed</th>
                  <th className="px-4 py-3 font-medium">Expires</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {list.map((r) => (
                  <tr key={r.id} className="align-top">
                    <td className="px-4 py-3">
                      <p className="text-xs font-medium">{r.username || "Member"}</p>
                      <p className="mono text-[0.625rem] text-faint">{r.user_id}</p>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone="neutral">{titleCase(r.method)}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={recordTone(r.status)}>{titleCase(r.status)}</Badge>
                    </td>
                    <td className="mono px-4 py-3 text-xs">{r.attempts}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-muted" title={fmtDate(r.created_at)}>{fmtRelative(r.created_at)}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-muted">{r.completed_at ? fmtDate(r.completed_at) : "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-muted">{r.expires_at ? fmtDate(r.expires_at) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {records.data && <Pagination total={records.data.records.total} limit={LIMIT} offset={offset} onOffset={setOffset} />}
      </Card>

      <p className="mt-4 text-xs leading-relaxed text-faint">
        Statistics cover the last 30 days. Escalated records are pending verifications that were challenged again (CAPTCHA) after a failure or policy escalation. Members who time out are recorded as expired; if “kick on timeout” is on, the bot also removes them when hierarchy allows.
      </p>
    </>
  );
}
