"use client";

import { useEffect } from "react";
import { RefreshCw, ShieldCheck, ShieldAlert } from "lucide-react";
import { PageHero } from "@/components/marketing";
import { Badge, Button, Card, LoadError, Skeleton, StatusDot } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import { fmtDate, fmtRelative, statusTone } from "@/lib/format";
import type { StatusInfo } from "@/lib/types";

export default function StatusPage() {
  const { data, error, loading, reload } = useApi<StatusInfo>("/status");

  useEffect(() => {
    const t = setInterval(reload, 30000);
    return () => clearInterval(t);
  }, [reload]);

  const overall = data?.status ?? "";

  return (
    <>
      <PageHero
        eyebrow="Status"
        title="Guard service status"
        lead="This page reads the live status endpoint of the Guard deployment that serves this website. It reports only what that deployment can actually observe."
      />
      <div className="mx-auto max-w-4xl px-5 py-12 sm:px-8">
        {error && !data && <LoadError message={error} onRetry={reload} />}
        {loading && !data && (
          <div className="space-y-4">
            <Skeleton className="h-24 w-full rounded-2xl" />
            <Skeleton className="h-64 w-full rounded-2xl" />
          </div>
        )}
        {data && (
          <div className="space-y-6">
            <Card className="flex flex-wrap items-center justify-between gap-4 p-5">
              <div className="flex items-center gap-4">
                <div className={`flex h-11 w-11 items-center justify-center rounded-xl border ${overall === "ok" ? "border-ok/30 bg-ok/10 text-ok" : "border-warn/30 bg-warn/10 text-warn"}`}>
                  {overall === "ok" ? <ShieldCheck className="h-5 w-5" /> : <ShieldAlert className="h-5 w-5" />}
                </div>
                <div>
                  <p className="text-base font-semibold">{overall === "ok" ? "All monitored systems operational" : overall === "degraded" ? "Degraded service" : "Status unavailable"}</p>
                  <p className="mt-0.5 text-xs text-muted">
                    Updated {fmtRelative(data.updated_at)} · {fmtDate(data.updated_at)} · API v{data.version}
                  </p>
                </div>
              </div>
              <Button variant="outline" size="sm" onClick={reload}>
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </Button>
            </Card>

            <Card className="overflow-hidden">
              <div className="border-b border-line px-5 py-3.5">
                <h2 className="text-sm font-semibold">Services</h2>
              </div>
              <ul className="divide-y divide-line">
                {data.services.map((s) => (
                  <li key={s.name} className="flex items-center justify-between gap-4 px-5 py-4">
                    <div className="flex min-w-0 items-center gap-3">
                      <StatusDot tone={statusTone(s.status) === "muted" ? "muted" : (statusTone(s.status) as "ok" | "warn" | "danger" | "muted")} pulse={s.status === "operational"} />
                      <div className="min-w-0">
                        <p className="text-sm font-medium">{s.name}</p>
                        <p className="mt-0.5 truncate text-xs text-muted">{s.detail}</p>
                      </div>
                    </div>
                    <Badge tone={statusTone(s.status) === "muted" ? "neutral" : (statusTone(s.status) as "ok" | "warn" | "danger" | "info" | "accent")}>{s.status.replace(/_/g, " ")}</Badge>
                  </li>
                ))}
              </ul>
            </Card>

            <Card className="p-5">
              <h2 className="text-sm font-semibold">Bot heartbeat</h2>
              <p className="mt-1 text-xs leading-relaxed text-muted">
                The bot writes a heartbeat every 15 seconds. A missing or stale heartbeat is shown as <code className="mono">unknown</code> — Guard does not guess whether the bot is online.
              </p>
              {data.bot ? (
                <dl className="mt-4 grid gap-2 sm:grid-cols-2">
                  {Object.entries(data.bot).map(([k, v]) => (
                    <div key={k} className="rounded-lg border border-line bg-surface-2/50 px-3 py-2">
                      <dt className="eyebrow text-[0.5625rem] text-faint">{k.replace(/_/g, " ")}</dt>
                      <dd className="mono mt-0.5 break-all text-xs">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
                    </div>
                  ))}
                </dl>
              ) : (
                <p className="mt-3 text-xs text-faint">No recent bot heartbeat has been recorded by this deployment.</p>
              )}
            </Card>

            <p className="text-xs leading-relaxed text-faint">
              The status page does not report uptime percentages, historical incidents or third-party infrastructure it cannot see. Discord gateway availability is operated by Discord and is outside Guard&apos;s control. For real-time alerting, connect your own monitoring to <code className="mono">/api/v1/metrics</code> and the bot&apos;s metrics endpoint.
            </p>
          </div>
        )}
      </div>
    </>
  );
}
