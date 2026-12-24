"use client";

import { useState } from "react";
import Link from "next/link";
import { Filter, Search, Siren } from "lucide-react";
import { useGuild } from "@/components/providers";
import { Button, Card, EmptyState, Input, LoadError, PageHeader, Select, Skeleton } from "@/components/ui";
import { IncidentRowItem, Pagination } from "@/components/dashboard/ui";
import { useApi, useDebounced } from "@/lib/hooks";
import { CATEGORY_LABELS, INCIDENT_STATUSES, titleCase } from "@/lib/format";
import type { IncidentRow, Page } from "@/lib/types";

const LIMIT = 20;

export default function IncidentsPage() {
  const { guildId, live } = useGuild();
  const [status, setStatus] = useState("");
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const q = useDebounced(search, 300);

  const params = new URLSearchParams();
  if (status) params.set("status", status);
  if (category) params.set("category", category);
  if (q.trim()) params.set("search", q.trim());
  params.set("limit", String(LIMIT));
  params.set("offset", String(offset));

  const { data, error, loading, reload } = useApi<{ incidents: Page<IncidentRow> }>(guildId ? `/guilds/${guildId}/incidents?${params.toString()}` : null, [guildId, live.version, status, category, q, offset]);

  if (!guildId) return null;
  const items = data?.incidents.items ?? [];
  const total = data?.incidents.total ?? 0;
  const filtersActive = !!(status || category || search);

  return (
    <>
      <PageHeader
        eyebrow="Incident Center"
        title="Incidents"
        description="Related detections are correlated into incidents. Open an incident to review evidence, the timeline, automated responses and resolution notes."
      />

      <Card className="mb-5 p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input
              className="pl-9"
              placeholder="Search title, summary, category or incident id…"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setOffset(0);
              }}
              aria-label="Search incidents"
            />
          </div>
          <div className="grid grid-cols-2 gap-2 sm:flex sm:items-center">
            <Select
              className="sm:w-44"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value);
                setOffset(0);
              }}
              aria-label="Filter by category"
            >
              <option value="">All categories</option>
              {Object.entries(CATEGORY_LABELS)
                .filter(([k]) => ["anti_raid", "anti_nuke", "anti_spam", "automod", "verification", "phishing", "impersonation", "antibot", "account_security", "moderation"].includes(k))
                .map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
            </Select>
            <Select
              className="sm:w-40"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                setOffset(0);
              }}
              aria-label="Filter by status"
            >
              <option value="">All statuses</option>
              {INCIDENT_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {titleCase(s)}
                </option>
              ))}
            </Select>
            {filtersActive && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setStatus("");
                  setCategory("");
                  setSearch("");
                  setOffset(0);
                }}
              >
                Clear filters
              </Button>
            )}
          </div>
        </div>
        {data && (
          <p className="mt-3 flex items-center gap-1.5 text-[0.6875rem] text-faint">
            <Filter className="h-3 w-3" /> {total} incident{total === 1 ? "" : "s"} match{total === 1 ? "es" : ""} these filters.
          </p>
        )}
      </Card>

      {error && !data && <LoadError className="mb-5" message={error} onRetry={reload} />}

      {loading && !data ? (
        <div className="space-y-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-24 w-full rounded-xl" />
          ))}
        </div>
      ) : items.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Siren className="h-5 w-5" />}
            title={filtersActive ? "No incidents match these filters" : "No incidents yet"}
            description={filtersActive ? "Try clearing the filters or widening the search." : "When Guard correlates related detections — a raid, a nuke attempt, a phishing wave — the incident appears here automatically."}
            action={filtersActive ? <Button variant="outline" size="sm" onClick={() => { setStatus(""); setCategory(""); setSearch(""); setOffset(0); }}>Clear filters</Button> : <Link href="/dashboard/protection"><Button variant="outline" size="sm">Review protection settings</Button></Link>}
          />
        </Card>
      ) : (
        <div className="space-y-2.5">
          {items.map((i) => (
            <IncidentRowItem key={i.id} incident={i} />
          ))}
        </div>
      )}

      {data && (
        <Card className="mt-4 overflow-hidden">
          <Pagination total={total} limit={LIMIT} offset={offset} onOffset={setOffset} />
        </Card>
      )}
    </>
  );
}
