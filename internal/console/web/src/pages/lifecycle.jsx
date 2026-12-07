import { useCallback, useMemo, useState } from "react";
import { ChevronRight, ClipboardCheck, FileWarning, GitBranch, RefreshCcw, Siren, TriangleAlert } from "lucide-react";
import { useApi, useDebounced } from "@/lib/hooks";
import { useWorkspace } from "@/lib/workspace";
import {
  approvalStateLabel,
  approvalStateTone,
  changeStatusLabel,
  changeStatusTone,
  deadManAge,
  deadManLabel,
  deadManTone,
  deployStateLabel,
  deployStateTone,
  evidenceVerdict,
  formatDateTime,
  formatNumber,
  lifecycleStageLabel,
  repoLabel,
  riskTierLabel,
  shortSha,
  timeAgo,
  truncate,
  windowLabel,
} from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { SearchInput } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { StatusPill } from "@/components/ui/status-pill";
import { Table, THead, TH, TR, TD, TableEmpty } from "@/components/ui/table";
import { TableSkeleton } from "@/components/ui/skeleton";
import { Pagination, PAGE_SIZE_OPTIONS, useCursorPager } from "@/components/flows/pagination";
import { StatStrip, StatStripSkeleton } from "@/components/flows/stat-strip";
import { ErrorPanel } from "@/components/flows/error-panel";
import { Notice } from "@/components/flows/notice";
import { RefreshControl } from "@/components/flows/refresh-control";
import { facetOptions, pluralize } from "@/components/flows/helpers";

const COLUMNS = 10;
const STRIP_COLUMNS = "grid-cols-2 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-7";

const COMPLETED_STATES = new Set(["DEPLOYED", "MERGED_NO_DEPLOY", "ROLLED_BACK"]);
const AWAITING_STATES = new Set(["REVIEW", "MERGE_READY"]);

function ApprovalCell({ summary }) {
  if (!summary || summary.state === "none") {
    return <span className="text-[11px] text-muted-foreground">No approval recorded</span>;
  }
  const counts = [];
  if (summary.current) counts.push(`${summary.current} current`);
  if (summary.expired) counts.push(`${summary.expired} expired`);
  if (summary.stale) counts.push(`${summary.stale} stale`);
  if (summary.consumed) counts.push(`${summary.consumed} consumed`);
  if (!counts.length && summary.other) counts.push(`${summary.other} recorded`);
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <Badge variant={approvalStateTone(summary.state) === "muted" ? "muted" : approvalStateTone(summary.state)} size="sm" dot>
        {approvalStateLabel(summary.state)}
      </Badge>
      <span className="truncate text-[10.5px] leading-4 text-muted-foreground" title={counts.join(", ")}>
        {counts.join(" · ")}
        {summary.required ? ` · needs ${summary.required}` : ""}
      </span>
    </div>
  );
}

function MergeCell({ merge }) {
  if (!merge?.recorded) return <span className="text-[11px] text-muted-foreground">No receipt</span>;
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="mono text-[11px]" title={merge.commit}>
        {merge.commit ? shortSha(merge.commit, 10) : merge.operation_id || "recorded"}
      </span>
      <span className="text-[10.5px] leading-4 text-muted-foreground">
        {merge.verified ? "verified receipt" : merge.state || "recorded"}
      </span>
    </div>
  );
}

function DeployCell({ deploy }) {
  if (!deploy) return <span className="text-[11px] text-muted-foreground">No receipt</span>;
  if (deploy.not_measured) {
    return (
      <div className="flex min-w-0 flex-col gap-0.5" title={deploy.not_measured_reason}>
        <Badge variant="muted" size="sm">Not measured</Badge>
        <span className="text-[10.5px] leading-4 text-muted-foreground">no deployment receipt</span>
      </div>
    );
  }
  const tone = deploy.verified ? "success" : deployStateTone(deploy.state);
  return (
    <div className="flex min-w-0 flex-col gap-0.5" title={deploy.receipt_status || deploy.detail || ""}>
      <Badge variant={tone === "muted" ? "muted" : tone} size="sm" dot>
        {deploy.verified ? "Verified" : deployStateLabel(deploy.state)}
      </Badge>
      <span className="max-w-[150px] truncate text-[10.5px] leading-4 text-muted-foreground">
        {deploy.target ? `${deploy.target}/${deploy.environment || "?"}` : deploy.operation_id || "recorded"}
      </span>
    </div>
  );
}

function DeadManCell({ deadMan }) {
  if (!deadMan?.stuck) {
    return <span className="text-[11px] text-muted-foreground">No signal</span>;
  }
  return (
    <div className="flex min-w-0 flex-col gap-0.5" title={deadMan.detail}>
      <Badge variant={deadManTone(deadMan)} size="sm" dot>
        {deadManLabel(deadMan)}
      </Badge>
      <span className="text-[10.5px] leading-4 text-muted-foreground">
        {deadManAge(deadMan) ? `${deadManAge(deadMan)} waiting` : "bounded wait exceeded"}
      </span>
    </div>
  );
}

export function LifecyclePage() {
  const { window: windowKey, setWindow, autoRefresh, refreshNonce, refreshAll } = useWorkspace();
  const [query, setQuery] = useState("");
  const debouncedQuery = useDebounced(query, 300);
  const [state, setState] = useState("");
  const [stuckOnly, setStuckOnly] = useState(false);
  const [limit, setLimit] = useState(25);

  const filterKey = [debouncedQuery, state, stuckOnly, limit, windowKey].join("|");
  const pager = useCursorPager(filterKey);

  const { data, error, loading, updatedAt } = useApi("/lifecycle", {
    params: {
      window: windowKey,
      query: debouncedQuery,
      state,
      stuck: stuckOnly ? "true" : "",
      limit,
      cursor: pager.cursor,
    },
    pollMs: autoRefresh ? 30000 : 0,
    deps: [refreshNonce],
  });

  const handleRefresh = useCallback(() => refreshAll(), [refreshAll]);

  const changes = useMemo(() => (Array.isArray(data?.changes) ? data.changes : []), [data]);
  const page = data?.page || {};
  const facets = data?.facets || {};
  const pageCount = Math.max(1, Math.ceil((Number(page.total) || 0) / limit));
  const warnings = useMemo(() => (Array.isArray(data?.warnings) ? data.warnings : []), [data]);
  const filtersActive = Boolean(debouncedQuery || state || stuckOnly);

  const stateOptions = useMemo(
    () => [
      { value: "", label: "All lifecycle states" },
      ...facetOptions(facets, "statuses").map((facet) => ({
        value: facet.value,
        label: `${changeStatusLabel(facet.value)} (${formatNumber(facet.count)})`,
      })),
    ],
    [facets],
  );

  const stats = useMemo(() => {
    const total = Number(page.total) || 0;
    const awaiting = changes.filter((change) => AWAITING_STATES.has(String(change.state || "").toUpperCase())).length;
    const inFlight = changes.filter((change) => ["ACTIVE", "RECONCILING"].includes(String(change.stage || "").toUpperCase())).length;
    const completed = changes.filter((change) => COMPLETED_STATES.has(String(change.state || "").toUpperCase())).length;
    const noEvidence = changes.filter((change) => !change.evidence_recorded).length;
    return [
      {
        key: "total",
        label: "Lifecycle changes",
        value: formatNumber(total),
        sub: windowLabel(windowKey),
        hint: "Durable lifecycle changes whose last update falls inside the selected window.",
      },
      {
        key: "stuck",
        label: "Dead-man signals",
        value: formatNumber(data?.stuck || 0),
        tone: data?.stuck ? "danger" : "",
        muted: !data?.stuck,
        sub: "stuck approval, merge, deploy or rollback",
        hint: "Derived from durable timestamps and the configured bounds. A signal is a finding, not a paging delivery.",
      },
      {
        key: "awaiting",
        label: "Awaiting approval",
        value: formatNumber(awaiting),
        tone: "warning",
        sub: "on this page",
        hint: "Changes in REVIEW or MERGE_READY. Approvals arrive from the provider-verified forge or Teams path.",
      },
      {
        key: "active",
        label: "In flight",
        value: formatNumber(inFlight),
        tone: "info",
        sub: "on this page",
        hint: "Changes whose lifecycle stage is active or reconciling.",
      },
      {
        key: "completed",
        label: "Shipped",
        value: formatNumber(completed),
        tone: "success",
        sub: "on this page",
        hint: "DEPLOYED, MERGED_NO_DEPLOY or ROLLED_BACK.",
      },
      {
        key: "evidence",
        label: "Without bundle",
        value: formatNumber(noEvidence),
        muted: noEvidence === 0,
        sub: "on this page",
        hint: "Changes with no recorded signed evidence bundle. Missing evidence is shown as missing, never as success.",
      },
      {
        key: "live",
        label: "Lifecycle",
        value: data?.lifecycle_enabled ? "Enabled" : "Disabled",
        tone: data?.lifecycle_enabled ? "success" : "warning",
        sub: data?.lifecycle_enabled ? "workflow admitted" : "views only",
        hint: "The lifecycle is disabled by default; while disabled the console still shows durable records but admits no new lifecycle work.",
      },
    ];
  }, [changes, data, windowKey, page.total]);

  const initialLoad = loading && !data;

  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-5 sm:px-6 lg:px-8">
      <PageHeader
        eyebrow="Factory"
        title="Lifecycle"
        description="Read-only lifecycle, deploy and evidence state over the durable store. Every action is a copyable CLI command; this console never mutates a change and never creates an approval."
        actions={
          <>
            <Button as="a" href="#/reviews" variant="outline" size="sm" icon={<ClipboardCheck />}>
              Review queue
            </Button>
            <RefreshControl updatedAt={data?.generated_at || updatedAt} loading={loading} onRefresh={handleRefresh} />
          </>
        }
        meta={
          <>
            <Badge variant="muted" size="sm" dot>
              Window: {windowLabel(windowKey)}
            </Badge>
            <span className="tabular">
              {data ? `${pluralize(Number(page.total) || 0, "change")}` : "Loading lifecycle changes…"}
            </span>
            <span aria-hidden="true" className="text-border-strong">
              ·
            </span>
            <span>{autoRefresh ? "Auto-refresh every 30s" : "Auto-refresh paused"}</span>
            <span>Approvals stay on the provider-verified forge or Teams path</span>
          </>
        }
      />

      {error && !data ? (
        <ErrorPanel error={error} onRetry={handleRefresh} title="The lifecycle ledger could not be loaded" />
      ) : (
        <div className="space-y-4">
          {warnings.length ? (
            <div className="space-y-2" role="status">
              {warnings.map((warning) => (
                <Notice key={warning} tone="warning" title="Lifecycle notice" icon={<TriangleAlert />}>
                  {warning}
                </Notice>
              ))}
            </div>
          ) : null}

          {initialLoad ? (
            <StatStripSkeleton items={7} columnsClassName={STRIP_COLUMNS} />
          ) : (
            <StatStrip items={stats} label="Lifecycle portfolio summary" columnsClassName={STRIP_COLUMNS} />
          )}

          <Card className="overflow-hidden">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-2 border-b border-border px-3 py-2">
              <SearchInput
                className="w-full min-w-0 sm:w-72"
                value={query}
                placeholder="Search changes by ID, task or repository…"
                onChange={(event) => setQuery(event.target.value)}
                onClear={() => setQuery("")}
              />
              <Select
                ariaLabel="Filter by lifecycle state"
                value={state}
                onChange={(event) => setState(event.target.value)}
                options={stateOptions}
                className="w-[210px]"
              />
              <Button
                variant={stuckOnly ? "secondary" : "ghost"}
                size="sm"
                onClick={() => setStuckOnly((current) => !current)}
                icon={<Siren />}
                aria-pressed={stuckOnly}
              >
                Dead-man only
              </Button>
              {filtersActive ? (
                <Button
                  variant="ghost"
                  size="sm"
                  className="ml-auto text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setQuery("");
                    setState("");
                    setStuckOnly(false);
                  }}
                  icon={<RefreshCcw />}
                >
                  Clear filters
                </Button>
              ) : null}
            </div>

            {error && data ? (
              <div className="border-b border-border p-3">
                <Notice tone="warning" title="Refresh failed" icon={<FileWarning />}>
                  {error.message} Showing evidence generated {data?.generated_at ? timeAgo(data.generated_at) : "recently"}.
                </Notice>
              </div>
            ) : null}

            {initialLoad ? (
              <TableSkeleton rows={8} columns={8} showHeader={false} className="rounded-none border-0" />
            ) : (
              <div aria-busy={loading || undefined} className={loading && data ? "opacity-60 transition-opacity" : undefined}>
                <Table minWidth={1420}>
                  <THead>
                    <TR>
                      <TH>Change</TH>
                      <TH>State</TH>
                      <TH>Stage</TH>
                      <TH>Risk</TH>
                      <TH>Approvals</TH>
                      <TH>Merge receipt</TH>
                      <TH>Deployment</TH>
                      <TH>Dead-man</TH>
                      <TH>Updated</TH>
                      <TH className="w-8">
                        <span className="sr-only">Open change</span>
                      </TH>
                    </TR>
                  </THead>
                  <tbody>
                    {changes.length === 0 ? (
                      <TableEmpty
                        colSpan={COLUMNS}
                        title={filtersActive ? "No lifecycle changes match these filters" : "No lifecycle changes recorded in this window"}
                        description={
                          filtersActive
                            ? "Broaden the search, clear the state filter, or widen the window in the top bar."
                            : "The durable store has no lifecycle changes whose last update falls inside the selected window."
                        }
                        action={
                          <Button variant="secondary" size="sm" onClick={() => setWindow("all")}>
                            Search all time
                          </Button>
                        }
                        icon={<GitBranch aria-hidden="true" />}
                      />
                    ) : (
                      changes.map((change) => {
                        const lifecycleHref = `#/changes/${encodeURIComponent(change.change_id)}`;
                        const verdict = evidenceVerdict(change, change.evidence);
                        return (
                          <TR key={change.change_id} className="relative">
                            <TD>
                              <div className="flex min-w-0 flex-col gap-0.5">
                                <div className="flex min-w-0 items-center gap-1.5">
                                  <a
                                    href={lifecycleHref}
                                    title={change.change_id}
                                    aria-label={`Open change ${change.change_id}`}
                                    className="mono min-w-0 truncate text-[12px] font-medium text-foreground underline-offset-4 after:absolute after:inset-0 after:z-0 after:content-[''] hover:text-primary hover:underline focus-visible:outline-offset-4"
                                  >
                                    {change.change_id}
                                  </a>
                                  <Badge variant={verdict.tone === "muted" ? "muted" : verdict.tone} size="sm" title={verdict.detail}>
                                    {verdict.label}
                                  </Badge>
                                </div>
                                {change.task_preview ? (
                                  <p className="max-w-[280px] truncate text-[11px] leading-4 text-muted-foreground" title={change.task_preview}>
                                    {truncate(change.task_preview, 92)}
                                  </p>
                                ) : null}
                                <span className="inline-flex w-fit items-center gap-1 text-[10px] uppercase leading-4 tracking-[0.08em] text-muted-foreground">
                                  {change.scope || "no scope"} · {repoLabel(change.repository)}
                                </span>
                              </div>
                            </TD>
                            <TD>
                              <StatusPill kind="change" state={change.state} />
                            </TD>
                            <TD muted>
                              <div className="flex flex-col gap-0.5">
                                <span>{lifecycleStageLabel(change.stage)}</span>
                                {change.reconciliation?.active ? (
                                  <span className="text-[10.5px] text-warning">
                                    reconciling {change.reconciliation.kind || "operation"}
                                  </span>
                                ) : null}
                              </div>
                            </TD>
                            <TD>
                              <div className="flex flex-col gap-0.5">
                                <Badge variant={change.final_risk_tier ? (change.final_risk_tier === "high" ? "danger" : change.final_risk_tier === "low" ? "info" : "warning") : "muted"} size="sm">
                                  {riskTierLabel(change.final_risk_tier, change.final_risk_tier_source)}
                                </Badge>
                                {change.final_risk_tier_source === "triage-provisional" ? (
                                  <span className="text-[10.5px] leading-4 text-warning">final tier not measured</span>
                                ) : null}
                              </div>
                            </TD>
                            <TD>
                              <ApprovalCell summary={change.approval_summary} />
                            </TD>
                            <TD>
                              <MergeCell merge={change.merge} />
                            </TD>
                            <TD>
                              <DeployCell deploy={change.deploy} />
                            </TD>
                            <TD>
                              <DeadManCell deadMan={change.dead_man} />
                            </TD>
                            <TD muted>
                              <span title={formatDateTime(change.updated_at)}>{timeAgo(change.updated_at)}</span>
                            </TD>
                            <TD>
                              <ChevronRight aria-hidden="true" className="h-3.5 w-3.5 text-muted-foreground/60" />
                            </TD>
                          </TR>
                        );
                      })
                    )}
                  </tbody>
                </Table>
              </div>
            )}

            <Pagination
              page={page}
              itemCount={changes.length}
              noun="changes"
              pageIndex={pager.pageIndex}
              pageCount={pageCount}
              pageSize={limit}
              pageSizeOptions={PAGE_SIZE_OPTIONS}
              onPageSizeChange={setLimit}
              onPrev={pager.goPrev}
              onNext={() => pager.goNext(page.next_cursor)}
              prevDisabled={!pager.canPrev}
              nextDisabled={!page.next_cursor}
              loading={loading}
            />
          </Card>

          <p className="px-1 text-[10.5px] leading-relaxed text-muted-foreground">
            Evidence source: <span className="mono">changes/&lt;id&gt;.json</span>, the triage and approval stores,
            merge operation receipts, deploy and rollback receipts, and the signed bundle recorded on the change. A
            missing receipt is shown as <span className="font-semibold">not measured</span>, never as a success. Actions
            stay in the authenticated CLI; approvals are provider-verified forge or Teams decisions.
          </p>
        </div>
      )}
    </div>
  );
}
