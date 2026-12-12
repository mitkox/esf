import { useCallback, useMemo } from "react";
import { ClipboardCheck, FileWarning, GitBranch, Play, ShieldCheck, Siren, Terminal, TriangleAlert } from "lucide-react";
import { useApi } from "@/lib/hooks";
import { useWorkspace } from "@/lib/workspace";
import {
  approvalStateLabel,
  approvalStateTone,
  deadManAge,
  deadManLabel,
  deadManTone,
  deployStateLabel,
  deployStateTone,
  receiptState,
  evidenceVerdict,
  formatDate,
  formatDateTime,
  formatNumber,
  lifecycleStageLabel,
  repoLabel,
  riskTierLabel,
  shortSha,
  timeAgo,
} from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { StatusPill } from "@/components/ui/status-pill";
import { CopyButton } from "@/components/ui/copy-button";
import { StatStrip, StatStripSkeleton } from "@/components/flows/stat-strip";
import { ErrorPanel } from "@/components/flows/error-panel";
import { Notice } from "@/components/flows/notice";
import { RefreshControl } from "@/components/flows/refresh-control";
import { ActivationTable } from "@/components/flows/change-detail/activation-table";
import { ChangeMetaPanel } from "@/components/flows/change-detail/meta-panel";
import { ReviewPanel } from "@/components/flows/change-detail/review-panel";
import { TaskPanel } from "@/components/flows/change-detail/task-panel";
import { changeSpend, pluralize } from "@/components/flows/helpers";

const CONTAINER = "mx-auto w-full max-w-[1600px] px-4 py-5 sm:px-6 lg:px-8";
const STRIP_COLUMNS = "grid-cols-2 sm:grid-cols-3 xl:grid-cols-7";

function DetailSkeleton() {
  return (
    <div className={CONTAINER}>
      <div className="mb-5 space-y-3">
        <div className="skeleton h-3 w-20" />
        <div className="skeleton h-7 w-80 max-w-full" />
        <div className="skeleton h-4 w-96 max-w-full" />
        <div className="flex gap-2 pt-1">
          <div className="skeleton h-5 w-20 rounded-full" />
          <div className="skeleton h-5 w-28 rounded-full" />
          <div className="skeleton h-5 w-24 rounded-full" />
        </div>
      </div>
      <div className="space-y-4">
        <StatStripSkeleton items={7} columnsClassName={STRIP_COLUMNS} />
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="skeleton h-64 lg:col-span-8" />
          <div className="skeleton h-64 lg:col-span-4" />
        </div>
      </div>
    </div>
  );
}

function ChangeNotFound({ changeID }) {
  return (
    <div className={CONTAINER}>
      <PageHeader
        eyebrow="Change"
        title={<span className="mono break-all">{changeID || "Unknown change"}</span>}
        backHref="#/changes"
        backLabel="All changes"
      />
      <Card>
        <EmptyState
          icon={<FileWarning aria-hidden="true" />}
          title="Change not found"
          description={
            changeID
              ? `No durable change record matches “${changeID}”. It may have been pruned, or the link may be incorrect.`
              : "This route has no change identifier."
          }
          action={
            <div className="flex flex-wrap items-center justify-center gap-2">
              <Button as="a" href="#/changes" variant="secondary" size="sm" icon={<GitBranch />}>
                Back to changes
              </Button>
              <Button as="a" href="#/reviews" variant="ghost" size="sm" icon={<ClipboardCheck />}>
                Review queue
              </Button>
            </div>
          }
        />
      </Card>
    </div>
  );
}

export function ChangeDetailPage({ changeID }) {
  const { autoRefresh, refreshNonce, refreshAll } = useWorkspace();
  const path = changeID ? `/changes/${encodeURIComponent(changeID)}` : "";
  const { data, error, loading, updatedAt } = useApi(path, {
    enabled: Boolean(changeID),
    pollMs: autoRefresh ? 30000 : 0,
    deps: [refreshNonce],
  });
  const handleRefresh = useCallback(() => refreshAll(), [refreshAll]);

  const change = data?.change || null;
  const runs = useMemo(() => (Array.isArray(data?.runs) ? data.runs : []), [data]);
  const review = data?.review || {};
  const warnings = useMemo(() => (Array.isArray(data?.warnings) ? data.warnings : []), [data]);
  const lifecycle = data?.lifecycle_detail || null;
  const latest = runs.length ? runs[0] : null;

  const warningNotes = useMemo(() => {
    if (!change) return [];
    const evidencePattern = /no run evidence|evidence is unavailable|pruned/i;
    const notes = warnings.map((warning) => ({
      key: warning,
      title: evidencePattern.test(warning) ? "No retained run evidence" : "Recorded warning",
      body: warning,
    }));
    const hasEvidenceWarning = warnings.some((warning) => evidencePattern.test(warning));
    if ((!change.has_evidence || runs.length === 0) && !hasEvidenceWarning) {
      notes.push({
        key: "evidence",
        title: "No retained run evidence",
        body: `The durable change record reports has_evidence=${String(change.has_evidence)} and ${runs.length} resolved activation run${
          runs.length === 1 ? "" : "s"
        }. The change is still auditable, but gates, patch and run-level evidence cannot be shown here.`,
      });
    }
    return notes;
  }, [change, warnings, runs.length]);

  const stats = useMemo(() => {
    if (!change) return [];
    const spend = changeSpend(change);
    const activationCount = Array.isArray(change.activations) ? change.activations.length : 0;
    return [
      {
        key: "status",
        label: "Status",
        value: <StatusPill kind="change" state={change.status} />,
        sub: change.lifecycle ? `legacy ${change.legacy_status}` : "run-derived status",
        hint: change.lifecycle
          ? "Authoritative lifecycle state from the change artifact; the legacy run-derived status is shown beside it. Review decisions never mutate either from the console."
          : "Durable legacy change status from the change artifact. Review decisions never mutate it from the console.",
      },
      {
        key: "attempts",
        label: "Attempts",
        value: formatNumber(change.attempts),
        sub: "recorded activations",
        tone: Number(change.attempts) > 1 ? "warning" : "",
        hint: "Number of recorded activation attempts from the durable change record.",
      },
      {
        key: "tokens",
        label: "Total tokens",
        value: spend.tokensLabel,
        muted: spend.tokens === 0,
        sub: "aggregate",
        hint: "Sum of total_tokens recorded on the change. Zero means not reported, never estimated.",
      },
      {
        key: "cost",
        label: "Total cost",
        value: spend.costLabel,
        muted: !spend.reported,
        sub: "reported cost",
        hint: "Sum of total_cost_usd recorded on the change. The console never estimates cost.",
      },
      {
        key: "runs",
        label: "Resolved runs",
        value: formatNumber(runs.length),
        sub: `${pluralize(activationCount, "activation")} recorded`,
        hint: "Activation runs resolved from the artifact store for this change.",
      },
      {
        key: "created",
        label: "Created",
        value: timeAgo(change.created_at),
        sub: formatDate(change.created_at),
        hint: formatDateTime(change.created_at),
      },
      {
        key: "updated",
        label: "Updated",
        value: timeAgo(change.updated_at),
        sub: formatDate(change.updated_at),
        hint: formatDateTime(change.updated_at),
      },
    ];
  }, [change, runs.length]);

  if (!changeID) return <ChangeNotFound changeID="" />;
  if (error && error?.status === 404) return <ChangeNotFound changeID={changeID} />;
  if (error && !data) {
    return (
      <div className={CONTAINER}>
        <PageHeader eyebrow="Change" title={<span className="mono break-all">{changeID}</span>} backHref="#/changes" backLabel="All changes" />
        <ErrorPanel error={error} onRetry={handleRefresh} title="The change record could not be loaded" />
      </div>
    );
  }
  if (loading && !data) return <DetailSkeleton />;
  if (!change) return <ChangeNotFound changeID={changeID} />;

  return (
    <div className={CONTAINER}>
      <PageHeader
        eyebrow="Change"
        backHref="#/changes"
        backLabel="All changes"
        title={<span className="mono break-all">{change.change_id || changeID}</span>}
        description="Lifecycle, activation lineage and the human review gate for one durable change."
        actions={
          <>
            <RefreshControl updatedAt={data?.generated_at || updatedAt} loading={loading} onRefresh={handleRefresh} />
            {latest ? (
              <Button
                as="a"
                href={`#/runs/${encodeURIComponent(latest.run_id)}`}
                variant="secondary"
                size="sm"
                icon={<Play />}
              >
                Latest run
              </Button>
            ) : null}
            <CopyButton value={change.change_id || changeID} label="change ID" size="md" variant="outline" className="shrink-0" />
          </>
        }
        meta={
          <>
            <StatusPill kind="change" state={change.status} />
            <span className="inline-flex min-w-0 items-center gap-1.5">
              <GitBranch aria-hidden="true" className="h-3 w-3 shrink-0" />
              <span className="min-w-0 truncate" title={change.repository}>
                {repoLabel(change.repository)}
              </span>
            </span>
            <Badge variant="muted" size="sm">
              {change.scope || "no scope"}
            </Badge>
            {change.requested_revision ? (
              <span className="mono" title={change.requested_revision}>
                rev {shortSha(change.requested_revision)}
              </span>
            ) : null}
            {change.last_result ? <StatusPill kind="run" state={change.last_result} /> : null}
            <span title={formatDateTime(change.updated_at)}>Updated {timeAgo(change.updated_at)}</span>
            {autoRefresh ? <span>Auto-refresh 30s</span> : null}
          </>
        }
      />

      <div className="space-y-4">
        {warningNotes.length ? (
          <div className="space-y-2" role="status">
            {warningNotes.map((note) => (
              <Notice key={note.key} tone="warning" title={note.title} icon={<TriangleAlert />}>
                {note.body}
              </Notice>
            ))}
          </div>
        ) : null}

        {change.rework_note ? (
          <Notice tone="info" title="Rework requested" icon={<GitBranch />}>
            {change.rework_note}
          </Notice>
        ) : null}

        <StatStrip items={stats} label="Change lifecycle and aggregate spend" columnsClassName={STRIP_COLUMNS} />

        {lifecycle ? <LifecycleOperatorPanel lifecycle={lifecycle} /> : null}

        {error ? (
          <Notice tone="warning" title="Refresh failed" icon={<FileWarning />}>
            {error.message} Showing evidence generated {data?.generated_at ? timeAgo(data.generated_at) : "recently"}.
          </Notice>
        ) : null}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="min-w-0 space-y-4 lg:col-span-8">
            <ActivationTable change={change} runs={runs} />
            <TaskPanel change={change} />
          </div>
          <div className="min-w-0 space-y-4 lg:col-span-4">
            <ReviewPanel change={change} review={review} latestRun={latest} />
            <ChangeMetaPanel change={change} runs={runs} />
          </div>
        </div>

        <p className="px-1 text-[10.5px] leading-relaxed text-muted-foreground">
          Evidence source: <span className="mono">changes/{change.change_id || changeID}.json</span>, the activation run
          manifests, and the loaded <span className="mono">factory.toml</span> review scope. Decisions remain in the
          factory CLI.
        </p>
      </div>
    </div>
  );
}

// LifecycleOperatorPanel is the read-only operator view of the authoritative
// lifecycle record: approvals with their real authority, merge/deploy/rollback
// receipts, reconciliation and the dead-man signal. It renders every action as
// a copyable CLI command and never approves, rejects or mutates anything.
function LifecycleFact({ label, children, title }) {
  return (
    <div className="flex min-w-0 items-baseline justify-between gap-3 border-b border-border/60 py-1.5 last:border-0">
      <span className="shrink-0 text-[10.5px] uppercase tracking-[0.08em] text-muted-foreground">{label}</span>
      <span className="min-w-0 truncate text-right text-[11.5px] text-foreground" title={title}>
        {children}
      </span>
    </div>
  );
}

function ReceiptState({ recorded, verified, state, label }) {
  if (!recorded) return <Badge variant="muted" size="sm">{label} not recorded</Badge>;
  if (verified) return <Badge variant="success" size="sm" dot>{label} verified</Badge>;
  const verdict = receiptState({ state, verified });
  return <Badge variant={deployStateTone(verdict)} size="sm" dot>{deployStateLabel(verdict)}</Badge>;
}

function LifecycleOperatorPanel({ lifecycle }) {
  const verdict = evidenceVerdict(lifecycle, lifecycle.evidence);
  const merge = lifecycle.merge;
  const deploy = lifecycle.deploy;
  const rollback = lifecycle.rollback;
  const approvals = Array.isArray(lifecycle.approvals) ? lifecycle.approvals : [];
  const actions = Array.isArray(lifecycle.actions) ? lifecycle.actions : [];
  const deadMan = lifecycle.dead_man || {};

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border px-4 py-2.5">
        <span className="text-[11px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">Lifecycle operations</span>
        <StatusPill kind="change" state={lifecycle.state} />
        <Badge variant="muted" size="sm">{lifecycleStageLabel(lifecycle.stage)}</Badge>
        <Badge variant={deadManTone(deadMan)} size="sm" dot title={deadMan.detail || "derived from durable timestamps and the configured bounds"}>
          {deadManLabel(deadMan)}
          {deadManAge(deadMan) ? ` · ${deadManAge(deadMan)}` : ""}
        </Badge>
        <Badge variant={verdict.tone === "muted" ? "muted" : verdict.tone} size="sm" title={verdict.detail}>
          Bundle: {verdict.label}
        </Badge>
        <span className="ml-auto text-[10.5px] text-muted-foreground">Read-only · no action is executed here</span>
      </div>

      {deadMan.stuck ? (
        <div className="border-b border-border p-3">
          <Notice tone={deadManTone(deadMan) === "danger" ? "danger" : "warning"} title={`Dead-man signal: ${deadManLabel(deadMan)}`} icon={<Siren />}>
            {deadMan.detail}
            {deadMan.bound_seconds ? ` (bound ${Math.round(Number(deadMan.bound_seconds) / 60)}m, waited ${deadManAge(deadMan)}).` : "."}
            {" "}This is derived from durable timestamps; it is not a paging delivery.
          </Notice>
        </div>
      ) : null}

      {lifecycle.reconciliation?.active ? (
        <div className="border-b border-border p-3">
          <Notice tone="warning" title="Reconciling an external operation" icon={<ShieldCheck />}>
            {lifecycle.reconciliation.kind || "operation"}
            {lifecycle.reconciliation.operation_id ? ` ${lifecycle.reconciliation.operation_id}` : ""} is{" "}
            {lifecycle.reconciliation.state || "unresolved"}. A retry of the same operation id is only safe after
            reconciliation proves the target never applied it.
          </Notice>
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-0 divide-y divide-border lg:grid-cols-3 lg:divide-x lg:divide-y-0">
        <div className="min-w-0 p-4">
          <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">Risk and policy</p>
          <LifecycleFact label="Final tier" title={lifecycle.final_risk_tier_source}>
            {riskTierLabel(lifecycle.final_risk_tier, lifecycle.final_risk_tier_source)}
          </LifecycleFact>
          <LifecycleFact label="Tier source">{lifecycle.final_risk_tier_source || "not measured"}</LifecycleFact>
          {lifecycle.provisional_tier ? <LifecycleFact label="Provisional tier">{lifecycle.provisional_tier}</LifecycleFact> : null}
          <LifecycleFact label="Required approvals">{lifecycle.required_approvals ? formatNumber(lifecycle.required_approvals) : "not measured"}</LifecycleFact>
          <LifecycleFact label="Work type">{lifecycle.work_type || "not recorded"}</LifecycleFact>
          <LifecycleFact label="Sponsor">{lifecycle.sponsor || "not recorded"}</LifecycleFact>
          <LifecycleFact label="Policy" title={lifecycle.policy_digest}>{lifecycle.policy_name || "not measured"}</LifecycleFact>
        </div>

        <div className="min-w-0 p-4">
          <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">Approvals</p>
          {approvals.length === 0 ? (
            <p className="text-[11.5px] leading-relaxed text-muted-foreground">
              No approval is recorded. A human-required tier needs a provider-verified forge or Teams decision; this
              console and the CLI cannot create one.
            </p>
          ) : (
            <ul className="space-y-2">
              {approvals.map((approval, index) => (
                <li key={approval.approval_id || `approval-${index}`} className="rounded-lg border border-border/70 px-2.5 py-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant={approvalStateTone(approval.state)} size="sm" dot>
                      {approvalStateLabel(approval.state)}
                    </Badge>
                    <span className="mono min-w-0 truncate text-[11px]" title={approval.actor}>
                      {approval.actor || "unknown actor"}
                    </span>
                    <span className="text-[10.5px] text-muted-foreground">{approval.channel || "no channel"}</span>
                  </div>
                  {approval.detail ? <p className="mt-0.5 break-words text-[10.5px] leading-4 text-muted-foreground">{approval.detail}</p> : null}
                  <p className="mt-0.5 text-[10px] text-muted-foreground" title={approval.approved_head}>
                    {approval.decision || "decision"} · expires {approval.expires_at ? formatDateTime(approval.expires_at) : "not recorded"}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="min-w-0 p-4">
          <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">Receipts</p>
          <div className="mb-2 flex flex-wrap items-center gap-1.5">
            <ReceiptState recorded={merge?.recorded} verified={merge?.verified} state={merge?.state} label="Merge" />
            <ReceiptState recorded={deploy?.recorded} verified={deploy?.verified} state={deploy?.state} label="Deploy" />
          </div>
          <LifecycleFact label="Merge commit" title={merge?.commit}>{merge?.recorded ? (merge.commit ? shortSha(merge.commit, 12) : merge.operation_id || "recorded") : "no receipt"}</LifecycleFact>
          <LifecycleFact label="Deploy target">{deploy?.recorded ? `${deploy.target || "?"}/${deploy.environment || "?"}` : "not recorded"}</LifecycleFact>
          <LifecycleFact label="Deployed revision" title={deploy?.observed_revision}>
            {deploy?.recorded ? shortSha(deploy.observed_revision || deploy.revision || "", 12) || "not observed" : "not measured"}
          </LifecycleFact>
          <LifecycleFact label="Prior revision" title={deploy?.prior_revision}>
            {deploy?.prior_revision ? shortSha(deploy.prior_revision, 12) : "no rollback target recorded"}
          </LifecycleFact>
          {deploy?.not_measured ? (
            <p className="mt-1 text-[10.5px] leading-4 text-warning">
              {deploy.not_measured_reason || "no deployment receipt is recorded"}. Deployment is not measured, not
              successful.
            </p>
          ) : null}
          {rollback?.recorded ? (
            <>
              <LifecycleFact label="Rollback" title={rollback.migration_outcome}>
                <ReceiptState {...rollback} label="Rollback" />
                {rollback.class ? ` · ${rollback.class}` : ""}
              </LifecycleFact>
              <LifecycleFact label="Restored revision" title={rollback.target_revision}>
                {rollback.target_revision ? shortSha(rollback.target_revision, 12) : "not recorded"}
              </LifecycleFact>
            </>
          ) : null}
          <LifecycleFact label="Bundle digest" title={lifecycle.bundle_digest}>
            {lifecycle.bundle_digest ? shortSha(lifecycle.bundle_digest.replace(/^sha256:/, ""), 16) : "no bundle recorded"}
          </LifecycleFact>
          <LifecycleFact label="Signing key">{lifecycle.evidence?.key_id || "not verified here"}</LifecycleFact>
        </div>
      </div>

      <div className="border-t border-border px-4 py-3">
        <div className="mb-1.5 flex items-center gap-1.5">
          <Terminal aria-hidden="true" className="h-3.5 w-3.5 text-muted-foreground" />
          <p className="text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground">Copyable CLI actions</p>
        </div>
        <ul className="grid grid-cols-1 gap-1.5 xl:grid-cols-2">
          {actions.map((action) => (
            <li
              key={action.id}
              className="flex min-w-0 items-center gap-2 rounded-lg border border-border/70 bg-surface-raised/40 px-2.5 py-1.5"
              title={action.note || undefined}
            >
              <Badge variant={action.available ? "secondary" : "muted"} size="sm" className="shrink-0">
                {action.label}
              </Badge>
              <code className={action.available ? "mono min-w-0 flex-1 truncate text-[11px]" : "mono min-w-0 flex-1 truncate text-[11px] text-muted-foreground line-through"}>
                {action.command}
              </code>
              <CopyButton value={action.command} label={`${action.label} command`} size="xs" />
            </li>
          ))}
        </ul>
        <p className="mt-2 text-[10.5px] leading-relaxed text-muted-foreground">
          Unavailable actions stay visible with the reason they are refused. There is deliberately no approve or reject
          command: lifecycle decisions arrive only from the provider-verified forge or Teams surface.
        </p>
      </div>
    </Card>
  );
}
