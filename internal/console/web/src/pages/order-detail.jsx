import { useEffect, useLayoutEffect, useMemo, useReducer, useState } from "react";
import { Download, ExternalLink, GitBranch, ListChecks, PackageCheck, RefreshCw, TriangleAlert } from "lucide-react";
import { ErrorPanel } from "@/components/flows/error-panel";
import { Notice } from "@/components/flows/notice";
import { downloadBlob } from "@/components/runs/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { formatBytes, formatDateTime } from "@/lib/format";
import {
  createOrderDownloads,
  createV2OrderDownloads,
  decisionLink,
  isV2Order,
  orderDetailAvailability,
  orderStage,
  reviewRows,
  v2ArtifactIndex,
  v2ExampleAttachments,
  v2ExampleLabel,
  v2HoldLabel,
  v2StateLabel,
} from "@/lib/orders";

export function OrderDetail(props) {
  return isV2Order(props.data) ? <V2OrderDetail {...props} /> : <OrderDetailV1 {...props} />;
}

function OrderDetailV1({ orderID, data, error, onRetry }) {
  const [failedRead, setFailedRead] = useState(null);
  const { status, denied, available } = orderDetailAvailability(error, data, orderID);
  const [, updateButtons] = useReducer((version) => version + 1, 0);
  const downloads = useMemo(() => createOrderDownloads(orderID, data?.subject, downloadBlob, updateButtons, setFailedRead),
    [orderID, data?.subject]);
  useLayoutEffect(() => {
    if (available) return downloads.abort;
  }, [available, downloads]);
  // useApi retains earlier data on refresh errors. Never display that snapshot
  // or its actions after losing project access.
  if (!available) {
    const message = denied
      ? "Sign in through the identity gateway with read access to this project and revision."
      : "Refresh the work order to check availability and project access.";
    return <ErrorPanel title={denied ? "Project access required" : "Work order unavailable"} error={{ status, message }} onRetry={onRetry} />;
  }

  const rows = reviewRows(data);
  const current = rows.filter((row) => row.status !== "SUPERSEDED");
  const superseded = rows.filter((row) => row.status === "SUPERSEDED");
  const blockers = current.filter((row) => row.blocked);
  const manual = current.filter((row) => row.status === "PENDING_HUMAN");
  const decision = !failedRead && decisionLink(data, blockers.length || !current.length);
  const artifacts = data.artifacts || [];
  const tasks = data.tasks || [];
  const taskCriteria = new Map(tasks.map((task) => [task.id, []]));
  for (const row of rows) {
    for (const id of row.items || []) taskCriteria.get(id)?.push(row.id);
  }
  const download = (file) => (
    <Attachment file={file} downloads={downloads} />
  );
  return (
    <div className="space-y-4 text-xs leading-relaxed">
      <Card>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <Badge variant={data.blockers?.length || blockers.length ? "warning" : "info"} dot>{orderStage(data.stage)}</Badge>
            <span className="font-semibold">Revision {data.revision} · Generation {data.generation}</span>
            <span className="text-muted-foreground">Updated {formatDateTime(data.updated)}</span>
            {decision ? (
              <Button href={decision} className="sm:ml-auto" variant="primary" iconRight={<ExternalLink />} rel="noreferrer">
                Open {data.stage === "Draft" ? "questions" : "review"} in gateway
              </Button>
            ) : data.stage === "SpecReview" || data.stage === "ArtifactReady" ? (
              <span className="text-muted-foreground sm:ml-auto">No decision link is available for this role and revision.</span>
            ) : null}
          </div>
          {failedRead ? (
            <AttachmentFailureNotice
              error={failedRead}
              onRetry={onRetry}
              description="The download failed or its bytes no longer match this revision. Refresh before continuing."
            />
          ) : null}
          {data.blockers?.length || blockers.length ? (
            <Notice tone="danger" title="Review blockers" icon={<TriangleAlert />}>
              <ul className="list-inside list-disc">
                {data.blockers?.map((message, index) => <li key={index}>{message}</li>)}
                {blockers.map((row) => (
                  <li key={row.id}><Jump to="criterion" id={row.id} /> · {row.status}{row.missing ? " · Proof unavailable" : ""}</li>
                ))}
              </ul>
            </Notice>
          ) : null}
          {data.questions?.map((question) => (
            <Notice key={question.id} tone={question.selected ? "info" : "warning"} title={`${question.id} · ${question.description}`}>
              <p>Sources · {question.sources?.join(", ") || "Not recorded"}</p>
              <p>Options · {question.choices?.join(" · ") || "Awaiting clarification"}</p>
              {question.selected ? <p className="font-semibold text-foreground">Selected · {question.selected}</p> : null}
            </Notice>
          ))}
          {manual.length ? (
            <Notice title="Human judgment required">
              {manual.map((row) => <p key={row.id}><Jump to="criterion" id={row.id} /> · {row.rubric || row.requirement}</p>)}
            </Notice>
          ) : null}
          {data.risks?.length ? (
            <Notice title="Risks"><ul className="list-inside list-disc">{data.risks.map((risk, i) => <li key={i}>{risk}</li>)}</ul></Notice>
          ) : null}
          <dl className="grid gap-2 sm:grid-cols-2 sm:gap-x-5">
            <Field label="Current subject" mono>{data.subject || "Not sealed"}</Field>
            <Field label="Previous subject" mono>{data.previous || "None recorded"}</Field>
            <Field label="Limits">{data.limits || "Not reported"}</Field>
          </dl>
        </CardBody>
      </Card>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader
            title="Acceptance criteria"
            icon={<ListChecks />}
            description={`${current.length} applicable · ${current.filter((row) => row.changed).length} changed · ${manual.length} awaiting judgment`}
          />
          {rows.length ? (
            <div className="divide-y divide-border">
              {current.map((row) => <Criterion key={row.id} row={row} taskCriteria={taskCriteria} download={download} />)}
              {superseded.length ? <CardHeader title="Superseded criteria" bordered={false} /> : null}
              {superseded.map((row) => <Criterion key={row.id} row={row} taskCriteria={taskCriteria} download={download} />)}
            </div>
          ) : <EmptyState compact title="No criteria recorded" />}
        </Card>
        <div className="min-w-0 space-y-4">
          <Card>
            <CardHeader title="Artifacts and proof" icon={<PackageCheck />} />
            {artifacts.length ? (
              <ul className="divide-y divide-border">
                {artifacts.map((file) => (
                  <li key={file.name} className="space-y-1 px-4 py-3">
                    {download(file)}
                    <p className="mono text-[11px] text-muted-foreground">{file.digest}</p>
                    <p className="text-muted-foreground">{formatBytes(file.size)}</p>
                  </li>
                ))}
              </ul>
            ) : <EmptyState compact title="No attachments available" />}
          </Card>
          <Card>
            <CardHeader title="Work items" icon={<GitBranch />} />
            {tasks.length ? (
              <ul className="divide-y divide-border">
                {tasks.map((task) => (
                  <li id={`task-${task.id}`} tabIndex={-1} key={task.id} className="scroll-mt-24 space-y-1 px-4 py-3 focus:bg-muted">
                    <h3 className="font-semibold">{task.id} · {task.repository}</h3>
                    <p>Depends on · {task.depends?.join(", ") || "None"}</p>
                    <p>Paths · <span className="mono">{task.paths?.join(", ") || "Not recorded"}</span></p>
                    <div className="flex flex-wrap gap-2">
                      {taskCriteria.get(task.id).map((id) => <Jump key={id} to="criterion" id={id} />)}
                    </div>
                  </li>
                ))}
              </ul>
            ) : <EmptyState compact title="No work items recorded" />}
          </Card>
        </div>
      </div>
    </div>
  );
}

function Criterion({ row, taskCriteria, download }) {
  const tone = row.blocked ? "danger" : row.passed ? "success" : row.status === "SUPERSEDED" ? "muted" : "warning";
  const measure = (value, unit) => value === undefined || value === null || value === "" ? "Not recorded" : `${value} ${unit || ""}`.trim();
  return (
    <article id={`criterion-${row.id}`} tabIndex={-1} className="scroll-mt-24 space-y-3 px-4 py-4 focus:bg-muted/50 sm:px-5">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="mono font-semibold">{row.id}</h3>
        <Badge variant={tone} dot>{row.status}</Badge>
        {row.changed ? <Badge variant="info">Changed</Badge> : null}
        {row.option ? <Badge variant="primary">Option {row.option}</Badge> : null}
      </div>
      <p className="whitespace-pre-wrap text-[13px] font-semibold">{row.requirement}</p>
      {row.given || row.when || row.check ? (
        <dl className="space-y-1">
          {row.given ? <Field label="Given">{row.given}</Field> : null}
          {row.when ? <Field label="When">{row.when}</Field> : null}
          {row.check ? <Field label="Check" mono>{row.check}</Field> : null}
        </dl>
      ) : null}
      <dl className="grid grid-cols-1 gap-2 rounded-lg bg-muted/60 p-3 sm:grid-cols-3">
        <Field label="Expected">{measure(row.expected, row.unit)}</Field>
        <Field label="Actual">{measure(row.actual, row.actual_unit)}</Field>
        <Field label="Previous">{measure(row.previous, row.previous_unit)}{row.previous_status ? ` · ${row.previous_status}` : ""}</Field>
      </dl>
      {row.feedback ? <p className="whitespace-pre-wrap"><strong>Feedback</strong> · {row.feedback}</p> : null}
      {row.rubric ? <p className="whitespace-pre-wrap"><strong>Review question</strong> · {row.rubric}</p> : null}
      {row.sources?.map((source) => (
        <blockquote key={`${source.team}-${source.id}`} className="whitespace-pre-wrap border-l-2 border-border-strong pl-3 text-muted-foreground">
          <span className="font-semibold text-foreground">{source.team} · {source.id}</span> · {source.text}
        </blockquote>
      ))}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {row.items?.map((id) => taskCriteria.has(id)
          ? <Jump key={id} to="task" id={id} />
          : <span className="mono" key={id}>{id}</span>)}
        {row.proof ? download(row.proof) : null}
        {row.missing ? <span className="font-semibold text-danger">Proof unavailable</span> : null}
      </div>
    </article>
  );
}

function Field({ label, children, mono }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium text-muted-foreground">{label}</dt>
      <dd className={mono ? "mono text-[11px]" : "whitespace-pre-wrap"}>{children}</dd>
    </div>
  );
}

// Hash fragments belong to the router. Move focus inside this review instead.
function Jump({ to, id }) {
  return (
    <button type="button" className="mono text-primary underline-offset-2 hover:underline"
      onClick={() => document.getElementById(`${to}-${id}`)?.focus()}>
      {id}
    </button>
  );
}

function Attachment({ file, downloads }) {
  const busy = downloads.busy(file);
  return (
    <button type="button" className="flex min-w-0 items-center gap-1.5 text-left font-semibold text-primary hover:underline disabled:opacity-60"
      onClick={() => downloads.start(file)} disabled={busy} aria-busy={busy} aria-label={`Download ${file.name}`}>
      <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {file.name}
    </button>
  );
}

// ── V2 team view (U14) ─────────────────────────────────────────────────────
//
// The server sends only the role-filtered projection. This component renders
// plain text and authentic download controls: it never builds a link, never
// embeds proof bytes and never interprets a filename as markup.

function v2Tone(state) {
  switch (state?.class) {
    case "failed": return "danger";
    case "pending_judgment":
    case "missing_evidence":
    case "expired": return "warning";
    case "running": return "info";
    default: return "muted";
  }
}

function v2TaskTone(state) {
  if (state === "failed") return "danger";
  if (state === "verified") return "success";
  if (state === "running") return "info";
  if (state === "missing_evidence") return "warning";
  return "muted";
}

function v2Purpose(purpose) {
  if (purpose === "scope") return "Scope decision";
  if (purpose === "checkpoint") return "Checkpoint decision";
  if (purpose === "dispute") return "Dispute decision";
  if (purpose === "package") return "Package decision";
  return "Decision";
}

function v2OutcomeLabel(outcome) {
  if (outcome === "accepted") return "Accepted";
  if (outcome === "returned") return "Returned";
  if (outcome === "rejected") return "Rejected";
  return outcome || "Undecided";
}

function v2EvidenceTone(evidence) {
  if (!evidence || evidence.error || !evidence.integrity) return "danger";
  if (evidence.trusted && evidence.machine_ready && (evidence.current || evidence.historical)) return "success";
  return "warning";
}

function v2EvidenceText(evidence) {
  if (!evidence) return "No signed evidence verdict is recorded.";
  if (evidence.error) return `Evidence · ${evidence.error}`;
  const freshness = evidence.current ? "current" : evidence.historical ? "historical" : evidence.freshness || "unanchored";
  const parts = [
    evidence.trusted ? "trusted signer" : "untrusted signer",
    evidence.integrity ? "intact" : "integrity failed",
    evidence.complete ? "complete" : "incomplete",
    evidence.machine_ready ? "machine-ready" : "machine evidence blocks",
    freshness,
  ];
  if (evidence.outcome) parts.push(`outcome ${evidence.outcome}`);
  return `Evidence · ${parts.join(" · ")}`;
}

function v2Owners(owners) {
  return (owners || []).map((owner) => {
    const who = owner.person || owner.role || "operator";
    const role = owner.person && owner.role ? ` (${owner.role})` : "";
    const alternate = owner.alternate ? " · alternate" : "";
    return `${who}${role}${alternate}`;
  }).join(", ") || "No eligible owner is recorded";
}

function v2Micros(value) {
  if (!Number.isFinite(value)) return "Not reported";
  return `${value.toLocaleString("en-US")} micro-USD`;
}

function V2OrderDetail({ orderID, data, error, onRetry }) {
  const [failedRead, setFailedRead] = useState(null);
  const { status, denied, available } = orderDetailAvailability(error, data, orderID);
  const [, updateButtons] = useReducer((version) => version + 1, 0);
  const downloads = useMemo(
    () => createV2OrderDownloads(orderID, { head: data?.head, projection: data?.projection }, downloadBlob, updateButtons, setFailedRead),
    [orderID, data?.head, data?.projection],
  );
  useLayoutEffect(() => {
    if (available) return downloads.abort;
  }, [available, downloads]);
  useEffect(() => {
    setFailedRead(null);
  }, [orderID, data?.head, data?.projection]);
  if (!available) {
    const message = denied
      ? "Sign in through the identity gateway with read access to this project and revision."
      : "Refresh the work order to check availability and project access.";
    return <ErrorPanel title={denied ? "Project access required" : "Work order unavailable"} error={{ status, message }} onRetry={onRetry} />;
  }

  const state = data.state || {};
  const goals = data.goal || {};
  const current = data.current_decision;
  const holds = data.holds || [];
  const examples = data.examples || [];
  const tasks = data.tasks || [];
  const artifacts = data.artifacts || [];
  const artifactByName = v2ArtifactIndex(artifacts);
  const spend = data.spend || {};
  const trial = data.trial;
  const judgments = data.judgments || [];
  const corrections = data.corrections || [];
  const candidates = data.candidates || [];
  const pkg = data.package;
  const sources = data.sources || [];
  const exclusions = data.exclusions || [];
  const download = (file) => <V2Attachment file={file} downloads={downloads} />;
  const failed = examples.filter((example) => example.status === "fail").length;
  const passed = examples.filter((example) => example.status === "pass").length;
  const pending = examples.filter((example) => example.status === "pending_human").length;

  return (
    <div className="space-y-4 text-xs leading-relaxed">
      <Card>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <Badge variant={v2Tone(state)} dot>{v2StateLabel(state)}</Badge>
            <span className="font-semibold">
              {orderStage(data.stage)} · Revision {data.revision} · Generation {data.generation}
            </span>
            <span className="text-muted-foreground">
              Updated {formatDateTime(data.updated)}
              {data.expires ? ` · Authority expires ${formatDateTime(data.expires)}` : ""}
            </span>
          </div>
          {state.reason ? <p className="font-semibold">{state.reason}</p> : null}
          {failedRead ? (
            <AttachmentFailureNotice
              error={failedRead}
              onRetry={onRetry}
              description="The download was refused or the projection changed. Refresh the work order before continuing."
            />
          ) : null}
          <Field label="Goal">
            <span className="whitespace-pre-wrap">{goals.text || "No recorded request"}</span>
          </Field>
          <p className="text-muted-foreground">
            {goals.author ? `Requested by ${goals.author}` : "Author not recorded"}
            {goals.team ? ` · team ${goals.team}` : ""}
            {goals.sponsor ? ` · sponsor ${goals.sponsor}` : ""}
          </p>
          {current ? (
            <Notice tone={current.status === "pending" ? "warning" : "info"} title={`${v2Purpose(current.purpose)} · ${current.status}`}>
              <p>{current.status === "pending" ? "Waiting for" : "Decided by"} · {v2Owners(current.owners)}</p>
              {current.deadline ? <p>Deadline · {formatDateTime(current.deadline)}</p> : null}
              {current.winner ? (
                <p className="font-semibold">
                  Recorded winner · {current.winner.verdict} · {current.winner.resolution}
                  {current.handled > 1 ? ` · ${current.handled} recorded outcomes` : ""}
                </p>
              ) : null}
              {current.actions?.length ? (
                <p>Act through the operator gateway as {current.actions.map((action) => action.role || action.kind).join(" or ")}.</p>
              ) : null}
            </Notice>
          ) : (
            <p className="text-muted-foreground">No decision is recorded for this order yet.</p>
          )}
          {data.actions?.length ? (
            <p className="text-muted-foreground">
              Eligible gateway actions · {data.actions.map((action) => action.kind).join(", ")}
            </p>
          ) : null}
          {pkg ? (
            <Notice
              tone={pkg.error ? "danger" : pkg.outcome ? "info" : pkg.ready ? "success" : "warning"}
              title={`Package · ${pkg.error ? "unavailable" : pkg.outcome ? v2OutcomeLabel(pkg.outcome) : pkg.ready ? "Ready for a decision" : "Open"}`}>
              <p>
                {pkg.candidate ? `Candidate ${pkg.candidate} · generation ${pkg.generation}` : "No candidate is recorded"}
                {pkg.counted ? ` · ${pkg.counted} counted` : ""}
                {pkg.pending?.length ? ` · waiting for ${pkg.pending.join(", ")}` : ""}
              </p>
              {pkg.corrections?.length ? <p>Retained corrections · {pkg.corrections.join(", ")}</p> : null}
              {pkg.trial_blockers?.length ? <p className="font-semibold text-warning">Trial blockers · {pkg.trial_blockers.join("; ")}</p> : null}
              {pkg.evidence ? <p className={v2EvidenceTone(pkg.evidence) === "danger" ? "font-semibold text-danger" : "font-semibold"}>{v2EvidenceText(pkg.evidence)}</p> : null}
              {pkg.error ? <p className="font-semibold text-danger">{pkg.error}</p> : null}
            </Notice>
          ) : null}
          {holds.map((hold, index) => (
            <Notice key={`${hold.kind}-${index}`} tone={hold.kind === "failed" ? "danger" : hold.kind === "missing_evidence" ? "warning" : "info"}
              title={v2HoldLabel(hold.kind)}>
              <p className="whitespace-pre-wrap">{hold.detail}</p>
              <p>Can clear · {v2Owners(hold.owners)}</p>
              {hold.deadline ? <p>Deadline · {formatDateTime(hold.deadline)}</p> : null}
            </Notice>
          ))}
          <dl className="grid gap-2 sm:grid-cols-2 sm:gap-x-5">
            <Field label="Journal head" mono>{data.head || "Not recorded"}</Field>
            <Field label="Projection" mono>{data.projection || "Not sealed"}</Field>
            <Field label="Scope" mono>{data.revision_view?.scope_digest || "Not frozen"}</Field>
            <Field label="Previous subject" mono>{data.revision_view?.previous_digest || "None recorded"}</Field>
          </dl>
        </CardBody>
      </Card>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
        <div className="min-w-0 space-y-4 xl:col-span-2">
          <Card>
            <CardHeader title="Behavior and evidence" icon={<ListChecks />}
              description={`${passed} passing · ${failed} failed · ${pending} awaiting judgment`} />
            {examples.length ? (
              <div className="divide-y divide-border">
                {examples.map((example) => (
                  <V2Example key={example.id} example={example} artifactByName={artifactByName} download={download} />
                ))}
              </div>
            ) : <EmptyState compact title="No examples recorded" />}
          </Card>
          <Card>
            <CardHeader title="Attributed sources" icon={<GitBranch />}
              description="Each contribution keeps its author, revision and disposition." />
            {sources.length ? (
              <ul className="divide-y divide-border">
                {sources.map((source) => (
                  <li key={source.id} className="space-y-1 px-4 py-3">
                    <p className="font-semibold">
                      {source.author || "Unattributed"} · {source.kind || "contribution"}
                      {source.team ? ` · ${source.team}` : ""} · {source.id}
                    </p>
                    <p className="text-muted-foreground">
                      Revision {source.revision}
                      {source.disposition ? ` · ${source.disposition}` : " · no disposition recorded"}
                      {source.reason ? ` · ${source.reason}` : ""}
                      {source.duplicateOf ? ` · duplicate of ${source.duplicateOf}` : ""}
                    </p>
                    {source.text ? <p className="whitespace-pre-wrap">{source.text}</p> : null}
                    {source.examples?.length ? <p className="text-muted-foreground">Examples · {source.examples.join(", ")}</p> : null}
                  </li>
                ))}
              </ul>
            ) : <EmptyState compact title="No sources recorded" />}
          </Card>
          {exclusions.length ? (
            <Card>
              <CardHeader title="Exclusions" icon={<TriangleAlert />} />
              <ul className="divide-y divide-border">
                {exclusions.map((exclusion, index) => (
                  <li key={`${exclusion.source || exclusion.kind}-${index}`} className="space-y-1 px-4 py-3">
                    <p className="font-semibold">{exclusion.kind}{exclusion.source ? ` · ${exclusion.source}` : ""}</p>
                    <p className="whitespace-pre-wrap">{exclusion.reason}</p>
                    {exclusion.duplicateOf ? <p className="text-muted-foreground">Duplicate of {exclusion.duplicateOf}</p> : null}
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
        </div>

        <div className="min-w-0 space-y-4">
          <Card>
            <CardHeader title="Spend and authority" />
            <CardBody className="space-y-2">
              <Field label="Approved ceiling">{v2Micros(spend.ceilingMicros)}</Field>
              <Field label="Settled">{v2Micros(spend.settledMicros)}</Field>
              <Field label="Reserved">{v2Micros(spend.openMicros)}</Field>
              <Field label="Remaining">{v2Micros(spend.remainingMicros)}</Field>
              {spend.unknown ? <p className="font-semibold text-warning">Spend is unreadable; do not assume zero.</p> : null}
              {spend.estimatedMicros ? <Field label="Estimated requirement">{v2Micros(spend.estimatedMicros)}</Field> : null}
            </CardBody>
          </Card>
          {(data.deadlines || []).length ? (
            <Card>
              <CardHeader title="Deadlines" />
              <ul className="divide-y divide-border">
                {(data.deadlines || []).map((deadline, index) => (
                  <li key={`${deadline.kind}-${deadline.subject}-${index}`} className="space-y-1 px-4 py-2">
                    <p className="font-semibold">{deadline.kind}{deadline.expired ? " · expired" : ""}</p>
                    <p className="text-muted-foreground">{deadline.owner || "No owner recorded"} · {formatDateTime(deadline.at)}</p>
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
          <Card>
            <CardHeader title="Work items" icon={<GitBranch />} />
            {tasks.length ? (
              <ul className="divide-y divide-border">
                {tasks.map((task) => (
                  <li key={task.id} className="space-y-1 px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="mono font-semibold">{task.id}</span>
                      <Badge variant={v2TaskTone(task.state)} dot>{task.state || "waiting"}</Badge>
                      {task.risk ? <Badge variant="muted">{task.risk}</Badge> : null}
                    </div>
                    <p>{task.owner || "No owner"} · {task.repository || "No repository"}</p>
                    {task.summary ? <p className="whitespace-pre-wrap text-muted-foreground">{task.summary}</p> : null}
                    <p>Depends on · {task.depends?.join(", ") || "None"}</p>
                    <p>Prerequisites · {task.prerequisites?.join(", ") || "None"}</p>
                    {task.reason ? <p className="text-muted-foreground">{task.reason}</p> : null}
                    <p className="mono text-[11px] text-muted-foreground">{task.writes?.join(", ") || "No write paths reported"}</p>
                  </li>
                ))}
              </ul>
            ) : <EmptyState compact title="No work items recorded" />}
          </Card>
          {judgments.length ? (
            <Card>
              <CardHeader title="Pending judgments" />
              <ul className="divide-y divide-border">
                {judgments.map((judgment, index) => (
                  <li key={`${judgment.example}-${judgment.role}-${index}`} className="space-y-1 px-4 py-3">
                    <p className="font-semibold">{judgment.example} · {judgment.role} · {judgment.status}</p>
                    <p className="text-muted-foreground">{judgment.owner || "No owner"}{judgment.alternates?.length ? ` · alternates ${judgment.alternates.join(", ")}` : ""}</p>
                    <p className="mono text-[11px] text-muted-foreground">{judgment.subject}</p>
                    {judgment.rubric ? <p className="whitespace-pre-wrap">{judgment.rubric}</p> : null}
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
          {corrections.length ? (
            <Card>
              <CardHeader title="Corrections" description="A retained correction binds every later candidate until an explicit supersession." />
              <ul className="divide-y divide-border">
                {corrections.map((correction) => (
                  <li key={correction.id} className="space-y-1 px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold">{correction.id}</span>
                      <Badge variant={correction.supersededBy ? "muted" : correction.pending ? "warning" : "info"}>{correction.kind}</Badge>
                      {correction.supersededBy ? <Badge variant="muted">superseded</Badge> : null}
                      {correction.scopeChange ? <Badge variant="warning">scope change</Badge> : null}
                    </div>
                    {correction.requirement ? <p className="font-semibold">{correction.requirement}{correction.check ? ` · ${correction.check}` : ""}</p> : null}
                    {correction.text ? <p className="whitespace-pre-wrap">{correction.text}</p> : null}
                    {correction.authors?.length ? <p className="text-muted-foreground">Authors · {correction.authors.join(", ")}</p> : null}
                    {correction.supersededBy ? <p className="mono text-[11px] text-muted-foreground">Superseded by {correction.supersededBy}</p> : null}
                    <p className="mono text-[11px] text-muted-foreground">{correction.digest || correction.id}</p>
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
          {candidates.length ? (
            <Card>
              <CardHeader title="Candidates" description="Every generation keeps its signed outcome; only the head is current." />
              <ul className="divide-y divide-border">
                {candidates.map((candidate) => (
                  <li key={candidate.digest} className="space-y-1 px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold">Generation {candidate.generation}</span>
                      {candidate.current ? <Badge variant="primary">current</Badge> : null}
                      {candidate.historical ? <Badge variant="muted">historical</Badge> : null}
                      {candidate.disposition ? (
                        <Badge variant={candidate.disposition === "accepted" ? "success" : candidate.disposition === "rejected" ? "danger" : "warning"}>
                          {v2OutcomeLabel(candidate.disposition)}
                        </Badge>
                      ) : null}
                      <Badge variant={candidate.sealed ? "info" : "muted"}>{candidate.sealed ? "signed" : "unsealed"}</Badge>
                    </div>
                    <p className="mono text-[11px] text-muted-foreground">{candidate.digest}</p>
                    {candidate.phases ? <p className="text-muted-foreground">{Object.entries(candidate.phases).map(([phase, outcome]) => `${phase} ${outcome}`).join(" · ")}</p> : null}
                    {candidate.missing?.length ? <p className="font-semibold text-warning">Missing · {candidate.missing.join(", ")}</p> : null}
                    {candidate.disposition_detail ? (
                      <div className="space-y-1 rounded-lg bg-muted/60 p-2">
                        <p className="font-semibold">
                          Winning disposition · {v2OutcomeLabel(candidate.disposition_detail.outcome)} ·{" "}
                          {candidate.disposition_detail.signed ? "signature verified" : candidate.disposition_detail.error || "unverified"}
                        </p>
                        {candidate.disposition_detail.previous_receipt ? (
                          <p className="mono text-[11px] text-muted-foreground">Previous receipt · {candidate.disposition_detail.previous_receipt}</p>
                        ) : null}
                        {candidate.disposition_detail.human_events?.map((event) => (
                          <p key={event.id}>
                            Judgment · {event.actor || "unknown"}{event.role ? ` (${event.role})` : ""} · {event.purpose} · <span className="font-semibold">{event.answer}</span>
                          </p>
                        ))}
                        {candidate.disposition_detail.corrections?.map((correction) => (
                          <p key={correction.id}>
                            Correction · {correction.criterion}{correction.check ? ` · ${correction.check}` : ""}{correction.supersededBy ? " · superseded" : ""}
                          </p>
                        ))}
                        {candidate.disposition_detail.trial_refs?.length ? (
                          <p className="text-muted-foreground">Trial receipts · {candidate.disposition_detail.trial_refs.length}</p>
                        ) : null}
                      </div>
                    ) : null}
                    {candidate.evidence ? (
                      <p className={v2EvidenceTone(candidate.evidence) === "danger" ? "font-semibold text-danger" : "font-semibold"}>
                        {v2EvidenceText(candidate.evidence)}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
          {trial ? (
            <Card>
              <CardHeader title="Trial" icon={<PackageCheck />}
                description={trial.ready ? "Every trial receipt is current." : "Trial evidence is incomplete."} />
              <CardBody className="space-y-2">
                {trial.available && trial.instructions ? download(trial.instructions) : (
                  <p className="text-muted-foreground">{trial.reason || "Trial instructions are not available"}</p>
                )}
                {trial.assignments?.length ? (
                  <div>
                    <p className="font-semibold">Assignments</p>
                    <ul className="space-y-1">
                      {trial.assignments.map((assignment) => (
                        <li key={assignment.id}>
                          {assignment.reviewer} ({assignment.role}) · {assignment.status}
                          {assignment.session ? ` · ${assignment.session}` : ""}
                          {assignment.reason ? ` · ${assignment.reason}` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {trial.blockers?.length ? <p className="font-semibold text-warning">Blockers · {trial.blockers.join("; ")}</p> : null}
                {trial.receipts?.length ? (
                  <div>
                    <p className="font-semibold">Signed receipts</p>
                    <ul className="space-y-1">
                      {trial.receipts.map((receipt) => (
                        <li key={receipt.session}>
                          {receipt.reviewer} ({receipt.role}) · {receipt.signed ? "signed" : "unverified"}
                          {receipt.retired ? ` · retired: ${receipt.retire_reason || "unknown"}` : ""}
                          {receipt.opened_at ? ` · opened ${formatDateTime(receipt.opened_at)}` : ""}
                          {receipt.closed_at ? ` · closed ${formatDateTime(receipt.closed_at)}` : ""}
                          {receipt.usage ? ` · ${receipt.usage.sessions || 0} session(s), ${receipt.usage.seconds || 0}s` : ""}
                          {receipt.display_frames || receipt.input_frames
                            ? ` · ${receipt.display_frames || 0} display / ${receipt.input_frames || 0} input frames`
                            : ""}
                          {receipt.allowed_inputs?.length ? ` · ${receipt.allowed_inputs.length} allowed input(s)` : ""}
                          {" · teardown "}{receipt.destroyed ? "destroyed" : "unconfirmed"}
                          {receipt.remaining?.length ? ` · ${receipt.remaining.length} guest(s) remaining` : ""}
                          {" · cleanup "}{receipt.cleanup_confirmed ? "confirmed" : "unconfirmed"}
                          {receipt.error ? ` · ${receipt.error}` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {trial.sessions?.length ? (
                  <div>
                    <p className="font-semibold">Attempts</p>
                    <ul className="space-y-1">
                      {trial.sessions.map((session) => (
                        <li key={session.session}>
                          {session.reviewer || "unknown"} · {session.state}
                          {session.launch_failure ? ` · launch failed: ${session.launch_failure}` : ""}
                          {session.cleanup_uncertainty ? ` · cleanup uncertain: ${session.cleanup_uncertainty}` : ""}
                          {session.retired ? ` · retired: ${session.retire_reason || "unknown"}` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </CardBody>
            </Card>
          ) : null}
          <Card>
            <CardHeader title="Artifacts and proof" icon={<PackageCheck />} />
            {artifacts.length ? (
              <ul className="divide-y divide-border">
                {artifacts.map((file) => (
                  <li key={file.name} className="space-y-1 px-4 py-3">
                    {download(file)}
                    <p className="text-muted-foreground">{file.kind}{file.subject ? ` · decision ${file.subject}` : ""}</p>
                    <p className="mono text-[11px] text-muted-foreground">{file.digest}</p>
                    {file.size ? <p className="text-muted-foreground">{formatBytes(file.size)}</p> : null}
                  </li>
                ))}
              </ul>
            ) : <EmptyState compact title="No attachments available" />}
          </Card>
        </div>
      </div>
    </div>
  );
}

export function V2Example({ example, artifactByName, download }) {
  const tone = example.status === "fail" ? "danger" : example.status === "pass" ? "success"
    : example.status === "pending_human" ? "warning" : "muted";
  const measure = (value, unit) => value === undefined || value === null || value === ""
    ? "Not recorded" : `${value} ${unit || ""}`.trim();
  const { proof, media } = v2ExampleAttachments(example, artifactByName);
  return (
    <article className="space-y-3 px-4 py-4 sm:px-5">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="mono font-semibold">{example.id}</h3>
        <Badge variant={tone} dot>{v2ExampleLabel(example.status)}</Badge>
        {example.manualRole ? <Badge variant="primary">{example.manualRole}</Badge> : null}
      </div>
      <p className="whitespace-pre-wrap text-[13px] font-semibold">{example.requirement}</p>
      {example.given || example.when || example.then || example.check ? (
        <dl className="space-y-1">
          {example.given ? <Field label="Given">{example.given}</Field> : null}
          {example.when ? <Field label="When">{example.when}</Field> : null}
          {example.then ? <Field label="Then">{example.then}</Field> : null}
          {example.check ? <Field label="Check" mono>{example.check}</Field> : null}
        </dl>
      ) : null}
      <dl className="grid grid-cols-1 gap-2 rounded-lg bg-muted/60 p-3 sm:grid-cols-2">
        <Field label="Expected">{measure(example.expected, example.unit)}</Field>
        <Field label="Observed">{measure(example.observed, example.observedUnit)}</Field>
      </dl>
      {example.proposedTest ? <p className="whitespace-pre-wrap"><strong>Proposed test</strong> · {example.proposedTest}</p> : null}
      {example.rubric ? <p className="whitespace-pre-wrap"><strong>Review question</strong> · {example.rubric}</p> : null}
      {example.proofRestricted ? (
        <p className="font-semibold text-warning">Proof restricted to assigned reviewers.</p>
      ) : proof ? download(proof) : example.proof || example.status !== "waiting" ? (
        <p className="font-semibold text-danger">Proof unavailable</p>
      ) : null}
      {media ? download(media) : example.media ? (
        <p className="font-semibold text-danger">Media unavailable</p>
      ) : null}
      {example.decisionSubject ? (
        <p className="mono text-[11px] text-muted-foreground">Decision subject · {example.decisionSubject}</p>
      ) : null}
      {example.tasks?.length ? <p className="text-muted-foreground">Work · {example.tasks.join(", ")}</p> : null}
      {example.sources?.length ? <p className="text-muted-foreground">Sources · {example.sources.join(", ")}</p> : null}
    </article>
  );
}

// Attachment failures stay next to the projection they belong to. The detail
// fetch alone decides access; a refused attachment read offers a refresh.
export function AttachmentFailureNotice({ error, onRetry, description }) {
  const detail = [
    error?.status ? `HTTP ${error.status}` : "",
    error?.code || "",
    error?.message || "",
  ].filter(Boolean).join(" · ");
  return (
    <Notice
      tone="danger"
      title="Attachment unavailable"
      role="alert"
      icon={<TriangleAlert />}
      action={onRetry ? (
        <Button variant="secondary" size="sm" onClick={onRetry} icon={<RefreshCw />}>Refresh</Button>
      ) : null}
    >
      <p>{description}</p>
      {detail ? <p className="mt-0.5">{detail}</p> : null}
    </Notice>
  );
}

export function V2Attachment({ file, downloads }) {
  const busy = downloads.busy(file);
  return (
    <button type="button" className="flex min-w-0 items-center gap-1.5 text-left font-semibold text-primary hover:underline disabled:opacity-60"
      onClick={() => downloads.start(file)} disabled={busy} aria-busy={busy} aria-label={`Download ${file.name}`}>
      <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {file.name}
    </button>
  );
}
