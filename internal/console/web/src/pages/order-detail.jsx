import { useEffect, useRef, useState } from "react";
import { Download, ExternalLink, GitBranch, ListChecks, PackageCheck, TriangleAlert } from "lucide-react";
import { ErrorPanel } from "@/components/flows/error-panel";
import { Notice } from "@/components/flows/notice";
import { downloadBlob } from "@/components/runs/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { formatBytes, formatDateTime } from "@/lib/format";
import { decisionLink, orderStage, readOrderArtifact, reviewRows } from "@/lib/orders";

export function OrderDetail({ orderID, data, error, onRetry }) {
  const [failedRead, setFailedRead] = useState(null);
  const status = error?.status || failedRead?.status;
  const denied = status === 401 || status === 403;
  // useApi retains earlier data on refresh errors. Never display that snapshot
  // or its actions after losing project access.
  if (error || denied || data?.id !== orderID) {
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
    <Attachment key={file.digest} orderID={orderID} file={file} onError={setFailedRead} />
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
            <Notice tone="danger" title="Attachment unavailable" role="alert" icon={<TriangleAlert />}>
              The download failed or its bytes no longer match this revision. Refresh before continuing.
            </Notice>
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
  const measure = (value) => value === undefined || value === null || value === "" ? "Not recorded" : `${value} ${row.unit || ""}`.trim();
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
        <Field label="Expected">{measure(row.expected)}</Field>
        <Field label="Actual">{measure(row.actual)}</Field>
        <Field label="Previous">{measure(row.previous)}</Field>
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

function Attachment({ orderID, file, onError }) {
  const [busy, setBusy] = useState(false);
  const pending = useRef(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function download() {
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    try {
      const blob = await readOrderArtifact(orderID, file, controller.signal);
      if (!controller.signal.aborted) downloadBlob(file.name, blob);
    } catch (error) {
      if (!controller.signal.aborted) onError(error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <button type="button" className="flex min-w-0 items-center gap-1.5 text-left font-semibold text-primary hover:underline disabled:opacity-60"
      onClick={download} disabled={busy} aria-busy={busy} aria-label={`Download ${file.name}`}>
      <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {file.name}
    </button>
  );
}
