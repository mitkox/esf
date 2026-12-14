import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";
import { clearToken, setToken } from "./api.js";

// Load the same JSX, aliases and React runtime as the SPA, without a listener.
let vite, OrderList, OrderDetail, V2Example, V2Attachment, AttachmentFailureNotice;
before(async () => {
  vite = await createServer({
    server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  ({ OrderList } = await vite.ssrLoadModule("/src/pages/orders.jsx"));
  ({ OrderDetail, V2Example, V2Attachment, AttachmentFailureNotice } = await vite.ssrLoadModule("/src/pages/order-detail.jsx"));
});
after(() => vite?.close());

const artifact = {
  name: "site A#1.patch",
  digest: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  size: 3,
};
const row = {
  id: "AC1", requirement: "Store one reading per event",
  given: "A duplicate batch", when: "Restart the service", check: "fixture-replay",
  sources: [{ team: "Product", id: "P7", text: "Deduplicate site readings" }],
  items: ["W2"], expected: "1000", previous: "999", actual: "1000", unit: "rows",
  actual_unit: "rows", previous_unit: "rows", previous_status: "FAIL",
  status: "PASS", proof: artifact.name, feedback: "Report each site", option: "OPT-B",
};
const order = {
  id: "meter-3", stage: "ArtifactReady", revision: 3, generation: 2,
  updated: "2026-12-10T00:00:00Z", subject: "current-digest", previous: "prior-digest",
  tasks: [{ id: "W2", repository: "team/meter", depends: ["W1"], paths: ["db/store.go"] }],
  criteria: [row], artifacts: [artifact], risks: ["Replay delay"], limits: "30 minutes",
  decision_url: "/review/meter-3?subject=current-digest",
};
const render = (component, props) => renderToStaticMarkup(createElement(component, props));
const detail = (updates, props) => render(OrderDetail, { orderID: order.id, data: { ...order, ...updates }, ...props });

test("the shared list links to review records without exposing private fields", () => {
  const html = render(OrderList, { data: [order] });
  assert.match(html, /href="#\/orders\/meter-3"/);
  assert.doesNotMatch(html, /current-digest|Product|Deduplicate|team\/meter|review\/meter-3/);
  assert.match(render(OrderList, { error: { status: 404 } }), /disabled/i);
  assert.match(render(OrderList, { data: [] }), /no work orders/i);
  const page = { limit: 1, total: 2, offset: 0, next_cursor: "1" };
  const paged = render(OrderList, { data: [order], page, pager: { canPrev: false, pageIndex: 1 } });
  assert.match(paged, /Next page/);
  assert.match(paged, /Page 1 \/ 2/);
  assert.match(paged, /this page/i);
  const denied = render(OrderList, { data: [order], error: { status: 403 } });
  assert.match(denied, /access required/i);
  assert.doesNotMatch(denied, /meter-3/);
});

test("changed results distinguish observed units and statuses even when the value is identical", () => {
  const same = { ...row, previous: row.actual, previous_status: row.status };
  assert.doesNotMatch(detail({ criteria: [same] }), />Changed</);
  const units = detail({ criteria: [{ ...same, actual_unit: "events", previous_unit: "batches" }] });
  for (const text of ["1000 rows", "1000 events", "1000 batches", ">Changed<"]) assert.ok(units.includes(text), text);
  const status = detail({ criteria: [{ ...same, previous_status: "FAIL" }] });
  assert.match(status, /FAIL/);
  assert.match(status, />Changed</);
  const missing = detail({ criteria: [{ ...same, actual_unit: "", previous_unit: "" }] });
  assert.equal(missing.match(/1000 rows/g)?.length, 1);
});

test("the detail connects the original source and work to both observations, feedback and proof", () => {
  const html = detail();
  for (const value of ["Product", "P7", row.sources[0].text, "AC1", row.requirement, row.given, row.when, row.check, "W2", "W1",
    "team/meter", "db/store.go", "1000", "999", "rows", "OPT-B", row.feedback,
    "current-digest", "prior-digest", "Replay delay", "30 minutes", artifact.name, artifact.digest]) {
    assert.ok(html.includes(value), value);
  }
  assert.match(html, /href="\/review\/meter-3\?subject=current-digest"/);
  assert.match(detail({ decision_url: "" }), /no decision link/i);
  assert.doesNotMatch(html, /<form|>Attest<|>Authorize</);
  const content = detail({ criteria: [{ ...row, feedback: "<script>unsafe</script>" }] });
  assert.match(content, /&lt;script&gt;unsafe&lt;\/script&gt;/);
});

test("failed refresh or wrong order hides the prior subject, attachments and decision", () => {
  for (const props of [{ error: { status: 403, message: "private reason" } }, { orderID: "different" }]) {
    const html = detail({}, props);
    assert.match(html, /access|unavailable/i);
    assert.doesNotMatch(html, /current-digest|site A|review\/meter-3|private reason/);
  }
});

test("missing proof, prior regressions and manual judgments remain visible without an attestation link", () => {
  const html = detail({
    blockers: ["Report incomplete"], artifacts: [],
    criteria: [
      { ...row, status: "FAIL", actual: "998", previous: "1000" },
      { id: "FB2", status: "PENDING_HUMAN", rubric: "Locate the recovery steps" },
      { id: "FB3", status: "PENDING_HUMAN", rubric: "Read the site order" },
    ],
  });
  assert.match(html, /Report incomplete/);
  assert.match(html, /proof unavailable/i);
  assert.match(html, /998/);
  assert.match(html, /Locate the recovery steps/);
  assert.match(html, /Read the site order/);
  assert.doesNotMatch(html, /review\/meter-3/);
  for (const status of ["FAIL", "MISSING", "INCONCLUSIVE", "STALE"]) {
    const blocked = detail({ criteria: [{ ...row, status }] });
    assert.match(blocked, new RegExp(status));
    assert.doesNotMatch(blocked, /review\/meter-3/);
  }
  assert.doesNotMatch(detail({ artifacts: null }), /site A|review\/meter-3/);
});

test("only current review stages can link to the same-origin decision channel", () => {
  for (const url of ["https://outside.test", "//outside.test", "/\\outside.test", "/\n/outside.test", "javascript:void(0)"]) {
    assert.doesNotMatch(detail({ decision_url: url + order.decision_url }), /href="[^"]*outside|javascript:/i);
  }
  for (const url of ["/review/meter-3?subject=stale", "/review/meter-4?subject=current-digest", "/review/meter-3"]) {
    assert.doesNotMatch(detail({ decision_url: url }), /href="\/review/);
  }
  for (const stage of ["Draft", "Attested", "Cancelled", "Blocked"]) {
    assert.doesNotMatch(detail({ stage }), /review\/meter-3/);
  }
  const questions = [{ id: "conflict", description: "Choose an event key", sources: ["I3"], choices: ["Composite", "Single"] }];
  const draft = detail({ stage: "Draft", questions, criteria: null });
  for (const value of ["conflict", "Choose an event key", "I3", "Composite", "Single", "/review/meter-3"]) {
    assert.ok(draft.includes(value), value);
  }
  const resolved = [{ ...questions[0], selected: "Composite" }];
  const spec = detail({ stage: "SpecReview", questions: resolved, criteria: [{ ...row, status: "MISSING", proof: "" }] });
  assert.match(spec, /review\/meter-3/);
  assert.match(spec, /Selected · Composite/);
});

test("superseded feedback and completed human judgments stay visible outside current blockers", () => {
  const old = { id: "FB1", status: "SUPERSEDED", feedback: "Discard this option" };
  const html = detail({ criteria: [row, old] });
  assert.match(html, /Discard this option/);
  assert.match(html, /review\/meter-3/);
  assert.doesNotMatch(html, /Review blockers/);
  const receipt = detail({ stage: "Attested", criteria: [{ id: "FB2", status: "MANUAL_PASS", rubric: "Read this" }] });
  assert.match(receipt, /MANUAL_PASS/);
  assert.doesNotMatch(receipt, /Review blockers|Human judgment required|review\/meter-3/);
});

test("proof retrieval uses authenticated GET, a single encoded segment and the displayed digest", async (t) => {
  const { readOrderArtifact } = await import("./orders.js");
  const saved = globalThis.window;
  globalThis.window = { location: { origin: "https://console.example" } };
  t.after(() => { clearToken(); globalThis.window = saved; });
  setToken("read-only");
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response("abc"));
  const subject = "sha256:" + "1".repeat(64);
  const next = "sha256:" + "2".repeat(64);
  const blob = await readOrderArtifact(order.id, artifact, subject);
  assert.equal(await blob.text(), "abc");
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url, "/api/v1/console/orders/meter-3/artifacts/site%20A%231.patch");
  assert.equal(options.method, "GET");
  assert.equal(options.headers.Authorization, "Bearer read-only");
  assert.equal(options.headers["X-ESF-Order-Subject"], subject);
  assert.equal(options.cache, "no-store");
  for (const name of [".", "..", "p/q", "p\\q", "dir:file", "bad\u007f"]) {
    await assert.rejects(readOrderArtifact(order.id, { ...artifact, name }, subject));
  }
  await assert.rejects(readOrderArtifact(order.id, artifact, ""));
  assert.equal(fetch.mock.callCount(), 1);
  await readOrderArtifact(order.id, artifact, next);
  assert.equal(fetch.mock.calls[1].arguments[1].headers["X-ESF-Order-Subject"], next);
  fetch.mock.mockImplementation(async () => new Response("", { status: 403 }));
  await assert.rejects(readOrderArtifact(order.id, artifact, subject), { status: 403 });
  assert.equal(fetch.mock.calls[2].arguments[1].headers["X-ESF-Order-Subject"], subject);
  fetch.mock.mockImplementation(async () => new Response("abd"));
  await assert.rejects(readOrderArtifact(order.id, artifact, next), /digest/i);
});

test("proof and artifact controls share a single download and discard results on subject change", async (t) => {
  const { createOrderDownloads } = await import("./orders.js");
  const saved = globalThis.window;
  globalThis.window = { location: { origin: "https://console.example" } };
  t.after(() => { clearToken(); globalThis.window = saved; });
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response("abc"));
  const save = t.mock.fn();
  const downloads = createOrderDownloads(order.id, "sha256:" + "1".repeat(64), save, () => {}, assert.fail);
  const proof = downloads.start(artifact);
  assert.equal(downloads.busy({ ...artifact }), true);
  await Promise.all([proof, downloads.start({ ...artifact })]);
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(save.mock.callCount(), 1);
  assert.equal(downloads.busy(artifact), false);
  const pending = downloads.start(artifact);
  downloads.abort();
  await pending;
  assert.equal(fetch.mock.calls[1].arguments[1].signal.aborted, true);
  assert.equal(save.mock.callCount(), 1);
});

test("access loss aborts other proof requests before they can save bytes", async (t) => {
  const { createOrderDownloads } = await import("./orders.js");
  const saved = globalThis.window;
  globalThis.window = { location: { origin: "https://console.example" } };
  t.after(() => { globalThis.window = saved; });
  const late = Promise.withResolvers();
  const fetch = t.mock.method(globalThis, "fetch", async (url) =>
    url.endsWith("denied") ? new Response("", { status: 403 }) : late.promise);
  const save = t.mock.fn();
  const denied = t.mock.fn();
  const downloads = createOrderDownloads(order.id, "sha256:" + "1".repeat(64), save, () => {}, denied);
  const pending = downloads.start(artifact);
  await downloads.start({ ...artifact, name: "denied" });
  assert.equal(denied.mock.calls[0].arguments[0].status, 403);
  assert.equal(fetch.mock.calls[0].arguments[1].signal.aborted, true);
  late.resolve(new Response("abc"));
  await pending;
  assert.equal(save.mock.callCount(), 0);
});

// ── V2 team view (U14) ─────────────────────────────────────────────────────

const v2Subject = "sha256:" + "c".repeat(64);
const v2Head = "h2-" + "A".repeat(32);
const v2Projection = "sha256:" + "d".repeat(64);
const v2Proof = {
  name: "proof-restart.bin",
  digest: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  size: 3,
  kind: "proof",
};
const v2Packet = {
  name: "packet-" + "c".repeat(64) + ".json",
  digest: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  kind: "packet",
  subject: v2Subject,
};
const v2Trial = { name: "trial.md", digest: "sha256:" + "f".repeat(64), kind: "trial" };
const v2Evidence = {
  trusted: true, integrity: true, complete: true, machine_ready: true,
  current: true, historical: false, freshness: "current", revocation: "not_revoked",
  as_of: "2026-12-14T10:05:00Z",
};
const v2Order = {
  schema: "esf/order/view/v2",
  id: "v2-abc",
  version: "v2",
  head: v2Head,
  projection: v2Projection,
  person: "dev",
  role: "reviewer",
  stage: "Running",
  revision: 4,
  generation: 2,
  updated: "2026-12-14T10:00:00Z",
  state: { class: "pending_judgment" },
  goal: { text: "Add a <script>alert('x')</script> CSV export", author: "alice", team: "core", sponsor: "bob" },
  current_decision: {
    subject: v2Subject, purpose: "scope", status: "pending", roles: ["reviewer"],
    owners: [{ person: "reviewer", role: "reviewer", deadline: "2026-12-14T11:00:00Z" }],
    actions: [{ kind: "decide", role: "reviewer", subject: v2Subject }],
  },
  holds: [
    { kind: "pending_judgment", detail: "scope decision is waiting for reviewer", owners: [{ person: "reviewer", role: "reviewer" }] },
    { kind: "missing_evidence", detail: "candidate evidence is not published", owners: [{ role: "operator" }] },
  ],
  sources: [{
    id: "request", author: "alice", revision: 0, kind: "request",
    text: "hostile <img src=x onerror=alert(1)>", disposition: "requirement",
  }],
  exclusions: [{ kind: "excluded", source: "request", reason: "context only" }],
  tasks: [{
    id: "service-replay", owner: "dev", repository: "service", state: "failed",
    depends: ["client-site"], prerequisites: ["sample-gate"], reason: "criterion restart failed",
    writes: ["internal/ingest/replay.go"],
  }],
  deadlines: [{ kind: "decision", subject: v2Subject, owner: "reviewer", at: "2026-12-14T11:00:00Z" }],
  spend: { ceilingMicros: 100, settledMicros: 20, openMicros: 10, remainingMicros: 70, estimatedMicros: 60 },
  examples: [{
    id: "restart", sources: ["request"], requirement: "A restart replay keeps one row per event",
    given: "a backlog", when: "the service restarts", then: "each identity appears once",
    check: "restart-identities", expected: "0", unit: "duplicate event identity",
    status: "fail", observed: "2", observedUnit: "duplicate event identity",
    tasks: ["service-replay"], proof: v2Proof.name, decisionSubject: v2Subject,
  }],
  judgments: [{
    example: "sample", role: "operator", subject: v2Subject, owner: "operator",
    status: "pending", rubric: "Every row, quote and date matches the request.",
  }],
  corrections: [{ id: "c2-1", kind: "sample", text: "Quote the field value", pending: true }],
  package: {
    candidate: "sha256:" + "e".repeat(64), generation: 2, revision: 4, pending: ["reviewer"],
    counted: 1, corrections: ["cr2-1"], trial_blockers: ["reviewer ana has no trial attempt"],
    ready: false, evidence: v2Evidence,
  },
  candidates: [
    {
      digest: "sha256:" + "9".repeat(64), generation: 1, historical: true, disposition: "returned",
      sealed: true, phases: { target: "pass" }, missing: [],
      disposition_detail: {
        outcome: "returned", candidate: "sha256:" + "9".repeat(64), generation: 1,
        signed: true, current: false, previous_receipt: "sha256:" + "7".repeat(64),
        human_events: [{ id: "e2-old", actor: "ana", role: "reviewer", purpose: "package", subject: "pkg", answer: "return", digest: "sha256:" + "8".repeat(64) }],
        corrections: [{ id: "cr2-old", criterion: "replay", check: "replay", digest: "sha256:" + "6".repeat(64) }],
        trial_refs: ["sha256:" + "5".repeat(64)],
      },
      evidence: { ...v2Evidence, current: false, historical: true, freshness: "historical" },
    },
    {
      digest: "sha256:" + "e".repeat(64), generation: 2, current: true, disposition: "accepted",
      sealed: true, phases: { target: "pass" }, missing: [],
      disposition_detail: {
        outcome: "accepted", candidate: "sha256:" + "e".repeat(64), generation: 2,
        signed: true, current: true, previous_receipt: "sha256:" + "7".repeat(64),
        human_events: [{ id: "e2-new", actor: "ana", role: "reviewer", purpose: "package", subject: "pkg", answer: "accept", digest: "sha256:" + "4".repeat(64) }],
        corrections: [], trial_refs: ["sha256:" + "3".repeat(64)],
      },
      evidence: v2Evidence,
    },
  ],
  trial: {
    available: true, instructions: v2Trial, ready: false,
    assignments: [{ id: "trial-ana", reviewer: "ana", role: "reviewer", status: "artifact_ready", session: "trial-session-1", reason: "no completed access and teardown" }],
    receipts: [{
      session: "trial-session-0", assignment: "trial-ana", reviewer: "ana", role: "reviewer",
      signed: true, opened_at: "2026-12-14T09:00:00Z", closed_at: "2026-12-14T09:02:00Z",
      allowed_inputs: ["sha256:" + "a".repeat(64)], cleanup_confirmed: true, destroyed: true,
      usage: { sessions: 1, seconds: 120, inputs: ["sha256:" + "a".repeat(64)] },
    }],
    sessions: [{ session: "trial-session-1", reviewer: "ana", state: "artifact_ready" }],
    blockers: ["the trial for ana did not complete: artifact_ready"],
  },
  revision_view: { scope_digest: "sha256:" + "1".repeat(64) },
  actions: [{ kind: "decide", role: "reviewer" }],
  artifacts: [
    v2Proof, v2Packet, v2Trial,
    { name: "request.json", digest: "sha256:" + "2".repeat(64), kind: "request" },
    { name: "trial.json", digest: "sha256:" + "b".repeat(64), kind: "trial_record" },
    { name: "package.json", digest: "sha256:" + "c".repeat(64), kind: "package_record" },
    { name: "disposition.json", digest: "sha256:" + "d".repeat(64), kind: "disposition" },
  ],
};
const v2Detail = (updates = {}, props = {}) => render(OrderDetail, {
  orderID: v2Order.id,
  data: { ...v2Order, ...updates },
  ...props,
});

test("the V2 list marks the version without exposing private content", () => {
  const html = render(OrderList, { data: [v2Order] });
  assert.match(html, /href="#\/orders\/v2-abc"/);
  assert.match(html, />V2</);
  assert.doesNotMatch(html, /proof-restart|packet-|v2Projection|a <script|hostile/i);
});

test("the V2 detail shows goal, decision owner, holds and evidence first", () => {
  const html = v2Detail();
  for (const value of [
    "Pending human judgment", "Running", "Add a", "alice", "core", "bob",
    "Scope decision · pending", "Waiting for · reviewer (reviewer)", "Deadline",
    "scope decision is waiting for reviewer", "Can clear · reviewer (reviewer)",
    "candidate evidence is not published", "Can clear · operator",
    "Behavior and evidence", "Fail", "2 duplicate event identity", "0 duplicate event identity",
    "proof-restart.bin", v2Subject, "Quote the field value", "sample",
    "Every row, quote and date matches the request.", "Generation 2",
    v2Head, v2Projection, "trial.md", "request.json",
  ]) {
    assert.ok(html.includes(value), value);
  }
  assert.match(html, /&lt;script&gt;alert\(&#x27;x&#x27;\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<script|<img/);
  assert.doesNotMatch(html, /href="\/review|decision_url|javascript:/i);
  assert.doesNotMatch(html, /<form|>Attest<|>Authorize</);
});

test("the V2 detail renders package evidence, signed trials and dispositions", () => {
  const html = v2Detail();
  for (const value of [
    "Package · Open",
    "Trial blockers · reviewer ana has no trial attempt",
    "Evidence · trusted signer · intact · complete · machine-ready · current",
    "Trial evidence is incomplete.",
    "Assignments", "ana (reviewer) · artifact_ready", "no completed access and teardown",
    "Signed receipts", "ana (reviewer) · signed", "1 session(s), 120s",
    "· teardown destroyed", "· cleanup confirmed", "Attempts", "artifact_ready",
    "Winning disposition · Returned · signature verified",
    "Judgment · ana (reviewer) · package",
    ">return</span>",
    "Correction · replay · replay",
    "historical", "Winning disposition · Accepted · signature verified",
    ">accept</span>",
    "trial.json", "package.json", "disposition.json",
  ]) {
    assert.ok(html.includes(value), value);
  }
});

test("the V2 detail displays the winning status of a settled duplicate", () => {
  const settled = {
    status: "settled",
    handled: 2,
    winner: {
      verdict: "authorize", resolution: "scope authorized",
      event_id: "e2-1", complete: true, at: "2026-12-14T10:30:00Z",
    },
  };
  const html = v2Detail({
    state: { class: "closed" },
    current_decision: { ...v2Order.current_decision, ...settled },
  });
  assert.match(html, /Recorded winner · authorize · scope authorized · 2 recorded outcomes/);
  assert.match(html, /Closed/);
});

test("a restricted proof stays hidden while its observed value remains", () => {
  const html = v2Detail({
    role: "contributor",
    examples: [{ ...v2Order.examples[0], proof: "", proofRestricted: true }],
    artifacts: v2Order.artifacts.filter((file) => file.kind !== "proof" && file.kind !== "packet"),
  });
  assert.match(html, /Proof restricted to assigned reviewers/);
  assert.doesNotMatch(html, /proof-restart\.bin/);
  assert.match(html, /2 duplicate event identity/);
});

test("V2 example proof and media links resolve against the artifact allowlist", async (t) => {
  const { v2ArtifactIndex, v2ExampleAttachments } = await import("./orders.js");
  const media = {
    name: "media-restart.mp4",
    digest: "sha256:" + "b".repeat(64),
    size: 3,
    kind: "media",
    subject: v2Subject,
  };
  const artifacts = [...v2Order.artifacts, media];
  const example = { ...v2Order.examples[0], proof: v2Proof.name, media: media.name };
  const html = v2Detail({ examples: [example], artifacts });
  assert.match(html, /aria-label="Download proof-restart\.bin"/);
  assert.match(html, /aria-label="Download media-restart\.mp4"/);
  assert.match(html, />proof-restart\.bin</);
  assert.match(html, />media-restart\.mp4</);

  const byName = v2ArtifactIndex(artifacts);
  assert.equal(byName.get(v2Proof.name), v2Proof);
  const resolved = v2ExampleAttachments(example, byName);
  assert.equal(resolved.proof, v2Proof);
  assert.equal(resolved.media, media);

  // The example hands the allowlisted artifact object to download(), and
  // V2Attachment passes that same object to downloads.start().
  const seen = [];
  const starts = t.mock.fn();
  const downloads = { busy: () => false, start: starts };
  V2Example({
    example,
    artifactByName: byName,
    download: (file) => {
      seen.push(file);
      return createElement(V2Attachment, { file, downloads });
    },
  });
  assert.equal(seen.length, 2);
  assert.equal(seen[0], v2Proof);
  assert.equal(seen[1], media);
  const button = V2Attachment({ file: seen[0], downloads });
  assert.equal(button.props["aria-label"], "Download proof-restart.bin");
  button.props.onClick();
  assert.equal(starts.mock.callCount(), 1);
  assert.equal(starts.mock.calls[0].arguments[0], v2Proof);
});

test("V2 examples show proof and media as unavailable when the allowlist omits them", () => {
  const example = { ...v2Order.examples[0], proof: "proof-missing.bin", media: "media-missing.mp4" };
  const html = v2Detail({ examples: [example], artifacts: v2Order.artifacts });
  assert.match(html, /Proof unavailable/);
  assert.match(html, /Media unavailable/);
  assert.doesNotMatch(html, /Download proof-missing|Download media-missing/);
  const waiting = v2Detail({
    examples: [{ ...v2Order.examples[0], status: "waiting", proof: "", media: "" }],
    artifacts: v2Order.artifacts,
  });
  assert.doesNotMatch(waiting, /Proof unavailable|Media unavailable/);
});

test("failed refresh or another order hides the V2 projection and downloads", () => {
  for (const props of [{ error: { status: 403, message: "private reason" } }, { orderID: "different" }]) {
    const html = v2Detail({}, props);
    assert.match(html, /access|unavailable/i);
    assert.doesNotMatch(html, /v2-abc|Add a|proof-restart|v2Projection|private reason/i);
  }
});

test("a refused V2 attachment read keeps the projection visible with a refresh path", async (t) => {
  const { createV2OrderDownloads, orderDetailAvailability } = await import("./orders.js");
  const saved = globalThis.window;
  globalThis.window = { location: { origin: "https://console.example" } };
  t.after(() => { clearToken(); globalThis.window = saved; });
  setToken("read-only");
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(
    JSON.stringify({ error: "the projection moved", code: "stale_projection" }),
    { status: 403, headers: { "Content-Type": "application/json" } },
  ));
  const failed = [];
  const downloads = createV2OrderDownloads(
    v2Order.id,
    { head: v2Head, projection: v2Projection },
    () => assert.fail("denied bytes must not be saved"),
    () => {},
    (error) => failed.push(error),
  );
  await downloads.start(v2Proof);
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(failed.length, 1);
  assert.equal(failed[0].status, 403);
  assert.equal(failed[0].code, "stale_projection");

  // The detail fetch succeeded, so only the attachment failed and the
  // projection remains available; a detail-fetch 403 still denies it.
  const stale = orderDetailAvailability(undefined, v2Order, v2Order.id);
  assert.equal(stale.available, true);
  assert.equal(stale.denied, false);
  const denied = orderDetailAvailability({ status: 403 }, v2Order, v2Order.id);
  assert.equal(denied.available, false);
  assert.equal(denied.denied, true);
  const html = v2Detail();
  for (const value of [v2Head, v2Projection, "Behavior and evidence", "A restart replay keeps one row per event", "proof-restart.bin"]) {
    assert.ok(html.includes(value), value);
  }
  assert.doesNotMatch(html, /Project access required/);

  // The failure renders next to the projection with a refresh action and the
  // server's status, code and message instead of replacing the page.
  const notice = render(AttachmentFailureNotice, {
    error: failed[0],
    onRetry: () => {},
    description: "The download was refused or the projection changed. Refresh the work order before continuing.",
  });
  assert.match(notice, /Attachment unavailable/);
  assert.match(notice, /HTTP 403 · stale_projection · the projection moved/);
  assert.match(notice, /Refresh/);
  assert.doesNotMatch(notice, /Project access required/);
});

test("V2 classification helpers never grant a decision link", async () => {
  const { decisionLink, isV2Order, v2ExampleLabel, v2HoldLabel, v2StateLabel } = await import("./orders.js");
  assert.equal(isV2Order(v2Order), true);
  assert.equal(isV2Order(order), false);
  assert.equal(decisionLink(v2Order, false), "");
  assert.equal(v2StateLabel({ class: "missing_evidence" }), "Missing evidence");
  assert.equal(v2HoldLabel("pending_judgment"), "Human judgment");
  assert.equal(v2ExampleLabel("pending_human"), "Pending human judgment");
});

test("V2 proof retrieval binds the head, projection and decision subject", async (t) => {
  const { readV2OrderArtifact } = await import("./orders.js");
  const saved = globalThis.window;
  globalThis.window = { location: { origin: "https://console.example" } };
  t.after(() => { clearToken(); globalThis.window = saved; });
  setToken("read-only");
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response("abc"));
  const blob = await readV2OrderArtifact("v2-abc", v2Proof, { head: v2Head, projection: v2Projection });
  assert.equal(await blob.text(), "abc");
  let [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url, "/api/v1/console/orders/v2-abc/artifacts/proof-restart.bin");
  assert.equal(options.method, "GET");
  assert.equal(options.headers.Authorization, "Bearer read-only");
  assert.equal(options.headers["X-ESF-Order-Head"], v2Head);
  assert.equal(options.headers["X-ESF-Order-Projection"], v2Projection);
  assert.equal(options.headers["X-ESF-Order-Subject"], undefined);
  assert.equal(options.cache, "no-store");
  await readV2OrderArtifact("v2-abc", v2Packet, { head: v2Head, projection: v2Projection });
  [, options] = fetch.mock.calls[1].arguments;
  assert.equal(options.headers["X-ESF-Order-Subject"], v2Subject);
  for (const name of [".", "..", "p/q", "p\\q", "dir:file", "bad\u007f"]) {
    await assert.rejects(readV2OrderArtifact("v2-abc", { ...v2Proof, name }, { head: v2Head, projection: v2Projection }));
  }
  await assert.rejects(readV2OrderArtifact("v2-abc", v2Proof, { head: "stale", projection: v2Projection }));
  await assert.rejects(readV2OrderArtifact("v2-abc", v2Proof, { head: v2Head, projection: "" }));
  await assert.rejects(readV2OrderArtifact("v2-abc", { ...v2Proof, subject: "bad" }, { head: v2Head, projection: v2Projection }));
  assert.equal(fetch.mock.callCount(), 2);
  fetch.mock.mockImplementation(async () => new Response("abd"));
  await assert.rejects(readV2OrderArtifact("v2-abc", v2Proof, { head: v2Head, projection: v2Projection }), /digest/i);
  fetch.mock.mockImplementation(async () => new Response("", { status: 403 }));
  await assert.rejects(readV2OrderArtifact("v2-abc", v2Proof, { head: v2Head, projection: v2Projection }), { status: 403 });
});

test("V2 downloads share one request per projection entry and abort cleanly", async (t) => {
  const { createV2OrderDownloads } = await import("./orders.js");
  const saved = globalThis.window;
  globalThis.window = { location: { origin: "https://console.example" } };
  t.after(() => { clearToken(); globalThis.window = saved; });
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response("abc"));
  const save = t.mock.fn();
  const downloads = createV2OrderDownloads(v2Order.id, { head: v2Head, projection: v2Projection }, save, () => {}, assert.fail);
  const first = downloads.start(v2Proof);
  assert.equal(downloads.busy({ ...v2Proof }), true);
  await Promise.all([first, downloads.start({ ...v2Proof })]);
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(save.mock.callCount(), 1);
  assert.equal(downloads.busy(v2Proof), false);
  const pending = downloads.start(v2Packet);
  downloads.abort();
  await pending;
  assert.equal(fetch.mock.calls[1].arguments[1].signal.aborted, true);
  assert.equal(save.mock.callCount(), 1);
});
