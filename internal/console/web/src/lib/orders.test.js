import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";
import { clearToken, setToken } from "./api.js";

// Load the same JSX, aliases and React runtime as the SPA, without a listener.
let vite, OrderList, OrderDetail;
before(async () => {
  vite = await createServer({
    server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  ({ OrderList } = await vite.ssrLoadModule("/src/pages/orders.jsx"));
  ({ OrderDetail } = await vite.ssrLoadModule("/src/pages/order-detail.jsx"));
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
