import { ApiError, api, buildURL, getToken } from "./api.js";

export function orderStage(stage) {
  return stage?.replace(/([a-z])([A-Z])/g, "$1 $2") || "Stage unknown";
}

function safeSegment(value) {
  return typeof value === "string" && value && value !== "." && value !== ".." && !/[/\\:\p{Cc}]/u.test(value);
}

const V2_HEAD = /^h2-[A-Za-z0-9_-]{32}$/;
const SHA256 = /^sha256:[a-f0-9]{64}$/;

// A V2 order exposes the opaque signed journal head instead of the V1 review
// subject. The list and detail share one shape, so dispatch on it once.
export function isV2Order(order) {
  return Boolean(order && (order.version === "v2" || typeof order.head === "string"));
}

// Only the detail fetch decides whether the order is available. An attachment
// read can be refused with 401/403 when the signed head or projection has
// advanced; that is a refreshable download failure, not loss of the order.
export function orderDetailAvailability(error, data, orderID) {
  const status = error?.status;
  return {
    status,
    denied: status === 401 || status === 403,
    available: !error && data?.id === orderID,
  };
}

const V2_STATE_LABELS = {
  waiting: "Waiting",
  running: "Running",
  failed: "Failed",
  missing_evidence: "Missing evidence",
  pending_judgment: "Pending human judgment",
  blocked: "Blocked",
  expired: "Expired",
  closed: "Closed",
};

export function v2StateLabel(state) {
  return V2_STATE_LABELS[state?.class] || "State unavailable";
}

const V2_HOLD_LABELS = {
  failed: "Failed",
  pending_judgment: "Human judgment",
  missing_evidence: "Missing evidence",
  expired: "Expired authority",
  blocked: "Blocked",
  waiting: "Waiting",
};

export function v2HoldLabel(kind) {
  return V2_HOLD_LABELS[kind] || "Hold";
}

const V2_EXAMPLE_LABELS = {
  pass: "Pass",
  fail: "Fail",
  missing: "Missing evidence",
  inconclusive: "Inconclusive",
  pending_human: "Pending human judgment",
  waiting: "Waiting",
};

export function v2ExampleLabel(status) {
  return V2_EXAMPLE_LABELS[status] || "Status unavailable";
}

export function v2ArtifactSubject(file) {
  return typeof file?.subject === "string" ? file.subject : "";
}

// Examples name their proof and sanitized media by filename. Only the
// projection's artifact allowlist supplies the download binding, so an
// example can never make the page request an unlisted artifact.
export function v2ArtifactIndex(artifacts) {
  const index = new Map();
  for (const file of artifacts || []) {
    if (file && typeof file.name === "string" && file.name) index.set(file.name, file);
  }
  return index;
}

export function v2ExampleAttachments(example, byName) {
  const index = byName instanceof Map ? byName : v2ArtifactIndex(byName);
  const lookup = (name) => (typeof name === "string" && name ? index.get(name) : undefined);
  return { proof: lookup(example?.proof), media: lookup(example?.media) };
}

export async function readOrderArtifact(id, { name, digest, size }, subject, signal) {
  if (!safeSegment(id) || !safeSegment(name)) throw new Error("Invalid attachment path");
  if (!/^sha256:[a-f0-9]{64}$/.test(subject)) throw new Error("Invalid review subject");
  const path = `/orders/${encodeURIComponent(id)}/artifacts/${encodeURIComponent(name)}`;
  const { blob } = await api.blob(path, null, { signal, orderSubject: subject });
  // The same name can refer to new bytes after the order advances.
  const hash = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  if (blob.size !== size || digest !== "sha256:" + hex) throw new Error("Attachment size or digest changed");
  return blob;
}

// V2 downloads carry the opaque head, the exact projection digest and, when
// the artifact belongs to one, the immutable decision subject. The gateway
// signs those values; the console recomputes the projection before serving.
export async function readV2OrderArtifact(id, file, binding, signal) {
  if (!safeSegment(id) || !safeSegment(file?.name)) throw new Error("Invalid attachment path");
  const head = binding?.head || "";
  const projection = binding?.projection || "";
  const subject = v2ArtifactSubject(file);
  const digest = file?.digest || "";
  if (!V2_HEAD.test(head)) throw new Error("Invalid journal head");
  if (!SHA256.test(projection)) throw new Error("Invalid projection digest");
  if (subject && !SHA256.test(subject)) throw new Error("Invalid decision subject");
  if (!SHA256.test(digest)) throw new Error("Invalid attachment digest");
  const headers = {
    Accept: "application/octet-stream",
    "X-ESF-Order-Head": head,
    "X-ESF-Order-Projection": projection,
  };
  if (subject) headers["X-ESF-Order-Subject"] = subject;
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const path = `/orders/${encodeURIComponent(id)}/artifacts/${encodeURIComponent(file.name)}`;
  let response;
  try {
    response = await fetch(buildURL(path), { method: "GET", headers, signal, cache: "no-store" });
  } catch (error) {
    if (error?.name === "AbortError") throw error;
    throw new ApiError("The console server could not be reached.", { code: "network" });
  }
  if (!response.ok) {
    let body = {};
    try {
      body = await response.json();
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(body.error || `Request failed (HTTP ${response.status}).`, {
      status: response.status,
      code: body.code || "",
    });
  }
  const blob = await response.blob();
  const hash = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  if (digest !== "sha256:" + hex) throw new Error("Attachment digest changed");
  if (Number.isInteger(file.size) && file.size > 0 && blob.size !== file.size) throw new Error("Attachment size changed");
  return blob;
}

// Both a criterion and the attachments list can point to the same file.
// Register each download immediately, before React updates the buttons.
function createDownloads(keyFor, read, save, onChange, onError) {
  const pending = new Map();
  function abort() {
    for (const controller of pending.values()) controller.abort();
    pending.clear();
  }
  async function start(file) {
    const name = keyFor(file);
    if (pending.has(name)) return;
    const controller = new AbortController();
    pending.set(name, controller);
    onChange();
    try {
      const blob = await read(file, controller.signal);
      if (!controller.signal.aborted) save(file.name, blob);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401 || error.status === 403) abort();
      onError(error);
    } finally {
      if (pending.get(name) === controller) {
        pending.delete(name);
        onChange();
      }
    }
  }
  return { start, abort, busy: (file) => pending.has(keyFor(file)) };
}

export function createOrderDownloads(id, subject, save, onChange, onError) {
  return createDownloads(
    (file) => file.name + "\0" + file.digest,
    (file, signal) => readOrderArtifact(id, file, subject, signal),
    save, onChange, onError,
  );
}

export function createV2OrderDownloads(id, binding, save, onChange, onError) {
  return createDownloads(
    (file) => file.name + "\0" + file.digest + "\0" + v2ArtifactSubject(file),
    (file, signal) => readV2OrderArtifact(id, file, binding, signal),
    save, onChange, onError,
  );
}

// Only the gateway can issue a link for the current subject and role. Never
// infer one from a stage or reuse one after an unsuccessful read.
export function decisionLink(order, blocked) {
  // The V2 view has no bearer link by design; every action goes through the
  // operator gateway's signed inbox.
  if (isV2Order(order)) return "";
  const { stage, decision_url: url, questions, subject } = order;
  if (!subject || !url?.startsWith("/") || url.startsWith("//") || /[\\\x00-\x1f]/.test(url)) return "";
  const query = url.indexOf("?");
  if (url.includes("#") || query < 0 || !url.slice(0, query).endsWith(`/${encodeURIComponent(order.id)}`)) return "";
  if (url.slice(query + 1) !== `subject=${encodeURIComponent(subject)}`) return "";
  const unresolved = questions?.some((question) => !question.selected);
  if (stage === "Draft") return unresolved ? url : "";
  if (order.blockers?.length || unresolved) return "";
  if (stage === "SpecReview") return url;
  if (stage === "ArtifactReady" && !blocked && order.artifacts?.length && order.criteria?.length) return url;
  return "";
}

export function reviewRows(order) {
  const artifacts = new Map((order.artifacts || []).map((file) => [file.name, file]));
  const planning = order.stage === "Draft" || order.stage === "SpecReview";
  return (order.criteria || []).map((criterion) => {
    const status = criterion.status || "MISSING";
    const proof = artifacts.get(criterion.proof);
    const applicable = !planning && status !== "SUPERSEDED";
    const missing = applicable && !proof && (Boolean(criterion.proof) || status === "PASS");
    const passed = status === "PASS" || (status === "MANUAL_PASS" && order.stage === "Attested");
    const blocked = applicable && (missing || (!passed && status !== "PENDING_HUMAN"));
    const hasPrevious = Boolean(criterion.previous_status || criterion.previous || criterion.previous_unit);
    const changed = hasPrevious && (criterion.previous !== criterion.actual ||
      criterion.previous_unit !== criterion.actual_unit || criterion.previous_status !== status);
    return { ...criterion, status, proof, missing, blocked, passed, changed };
  }).sort((a, b) => Number(b.blocked) - Number(a.blocked) || Number(b.changed) - Number(a.changed));
}
