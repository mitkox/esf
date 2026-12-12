import { api } from "./api.js";

export function orderStage(stage) {
  return stage?.replace(/([a-z])([A-Z])/g, "$1 $2") || "Stage unknown";
}

function safeSegment(value) {
  return typeof value === "string" && value && value !== "." && value !== ".." && !/[/\\:\p{Cc}]/u.test(value);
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

// Both a criterion and the attachments list can point to the same file.
// Register each download immediately, before React updates the buttons.
export function createOrderDownloads(id, subject, save, onChange, onError) {
  const pending = new Map();
  const key = (file) => file.name + "\0" + file.digest;
  function abort() {
    for (const controller of pending.values()) controller.abort();
    pending.clear();
  }
  async function start(file) {
    const name = key(file);
    if (pending.has(name)) return;
    const controller = new AbortController();
    pending.set(name, controller);
    onChange();
    try {
      const blob = await readOrderArtifact(id, file, subject, controller.signal);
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
  return { start, abort, busy: (file) => pending.has(key(file)) };
}

// Only the gateway can issue a link for the current subject and role. Never
// infer one from a stage or reuse one after an unsuccessful read.
export function decisionLink(order, blocked) {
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
