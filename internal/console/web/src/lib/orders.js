import { api } from "./api.js";

export function orderStage(stage) {
  return stage?.replace(/([a-z])([A-Z])/g, "$1 $2") || "Stage unknown";
}

function safeSegment(value) {
  return typeof value === "string" && value && value !== "." && value !== ".." && !/[/\\:\p{Cc}]/u.test(value);
}

export async function readOrderArtifact(id, { name, digest, size }, signal) {
  if (!safeSegment(id) || !safeSegment(name)) throw new Error("Invalid attachment path");
  const path = `/orders/${encodeURIComponent(id)}/artifacts/${encodeURIComponent(name)}`;
  const { blob } = await api.blob(path, null, { signal });
  // The same name can refer to new bytes after the order advances.
  const hash = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  if (blob.size !== size || digest !== "sha256:" + hex) throw new Error("Attachment size or digest changed");
  return blob;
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
    const changed = Boolean(criterion.previous && criterion.previous !== criterion.actual);
    return { ...criterion, status, proof, missing, blocked, passed, changed };
  }).sort((a, b) => Number(b.blocked) - Number(a.blocked) || Number(b.changed) - Number(a.changed));
}
