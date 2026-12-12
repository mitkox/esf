import assert from "node:assert/strict";
import test from "node:test";
import {
  approvalStateLabel,
  approvalStateTone,
  deadManAge,
  deadManLabel,
  deadManTone,
  deployStateLabel,
  deployStateTone,
  evidenceVerdict,
  receiptState,
  lifecycleCommandValue,
  lifecycleStageLabel,
  riskTierLabel,
} from "./format.js";

test("rejected receipts never acquire a verified label from the stored state", () => {
  for (const state of ["verified", "Verified", "merged"]) {
    assert.equal(receiptState({ state, verified: false }), "unverified");
    assert.equal(deployStateTone(receiptState({ state })), "warning");
  }
  assert.equal(receiptState({ state: "verified", verified: true }), "verified");
  assert.equal(receiptState({ state: "failed" }), "failed");
});

test("approval states keep current, stale and expired distinct", () => {
  assert.equal(approvalStateLabel("current"), "Current");
  assert.equal(approvalStateLabel("stale"), "Stale");
  assert.equal(approvalStateLabel("expired"), "Expired");
  assert.equal(approvalStateLabel("none"), "None");
  assert.equal(approvalStateTone("current"), "success");
  assert.equal(approvalStateTone("expired"), "danger");
  assert.equal(approvalStateTone("stale"), "warning");
  assert.equal(approvalStateTone("consumed"), "muted");
  // A stale approval is never rendered with the success tone.
  assert.notEqual(approvalStateTone("stale"), "success");
});

test("lifecycle stages have explicit labels", () => {
  assert.equal(lifecycleStageLabel("PRE_ACTIVATION"), "Pre-activation");
  assert.equal(lifecycleStageLabel("ACTIVE"), "Active");
  assert.equal(lifecycleStageLabel("RECONCILING"), "Reconciling");
  assert.equal(lifecycleStageLabel("SUCCESSFUL_TERMINAL"), "Successful terminal");
  assert.equal(lifecycleStageLabel("RECOVERY_TERMINAL"), "Recovery terminal");
  assert.equal(lifecycleStageLabel("AWAITING_QUORUM"), "AWAITING QUORUM");
});

test("deploy states classify known and unknown values", () => {
  assert.equal(deployStateLabel("verified"), "Verified");
  assert.equal(deployStateLabel("ambiguous"), "Ambiguous");
  assert.equal(deployStateLabel("not-applied"), "Not applied");
  assert.equal(deployStateTone("verified"), "success");
  assert.equal(deployStateTone("failed"), "danger");
  assert.equal(deployStateTone("ambiguous"), "warning");
  assert.equal(deployStateTone("dispatched"), "info");
  assert.equal(deployStateTone("anything-else"), "muted");
});

test("dead-man helpers never claim a signal when none is recorded", () => {
  assert.equal(deadManLabel({ stuck: false }), "No dead-man signal");
  assert.equal(deadManLabel({ stuck: true, kind: "deploy" }), "Deploy stuck");
  assert.equal(deadManTone({ stuck: false }), "muted");
  assert.equal(deadManTone({ stuck: true, kind: "rollback" }), "danger");
  assert.equal(deadManTone({ stuck: true, kind: "approval" }), "warning");
  assert.equal(deadManAge({ stuck: true, age_seconds: 90 }), "1m 30s");
  assert.equal(deadManAge({ stuck: false }), "");
});

test("risk tier rendering never upgrades an unmeasured tier", () => {
  assert.equal(riskTierLabel("", "not measured"), "Not measured");
  assert.equal(riskTierLabel("", "legacy"), "Legacy change");
  assert.equal(riskTierLabel("low", "lifecycle"), "Low");
  assert.equal(riskTierLabel("human-approval", "triage-enforced"), "Human Approval");
  assert.equal(riskTierLabel("human-approval", "triage-provisional"), "human-approval (provisional)");
});

test("evidence verdict distinguishes missing, unverified and verified", () => {
  assert.deepEqual(evidenceVerdict({}, null), {
    label: "No bundle",
    tone: "muted",
    detail: "no signed evidence bundle is recorded",
  });
  assert.equal(evidenceVerdict({ evidence_recorded: true, bundle_digest: "sha256:abc" }, null).tone, "warning");
  const unverified = evidenceVerdict({}, { available: true, verified: false, verification_error: "tampered" });
  assert.equal(unverified.tone, "danger");
  assert.equal(unverified.detail, "tampered");
  const verified = evidenceVerdict({}, { available: true, verified: true, key_id: "key-1" });
  assert.equal(verified.tone, "success");
  assert.equal(verified.detail, "key key-1");
});

test("unavailable commands carry no copyable value", () => {
  assert.equal(lifecycleCommandValue({ command: "factory lifecycle merge x", available: true }), "factory lifecycle merge x");
  assert.equal(lifecycleCommandValue({ command: "factory lifecycle merge x", available: false }), "");
});
