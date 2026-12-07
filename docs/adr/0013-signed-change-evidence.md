# ADR 0013 — Signed change evidence bundle and offline verification

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** Factory engineering
- **Implementation:** Landed in `internal/evidence`, the lifecycle evidence
  activities, `cmd/factory/evidence.go`, `cmd/factory/lifecycle.go` and the
  read-only console evidence view. Evidence is disabled until operator
  configuration enables it.

## Context

The factory already writes durable, per-run evidence under the artifact root:
the task, the run manifest, deterministic gate output, the captured patch and
the hardening records. That evidence answers "what happened in one activation".
It does not answer the change-level question the lifecycle needs: which work
item, spec, baseline and resulting revision, policy, approval, merge, deploy and
rollback belong to one shipped change, and can an auditor prove that record was
not edited afterwards.

The lifecycle crosses several runs: implementation, rework, review, merge and
deploy may each be a separate activation. Signing each run manifest would leave
the approval-to-merge-to-deploy chain unbound. The change is the unit that has
one authority path and one terminal outcome, so the change is the unit that
gets one signed bundle.

The bundle is portable by design: an auditor holds the bundle, the factory's
public key and this repository's verifier, and needs no access to the factory,
Temporal, CubeSandbox, the forge or the deployment platform.

## Decision

### 1. One signed bundle per change

`internal/evidence` defines the v1 bundle. A bundle records:

| Section | Contents |
| --- | --- |
| `change` | change id, scope, repository, requested revision, work type, risk tier, terminal state |
| `work_item` | source kind and id, requester, sponsor, URL, input digest |
| `task_hash`, `spec_hash` | task digest and, when policy requires a spec, the approved spec digest |
| `artifact_digest`, `baseline_commit`, `result_commit` | the reviewed artifact and its exact revisions |
| `policy` | policy name, digest, enforced tier, required approvals, spec requirement |
| `verification` | deterministic gate commands, exit codes, verdicts, output digests and authenticated CI results |
| `agent_review` | advisory AI/reviewer findings |
| `approvals` | durable human approval records |
| `merge`, `deploy`, `rollback` | authoritative receipts and observations |
| `stage_timestamps` | per-stage time from `INTAKE` through the terminal state |
| `non_claims` | what the bundle does not prove |
| `attachments` | post-redaction digests of the durable evidence files |

Per-run evidence is unchanged. The bundle links to it by digest; it does not
replace `run.json`, the patch or the gate logs. The lifecycle writes the final
signed-bundle digest back to the published change after signing, as R36
requires.

Attachments are limited to files that are immutable at signing time. The change
document and the publication record are deliberately not attachments: the
bundle write updates both (the evidence reference and the digest writeback), so
a digest computed before signing would not describe the stored file. The
bundle digest recorded on the change is the link to the signed document.

### 2. Canonical JSON is the signed representation

The document is canonical JSON: object keys sorted, no insignificant
whitespace, duplicate object keys rejected, trailing data rejected, JSON
numbers preserved and validated. `internal/evidence.Canonicalize` is the single
encoder, so the signer and verifier cannot disagree about formatting. Map
iteration order never affects the bytes.

The bundle digest is `sha256:` over the canonical bundle object with the
`signature` member removed. The signature block is stored beside the bundle in
the same document. Any change to any bundle field, including an added unknown
field, changes the canonical bytes and therefore the digest; any change to a
signature-block field changes the signed payload. Both fail verification.

### 3. Ed25519 with a factory-held, owner-only key

Signing uses an Ed25519 private key in a PKCS#8 PEM file:

```sh
openssl genpkey -algorithm ed25519 -out /etc/esf/evidence-signing-key.pem
chmod 600 /etc/esf/evidence-signing-key.pem
```

`internal/evidence.LoadSigningKey` requires an absolute path, reads the file
through `internal/secretfile` (regular file, no symlink, owner-only permissions,
bounded size) and refuses anything that is not an Ed25519 PKCS#8 private key.
The private key is never stored in the bundle, printed by the CLI or included
in an error.

The signature block records:

- `algorithm` — `ed25519`, the only v1 algorithm;
- `key_id` — `sha256:<hex>` of the raw 32-byte public key;
- `key_ref` — an operator label for the key; defaults to the key id;
- `signed_at` — UTC signing time;
- `bundle_digest` — the canonical bundle digest;
- `value` — standard base64 Ed25519 signature.

The signed payload is domain separated (`esf.change-evidence/signature/v1`) and
covers the algorithm, schema version, bundle digest, key id, key reference and
signing time in canonical JSON. Substituting the algorithm or key reference
therefore invalidates the signature instead of leaving a valid signature with
misleading metadata.

### 4. Offline verification fails closed

`factory evidence verify <bundle> --public-key <path|->` reads no network
service, no private key and no configuration secret. It:

1. bounds and canonicalizes the document;
2. rejects a missing signature block, unknown signature fields, an unknown
   algorithm, a missing key id/reference/signing time, and a bundle digest that
   differs from the signed digest;
3. loads one or more Ed25519 public keys from PKIX PEM blocks or OpenSSH
   `ssh-ed25519` lines;
4. selects the key whose key id matches the bundle; no key, a wrong key or an
   unknown key id fails closed;
5. verifies the Ed25519 signature over the canonical signed payload;
6. strictly decodes the bundle (unknown fields are refused) and re-runs the
   full contract validation, so a key holder still cannot sign a bundle that
   misstates the lifecycle;
7. optionally recomputes every attachment digest under `--attachments <dir>`.

A modified field, attachment digest or signature exits non-zero. The command
prints only the verdict and bounded identifiers, re-redacted for display, so a
bundle produced by a writer that bypassed this package cannot leak a
credential-shaped value to the terminal. The verdict names the signing key id
and key reference, which is how an auditor records *which* key verified the
bundle.

`--public-key -` reads a key ring from stdin, which keeps verification usable
on a machine that does not store the factory's key file.

### 5. Authoritative records are distinct and checked

Approvals, merge, deploy and rollback live in their own sections and are never
derived from another evidence class:

- A deterministic gate result is not an approval.
- An AI review finding is advisory and never counts toward a human approval.
- A human approval must be a `approve` decision by a provider-verified forge
  human (`identity.Actor.HumanApprovalEligible`), account type `User`, with a
  provider-verified repository permission, bound to the bundle artifact digest,
  the result commit, the bundle policy digest, and current at merge time. An
  early, invalidated, expired, bot, service, CLI or AI record does not count.
- A merge is valid only with a lowercase revision equal to the result commit, a
  merge commit, the bundle artifact and policy digests, and the policy's
  current human approvals; `auto_approved` is refused when the policy requires
  approvals.
- A deploy requires a merge, is for the merged revision, carries the bundle
  artifact and policy digests and a prior revision, and a `deployed` status is
  accepted only with the revision observed, a generation advanced past the
  prior generation, healthy observed health and completed observation
  timestamps. An adapter's 2xx acceptance is not represented as a deploy.
- A rollback requires a deploy, references the failed deploy operation, restores
  the deploy's prior revision, and a restored status requires the restored
  revision and healthy observation; otherwise a failure class is required.
- The terminal state implies its records: `DEPLOYED`, `MERGED_NO_DEPLOY`,
  `ROLLED_BACK` and `ROLLBACK_FAILED` cannot exist without a merge;
  `DEPLOYED`, `ROLLED_BACK` and `ROLLBACK_FAILED` cannot exist without a
  deploy; `ROLLED_BACK` and `ROLLBACK_FAILED` cannot exist without a rollback.
  `MERGED_NO_DEPLOY` must not carry a deploy record.
- A failed authoritative write blocks completion: `SignAndWrite` returns the
  signature only after the atomic file publish succeeds. The lifecycle must
  treat an error there as blocking, exactly as it treats a failed approval,
  merge, deploy or rollback record write.

### 6. Redaction runs on every write

String values are redacted before canonicalization, so the signed bytes are the
redacted bytes and a digest always describes what is stored. The rules mirror
`internal/factory/redact.go` (bearer and authorization headers, provider token
shapes, embedded URL credentials, sensitive assignments) and additionally
accept operator-registered literal secret values through
`SignOptions.Secrets`. The duplication is deliberate: `internal/evidence` is
lower-level than `internal/factory` and cannot import it without a cycle. A
change to one rule table requires the same change in the other.

Redaction must not silently weaken the contract: after redaction the canonical
bundle is decoded and validated again, and a redacted required field fails the
write. Attachments record digests of the post-redaction bytes actually stored;
the bundle explicitly does not prove the pre-redaction content.

### 7. Key backup, rotation, revocation and old-key retention

The private key is an operational secret held by the factory, not by a
sandbox. The operator policy is:

- **Backup:** keep an offline encrypted copy of the Ed25519 private key, or keep
  the key in the operator's secret manager and restore it as an owner-only
  file. The bundle is not a key backup.
- **Rotation:** generate a new Ed25519 key and give it a new `key_ref`
  (for example `factory-evidence-2027-01`). The signer starts recording the new
  key id; bundles signed before rotation keep their old key id.
- **Old-key retention:** retain the old public key. Verification accepts a key
  ring with several public keys and selects the one whose key id the bundle
  records, so an old bundle continues to verify after rotation. Retire an old
  public key only after every bundle it signed is past retention; retiring it
  makes those bundles fail as signed by an unknown key.
- **Revocation:** remove the revoked public key from the operator's verification
  ring and record the revocation in the operator policy. A revoked key must not
  sign: replace the private key file before the next bundle. Revocation is a
  verifier-side decision; the bundle itself is immutable and a valid old
  signature is not erased.
- **Operator policy:** the key paths, key references and retention period live
  in operator-controlled deployment configuration, not in the change payload.

The bundle records which key signed it (`key_id`, `key_ref`) and the verifier
reports which key verified it. That is the auditable rotation trail.

### 8. Schema versioning and migration rule

`esf.change-evidence/v1` is the only schema this binary writes and verifies.
The version lives in the document and is covered by the signed payload.

- A missing `schema_version` fails closed with an actionable error; it is not
  guessed as v1.
- An unknown version fails closed with the supported version named. An older
  binary never reinterprets a newer document under v1 rules.
- Migration rule for a future version: a migration tool must first verify the
  old document under the exact old schema rules and key, then write and sign a
  complete v2 bundle. There is no in-place upgrade, no field dropping and no
  "best effort" decode. Until such a tool ships, a bundle of another version is
  verified only by the binary release that wrote it.

### 9. Lifecycle integration

The lifecycle integration uses:

```go
// Build the bundle from the durable change, run evidence, policy, approval,
// merge, deploy and rollback records.
bundle := evidence.Bundle{ /* ... */ }

// Canonical, redacted, validated bytes; useful for a pre-sign evidence digest.
unsigned, err := evidence.Marshal(bundle)

// Sign with the factory-held, owner-only key and publish atomically (0600).
// The [evidence] configuration block and the redactor projection are supplied
// by the lifecycle integration; this is the call shape it uses.
signature, err := evidence.SignAndWrite(bundlePath, bundle, evidence.SignOptions{
    PrivateKeyPath: operatorConfig.Evidence.PrivateKeyFile,
    KeyRef:         operatorConfig.Evidence.KeyRef,
    SignedAt:       time.Now(),
    Secrets:        configuredSecretValues,
})

// Final signed-bundle digest for the publish writeback (R36).
_ = signature.BundleDigest

// Offline verification (CLI or library).
result, err := evidence.VerifyFile(bundlePath, evidence.VerifyOptions{
    PublicKeyPath: publicKeyPath,
})
```

`[evidence]` is disabled by default and requires `[lifecycle] enabled = true`:

```toml
[evidence]
enabled               = true
signing_key_file      = "/etc/esf/evidence-signing-key.pem"
key_ref               = "factory-evidence-2026-12"
public_key_files      = ["/etc/esf/evidence-public-keys.pem"]
verification_key_file = ""
retention_days        = 365
```

Load-time validation reads no key while the section is disabled. When it is
enabled, the signing key must be an absolute, owner-only, Ed25519 PKCS#8 PEM
file; every configured verification-key file must be readable; and a supplied
ring must contain the configured signing key's public half. The worker and
the activity-set constructor fail closed if the surface is unusable.

The lifecycle signs one bundle at `<storage.data_dir>/changes/evidence/<change-id>.json`:

1. `PreflightChangeEvidence` runs before the implementation activation when the
   change was started with evidence enabled. A missing or invalid key fails the
   workflow while the change is still `READY`, so completion is never claimed
   and then found unverifiable.
2. `FinalizeChangeEvidence` runs once, after the durable terminal transition,
   and projects:
   - the change identity, provider-native repository identity when a
     publication/merge record names one, requested revision, work type, risk
     tier and terminal state;
   - the work item and input digest, the task hash recomputed from the task
     text, the approved spec digest, the captured artifact digest, and the
     baseline and reviewed/result commits;
   - the resolved policy name, digest, enforced tier, approval count and spec
     requirement;
   - the deterministic gate commands, exit codes, verdicts and stdout digests,
     plus the authenticated CI results current on the reviewed head (a result
     naming another repository fails the projection closed);
   - the provider-verified human approval records only (an auto-approval, a
     service or CLI decision, an AI review, or a refused decision stays in the
     append-only audit and never enters the approvals section);
   - the verified merge operation (with the gate's base revision when
     available), and the authoritative deploy and rollback receipts including
     the factory's own observed revision, generation and health;
   - every lifecycle stage timestamp from `INTAKE` through the terminal state;
   - explicit non-claims and the post-redaction digests of the immutable
     durable files the bundle links.
3. The signed digest, bundle path and signing time are stored in
   `Change.lifecycle.evidence`; the key id is recorded in the signature block
   and the append-only change audit.
4. The final digest is written back to the published pull request's evidence
   block through `WritebackBundleDigest` (R36). A configured writeback failure
   fails completion, so the published record cannot disagree with the durable
   bundle.

A rollback can complete outside the workflow: the operator recovery action
records the linked revert or deploy block and advances the change to
`ROLLED_BACK`. That completion activity writes the bundle itself, and the
workflow's finalize step converges on the already-recorded bundle if it runs
afterwards.

The integration surface the operator console and CLI read:

```go
// Lifecycle evidence surface, built by the worker from [evidence].
type LifecycleEvidenceOptions struct {
    SigningKeyFile string
    KeyRef         string
    Directory      string
    RetentionDays  int
    Secrets        []string
}

// Activities on ChangeLifecycleActivities.
PreflightChangeEvidence(ctx, LifecycleEvidenceInput{ChangeID: id}) (LifecycleEvidenceOutput, error)
FinalizeChangeEvidence(ctx, LifecycleEvidenceInput{ChangeID: id}) (LifecycleEvidenceOutput, error)
// LifecycleEvidenceOutput: Configured, Written, AlreadyWritten, BundleDigest,
// BundlePath, KeyID, KeyRef, SignedAt, Writeback.
```

`PreflightChangeEvidence` is idempotent and reads the key only. Any operator
action that moves a change to a terminal state outside the workflow must call
`FinalizeChangeEvidence` after the durable transition; the rollback completion
path already does. The console/CLI reads the bundle path from
`Change.lifecycle.evidence`; library helpers `ChangeEvidencePath`,
`ChangeEvidenceDir`, `ScanExpiredChangeEvidence`,
`ApplyExpiredChangeEvidence` and `ChangeEvidenceUsage` are the only supported
ways to locate, retain or account for the files.

`LifecycleWorkflowInput.EvidenceEnabled` is resolved from operator
configuration at intake and carried in the workflow input; a change started
while evidence was disabled keeps the earlier completion behavior. Because the
field is part of the fixed, replayable workflow input, an execution started
before evidence was enabled replays without the preflight and finalize
commands, and a change started with evidence enabled records them in its own
history. Operators should still drain in-flight lifecycles before a
mixed-version worker rollout, as for the other lifecycle version insertions.

The console reads the bundle path recorded on the change only through a
dedicated allowlist (`changes/evidence/<change-id>.json`) and verifies it with
the operator's configured public-key ring. An unverified bundle is reported as
unverified with its error, never as valid. The `patch-capture.json` artifact is
on the run artifact allowlist. Storage accounting reports signed bundles and
capture artifacts separately.

Retention is operator-controlled:

- `factory retention preview --kind change-evidence` lists the bundles whose
  recorded signing time is older than the retention age, with change id, path,
  size and plan digest. Preview deletes nothing.
- `factory retention apply --kind change-evidence --plan-digest <digest>`
  deletes exactly the previewed bundle files after rechecking each candidate.
  It never deletes the change record or the run evidence, and it refuses a
  changed candidate or a missing/stale digest.
- Export is a deliberate operator action: copy the signed bundle and the files
  its `attachments` list names to the customer-owned store. The factory never
  exports on its own and never deletes evidence without an explicit apply.

### 10. Known integration boundaries and non-claims

- The v1 bundle requires the deployment receipt's revision to equal the
  provider's verified merge commit. The deploy phase now deploys the verified
  merge commit rather than the reviewed head, so a provider that creates a new
  merge commit (for example a squash or rebase merge) is covered. The
  projection still fails closed if a recorded receipt contradicts the merge
  record.
- A lifecycle with no deploy target configured stops at `MERGED`, which is not
  a terminal completion state, so no bundle is written. A configured target
  with no deploy step completes `MERGED_NO_DEPLOY` and is bundled; a terminal
  success bundle therefore requires a configured deploy target.
- A change rejected or abandoned before its implementation activation has no
  run manifest and therefore no baseline/result commit; the bundle projection
  fails closed rather than inventing revisions. Intake-level terminal changes
  are outside the bundle evidence path.
- The configured verification key is wired into the read-only console, the
  `factory lifecycle verify-evidence <change>` command and the evidence
  retention/export path. `factory evidence verify <bundle>` still requires an
  explicit `--public-key`; it deliberately does not fall back to configuration,
  so an auditor can verify on a host that has neither the factory nor its
  config.
- Local conformance is not production qualification. The bundle records what
  this factory observed; it is not an independent security attestation or a
  live health check. A bundle written from fake-adapter acceptance is local
  evidence, not live provider acceptance.

## Consequences

- A change has one verifiable record that does not depend on factory
  availability, Temporal history, sandbox state or provider UI.
- Editing any field, attachment digest or signature block is detectable offline.
- The verifier rejects a well-signed but internally inconsistent bundle, so key
  possession alone cannot manufacture a completion.
- Key rotation is routine: the bundle names its key and the verifier selects
  from a retained key ring.
- Costs: every bundle must carry complete authoritative records before signing;
  the lifecycle cannot stream a partial bundle. Key-file handling and public-key
  distribution become operator responsibilities. Bundle construction is another
  write that can fail, and it must block completion.

## Rejected alternatives

- **Sign each run manifest.** Rejected: the approval, merge, deploy and rollback
  chain spans activations, so no run manifest can bind the whole change.
- **Sign the document bytes as written.** Rejected: any reformatting would break
  verification. Canonicalization is the signed representation.
- **Embed the public key in the bundle.** Rejected: it proves nothing about who
  held the private key. The verifier takes the public key out of band.
- **Derive approvals or deploy success from other evidence.** Rejected: R38
  requires authoritative, distinct records; a green gate is not an approval and
  an adapter acceptance is not an observed deployment.
- **Best-effort schema upgrade.** Rejected: silently reading an unknown schema
  as v1 is exactly the failure class this artifact exists to prevent.
