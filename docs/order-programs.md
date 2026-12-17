# Work order package qualification

Operators supply three executables for the product. ESF runs the builder once,
destroys that Cube, installs the resulting package in a fresh target and runs
a separate verifier while the target remains live. A failed transfer, failed
program, failed [isolation check](order-isolation.md) or unconfirmed cleanup
invalidates the attempt.

## Prepare the environment

Pin each program under `/opt/` with its SHA-256 digest in the operator policy.
Keep the programs, dependencies and service routing configuration immutable.
ESF checks the executable digest before invocation. Each program runs in
`/workspace`, reads one JSON object from standard input and exits zero only
after finishing its part. Send diagnostics to standard error. Builder and
verifier standard output must each contain one JSON object with the exact
field names below. Repeated and unknown fields are invalid.

The shared template applies to all three Cubes. V2 profiles may split the
outbound allowlist by guest class (trial, qualification, planning and
execution-attempt); qualification builder/target guests exclude fixture
destinations while verifier and capture guests include them. Legacy profiles
without the split keep relay-only trial egress, the shared `trial.allow_out`
for qualification and planning guests, and the policy runtime allowlist for
execution attempts.
Keep private fixtures, expected outputs and observer credentials out of the
template. Provide an authenticated fixture service that admits only the
verifier for this attempt. Route observation traffic through an approved
proxy that maps the target Cube ID to the installed service. Enforce access
by workload identity outside the guest. The target must have no access to the
verifier, its records or the fixture service. The network probes alone do
not establish those permissions.

Use lowercase `sha256:` followed by 64 hexadecimal digits for file digests.
Examples abbreviate digests and Git object IDs. All artifact filenames below
are relative to `/workspace`. Each artifact must be a nonempty regular file
of at most 128 MiB. The packet allows 256 MiB of attachments in total,
including patches, fixtures and raw proof.

## Builder

ESF checks out each approved commit, replays the individual changes against
their recorded inputs and assembles each repository in dependency order.
The builder receives a map keyed by repository ID.

```json
{"Repositories":{"api":{"Dir":"/workspace/repo-api","Base":"<commit>","Tree":"<combined tree>"}}}
```

Build from those materialized trees. Git HEAD still names the base commit.
Package multiple components together for one installation. Treat repository
build steps as untrusted and keep them separate from the builder's collection
of metadata. Supply all six outputs.

| File | Required contents |
| --- | --- |
| `package.bin` | Exact installable bytes |
| `sbom.json` | Software bill of materials for that package |
| `provenance.json` | Package digest, source trees, builder identity and build inputs |
| `reproduction.json` | Pinned dependencies, toolchain and rebuild instructions |
| `runbook.md` | Installation, health checks and operator procedures |
| `rollback.md` | Recovery point, rollback or forward recovery procedure and validation |

Return `{"PackageDigest":"sha256:<package>"}`. ESF hashes the files and
compares the package with this digest. It adds `source-<repository>.patch`
for each combined change. Product checks must verify the meaning and
completeness of the supporting documents.

## Installer

ESF transfers only `package.bin` and the input
`{"PackageDigest":"sha256:<package>"}`. Verify and install those bytes without
rebuilding or downloading a replacement. Start the service on its preconfigured
interface, wait for readiness and exit while the service remains available.
ESF ignores installer standard output, including any success claim or service URL.

## Verifier

ESF copies the package, supporting documents and patches into a separate Cube.
The manifest maps every transferred filename to its digest. The following
example shortens the manifest to one entry.

```json
{
  "TargetCubeID": "<target>",
  "Challenge": "<fresh value>",
  "Manifest": {"package.bin": "sha256:<package>"},
  "Checks": [
    {"ID": "unique", "Check": "replay", "FixtureDigest": "sha256:<fixture>"}
  ]
}
```

Verify the transferred bytes. Treat them as data and never execute candidate
code in this Cube. Resolve each check using the operator's approved profile.
Fetch the pinned fixture and independently establish which package is running
on the target through the approved proxy and installation records. Reject any
mismatch. Exercise the service and measure the actual outcome. For replay,
for example, compare the keys, multiplicities and payloads after restart.
A total count can hide a missing key and a duplicate.

Write `fixture-<ID>.bin` with the exact fixture and `proof-<ID>.bin` with the
raw observations for each measured check. Include the challenge, target and
package identity in the underlying records. An external check such as private
CI requires authenticated evidence for this exact subject. Omit a measurement
when the provider cannot establish the subject or the result is inconclusive.

```json
{
  "TargetCubeID": "<target>",
  "Challenge": "<fresh value>",
  "Observations": [
    {
      "ID": "unique",
      "Check": "replay",
      "Actual": "A,B",
      "Unit": "keys",
      "PackageDigest": "sha256:<package>",
      "FixtureDigest": "sha256:<fixture>",
      "ProofDigest": "sha256:<raw proof>"
    }
  ]
}
```

ESF verifies the challenge and target, matches each observation to a requested
check, rehashes the fixture and proof, and checks the package digest. It
compares `Actual` and `Unit` as exact strings against the catalog. Define
canonical units and representations in the profile. For a threshold, specify
the comparison in the pinned check and include the raw values and calculation
in its proof. A mismatch yields `FAIL` and an omitted observation yields
`MISSING`. Either blocks readiness. A malformed or substituted report
invalidates the attempt. Human assessments remain `PENDING_HUMAN`.

The verifier is trusted to collect observations independently and interpret
the product protocol. ESF binds the returned bytes to the candidate. Qualify
the programs and the proxy with a known failing package and a fixed one before
using the profile for a product decision.

## V2 qualification (work order evidence v2)

V2 qualification uses the production coordinator/verification worker split,
with the library `QualifyOrderV2` seam kept below for tests and legacy callers.
The coordinator derives the complete `OrderV2QualifyInput` (sealed scope,
trial instructions, attempts/projections, reuse, corrections, supporting
documents and profile pins) and runs prepare/record activities; the
journal-free verification worker registers `V2VerificationQualify` and
`V2VerificationTrial` on its isolated queue and runs the disposable
build/install/observe/capture phases and the pinned guest-side trial runtime
without a journal desk, policy file, signing key or model secret. Reviewer
trials use the same split: the coordinator prepares the bounded trial job and
the verification worker creates, serves and tears down the disposable trial
guest through the gateway viewer and allowlisted relay. Package review and
feedback are coordinator lifecycle callers exposed through the operator
gateway.

V2 keeps the V1 split between build, install and observe, then adds an
independent capture step for visible criteria. The operator profile (no
operator/provider/coordinator/journal or gateway credentials; the optional
bounded `trial.identity` lab test credential is the only exception) pins
the lifecycle/trial programs as well as the five qualification executables:
`planning`, `feedback`, `builder`, `installer`, `verifier`, `observer`,
`sanitizer`, and the guest-side `trial_client` and `trial_browser`, plus the
approved `trial.md` bindings and trial template contract. Every digest must
equal the authorized V2 scope and profile. The runtime pin fields are not an
independent source: a profile pin is never satisfied by a runtime pin, and a
changed mandatory program invalidates the generation before any Cube is
created. Real pinned programs and template contract remain mandatory lab
gates (see [order-qualification.md](order-qualification.md)).

The factory runs four disposable guests in the order fixed by the signed
scope:

1. `builder` receives only the approved projection of the replayed sources,
   builds once, and is destroyed before the target exists.
2. `target` installs exactly the package bytes in a fresh guest and keeps
   serving.
3. `verifier` observes the running target from its own guest. Candidate code
   is data here and is never executed.
4. `capture` observes visible criteria from a separately administered browser
   when the scope contains a visible check. It also sanitizes the capture.

Each phase records one receipt bound to a fresh challenge, its program digest
and its input digest. Every guest is distinct, cleanup is confirmed before
sealing and a missing, failed, inconclusive or unconfirmed phase invalidates
the attempt. The target receipt's input digest and the verifier and capture
receipts' input digest must equal the exact package digest.

### Builder projection

ESF replays each approved task delta in trusted staging and gives the builder
only the materialized approved projection. The projection contains regular
files under the approved paths, with a digest per file. There is no `.git`
directory, no history, no submodule content and no remote to refetch. An
excluded file is not materialized, and a projection that retains a removed
path or omits a captured path invalidates the attempt.

The builder reads one JSON object from standard input and enters it at
`/workspace/repo-<repository>`:

```json
{"Repositories":{"api":{"Dir":"/workspace/repo-api","Base":"<commit>","Tree":"<combined tree>"}}}
```

`Base` is the approved pinned base and `Tree` is the combined tree recorded by
assembly. The builder supplies all six artifacts from the V1 contract:
`package.bin`, `sbom.json`, `provenance.json`, `reproduction.json`,
`runbook.md` and `rollback.md`. The authorized scope must require all six.
The builder returns `{"PackageDigest":"sha256:<package>"}` and ESF rehashes
`package.bin` against it.

### Installer and verifier

The installer receives only `package.bin` and
`{"PackageDigest":"sha256:<package>"}`. It verifies and installs those bytes
without rebuilding or downloading a replacement, starts the service, and
exits while the service remains available. A failed installer invalidates the
attempt; no candidate is sealed from it.

The verifier receives the package, the five supporting documents and the
combined and per-task patches. It does not receive `trial.md`, the source
projection or reviewer inputs. It reads one JSON object from standard input:

```json
{
  "TargetCubeID": "<installed target>",
  "Challenge": "<fresh value>",
  "Manifest": {"package.bin": "sha256:<package>"},
  "Checks": [
    {"ID": "replay", "Check": "replay", "FixtureDigest": "sha256:<fixture>"}
  ]
}
```

It independently establishes which package is running on the target through
the approved proxy and installation records, then writes
`fixture-<ID>.bin` and `proof-<ID>.bin` for each measurement. The programmatic
observation echoes `ID`, `Check`, `Actual`, `Unit`, `PackageDigest`,
`FixtureDigest` and `ProofDigest`. A provider that cannot establish the
subject omits the observation; omission is recorded as `MISSING` and blocks
readiness. An explicitly undecidable measurement carries
`"Status":"INCONCLUSIVE"`; a status of `PASS` or `FAIL` is never accepted from
the program because ESF derives it from `Actual` and `Unit` against the
approved check. An observation from an older package, another target, a
swapped proof or a different fixture invalidates the attempt.

### Visible capture and media sanitization

When the scope contains a visible check, the observer runs in its own
isolated browser guest and reaches the target only through the approved proxy
that maps the target Cube ID to the installed service. It receives the target
ID, the challenge, the package manifest and the visible checks. For each
criterion it writes the exact `fixture-<ID>.bin` and one private raw capture
file whose digest it reports as `RawDigest`.

The sanitizer then runs in the same capture guest with
`{"Criterion","RawFile","RawDigest","Derivative"}`. It writes the requested
`media-<criterion>.<ext>` derivative and reports its digest and a nonempty
redaction count. The derivative must differ from the raw proof, must be one of
`png`, `jpg`, `jpeg`, `webp` or `mp4`, and is the only capture evidence copied
into the export. The raw digest appears only in the private proof manifest.
Missing sanitization, zero redactions, a derivative that is the raw proof, a
swapped derivative or an exported raw file invalidates the attempt.

### Sealing and readiness

The factory seals an `evidence.OrderV2Candidate` and returns an
`evidence.OrderV2Bundle` that `evidence.VerifyOrderV2` accepts. Negative but
trustworthy evidence still seals: a failed check is `FAIL`, an omitted check
is `MISSING` and an undecidable one is `INCONCLUSIVE`. These candidates
verify offline but are never machine-ready, and a worker report cannot fill a
gap. Operational failures such as a failed program, an unbound observation or
an unconfirmed teardown invalidate the attempt instead.

At seal the factory evaluates the cumulative captured paths, including both
sides of a rename, with the shared `V2EvaluateCapturedRisk` helper. The
product outcome is reported separately, so a failed check cannot hide path
risk. When the resulting tier or required votes exceed the frozen grant, or
the policy or grant cannot be determined, the candidate is held for
authorization and no repair is dispatched. Only a complete product failure
inside the approved risk and repair limits is marked repair-eligible;
missing, stale or inconclusive evidence goes to the operator.

The seam is:

```go
func (d *V2Desk) QualifyOrderV2(ctx context.Context, provider sandbox.Provider, in OrderV2QualifyInput) (OrderV2Qualification, error)
```

`OrderV2QualifyInput` carries the signed scope (or its seal), the authorized
task captures, the trusted assembled projection, the trial instructions, the
program pins and the current grant. It returns the sealed candidate, the
bundle, the factory `OrderV2CandidateRef` and a coordinator-facing decision.
The seam runs only in protected V2 mode on a writer desk holding the
coordinator journal signing key. The provider must be the admitted V2 guest
provider and implement `V2GuardedProvider` (for example through the
factory-owned `NewV2GuardedProvider` wrapper); an unguarded provider is refused
before any guest is created.

The seam validates the approved `BudgetPolicy`, then for each qualification
phase reserves a bounded verification-phase journal entry through `V2Desk` and
settles only its signed final measurement after the guest is confirmed gone.
Every guest is created through `V2CreationAdapter` with `v2CreateGuardFor`,
which claims and begins first use before the provider call; an unconfirmed
teardown or a missing signature invalidates the qualification. The library
seam writes only those per-phase budget reservations and settlements through
`V2Desk`; it commits no candidate journal transition and starts no repair. The
caller still commits the sealed candidate result.

### Split verification worker

The production coordinator workflow uses three journal activities and one
isolated verification queue:

1. `V2FlowQualifPrepare` (coordinator) derives the complete
   `OrderV2QualifyInput` from the signed journal, content-addressed blobs and
   the validated profile: authorized scope seal, generation, trial
   instructions bytes, every captured attempt and its materialized repository
   projection, reused attempt links, history, retained corrections, supporting
   documents and risk authorization. It reserves the verification ceiling and
   each phase's first-use budget through `V2Desk`, then materializes
   digest-bound immutable input blobs and a sealed job manifest into the
   configured `orders.v2_verification_input_dir` and records the deterministic
   job in the journal. Missing or tampered evidence fails before any job is
   recorded.
2. `V2VerificationQualify` (verification worker, dispatched with the
   verification queue as its Temporal `TaskQueue`) runs the same phase core in
   fresh guarded Cube guests. Its payload contains only opaque order/job IDs,
   manifest digest, per-blob digests, limits and public program pins; no source
   bytes, private prompts, credentials or journal state cross the queue.
3. `V2FlowQualifRecord` (coordinator) re-derives the manifest, verifies the
   sealed job manifest, worker output, pins, challenge, phase receipts,
   artifacts, confirmed cleanups and every signed observer measurement. It
   imports the artifacts into immutable V2 blobs, seals the candidate with the
   coordinator key, settles only verified signed measurements, publishes the
   candidate, records candidate evidence and commits the transition to
   `Verified`. A failed verifier, missing/tampered observation, wrong pin or
   generation, unmeasured or teardown-only report, tampered signature or
   unconfirmed cleanup returns without publishing a candidate or booking
   spend; reservations and claims stay held for reconciliation.

The verification worker uses its own owner-only role config at
`orders.v2_verification_config_file` (schema
`esf/order/verification/config/v2`, version 1) together with the shared
read-only `orders.v2_profile_file` (or the role config's `profile_file`, which
must agree when both are set). The role config carries the project, the
dedicated verification queue, the approved template/timeout/outbound
allowlist (the profile's `trial.allow_out_qualification` when the split egress
fields are configured, otherwise the legacy `trial.allow_out`), the observer
and admission sockets, the input and output mount
paths and its own Cube endpoint credential. It carries no policy file, journal
signing key, permission token, proof key, journal root, model/harness
registry, gateway/forge socket, lifecycle/evidence authority or deploy/intake
authority; `ValidateV2Worker("verification")` and
`Config.LoadV2VerificationRole` reject those before a poller starts, and the
role config/profile/pins are reloaded and compared on every run. The worker
opens no journal desk, reads only its read-only input mount, writes only its
separate digest-addressed output staging directory, claims creation and
metering rights through the narrow admission socket, and meters each phase
through the observer socket. A recorded result marker makes a restart return
the same result without creating a second guest or charging twice; a held
order, refused first-use claim or lost admission reply fails before guest
creation.

When the profile pins `environment.manifest` or `environment.manifests`, the
coordinator materializes the digest-bound slice environment manifest(s) as
content-addressed verification input blobs and records them in the sealed job
manifest. The target, verifier and capture guests each receive the exact
bytes at `/workspace/environment.json` (or
`/workspace/environments/<slice>.json`) before their pinned program runs; a
missing, tampered, wrong-digest or oversized manifest fails before the guest
is created or before the program runs. The builder guest does not receive the
environment manifest. Attempt execution guests receive a separate derived
view at `/run/esf/attempt/environment.json` with the per-attempt database/
schema/username, attempt-scoped database credential and lab CA (plus a
per-slice `databases` map when several manifests are pinned); unrelated
manifest fields such as Keycloak/fixture secrets or tokens are never copied
into it. Attempt identifiers and credential templates are strictly validated
and attempt-bound (`{{attempt}}`); a static non-empty database password fails
closed and generic top-level `credentials` objects are ignored. ESF derives
the identifier/password template only; DB role provisioning and actual
credential lifetime enforcement remain lab-side, and `credential_expires_at`
is metadata until provisioned. That view is written after guest creation and
before the pinned harness runs and never enters the model worker packet.

### Asynchronous reviewer trial worker

After a candidate is published, the coordinator's workflow dispatches a
bounded trial job (schema `esf/order/verification/trial/v2`) to the same
journal-free verification queue. The gateway's `factory order gateway trial
begin` records a durable `artifact_ready` lease and budget reservation before
signing the reviewer-bound grant and viewer assertion; it sends the relay a
signed open control frame. The Temporal payload contains only the opaque job
and digest references plus public pins, the observer public key/metering
policy and the one-time guest ticket; no reviewer grant, journal state or
gateway credential crosses the queue.

`V2VerificationTrial` reloads the credential-free verification role config,
the shared profile and the digest-bound input job, verifies the profile pins
and guest template contract, then runs `V2TrialWorker`:

1. Claim the trial creation right through the narrow admission socket and
   create one guarded disposable guest from the profile template with only the
   profile trial allowlist (candidate, Keycloak and slice database endpoints
   plus the relay) allowed, public internet denied and no environment
   variables. The guest-side
   `trial_client` and `trial_browser` pins, their digest checks and the
   template contract are verified inside the template before any candidate
   bytes are installed.
2. Install the exact candidate package and trial instructions by digest, then
   install the pinned digest-bound slice environment manifest(s) at their fixed
   guest paths and, when the profile pins `trial.identity`, the short-lived
   trial-scoped test identity at `/run/esf/trial/identity.json`. The identity
   bytes travel only through the verification input mount as a
   content-addressed blob pinned by `identity_digest`; the job carries only
   that digest and expiry. Then write the bounded owner-only launch manifest.
   The manifest binds session and guest IDs, relay address/TLS expectation,
   one-time ticket, fixture, origin, candidate/scope/instructions/evidence
   digests, allowed inputs and limits, plus `identity_path`/`identity_digest`/
   `identity_expires_at` and `environment_path`/`environment_digest`/
   `environment_files` when present; it contains no identity password,
   gateway, journal, reviewer grant or model secret. Missing, tampered,
   expired or unpinned identity or environment bytes fail before the browser
   harness runs.
3. Claim and begin the metering right, run the pinned guest-side client/browser
   through the worker's production runner under the grant expiry and absolute
   deadline while recording Temporal heartbeats, and verify the signed
   observer reservation/completion. The relay enforces the idle timer and grant
   expiry on every channel; revocation and reviewer end close the relay channel
   and stop the guest client.
4. Tear down the owned guest as a separate effect. Confirmed teardown plus
   verified signed usage in the digest-bound output marker is imported by the
   coordinator through `V2FlowTrial`/`RecordOrderV2TrialWorkerResult`, which
   revalidates the current candidate, sealed scope and reviewer role before
   sealing a trial receipt and settling only the signed measurement. Missing,
   tampered or stale usage, unconfirmed cleanup or a replaced candidate leaves
   the reservation held, records the visible failure and blocks acceptance;
   `ReconcileOrderV2Trial` recovers owned trial guests by marker. A replay of a
   completed activity returns the recorded output marker without creating a
   second guest or charging twice.

The guest viewer is hosted by the local gateway (`/gateway/trial/viewer`,
`/gateway/trial/stream`, `/gateway/trial/input`, `/gateway/trial/end`) with
embedded assets and no external URLs; the relay and viewer contract are
documented in [order-access.md](order-access.md) and the boundary in
[order-isolation.md](order-isolation.md). The synchronous `LaunchOrderV2Trial`
path remains a library/test seam and is not the production workflow caller.

### What remains a site gate

The unit fixtures simulate the builder, installer, verifier, observer and
sanitizer with fake adapters. They prove the ordering, binding, projection
exclusion, media sanitization, negative evidence and risk-hold rules, not the
real programs. A known-bad and a known-good installation must still qualify
the actual observer, media sanitizer, fixture service, proxy mapping,
installation records and Cube isolation at the site before the profile is used
for a product decision.

## V2 operator profile and trial instructions

The V2 lifecycle runs from the owner-only operator profile at
`orders.v2_profile_file` (no operator, provider, coordinator, journal or
gateway credentials; the optional bounded `trial.identity` lab test identity
is the only credential-like value allowed). The profile is versioned
(`schema = "esf/order/profile/v2"`, `version = 1`), read with a bounded size
and strict unknown-field refusal, and its exact file digest is bound into the
planning scope context. It supplies the pinned repositories and safe read/write
roots, approved interfaces and check families, people and role seats,
capability owner, order limits, budget, risk ladder/maximum, and the pinned
`/opt/` programs for planning/feedback, builder, installer, verifier, observer,
sanitizer and the guest-side `trial_client`/`trial_browser`. A legacy
`OrderPolicy.Runtime` builder, installer or verifier pin is accepted only as an
exact path-and-digest mirror of the profile pin; the profile is the sole source
of V2 program pins.

The coordinator builds and seals the `spec.V2Envelope` from the profile and
policy, validates it before discovery, and revalidates it against the sealed
discovery evidence before compiling a proposal. The profile also defines the
trial guest template contract (template, timeout, outbound allowlist,
immutable `/opt/` program pins including the trial client and browser, origin,
idle/session limits, allowed input and fixture digests, reviewer assignments
and verification settings), the optional split guest-class allowlists
(`trial.allow_out_qualification`, `trial.allow_out_planning`,
`trial.allow_out_execution` and `trial.fixture_allow_out`, all-or-nothing and
validated at Cube host granularity), the optional short-lived trial identity
(`trial.identity`), the optional pinned slice environment manifest(s)
(`environment.manifest`/`environment.manifests` and `environment.attempt`),
and the operator-approved `trial.md` path and digest. Legacy profiles without
the split, identity or environment fields keep the previous behavior. The
exact `trial.md` bytes (bounded to 1 MiB) are read and hashed when
the coordinator builds the sealed `evidence.OrderV2Scope`. A missing, changed
or oversized document blocks scope building and approval; changing it requires
a new profile/scope revision and fresh authorization. The sealed scope carries
the authorized trial-instructions digest, and manifests, candidates and trial
receipts must bind the same digest.

Planning reservations are spent only in the pre-grant planning window under
the approved cutover, planning ceiling and plan count. The pinned lifecycle
program runs in a fresh guarded planning guest; its bounded JSON output is
untrusted and must pass the existing discovery/compiler validation. Signed
observer measurements settle the planning spend with the recorded result, and
an unmeasured, failed or uncleaned-planning run fails closed and keeps its
visible hold. Before a planning program starts, the coordinator writes the
coordinator-signed grant for the current order, stage (`discover`, `draft` or
`propose`) and active request digest to `/run/esf/planning/grant.json` (schema
`esf/order/planning/grant/v2`, Ed25519 domain `esf.order.planning.grant.v2`,
lifetime at most 15 minutes) and names its path and digest in the program
request (`grant_path`, `grant_digest`). The host model gateway verifies the
grant with the coordinator public key and issues a planning capability bound
to that order, stage and request digest; a missing, tampered, expired or
cross-stage grant is refused. No provider credential or capability secret
enters the planning guest. `feedback` remains a reserved stage value in the
grant schema; no feedback grant producer or feedback guest/path exists yet, so
feedback issuance runs only once that guest/path is added.
