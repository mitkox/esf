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

The shared template and outbound allowlist apply to all three Cubes.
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

V2 qualification is a library preview in this release. The exported
qualification seam below is exercised by the committed library tests; no
shipped worker, workflow or CLI command calls it, and the chart deploys no V2
verification worker. V2 discovery, planning, qualification, trial, package
review and feedback are library-only, and the internal exported APIs are
library seams without production callers.

V2 keeps the V1 split between build, install and observe, then adds an
independent capture step for visible criteria. The profile pins five
executables: `builder`, `installer`, `verifier`, `observer` and `sanitizer`.
Every digest must equal the authorized V2 scope. A changed mandatory program
invalidates the generation before any Cube is created.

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
settles it once teardown is confirmed. Every guest is created through
`V2CreationAdapter` with `v2CreateGuardFor`, which claims and begins first use
before the provider call; an unconfirmed teardown invalidates the
qualification. The seam writes only those per-phase budget reservations and
settlements through `V2Desk`; it commits no candidate journal transition and
starts no repair. The caller still commits the sealed candidate result.

### What remains a site gate

The unit fixtures simulate the builder, installer, verifier, observer and
sanitizer with fake adapters. They prove the ordering, binding, projection
exclusion, media sanitization, negative evidence and risk-hold rules, not the
real programs. A known-bad and a known-good installation must still qualify
the actual observer, media sanitizer, fixture service, proxy mapping,
installation records and Cube isolation at the site before the profile is used
for a product decision.
