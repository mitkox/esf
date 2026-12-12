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
