# ESF V2 dedicated-lab qualification programs

These are the real, pinned guest-side programs for the local single-node ESF V2
lab qualification. They implement the existing production `internal/factory`
and `internal/spec` wire contracts; they do not modify production code or call
production packages for their guest-facing behavior where the contract type is
not exported (those unexported wire structs are mirrored field-for-field with
their exact Go JSON names).

Everything under this directory is the complete scope of this change:

- `build.sh` builds static `linux/amd64` binaries (`CGO_ENABLED=0`) into `bin/`.
- `internal/lab/` is shared lab-only code (fixture bytes, bounded JSON helpers,
  deterministic package archive, CubeProxy client, HTML visible-text helper).
- `trial.md` is a sample approved trial-instructions document with its digest.
- `*_test.go` files are pure/contract tests for Cube execution.

## Build and validation evidence

Run from the worktree root (the script resolves the root and sets
`MISE_TRUSTED_CONFIG_PATHS`):

```sh
./deploy/lab/qualification/programs/build.sh
export MISE_TRUSTED_CONFIG_PATHS="$PWD/.mise.toml"
go vet ./deploy/lab/qualification/programs/...
```

All eleven binaries are static x86-64 ELF executables. `go vet` passed. Tests
were compiled on the host with `go test -c` and executed only inside a Cube via
`/tmp/esf-v2-test/run-cube-test.sh`:

| Test package | Result |
| --- | --- |
| `.../programs/internal/lab` (`TestFixtureDigest`, `TestPackageRoundTripDeterministic`, `TestVisibleText`) | 3 passed |
| `.../programs/planning` (`TestProposeCompilesAgainstProductionCompiler`, `TestDiscoveryAndDraftShapes`) | 2 passed |
| `.../programs/agent` (`TestUnifiedDiffShape`) | 1 passed |
| `.../programs/sanitizer` (`TestDerivativeIsDeterministicPNG`) | 1 passed |

`TestProposeCompilesAgainstProductionCompiler` runs the real
`spec.CompileV2` and `spec.FreezeV2` with the planning program's strict JSON
proposal output.

### Built binaries and SHA-256 digests

Built at `deploy/lab/qualification/programs/bin/<name>` (install into the Cube
template at `/opt/esf/qualification/<name>` — for example with `scp`/template
image build, preserving mode `0755`):

| Binary | SHA-256 |
| --- | --- |
| `planning` | `sha256:30fba52dc708f71e972823d94da58ebe30790f2bfe1dfbae258566c8ef257909` |
| `feedback` | `sha256:751b621ad04d96609157f1902c2b804aa6a315f527765feb67c670f261c460cf` |
| `builder` | `sha256:519454f991c9d6b82d760fdaf229fc0ce733668a8d1f7fd9bad8d2b75f3c31d7` |
| `installer` | `sha256:b4b56470ceaec842c8f95dcac33398f52a4cb623342b96c1e777b501828fdb81` |
| `verifier` | `sha256:972743da7fdf74315b970f798221721522ec6902baa04bea65621be6a5b628a9` |
| `observer` | `sha256:3ce80b1872fd88466a124c1c38d6905d6b4259873b677d6b44c81f341b319e59` |
| `sanitizer` | `sha256:4023415110d0e3d8ce2073a2574fd233455235100ac70ab692a6084fa74c2f17` |
| `trial_client` | `sha256:b22c449e0669be9df3cda3c43c7b22e1d00863ed5f13c12339cb0829e49bf492` |
| `trial_browser` | `sha256:9be81f09b044e572138ea08f8e6403f06d48d6dacb991f698baa67b52b356152` |
| `agent` | `sha256:3c1bd0f204ea224f2ddf7084a94626cc5d6ec9432ae47cf8535271740e13a81f` |
| `candidate_server` | `sha256:ddf3abc5b95b40de84edc863f6d717fc76610207b7702109d99fc1bc3b7a6701` |

## Shared lab constants

- Lab project `power`, repository `api`, base contains `docs/guide.md` and
  `src/site.txt` (`south\n`), profile read roots `["src","docs"]`, write roots
  `["src"]`.
- The approved agent edits `src/site.txt` to `north\n`; `docs/guide.md` stays
  untouched.
- Fixture bytes (both check families share the same digest):
  exact bytes `ESF V2 lab replay fixture v1\n`, SHA-256
  `sha256:1f8899a38096c6cd5e49ee3b1a27f77835361d00bc261afc32d5fd1924037e68`.
- `replay`: expected `north`, unit `site`, mandatory machine check.
- `visible-page`: expected `north shown`, unit `page`, non-mandatory visible
  machine check.
- CubeProxy endpoint: `192.168.0.16:80` HTTP with `Host:
  8080-<TargetCubeID>.cube.app` (never guest DNS). These are constants in
  `internal/lab/lab.go`; if the lab proxy address changes, update them and
  rebuild.
- Candidate server listens on `0.0.0.0:8080`.
- Trial CA bundle path in the trial guest template: `/etc/esf/lab-ca.pem`.
- Trial manifest path: `/run/esf/trial/manifest.json`; package
  `/workspace/package.bin`; instructions `/workspace/trial.md`.

## Program contracts

All programs read stdin (the worker writes the JSON input to
`/workspace/.esf-input.json` and redirects stdin from it), run with cwd
`/workspace` unless noted, write diagnostics to stderr only, and write one
strict JSON object to stdout where required. Every output mirror has the
exact production field names and types; production `orderProgramOutput`
canonicalizes and compares the decoded struct, so all fields are emitted
explicitly (including empty `Status`/empty observation arrays).

### 1. `planning`

Stdin: `factory.V2PlanningProgramRequest`
(`schema:"esf/order/planning/program/v2"`, `mode`, `order`, optional `input`,
`discovery`, `context`, `source_root`, `sources`).

- `mode:"discover"`: reads `/workspace/sources/<repo>/<path>` (or
  `request.Sources`; falls back to walking `source_root` if `sources` is
  omitted). Emits `factory.V2DiscoveryProposal` JSON (`findings`, `citations`,
  optional `assumptions`/`unresolved`): one citation per repository for its
  first readable sorted source path (`start_line:1,end_line:1`), and one
  finding per repository citing that citation. Robust to path ordering and
  missing/empty optional files.
- `mode:"draft"`: reads `request.Discovery` (sealed `V2DiscoveryResult`) and
  emits `factory.V2DiscoveryDraft` with `schema:
  "esf/order/discovery/draft/v2"`, `order`, `discovery_digest`, `input_digest`
  and one task per repository (`task-<repo>`, first matching citation index).
- `mode:"propose"`: reads `request.Context` (`V2PlannerContext`) and emits
  `spec.V2Proposal` using its untagged PascalCase JSON names:
  dispositions for every context source (`request` → `requirement`, others →
  `context` with reason); one `code` task `api-export`, owner `alice`,
  repository `api`, reads/writes `["src/site.txt"]`, risk `low`, first
  matching API citation; examples `replay` (`north`/`site`) and `visible-page`
  (`north shown`/`page`), each with source `request` and task `api-export`,
  check family `replay`/`visible-page` and no parameters. Families absent from
  `Context.Checks` are skipped.

### 2. `feedback`

Stdin: a bounded JSON object (typically a `V2FeedbackTriageRequest` with
`schema`, `order`, `contributions`). Emits deterministic valid JSON:

```json
{"schema":"esf/order/feedback/triage/v2","order":"<order>","contributions":["<ids>"],
 "claim":{"contributions":["<ids>"],"kind":"interpretation","requirement":"..."},
 "advice":{"recommendation":"...","consequence":"...","recipient":"carol","team":"power"},
 "attribution":[{"id":"<id>","author":"<author>"}]}
```

It exits 0 with nonempty valid JSON even for empty/partial input (the current
production lifecycle triage producer is nil; this exists so the pinned program
can be started in a fresh guest).

### 3. `builder`

Stdin: `{"Repositories":{"<repo>":{"Dir":"/workspace/repo-<repo>","Base":"<commit>","Tree":"<tree>"}}}`
(Go field names from `orderV2QualifBuildInput`).

- Scans each `Dir` recursively for regular files excluding `.git`; repository
  files land at their root-relative package paths. Requires the prebuilt
  candidate server at `/opt/esf/qualification/candidate_server` and embeds it
  at `bin/candidate_server`.
- Writes deterministic USTAR `package.bin` to `/workspace/package.bin`
  (sorted entries, zero timestamps/uid/gid, fixed modes 0755 candidate server
  / 0644 files, plus `manifest.json` with `format:"esf-lab-package/v1"` and
  each entry's name/size/digest/mode). Paths are limited to 100 bytes by
  deterministic USTAR.
- Writes `/workspace/sbom.json`, `provenance.json`, `reproduction.json`
  (nonempty JSON objects with package/tree/file/candidate digests) and
  `runbook.md`, `rollback.md` (nonempty markdown).
- Stdout (strict canonical JSON): `{"PackageDigest":"sha256:<sha256 of package.bin>"}`.

### 4. `installer`

Stdin: `{"PackageDigest":"sha256:<hex>"}`. Requires `/workspace/package.bin`
matching that digest and a package containing `bin/candidate_server` and a
nonempty `src/site.txt`. Extracts to `/workspace/install`, writes
`package.digest`, then starts `/workspace/install/bin/candidate_server`
detached (`setsid`, cwd `/workspace/install`, stdin `/dev/null`, stdout/stderr
`/workspace/install/candidate.log`, pid `/workspace/install/candidate.pid`,
env `ESF_PACKAGE_DIGEST=<digest>`, `ESF_SITE_FILE=/workspace/install/src/site.txt`).
Waits until local `http://127.0.0.1:8080/health` reports ready with the same
package digest and nonempty site, then exits 0 while the service stays alive.
Stdout is ignored; failures exit nonzero.

### 5. `candidate_server`

No stdin contract; runs until stopped. Env: `ESF_PACKAGE_DIGEST`,
`ESF_SITE_FILE` (fallback `package.digest` in cwd and `src/site.txt`).
Listens `0.0.0.0:8080`; re-reads the site file per request and trims it.

- `GET /`: HTML candidate UI page containing the site value (`...<h1>ESF Lab
  Candidate UI</h1><p id="site">north</p>...`).
- `GET /health`: JSON `{"package":"<ESF_PACKAGE_DIGEST>","site":"<trimmed site>","ready":true}`
  (HTTP 503 with `ready:false` if the site file is unavailable).
- `GET /export`: `<trimmed site>\n`.
- Logs only to stderr; other paths 404, non-GET 405.

### 6. `verifier`

Stdin: `{"TargetCubeID":"...","Challenge":"...","Manifest":{"package.bin":"sha256:..."},"Checks":[{"ID":"replay","Check":"replay","FixtureDigest":"sha256:..."}]}`.

- Optionally checks local `/workspace/package.bin` when present matches
  `Manifest["package.bin"]`.
- Fetches `GET /health` through CubeProxy (`192.168.0.16:80`, Host
  `8080-<TargetCubeID>.cube.app`, 10s timeout, brief retries) and requires
  `ready:true`, returned package == manifest package digest, and site `north`.
- For each requested check with `Check=="replay"`, matching fixture digest,
  and site `north`: writes `/workspace/fixture-<ID>.bin` with exact fixture
  bytes and `/workspace/proof-<ID>.bin` with a raw JSON record containing
  target, challenge, check, package digest and health response; reports
  `Actual:"north"`, `Unit:"site"`, `PackageDigest`, `FixtureDigest`,
  `ProofDigest`.
- Unreachable target, package mismatch, unexpected site/check/fixture, or
  missing local package match → no observations (still exit 0 and echo
  TargetCubeID/Challenge). Malformed stdin exits nonzero.
- Stdout (strict canonical JSON, mirrors `orderV2QualifProbeReport`):
  `{"TargetCubeID":"...","Challenge":"...","Observations":[{"ID":"...","Check":"...","Actual":"north","Unit":"site","PackageDigest":"...","FixtureDigest":"...","ProofDigest":"...","Status":""}]}`
  (empty observations marshals as `[]`).

### 7. `observer`

Stdin: `{"TargetCubeID":"...","Challenge":"...","Manifest":{"package.bin":"sha256:..."},"Checks":[{"ID":"visible-page","Check":"visible-page","FixtureDigest":"sha256:..."}]}`.

- Checks local `/workspace/package.bin` when present matches manifest.
- Fetches `/health` and `/` through CubeProxy; requires matching package
  digest, health site `north`, and visible text derived from `/` (scripts,
  styles and tags stripped, entities unescaped) containing `north`.
- For each `Check=="visible-page"` with matching fixture digest: chooses a raw
  filename matching `orderV2QualifRawFile` (`^raw-[A-Za-z0-9._-]{1,60}$`,
  here `raw-visible-page`), writes `/workspace/<RawFile>` with raw JSON capture
  (target, challenge, package, fixture, page HTML, visible text, health),
  computes `RawDigest`, writes `/workspace/fixture-<ID>.bin` with exact fixture
  bytes, and reports `Actual:"north shown"`, `Unit:"page"`.
- Unreachable/mismatch/absent site → `Captures:[]`, exit 0, echoing
  TargetCubeID/Challenge.
- Stdout (strict canonical JSON, mirrors `orderV2QualifCaptureReport`):
  `{"TargetCubeID":"...","Challenge":"...","Captures":[{"ID":"...","Check":"...","FixtureDigest":"...","RawFile":"raw-visible-page","RawDigest":"...","Actual":"north shown","Unit":"page","PackageDigest":"...","Status":""}]}`.

### 8. `sanitizer`

Stdin: `{"Criterion":"...","RawFile":"raw-...","RawDigest":"sha256:...","Derivative":"media-...png"}`.

- Validates raw filename (`raw-` prefix, no slash, `orderV2QualifName` bound),
  reads `/workspace/<RawFile>` as a regular bounded file and verifies its
  digest; validates derivative is a safe `media-*.png` basename.
- Writes a deterministic valid 64×24 redacted PNG to
  `/workspace/<Derivative>` (different digest/content from raw) and reports
  `Redactions:1`.
- Stdout (strict canonical JSON, mirrors `orderV2QualifSanitizeReport`):
  `{"Derivative":"media-...png","SanitizedDigest":"sha256:...","Redactions":1}`.

### 9. `trial_browser`

CLI: `trial_browser --package <package.bin> --instructions <trial.md>`.

Reads both files (regular, bounded), parses the deterministic package archive
and verifies manifest digests, requires `bin/candidate_server` and nonempty
`src/site.txt`, renders candidate UI text containing the site value. Emits
exactly:

```json
{"Display":"ESF Lab Candidate UI\nSelected site: north\n","Export":"criterion,value\nselected_site,north\n"}
```

(`Export` is valid CSV plain text.) Malformed package/instructions exits
nonzero; diagnostics on stderr only.

### 10. `trial_client`

CLI (worker invocation in `order_trial_worker.go`):
`trial_client /opt/esf/qualification/trial_browser /run/esf/trial/manifest.json`
(first arg is the browser path; second is the manifest path).

- Reads and strictly decodes `/run/esf/trial/manifest.json` into
  `factory.V2TrialGuestManifest`; verifies schema, identity/relay fields,
  digests, limits and fixed paths (`/workspace/package.bin`,
  `/workspace/trial.md`).
- Verifies installed package/instructions digests against the manifest, runs
  the browser with `--package <PackagePath> --instructions <InstructionsPath>`
  (cwd `/workspace`), parses `Display`/`Export`.
- Builds `factory.V2TrialTransport` with `RelayAddress=manifest.Relay`,
  `AllowedRelays=[]string{manifest.Relay}`, `Limits=manifest.Limits`; for
  `RelayTLS` loads `/etc/esf/lab-ca.pem` into a `tls.Config` (`ServerName`
  left empty so the transport sets it to the manifest relay host; certificate
  must have a SAN for that host/IP). Loopback non-TLS is permitted; any
  non-loopback plaintext relay is refused.
- Runs `factory.V2TrialGuestClient{Transport:..., DisplayText:..., ExportCSV:...}.Run(ctx, manifest)`
  with a context deadline at `min(ExpiresAt, AbsoluteDeadline)`. It only dials
  the manifest relay; no other network destination and no gateway/journal
  secret is read. Exits 0 on clean relay close/EOF; nonzero on protocol/network
  or deadline error. No stdout contract.

### 11. `agent`

Generic harness executable. Worker invocation (from
`order_execution.go`/`agentharness/generic.go`): argv
`[/opt/esf/qualification/agent run <model>]`, cwd `/workspace/repo`, stdin is
the JSON `V2WorkerPacket` (`schema:"esf/order/packet/v2"`, with `attempt`,
`digest`, `lease`, `writes`, ...). Harness config requires `Type:"generic"`,
`Executable:"/opt/esf/qualification/agent"`, `Args:["run","{{model}}"]`,
`PromptMode:"stdin_file"`.

- Writes only `src/site.txt` (inside the allowed write grant; symlinks
  rejected) in the repository cwd to `north\n`; leaves `docs/guide.md`
  untouched.
- **Production contract caveat:** `v2AttemptHost.executeHarness` parses the
  harness stdout strictly as `V2WorkerReport` and replays `Patch` with
  `repository.ApplyOrderPatch` (`git apply --cached`); a short/empty stdout
  would fail with "V2 worker result is malformed". The agent therefore emits
  the strict JSON report when stdin is a worker packet:

  ```json
  {"schema":"esf/order/worker-result/v2","attempt":"<packet attempt>","packet":"<packet digest>",
   "lease":"<lease>","outcome":"change","patch":"<base64 of unified diff for src/site.txt>"}
  ```

  The patch is `diff --git a/src/site.txt b/src/site.txt` with a hunk from the
  base content to `north\n`; it is base64 in JSON because `Patch` is `[]byte`.
  Editing the working tree is also required because `v2AttemptHost.V2Projection`
  later reads the final tree from the guest working directory. When stdin is
  not a worker packet, the agent performs the same single-file edit and prints
  nothing (exit 0).

### 12. `candidate_server` in the template

Besides qualification target installation, `candidate_server` is baked at
`/opt/esf/qualification/candidate_server` in the task template so `builder`
can embed it into `package.bin`.

## Exact lab profile values

Profile file (`orders.v2_profile_file`, schema `esf/order/profile/v2`,
version 1, no operator/provider/coordinator/journal or gateway credentials;
the optional bounded `trial.identity` lab test credential is its only
exception, strict unknown-field refusal):

```json
{
  "schema": "esf/order/profile/v2",
  "version": 1,
  "project": "power",
  "repositories": {
    "api": {
      "base": "<40-hex pinned local git base>",
      "read": ["src", "docs"],
      "write": ["src"]
    }
  },
  "interfaces": {"site-data": "v1"},
  "check_families": {
    "replay": {
      "description": "Restart replay serves the selected site value",
      "measure": "site value served by candidate",
      "mandatory": true
    },
    "visible-page": {
      "description": "Visible page shows the selected site",
      "measure": "visible selected site",
      "mandatory": false,
      "visible": true
    }
  },
  "people": {
    "alice": {"roles": ["implementer", "requester"]},
    "bob": {"roles": ["implementer", "reviewer"]},
    "carol": {"roles": ["operator", "reviewer"]},
    "dave": {"roles": ["reviewer"]},
    "sponsor": {"roles": ["sponsor"]}
  },
  "roles": {"operator": 1, "reviewer": 1},
  "capability_owner": "carol",
  "limits": {
    "parallel": 2, "max_tasks": 4, "max_attempts": 8, "repairs": 1,
    "lifetime_seconds": 1800, "attempt_micros": 100,
    "verification_micros": 60, "trial_micros": 20, "max_cost_micros": 1000,
    "attachment_bytes": 1048576, "attachment_files": 32, "planning_micros": 30
  },
  "budget": {
    "planning_micros": 120, "attempt_micros": 400,
    "verification_micros": 200, "repair_micros": 100,
    "trial_micros": 80, "total_micros": 900
  },
  "risk": {
    "tiers": ["low", "human-approval", "high"],
    "max": "human-approval"
  },
  "programs": {
    "planning": {"path": "/opt/esf/qualification/planning", "digest": "sha256:30fba52dc708f71e972823d94da58ebe30790f2bfe1dfbae258566c8ef257909"},
    "feedback": {"path": "/opt/esf/qualification/feedback", "digest": "sha256:751b621ad04d96609157f1902c2b804aa6a315f527765feb67c670f261c460cf"},
    "builder": {"path": "/opt/esf/qualification/builder", "digest": "sha256:519454f991c9d6b82d760fdaf229fc0ce733668a8d1f7fd9bad8d2b75f3c31d7"},
    "installer": {"path": "/opt/esf/qualification/installer", "digest": "sha256:b4b56470ceaec842c8f95dcac33398f52a4cb623342b96c1e777b501828fdb81"},
    "verifier": {"path": "/opt/esf/qualification/verifier", "digest": "sha256:972743da7fdf74315b970f798221721522ec6902baa04bea65621be6a5b628a9"},
    "observer": {"path": "/opt/esf/qualification/observer", "digest": "sha256:3ce80b1872fd88466a124c1c38d6905d6b4259873b677d6b44c81f341b319e59"},
    "sanitizer": {"path": "/opt/esf/qualification/sanitizer", "digest": "sha256:4023415110d0e3d8ce2073a2574fd233455235100ac70ab692a6084fa74c2f17"},
    "trial_client": {"path": "/opt/esf/qualification/trial_client", "digest": "sha256:b22c449e0669be9df3cda3c43c7b22e1d00863ed5f13c12339cb0829e49bf492"},
    "trial_browser": {"path": "/opt/esf/qualification/trial_browser", "digest": "sha256:9be81f09b044e572138ea08f8e6403f06d48d6dacb991f698baa67b52b356152"}
  },
  "trial": {
    "instructions": {"path": "/etc/esf/v2/trial.md", "digest": "sha256:451020842343855a9d16319843aba447b2be2b0d215c39662d1dd2e57d0e7dc7"},
    "template": "<qualified-cube-template-id>",
    "timeout_seconds": 60,
    "allow_out": ["192.168.0.16:80", "192.168.0.16:7443"],
    "immutable": [
      {"path": "/opt/esf/qualification/planning", "digest": "sha256:30fba52dc708f71e972823d94da58ebe30790f2bfe1dfbae258566c8ef257909"},
      {"path": "/opt/esf/qualification/feedback", "digest": "sha256:751b621ad04d96609157f1902c2b804aa6a315f527765feb67c670f261c460cf"},
      {"path": "/opt/esf/qualification/builder", "digest": "sha256:519454f991c9d6b82d760fdaf229fc0ce733668a8d1f7fd9bad8d2b75f3c31d7"},
      {"path": "/opt/esf/qualification/installer", "digest": "sha256:b4b56470ceaec842c8f95dcac33398f52a4cb623342b96c1e777b501828fdb81"},
      {"path": "/opt/esf/qualification/verifier", "digest": "sha256:972743da7fdf74315b970f798221721522ec6902baa04bea65621be6a5b628a9"},
      {"path": "/opt/esf/qualification/observer", "digest": "sha256:3ce80b1872fd88466a124c1c38d6905d6b4259873b677d6b44c81f341b319e59"},
      {"path": "/opt/esf/qualification/sanitizer", "digest": "sha256:4023415110d0e3d8ce2073a2574fd233455235100ac70ab692a6084fa74c2f17"},
      {"path": "/opt/esf/qualification/trial_client", "digest": "sha256:b22c449e0669be9df3cda3c43c7b22e1d00863ed5f13c12339cb0829e49bf492"},
      {"path": "/opt/esf/qualification/trial_browser", "digest": "sha256:9be81f09b044e572138ea08f8e6403f06d48d6dacb991f698baa67b52b356152"},
      {"path": "/opt/esf/qualification/agent", "digest": "sha256:3c1bd0f204ea224f2ddf7084a94626cc5d6ec9432ae47cf8535271740e13a81f"},
      {"path": "/opt/esf/qualification/candidate_server", "digest": "sha256:ddf3abc5b95b40de84edc863f6d717fc76610207b7702109d99fc1bc3b7a6701"}
    ],
    "origin": "https://trial.lab.example",
    "idle_seconds": 30,
    "max_minutes": 15,
    "allowed_inputs": ["sha256:f3fefb3bfb48b510e9711d235f64f13f21edac1841e60cd3ca9336fdc26fb730"],
    "fixtures": ["fixture-page"],
    "assignments": [{"id": "trial-bob", "reviewer": "bob", "role": "reviewer"}],
    "verification": {
      "verify_digests": true, "require_cleanup": true,
      "require_signed_usage": true, "max_sessions": 1
    }
  }
}
```

Notes/caveats for the profile:

- `interfaces` **must be non-empty** (`OrderV2Profile.Validate` rejects an
  empty interface map). `site-data`/`v1` is a valid unused lab interface.
- `check_families["visible-page"].visible` **must be `true`**. Without it the
  scope builds a `programmatic` check instead of `visible`, no capture phase
  is required, and `observer`/`sanitizer` are not invoked. The field is in
  `OrderV2ProfileCheckFamily` but not in `spec.V2CheckFamily`; `Visible` is
  read from the profile when the scope is derived.
- The check families declare **no parameters**. The planning program emits no
  parameters; if parameters are added to a family, `spec.CompileV2` will
  require the planner example to supply values and the proposal will fail
  until the program is updated.
- `trial.allow_out` must contain **both** `192.168.0.16:80` (CubeProxy for
  verifier/observer qualification guests) and `192.168.0.16:7443` (trial
  relay). This legacy profile shape remains valid: when the optional split
  fields (`trial.allow_out_qualification`, `trial.allow_out_planning`,
  `trial.allow_out_execution`, `trial.fixture_allow_out`) are absent, the same
  profile allowlist is copied to planning and qualification guests by
  `PlanningGuestSpec` / `orderV2QualifGuestSpec`; omitting the proxy endpoint
  blocks verifier/observer egress. `trial.allow_out` must also contain the
  relay verbatim for trial validation. For an indOS lane the operator can
  instead set all four split fields (validated at Cube host granularity) plus
  the optional `trial.identity` and `environment` manifest pins; see
  [order-isolation.md](../../../../docs/order-isolation.md) for the contract.
- `trial.template` is used for planning, qualification (builder/target/
  verifier/capture) and trial guests. It must be the baked template containing
  all `/opt/esf/qualification/*` programs at the pinned paths/digests, plus
  `/etc/esf/lab-ca.pem`. `policy.Runtime.Template` (attempt guest for `agent`)
  must be a template containing `/opt/esf/qualification/agent` and the pinned
  agent bytes; it may be the same template.
- `trial.instructions.path` is read on the coordinator/verification host by
  `OrderV2Profile.TrialInstructions()`; install the sample `trial.md` from this
  directory at that path (e.g. `/etc/esf/v2/trial.md`, owner-only regular
  file) or keep the digest matching whatever approved file is installed. Its
  digest here is for the sample file in this directory.
- `allowed_inputs` and `fixtures` are lab placeholders with valid shapes; they
  must not overlap candidate evidence digests. `fixture-page` is the fixture
  label the manifest/grant use.

## Exact policy and harness additions

The operator policy JSON uses Go default field names (PascalCase) for these
structs because they carry no JSON tags (`OrderPolicy`, `OrderRepository`,
`OrderLimits`, `OrderRuntime`, `spec.Catalog`, `spec.Check`). `OrderApprovals`
accepts `proof_key`/`proof_key_mode` or `ProofKey`/`ProofKeyMode`.

Add/ensure in the policy:

```json
{
  "Project": "power",
  "Repositories": {
    "api": {
      "Source": "local:<canonical registered local repo dir>",
      "Base": "<same 40-hex pinned base as profile>",
      "Slug": ""
    }
  },
  "Limits": {
    "LifetimeSeconds": 3600, "Parallel": 4, "Repairs": 2, "MaxAttempts": 12,
    "MaxCostMicros": 2000, "AttemptMicros": 500, "VerificationMicros": 300
  },
  "PlanningMicros": 200,
  "MaxPlans": 4,
  "MaxRisk": "human-approval",
  "Catalog": {
    "Checks": {
      "replay": {
        "Family": "replay", "PublicExpected": "north", "Expected": "north",
        "Unit": "site", "Mandatory": true,
        "FixtureDigest": "sha256:1f8899a38096c6cd5e49ee3b1a27f77835361d00bc261afc32d5fd1924037e68",
        "ToolDigest": "sha256:972743da7fdf74315b970f798221721522ec6902baa04bea65621be6a5b628a9"
      },
      "visible-page": {
        "Family": "visible-page", "PublicExpected": "north shown", "Expected": "north shown",
        "Unit": "page", "Mandatory": false,
        "FixtureDigest": "sha256:1f8899a38096c6cd5e49ee3b1a27f77835361d00bc261afc32d5fd1924037e68",
        "ToolDigest": "sha256:972743da7fdf74315b970f798221721522ec6902baa04bea65621be6a5b628a9"
      }
    }
  },
  "Runtime": {
    "Template": "<baked template id>",
    "TimeoutSeconds": 120,
    "AllowOut": ["192.168.0.16:80", "192.168.0.16:7443"],
    "Model": "lab-model",
    "Harness": "lab-agent",
    "HarnessDigest": "sha256:<sha256 of the Go HarnessConfig struct loaded from TOML>",
    "AgentDigest": "sha256:3c1bd0f204ea224f2ddf7084a94626cc5d6ec9432ae47cf8535271740e13a81f",
    "PromptVersion": "v1"
  }
}
```

Mandatory policy/profile alignment caveats found in the source:

1. **`PublicExpected` must be set** on both catalog checks and equal to
   `Expected` (`north` / `north shown`). `spec.CompileV2` compares the
   planner example's `Expected` against `binding.PublicExpected`; the
   factory's `validateV2CheckBindings` compares `binding.Expected` against the
   catalog `Expected` as well as `binding.Unit` against `Unit`. The lab
   planning program emits `Expected:"north"` and `Expected:"north shown"`.
2. **`ToolDigest` must equal the profile `programs.verifier.digest`** for
   every non-manual check (including `visible-page`):
   `ValidateAgainstPolicy` and `validateV2Envelope` require
   `check.ToolDigest == profile.Programs.Verifier.Digest`.
3. `Spec.Check.Family` may be omitted (owner defaults to the check name) but
   setting it to `replay` / `visible-page` as shown is required for the
   profile family match (`OrderV2Profile.ValidateAgainstPolicy` counts policy
   checks by owner == family).
4. `Runtime` legacy pins (`Builder`, `Installer`, `Verifier`) may be left empty
   for V2. If present they must exactly mirror the profile program
   paths/digests (including `/opt/esf/qualification/...`), otherwise startup
   validation fails. The V2 qualification/trial pins come solely from the
   profile.
5. `OperatorRuntime.PolicyDigest`, `ObserverKey`, `SocketPath`, `ControlURL`
   and `UID` are required by the existing coordinator/observer meter setup and
   must be filled with the lab's real observer values (not produced by these
   programs).
6. `Config.OrderHarnessDigest("lab-agent")` computes
   `sha256(json.Marshal(HarnessConfig))` over the decoded TOML struct:
   `type = "generic"`, `executable = "/opt/esf/qualification/agent"`,
   `args = ["run", "{{model}}"]`, `model = "lab-model"`,
   `prompt_mode = "stdin_file"`, `timeout = 60s` (and all other fields zero).
   The coordinator enforces `Runtime.Harness == "lab-agent"`,
   `Runtime.HarnessDigest == that digest`, `Runtime.Model == "lab-model"`, and
   `Runtime.AgentDigest == sha256(agent binary)`.

## Contract caveats and observed production limits

- **`agent` stdout is not free-form.** The shipped V2 attempt environment
  (`executeHarness` → `v2ParseWorkerReport`) requires one strict JSON
  `V2WorkerReport` object with `schema`, `attempt`, `packet`, `lease`,
  `outcome` and base64 `patch`; it rejects empty/short output as malformed.
  The implemented agent therefore detects a `V2WorkerPacket` on stdin and
  emits the required report while editing the working tree. The lab's
  `agent` only supports the single authorized file `src/site.txt` and emits
  `north\n`.
- **`feedback` has no production triage caller yet.** The profile pin is
  required and validated, and the program starts cleanly and returns
  deterministic attributed JSON, but the current lifecycle passes `Triage:
  nil` to `V2FlowLifecycle`. Wiring a real triage producer remains a
  production-lifecycle gap outside this program-only scope.
- **Verifier/observer omit rather than invent** on any inability to establish
  the target/package/expected site. In the lab this means an unreachable
  target or wrong package yields an empty observation/capture list and
  therefore `MISSING` evidence (candidate seals but is not ready) rather than
  a passing observation.
- **Verifier/observer strictness on the lab contract:** they accept only the
  lab check `replay` (verifier) / `visible-page` (observer), require the
  input `FixtureDigest` equal to the shared lab fixture digest, and require
  the site/page to be `north` (visible page contains `north`) before emitting
  an observation. A deliberately failing candidate with a different site is
  omitted as `MISSING`; this follows the request's "omit if unexpected site"
  rule. If a lab gate later wants known-bad packages to produce `FAIL` rather
  than `MISSING`, remove the `site == "north"` guard in `verifier`/`observer`
  and report the observed actual value instead.
- **Fixture bytes are shared:** both `replay` and `visible-page` use the
  same `FixtureDigest` per the lab contract, so observer writes the same exact
  fixture bytes for `fixture-<ID>.bin` as verifier.
- **Proxy/CA constants:** CubeProxy is hardcoded to `192.168.0.16:80` with
  Host `8080-<TargetCubeID>.cube.app`; the trial CA is hardcoded to
  `/etc/esf/lab-ca.pem`; the relay TLS `ServerName` is the manifest relay host
  (e.g. `192.168.0.16`), so issue the relay certificate with an IP SAN for
  `192.168.0.16` (or change the manifest relay to the SAN hostname and ensure
  `trial.allow_out` matches).
- **Package archive path limit:** the deterministic USTAR package format
  accepts entry paths up to 100 bytes; the lab repository files are short.
- **`trial_browser` and `trial_client` must be intact in the trial template**
  at the profile-pinned `/opt/` paths with mode preserved; `trial_client`
  reads `/etc/esf/lab-ca.pem` and `/run/esf/trial/manifest.json`, writes no
  files except browser output to stdout (not persisted), and opens only the
  manifest relay connection via `factory.V2TrialTransport`.
