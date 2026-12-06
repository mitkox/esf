# Component upgrade validation, 2026-12-06

This record covers the ESF **v1.0.0-rc.3** component refresh. The
implementation candidate is frozen at
`4712f518658f0dc3d71abc6361f5cdff91d16b99` (tree
`1e84efe2b4e4488e7b1798e78d440a9a2131e71b`); later commits are evidence and
documentation only. The baseline is `origin/master` at
`de8762ede6f4ff91077c605e21a64c8173fa4fb6`.

Execution re-baselined from the plan's `7d27f841` to `de8762ed`, which is that
commit plus the two commits of Dependabot PR #79 (lucide-react 1.82.0) merged
before the branch was cut.

## Built commit and delta

The release assets were built from `fb742620` in two independent runs. The
runtime and intake images were built from the frozen candidate `4712f518`; the
Cube template was built from `0bb55947`, where `deploy/cube/Dockerfile` and
`deploy/cube/Dockerfile.pi-v1` are byte-identical to the frozen candidate. The
frozen-to-built path delta is the six evidence files in `fb742620`; the later
commits (`15dbd7e1` and the review-fix commits) change only `docs/` and
`release/qualification/` paths, except `d05960d4`, which changes only
`.github/workflows/ci.yml` to run the Pi suite with its qualified serial
invocation. `.github/` is not part of any release archive, runtime image or
template, so that CI-only change is artifact-neutral; no release artifact
changed after the freeze and no scan or validation was invalidated.

The binary, archive, chart and Python distribution version stays **1.0.0**;
`v1.0.0-rc.3` is the distribution label. No factory behaviour, configuration
schema, workflow contract or result schema changed.

Machine-readable evidence is in
`release/qualification/evidence/component-upgrade-2026-12-06/` and is bound to
the candidate commit and tree.

## Pins

| Family | Component | 1.0.0-rc.2 | 1.0.0-rc.3 |
|---|---|---|---|
| Go | OpenTelemetry family (7 modules) | 1.47.0 | **1.48.0** |
| Go | `go.temporal.io/api` | 1.64.3 | **1.64.4** |
| Go | `go.temporal.io/sdk` | 1.52.0 | 1.52.0 |
| Go | toolchain, grpc, protobuf, `x/net` | 1.27.4 / 1.85.0 / 1.36.12 / 0.63.0 | unchanged |
| Python | boto3 / botocore | 1.44.12 | **1.44.19** |
| Python | litellm / openai | 1.111.0 / 3.60.0 | **1.112.2 / 3.65.0** |
| Python | pydantic-settings / filelock / regex | 2.16.3 / 4.3.1 / 2026.11.25 | **2.16.4 / 4.3.3 / 2026.12.2** |
| Python | dspy / certifi / interpreter | 3.4.1 / 2026.11.20 / 3.15.2 | held / unchanged / unchanged |
| npm | lucide-react | 1.81.0 (branch baseline 1.82.0) | **1.88.0** |
| npm | vite / `@vitejs/plugin-react` | 8.4.0 / 6.3.0 | **8.4.1 / 6.3.1** |
| npm | Pi durable, Pi AI, Chord | 1.6.1 | **1.8.0** |
| npm | `@opencode/cli` | 2.4.2 | **2.4.5** |
| Agents | Claude Code | 2.1.332 | **2.1.337** |
| Agents | Codex | 0.172.0 | **0.174.0** |
| Agents | Unreal | 0.3.1 | 0.3.1 (payload rebuilt to the same digest) |
| Toolchain | Node.js / uv | 26.13.1 / 0.13.10 | **26.14.0 / 0.13.13** |
| Services | Temporal UI | 2.58.1 | **2.59.0** |
| Services | Temporal server / admin tools / PostgreSQL | 1.32.2 / 1.32.2 / 18.7 | unchanged |
| Template | envd payload | 2026.16 (`e2b-dev/infra` `b8ca332f`) | **2026.30** (`e2b-dev/runtime` `f32ee8a2`) |
| Images | golang / node / python builder | rc.2 digests | re-resolved digests |
| Images | intake runtime | Alpine 3.25.0 | **distroless `cc-debian13`** |
| Actions | setup-go / setup-node / setup-uv / login / sbom / codex | PR #81 set | **7.1.0 / 7.2.0 / 10.4.2 / 4.8.0 / 0.24.4 / 1.14** |

The upstream audit in `upstream.json` records every queried candidate, the
resolved image digests, the old-to-new mapping and the query sources.

## Held pins

- **CubeSandbox stays 0.7.3 (server and Go SDK).** 0.8.0 is published, but the
  installed host stack is 0.7.3 and upgrading the CubeMaster/Cubelet services
  needs administrator rights that this environment does not have. The
  create-options compatibility shim is version-gated on 0.7.2/0.7.3, so a paired
  server-plus-SDK upgrade with template and lifecycle requalification is the
  follow-up.
- **dspy stays 3.4.1.** dspy 3.5.0 removed `dspy.experimental.TypeSafe`, which the
  optional intake decision program imports. Moving to 3.5.0 is an intake
  behaviour migration, not a pin refresh.

## Substantive changes

- **Go and toolchains.** The OpenTelemetry family moved together to 1.48.0 and
  `go.temporal.io/api` to 1.64.4; `go mod tidy` left grpc, protobuf, the SDK and
  `x/net` where they were. Node.js moved to 26.14.0 and uv to 0.13.13 in the
  mise pins, CI, contributor requirements and the intake image.
- **Python.** Only the maintenance set moved; the lock keeps 74 packages with no
  additions or removals, dspy stayed 3.4.1 and certifi stayed 2026.11.20.
- **Console.** lucide-react, vite and the React plugin moved and the tracked
  `dist` was rebuilt. The production build is current and the console unit
  suite passes.
- **Pi.** The runner moved to 1.8.0. A root override pins `ws` 8.23.1, which is
  what clears the high audit advisory that made the rc.2 master CI red. The
  runner version string, the Go contract strings, the catalog, notices,
  inventory digests and the template label were regenerated. The 1.8 engine
  contract keeps the watch/submit/usage behaviour, and the 17-runner suite
  passes with `--test-concurrency=1`.
- **OpenCode.** 2.4.5 package integrity, linux/amd64 binary digest and the
  template check were regenerated. The package is installed with
  `--ignore-scripts` and the platform binary is digest-verified inside the
  template build.
- **Native agents.** Claude Code 2.1.337 was verified against the published
  `SHASUMS256.txt` (`9aabbc5c…` archive, `e102f575…` binary); Codex 0.174.0
  publishes no checksum file, so its downloaded archive (`f7244032…`) and
  extracted binary (`3ad531ae…`) are recorded directly.
- **envd.** Rebuilt from the `e2b-dev/runtime` 2026.30 source archive
  (`2a99173a…`, commit `f32ee8a2`) with Go 1.27.4 and `x/crypto` 0.60.0 plus the
  matching `x/mod`, `x/net`, `x/sync`, `x/sys`, `x/text` and `x/tools` pins.
  The source tree carries a `go.work`, so the module is built with
  `GOWORK=off` and `-buildvcs=false`. Two independent host builds and the Docker
  stage produced the identical binary digest `c90b89e8…`.
- **Unreal.** Rebuilt VCS-free from the pinned v0.3.1 source with Go 1.27.4; the
  digest `8ca5bac4…` matches the rc.2 payload.
- **Cube template.** The base recipe, the native CLI overlay (local-only,
  Claude 2.1.337 and Codex 0.174.0) and the Pi overlay were rebuilt and pushed
  to the working local registry on `127.0.0.1:32001`. The Ubuntu security pins
  moved `openssl`/`libssl3` from `3.0.2-0ubuntu1.30` to `.31` because the older
  versions no longer resolve in the base package index.
- **Intake image.** The uv-managed CPython is glibc-linked, but the rc.2 image
  copied it into an Alpine/musl final stage, so `/opt/esf/.venv/bin/python`
  could not execute. The image now uses a pinned distroless `cc-debian13` base,
  runs as the nonroot user, and drops pip/ensurepip from the shipped
  interpreter. The venv imports its locked packages and writes temporary files
  inside the image.
- **CI actions.** Six pinned actions moved by full commit SHA with version
  comments; `setup-uv`'s version and asset checksum moved together
  (`0.13.13` / `f5721ccf…`).

## Cube validation

Project execution used disposable local Cube microVMs; only build and driver
code ran on the host.

- Template chain: `deploy/cube/Dockerfile` (envd, Unreal and OpenCode payloads)
  → `deploy/cube/Dockerfile.pi-v1` (Pi 1.8.0 bundle and Node 26.14.0) → the
  operator native-CLI overlay (digest-verified Claude 2.1.337 and Codex
  0.174.0, local-only, not tracked). READY template:
  **`tpl-574daa3d487e4ea28ab7661a`** (alias `esf-rc3-native-pi-20261206`, job
  `503f233a-…`, artifact `rfs-b042d467…`, DNS 1.1.1.1, ports 49999/49983,
  `--enable-inject-envd=false`, CubeEgress CA baked). The rc.2 template
  `tpl-1f8854d780e7427da2d505c6` remains the rollback target.
  The image keeps the vendor base label `io.cubesandbox.envd.ref=2026.16`
  inherited from `cubesandbox-base` 2026.16; the authoritative `io.esf.envd.*`
  labels record the rebuilt 2026.30 payload.
- In-Cube suite (`bin/cube-test`) in sandbox `ffeb4ebb5bda4b08a63c77210a99f372`:
  **15 compiled Go test
  binaries plus the two release checks, 692 passing test records, every run exit
  0**, the inventory and qualification-boundary checks passed in the same
  sandbox, gitleaks 8.30.1 scanned the 8.72 MB exported tracked tree with no
  findings, and cleanup was verified with zero remaining owned sandboxes.
- `factory doctor` passed (11 checks, all eight configured harnesses);
  `factory agents verify` matched claude, codex,
  harness-opt-fix, opencode2, pi (including the Pi runtime self-check) and
  unreal on the new template; `make cube-smoke` on the release template
  reported node v26.14.0 and zero leaks. The exact commands, template id,
  agent digests and smoke output are retained in
  `release/qualification/evidence/component-upgrade-2026-12-06/local-stack.json`
  under `runtime_validation`.
- `make lint` (gofmt, go vet, shellcheck) passed; the Temporal schema-safety
  suite passed 6/6; the CycloneDX 1.6 SBOM was regenerated.
- Console unit tests 17/17 and a production build; the Pi runner suite 17/17
  (CI runs the documented serial invocation, `--test-concurrency=1`, because
  the suite is timing-sensitive in parallel mode on a contended runner);
  optional Python suites 8/8 and 7/7 with `uv pip check` clean.
- Release assets: two independent `scripts/release.sh v1.0.0-rc.3` builds were
  byte-identical across all four targets, the manifest, the inventory copy and
  the SBOM.
- Acceptance: **`PHASE 1 ACCEPTANCE TEST: PASSED`** once with
  `FACTORY_AGENT=conformance` on the new template and an isolated queue plus
  state directory (`run-beab3c4729bdab2c85ed8f06`): verified patch, gate tree
  hash unmodified, clean behaviour scan, and cleanup verified with zero
  remaining sandboxes.
- Model-backed acceptance was not run. The model endpoint answered a liveness
  probe, but `/opt/esf/agents` is absent and no provider-qualified model run was
  executed; the deterministic conformance run is the recorded acceptance.

## Security verification

| Control | Result |
|---|---|
| `govulncheck 1.10.0 ./...` | No vulnerabilities found |
| `govulncheck 1.10.0 -mode=binary bin/factory` | No vulnerabilities found |
| `npm audit --audit-level=high` (console, OpenCode, Pi) | 0, 0, 0 |
| gitleaks 8.30.1 over the exported tracked tree | no findings |
| trivy HIGH+CRITICAL on the Cube template image | **0** |
| trivy HIGH+CRITICAL on the runtime image | **0** |
| trivy HIGH+CRITICAL on the intake image | **0** |
| pip-audit over the exported lock | 2 documented ignores for unfixed `diskcache` 5.6.3 |
| Cube sandbox isolation | every run destroyed its sandbox; 0 remaining |

Two findings were fixed in the candidate rather than accepted: the Cube
base-image `openssl`/`libssl3` pins were refreshed, and the intake image base
change removed the pip-vendored `setuptools` metadata reported as
CVE-2025-47273 (the vulnerable `PackageIndex` code is not present in pip's
vendored subset, and pip is no longer shipped). The `diskcache` advisory keeps
its documented trusted-cache mitigation.

AI-assisted source security coverage is **incomplete**: the OpenCyber/OpenCode
path needs the hosted agent payload under `/opt/esf/agents`, which is absent.
The deterministic evidence above does not replace it.

## Local system

- Toolchains: Go 1.27.4, Node.js 26.14.0, npm 11.21.3, uv 0.13.13, Python
  3.15.2, kubectl 1.37.3, Helm 4.3.2, Docker 29.1.3, trivy 0.76.2, gitleaks
  8.30.1.
- The local Temporal dev stack runs server 1.32.2, admin tools 1.32.2, UI
  2.59.0 and PostgreSQL 18.7-alpine on the retained data volume; the UI answers
  HTTP 200 and the cluster reports SERVING.
- The local CubeSandbox stack stays at 0.7.3; the server upgrade needs
  administrator rights and remains the follow-up.
- Docker Hub rate-limited anonymous pulls during the session; base and service
  images were pulled through `mirror.gcr.io` after confirming digest equality
  with the recorded `docker.io` references, and the template images were
  published through the working local registry on `127.0.0.1:32001` (32000
  still refuses connections). This is a local environment workaround, not a
  product requirement.
- `factory.toml`, `.env` and `deployments/dev/temporal/.env` were repointed to
  the new template and UI version; all are local-only files. A stale
  `cube-smoke` run that reported the rollback template's node v26.13.1 was
  replaced by the run recorded in `local-stack.json`.
- `bin/factory` was built from the candidate and installed locally from the
  published release asset; see the publication section.

## Independent review

The candidate diff is reviewed by an independent reviewer against the plan and
this record. Findings and dispositions are recorded in
[the review receipt](../../docs/review-v1.0.0-rc.3.md).

## Publication

The candidate PR
[#93](https://github.com/mitkox/esf/pull/93) merged as
`782f66db1691f6bb825bd379c950ada31e53803a`. The PR CI run `47677505177` and
the master push CI run `47677757833` both passed all six jobs, including the
aggregate `check`.

An annotated `v1.0.0-rc.3` tag points at the merge commit. The Release workflow
(run `47678074829`) rebuilt both asset sets identically, verified their
attestations and published the prerelease **ESF v1.0.0-rc.3** with the four
platform archives, `checksums.txt`, `release-manifest.json`,
`dependency-inventory.json` and `sbom.cdx.json`.

The published archive was installed locally with `install.sh` for
`v1.0.0-rc.3`: the checksum matched and `gh attestation verify` succeeded
against the release workflow and tag. The installed binary reports
`ESF 1.0.0` at commit `782f66db`.

## Remaining qualification

The GA gates from 1.0.0-rc.1 remain open: model-backed hosted-provider
acceptance, the 24-hour VM and Kubernetes soak, the performance matrix, restore
and replay drills, per-image GHCR publication, and promotion to 1.0.0.
CubeSandbox 0.8.0 and dspy 3.5.0 stay held with their own follow-ups.
