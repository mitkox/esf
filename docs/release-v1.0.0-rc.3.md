# ESF 1.0.0-rc.3 — component and dependency refresh

1.0.0-rc.3 is a component refresh of the
[1.0.0-rc.2 candidate](release-v1.0.0-rc.2.md). It moves the maintained pins to
their current stable upstream releases, regenerates the embedded agent payloads,
rebuilds the local Cube template chain on the refreshed toolchain, and re-runs
the deterministic validation suite. No factory behaviour, configuration schema,
workflow contract or result schema changes.

The binary, archive, chart, Python and image versions stay **1.0.0**; the
distribution tag is **v1.0.0-rc.3**. Runs produced by this build record
`factory_version = 1.0.0`. Production qualification is still incomplete: the
outstanding GA gates from 1.0.0-rc.1 remain open.

The tag was published as a GitHub prerelease from merge commit
`782f66db`; the release workflow rebuilt the assets, verified their
attestations and published them with checksums, the release manifest, the
dependency inventory and the SBOM.

## Refreshed pins

| Component | 1.0.0-rc.2 | 1.0.0-rc.3 |
|---|---|---|
| Node.js / image | 26.13.1 | **26.14.0** |
| uv | 0.13.10 | **0.13.13** |
| OpenCode (`@opencode/cli`) | 2.4.2 | **2.4.5** |
| Claude Code (native CLI) | 2.1.332 | **2.1.337** |
| Codex CLI (native) | 0.172.0 | **0.174.0** |
| Pi Durable / Pi AI / Chord | 1.6.1 | **1.8.0** |
| Temporal UI | 2.58.1 | **2.59.0** |
| Temporal Go API / SDK | 1.64.3 / 1.52.0 | **1.64.4** / 1.52.0 |
| OpenTelemetry | 1.47.0 | **1.48.0** |
| envd payload | 2026.16 (e2b-dev/infra) | **2026.30** (e2b-dev/runtime `f32ee8a2`) |

Go 1.27.4, Python 3.15.2, Temporal server and admin tools 1.32.2, grpc 1.85.0,
protobuf 1.36.12, `golang.org/x/net` 0.63.0, PostgreSQL 18.7, Unreal 0.3.1,
CubeSandbox 0.7.3 and dspy 3.4.1 are unchanged. Base image digests were
refreshed for golang, node and python; the distroless runtime and Cube base
images are unchanged.

The refreshed agent payloads are pinned by digest: the Claude Code archive is
`9aabbc5c3ee3c6e3bc2af573ee547ce209f6d5d763cf27096693d6da6b9bd978` and its
Linux x64 binary is
`e102f5752019657477a0f39f9c8eed2bab7bf99e6adbbe4be10f939a8990e282`, installed
as `/opt/esf/claude/2.1.337/claude`. The Codex CLI Linux x64 binary is
`3ad531ae35b6619a9a6545d8d337aefb6efe9a63c7595da813a2c1e837944c1f`.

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

## Security

Deterministic scans ran against the frozen candidate:

- `govulncheck 1.10.0` on the module graph and the built binary: no
  vulnerabilities.
- `npm audit` on the console, OpenCode and Pi graphs: zero findings. Pi pins
  `ws` 8.23.1 through a root override, which clears the high advisory that
  failed the rc.2 master CI.
- `pip-audit 2.10.1` over the frozen export: no known vulnerabilities beyond
  the two documented ignores for the unfixed `diskcache 5.6.3` advisory, whose
  vulnerable path the DSPy entry points disable.
- trivy HIGH and CRITICAL on the Cube template, runtime and intake images:
  zero findings. The refresh fixed two findings rather than accepting them:
  the base-image `openssl`/`libssl3` pins moved to `3.0.2-0ubuntu1.31`, and the
  intake image now runs on a glibc distroless base without pip, which removes
  the vendored `setuptools` metadata that scanners reported as
  CVE-2025-47273.
- gitleaks 8.30.1 over the exported tracked tree: no findings.

AI-assisted source security coverage is **incomplete**: the configured
OpenCyber/OpenCode path needs the hosted agent payload under `/opt/esf/agents`,
which is absent. The full evidence is in the
[1.0.0-rc.3 qualification record](../release/qualification/component-upgrade-2026-12-06.md).

## Validation

- The Cube suite ran on the refreshed template: 15 compiled Go test binaries
  plus the release-inventory and qualification-boundary checks, every run exit
  0 (692 passing test records), a clean secret scan and zero remaining owned
  sandboxes.
- Console unit tests 17/17 with a current production build; the Pi runner
  regression suite 17/17; optional Python suites 8/8 and 7/7 with `uv pip
  check` clean; the Temporal schema-safety scenarios 6/6; `make lint` and the
  CycloneDX 1.6 SBOM passed.
- Two independent release-asset builds were byte-identical.
- `factory doctor` passed, `factory agents verify` matched all configured
  agents on the new template, and `make cube-smoke` reported node v26.14.0
  in the VM with zero leaks.
- Acceptance: `PHASE 1 ACCEPTANCE TEST: PASSED` with `FACTORY_AGENT=conformance`
  on an isolated queue and state directory (run `run-beab3c4729bdab2c85ed8f06`),
  including a verified patch, a clean behaviour scan and zero remaining
  sandboxes.

Model-backed acceptance was not run: the model endpoint answered a liveness
probe, but no provider-qualified agent run was executed in this environment.
The
[1.0.0-rc.3 qualification record](../release/qualification/component-upgrade-2026-12-06.md)
retains the environments, evidence and remaining gaps.

## Upgrade notes

- The rebuilt Cube template is `esf-rc3-native-pi-20261206` (template id
  `tpl-574daa3d487e4ea28ab7661a`, image
  `127.0.0.1:32001/esf-native-pi@sha256:1e6a263e6888e327862af64f3e4db02bc86b119f03ac2373118dd3feff447f88`).
  Point `cube.template_id` or `CUBE_TEMPLATE_ID` at it and requalify; do not mix
  an rc.2 template with this build. The rc.2 template remains the rollback target.
- Re-provision the pinned agent binaries and update their measured digests:
  Claude Code 2.1.337 (archive and binary digests above, under
  `/opt/esf/claude/2.1.337/claude`), Codex CLI 0.174.0, OpenCode 2.4.5 and Pi
  1.8.0.
- Development toolchains move to Node.js 26.14.0 and uv 0.13.13; run
  `mise install`. dspy remains 3.4.1.
- The template rebuild refreshes the envd payload to the e2b-dev/runtime 2026.30
  source and the Ubuntu security pins; see
  [the template recipe](../deploy/cube/README.md).
- The intake image now runs its venv on a pinned distroless `cc-debian13` base
  instead of Alpine. The uv-managed CPython is glibc-linked, so the Alpine final
  stage could not execute it; the glibc base also lets the image drop pip and
  its vendored setuptools metadata.
- No configuration schema, workflow contract or result schema migration is
  required.
- The full record, with upstream metadata and machine-readable evidence, is in
  [the 1.0.0-rc.3 qualification record](../release/qualification/component-upgrade-2026-12-06.md).
