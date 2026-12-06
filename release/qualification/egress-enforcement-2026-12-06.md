# Egress enforcement fix, 2026-12-06

An independent local-AP validation run found that a sandbox created with
`allow_internet=false` could still reach `https://example.com/`, and that the
factory applied runtime egress policy only to `cube_egress` harnesses. This
record covers the two defects, the host-side upgrade regression that preceded
them, and the evidence for the fix.

- **Code candidate:** `364b76fcc070f9ca164728dda43df079f3b5f3d8`, tree
  `df73be731c2851cddeb52409b9a25555d956cb52`.
- **Baseline:** `origin/master` at `090ab188` (PR #95).
- **Scope:** egress enforcement and host egress operations only. No version
  bump, no schema change, no configuration migration.

## Root causes

### 1. Create-time denial dropped at the CubeAPI boundary

The 0.8.0 Go SDK sends only camelCase `allowInternetAccess` on create
(`sdk/go@v0.8.0/client.go`). CubeAPI v1's create decoder reads snake_case
`allow_internet_access` only. The 0.7.x compatibility shim that added the
snake_case alias was removed in `fbd372de` on the refuted assumption that 0.8.0
had switched the create decoder. CubeMaster therefore logged
`allow_internet_access=default(true)` and Cubelet received no denial, so a
denied sandbox kept public egress. `UpdateNetwork` accepts both spellings,
which is why runtime denial worked while create denial did not.

### 2. Runtime lockdown gated on credential mode

`sandbox.network.lockdown` passes `ExpectDeny` but the activity applied
`UpdateNetwork` only when `runtimeNetworkForHarness` returned `applies=true`,
which required `credential_mode = "cube_egress"`
(`internal/factory/credential_policy.go:22-31`). Harnesses with environment
credentials (the local-AP path) therefore had no runtime lockdown even though
their selected egress policy denied internet. Their only protection was the
broken create-time field.

### 3. Host egress availability regression after the upgrade

Separately, the 0.8.0 one-click upgrade rewrote `/etc/cubeegress/l7-marks.conf`
with the vendor defaults and wiped `${INSTALL_PREFIX}/scripts`
(`install.sh:2186-2210`). The operator wrapper at
`scripts/cube-egress/esf-net-init.sh` disappeared, the egress-net unit failed,
and no `iif cube-dev` rules were installed. This was repaired by hand on the
host; the durable fix is the new configure/check script and the doctor
preflight.

## Fix

- `internal/sandbox/cube/create_compat.go` adds the snake_case
  `allow_internet_access=false` alias to every denied create, unconditionally.
  `provider.Create` and `tools/cube-netprobe` apply it; a future server that
  reads camelCase ignores the extra key, while omitting it silently opens the
  sandbox.
- `ApplyRuntimeNetwork` now receives the resolved policy and applies
  `UpdateNetwork` whenever the policy denies internet, regardless of credential
  mode. For `cube_egress` harnesses it merges the credential rule over the
  policy instead of replacing it. A deny policy that cannot be applied while
  the probe is disabled fails the run instead of proceeding unmeasured.
- `deploy/cube/cube-egress-configure.sh` installs the scoped wrapper at
  `/usr/local/lib/esf/cube-egress-net-init.sh` (outside the upgrade-wiped
  prefix), writes the marks, persists `CUBE_EGRESS_NET_INIT` and
  `CUBE_L7_MARK_*` in `.one-click.env`, and verifies the rules. It has
  read-only `--check`, `--dry-run` and root-only `--apply` modes plus
  Calico/Tailscale collision warnings.
- `factory doctor` gains a read-only `Cube egress` section that checks the
  marks, wrapper, unit and scoped rules, skips hosts without the stack, and
  fails before a run when they are inconsistent. The structured production
  doctor gains the same `cube_egress` check.
- `make cube-egress-check` and `make cube-egress-apply` expose the operator
  entry points; the routing and deploy docs now describe the script rather than
  manual host edits.

## Validation

- **Live denial probe:** `tools/cube-netprobe` (with the compatibility alias)
  reports `NETPROBE OK` on the 0.8.0 stack. The denied scenario
  (`allow_internet=false`, `allow_out=[host]`) reached the host service but
  **not** `https://example.com/`; all sandboxes were destroyed.
- **Closed-policy run:** a conformance run under a new `[egress.closed]`
  policy reports `EGRESS: closed (internet=denied)` and `PHASE 1 ACCEPTANCE
  TEST: PASSED`, with `CleanupVerified=True remaining=0`. The worker log
  records `sandbox runtime network locked down ... egress.policy=closed` for a
  non-`cube_egress` harness, proving the policy-driven path.
- **Host check:** `cube-egress-configure.sh --check` passes on the live host
  (marks `0xCE000000/0xCF000000` mask `0xFF000000`, unit active, both scoped
  rules matching), and `factory doctor` reports the same result.
- **Tests:** create-payload alias tests, policy-driven runtime lockdown tests,
  the doctor egress tests and four configure-script tests (broken check,
  healthy check, idempotent apply in a test root, dry-run) pass; full
  `go test ./...`, `go vet` and `make lint` pass.

## Limits

- The closed-policy run's per-run probe reported `internet=UNKNOWN` because the
  template lacks a probe client the script can use; the decisive denial
  evidence is the live netprobe, not that run's probe. A template with `curl`
  would make the per-run probe decisive.
- The create-field workaround is required until CubeAPI accepts camelCase on
  create. Re-run the live denial probe after every CubeSandbox server upgrade.
- Single-node VM validation only; Kubernetes and 24-hour soak gates remain
  open. The fix was not exercised on a second network type or template.
