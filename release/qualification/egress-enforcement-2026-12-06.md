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
  policy instead of replacing it. A failed update propagates as an activity
  error, so a host that cannot apply the policy fails the run.
- A remote repository cannot be cloned under a policy that denies internet
  from create. The workflow now rejects that combination before creating a
  sandbox and tells the operator to use a local/snapshot source or a setup
  policy that permits the clone.
- `deploy/cube/cube-egress-configure.sh` installs the scoped wrapper at
  `/usr/local/lib/esf/cube-egress-net-init.sh` (outside the upgrade-wiped
  prefix), writes the marks, persists `CUBE_EGRESS_NET_INIT` and
  `CUBE_L7_MARK_*` in `.one-click.env`, and verifies the rules. It has
  read-only `--check`, `--dry-run` and root-only `--apply` modes plus
  Calico/Tailscale collision warnings.
- `factory doctor` gains a read-only `Cube egress` section that checks the
  marks, wrapper, unit and scoped rules, skips hosts without the stack, and
  fails before a run when they are inconsistent. A legacy wrapper is reported
  as a warning, and the section prints no `[ok]` line while that warning is
  present. The structured production doctor gains the same `cube_egress` check.
- `make cube-egress-check` and `make cube-egress-apply` expose the operator
  entry points; the routing and deploy docs now describe the script rather than
  manual host edits.

## Validation

- **Live denial probe:** `tools/cube-netprobe` (with the compatibility alias)
  reports `NETPROBE OK` on the 0.8.0 stack. The denied create scenario
  (`allow_internet=false`, `allow_out=[host]`) reached the host service but
  **not** `https://example.com/`, and the runtime-update scenario (open create,
  then `UpdateNetwork` deny with `allow_out=[host]`) also reached the host but
  not the internet. All sandboxes were destroyed.
- **Closed-policy run:** a conformance run under a new `[egress.closed]`
  policy reports `EGRESS: closed (internet=denied)` and `PHASE 1 ACCEPTANCE
  TEST: PASSED`, with `CleanupVerified=True remaining=0`. The worker log
  records `sandbox runtime network locked down ... egress.policy=closed` for a
  non-`cube_egress` harness; the excerpt is retained in the evidence.
- **Host check:** `cube-egress-configure.sh --check` passes on the live host
  (marks `0xCE000000/0xCF000000` mask `0xFF000000`, unit active, both scoped
  rules matching). `factory doctor` reports the same checks and a warning that
  the wrapper is still at the legacy path; it prints no `[ok]` line for that
  state.
- **Tests:** create-payload alias tests, policy-driven runtime lockdown tests,
  the remote/closed-policy rejection, the doctor egress tests and seven
  configure-script tests (broken, healthy, env precedence, mode exclusivity,
  idempotent apply, dry-run and fresh-host collision refusal) pass; full
  `go test ./...`, `go test -race` on the changed packages, `go vet`,
  `make lint` and shellcheck pass.

## Limits

- The closed-policy run's per-run probe reported `internet=UNKNOWN`: curl was
  present but timed out (`curl_rc=28`), and the probe classifies a timeout as
  undecided rather than blocked. The decisive denial evidence is the live
  netprobe (four scenarios), not that run's probe.
- The live host still selects the legacy wrapper path. `--apply` was validated
  against a disposable test root and the live script check, not executed on
  the host, because that needs root. Run
  `sudo ./deploy/cube/cube-egress-configure.sh --apply` once to migrate; until
  then `factory doctor` reports the warning above.
- Remote repositories under a closed policy are rejected rather than prepared
  with a separate setup policy. Operators must use a local/snapshot source or
  an open setup policy until that split exists.
- The create-field workaround is required until CubeAPI accepts camelCase on
  create. Re-run the live denial probe after every CubeSandbox server upgrade.
- Single-node VM validation only; Kubernetes and 24-hour soak gates remain
  open. The fix was not exercised on a second network type or template.
