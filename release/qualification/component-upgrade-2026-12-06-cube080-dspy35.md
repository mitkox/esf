# CubeSandbox 0.8.0 and DSPy 3.5 upgrade, 2026-12-06

This record covers follow-up #91's two blocked upgrades: the paired
CubeSandbox server and Go SDK move from 0.7.3 to 0.8.0, and DSPy moves from
3.4.1 to 3.5.0 with the removed experimental TypeSafe client replaced.

- **Baseline:** `origin/master` at `2b76aa0e0a859176edc5f675fd6977543458ec60`.
- **Frozen candidate:** `ff227cffb878cd8bfcd6e6aac0549890896ca1de`, tree
  `c4f152dfee2f55849a894845045991e6903515ee`.
- **Scope:** component upgrade only. No factory behavior, configuration
  schema, workflow contract or result schema changes.

Machine-readable evidence is in
`release/qualification/evidence/component-upgrade-2026-12-06-cube080-dspy35/`.

## CubeSandbox 0.8.0

- **Server:** the vendor one-click bundle
  `cube-sandbox-one-click-v0.8.0-amd64.tar.gz` (sha256 `06e0cce7…`) was
  installed with `--mode=upgrade`, which preserves `.one-click.env`, MySQL and
  the template data and writes a config backup under
  `/usr/local/services/cubetoolbox/.backup/`.
- **Verified versions:** `/usr/local/services/cubetoolbox/VERSION.txt` reports
  `v0.8.0-amd64`, commit `41748bb7`; `cubemastercli` is v0.8.0. CubeMaster,
  Cubelet, Cube API, CubeTemplateCenter and CubeOps are active; the proxy,
  lifecycle manager and egress containers run `v0.8.0`; the API health endpoint
  returns `ok`.
- **Go SDK:** `github.com/tencentcloud/CubeSandbox/sdk/go` v0.8.0. The
  0.8.0 create API reads `allowInternetAccess` directly, so the 0.7.2/0.7.3
  snake_case shim (`create_compat.go`) and its test were removed, and the
  netprobe's version flag went with it.

> **Correction (2026-12-06 follow-up):** that inference was wrong. CubeAPI v1's
> create decoder reads only the snake_case `allow_internet_access` field, so
> removing the shim dropped the denial and left denied sandboxes with public
> egress. The alias is restored unconditionally, runtime lockdown now applies
> to every default-deny policy rather than only `cube_egress` harnesses, and a
> live netprobe plus a closed-policy run cover the regression. See
> [the egress enforcement record](egress-enforcement-2026-12-06.md).
- **Template:** the image recipe is unchanged; a fresh template was created on
  the 0.8.0 TemplateCenter from the same digest-pinned image. Template
  `tpl-fadb0b212ff64bfd8356c215` (alias `esf-cube080-native-pi-20261206`, job
  `5d53b6de-…`, artifact sha256 `71259a4d…`) reports READY with DNS 1.1.1.1,
  ports 49999/49983 and the baked CubeEgress CA. The rc.3 template
  `tpl-574daa3d487e4ea28ab7661a` remains the rollback target.

### Egress regression and repair

The upgrade rewrote `/etc/cubeegress/l7-marks.conf` with the vendor defaults
and dropped the operator scoped wrapper, so the egress-net unit failed and the
first post-upgrade model run hung. The repair, recorded in
`egress-repair.json`:

- installed the updated `deploy/cube/cube-egress-net-init-scoped.sh` as
  `/usr/local/services/cubetoolbox/scripts/cube-egress/esf-net-init.sh`; it now
  accepts the 0.8.0 base-script name (`cube-egress-iptables-init.sh`) and the
  0.7.x name as a fallback;
- restored `CUBE_L7_MARK_HTTP=0xCE000000`, `CUBE_L7_MARK_HTTPS=0xCF000000`,
  `CUBE_L7_MARK_MASK=0xFF000000` and persisted `CUBE_EGRESS_NET_INIT` plus the
  marks in `.one-click.env` so later upgrades merge them;
- stopped egress, restarted Cubelet, started egress, and confirmed the two
  `iif cube-dev` table-100 rules (`0xcf/0xce`).

The repair required host root, which the agent sandbox does not have; it ran
through an explicitly authorized privileged container with the host
filesystem mounted. The same procedure is documented in
`docs/cube-local-routing.md` for future upgrades.

## DSPy 3.5.0

- `dspy.experimental.TypeSafe` and the `dspy[typesafe]` extra were removed in
  3.5. The intake now constructs `dspy.LM("typesafe:<model>", api_key=…,
  base_url=…)`, passing the factory base URL explicitly when set and keeping
  the bounded memory cache.
- Both tool pins moved to `dspy==3.5.0`; the lock dropped 44 packages
  (litellm, openai, typesafe-sdk and their transitive closure) and keeps
  `diskcache` with its documented advisory.
- The intake runtime was rebuilt at
  `.factory/runtimes/intake-20261206-3.15.2` on CPython 3.15.2 with the new
  lock; the factory config points at it.
- A live decision call against the TypeSafe/Jev endpoint returned typed
  evidence with the same serialized shape and no task text echoed.

## Validation

- `go test -race ./...`: pass.
- Python: intake 9/9, brief_lab 7/7, `uv pip check` clean.
- Inventory verifier passes; the embedded inventory is byte-identical.
- Cube suite on the frozen candidate: 15 compiled test binaries plus the two
  release checks, all 17 runs exit 0, **681 passing test records**, clean
  secret scan and zero remaining owned sandboxes.
- `factory doctor`, `factory agents verify` (six agents plus the Pi runtime
  self-check) and `make cube-smoke` (node v26.14.0, zero leaks) pass on
  `tpl-fadb0b212ff64bfd8356c215`; the command output and zero-sandbox state
  are retained in `runtime-validation.txt`.
- Conformance acceptance: `PHASE 1 ACCEPTANCE TEST: PASSED`
  (`run-f5ec25b7651339036c2554d1`), verified patch, clean behavior scan,
  zero leaks.
- **Model-backed acceptance:** `PHASE 1 ACCEPTANCE TEST: PASSED` with
  `FACTORY_AGENT=opencode2` on the opencode-go subscription model
  (`/opencode-go/deepseek-v4.1-flash`, `run-919718eec41447f7fefa2b51`),
  verified patch, gate tree hash unmodified, clean behavior scan, zero leaks.
- Security: govulncheck on the module graph and built binary reports no
  vulnerabilities; npm audit on the three graphs reports 0; pip-audit reports
  0 beyond the two documented `diskcache` ignores; trivy HIGH/CRITICAL reports
  0 on the template, runtime and intake images; gitleaks reports no findings on
  the exported 8.61 MB tree.

## Limits

- Single-node VM validation only; Kubernetes, 24-hour soak, performance,
  restore and replay gates from the GA list remain open.
- AI-assisted source security is still incomplete (`/opt/esf/agents` absent);
  deterministic scanning does not replace it.
- The runtime and intake images are local builds; per-image publication remains
  a manual workflow. Both were rebuilt and rescanned at commit `e19a73cf`
  (runtime `43d932cc…`, intake `ea64ae71…`) with zero HIGH/CRITICAL findings.
- No release tag was created for this change. It lands through the candidate PR
  and does not move the distribution version.
