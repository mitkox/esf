# ESF 1.0.0-rc.4 — agent lineup and post-rc.3 fixes

1.0.0-rc.4 is the next candidate after
[1.0.0-rc.3](release-v1.0.0-rc.3.md). It changes the configured agent lineup,
removes the Unreal adapter and template payload, adds a headless Prime Agent
harness, exposes the existing Pi harness as `pi-durable`, and carries the
post-rc.3 CubeSandbox 0.8.0, DSPy 3.5.0 and egress-enforcement work already
merged on `master`.

The binary, archive, chart, Python and image versions stay **1.0.0**; the
distribution tag is **v1.0.0-rc.4**. Runs produced by this build record
`factory_version = 1.0.0`. Production qualification remains incomplete.

## Agent lineup

The operator-facing model-backed harnesses are now:

| Harness | Type | Status |
|---|---|---|
| `opencode2` | `opencode` | Default; unchanged |
| `pi-durable` | `pi` | Pi Durable 1.8.0; renamed from `pi` |
| `prime-agent` | `prime` | New; Prime Agent 0.10.5, headless |
| `claude` | `claude` | Optional; unchanged |
| `codex` | `codex` | Optional; unchanged |

`unreal-agent` is removed: the adapter, tests, operator guide, demo script,
Cube template stage and release-inventory pin are gone. An operator config that
still names `[harnesses.unreal]` or passes `--agent unreal` now fails validation
or reports an unknown harness.

## Prime Agent

Prime runs in its print/JSON mode with the task on stdin:

```text
prime-agent --print --mode json --offline --no-session \
  --provider <provider> --model <model> --thinking <level>
```

The provider, model, endpoint and credential source are operator configuration;
the untrusted task text never enters argv. With
`credential_mode = "cube_egress"`, the real key stays in CubeEgress and the VM
receives only a placeholder in the provider's environment variable. The adapter
writes Prime's `models.json` with the configured gateway base URL so CubeEgress
can match the request, and it rejects a zero exit that lacks a successful
`agent_end` terminal event.

The full Prime payload and a prewarmed Python kernel must be present in the
versioned Cube template. `kernel_python` is required and points at that
interpreter; Prime cannot bootstrap a kernel inside the network-denied agent
sandbox. See
[the Prime harness guide](harness-prime.md).

Prime 0.10.5 is pinned by the linux-amd64 archive digest
`b9f653f4c32e83a2270f0b52edea6a72c7bdbd1f7b5c3e64c55e75157094f3b3` and the
runner binary digest
`610d957b4d5e8ff198e3b73eab85f3865fd1fccaf3483b825e130f06b2464da3`.

## Post-rc.3 fixes carried into rc.4

The rc.3 tag predates the CubeSandbox 0.8.0 and DSPy 3.5.0 upgrade and the
egress-enforcement repair. rc.4 includes them:

- CubeSandbox server and Go SDK move to 0.8.0, with the lifecycle and
  create-option compatibility fixes recorded in
  [the component record](../release/qualification/component-upgrade-2026-12-06-cube080-dspy35.md).
- The optional intake tool moves to DSPy 3.5.0 and the typesafe LM client.
- Host egress configuration is enforced at sandbox create and at runtime, and
  the setup-policy guard is keyed on the canonical repository kind. The
  evidence is in
  [the egress record](../release/qualification/egress-enforcement-2026-12-06.md).

## Validation

Run on 2026-12-06 against the local CubeSandbox host stack:

- `go test ./...` passed, including the new Prime adapter tests, the factory
  harness registry tests, credential-policy tests and the full existing Go
  suite.
- `go build ./...` passed.
- `factory config validate` passed with the rc.4 local configuration.
- `make cube-smoke` reported `CUBESANDBOX INTEGRATION OK`, Node 26.14.0 in the
  VM and zero leaked sandboxes.
- The Phase 1 acceptance run passed with `FACTORY_AGENT=conformance` (run
  `run-cf5c62a632f12f3419053a06`): a verified patch, a clean behaviour scan,
  unchanged gate integrity and no remaining sandboxes.

Model-backed Prime acceptance was **not** run: the rc.4 tree does not yet have
a Cube template containing the Prime payload and prewarmed kernel. That run is
the gate for claiming provider-path and credential-injection success. Cube 0.8.0
and Kubernetes deployment qualification also remain outstanding.

## Upgrade notes

- Remove any `[harnesses.unreal]` block and the
  `/opt/esf/agents/unreal-agent-runner` binary from existing configuration.
- Rename `[harnesses.pi]` to `[harnesses.pi-durable]`; the harness type stays
  `pi`. Update `--agent pi` invocations to `--agent pi-durable`.
- Add a `[harnesses.prime-agent]` block, install the full Prime 0.10.5 payload
  in the Cube template, prewarm its Python kernel, and set `kernel_python` and
  the pinned `binary_sha256`. The example in
  [the Prime harness guide](harness-prime.md) is the reference.
- Point `cube.template_id` at a template built with this tree. The main
  `deploy/cube/Dockerfile` now installs `envd` and OpenCode only; Prime, Pi and
  the native CLIs remain operator-provisioned overlays.
- No workflow contract or result schema migration is required. The harness
  registry and `run.json` shapes are unchanged.

The release-qualification record for rc.4 is intentionally not claimed here.
This candidate records local source, build, Cube smoke and conformance evidence;
the release workflow rebuilds and attests the distribution assets separately.

## Post-tag template addendum

After the `v1.0.0-rc.4` tag, the local operator built
`deploy/cube/Dockerfile.prime-v1` and created template
`tpl-6e109be741a04d0bbd3db6af` with the complete Prime 0.10.5 payload and
prewarmed Python kernel. Model-backed acceptance then passed for `prime-agent`,
`pi-durable`, `opencode2`, `claude` and `codex` with zero remaining sandboxes.
The evidence is in
[the Prime template qualification record](../release/qualification/prime-template-2026-12-06.md).
This is a post-tag local operator artifact; it does not change the published
rc.4 assets or their provenance.

## Forge-native change factory (unreleased branch candidate)

The `feat/forge-native-change-factory` branch adds the product phase after
rc.4: a change travels from a forge or tracker work item through deterministic
verification, operator risk policy, provider-verified approval, a verified
merge, a receipted deploy/rollback path and one signed evidence bundle that
verifies offline. It adds:

- a durable change lifecycle with a separate `factory-lifecycle` task queue and
  poller, with the existing verified run as its implementation activation;
- one intake normalization contract for the CLI, the schedule and the signed
  webhook (the webhook additionally needs a provider intake source adapter;
  this binary registers only the operator source);
- the GitHub reference delivery adapter, authenticated CI ingestion, a durable
  status-writeback outbox and a signed merge executor;
- a Microsoft Teams signed-card approval path;
- a generic receipted deploy/rollback adapter;
- signed Ed25519 change evidence, retention preview/apply, and a read-only
  lifecycle/deploy/evidence console plus CLI operator actions.

Every new surface is **disabled by default** and the direct `factory run`
contract is unchanged. The operator configuration schema stays at version 1;
the new sections are additive, and `factory config migrate` upgrades an older
file while preserving comments and values. The
[operator guide](operator-guide.md#enabling-the-lifecycle-end-to-end-disabled-by-default-rollout)
is the enablement path; the design is recorded in ADRs
[0010](adr/0010-change-lifecycle-and-shipping-authority.md)–[0013](adr/0013-signed-change-evidence.md).

### Validation recorded for this branch

This section claims local evidence only:

- `go build ./...` passed.
- `go test ./internal/factory/... ./cmd/factory/...` passed.
- `go vet ./internal/factory/... ./cmd/factory/...` and `gofmt` are clean.
- `factory config validate` accepts the updated `factory.example.toml` and
  rejects an unknown lifecycle/forge/deploy/policy/evidence field.
- `factory config migrate` upgrades a pre-schema configuration without
  dropping comments or values.
- `python3 scripts/verify-release-inventory.py` parses the updated example and
  passes.
- The lifecycle behaviour itself is covered by unit/workflow tests against fake
  forge, CI, Teams and deploy adapters. That is local plumbing evidence.

### Remaining blocker

The **live first-deployment acceptance has not been run**: this tree has no
live forge, CI, Teams or deploy credential, so no change has been deployed
through a real staging GitHub repository, Actions workflow and deploy target.
The phase is not complete until one low-risk change reaches `DEPLOYED` with an
offline-verified bundle. The fake-adapter lifecycle acceptance and local
conformance are not live proof, and this branch makes no production
qualification claim. The published `v1.0.0-rc.4` assets and tag are unchanged;
a separate release decision and qualification artifact are required for this
branch.
