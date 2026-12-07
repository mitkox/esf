# ESF — Engineering Software Factory

[![CI](https://github.com/mitkox/esf/actions/workflows/ci.yml/badge.svg)](https://github.com/mitkox/esf/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A self-hosted, forge-native software factory. A work item becomes a durable
change; the factory runs the coding agent in an isolated CubeSandbox microVM,
verifies the change with deterministic gates, applies operator risk policy and
provider-verified approval, merges, deploys and records the whole path in one
signed evidence bundle. Temporal coordinates the workflows and sandbox cleanup.

```text
Work item → change lifecycle → CubeSandbox → coding agent → verification
          → approval → merge → deploy → signed evidence bundle
```

ESF began as an independent fork of
[Machinist](https://github.com/owainlewis/machinist) by Owain Lewis. The
inherited CLI, local control plane and web UI were removed in 0.6.2; the
factory is now the only product surface. See [upstream history](docs/upstream.md).

## Features

- Named, operator-configured agent harnesses and repository policies.
- Opt-in [Claude Code and Codex CLI agents](docs/harness-claude-codex.md)
  with stdin prompts and CubeEgress credential support.
- Opt-in [Pi Durable harness candidate](docs/harness-pi.md) with bounded recovery
- Opt-in [headless Prime Agent harness](docs/harness-prime.md) with an
  operator-supplied model and CubeEgress-managed credential
  inside the same Cube microVM.
- Isolated execution in an existing CubeSandbox deployment.
- Deterministic verification gates; agent success alone is not factory success.
- Durable patches, logs, manifests, and verified cleanup outcomes.
- Forge-native change lifecycle: CLI and schedule intake plus a signed-webhook
  ingress boundary (the webhook needs a provider intake adapter; the CLI and
  schedule channels use the operator source), operator risk policy,
  provider-verified forge or Microsoft Teams approvals, a verified merge, a
  receipted deploy and rollback path, and one portable, offline-verifiable
  Ed25519-signed evidence bundle per terminal change.
- Configurable, disabled-by-default delivery adapters: GitHub pull requests,
  checks and merges, authenticated CI ingestion, durable status writeback, and
  a generic HTTP deploy target.
- Read-only enterprise console (`factory console`): overview dashboard, dispatch
  command composer, run evidence and patches, changes, review queue, security,
  operations, lifecycle/deploy/evidence views and redacted settings, with
  optional native TLS. All operator actions stay in the authenticated CLI.
- Temporal TLS/mTLS, API-key authentication, and optional encrypted payloads.
- Bounded execution, cancellation, and recovery after a lost create response.
- Defense in depth at execution time: a measured egress boundary, a behavior
  monitor that quarantines out-of-bounds runs, a documented agent stop signal,
  gate-integrity checking, and `factory cancel` / `halt` / `threats`.

This is actively developed software. Review the [validated behavior and
operational requirements](docs/production-readiness.md) before deployment.
ESF decides whether its merge gate is satisfied and records why; the forge, CI
system and deploy platform still execute. Merge, deploy, rollback and signed
evidence are disabled by default and enabled deliberately by operator
configuration. Production deploy enablement and promotion are follow-up work,
and local conformance evidence is not production qualification.
ESF 1.0.0-rc.4 is the current release candidate of 1.0.0: a production-oriented
candidate, not a production qualification. It removes the Unreal harness, adds
headless Prime Agent, exposes the Pi harness as `pi-durable`, and carries the
post-rc.3 CubeSandbox, DSPy and egress-enforcement fixes. The 1.0.0-rc.1
release removed the experimental Harness2 improvement proof of concept, so an
existing installation from before that release must drop the configuration
before upgrading. The enterprise console and production-TLS work build on the
[latest component refresh record](release/qualification/component-upgrade-2026-12-06.md).
Production qualification requires a matching, attested companion manifest for
its exact source and asset digests. The
[1.0.0-rc.4 release notes](docs/release-v1.0.0-rc.4.md) record the agent-lineup
change, validation and outstanding GA gates.

> **Upgrading:** the factory now refuses to start when an egress policy leaves
> public internet possible unless you set `hardening.acknowledge_open_egress =
> true`. This is deliberate; see [ADR 0007](docs/adr/0007-defense-in-depth.md).
> Run `factory doctor` to see the posture and every warning.

## Quick start

Requirements for v1.0.0-rc.4 development: Go 1.27.4, Node.js 26.14.0 (console,
agent and Pi packaging), Git, an existing CubeSandbox 0.8.0 deployment with a
READY template, and Temporal. Python tools use the frozen `uv.lock`; they are
optional. Docker Compose can run the included local Temporal stack.

```sh
git clone https://github.com/mitkox/esf.git
cd esf
mkdir -p bin
make build
./bin/factory init
```

Edit `factory.toml` with your Cube API endpoint, template, proxy address, agent
harness and verification profile. Configure narrowly scoped credentials locally.
Neither `factory.toml` nor `.env` belongs in Git.
The example uses placeholder production endpoints and paths. Set these to
your actual TLS-protected Cube and Temporal services, or loopback development
services, before running `factory config validate`.

The installer selects factory-only binary archives. Install pinned agent
binaries separately with `scripts/install-agents.sh`; `factory agents verify`
checks configured digests. The intake and Cube-template container images are
built and qualified separately.

For local Temporal:

```sh
cp deployments/dev/temporal/.env.example deployments/dev/temporal/.env
# Set a random database password in that .env file before starting.
make temporal-up
./bin/factory config validate
./bin/factory doctor
./bin/factory worker
```

In another terminal, submit a task for an allowed repository:

```sh
./bin/factory run \
  --repo https://github.com/your-org/your-repo \
  --rev FULL_COMMIT_SHA \
  --task "Describe the change and acceptance criteria" \
  --agent opencode2 \
  --verification default
```

The default profile expects repository-owned `build.sh` and `test.sh` scripts.
Configure gates appropriate to your project. Inspect results with
`factory status RUN_ID` and `factory logs RUN_ID`:

```sh
./bin/factory describe run RUN_ID       # manifest + conditions + inventory + audit
./bin/factory status RUN_ID --watch     # stream condition transitions
./bin/factory get changes               # durable work items and their spend
```

With `[review] enabled = true`, a run pauses after the gates report:

```sh
./bin/factory review RUN_ID --approve
./bin/factory review RUN_ID --reject --note "use the formal greeting"
./bin/factory run --change CHANGE_ID --parent-run RUN_ID ...   # rework activation
```

A run can also be submitted from a reviewed manifest:

```sh
./bin/factory apply -f run.toml
```

## Factory console

The read-only operator console is embedded in the factory binary and reads the
same durable evidence as the CLI. It never submits runs or approves reviews.

```sh
# Build the SPA once (Node.js), then the factory binary with it embedded:
make console-build

# Generate a read token (0600) and serve over HTTPS on loopback:
openssl rand -hex 32 > ~/.config/esf/console.token
chmod 600 ~/.config/esf/console.token
./bin/factory console \
  --listen 127.0.0.1:8443 \
  --read-token-file ~/.config/esf/console.token \
  --tls-cert-file ~/.config/esf/tls/console.crt \
  --tls-key-file ~/.config/esf/tls/console.key
```

Open `https://127.0.0.1:8443`, or terminate TLS in a reverse proxy such as
nginx or Tailscale. See the [console guide](docs/console.md) for tokens, TLS,
reverse-proxy examples, throttling and operator workflows.

## Documentation

| Guide | Purpose |
| --- | --- |
| [Factory overview](docs/FACTORY.md) | Workflow and components |
| [Factory console](docs/console.md) | Read-only operator dashboard: screens, tokens, TLS and deployment |
| [Operator guide](docs/operator-guide.md) | Harnesses, verification and troubleshooting |
| [Lifecycle enablement](docs/operator-guide.md#change-lifecycle) | Change lifecycle, forge/CI/Teams/deploy/evidence configuration and operator actions |
| [DSPy/Jev intake](docs/production-deployment.md#optional-dspyjev-intake-advisory) | Optional typed task advice and secure TypeSafe credential setup |
| [DSPy brief lab](tools/brief_lab/README.md) | Offline, evidence-scored implementation brief experiments |
| [Production deployment](docs/production-deployment.md) | Service setup, TLS, encryption and recovery |
| [Readiness review](docs/production-readiness.md) | Validation and operational requirements |
| [1.0.0-rc.4 release notes](docs/release-v1.0.0-rc.4.md) | Agent lineup, post-rc.3 fixes, forge-native local evidence, validation and upgrade notes |
| [Documentation index](docs/README.md) | All guides, harnesses and design records |
| [Architecture decisions](docs/adr/) | Design rationale, including lifecycle (0010), forge connector (0011), risk/approval (0012) and signed evidence (0013) |

## Development

```sh
make lint
make test
go test -race ./...
```

Integration tests require configured services; see the operator guide.
Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Report vulnerabilities privately through [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Original Machinist copyright and attribution are retained in the
license and [docs/upstream.md](docs/upstream.md).
