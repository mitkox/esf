# Prime template qualification — 2026-12-06

This record covers the local, single-node Prime template used for the
v1.0.0-rc.4 agent matrix. It is not a production qualification.

The template extends the rc.4 native+Pi image with the complete Prime Agent
0.10.5 Rust payload, `uv` 0.13.13, and a prewarmed Python 3.11.18 kernel. The
kernel includes the bundled `prime-agent-runtime` and every Python skill
package, so Prime does not need to bootstrap inside the network-denied agent
sandbox.

| Item | Value |
|---|---|
| Source commit | `f7da2802` |
| Recipe | `deploy/cube/Dockerfile.prime-v1` |
| Base image | `127.0.0.1:32001/esf-native-pi@sha256:1e6a263e6888e327862af64f3e4db02bc86b119f03ac2373118dd3feff447f88` |
| Template image | `127.0.0.1:32001/esf-native-pi-prime@sha256:82b45dfa2f5bf9377c3440a89466b4390e93d08cb2c4536d5efcc94bf6974389` |
| Cube template | `tpl-6e109be741a04d0bbd3db6af` (`esf-rc4-native-pi-prime-20261206b`) |
| Prime archive | `b9f653f4c32e83a2270f0b52edea6a72c7bdbd1f7b5c3e64c55e75157094f3b3` |
| Prime binary | `610d957b4d5e8ff198e3b73eab85f3865fd1fccaf3483b825e130f06b2464da3` |
| Kernel Python | `/opt/esf/agents/prime-agent/kernel/bin/python` |

## Verification

`factory agents verify` matched the template digests for `claude`, `codex`,
`opencode2`, `pi-durable` and `prime-agent`, and the Pi runtime self-check
passed. The Prime kernel imported its bundled runtime and the `edit`, `goal`,
`compact`, `refine`, `agent_message` and `attach_image` skills.

Model-backed acceptance used the disposable e2e repository and the task
`Change the greeting from "hello" to "hello factory". Update the tests
appropriately so they pass.` on template `tpl-6e109be741a04d0bbd3db6af`.
Every run finished `SUCCEEDED`, with `AGENT RESULT: SUCCESS`, passing
deterministic verification and zero remaining sandboxes.

| Agent | Run | Version |
|---|---|---|
| `prime-agent` | `run-e46cc69205970801a5854d8f` | Prime 0.10.5 |
| `pi-durable` | `run-57d68127fd028d18dbc5ec7b` | Pi Durable 1.8.0 |
| `opencode2` | `run-5b7e9c1fe3fe74ea509137c2` | OpenCode 2.4.5 |
| `claude` | `run-79fbd243f7db6052166eb5b9` | Claude Code 2.1.337 |
| `codex` | `run-1bfa7cbf7bdb14a56e55a1a7` | Codex CLI 0.174.0 |

The machine-readable record is
[template-build.json](evidence/prime-template-2026-12-06/template-build.json);
the acceptance rows are in
[acceptance.json](evidence/prime-template-2026-12-06/acceptance.json).

## Limits

This is one local Cube node with a locally pushed image. It does not qualify
the production image registry, Kubernetes lifecycle, multi-node distribution,
24-hour soak, backup/restore or upgrade/drain paths. The published
`v1.0.0-rc.4` tag predates this overlay recipe; the template is a local
operator artifact, not a release asset.
