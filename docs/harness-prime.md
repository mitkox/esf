# Prime Agent harness

ESF runs [Prime Agent](https://github.com/PrimeIntellect-ai/prime-agent) as an
opt-in, headless coding harness. The adapter depends only on the Prime CLI
contract; `go.mod` does not import the Prime source tree.

Select a configured Prime harness by name, for example:

```sh
factory run --agent prime-agent \
  --local-path /path/to/fixture --rev <sha> \
  --task 'change the greeting and update the test'
```

OpenCode remains the automatic default.

## Headless contract

ESF writes the task to a sandbox file and redirects stdin from it. It invokes
the installed binary with this fixed argument vector:

```text
prime-agent --print --mode json --offline --no-session \
  --provider <provider> --model <model> --thinking <level>
```

The task text never appears in argv. `--print` selects one-shot execution,
`--mode json` emits one JSON event per line, `--offline` suppresses startup
network operations, and `--no-session` prevents a persistent session from
crossing runs. ESF redirects Prime's JSONL stream to a sandbox file and keeps
only a bounded tail for evidence, so a long model turn cannot hit the
command-output cap or lose the terminal event.

The adapter considers the agent successful only when the process exits zero
and stdout contains an `agent_end` terminal event. An `error` event, a failed
`auto_retry_end`, a message with `stopReason: "error"`, or missing terminal
output fails the agent step even when the process exits zero. Deterministic
verification remains the authority on the change.

## Configuration

The complete Prime payload must be installed in the versioned Cube template:
the executable, `prime-agent-runtime/`, the bundled model catalog, and the
skills directory. The Python kernel must be prewarmed in the template because
the agent's only tool is a persistent Python REPL and the agent runs with
network egress denied. Set `kernel_python` to that interpreter.

```toml
[harnesses.prime-agent]
type = "prime"
binary = "/opt/esf/agents/prime-agent/prime-agent"
preinstalled = true
binary_sha256 = "57ae4ad4051857eead6c441a00b69b13dc8a4ec8fb9aab5ab1384bc35512fe38"
provider = "opencode-go"
base_url = "https://opencode.ai/zen/go/v1"
model = "deepseek-v4.1-flash"
thinking_level = "low"
kernel_python = "/opt/esf/agents/prime-agent/kernel/bin/python"
credential_mode = "cube_egress"
api_key_file = "/run/credentials/factory-worker.service/opencode-go"
timeout = "30m"
```

The example uses Prime's catalog endpoint for OpenCode Go
(`https://opencode.ai/zen/go/v1`). CubeEgress pins that exact host and path
prefix; a different gateway or path must come from the same operator profile.

`provider` is required and must be one of the Bearer-token providers Prime
ships: `opencode-go`, `opencode`, `openai`, `openrouter`, `deepseek`,
`prime-inference`, `fireworks`, `groq`, `cerebras`, `mistral`, `xai`, or
`zai`. The adapter maps the provider to the environment variable Prime reads:
`OPENCODE_API_KEY` for both OpenCode providers, `OPENAI_API_KEY` for OpenAI,
and so on. Anthropic-style providers are not accepted because their APIs use
`x-api-key` rather than the `Authorization: Bearer` header CubeEgress injects
for this harness.

`model` is required. It is operator policy, not sandbox state. A per-run
`--model` override is accepted after the same identifier validation; the
operator remains responsible for approving that model. `thinking_level` is one
of `off`, `minimal`, `low`, `medium`, `high`, `xhigh`, or `max`.

`binary_sha256` is mandatory. With `preinstalled = true`, ESF verifies the
template binary before writing configuration or invoking it, and records the
digest as the harness version in `run.json`. Development may set
`preinstalled = false` and provide a host path in `binary`; that path is copied
to `/usr/local/bin/prime-agent`, but only the executable is copied. Use that
mode only with a `kernel_python` that already contains `prime-agent-runtime`
and the bundled assets; production should preinstall the whole payload.

`kernel_python` is required. It must name the prewarmed interpreter that
already contains `prime-agent-runtime`; Prime cannot bootstrap a kernel inside
the deny-by-default agent sandbox.

## Template build

`deploy/cube/Dockerfile.prime-v1` extends an operator-selected, digest-pinned
ESF template with the pinned Prime archive, a pinned `uv`, and the prewarmed
kernel. The overlay creates
`/opt/esf/agents/prime-agent/kernel/bin/python` as the kernel entry point:

```sh
docker build --platform linux/amd64 \
  -f deploy/cube/Dockerfile.prime-v1 \
  --build-arg ESF_TEMPLATE_BASE=<registry>/<template>@sha256:<digest> \
  -t <registry>/esf-prime-template:candidate-v1 .
```

Publish the image, then create a new Cube template from its immutable digest
using the existing template runbook. Keep the existing template available as
the rollback target.
The local rc.4 build and five-agent acceptance record is in
[the Prime template qualification record](../release/qualification/prime-template-2026-12-06.md).

## Credentials and the model endpoint

`credential_mode = "cube_egress"` is the production mode. Choose exactly one
source:

- `api_key_file`: an absolute, owner-only file on the factory host.
- `api_key_env`: the name of a host worker environment variable.

The worker resolves the value after repository preparation and sends it only
to Cube's trusted control plane. CubeEgress injects
`Authorization: Bearer <secret>` on matching HTTPS `POST` requests to the
configured `base_url` host, path prefix, and port. Prime receives only
`cube-egress-managed-placeholder` in its provider variable. The real key never
enters the VM, argv, configuration files, Temporal payloads, or retained
evidence. `pass_env`, `provider_files`, and custom invocation fields are
rejected for this harness type.

The adapter writes a small `models.json` under `agent_dir` (default
`/workspace/.factory/prime/agent`) that overrides the provider's base URL with
the operator-configured gateway. This keeps Prime's built-in model metadata
while making CubeEgress match the actual request path. A named model resource
must resolve to the same provider and endpoint; the adapter rejects a mismatch
before the sandbox is allocated.

## Evidence

Prime's kernel Python checks the full JSONL stream for errors and a terminal
event. Invalid or incomplete records, records over 16 MiB and validation
taking more than 30 seconds fail the turn. The diagnostic files
`agent/stdout.log` and `agent/stderr.log` retain only the last 256 KiB each.
A tail can start partway through an event. The file `agent/result.json` records the
exit status, model, and command line. `run.json` records the harness name and
the observed binary digest. Prime's own session state is not factory evidence
and is destroyed with the sandbox.

The 0.10.8 payload is pinned by the release archive digest
`4d0ef734295b92b0929178862f549224ef8ad951f87f03fdae69a65ac893da56` and the
linux-amd64 binary digest
`57ae4ad4051857eead6c441a00b69b13dc8a4ec8fb9aab5ab1384bc35512fe38`.
Cube template and model-backed acceptance are separate qualification gates;
the rc.4 release note records what was actually run.
