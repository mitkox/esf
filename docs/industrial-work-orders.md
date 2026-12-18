# Industrial work orders

Use an order to turn several teams' signed requirements into one package
for review. A human authorizes the frozen specification. ESF dispatches its
work items and qualifies the assembled package. A human then attests that
exact candidate, requests changes or rejects it. A decision grants no
permission to publish, merge, deploy or release.

## Enroll one project

Start with a non-production repository. Drain earlier jobs and retire any
direct forge mapping for it. Add the same `orders.repositories` list to
**every** admission service and worker, including direct workers. Cover all
accessible mirrors and local aliases or remove their access. Keep the list
when switching off workers. Even `mode = "disabled"` protects listed sources
against legacy execution.

Merge these operator settings into a working [factory configuration](../factory.example.toml).
Use the `standard` policy and its `feature` work type from that example.
Keep the existing Cube, Temporal, hardening and harness sections. Tailor the
source allowlist to each worker role.

```toml
[repositories]
allowed = ["https://github.com/acme/api.git"]

[forge.github]
api_base_url = "https://api.github.com"
repository_permission = "write"

[orders]
repositories = ["https://github.com/acme/api.git"]
mode = "shadow"
queue = "factory-orders"
root = "/var/lib/esf/orders/private"
audit_root = "/var/lib/esf/order-audit/private"
policy_file = "/etc/esf/credentials/power.json"
public_key = "/etc/esf/credentials/journal-public.pem"
key_file = "/etc/esf/credentials/journal-private.pem"
permission_token_file = "/etc/esf/credentials/github-permissions"
```

This example is for the decision CLI. Use one trusted journal public key.
Create separate canonical storage directories with mode `0700` and retain
checkpoints independently. Use regular owner-only files for secrets and
the policy. Follow [worker deployment](order-deployment.md) to remove
credentials from each role. The execution worker must have neither
`key_file` nor `permission_token_file`.

Supply these services before their first use. ESF includes the clients.

- **Shadow planning** needs an approved non-root Cube template, a pinned
  planner and model, enabled egress probes, [signed network observations](order-isolation.md)
  and [enforced spending limits](order-meter.md). Provide the observer socket
  to the planning command as well as the execution worker.
- **Protected work** also needs a read-only source route, a configured
  harness, [package programs](order-programs.md), [review access](order-access.md)
  and the [Teams and proof gateways](order-decisions.md). Make the proof
  socket available where `challenge` and `decide` run. Restrict model
  credentials and private fixtures at the gateway by workload identity.
  Test access and denial from the actual template.

## Set the project policy

The following example illustrates the [policy fields](../internal/factory/order_input.go)
for a replay check. Add the project's other mandatory checks before use.
Replace all placeholders and example identities. Public keys in JSON use
standard base64 of the raw 32 Ed25519 public bytes. Use separate keys for
each team, the observer, console access and Teams events. Replace each
`sha256:<…>` with the full lowercase digest including its prefix. Run
the following adapter as the non-root agent in the execution template.
This example requires a site-provided program that accepts the task on
standard input, changes only the authorized paths in the current Git
directory and connects to the model through the external metered gateway.

```toml
[harnesses.order-agent]
type = "generic"
executable = "/opt/esf/order-agent"
args = ["--model", "{{model}}"]
model = "<approved model>"
prompt_mode = "stdin_file"
timeout = "15m"
```

Run `factory --config /etc/esf/execution.toml order harness-digest order-agent`.
Use the result for `HarnessDigest`. Set `AgentDigest` to the SHA-256 of
the executable inside the immutable template. ESF verifies it before
checkout. Keep the executable and its dependencies read-only.

Protected work uses this generic interface. The direct-run OpenCode profile
expects different credentials and home-directory access. The protected
worker does not use direct-run credential injection. Leave `binary`,
`binary_sha256`, `preinstalled`, `credential_mode`, `pass_env`, provider files,
keys, package installation and catalog staging unset. Keep credentials
and private fixtures outside the guest. The gateway must authenticate the
workload independently and enforce the approved model and spend limit.

```json
{
  "Project": "power", "WorkType": "feature", "Environment": "test",
  "RiskPolicy": "standard", "MaxRisk": "human-approval",
  "Teams": {
    "product": {"owner":"lead","requester":"pm","sponsor":"sponsor","public_key":"<team-key>","max_age_seconds":86400}
  },
  "Repositories": {
    "api": {"Source":"https://github.com/acme/api.git","Slug":"acme/api","Base":"<40 lowercase hex digits>"}
  },
  "ReadPublicKey": "<console-key>",
  "Approvals": {
    "Tenant":"<Teams tenant UUID>", "Conversation":"<Teams conversation ID>",
    "GatewayKey":"<Teams gateway key>", "ProofSocket":"/run/esf-proof/access.sock",
    "ReviewPath":"/decisions", "Start":{"owner":1}, "Final":{"review":1},
    "People":{
      "pm":{"Teams":"<pm-id>","GitHub":"acme-pm"},
      "sponsor":{"Teams":"<sponsor-id>","GitHub":"acme-sponsor"},
      "lead":{"Teams":"<owner-id>","GitHub":"acme-lead","Roles":["owner"]},
      "qa":{"Teams":"<reviewer-id>","GitHub":"acme-qa","Roles":["review"]}
    }
  },
  "ContextBytes": 65536, "MaxPlans": 5, "PlanningMicros": 500000,
  "Limits": {
    "LifetimeSeconds":14400, "Parallel":2, "Repairs":2, "MaxAttempts":3,
    "MaxCostMicros":4500000, "AttemptMicros":1000000, "VerificationMicros":500000
  },
  "Runtime": {
    "Template":"<Cube template ID>", "UID":1000, "TimeoutSeconds":900,
    "ControlURL":"https://control.example/health",
    "AllowOut":["control.example","github.com","model.example","lab.example"],
    "SocketPath":"/run/esf-observer/observer.sock",
    "ObserverKey":"<observer-key>", "PolicyDigest":"sha256:<effective-network-policy>",
    "Model":"<approved model>", "PromptVersion":"v1",
    "Harness":"order-agent", "HarnessDigest":"sha256:<harness>", "AgentDigest":"sha256:<agent>",
    "Planner":{"Path":"/opt/plan","Digest":"sha256:<planner>"},
    "Builder":{"Path":"/opt/build","Digest":"sha256:<builder>"},
    "Installer":{"Path":"/opt/install","Digest":"sha256:<installer>"},
    "Verifier":{"Path":"/opt/verify","Digest":"sha256:<verifier>"}
  },
  "Catalog": {
    "Items":{"storage":{"Repository":"api","Paths":["src/storage","tests/replay"]}},
    "Checks":{
      "replay":{"Mandatory":true,"PublicExpected":"one row per key","Expected":"A,B","Unit":"keys","FixtureDigest":"sha256:<replay>","ToolDigest":"sha256:<verifier>"},
      "sites":{"ReturnFor":"unique","Expected":"A:1,B:1","Unit":"site counts","FixtureDigest":"sha256:<sites>","ToolDigest":"sha256:<verifier>"}
    }
  },
  "Options":{"B":"sites"}
}
```

Register every team before importing. Map every requester and sponsor in
`People`. They and their linked aliases cannot vote. Give each source owner
an eligible start role for questions. Both quorums must satisfy the risk
minimum. A higher final risk can hold the package.

For human judgment add a check with `ManualRole` mapped to a final role
and a concrete `Rubric`. For a required criterion also supply `Expected`
and `Unit`, and mark it mandatory. Keep at least one mandatory automated
check. For a manual return use the approved `ReturnFor`, `ManualRole` and
`Rubric` in the catalog. In feedback use `Criterion` for that `ReturnFor`
value, include the role and rubric and omit `Option` and `Check`.

Budget in integer micro-USD. Each planning invocation consumes one of
`MaxPlans` (1–100) and has its own `PlanningMicros` ceiling. Only a new
signed input revision resets the planning count. For each grant allow for
all implementation attempts plus one `VerificationMicros` reservation per
package. ESF divides that reservation into three caps rounded down. Use at
least three micro-USD. The example funds three one-item generations.

## Import team input and evaluate the draft

Save the following unsigned export as `product.json` with mode `0600`.
Use stable source and statement IDs. Every later team revision increases
`revision`, retains `source` and sets `supersedes` to that team's last
accepted revision. Reuse the original signed file for a transport retry.

```json
{
  "version":1, "order":"meter", "project":"power", "team":"product",
  "source":"replay-spec", "revision":1, "supersedes":0,
  "owner":"lead", "requester":"pm", "sponsor":"sponsor",
  "classification":"private",
  "statements":[{"id":"unique","text":"After restart, replaying an event must leave one row per key.","mandatory":true}]
}
```

Sign on the team's host and transfer only the signed file over a private
channel. Repeat for each team under the same order ID.

```sh
umask 077
factory order sign-input product.json /etc/team/keys/product.pem > product.signed.json
```

On the trusted operator host, import each submission. Resolve any
`Missing` or `Stale` entries before planning.

```sh
umask 077
factory --config /etc/esf/factory.toml order import meter product.signed.json
factory --config /etc/esf/factory.toml order plan meter > draft.json
factory --config /etc/esf/factory.toml order show meter
```

The pinned planner reads one [JSON request](../internal/factory/order_planner.go)
from stdin. It receives statements by team, the public catalog, model and
prompt version, resolutions, revision reasons and active returns. Keep
secrets and hidden examples out of all these inputs. The planner writes one
[proposal](../internal/spec/compiler.go) to stdout. For example, it could
produce this mapping for the statement above.

```json
{
  "Coverage":[{"Source":"product/unique","Kind":"requirement"}],
  "Criteria":[{
    "ID":"unique", "Requirement":"Keep one row per event key",
    "Given":"a persisted event", "When":"the same event replays after restart",
    "Expected":"one row per key", "Unit":"keys", "Check":"replay",
    "Sources":["product/unique"], "Items":["storage"]
  }],
  "Questions":[]
}
```

The planner must echo `PublicExpected` exactly. The coordinator substitutes
the private `Expected` for compilation and human review. Catalog items
fix the writable paths. Use `Depends` to order overlapping work and
`Requires` to match a dependency's `Provides` version. Review every source
disposition and example for meaning. A valid citation can still weaken a
requirement.

## Authorize, qualify and review

Successful shadow runs stay in `Draft`. To begin a protected pilot, use
`protected` consistently, start both [workers](order-deployment.md) and
run `order plan` again. Use the [decision commands](order-cli.md) for all
human responses. After a source owner resolves a question or asks for
revision, replan and inspect the resulting draft.

1. At `SpecReview`, compare the signed inputs to each criterion, item,
   scope, budget and verification profile. Confirm the right owners can
   inspect all proof. ESF dispatches the work when enough owners authorize it.
2. At `ArtifactReady`, inspect the subject digest, source patches, risk,
   installed package, SBOM, reproduction and recovery material. Compare
   expected and measured values, units, fixtures and raw proof for every
   criterion. Answer every assigned manual rubric. Export the candidate
   before returning it if a separate historical copy is needed.
3. For an explicit `return`, bind an answer like the following to the
   review challenge. Use a new ID for every correction.

```json
{"Feedback":[{"ID":"site-replay","Text":"Use option B and reconcile replay by site.","Criterion":"unique","Item":"storage","Option":"B","Check":"sites"}]}
```

The approved option names a check with `ReturnFor` set to the original
criterion ID. A covered return with remaining repairs reruns the affected
item and its dependents, then qualifies the whole replacement. Each active
return must pass again. Conflicting options or changes outside the mandate
reopen planning. Retiring a return requires a new scope with a reason and
start role under `Supersessions[order ID][original return receipt digest]`.
A fresh final decision must bind the replacement. After attestation,
[verify the export offline](order-cli.md#verify-the-reviewed-bytes-offline)
and compare the subject with an independently retained checkpoint.

## Settle V2 attempts

V2 settles each independent task on its own. One order can run several tasks in
parallel, but every attempt has a unique attempt ID, a lease bound to the
authorized order and task generation, the pinned repository base, the task's
allowed paths and its own cancellation handle. A retried admission recovers the
same attempt IDs instead of starting duplicate work.

`StageOrder` and `CaptureOrder` stay inside trusted staging. The worker receives
only the approved read-only projection and a bounded packet: objective,
approved reads and writes, public examples and their public expectations,
resolved choices, prior corrections and sanitized failures. Private expected
results, fixtures, tool
digests, trial inputs and proof credentials never enter the packet, an error or
a progress record. The worker proposes a change; the factory replays it against
the staged base, recaptures the delta and credits only a nonempty change inside
the allowed paths.

Credit also needs the bound packet digest, the verified observation and
confirmed cleanup. An empty patch is not work. A patch outside the allowed
paths, an unreadable or truncated result, a wrong packet, a missing observation
or unconfirmed cleanup is refused and recorded as a sanitized failure class.

A named blocker settles the attempt's usage, keeps every dependent waiting and
opens exactly one question. The answer returns as bounded guidance to a fresh
attempt. A sanitized failure also feeds the next attempt so it can choose
another tactic, and it never carries private expectations or fixtures.

Risk is decided on the cumulative captured paths before credit and again on the
combined change at assembly, including both sides of a rename. The decision
ignores product checks: a failing check cannot skip it and a passing check
cannot widen it. When the tier or required votes exceed the frozen grant, or the
policy cannot be determined, the attempt is held and earns no credit; the order
stops admitting work until the authorization is resolved. There is no automatic
repair from a risk hold.

A sample checkpoint is a typed observation effect, not a patch. It is produced
from confirmed prerequisite outputs through the operator-pinned probe and bound
to the producer tree, the approved fixture and the exact prerequisite digests.
Changing a producer retires the sample and the decision that approved it, so the
integration task waits for a fresh sample and a fresh owner response. V1 work
orders keep their existing execution and join behavior.

### V2 worker and flow wiring

V2 is deployed as three opt-in roles through `orders.v2Mode` (`disabled` by
default, or `shadow`, `protected` or `drain`):

- the **coordinator** runs `order v2 worker coordinator` on the V2 coordinator
  queue. It holds the journal signing key, permission token, policy/trust
  roots and shared read-only profile, registers `V2OrderWorkflow`,
  `V2AttemptWorkflow` and coordinator journal/lifecycle activities, and in
  `protected` mode wires the guarded attempt host (guarded Cube provider,
  pinned harness registry, admitted observer meter and authenticated provider
  guest inventory). The `V2FlowRunAttempt` activity claims the journal attempt,
  stages and executes it inside a disposable guard-created guest, meters it,
  settles from the signed final measurement and records the outcome; claim,
  bind and settlement remain coordinator journal transitions.
- the **execution** worker runs `order v2 worker execution` on the isolated V2
  execution queue. It is journal-free: it registers only the attempt workflow,
  holds no journal key, permission token, policy, profile, observer or socket
  capability, and cannot sign a transition, create a guest or read approved
  sources.
- the **verification** worker runs `order v2 worker verification` on the
  isolated V2 verification queue. It is journal-free and credential-free for
  application authority: it loads only its owner-only role config
  (`esf/order/verification/config/v2`), the shared read-only
  `orders.v2_profile_file` and its own Cube credentials, registers
  `V2VerificationQualify` and `V2VerificationTrial`, reads only its read-only
  digest input, writes only its separate output staging and claims single-use
  creation/metering rights through the narrow admission socket. It never seals
  a candidate or writes the journal; the coordinator verifies returned outputs
  and records/publishes only from verified results.

The chart renders the coordinator, execution and verification Deployments when
`orders.v2Mode` is non-disabled, with distinct queues, Secrets, claims,
profile/verification mounts, shared `orders.hostSocketRoot` sockets and
NetworkPolicies. The separate host services are the local operator gateway
(per-principal identity, sessions, signed actions, read-only console proxy and
gateway-hosted reviewer viewer), the read-only console, the local proof service
with a dedicated proof key and the allowlisted TLS trial relay. Reviewer trials
are asynchronous: the gateway starts a reviewer-bound grant through
`v2_trial_socket`, the workflow dispatches only an opaque digest job to the
verification queue, and the worker starts the pinned guest-side
`trial_client`/`trial_browser` runtime and template contract with signed
usage, cleanup and a sealed receipt. See
[order-deployment.md](order-deployment.md) and
[deploy/lab/README.md](../deploy/lab/README.md) for the full deployment
contract.

Projection materializes only the approved repository projection through the
configured repository provider; local fixtures register their repository paths
in `[repositories].local_paths`. An empty attempt seam is "not configured",
never "best effort", and any missing/mismatched profile or runtime pin fails
before a worker advertises work. Deterministic coverage lives in the
[production journey test](../internal/factory/order_v2_production_test.go) and
the [tagged Temporal test](../internal/factory/integration_test.go)
(`TestV2OrderTemporal`; it skips with an explicit gate when no Temporal service
is reachable and never claims a live pass). Those fixture tests are not a lab
qualification pass: the mandatory real-path gates are exercised and recorded
on the dedicated host as described in
[order-qualification.md](order-qualification.md).

## Monitor and roll back

[Poll for problems](order-cli.md#poll-for-problems) on each open order.
Track every page of the [console index](order-access.md) and inspect
`order show` for blockers, the last update, generation and reserved budget.
Alert on stalled queues, expiring decisions, denied access, missing proof,
exhausted limits, signature errors, open meter sessions or surviving Cubes.
Correlate private records with Temporal, gateway and observer logs. The
reservation count alone cannot establish actual spend.

If any control fails, pause admission and [stop and reconcile](order-cli.md#stop-and-reconcile)
each affected order. To withdraw the feature, leave orders held, drain all
attempts, stop the workers and snapshot both volumes. Set `mode = "disabled"`
while preserving the registry everywhere. Restore only compatible binaries
and verify checkpoints before reopening. Never start an older delivery
worker that ignores enrollment.

## Operate V2 records, health and restore

`[orders].v2_mode` defaults to `disabled`. With a non-disabled
`[orders].v2_mode` the chart renders the coordinator, execution and
verification workers and the operator uses the visible production commands:
`order v2 worker coordinator|execution|verification`, `order v2 dispatch`,
`order v2 scan`, `order v2 wake`, `order v2 stop`, `order v2 health`,
`order v2 cutover`, `order v2 restore`, `order v2 inventory`,
`order v2 reconcile-creation`, `order v2 reconcile-trial`,
`order v2 cleanup-guests`, package review/export commands and offline
`order v2 verify`, plus the `order gateway` serve/session/proof/trial family
and `order export`/`order verify`. The [CLI reference](order-cli.md) lists
their options.

The `order v2 health`, `restore` and `cutover` commands open the local V2
journal, so their `--config` file must be a local reader configuration with a
non-disabled `[orders].v2_mode` and explicit V2 queues. Commands with an empty
or `disabled` `v2_mode` fail with `V2 work orders disabled`. See the
[example reader configuration](order-deployment.md#monitor-v2-orders).

Run the health probe from a trusted scheduler with a read-only configuration:

```sh
factory --config /etc/esf/v2-reader.toml order v2 health ORDER 45m --authority-window 2h
factory --config /etc/esf/v2-reader.toml order v2 health ORDER 45m --guests guests.json
```

The JSON contains the stage, mode, timestamps, counts and alert codes only; it
never carries prompts, people, account names, leases, guest identities or raw
evidence. The `--guests` inventory must be a regular, non-symlinked, owner-only
file (`chmod 600`) produced from authenticated provider inventory. It exits
nonzero whenever an alert remains. Route `stale_dispatch`,
`notification_dropped` and `observer_stalled` separately: a stale start request
needs workflow recovery, an unacknowledged invitation needs redelivery, and a
stalled observer needs the signed final bill. Block admission on
`inventory_mismatch`, `budget_unavailable`, `budget_unbalanced`,
`charges_unknown`, `orphan_lease` or any guest alert, and keep the order held
until the private record is reconciled. A healthy probe grants no authority.

Before restoring V2 records, drain/fence protected admission, stop the
coordinator/execution/verification workers, reconcile the authenticated Cube
inventory and snapshot both order volumes together with Temporal state,
configuration, public keys and host service configuration using
`deploy/lab/backup.sh`; validate and run the dry-run restore check with
admission closed using `deploy/lab/restore-check.sh`. Capture the baseline from
the fenced state and keep it outside the snapshots:

```sh
umask 077
factory --config /etc/esf/v2-reader.toml order v2 restore baseline > order-baseline.json
chmod 600 order-baseline.json
factory --config /etc/esf/v2-reader.toml order v2 restore check order-baseline.json --guests guests.json
```

Both commands use a read-only desk. The baseline and the `--guests` inventory
must be regular, non-symlinked, owner-only files (`chmod 600`). `restore check`
compares order anchors, balances, grants and owned guests. It reports a missing
order separately from an older decision or grant, and exits nonzero unless
everything matches or advanced beyond the baseline. Reconcile every mismatch
and revalidate current human authority before reopening admission. Restore and
replay alone never recreate an expired authorization.

Lab qualification is a separate mandatory-gate exercise on the dedicated host:
`scripts/esf-v2-lab-qualification.sh --dry-run` is only a repository/CI
preflight and always reports `not passed` with protected admission closed.
Only a retained dedicated-host batch recorded with
[v2-lab-qualification.md](v2-lab-qualification.md) and every mandatory
real-path gate passing in `scripts/esf-v2-lab-qualification.sh --record` yields
`pass`. Missing, failed or unproven gates keep the result not passed and
protected admission closed; legitimate deferrals are listed separately and
full ESF 1.0 release qualification remains out of scope. See
[order-qualification.md](order-qualification.md).
