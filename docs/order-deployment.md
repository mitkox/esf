# Deploy protected work order workers

Work order workers are disabled by default. The [Helm chart](../deploy/helm/esf)
renders either the V1 coordinator and execution pair (`orders.v2Mode: disabled`,
the default) or, when an operator explicitly selects `shadow`, `protected` or
`drain`, one authoritative V2 coordinator, execution and verification
Deployment set. Each active role has its own ServiceAccount, NetworkPolicy,
queues, config/credential Secrets and claims. The order Deployments use the
qualified `factory` image and resource settings under `factory`; they never
receive the direct worker's storage or delivery Secrets.

The host-side local operator gateway, read-only console, local proof service
and lab trial relay, the shared private socket-root layout, the trial guest
template contract and backup/restore scripts are in
[`deploy/lab`](../deploy/lab/README.md). Chart rendering and shell/synthetic
fixture checks prove the rendered contract and refusal cases only. They do not
prove effective permissions, storage/CNI enforcement, real Temporal/Cube
behavior, real program pins, a real reviewer browser trial or a real backup/
restore. Those are mandatory site gates recorded by unit U11; lab
qualification is not a statement of full ESF 1.0 release qualification.

The default chart values keep V2 inactive even when the V1 order workers run:
`orders.v2Mode: disabled`, `orders.proofKeyMode: dedicated`, no V2 claims,
profile Secret, socket root or verification resources. An existing V1
installation upgrades without new claims, credentials, sockets or queues: the
V1 execution worker keeps `orders.execution.observerClaim` mounted read-only at
`/run/esf-observer`, its writable project subpaths and its Cube/source egress.
The chart renders the V1 path byte-compatible with the default chart before V2
deployment existed.

## Activation and worker roles

`[orders].v2_mode` (chart `orders.v2Mode`) is empty or `disabled` for a V1
installation. The validated V2 activation rows are:

| `v2Mode` | New orders | Protected dispatch | Decisions | Runtime behavior |
| --- | --- | --- | --- | --- |
| `disabled` (default) | No | No | No | V1 coordinator and execution workers only; no V2 pod, queue or mount. |
| `shadow` | Yes | No | Yes | Planning/draft work only under budget/cutover gates; no protected attempts, qualification guests or trials. |
| `protected` | Yes | Yes | Yes | Authorized protected attempts, qualification and reviewer trials under grants. |
| `drain` | No | No | Yes | Refuses new orders/effects while serving active decisions, cleanup, reconciliation and exports. |

`Config.V2Queues` derives and validates the three distinct V2 queues: an empty
`v2_queue` derives `<orders.queue>-v2`, an empty `v2_execution_queue` derives
`<v2_coordinator_queue>-execution`, and an empty `v2_verification_queue`
derives `<v2_coordinator_queue>-verification`. Explicit names override the
defaults. The coordinator, execution and verification queues must differ from
each other and from the V1 queues, the factory queue and the lifecycle queue;
the chart applies the same derivation and collision checks and fails the
render on a collision or invalid identifier.

The chart renders exactly three order Deployments for a non-disabled activation
row:

| Role | Command | Queue | Authority and mounts |
| --- | --- | --- | --- |
| Coordinator | `factory --config /etc/esf/factory.toml order v2 worker coordinator` | V2 coordinator queue | Holds the journal signing key, permission token, policy/trust roots and profile; registers `V2OrderWorkflow`, `V2AttemptWorkflow` and coordinator journal/lifecycle activities; wires the guarded protected attempt host (guarded Cube provider, admitted observer meter and authenticated provider guest inventory) only for `protected` mode; serves configured `v2_command_socket`, `v2_admission_socket` and `v2_trial_socket`, and pins `v2_trial_relay` into grants; runs the periodic start scan. Mounts journal data/audit read-write, profile read-only, observer/source read-only, verification input read-write, output staging read-only and the shared command/proof/admission/trial socket subdirectories. |
| Execution | `factory --config /etc/esf/factory.toml order v2 worker execution` | V2 execution queue | Journal-free role: registers only the attempt workflow, rejects the journal signing key and permission token, and holds no observer, profile, source, verification input/output, host socket or Cube/observer capability. Mounts only its own config/credentials and read-only data/audit roots (needed for startup root validation). No V1 `observerClaim` is mounted; `orders.execution.observerClaim` is rejected when V2 is active. |
| Verification | `factory --config /etc/esf/factory.toml order v2 worker verification` | V2 verification queue | Journal-free role. Loads only its minimal role config (`orders.v2_verification_config_file`), the shared read-only `orders.v2_profile_file` (no operator/provider/coordinator/journal or gateway credentials; the optional bounded `trial.identity` lab test credential is the profile's only exception) and its own Cube credentials; rejects journal data/audit, command/proof socket, model/harness, policy and gateway authority before registering a poller. Registers qualification/trial activities on the verification queue, reads its read-only digest input, writes only its separate output staging, claims single-use creation/metering rights through the narrow admission socket and meters through the observer socket. It never seals a candidate or writes the journal; the coordinator verifies returned outputs and settles only signed measurements. |

The V1 worker commands remain `factory order worker coordinator|execution`
(with `orders.v2Mode: disabled` they run the V1 roles only; `RunOrderWorkerGroup`
also routes to V2 when an activation row is active, but the chart's V2
Deployments call `order v2 worker` explicitly so one pod serves one role).
`factory order v2 worker coordinator|execution|verification`, `factory order
worker coordinator|execution`, and the `order v2` controls (`dispatch`, `scan`,
`wake`, `stop`, `health`, `restore`, cutover, inventory and reconciliation) are
production commands.

Never start a V2 worker against V1 storage or an active V1 order. A V1
protected installation uses `orders.v2Mode: disabled`; enabling V2 on a
project is an explicit, validated deployment and operator decision.

## Chart values for a V2 lab activation

Use the following values as a starting point for a dedicated single-node lab
host. Supply `factory.image.digest` and direct/lifecycle settings separately,
or set `factory.enabled: false` for a release containing only order workers.
Replace example resource names with existing Secrets/claims in the release
namespace. `orders.proofKeyMode` defaults to and must remain `dedicated`; the
chart refuses `legacy-read`, empty or invalid values and holds no proof key
material. V2-only values (`v2Queue`/queue names, `v2ProfileSecret`,
`hostSocketRoot`, coordinator V2 claims/relay egress, verification settings)
are rejected while `orders.v2Mode` is `disabled`.

```yaml
orders:
  enabled: true
  v2Mode: protected
  proofKeyMode: dedicated
  project: power
  taskQueue: protected                 # V1 queue; V1 execution appends -execution
  v2Queue: protected-v2                # empty derives <taskQueue>-v2
  v2ExecutionQueue: protected-v2-execution
  v2VerificationQueue: protected-v2-verification
  v2ProfileSecret: power-v2-profile    # key v2-profile.json; no operator creds except optional trial.identity
  hostSocketRoot: /run/esf-v2          # absolute canonical same-node path
  nodeHostname: lab-node-a
  dataClaim: power-orders
  auditClaim: power-audit
  coordinator:
    configSecret: power-coordinator-config
    credentialSecret: power-coordinator-credentials
    observerClaim: power-coordinator-observer
    sourceClaim: power-approved-sources
    egress:
      - {cidr: 192.0.2.10/32, ports: [7233]}  # Temporal/Cube control/GitHub facts as required
    relayEgress:
      - {cidr: 192.0.2.20/32, ports: [443]}   # private trial relay only
  execution:
    configSecret: power-execution-config
    credentialSecret: power-execution-credentials
    observerClaim: ""                  # V1-only; rejected when V2 is active
    egress:
      - {cidr: 192.0.2.10/32, ports: [7233]}  # Temporal only
  verification:
    configSecret: power-verification-config
    credentialSecret: power-verification-credentials
    inputClaim: power-verification-input
    outputClaim: power-verification-output
    observerClaim: power-verification-observer
    egress:
      - {cidr: 192.0.2.10/32, ports: [7233]}  # Temporal and Cube control/data as required
```

The chart requires every active role's `configSecret` and `credentialSecret`
to be non-empty and distinct from each other and from every factory Secret;
`orders.v2ProfileSecret` must be a distinct Secret as well. Claims must be
non-empty and distinct from one another and from factory storage:
`dataClaim`, `auditClaim`, `coordinator.observerClaim`,
`coordinator.sourceClaim`, `verification.inputClaim`,
`verification.outputClaim` and `verification.observerClaim`. Missing, shared
or colliding queues, Secrets or claims fail the render. An empty
`orders.taskQueue` and invalid project/queue identifiers fail. `orders.enabled:
false` with a non-disabled `v2Mode` fails, and `orders.enabled: false` stays the
direct worker. Existing V1 requirement that `orders.execution.observerClaim` is
present, non-empty and distinct remains for `v2Mode: disabled`.

### Secret and profile contents

The chart mounts Secrets; it cannot read or prove their contents. The operator
must supply owner-only files with only the authority each role needs:

- **Coordinator config/credentials**: config Secret `factory.toml` with
  `[temporal]` connection and `[orders]` fields including `mode = "disabled"`
  (or the V1 mode only when intentionally running both paths), enrolled
  `repositories`, `policy_file`, `public_key`, `root`, `audit_root`, `key_file`,
  `permission_token_file`, `v2_mode`, the three V2 queues,
  `v2_command_socket = "<hostSocketRoot>/command/command.sock"`,
  `v2_admission_socket = "<hostSocketRoot>/admission/admission.sock"`,
  `v2_profile_file = "/etc/esf/v2-profile.json"`,
  `v2_verification_config_file = "/etc/esf/credentials/v2-verification.json"`,
  `v2_verification_input_dir = "/var/lib/esf/verification/input"`,
  `v2_verification_output_dir = "/var/lib/esf/verification/output"`,
  `v2_trial_socket = "<hostSocketRoot>/trial/trial.sock"` and
  `v2_trial_relay = "relay.lab.example:7443"` (a canonical `host:port`, no
  scheme; it must appear verbatim in the profile's `trial.allow_out` and the
  host relay's `allowed_relays`). The coordinator trial socket must be inside a
  canonical private `0700` directory (`<hostSocketRoot>/trial`); omitting
  either trial field leaves the trial path unavailable/fail-closed.
  Keep merge/deploy/publication/identity/Teams credentials and the direct
  worker's `[forge]`/`[lifecycle]`/`[evidence]` delivery capabilities out of
  every order worker config. The credential Secret stages separate owner-only
  files for the policy, trusted journal public key, journal signing key and
  permission token under `/etc/esf/credentials`. In the policy JSON the
  approvals select `proof_key_mode`/`ProofKeyMode: "dedicated"`, a base64
  32-byte Ed25519 `proof_key`/`ProofKey` matching the proof service's
  `proof_key_file` and distinct from `ReadPublicKey`, and
  `ProofSocket = "<hostSocketRoot>/proof/proof.sock"`.
- **V2 operator profile (no operator/provider/coordinator/journal/gateway credentials; optional bounded `trial.identity` lab test credential excepted)** (`orders.v2ProfileSecret`, key
  `v2-profile.json`): schema `esf/order/profile/v2`, version 1. A restricted
  init container stages the read-only profile Secret into an owner-only regular
  file in a bounded memory volume (the profile reader requires mode with no
  group/other access), and the coordinator and verification workers mount only
  that staged copy read-only at `/etc/esf/v2-profile.json`. It contains no
  operator, provider, coordinator, journal or gateway credentials and is the
  sole source of truth for V2 program
  pins and runtime policy inputs: pinned repository bases and read/write
  paths, interfaces, check families, people/role seats, capability owner,
  limits, budget, risk ladder, program pins for planning/feedback, builder,
  installer, verifier, observer, sanitizer, and the guest-side trial
  `trial_client` and `trial_browser` (`programs.trial_client` and
  `programs.trial_browser`), the approved `trial.md` program pin (path and
  digest), and the trial guest template contract (`trial.template`,
  `trial.timeout_seconds`, `trial.allow_out`, `trial.immutable`, `trial.origin`,
  `trial.idle_seconds`, `trial.max_minutes`, `trial.allowed_inputs`,
  `trial.fixtures`, `trial.assignments` and `trial.verification`). The template
  contract names the qualified guest template, timeout, outbound allowlist,
  immutable `/opt/` program pins including the guest-side trial browser/client,
  so the relay has a pinned guest runtime as well as the gateway-hosted reviewer
  viewer. `trial.allow_out` must include the coordinator's `v2_trial_relay`;
  `trial.origin` is an HTTPS origin with no path/query/fragment/userinfo and
  must equal the relay `allowed_origins` entry; `trial.idle_seconds` must not
  exceed `trial.timeout_seconds`; each `trial.allowed_inputs` entry is a pinned
  `sha256:<64 hex>` digest; and `trial.verification` requires
  `verify_digests`/`require_cleanup`/`require_signed_usage` with
  `max_sessions` between 1 and 16. The verification worker validates its own
  role config (including matching `template`, `timeout_seconds` and
  `allow_out`) against the shared profile and queue. With the split egress
  fields configured, the role `allow_out` mirrors
  `trial.allow_out_qualification` (not `trial.allow_out`); without them it
  mirrors `trial.allow_out` as before. Legacy `OrderRuntime` pins, if populated,
  must exactly equal the profile pins and never replace a missing profile pin.

  The profile also carries the additive indOS guest-boundary fields. The
  split egress fields `trial.allow_out_qualification`,
  `trial.allow_out_planning`, `trial.allow_out_execution` and
  `trial.fixture_allow_out` are all-or-nothing and validated at Cube host
  granularity: wildcard, URL, path or malformed entries fail closed, trial
  guests keep only the candidate, Keycloak, slice database and relay
  destinations, qualification builder/target guests exclude the fixture
  service while verifier/capture guests include it, planning guests reach only
  one validated single-host model gateway destination, execution attempts
  reach the model gateway and the database endpoint hosts derived from the
  pinned manifests (attempt-open rejects candidate/Keycloak/relay overlap and
  fails closed without a database endpoint), and a fixture host that overlaps
  a trial, planning or execution host fails profile validation. Legacy
  profiles keep relay-only trial egress. The
  optional `trial.identity` object (`username`, `password`, `role`, optional
  `realm`/`client_id`, `ttl_seconds`) pins the short-lived trial-scoped test
  identity delivered to the trial guest before the browser harness runs; its
  password never enters the trial job, launch manifest or logs. This bounded
  lab test credential is the only credential-like value the profile may carry;
  reviewer, coordinator and gateway secrets never belong in it. The optional
  `environment` object pins one owner-only slice environment manifest
  (`environment.manifest`) or one per slice (`environment.manifests`) and
  optional attempt-view prefixes (`environment.attempt`); the manifest bytes
  are delivered to target, verifier, capture and trial guests, and an
  attempt-specific view is written only to execution-attempt guests at
  `/run/esf/attempt/environment.json`. The planning grant is signed by the
  coordinator and written to the planning guest at
  `/run/esf/planning/grant.json`. A profile without these fields keeps the
  previous behavior and old profile fixtures remain valid. See
  [order-isolation.md](order-isolation.md) for the guest-class allowlist and
  guest-local file contracts.
- **Execution config/credentials**: `factory.toml` with only `[temporal]` and
  the V1 enrollment/policy/trust-root fields needed for read-only preflight
  (`repositories`, `policy_file`, `public_key`, `root`, `audit_root`), the V2
  mode and queues, with no `key_file`, `permission_token_file`, profile path,
  socket path, Cube/model/harness or delivery fields. Its credential Secret
  stages only the policy and trusted journal public key; it must not contain
  the coordinator journal key or permission token. The chart does not mount
  the profile, observer, input/output or socket root into execution.
- **Verification config/credentials**: config Secret is a minimal
  `factory.toml` carrying `[temporal]` and `[orders]` with `v2_mode`, the three
  queues, `v2_profile_file = "/etc/esf/v2-profile.json"` and
  `v2_verification_config_file = "/etc/esf/credentials/v2-verification.json"`;
  it carries no policy file, journal root/key, permission token, model/harness,
  gateway/proof socket, lifecycle/forge/evidence/identity/deploy/intake
  authority. Its credential Secret stages `v2-verification.json` (schema
  `esf/order/verification/config/v2`, version 1: project, verification queue,
  template, timeout_seconds, allow_out, optional read-only sources,
  observer_socket, admission_socket, optional profile_file agreeing with the
  coordinator path, input_dir, output_dir and its own Cube API endpoint/key)
  owner-only at `/etc/esf/credentials`. It must not contain journal data/audit,
  command/proof/trial socket paths, model/harness, policy or gateway secrets.
  See [`deploy/lab/README.md`](../deploy/lab/README.md) for a complete JSON
  example and the operator gateway/proof/console/relay examples.

The chart mounts claims at fixed paths matching that contract:

| Mount | Coordinator | Execution | Verification |
| --- | --- | --- | --- |
| `/etc/esf/factory.toml` (config Secret) | read-only | read-only | read-only |
| `/etc/esf/credentials` (staged credentials Secret) | read-only | read-only | read-only |
| `/etc/esf/v2-profile.json` (staged from `v2-profile.json`) | read-only | — | read-only |
| `/var/lib/esf/orders` (`dataClaim`) | read-write | read-only | — |
| `/var/lib/esf/order-audit` (`auditClaim`) | read-write | read-only | — |
| `/run/esf-observer` (role observer claim) | read-only | — (V1-only claim refused) | read-only |
| `/var/lib/esf/sources` (`coordinator.sourceClaim`) | read-only | — | — |
| `/var/lib/esf/verification/input` (`verification.inputClaim`) | read-write | — | read-only |
| `/var/lib/esf/verification/output` (`verification.outputClaim`) | read-only | — | read-write |
| `<hostSocketRoot>/command` | read-write | — | — |
| `<hostSocketRoot>/proof` | read-only | — | — |
| `<hostSocketRoot>/admission` | read-write | — | read-only |
| `<hostSocketRoot>/trial` | read-write | — | — |

The coordinator materializes the sealed qualification job manifest and
digest-addressed input blobs into the input claim and imports verified results
from the output staging claim; verification never receives journal data/audit,
the coordinator command/proof sockets, policy Secrets or model credentials.
Execution only reads its own config/credentials and the read-only data/audit
roots; any writable V2 data subpath on execution is not rendered.

### Shared host socket root and NetworkPolicies

`orders.hostSocketRoot` is required for non-disabled V2 rows and rendered as
`hostPath` `{type: Directory}` volumes at the same absolute paths in the
containers. It is for the dedicated single-node lab host only; `hostPath`
volumes do not support multi-node operation. Pre-create the root and
subdirectories on the host with the modes and owners documented in
[`deploy/lab/README.md`](../deploy/lab/README.md):

- `<root>`: `0750 esf-v2:esf-operators` (service and operator group traverse);
- `<root>/command`, `<root>/proof`, `<root>/admission`, `<root>/trial`:
  `0700 esf-v2:esf-v2`; coordinator creates `command.sock` and `admission.sock`
  at mode `0600`; proof service creates `proof.sock` at mode `0600`; coordinator
  creates `trial.sock` (`v2_trial_socket`) at mode `0600`, used by the gateway
  and trial relay;
- `<root>/operator`: `0750 esf-v2:esf-operators`; gateway creates
  `operator.sock` at mode `0660`, group `esf-operators` (GID 2000).

The chart coordinator mounts `command`, `admission` and `trial` read-write and
`proof` read-only; verification mounts only `admission` read-only. The host
gateway unit reads `/run/esf-v2/command` and `/run/esf-v2/trial` read-only; the
relay unit reads `/run/esf-v2/trial` read-only. Human operators never connect
to the coordinator command, trial, proof or admission socket;
the host gateway authenticates each local person over the group-owned operator
socket using per-operator UIDs/accounts mapped through the owner-only registry,
and reaches the coordinator only through the private command and trial sockets with
same-service-UID peer credentials. Do not run multiple worker replicas or
shared OS identities for different people.

Each order Deployment has its own NetworkPolicy with `policyTypes: [Ingress,
Egress]` and `ingress: []` (no inbound access). Egress allows only cluster DNS
plus the explicit `egress` entries for that role (Temporal; Cube control/data
as required; GitHub permission facts; approved sources only where the chart
mounts a source claim). `coordinator.relayEgress` is separate and rendered only
on the coordinator's policy for the private trial relay destinations; it never
accepts a source or control origin. Execution carries only the egress the
operator puts in `execution.egress` (Temporal), verification only its own
`verification.egress`; no role inherits factory or other-role destinations.
No worker Service or Ingress is rendered. The CNI and site firewall must
actually enforce these policies; rendering is not enforcement.

The V1 `networkPolicy.yaml` direct worker policy and per-role V1 policies keep
their existing deny-ingress and egress behavior, including the V1 execution
Cube/source destinations and the V1 coordinator's lack of observer/socket
mounts.

## Host services, identities and trial runtime

The host services are separate systemd unit examples in [`deploy/lab`](../deploy/lab/README.md)
using owner-only `/etc/esf/v2` configuration and the shared
`orders.hostSocketRoot`:

- **Read-only console** (`esf-v2-console.service`): `factory --config
  /etc/esf/v2/console.toml console --listen 127.0.0.1:7331
  --read-token-file /etc/esf/v2/console.token --tls-cert-file ...
  --tls-key-file ...`; loopback HTTPS with a console bearer, serves the
  read-only order index/team projection/artifact endpoints and no mutating
  route; opens the journal/audit roots read-only and never writes order state.
- **Local operator gateway** (`esf-v2-gateway.service`): `factory order gateway
  serve /etc/esf/v2/gateway.json`; holds intake/decision/read private keys
  outside ESF, binds loopback TLS or an explicitly TLS-configured browser
  address, serves the group-owned operator socket (`0660`, `operator_gid`) and
  proxies read-only console reads with fresh head/projection/subject-bound
  assertions. Its owner-only JSON config names `coordinator_socket`
  (`<root>/command/command.sock`), `trial_socket`
  (`<root>/trial/trial.sock`), required `coordinator_public_key_file` (for
  example `/etc/esf/v2/gateway/coordinator-public.pem`, an owner-only copy of
  the trusted coordinator public key, never the journal private key) and
  optional `trial_relay_ca_file` (for example
  `/etc/esf/v2/gateway/trial-relay-ca.pem`, owner-only CA bundle for a
  non-loopback TLS relay), plus `tenant_id` (matching policy
  `Approvals.Tenant`), `team` (a key in the policy `Teams` map), optional
  `sponsor` (when set, equal to that team's policy `Sponsor`) and optional
  `conversation_id` (default `local`) for signed actions. The CLI uses only the
  operator socket and never reads gateway private keys or the console bearer.
  Each human operator is a distinct local OS account mapped to a policy person;
  one identity cannot fill two seats.

  The gateway `serve` process also hosts the authenticated reviewer trial
  viewer at `/gateway/trial/viewer?ticket=...` with
  `/gateway/trial/viewer.js`, `/gateway/trial/viewer.css`,
  `/gateway/trial/session`, `/gateway/trial/stream`, `/gateway/trial/input`
  and `/gateway/trial/end`. Every viewer route requires the gateway browser
  session bound to the exact reviewer, project, role class, assignment,
  session and candidate; the browser never receives the relay address, grant,
  assertion or signing material. Eligible assigned reviewers start a session
  with `factory order gateway trial begin ORDER --socket PATH --assignment ID`,
  ending it with `factory order gateway trial end` for the owned session
  (`--socket PATH --session SESSION [--request-id REQ]`).
  The gateway verifies the coordinator-signed grant and viewer assertion with
  the required `coordinator_public_key_file` before printing the one-time
  viewer URL.
- **Local proof service** (`esf-v2-proof.service`): `factory order gateway
  proof serve /etc/esf/v2/proof.json`; its owner-only config uses exactly
  `project`, `policy_file`, `public_key_file` (trusted order journal
  verification key, for example `/etc/esf/v2/proof/journal-public.pem`),
  `journal_root`, `audit_root` (read-only canonical V2 journal and anchor
  directories), `proof_key_file` (owner-only PKCS#8 Ed25519 proof private key)
  and `socket` (`<root>/proof/proof.sock`). It holds the
  dedicated proof private key, reads policy/public key/journal/audit read-only
  and returns only signed allow or denial on the owner-only `0600` socket. The
  policy `Approvals` must select `proof_key_mode`/`ProofKeyMode: "dedicated"`
  with a matching 32-byte `proof_key`/`ProofKey` distinct from `ReadPublicKey`
  and name the same socket in `Approvals.ProofSocket`; `legacy-read` is refused by
  chart/lab values and the dedicated proof service. Missing, stale, revoked or
  mismatched access fails closed; the coordinator and console fail closed when
  the service/key is unavailable.
- **Lab trial relay** (`esf-v2-relay.service`): `factory order gateway trial
  relay /etc/esf/v2/relay.json` serves allowlisted TLS viewer/guest channels
  and calls the coordinator's private trial `Check`/`Attach`/control RPC
  through `coordinator_trial_socket` (`<root>/trial/trial.sock`) for
  authorization, attachment, renewal and every forwarded frame. Its strict
  owner-only JSON config names exactly `project`, `listen_address`,
  `tls_cert_file`/`tls_key_file` (owner-only regular files, both required
  together; every non-loopback listener requires TLS), `allowed_relays`
  (bounded non-empty canonical `host:port` allowlist that must include
  `v2_trial_relay`), `allowed_origins` (bounded non-empty HTTPS origins that
  must include the profile `trial.origin`), `coordinator_trial_socket`,
  `coordinator_public_key_file` (for example
  `/etc/esf/v2/relay/coordinator-public.pem`, owner-only trusted public key
  copy),
  optional `limits` (keys `max_frame_bytes`, `max_export_bytes`,
  `max_input_bytes`, `max_frames_per_second`, `max_bytes_per_second`,
  `max_width`, `max_height`, `max_sessions`) and optional
  `check_timeout_seconds` (1-60, default 5). Unknown fields, loose files,
  plaintext remote listeners and invalid/duplicate allowlists are refused
  before a listener opens. The relay cannot read the journal or gateway keys.
  The gateway's `trial_relay_ca_file` supplies the CA bundle for dialing a
  non-loopback TLS relay; the qualified guest template must trust the relay
  certificate chain (install a private lab CA in the template or use a
  certificate trusted by the guest image).

  The gateway-hosted browser viewer/bridge binds the reviewer session,
  assignment and candidate. The verification worker verifies and starts the
  profile-pinned guest-side trial browser/client in the disposable guest with a
  bounded launch manifest (relay TLS endpoint, session/guest IDs, one-time
  ticket, fixture, origin, package/instructions/evidence digests and limits);
  when the profile pins them, the worker also writes the digest-bound slice
  environment manifest (`/workspace/environment.json`), the short-lived
  trial-scoped identity (`/run/esf/trial/identity.json`) and records
  `identity_path`/`identity_digest`/`identity_expires_at` plus
  `environment_path`/`environment_digest`/`environment_files` in the manifest.
  The manifest never contains the test identity password, reviewer grant,
  coordinator journal key or gateway credential. Planning guests get only the
  coordinator-signed grant at `/run/esf/planning/grant.json` (schema
  `esf/order/planning/grant/v2`, bound to order, stage and active request
  digest) for the host gateway to issue a capability; `feedback` remains a
  reserved stage value until a feedback guest/path and grant producer exist.
  Execution-attempt guests get the derived attempt-specific database
  environment view at `/run/esf/attempt/environment.json` (attempt-bound
  identifier/password template; no static shared password, no verbatim source
  manifest or unrelated service secrets) separately from the model worker
  packet.
  The guest speaks framed display/input/export data only over its outbound
  relay channel with no direct ingress and no gateway/journal/model secret.
  Revocation, expiry, worker loss or candidate replacement tears down and
  reconciles the owned guest before a receipt can retire. The profile must pin
  this guest-side runtime and template contract; a real reviewer browser trial
  with the pinned runtime is a mandatory lab gate, not yet proven by chart
  renders or host fixture tests. See
  [`deploy/lab/README.md`](../deploy/lab/README.md) for complete gateway,
  proof and relay JSON examples.

## Prepare and test the volumes

Use distinct local or block-backed ReadWriteOnce claims on the selected Linux
node. All order pods use UID/GID `10001` (`runAsUser/runAsGroup/fsGroup`),
`fsGroupChangePolicy: OnRootMismatch`, and a single replica with `Recreate`
strategy; never add a second replica or rolling update. For shared data/audit
claim roots, prepare them for GID `10001` with mode `02770` and verify the
storage driver preserves nested private permissions; the configured
`[orders].root`, `[orders].audit_root` and V2 `private/` subdirectories beneath
them must be canonical owner-only (`0700`) directories owned by UID `10001`
(the order worker rejects group/other-readable storage roots). The verification
input and output claims are mounted directly as `input_dir`/`output_dir` and
their mount directories must themselves be canonical private `0700`
directories owned by UID `10001` (not group/other writable); do not give them
a group-writable root mode. Pre-create the directories as UID 10001:

| Claim | Directories and configuration |
| --- | --- |
| `dataClaim` | Create `private` and `private/v2/power/{journal,blobs}` plus V1 `private/power/{blobs,claims,isolation}` as needed. Set `[orders].root` to `/var/lib/esf/orders/private`. Substitute your project for `power`. The coordinator mounts this rule read-write; execution mounts it read-only. |
| `auditClaim` | Create `private`; set `[orders].audit_root` to `/var/lib/esf/order-audit/private`. Provide independently retained append-only checkpoints. Coordinator mounts read-write; execution read-only; verification never mounts it. |
| `coordinator.observerClaim` | V2 protected attempt-host observer socket volume, read-only at `/run/esf-observer`; prepare the directory UID 10001 mode `0700` containing only the live Unix socket mode `0600`; configure the policy runtime socket path under `/run/esf-observer`. V1 uses `execution.observerClaim` instead. |
| `verification.observerClaim` | V2 verification observer socket volume, read-only at `/run/esf-observer`; separate claim from the coordinator observer claim; prepare the directory `0700` UID 10001 and socket `0600`. |
| `coordinator.sourceClaim` | V2 read-only approved local source/projection mirrors at `/var/lib/esf/sources`; register paths under this mount in `[repositories].local_paths`. |
| `verification.inputClaim` | V2 digest-addressed verification input volume; prepare its mount directory as UID 10001 mode `0700` (private, not group/writable). Coordinator mounts it read-write at `/var/lib/esf/verification/input`; verification mounts the same claim read-only at that path as `input_dir`. |
| `verification.outputClaim` | V2 verification output staging volume; prepare its mount directory as UID 10001 mode `0700` writable by verification. Verification mounts it read-write at `/var/lib/esf/verification/output` as `output_dir`; coordinator mounts the same claim read-only at that path to import verified outputs. |
| `execution.observerClaim` | V1 only (`orders.v2Mode: disabled`). Observer socket volume mounted read-only at `/run/esf-observer` in the V1 execution worker; rejected when V2 is active. |
| `hostSocketRoot` | Same-node host directory layout documented above; not a PVC. Use `hostPath` `Directory` or equivalent node-local provisioning; same-node lab only. |

The verification input and output claims must not overlap each other in
configuration (`input_dir`/`output_dir` canonical private directories, no
overlap); output staging is writable only by verification (and read-only to the
coordinator), while input is read-only to verification. Verification mounts no
journal data/audit, command/proof/trial socket, model/harness credential or
policy Secret. The observer signing key, gateway keys and proof private key
stay outside every worker pod. The chart provides no privileged container or
observer service; leave workers disabled if the site cannot supply the socket
volumes, claims and approved storage.

Before admission, verify the mounted permissions, file locking, durable
writes, observer identity, enforcement probes, queue isolation and separation
of credentials. Chart rendering cannot establish these properties.

## Start the order workers

With `orders.v2Mode: disabled` and `[orders].mode = protected` (V1), the chart
starts `factory order worker coordinator` and `factory order worker execution`
on the V1 queues; the V1 execution worker mounts `orders.execution.observerClaim`
and needs Cube data-plane/source egress. With a non-disabled `orders.v2Mode`,
the chart starts:

```text
factory --config /etc/esf/factory.toml order v2 worker coordinator
factory --config /etc/esf/factory.toml order v2 worker execution
factory --config /etc/esf/factory.toml order v2 worker verification
```

Each V2 worker validates role, activation row, the three distinct queues,
credential files, durable roots and the expected `ESF_EXPECT_V2_MODE`,
`ESF_EXPECT_V2_QUEUE`, `ESF_EXPECT_V2_EXECUTION_QUEUE`,
`ESF_EXPECT_V2_VERIFICATION_QUEUE` and `ESF_EXPECT_ORDER_PROJECT` values before
registering a Temporal poller; V2 workers reject delivery capabilities.
Coordinator startup requires `orders.v2_profile_file`, its journal signing key
and separate permission token; execution rejects signing/permission credentials
and observer attachments; verification validates its dedicated role config,
shared profile/pins and queue before registering and rejects every forbidden
authority. A missing/mismatched credential, profile pin, queue or expected
environment stops startup. `factory order worker coordinator|execution` keeps
the V1 entrypoint and routes to V2 when an activation row is active;
`factory order v2 worker verification` has no V1 counterpart.

The verification worker's qualification input is materialized by the
coordinator into the read-only input claim; the worker executes fresh guarded
Cube guests with pinned programs, meters through the observer/admission
sockets, and returns digest-bound results to the separate output staging. The
coordinator verifies the manifest, pins, signatures, cleanup confirmations and
signed usage before sealing/publishing a candidate or settling budget. The
local trial runtime uses the same worker/queue path after the candidate is
published, with asynchronous reviewer-bound sessions through the gateway
viewer and local relay.

## Monitor V2 orders

`V2Desk.HealthV2` returns a private record with counts and alert codes but no
order or subject identifiers, people, prompts, account names, leases, guest
IDs or raw evidence. Run `order v2 health` (and `order v2 restore` or `order v2
cutover`) from a trusted operator host with a local read-only configuration.
The `--config` file must have a non-disabled `[orders].v2_mode` and explicit V2
queues; an empty or `disabled` `v2_mode` fails with `V2 work orders disabled`.
For example, use this `[orders]` section in `/etc/esf/v2-health.toml` (merge it
into a working factory configuration when running `factory config validate`):

```toml
[orders]
mode = "disabled"
repositories = ["https://github.com/acme/api.git"]
policy_file = "/etc/esf/credentials/power.json"
public_key = "/etc/esf/credentials/journal-public.pem"
root = "/var/lib/esf/orders/private"
audit_root = "/var/lib/esf/order-audit/private"
v2_mode = "shadow"
v2_queue = "power-v2"
v2_execution_queue = "power-v2-execution"
v2_verification_queue = "power-v2-verification"
```

Use `v2_mode = "shadow"` for a read-only reader; the `protected` row also
requires `key_file` when a writer desk is opened. The journal root and audit
root must be existing canonical private directories (`0700`), and the policy
and public key must be regular owner-only files (`chmod 600`). `order v2
health`, `order v2 restore` and `order v2 cutover status` open the desk
read-only and do not need `key_file`. `order v2 cutover bind` opens a writer
desk and additionally needs `key_file` pointing to the coordinator journal
signing key and a policy whose `options.v2_budget` names the billable account.
Copy the reader file to a writer configuration such as
`/etc/esf/v2-writer.toml`, add `key_file` there, and pass that file to `order
v2 cutover bind`.

Run the health command from a trusted scheduler with a read-only configuration:

```sh
factory --config /etc/esf/v2-health.toml order v2 health power-1 45m --authority-window 2h
factory --config /etc/esf/v2-health.toml order v2 health power-1 45m --guests /run/esf-guests.json
```

The command opens the V2 journal without the signing key, so it cannot act as
the coordinator. It exits nonzero when any alert remains; alert on the exit
status, timeout or missing output and route the codes below. `--guests` takes
a bounded JSON list of `{ "id": ..., "metadata": {...} }` records exported by
the provider, such as a file written by `order v2 inventory FILE` from the
coordinator's authenticated Cube credentials. The guest inventory and baseline
files must be regular, non-symlinked, owner-only files (`chmod 600`); keep them
outside the restored volumes. Without `--guests`, a probe that holds guest
claims reports `guest_inventory_unavailable` instead of a clean result. The
health probe reads V2 journal records; the automatic recovery probe supplies
its own authenticated provider inventory and fences the workflow on
unavailable inventory or stalls.

| Code | Meaning and first action |
| --- | --- |
| `activation_invalid` | The configured mode is not a matrix row. Fix `[orders].v2_mode` before dispatch. |
| `inventory_mismatch` | The order journal and the independent inventory anchor disagree. Do not dispatch; reconcile explicitly or restore a matched pair. |
| `held` | The order has a hold. Read the private record. |
| `stale` | No durable update within the probe's threshold while the order is open. |
| `decision_unfilled` | A routed human decision has stayed open past the threshold. Check delivery and the eligible owner. |
| `notification_dropped` | A durable invitation stayed unacknowledged past the replay window. Redeliver; delivery grants no authority. |
| `decision_overdue` | An invitation passed its deadline without a counted decision. Reassign to an eligible alternate. |
| `decision_blocked` | Routing could not find an eligible current owner. Add or restore authority. |
| `decision_state_invalid` | The decision unit cannot be verified. Hold the order. |
| `correction_pending` | A specific sample correction must be repaired and a fresh sample presented. |
| `grant_missing` | An authorized stage has no grant. Do not dispatch. |
| `authority_expired` / `authority_expiring` | The grant or order authority expired or is about to expire. Renew through a fresh human decision. |
| `dispatch_missing` / `stale_dispatch` | A committed start request was not recorded or has not advanced. Restore Temporal access and run recovery; do not repeat the decision. |
| `budget_unavailable` / `budget_unbalanced` / `budget_exhausted` | The verified balance cannot be read, does not add back to the ceiling, or has no remaining funds. Block admission. |
| `charges_unknown` | A funded effect has no account of its first use or its metering boundary. Keep the ceiling held until a signed measurement or no-start arrives. |
| `orphan_lease` | A claim and its reservation disagree or lost their lease binding. Reconcile before new work. |
| `observer_stalled` | A metering right or started effect stopped advancing. The observer, not the coordinator, must publish the signed final bill. |
| `creation_stalled` | A creation right was claimed but never began. Reconcile the guest inventory; do not invent a no-start. |
| `guest_inventory_unavailable` | Provider ownership could not be read. Treat cleanup as unproven. |
| `orphan_guest` / `guest_missing` | An owned guest has no live claim, or a live claim lost its guest. Reconcile before resuming. |

Monitor live gateways, rejected attempts, meter sessions, cleanup, backups and
archival integrity separately. A healthy probe grants no authorization.

Use the authenticated provider inventory for recovery and cleanup:

```sh
# Write owner-only provider inventory compatible with health/restore --guests.
factory --config /etc/esf/v2-writer.toml order v2 inventory /run/esf-guests.json

# Resolve one lost creation reply; a signed no-start file is optional and only
# needed when the provider has no owned guest for the effect.
factory --config /etc/esf/v2-writer.toml order v2 reconcile-creation power-1 effect-1 \
  --evidence /run/esf-no-start.json

# Reconcile interrupted trial sessions using provider inventory.
factory --config /etc/esf/v2-writer.toml order v2 reconcile-trial power-1

# Destroy only proven-owned attempt, qualification and trial guests; counts only.
factory --config /etc/esf/v2-writer.toml order v2 cleanup-guests power-1
```

`inventory` opens the provider read-only and refuses guest creation; its output
file is written owner-only (`0600`) in a private directory. `reconcile-creation`
binds one uniquely owned guest, keeps ambiguous ownership or unavailable
inventory held, and releases the ceiling with zero spend only from signed
no-start evidence. `reconcile-trial` records confirmed cleanup or visible
uncertainty without inventing a trial receipt. `cleanup-guests` never creates
work, never removes planning, unrelated or unattributed guests and reports
removal only after a fresh provider inventory confirms absence.

Recovery and restore also use the shared host state: the coordinator and
verification workers mount read-only/digest input and staging output claims;
recovery probes never create guests or authorize work, and mismatch or
uncertainty keeps affected orders on hold until reconciled.

## Backup, restore and rollback

The coordinated V2 backup and dry-run restore material is in
[`deploy/lab`](../deploy/lab/README.md):

- `deploy/lab/backup.sh` takes bounded, owner-only snapshots of the ESF
  data/audit volumes, an operator-exported Temporal state snapshot, factory/
  order configuration, trusted public keys and host service configuration into
  a new archive with a SHA-256 `manifest.sha256` and `snapshot.json`. It refuses
  symlinks/special files, duplicate basenames, bad bounds and existing outputs.
- `deploy/lab/restore-check.sh` validates the archive and manifest, requires a
  closed admission gate file, verifies expected public keys/configs, copies the
  data set into a fresh private restore root, re-verifies the copied hashes,
  renders a read-only reader config from a template and runs only the offline
  `factory --config <reader.toml> order v2 restore check <baseline>
  [--guests <guests.json>]` command. It never starts a worker or service and
  refuses manifest mismatches, missing/extra files, wrong keys/configs and an
  open or loose admission gate. The synthetic fixture checks are in
  `deploy/lab/tests/backup-restore.sh`; the real lab backup/restore rehearsal
  remains mandatory U11 evidence.

The existing V2 restore checks remain the read-only desk commands. `V2Desk.
RestoreBaseline` captures the verified order heads, balances and grants while
the coordinator is fenced. Store the JSON outside both restored volumes.
`V2Desk.CheckRestore` compares a restored pair with that baseline and reports
`missing_order`, `older_decision`, `older_grant`, `balance_mismatch`,
`anchor_mismatch`, `inventory_mismatch`, `guest_missing`, `orphan_guest` and
`guest_inventory_unavailable`. A missing order is counted separately from an
older decision, so a pair restored to before a funded order and a pair restored
to before a winning vote are both visible. A cutover that is missing where the
policy requires one, stale or mismatched against the restored orders is also
reported as a balance mismatch and keeps admission closed.

```sh
umask 077
factory --config /etc/esf/v2-health.toml order v2 restore baseline > order-baseline.json
chmod 600 order-baseline.json
factory --config /etc/esf/v2-health.toml order v2 restore check order-baseline.json --guests /run/esf-guests.json
```

Use the read-only reader configuration from [Monitor V2 orders](#monitor-v2-orders),
not a worker configuration whose `[orders].v2_mode` is `disabled`. Both
commands use a read-only desk. The baseline and the `--guests` inventory must
be regular, non-symlinked, owner-only files (`chmod 600`); keep them outside
both restored volumes. `restore check` exits nonzero unless every anchor,
balance, grant and owned guest matches or already advanced beyond the baseline.

For any protected V2 installation, quiesce every process that writes the V2
journal before taking a restore baseline or snapshot; do not treat a chart
render or synthetic restore check as a V2 deployment or qualification:

1. Drain/fence protected admission, stop the V2 coordinator, execution and
   verification workers and any host service that could write state. Do not
   admit new V2 work while the store is being snapshotted. Record the closed
   admission gate outside the restored volumes.
2. Take matching snapshots of the data and audit volumes together, plus
   Temporal state, configuration, public keys and host service config using
   `deploy/lab/backup.sh`. Capture the restore baseline from the fenced state
   and keep it outside the snapshots.
3. Run `deploy/lab/restore-check.sh` against a copied data set with the
   admission gate closed and the expected public keys/configs to verify the
   archive, manifest, copy and read-only restore check. This is a dry run; it
   opens no worker and reopens no admission.
4. Restore both volumes and Temporal state to the same point. Do not mix a
   data volume with an audit volume from another time. Rotate staged
   credentials and recreate the singletons with `Recreate`; never run a second
   replica against restored storage.
5. Run the restore check (and cutover/health/inventory as applicable).
   Mismatched anchors, a missing order, an older decision or unreconciled guest
   all block admission. Keep every mismatched order on hold; reconcile or
   clean only proven-owned guests. Do not reset or reapply a granted authority.
6. Revalidate the image digest, profile/pins, policy, Secret contents, storage
   permissions, socket directories, owner-only files and current human grants
   before reopening admission. Preserve repository enrollment in all direct
   worker configurations.

On a reliability breach, halt admission, revoke sessions, fence workers and
cancel affected jobs; never feed an active V2 order to a V1 worker. A lab
qualification record is not a release authorization: publication, merge,
deployment and release remain a separate authorized path, and full ESF 1.0
release qualification remains separate from the lab pilot qualification.

## Site gates and qualification boundary

Chart render tests (`sh deploy/helm/esf/tests/order-workers.sh`), host shell
syntax checks and `deploy/lab/tests/` synthetic fixtures are implementation
checks. They do not prove effective permission enforcement, CNI/NetworkPolicy
enforcement, storage behavior, real observer/meter/cutover signatures, real
pinned programs, distinct local operator authentication in a live browser,
real reviewer trial through the relay/viewer, real backup/restore or measured
cost/effort.

The mandatory real-path lab gates (plan R21) must be exercised and retained by
unit U11 on the dedicated lab host: real Temporal worker registration on
distinct queues; real CubeSandbox template/isolation/observer/meter/cutover;
real pinned planning/feedback, builder, installer, verifier, observer,
sanitizer and guest-side trial browser/client programs with the guest template
contract; local gateway/proof/console with distinct local operator accounts;
GitHub permission facts; a real reviewer browser trial through the gateway
viewer and trial relay with teardown/usage evidence; worker/queue recovery and
real backup/restore rehearsal; measured cost/effort; and offline evidence
verification. Record the batch with the
[v2-lab-qualification template](v2-lab-qualification.md) (its path is
`docs/v2-lab-qualification.md`) and evaluate it with
`scripts/esf-v2-lab-qualification.sh --record RECORD --evidence-dir DIR`
(`--dry-run` is only a repository/CI preflight and always yields not passed).
If any mandatory gate is missing, failed or unproven, lab qualification is
**not passed** and protected admission remains closed. Valid
deferrals (full ESF 1.0 release qualification unless a lab gate depends on it,
HA/multi-node, external IEC audit/certification, Teams/enterprise IdP, indOS
product implementation/acceptance and V2 merge/deploy automation) are recorded
separately and are not claimed as passed by this deployment work. A lab pass
is not full ESF 1.0 release qualification and does not authorize merge,
deployment or release.
