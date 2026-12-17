# ESF V2 dedicated lab host services and backup

This directory supplies the host-side material for the single-node, on-prem
dedicated lab host in the V2 production-enablement plan:

- four systemd unit examples under `deploy/lab/*.service` for the read-only
  console, local operator gateway (with console proxy and browser viewer), local
  proof service and lab trial relay;
- `deploy/lab/backup.sh` and `deploy/lab/restore-check.sh` for a bounded,
  owner-only snapshot and dry-run restore check;
- `deploy/lab/tests/` fixture checks that exercise the scripts and units with
  synthetic data only.

The Helm chart (`deploy/helm/esf/`) renders the one authoritative V2
coordinator, execution and verification worker set on the same node. The host
services here run alongside those pods, use the same shared private socket
root (`orders.hostSocketRoot`, for example `/run/esf-v2`) and the same
deployment/order configuration contract described in
[docs/order-deployment.md](../../docs/order-deployment.md).

These files are deployment material and render/fixture tests, not lab
qualification. Real permissions, storage, CNI enforcement, program pins,
Temporal/Cube behavior, reviewer browser trial and a real backup/restore
rehearsal remain mandatory site gates for unit U11. If any mandatory gate is
unproven or failed, lab qualification is **not passed** and protected admission
stays closed. The lab pass is not full ESF 1.0 release qualification, and V2
package acceptance never authorizes merge, deployment or release.

The program binaries under `deploy/lab/qualification/observer/bin/` and
`deploy/lab/qualification/programs/bin/` are generated build outputs and are
ignored by Git. Rebuild them from source with
`deploy/lab/qualification/build-manifest.sh --write`; the source-built digests
are committed in `deploy/lab/qualification/binaries.sha256`.
`deploy/lab/qualification/build-manifest.sh --check` rebuilds both sets and
fails if any digest differs from that manifest. Do not commit generated
binaries; update the manifest only when the source intentionally changes.

## Host topology and identities

The chart runs all worker pods as UID/GID `10001` (`runAsUser: 10001`,
`runAsGroup: 10001`, `fsGroup: 10001`) on the pinned `orders.nodeHostname`.
Create one dedicated, non-login ESF service account with that fixed identity
and one operator group. Human operators have their own OS accounts and distinct
UIDs; no two people share an account, a UID or a credential, and the service
account is never a human operator login.

```sh
# One ESF service account, matching the chart pod UID/GID (example).
sudo groupadd --system --gid 10001 esf-v2
sudo useradd --system --uid 10001 --gid 10001 --no-create-home \
  --home-dir /var/lib/esf-v2 --shell /usr/sbin/nologin esf-v2

# Operator group for the group-owned operator socket (operator_gid = 2000).
sudo groupadd --system --gid 2000 esf-operators
# The service account may create the operator socket with group 2000.
sudo usermod -aG esf-operators esf-v2

# Per-person accounts, for example UID 2001 (ana) and UID 2002 (tom).
sudo useradd --uid 2001 --gid 2001 --shell /bin/bash --create-home ana
sudo useradd --uid 2002 --gid 2002 --shell /bin/bash --create-home tom
sudo usermod -aG esf-operators ana tom
```

The gateway derives each human principal from the kernel peer credentials
(`SO_PEERCRED`) of the connection to the group-owned operator socket and maps
the UID through the owner-only operator registry. Two distinct people must have
two distinct accounts and registry entries (for example `ana` and `tom`), each
mapped to a policy person and read role class; one identity cannot fill two
seats. See [docs/order-access.md](../../docs/order-access.md) for the gateway
registry, session and signed-action contract.

The four host services run as `esf-v2` because they need the same service
identity as the coordinator for the private `0600` Unix sockets (the Go
same-peer credential checks refuse another UID). The gateway alone has the
supplementary group `esf-operators`:

- **console**: `factory --config /etc/esf/v2/console.toml console ...` binds
  loopback HTTPS (`127.0.0.1:7331` in the unit), requires the console bearer
  and TLS certificate/key, opens the journal/audit roots read-only and never
  writes order state, serves no mutating route and never starts a worker.
- **gateway**: `factory order gateway serve /etc/esf/v2/gateway.json` holds the
  intake, decision and read private keys outside ESF, serves the loopback TLS
  browser console proxy and reviewer trial viewer, and exposes only the
  group-owned operator socket (`0660`, group `esf-operators`/GID 2000) to
  humans. It reaches the coordinator only through the private command socket
  `/run/esf-v2/command/command.sock` and private trial socket
  `/run/esf-v2/trial/trial.sock` (`trial_socket`) with same-service-UID peer
  credentials. `serve` hosts the viewer routes
  `/gateway/trial/viewer` (`?ticket=...`), `/gateway/trial/viewer.js`,
  `/gateway/trial/viewer.css`, `/gateway/trial/session`,
  `/gateway/trial/stream`, `/gateway/trial/input` and `/gateway/trial/end`.
  Trial actions are `factory order gateway trial begin ORDER --socket PATH
  --assignment ID [--candidate DIGEST] [--request-id REQ]` and `factory order
  gateway trial end ORDER --socket PATH --session SESSION [--request-id REQ]`.
  The gateway verifies the coordinator's signed trial grant and viewer
  assertion with the required `coordinator_public_key_file` before issuing the
  one-time viewer URL; `trial_relay_ca_file` supplies the owner-only CA bundle
  used to dial a non-loopback TLS relay.
- **proof service**: `factory order gateway proof serve /etc/esf/v2/proof.json`
  holds the dedicated proof private key, reads the policy, trusted journal
  public key and V2 journal/audit roots read-only, and answers only on the
  owner-only `/run/esf-v2/proof/proof.sock` (`0600`). The policy selects
  `proof_key_mode`/`ProofKeyMode: "dedicated"` with a 32-byte Ed25519
  `proof_key`/`ProofKey` distinct from `ReadPublicKey`; `legacy-read` is
  refused by the chart, lab values and the dedicated proof service. The policy
  names the socket in `Approvals.ProofSocket`. The coordinator verifies
  acknowledgements with the proof key; the console keeps using the read key.
- **trial relay**: `factory order gateway trial relay /etc/esf/v2/relay.json`
  serves allowlisted TLS guest/viewer channels and calls the coordinator's
  private trial `Check`/`Attach`/control RPC through `coordinator_trial_socket`
  (`/run/esf-v2/trial/trial.sock`). It verifies grants, viewer assertions and
  signed control frames with `coordinator_public_key_file`; the strict config
  schema and example are below. The relay never reads the journal and holds no
  gateway key. The reviewer browser connects through the gateway-hosted
  viewer/bridge; the disposable guest runs the profile-pinned guest-side trial
  browser/client and connects only outbound to the allowlisted TLS relay with a
  one-time ticket, never with gateway, journal, reviewer or model credentials.

### Shared host socket root layout

Set `orders.hostSocketRoot` in chart values and use the same absolute root on
the host and in pods. The root must be an absolute canonical path without a
trailing slash or dot segments. Pre-create the root and subdirectories with
these owners and modes on the same node (hostPath volumes keep this layout
same-node only; it is not HA or multi-node material):

| Path | Owner | Mode | Used by |
| --- | --- | --- | --- |
| `/run/esf-v2` | `esf-v2:esf-operators` | `0750` | Parent traversal for the service and operator group only |
| `/run/esf-v2/command` | `esf-v2:esf-v2` | `0700` | Coordinator creates `command.sock` (`0600`); host gateway connects |
| `/run/esf-v2/proof` | `esf-v2:esf-v2` | `0700` | Proof service creates `proof.sock` (`0600`); coordinator mounts read-only |
| `/run/esf-v2/admission` | `esf-v2:esf-v2` | `0700` | Coordinator creates `admission.sock` (`0600`); verification mounts read-only |
| `/run/esf-v2/trial` | `esf-v2:esf-v2` | `0700` | Coordinator creates `trial.sock` (`0600`) from `v2_trial_socket`; host gateway and relay connect read-only |
| `/run/esf-v2/operator` | `esf-v2:esf-operators` | `0750` | Gateway creates `operator.sock` (`0660`, group `esf-operators`) for human operators |

```sh
sudo install -d -m 0750 -o esf-v2 -g esf-operators /run/esf-v2
for d in command proof admission trial; do
  sudo install -d -m 0700 -o esf-v2 -g esf-v2 "/run/esf-v2/$d"
done
sudo install -d -m 0750 -o esf-v2 -g esf-operators /run/esf-v2/operator
```

The chart mounts the coordinator's `command`/`admission`/`trial` directories
read-write and `proof` read-only; verification mounts only `admission`
read-only. The gateway unit reads `/run/esf-v2/command` and `/run/esf-v2/trial`
read-only to reach the coordinator command and trial sockets; the relay unit
reads `/run/esf-v2/trial` only. Human operators connect only to
`/run/esf-v2/operator/operator.sock`, never to the coordinator command, trial,
admission or proof socket.

Configuration, gateway keys, registry, console bearer, proof key, TLS
certificate/key, coordinator public-key copies, trial relay CA bundle and relay
configuration live under `/etc/esf/v2` in directories owned `esf-v2:esf-v2`
mode `0700` and regular files mode `0600` (never symlinks, never group/world
readable). Use distinct files for each authority; there are no shared credential defaults.
Do not reuse a key, token, bearer or OS account across services or people:
gateway intake/decision/read keys, the proof key and the console bearer are
separate authorities. The coordinator public key copies
(`/etc/esf/v2/gateway/coordinator-public.pem`,
`/etc/esf/v2/relay/coordinator-public.pem`,
`/etc/esf/v2/proof/journal-public.pem`) are public verification keys only;
the journal signing private key stays with the coordinator, and the proof,
gateway, relay and TLS private keys stay in their own owner-only files.

The console and proof service read the data/audit volumes read-only. On the
host, expose the PV/volume snapshots at `/var/lib/esf/orders` and
`/var/lib/esf/order-audit` (for example read-only bind mounts) or adjust the
config paths and unit `ReadOnlyPaths=` to the actual read-only host mount paths.
The example paths assume the standard pod layout:

- data claim root `/var/lib/esf/orders`; `[orders].root = "/var/lib/esf/orders/private"`;
- audit claim root `/var/lib/esf/order-audit`; `[orders].audit_root = "/var/lib/esf/order-audit/private"`;
- verification input `/var/lib/esf/verification/input` and output staging
  `/var/lib/esf/verification/output`;
- V2 journal root for the proof service
  `/var/lib/esf/orders/private/v2/<project>/journal` and audit root for the
  proof service `/var/lib/esf/order-audit/private/v2/<project>`.

## Chart values and worker configuration

A protected V2 lab activation uses the chart defaults for V1 compatibility:
`orders.v2Mode` is `disabled` unless explicitly enabled, and
`orders.proofKeyMode` is `dedicated` and required; the chart rejects
`legacy-read`, empty or invalid proof-key modes and contains no proof key
material. The chart refuses V2-only values while `v2Mode` is disabled. Minimum
V2 activation values (replace names with existing resources):

```yaml
orders:
  enabled: true
  v2Mode: protected              # shadow | protected | drain; disabled is default
  proofKeyMode: dedicated
  project: power
  taskQueue: protected           # V1 queue; V1 execution derives protected-execution
  v2Queue: protected-v2          # empty derives <taskQueue>-v2
  v2ExecutionQueue: protected-v2-execution
  v2VerificationQueue: protected-v2-verification
  v2ProfileSecret: power-v2-profile   # key v2-profile.json; no operator creds except optional trial.identity
  hostSocketRoot: /run/esf-v2
  nodeHostname: lab-node-a
  dataClaim: power-orders
  auditClaim: power-audit
  coordinator:
    configSecret: power-coordinator-config
    credentialSecret: power-coordinator-credentials
    observerClaim: power-coordinator-observer
    sourceClaim: power-approved-sources
    egress: []                   # Temporal, Cube control/data, GitHub permission facts
    relayEgress: []              # private trial relay destinations only
  execution:
    configSecret: power-execution-config
    observerClaim: ""            # V1-only; rejected when V2 is active
    egress: []                   # Temporal only
  verification:
    configSecret: power-verification-config
    credentialSecret: power-verification-credentials
    inputClaim: power-verification-input
    outputClaim: power-verification-output
    observerClaim: power-verification-observer
    egress: []                   # Temporal and Cube control/data; relay as needed
```

The coordinator, execution and verification Deployments have distinct
config Secrets, queues and claims (the coordinator and verification also have
their own distinct credential Secrets). The coordinator mounts the
read-write journal data/audit and writes verification input; it mounts the
`verify-output` staging claim read-only. Verification mounts the minimal
`verify-config` Secret, its dedicated `verify-credentials` Secret, the shared
read-only `v2-profile.json` Secret, the input claim read-only, the output claim
read-write, its own observer claim read-only and the shared admission
directory read-only; it has no data/audit, command/proof/trial socket, policy,
model/harness or gateway mount. Execution is journal-free and mounts only its
own `factory.toml` config Secret: no policy/trust roots, data/audit, profile,
credentials, observer/Cube, input/output, socket or writable mounts.
`execution.credentialSecret` is V1-only and is rejected under V2. V1
`orders.v2Mode: disabled` keeps the V1 coordinator
and execution workers and `orders.execution.observerClaim` byte-compatible.

Operator-prepared config contents (all files owner-only in the mounted
Secrets; the chart cannot inspect Secret contents):

- **Coordinator `coord-config` (`factory.toml`)**: `[orders]` with
  `mode = "disabled"` (or the V1 mode when intentionally deploying both V1 and
  V2 paths), `repositories`, `policy_file`, `public_key`, `root`, `audit_root`,
  `key_file`, `permission_token_file`, `v2_mode`, the three V2 queues,
  `v2_command_socket = "/run/esf-v2/command/command.sock"`,
  `v2_admission_socket = "/run/esf-v2/admission/admission.sock"`,
  `v2_profile_file = "/etc/esf/v2-profile.json"`,
  `v2_verification_config_file = "/etc/esf/credentials/v2-verification.json"`,
  `v2_verification_input_dir = "/var/lib/esf/verification/input"`,
  `v2_verification_output_dir = "/var/lib/esf/verification/output"`,
  `v2_trial_socket = "/run/esf-v2/trial/trial.sock"` and
  `v2_trial_relay = "relay.lab.example:7443"`. The relay value is a canonical
  `host:port` (no scheme) and must appear verbatim in the profile's
  `trial.allow_out` list and the relay's `allowed_relays`. `v2_trial_socket`
  must name a socket inside a canonical private `0700` directory (the chart's
  `/run/esf-v2/trial`); omitting either trial field keeps the trial path
  unavailable/fail-closed.
  Its credentials Secret stages the policy, trusted journal public key,
  journal signing key and permission token as separate owner-only files. In
  the policy JSON the approvals select `proof_key_mode: "dedicated"` (or the
  accepted Go field name `ProofKeyMode`), a base64 32-byte Ed25519 `proof_key`
  (or `ProofKey`) matching the proof service's `proof_key_file` and distinct
  from `ReadPublicKey`, and `ProofSocket`:
  `"/run/esf-v2/proof/proof.sock"`.
- **Execution `exec-config` (`factory.toml`)**: only `[temporal]` connection
  settings and `[orders]` `v2_mode` plus the V2 queues (and, when deliberately
  keeping a V1 path, the V1 mode). No `repositories`, `policy_file`, `root`,
  `audit_root`, `public_key`, `key_file`, `permission_token_file`,
  `v2_profile_file`, private socket/trial fields, Cube/model/harness or
  delivery fields. Execution has no `exec-credentials` Secret and opens no V2
  desk.
- **Verification `verify-config` (`factory.toml`)**: minimal `[temporal]`
  connection plus `[orders]` with `v2_mode`, the three V2 queues,
  `v2_profile_file = "/etc/esf/v2-profile.json"` and
  `v2_verification_config_file = "/etc/esf/credentials/v2-verification.json"`.
  No policy file, journal root/key, permission token, model/harness, gateway or
  proof socket, delivery/forge/lifecycle/evidence/identity/deploy/intake
  authority. Its `verify-credentials` Secret holds `v2-verification.json` (and
  only its own Cube credential material). Example role JSON:

```json
{
  "schema": "esf/order/verification/config/v2",
  "version": 1,
  "project": "power",
  "queue": "protected-v2-verification",
  "template": "<qualified-cube-template>",
  "timeout_seconds": 60,
  "allow_out": ["relay.lab.example:7443"],
  "observer_socket": "/run/esf-observer/observer.sock",
  "admission_socket": "/run/esf-v2/admission/admission.sock",
  "profile_file": "/etc/esf/v2-profile.json",
  "input_dir": "/var/lib/esf/verification/input",
  "output_dir": "/var/lib/esf/verification/output",
  "cube": {
    "api_url": "https://cube.lab.example:4000",
    "api_key": "<verification-only-cube-api-key>"
  }
}
```

  The role JSON must match the shared profile and the configured queue
  (`template`, `timeout_seconds` and `allow_out` must equal the profile trial
  contract; when the profile configures the split guest-class allowlists,
  `allow_out` must equal `trial.allow_out_qualification` instead). The
  `input_dir` and `output_dir` are the chart-mounted claim paths; prepare both
  mount directories as canonical private `0700` directories owned by UID
  `10001` (they must not be group/other writable and must not overlap).
  `observer_socket` and `admission_socket` must name sockets inside existing
  canonical private `0700` directories (sockets mode `0600` when present; the
  admission socket is created by the coordinator). `sources` is optional and,
  if set, must name read-only private source directories outside input/output
  with no overlap.
- **V2 operator profile `v2-profile.json`** (Secret `v2ProfileSecret`; a
  restricted init container copies the read-only Secret file into an
  owner-only regular file in a bounded memory volume, and the coordinator and
  verification workers mount that staged copy read-only at
  `/etc/esf/v2-profile.json`; schema `esf/order/profile/v2`, version 1):
  contains no operator, provider, coordinator, journal or gateway credentials
  (the optional bounded `trial.identity` lab test credential is the only
  credential-like value allowed) and is the sole source of V2 program pins. It supplies pinned
  repository bases and read/write roots, interfaces, check families,
  people/role seats, capability owner, limits, budget, risk, program pins for
  planning/feedback, builder, installer, verifier, observer, sanitizer and the
  guest-side `trial_client`/`trial_browser` (`programs.trial_client` and
  `programs.trial_browser`), the approved `trial.md` program path/digest, and
  the trial guest template contract (`trial.template`, `trial.timeout_seconds`,
  `trial.allow_out`, `trial.immutable`, immutable `/opt/` program pins
  including the trial client and browser, origin, idle/session limits, allowed
  inputs and fixtures, assignments and verification settings). The trial guest template
  contract must require the immutable `/opt/` guest-side trial browser/client
  programs at the profile-pinned paths/digests so the relay has a pinned guest
  runtime as well as the reviewer viewer. Legacy `OrderRuntime` builder,
  installer and verifier pins, if present, must exactly equal the profile pins;
  a missing profile pin is never satisfied by a runtime pin. The relevant
  profile fields (schema `esf/order/profile/v2`, version 1) are shaped as
  follows; all digests are real `sha256:<64 hex>` pins and all program paths are
  immutable `/opt/` paths:

```json
{
  "programs": {
    "planning":       {"path": "/opt/esf/programs/planning", "digest": "sha256:<64 hex>"},
    "feedback":       {"path": "/opt/esf/programs/feedback", "digest": "sha256:<64 hex>"},
    "builder":        {"path": "/opt/esf/programs/builder", "digest": "sha256:<64 hex>"},
    "installer":      {"path": "/opt/esf/programs/installer", "digest": "sha256:<64 hex>"},
    "verifier":       {"path": "/opt/esf/programs/verifier", "digest": "sha256:<64 hex>"},
    "observer":       {"path": "/opt/esf/programs/observer", "digest": "sha256:<64 hex>"},
    "sanitizer":      {"path": "/opt/esf/programs/sanitizer", "digest": "sha256:<64 hex>"},
    "trial_client":   {"path": "/opt/esf/trial/client", "digest": "sha256:<64 hex>"},
    "trial_browser":  {"path": "/opt/esf/trial/browser", "digest": "sha256:<64 hex>"}
  },
  "trial": {
    "instructions": {"path": "/opt/esf/trial/trial.md", "digest": "sha256:<64 hex>"},
    "template": "<qualified-cube-template>",
    "timeout_seconds": 60,
    "allow_out": ["relay.lab.example:7443"],
    "immutable": [
      {"path": "/opt/esf/trial/client", "digest": "sha256:<64 hex>"},
      {"path": "/opt/esf/trial/browser", "digest": "sha256:<64 hex>"},
      {"path": "/opt/esf/runtime/candidate", "digest": "sha256:<64 hex>"}
    ],
    "origin": "https://trial.lab.example",
    "idle_seconds": 30,
    "max_minutes": 15,
    "allowed_inputs": ["sha256:<64 hex>"],
    "fixtures": ["fixture-page"],
    "assignments": [{"id": "trial-ana", "reviewer": "ana", "role": "reviewer"}],
    "verification": {
      "verify_digests": true,
      "require_cleanup": true,
      "require_signed_usage": true,
      "max_sessions": 1
    }
  }
}
```

  The verification worker checks the profile pins and template contract before
  starting a trial guest; the guest-side client/browser binaries and candidate
  runtime must be present in the qualified template at those `/opt/` paths with
  those digests. A missing or mismatched pin fails closed before any guest is
  launched. `trial.allow_out` must include the configured `v2_trial_relay`
  (`relay.lab.example:7443` in this example), `trial.origin` must be an HTTPS
  origin equal to the relay's `allowed_origins` entry, `trial.idle_seconds`
  must not exceed `trial.timeout_seconds`, and every `trial.allowed_inputs`
  entry must be a pinned `sha256:<64 hex>` digest.

  For the indOS lane the profile optionally adds the split guest-class egress
  fields `trial.allow_out_qualification`, `trial.allow_out_planning`,
  `trial.allow_out_execution` and `trial.fixture_allow_out` (all four are
  required together; trial keeps `trial.allow_out`; no fixture host may overlap
  a trial, planning or execution host because Cube normalizes to host
  granularity), the short-lived `trial.identity` test identity, and the pinned
  slice environment manifest(s) under `environment.manifest` or
  `environment.manifests` (with optional `environment.attempt` prefixes). The
  profile stays valid without them; current power profile fixtures need no
  edit. The exact guest file contracts (`/workspace/environment.json` or
  `/workspace/environments/<slice>.json`, `/run/esf/trial/identity.json`,
  `/run/esf/planning/grant.json`, `/run/esf/attempt/environment.json`) are in
  [order-isolation.md](../../docs/order-isolation.md).

  The coordinator's `v2_trial_relay` is pinned into each coordinator-signed
  trial grant; `V2TrialService` and trial begin fail closed when it is empty or
  not allowlisted by the profile. The coordinator serves `v2_trial_socket` at
  `0600` for trial begin/end, guest attach and signed control subscriptions.

The verification worker validates its minimal role config and the operator
profile/pins (no operator/provider/coordinator/journal or gateway credentials;
the optional bounded `trial.identity` lab test credential is the profile's only exception)
and rejects journal, permission, model/harness, gateway/proof and
policy authority before registering a poller. It registers only qualification/trial activities
on the verification queue, reads its read-only input mount, writes its separate
output staging mount, claims single-use rights through the narrow admission
socket and meters through the observer socket. The coordinator derives the
complete qualification input, seals/records the candidate and settles only
signed measurements.

## Operator gateway, console, proof and relay configuration examples

All files below are regular owner-only files under `/etc/esf/v2` (directories
`0700`, files `0600`, owner `esf-v2`). Generate Ed25519 key pairs and a console
bearer with an approved random source; never commit them or put them in chart
values.

### Read-only console (`esf-v2-console.service`)

`/etc/esf/v2/console.toml` is a validated read-only factory configuration
(same `[storage]`/`[orders]` roots, policy/public key, V2 queues and profile as
the coordinator's reader view but no signing key or writer credential). The
console service uses `--listen 127.0.0.1:7331` over TLS (certificate/key in
`/etc/esf/v2/tls/`), `--read-token-file /etc/esf/v2/console.token` and never
uses `--no-auth`.

```toml
[storage]
data_dir = "/var/lib/esf/orders/private"

[orders]
mode = "disabled"
repositories = ["https://github.com/acme/api.git"]
policy_file = "/etc/esf/v2/console/policy.json"
public_key = "/etc/esf/v2/console/journal-public.pem"
root = "/var/lib/esf/orders/private"
audit_root = "/var/lib/esf/order-audit/private"
v2_mode = "shadow"
v2_queue = "protected-v2"
v2_execution_queue = "protected-v2-execution"
v2_verification_queue = "protected-v2-verification"
v2_profile_file = "/etc/esf/v2/console/v2-profile.json"
```

### Local operator gateway (`esf-v2-gateway.service`)

`/etc/esf/v2/gateway.json` names the loopback TLS browser listener, the
read-only console URL, the group-owned operator socket, the operator group and
registry, the owner-only coordinator command and trial sockets, the three
distinct gateway signing keys, the signed-action tenant/team/sponsor/
conversation values, and the optional trial trust files. The console bearer
file is read only by the console and gateway host processes and never enters
the CLI or browser.
`coordinator_public_key_file` is an owner-only regular file holding the same
trusted coordinator journal public key used by the proof service and relay
(never the private journal key); the gateway verifies trial grants and viewer
assertions with it before issuing a viewer link. `trial_relay_ca_file` is an
owner-only regular CA bundle used for the non-loopback TLS relay viewer
connection. `trial_socket` must point inside a canonical private `0700`
directory (`/run/esf-v2/trial`).

```json
{
  "project": "power",
  "console_url": "https://127.0.0.1:7331",
  "console_bearer_file": "/etc/esf/v2/console.token",
  "listen_address": "127.0.0.1:8443",
  "tls_cert_file": "/etc/esf/v2/tls/gateway.crt",
  "tls_key_file": "/etc/esf/v2/tls/gateway.key",
  "socket": "/run/esf-v2/operator/operator.sock",
  "operator_gid": 2000,
  "operator_registry_file": "/etc/esf/v2/gateway/registry.json",
  "coordinator_socket": "/run/esf-v2/command/command.sock",
  "trial_socket": "/run/esf-v2/trial/trial.sock",
  "coordinator_public_key_file": "/etc/esf/v2/gateway/coordinator-public.pem",
  "trial_relay_ca_file": "/etc/esf/v2/gateway/trial-relay-ca.pem",
  "intake_key_file": "/etc/esf/v2/gateway/intake.key",
  "decision_key_file": "/etc/esf/v2/gateway/decision.key",
  "read_key_file": "/etc/esf/v2/gateway/read.key",
  "tenant_id": "lab-tenant",
  "team": "product",
  "sponsor": "sponsor",
  "conversation_id": "lab-local",
  "session_ttl_seconds": 1800,
  "bootstrap_ttl_seconds": 60
}
```

`tenant_id` must match the policy `Approvals.Tenant`, `team` must be a key in
the policy `Teams` map, and optional `sponsor`, when non-empty, must equal that
team's policy `Sponsor`; `conversation_id` defaults to `local` when empty.
Signed V2 actions require `tenant_id` and a `teams_user_id` on the operator
registry principal, and the coordinator rechecks current team membership. Keep the gateway config, keys, registry, coordinator
public key copy, CA bundle and TLS key in owner-only files under `/etc/esf/v2`
(using `/etc/esf/v2/gateway/` and `/etc/esf/v2/tls/` as shown); do not reuse
the proof key, journal signing key or console bearer as gateway keys.

The gateway's `serve` hosts the authenticated reviewer viewer at
`/gateway/trial/viewer?ticket=...` with embedded `/gateway/trial/viewer.js` and
`/gateway/trial/viewer.css`, the same-origin session route
`/gateway/trial/session`, SSE stream `/gateway/trial/stream`, input POST
`/gateway/trial/input` and end POST `/gateway/trial/end`. Every viewer request
requires a gateway session bound to the exact reviewer, project, role class,
assignment and candidate; the browser never receives the relay address, grant,
assertion or signing material. An eligible assigned reviewer starts and ends
sessions with:

```sh
factory order gateway trial begin power-1 --socket /run/esf-v2/operator/operator.sock \
  --assignment trial-ana [--candidate sha256:<64 hex>] [--request-id trial-req-1]
factory order gateway trial end power-1 --socket /run/esf-v2/operator/operator.sock \
  --session <session> [--request-id trial-end-1]
```

`trial begin` calls the coordinator trial socket, verifies the signed grant
and viewer assertion when `coordinator_public_key_file` is configured, and
prints the one-time viewer URL plus session material; the reviewer opens that
URL in their own authenticated gateway browser session. `trial end` records
the reviewer end through the coordinator and closes the bridge.

`/etc/esf/v2/gateway/registry.json` maps distinct local UIDs to distinct
policy people and read role classes (`reader`, `contributor`, `reviewer`,
`trial`). `teams_user_id` remains required for signed V2 actions and is checked
against the policy person's linked identity; it is not a Teams service
dependency for local OS authentication. Example with two distinct operators:

```json
{
  "schema": "esf/operator/registry/v1",
  "principals": [
    {"uid": 2001, "person": "ana", "project": "power", "roles": ["reviewer", "reader"], "teams_user_id": "teams-ana"},
    {"uid": 2002, "person": "tom", "project": "power", "roles": ["contributor", "reader"], "teams_user_id": "teams-tom"}
  ]
}
```

A local operator requests a one-time browser session as their own account:

```sh
factory order gateway session --socket /run/esf-v2/operator/operator.sock --role reviewer
```

The CLI prints a single-use short-lived link and handles no gateway private
key or console bearer. Open the link in the reviewer's own browser; the gateway
sets a person-bound session and proxies only read-only console GETs with fresh
head/projection-bound assertions. Authenticated actions use the same operator
socket (`factory order gateway submit|contribute|inspect|inbox|ack|pickup|confirm|package|feedback|ask-owner|resolve|export --socket ...`).

### Local proof service (`esf-v2-proof.service`)

`/etc/esf/v2/proof.json` uses the exact owner-only proof service fields
`project`, `policy_file`, `public_key_file` (the trusted order journal
verification key), `journal_root` and `audit_root` (the read-only canonical V2
journal and anchor directories), `proof_key_file` (owner-only PKCS#8 Ed25519
proof private key), `socket`, and optional `profile_file` (owner-only V2
qualification profile used to revalidate policy-bound proof scope). The proof key is distinct from the gateway
read key; the policy must select `proof_key_mode`/`ProofKeyMode` `"dedicated"`,
pin a matching 32-byte `proof_key`/`ProofKey` distinct from `ReadPublicKey`,
and set `Approvals.ProofSocket: "/run/esf-v2/proof/proof.sock"`. The
coordinator's policy/presentation checks use the same dedicated proof key and
socket.

```json
{
  "project": "power",
  "policy_file": "/etc/esf/v2/proof/policy.json",
  "public_key_file": "/etc/esf/v2/proof/journal-public.pem",
  "profile_file": "/etc/esf/v2/console/v2-profile.json",
  "journal_root": "/var/lib/esf/orders/private/v2/power/journal",
  "audit_root": "/var/lib/esf/order-audit/private/v2/power",
  "proof_key_file": "/etc/esf/v2/proof/proof-key.pem",
  "socket": "/run/esf-v2/proof/proof.sock"
}
```

The proof service opens no network listener, never opens a writer desk and
returns only a signed allow acknowledgement or denial. Missing, mismatched,
loose or `legacy-read` policy/key/socket settings fail before listening.

### Trial relay (`esf-v2-relay.service`)

The lab trial relay runs `factory order gateway trial relay
/etc/esf/v2/relay.json`. `/etc/esf/v2/relay.json` is an owner-only regular
JSON file with strict unknown-field rejection; every named file is validated
before any listener opens. Example:

```json
{
  "project": "power",
  "listen_address": "0.0.0.0:7443",
  "tls_cert_file": "/etc/esf/v2/tls/relay.crt",
  "tls_key_file": "/etc/esf/v2/tls/relay.key",
  "allowed_relays": ["relay.lab.example:7443"],
  "allowed_origins": ["https://trial.lab.example"],
  "coordinator_trial_socket": "/run/esf-v2/trial/trial.sock",
  "coordinator_public_key_file": "/etc/esf/v2/relay/coordinator-public.pem",
  "limits": {
    "max_frame_bytes": 65536,
    "max_export_bytes": 65536,
    "max_input_bytes": 64,
    "max_frames_per_second": 240,
    "max_bytes_per_second": 2097152,
    "max_width": 1920,
    "max_height": 1080,
    "max_sessions": 16
  },
  "check_timeout_seconds": 5
}
```

- `project` must be an enrolled project id matching the coordinator/grants.
- `listen_address` is `host:port`; every non-loopback listener requires TLS
  (`tls_cert_file` and `tls_key_file` are owner-only regular files and both
  required together). The certificate must be valid for the relay endpoint
  (`relay.lab.example:7443` in the example). The gateway uses its owner-only
  `trial_relay_ca_file` for a private CA; the qualified guest template must
  trust the relay certificate chain (install a private lab CA in the template
  or use a certificate trusted by the guest image).
- `allowed_relays` is a bounded non-empty allowlist of canonical `host:port`
  relay endpoints; it must contain the configured coordinator
  `v2_trial_relay` (`relay.lab.example:7443`) and every grant relay.
- `allowed_origins` is a bounded non-empty allowlist of HTTPS origins with no
  path, query, fragment or userinfo; it must contain the profile `trial.origin`
  (`https://trial.lab.example`). Both allowlists reject duplicates and bound
  their size.
- `coordinator_trial_socket` is the absolute canonical coordinator trial socket
  inside a private `0700` directory (`/run/esf-v2/trial/trial.sock`, created by
  the coordinator from `v2_trial_socket`). The relay calls the coordinator's
  `Check` and `Attach` RPC there at authorization, attachment, renewal and
  every forwarded frame and subscribes to signed `open`/`close`/`revoke`
  control frames.
- `coordinator_public_key_file` is an owner-only regular file with the trusted
  coordinator public key used to verify grants, viewer assertions and signed
  control frames; it is the same public key as the proof service's
  `public_key_file`, never the journal signing private key.
- `limits` is optional and, when present, must name all fields shown above
  within protocol bounds (frame/export/input bytes, frames and bytes per second,
  width/height, sessions); omitted uses the default trial limits.
  `check_timeout_seconds` is optional, 1-60 seconds, default 5.

The relay reads no journal and holds no gateway key, console bearer or candidate
evidence. The gateway's `serve` hosts the browser viewer page/bridge for an
eligible reviewer's session and binds the signed reviewer grant, assignment and
candidate to the exact gateway session. The verification worker installs the
exact candidate and starts the profile-pinned guest-side trial browser/client
from the trial guest template contract; that client opens only the outbound
ticket-authenticated TLS relay channel and exchanges framed display/input/
export data. The guest has no direct ingress and receives no gateway, reviewer,
journal or model secret. Revocation, expiry, worker loss or candidate
replacement tears down and reconciles the owned guest before a trial receipt
can retire.

## Install and operate the host services

Install the unit examples as root after provisioning accounts, directories and
owner-only configuration. They are examples for a dedicated single-node lab;

```sh
sudo install -m 0644 deploy/lab/esf-v2-console.service /etc/systemd/system/
sudo install -m 0644 deploy/lab/esf-v2-gateway.service /etc/systemd/system/
sudo install -m 0644 deploy/lab/esf-v2-proof.service /etc/systemd/system/
sudo install -m 0644 deploy/lab/esf-v2-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Start proof, console, gateway and relay only after the V2 profile/pins,
policy/public keys, credentials, storage and socket directories are valid and
the mandatory pre-lab checks are recorded. Enable the units with systemd only
when the host should start them at boot; do not run duplicate host service
processes or a second worker replica. Each unit uses `User=esf-v2`,
`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`,
`ProtectHome=true`, `RestrictAddressFamilies` limited to Unix/loopback/TLS
traffic where applicable, `UMask=0077`, `LimitCORE=0` and explicit
`ReadOnlyPaths`/`ReadWritePaths`:

| Unit | Command | Writable path | Read-only paths |
| --- | --- | --- | --- |
| `esf-v2-console.service` | `factory --config /etc/esf/v2/console.toml console --listen 127.0.0.1:7331 --read-token-file /etc/esf/v2/console.token --tls-cert-file /etc/esf/v2/tls/console.crt --tls-key-file /etc/esf/v2/tls/console.key --refresh 15s` | none (private `/tmp` only) | `/etc/esf/v2`, data/audit roots |
| `esf-v2-gateway.service` | `factory order gateway serve /etc/esf/v2/gateway.json` | `/run/esf-v2/operator` (socket only) | `/etc/esf/v2`, `/run/esf-v2/command`, `/run/esf-v2/trial` |
| `esf-v2-proof.service` | `factory order gateway proof serve /etc/esf/v2/proof.json` | `/run/esf-v2/proof` (socket only) | `/etc/esf/v2`, data/audit roots |
| `esf-v2-relay.service` | `factory order gateway trial relay /etc/esf/v2/relay.json` | none (private `/tmp` only) | `/etc/esf/v2`, `/run/esf-v2/trial` |

The systemd units are examples; validate them on the target host with
`systemd-analyze verify deploy/lab/*.service` after installing the `factory`
binary and service accounts, and inspect effective service permissions and
traffic with `systemd-analyze security`/site network controls. The render and
syntax checks in this repository do not prove that a deployed host enforces
them.

## Backup and dry-run restore check

`deploy/lab/backup.sh` copies the data and audit volumes, an
operator-exported Temporal durable-state snapshot, configuration files,
public keys and host service config into a new `0700` archive directory with a
SHA-256 `manifest.sha256` and a small `snapshot.json` descriptor. It refuses
symlinks/special files, duplicate config basenames, missing/extra inputs,
existing output directories and snapshots over its file/byte limits
(`ESF_BACKUP_MAX_FILES`, default 200000; `ESF_BACKUP_MAX_BYTES`, default
107374182400). It normalizes the archive to owner-only permissions and logs
only counts, never file contents or secrets.

`deploy/lab/restore-check.sh` validates the archive layout, owner-only
permissions, manifest format/coverage and hashes, refuses missing/extra files,
manifest mismatches, traversal paths, wrong expected public keys/configs and
admission-open/loose gates. It requires an owner-only gate file containing
exactly `closed`, copies the data set into a fresh private restore root,
re-verifies every copied byte against the manifest, renders a read-only reader
config from a template (replacing `@RESTORE_ROOT@`, refusing `key_file` and
`permission_token_file`), and invokes only:

```sh
factory --config <rendered-reader.toml> order v2 restore check <baseline.json> [--guests <guests.json>]
```

It never starts a worker or service and never reopens admission. Real lab
backup/restore rehearsal is unit U11; this repository verifies the scripts and
fixtures synthetically with `bash deploy/lab/tests/backup-restore.sh` and
`bash deploy/lab/tests/host-material.sh`.

Operational outline for the later U11 rehearsal (admission must already be
closed and workers fenced before the snapshot; do not run these commands while
admission is open):

```sh
# 1. Drain/fence protected admission and stop workers; record the closed gate
#    outside the restored volumes (for example /run/esf-v2/admission.state).
printf 'closed\n' | sudo install -m 0600 -o esf-v2 -g esf-v2 /dev/stdin /run/esf-v2/admission.state

# 2. Snapshot data, audit, exported Temporal state, configs, keys and host configs.
sudo deploy/lab/backup.sh --output /var/backups/esf-v2/lab-$(date -u +%Y%m%dT%H%M%SZ) \
  --data /var/lib/esf/orders --audit /var/lib/esf/order-audit \
  --temporal /var/lib/esf-v2/temporal-export \
  --config /etc/esf/v2/coordinator/factory.toml \
  --config /etc/esf/v2/console.toml \
  --public-key /etc/esf/v2/proof/journal-public.pem \
  --host-config /etc/esf/v2/gateway.json \
  --host-config /etc/esf/v2/gateway/registry.json \
  --host-config /etc/esf/v2/proof.json \
  --host-config /etc/esf/v2/relay.json

# 3. Capture a restore baseline while fenced (see docs/order-deployment.md and
#    docs/order-cli.md for the reader config and baseline commands), then run
#    the dry-run restore check against a copied data set. The template uses
#    @RESTORE_ROOT@ for root/audit_root paths pointing at the copy.
sudo deploy/lab/restore-check.sh --archive /var/backups/esf-v2/<archive> \
  --admission-gate /run/esf-v2/admission.state \
  --reader-config-template /etc/esf/v2/restore-reader.template.toml \
  --baseline /run/esf-v2/restore-baseline.json \
  --guests /run/esf-v2/guests.json \
  --expected-public-key /etc/esf/v2/proof/journal-public.pem \
  --expected-config /etc/esf/v2/coordinator/factory.toml \
  --factory-bin /usr/local/bin/factory \
  --restore-root /run/esf-v2/restore-dry-run
```

The restore template must contain `@RESTORE_ROOT@` in the path fields and must
not contain `key_file` or `permission_token_file`. Example:

```toml
[orders]
mode = "disabled"
repositories = ["https://github.com/acme/api.git"]
policy_file = "/etc/esf/v2/console/policy.json"
public_key = "/etc/esf/v2/console/journal-public.pem"
root = "@RESTORE_ROOT@/data/private"
audit_root = "@RESTORE_ROOT@/audit/private"
v2_mode = "shadow"
v2_queue = "protected-v2"
v2_execution_queue = "protected-v2-execution"
v2_verification_queue = "protected-v2-verification"
v2_profile_file = "/etc/esf/v2/console/v2-profile.json"
```

After a real restore, rotate staged credentials, recreate pods with the
restored data/audit pair, run health/inventory/cutover/restore checks and keep
every mismatched order on hold until reconciled as described in
[docs/order-deployment.md](../../docs/order-deployment.md). Do not reopen
protected admission based on the synthetic fixture tests; the retained real lab
rehearsal evidence is recorded with the
[v2-lab-qualification template](../../docs/v2-lab-qualification.md) and
verified by `scripts/esf-v2-lab-qualification.sh --record`.

## Site gates and qualification boundary

The lab operator owns the site provisioning gates: real Temporal service and
distinct queues, real CubeSandbox template/isolation/observer/meter/cutover
signer, real pinned planning/feedback/builder/installer/verifier/observer/
sanitizer programs and the pinned guest-side trial browser/client and template
contract, distinct local operator accounts/registry, GitHub permission facts,
allowlisted/TLS relay, storage and effective CNI enforcement, real backup/
restore rehearsal, measured cost/effort and offline evidence verification.
These are the eight mandatory real-path gates in
[docs/order-qualification.md](../../docs/order-qualification.md) and the
[lab qualification record](../../docs/v2-lab-qualification.md).

Missing or failed mandatory gates keep lab qualification **not passed** and
protected admission closed; only the retained U11 lab batch with every
mandatory gate passing and hash-verified evidence yields `pass` from
`scripts/esf-v2-lab-qualification.sh`. Its `--dry-run` is only a repository/CI
preflight and never yields pass. Legitimate deferrals (full ESF 1.0 release
qualification, HA/multi-node, external IEC audit/certification,
Teams/enterprise IdP, indOS product implementation/acceptance and V2
merge/deploy/release automation) are listed separately, are never presented as
covered, and a lab pass is not full ESF 1.0 release qualification and does not
authorize merge, deployment or release.
