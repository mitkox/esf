# Work order operator commands

Use `factory --config /etc/esf/factory.toml order …` on a trusted operator
host. Keep the order store, audit volume, policy and command output private.
Start with the [project setup and worked example](industrial-work-orders.md).
The [console access protocol](order-access.md) covers reviewer access.

V2 is opt-in per project through a validated `orders.v2_mode` activation row:
`disabled` (the default) keeps V1 only, `shadow` permits planning and draft
work only, `protected` permits authorized protected work, and `drain` refuses
new orders and new effects while serving active decisions, cleanup,
reconciliation and exports. The shipped CLI exposes V2 intake, inspection,
authenticated gateway actions, package review, export, worker, dispatch, scan,
wake, stop, health, restore, cutover and offline verification surfaces.

## Prepare and inspect

| Command | Result |
| --- | --- |
| `order sign-input FILE TEAM_KEY` | On the team's signing host, timestamp and sign an unsigned JSON export. Write the signed bytes to stdout without a final newline. |
| `order harness-digest NAME` | Validate the protected generic interface and hash its settings for `Runtime.HarnessDigest`. Pin the template and the executable in `Runtime.AgentDigest` separately. |
| `order import ORDER FILE` | Verify a signed team export and report the current revision, missing inputs and stale inputs. |
| `order plan ORDER` | Compile the current inputs using the configured planner in a protected Cube. |
| `order health ORDER STALE_AFTER` | Emit a private health summary for an alert manager. For example, `order health meter 45m` flags an open order with no durable update for 45 minutes. |
| `order show ORDER` | Read the current review record as JSON, including outstanding questions, blockers and proof references. |

The unsigned export and private key must be owner-only regular files. Supply
an absolute path to the team's Ed25519 PKCS#8 PEM key. Keep both unsigned
and signed exports within 1 MiB each. Preserve the signed bytes exactly.
Only import verifies the team mapping and revision chain.

Use the journal public key for reads. Import, planning, challenge issuance,
decision recording, stop and reconciliation also require the journal signing
key. Keep those permissions separate from the accounts running read-only
commands.

## Record a human decision

Set `orders.permission_token_file` to an absolute, owner-only file holding a
dedicated GitHub token for collaborator permission reads. Configure the
provider endpoint under `[forge.github]`. The order commands never fall back
to the delivery credential. The [Teams gateway and proof service](order-decisions.md)
must be active. Keep both decision inputs in regular owner-only files of
at most 1 MiB each.

1. Run `order challenge ORDER REVIEWER ROLE CONTENT` for one registered
   person and role. `CONTENT` holds a JSON answer object. Use `{}` for an
   empty answer or supply the applicable `Question`, `Choice`, `Reason`,
   `Answers` and `Feedback` fields. The resulting signed challenge binds the
   reviewer, order, subject and answer.
2. Have the configured Teams gateway present the challenge to the person
   and capture their confirmed action. The gateway supplies a signed
   `Event` and the bound `Content` in a JSON response object. Issuing the
   challenge alone grants no permission.
3. Run `order decide ORDER RESPONSE`. The command verifies the gateway
   response, checks current permissions and reports the saved stage.
   Entering `Running` triggers dispatch. If the command reports that the
   decision was saved but dispatch is unavailable, restore Temporal access
   and run `order resume ORDER`. Keep the original decision in place.

For the example project's initial review, prepare a challenge for `lead`.
Send the resulting file and answer to the trusted gateway. Run the final
command only after receiving its confirmed response.

```sh
umask 077
printf '%s\n' '{}' > answer.json
factory --config /etc/esf/factory.toml order challenge meter lead owner answer.json > challenge.json
# Wait for the gateway to deliver response.json.
factory --config /etc/esf/factory.toml order decide meter response.json
```

For the final review use `qa review` in place of `lead owner` and prepare
fresh files. For an attestation set `Answers` to an object mapping the ID
of each manual check assigned to this role to `true`, including manual
returns. Omit automated checks. A negative
assessment calls for a return or rejection.

Run `order worker coordinator` and `order worker execution` as separate
long-running processes with their respective operator configurations.
`order resume ORDER` reads the existing authorization and requires Temporal
access. It cannot grant an approval.

## V2 work orders

The V2 operator surfaces are:

| Command | Result |
| --- | --- |
| `order v2 serve SOCKET` | Serve the private V2 gateway socket. |
| `order v2 submit ENVELOPE` | Submit one gateway-signed feature request. |
| `order v2 contribute ORDER ENVELOPE` | Add one gateway-signed contribution to an order. |
| `order v2 inspect ORDER ASSERTION` | Inspect one order through a signed read assertion. |
| `order v2 team-import ORDER FILE` | Import one signed team statement into an order. |
| `order v2 worker coordinator\|execution\|verification` | Serve one opt-in V2 worker role on its isolated Temporal queue. |
| `order v2 dispatch ORDER` | Start or reconcile the durable V2 coordinator workflow for one order. |
| `order v2 scan` | Start every V2 order whose journal permits a coordinator run. |
| `order v2 wake ORDER` | Signal the coordinator to reread the journal now. |
| `order v2 stop ORDER` | Record the operator-stop hold, then request workflow cancellation. |
| `order v2 cutover bind FILE` / `status` | Bind or inspect the V2 project opening balance. |
| `order v2 health ORDER STALE_AFTER` | Report private V2 order health for an alert manager. |
| `order v2 restore baseline` / `check BASELINE` | Capture or verify V2 restore anchors. |
| `order v2 package route ORDER` / `status ORDER` | Route or inspect package-review assignments, obligations, corrections and outcomes. |
| `order v2 package issue` / `decide` | Local coordinator compatibility commands for package pickup and explicit confirmation; production operators use `order gateway`. |
| `order v2 export ORDER [DIGEST]` | Export a candidate evidence bundle from a local reader/writer desk; production operators use the authenticated `order gateway export`. |
| `order v2 inventory [FILE]` | Export authenticated provider guest inventory as bounded owner-only JSON compatible with `--guests`. |
| `order v2 reconcile-creation ORDER EFFECT [--guests FILE] [--evidence FILE]` | Resolve one lost creation reply from owned guest inventory; signed no-start evidence resolves an empty inventory with zero spend. |
| `order v2 reconcile-trial ORDER` | Reconcile interrupted trial sessions and owned cleanup from provider inventory. |
| `order v2 cleanup-guests [ORDER]` | Destroy only proven-owned attempt, qualification and trial guests; prints counts only. |
| `order v2 verify BUNDLE PUBLIC_KEYS [--head DIGEST --generation N --as-of RFC3339] [--require-current]` | Verify an export offline against independently trusted keys and an external head. |

### Authenticated operator actions through the gateway

Production V2 writes and private reads go through the local operator gateway.
The gateway derives the local principal from kernel peer credentials and its
owner-only registry; the CLI sends no person, project or role and reads no
gateway key or console bearer. `--socket` names the group-owned operator
socket.

| Command | Result |
| --- | --- |
| `order gateway submit TEXT [--request-id ID]` | Sign and submit one ordinary-language request. A retry with the same request ID and content returns the recorded order and receipt; changed content is refused. |
| `order gateway contribute ORDER TEXT [--request-id ID --revision N --parent ID --candidate-digest DIGEST --generation N]` | Add one contribution attributed to the authenticated principal, optionally bound to a parent contribution and displayed candidate. |
| `order gateway inspect ORDER` / `inbox ORDER` | Read the role-filtered V2 view or pending decision deliveries for the authenticated person. |
| `order gateway ack ORDER DELIVERY [--request-id ID]` | Durably acknowledge one delivery once; replay with the same request ID returns the recorded acknowledgement. |
| `order gateway pickup ORDER ASSIGNMENT ANSWER [--request-id ID]` | Request the exact presentation, delivery and a fresh factory-signed challenge for an eligible assignment and frozen answer. No vote is recorded. |
| `order gateway confirm ORDER PICKUP --confirm-verdict VERDICT` | Explicitly confirm the frozen answer against its challenge. `--confirm-verdict` is required and must match the answer; the gateway signs the observed decision event. |
| `order gateway package route ORDER` / `status ORDER` | Route package-review seats or inspect obligations, outcomes, corrections and holds. |
| `order gateway package accept ORDER ASSIGNMENT ANSWER --confirm accept` | Pick up and confirm a package acceptance. The coordinator still enforces assigned judgments, distinct-person quorum, required trial receipts, machine checks, proof access and unresolved holds. |
| `order gateway package return ORDER ASSIGNMENT ANSWER --confirm return` | Confirm a return with one named failed obligation and concrete correction. |
| `order gateway package reject ORDER ASSIGNMENT ANSWER --confirm reject` | Confirm a rejection without success. A closed replay prints the recorded outcome and exits closed. |
| `order gateway feedback ORDER CLAIM [ADVICE] [--request-id ID]` | Submit an attributed feedback claim; unknown or unmapped input is refused or visibly held, never silently dropped. |
| `order gateway ask-owner ORDER REPORT [--request-id ID]` | Route one competing-interpretation report to its mapped owner. |
| `order gateway resolve ORDER REPORT --verdict uphold\|change [--reason TEXT] [--request-id ID]` | Record a resolution only when the authenticated person is the report's mapped owner under current policy. |
| `order gateway export ORDER [DIGEST]` | Authenticated export of a candidate evidence bundle for offline verification. |
| `order gateway trial begin ORDER --assignment ID [--candidate DIGEST] [--request-id ID]` | Authenticate the assigned reviewer, obtain one coordinator-signed trial grant and viewer assertion, and print the one-time viewer URL. Wrong principal, role, candidate, assignment, expired grant or replay is refused. |
| `order gateway trial end ORDER --session SESSION [--request-id ID]` | End the reviewer's own trial session through the coordinator; teardown/cleanup and signed usage remain separate before a receipt seals. |
| `order gateway trial relay CONFIG` | Run the allowlisted TLS lab trial relay; it calls the coordinator's `Check`/control RPC and holds no journal or gateway key. |
| `order gateway serve CONFIG` | Run the local operator gateway (intake/decision actions, read-only console proxy and gateway-hosted reviewer viewer) from its owner-only config. |
| `order gateway proof serve CONFIG` | Run the separate local proof service with the dedicated proof key and read-only journal/audit access. |
| `order gateway session --socket SOCKET [--role ROLE]` | Issue one short-lived single-use browser session link for the authenticated local OS principal; the CLI holds no gateway key or console bearer. |

`pickup` prints JSON containing the presentation, assignment, delivery and
challenge; save it and pass the file to `confirm`. `confirm` and the package
`accept`/`return`/`reject` commands require an explicit matching verdict flag
and answer file; no verdict is preselected or defaulted. The gateway signs
read-only actions with the read key and command/decision actions with the
decision key; private keys never leave the gateway and never appear in CLI
output. Refusal classes map to the exit statuses below (stale, expired or
policy-changed to 3; closed recorded outcomes to 4; unavailable dependencies
to 5; other refusals to 2).

### Start V2 workers

Each V2 role validates activation, role, its three distinct queues, credential
files, durable roots and the expected `ESF_EXPECT_V2_MODE`,
`ESF_EXPECT_V2_QUEUE`, `ESF_EXPECT_V2_EXECUTION_QUEUE`,
`ESF_EXPECT_V2_VERIFICATION_QUEUE` and `ESF_EXPECT_ORDER_PROJECT` environment
values before registering a Temporal poller. V2 workers reject delivery
capabilities such as lifecycle, forge and evidence.

| Role | Queue | Registration and credentials |
| --- | --- | --- |
| `order v2 worker coordinator` | V2 coordinator queue | Registers `V2OrderWorkflow`, `V2AttemptWorkflow` and all coordinator journal/lifecycle activities, wires the protected default attempt host (guarded provider, admitted observer meter and authenticated provider guest inventory) only for `protected` mode, serves configured `v2_command_socket` / `v2_admission_socket`, and runs the periodic start scan. Requires the journal signing key; the permission token file stays separate. |
| `order v2 worker execution` | V2 execution queue | Journal-free execution worker: registers only `V2AttemptWorkflow`. Rejects the journal signing key and permission token. |
| `order v2 worker verification` | V2 verification queue | Registers `V2VerificationQualify` and `V2VerificationTrial` after validating its credential-free role JSON (`esf/order/verification/config/v2`), the shared read-only profile/pins (no operator/provider/coordinator/journal or gateway credentials; the optional bounded `trial.identity` lab test credential is the profile's only exception), distinct input/output/observer mounts and its admission/observer sockets. It rejects journal data/audit, policy, permission token, model/harness, gateway/proof and delivery authority before a poller starts, opens no journal desk, reads only its read-only digest input and writes only its output staging. |

`order worker coordinator` and `order worker execution` keep the V1 path when
`orders.v2_mode` is empty or `disabled`. With V2 active they validate and start
the matching V2 role as well; `order worker verification` has no V1
counterpart and requires an enabled V2 activation. `order v2 worker` accepts
`coordinator`, `execution` and `verification`.

### Coordinator controls

The coordinator workflow is durable and bound to one order by its stable
workflow id. The journal remains the sole authority; these commands prompt
work that the journal already permits:

- `order v2 dispatch ORDER` starts or reconciles the coordinator run from the
  order's committed start request. A duplicate start reconciles against the
  recorded execution instead of starting a second run.
- `order v2 scan` starts every order whose journal permits a run, including
  pending planning, draft, scope review, execution, package review and
  returned work. It prints a result for every pending order, reports
  independent start failures without hiding successful starts, and exits
  nonzero when any start failed.
- `order v2 wake ORDER` sends the wake signal to the existing coordinator
  workflow. The signal grants no authority; a durable timer is still the
  lost-signal path.
- `order v2 stop ORDER` records the durable operator-stop hold before it
  requests Temporal cancellation, so a lost cancellation reply cannot make
  the order eligible for later work. A repeated stop is idempotent.

Activation mode is enforced explicitly at runtime rather than by leaving a
seam nil:

- `shadow` permits planning and draft work and explicitly refuses protected
  attempts, qualification, trials and protected guest creation. Planning
  reservations and planning guests are permitted through the guarded provider
  and admitted meter.
- `protected` wires protected attempts, qualification, trials and guest
  creation under the current grant.
- `drain` refuses new orders, new attempts, qualification, trial starts and
  guest creation while still wiring decisions, cleanup, cancellation,
  reconciliation, trial retirement, settlement and exports.

V2 package review and export commands use the same coordinator authority and
are exposed through the operator gateway and the shipped CLI above. The chart
keeps V2 disabled by default; a non-disabled `orders.v2Mode` renders the
coordinator, execution and verification Deployments with distinct queues,
Secrets, claims, profile/verification mounts and shared host sockets. See
[deploy protected work order workers](order-deployment.md) for deployment and
[lab qualification](order-qualification.md) plus the
[v2-lab-qualification record template](v2-lab-qualification.md) for the
mandatory real-path gates. A rendered chart or CLI smoke test is not lab
qualification: missing, failed or unproven mandatory gates keep the result
`not passed` and protected admission closed.

### Planning, settlement and admission socket

Pre-grant planning reservations are legal only in `Intake`, `Draft` or
`ScopeReview` and are gated by a reconciled bound opening balance, the project
and order ceilings, the `planning` phase share and `max_plans`. A planning
reservation binds its discovery/proposal effect and lease and never authorizes
protected dispatch or attempts. Production attempts meter through
`OrderRuntime.MeterAdmitted`; a hold, budget or cutover denial before the
first-use boundary prevents the observer call.

Only a signed final measurement books actual spend. A confirmed teardown is
cleanup evidence: `order v2 health` and the ledger keep the reservation and
claims held until a signed final measurement or signed no-start evidence
settles them. Unconfirmed cleanup, dropped usage, stale or tampered evidence
and duplicate deliveries with a different amount never release the ceiling.

Set `[orders].v2_admission_socket` to an owner-only private path in the
coordinator configuration to serve the narrow admission socket. Journal-free
verification callers build a client with `OpenV2AdmissionClient`, which holds
no signing key or writer desk and fails closed when the socket is absent. The
server applies the gateway's service-peer restriction and bounded frames for
claim, begin, record and settlement primitives.

### Inventory, reconciliation and cleanup

The provider guest inventory is the authenticated source of live ownership
data, read through the coordinator's Cube credentials. Export it to an
owner-only (`0600`) file and pass that file to `--guests`; a relative path,
public directory, public target file or symlink is refused:

```sh
factory --config /etc/esf/v2-writer.toml order v2 inventory /run/esf-guests.json
factory --config /etc/esf/v2-reader.toml order v2 health power-1 45m --guests /run/esf-guests.json
factory --config /etc/esf/v2-writer.toml order v2 reconcile-creation power-1 effect-1
factory --config /etc/esf/v2-writer.toml order v2 reconcile-creation power-1 effect-1 \
  --evidence /run/esf-no-start.json
factory --config /etc/esf/v2-writer.toml order v2 reconcile-trial power-1
factory --config /etc/esf/v2-writer.toml order v2 cleanup-guests power-1
```

`reconcile-creation` binds exactly one owned guest, keeps ambiguous ownership
or unavailable inventory held, and releases the ceiling without spend only
with signed no-start evidence. `reconcile-trial` records confirmed cleanup or
visible uncertainty and never invents a trial receipt. `cleanup-guests` never
creates work and never removes planning, unrelated or unattributed guests; it
reports removal only after a fresh provider inventory confirms absence.

The `order v2 cutover`, `order v2 health` and `order v2 restore` commands open
the local V2 journal through `OpenV2OrderDesk`. Their `--config` file must be an
operator configuration with a non-disabled `[orders].v2_mode` (`shadow`,
`protected` or `drain`) and explicit V2 queues; an empty or `disabled`
`[orders].v2_mode` fails with `V2 work orders disabled`. For example,
`/etc/esf/v2-reader.toml` can contain this `[orders]` section (merge it into a
working factory configuration if you run `factory config validate`):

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

The journal root and audit root must be existing canonical private directories
(`0700`), and the policy and public key must be regular owner-only files
(`chmod 600`). `order v2 health`, `order v2 restore baseline`,
`order v2 restore check`, `order v2 cutover status`, `order v2 inventory` and
`order v2 cleanup-guests` open the desk read-only and do not need `key_file`.
`order v2 cutover bind`, `order v2 reconcile-creation`, `order v2
reconcile-trial`, `order v2 dispatch`, `order v2 scan`, `order v2 wake`, `order
v2 stop` and the V2 coordinator worker open a writer desk and need `key_file`
pointing to the coordinator journal signing key; cutover bind also needs a
policy whose `options.v2_budget` names the billable account. `inventory`,
`reconcile-creation`, `reconcile-trial` and `cleanup-guests` also need the
`[cube]` provider configuration so they can read the authenticated inventory;
`inventory` and `cleanup-guests` never call Create.

```sh
factory --config /etc/esf/v2-reader.toml order v2 health power-1 45m --authority-window 2h
factory --config /etc/esf/v2-reader.toml order v2 cutover status
umask 077
factory --config /etc/esf/v2-reader.toml order v2 restore baseline > order-baseline.json
chmod 600 order-baseline.json
factory --config /etc/esf/v2-reader.toml order v2 restore check order-baseline.json --guests /run/esf-guests.json
```

For `order v2 cutover bind`, copy the reader file to `/etc/esf/v2-writer.toml`
and add `key_file = "/etc/esf/credentials/journal-private.pem"` to its
`[orders]` section:

```sh
factory --config /etc/esf/v2-writer.toml order v2 cutover bind cutover.json
```

The restore baseline and the `--guests` guest inventory must be regular,
non-symlinked, owner-only files (`chmod 600`); keep them outside the restored
volumes. The `restore` commands use a read-only desk and cannot act as the
coordinator.

### Verify a V2 export offline

Export a candidate bundle through the authenticated local gateway:

```sh
umask 077
factory order gateway export --socket /run/esf/operator/operator.sock ORDER > package.json
```

`order v2 export ORDER [DIGEST]` remains available for a local reader/writer
desk. Verification is always offline:

```sh
umask 077
factory order v2 verify package.json /etc/esf/trust/order-public-keys.pem \
  --head <trusted candidate digest> --generation <trusted generation> \
  --as-of <trusted RFC 3339 time>
```

`order v2 verify` reads only the bundle and trusted public keys. It makes no
gateway or coordinator call and works after those services are stopped.
Pass `--head` and `--generation` together with `--as-of` from an independently
trusted checkpoint. Add `--require-current` to fail when the export is not the
trusted active candidate. Omit the head to keep `freshness` visible as
`unknown`. A historical export stays verifiable when the trusted head names it.
Verification grants no publication, merge, deployment or release authority.

### Exit status

| Code | Meaning |
| --- | --- |
| 0 | Success; the printed JSON record is authoritative. |
| 1 | Any other command error. |
| 2 | Refused: malformed or non-canonical file, failed signature or integrity check, unknown digest, or a gateway action refusal such as ineligible, wrong person/key/purpose, conflict or insufficient evidence. |
| 3 | Stale or no usable anchor: the trusted head is not this candidate, the evidence is not current, or a gateway action was stale, expired or bound to a changed policy. |
| 4 | Closed or recorded outcome: the export or gateway confirmation records a returned or rejected candidate. |
| 5 | Unavailable dependency: configuration, authority, proof, desk or workflow access is unavailable. |

A closed or recorded export still prints the JSON verdict, so an operator can
see the recorded outcome and reason.

## Poll for problems

Run `factory --config /etc/esf/reader.toml order health meter 45m` from a
trusted scheduler and alert on nonzero exit, timeout or missing output.
Choose a positive duration longer than the longest expected interval between
journal updates, including time spent waiting for a reviewer. JSON contains
the stage, last update, counts, reserved execution spend and alert codes.
The probe reads the journal and rechecks the full evidence packet during
`ArtifactReady`. Use an interval appropriate for the packet size.

Investigate `held`, `grant_invalid`, `planning_limit`, `stale`,
`review_expired`, `review_blocked`, `evidence_invalid`,
`inputs_or_policy_invalid` or `unknown_stage` through `order show`. Closed
orders leave the active alert set. Monitor live gateways, rejected attempts,
meter sessions, cleanup, backups and archival integrity separately. A healthy
probe grants no authorization.

## Stop and reconcile

1. Stop submitting new inputs or decisions. Run `order stop ORDER` on each
   affected open order. ESF writes a `Held` record before it requests
   cancellation of a granted workflow. Check `order show ORDER` even if
   the Temporal call failed. A hold fences further joins. Work already in
   progress may still consume resources.
2. Verify planner exit and workflow termination, reconcile all outstanding
   [meter reservations](order-meter.md) and check `factory sandboxes` against
   the order's Cube records. Resolve only the resources owned by this order.
   Preserve the signed journal, checkpoints, claims, blobs and usage records.
3. After recovery, run `order reconcile ORDER` with Temporal and Cube access.
   For a granted order the command checks that the workflow has stopped or
   is absent. It also checks for live Cubes with matching `order_id`. These
   checks cannot settle a bill or establish why a workflow is missing.
4. Confirm a new `Draft` revision, inspect outstanding feedback and refresh
   stale inputs. Plan again and obtain fresh authorization. Use `resume`
   only for an existing `Running` authorization.

## Verify the reviewed bytes offline

Export to a new file in a private directory. Protect the file as source
material. Obtain the trusted public keys independently.

```sh
umask 077
factory --config /etc/esf/factory.toml order export meter > meter.json
factory order verify meter.json /etc/esf/trust/order-public-keys.pem
```

Verification reads only the export and the public key file. Preserve the
compact JSON exactly as exported. The final newline is optional. The
verifier accepts at most 384 MiB including base64 attachments.

The JSON verdict separates `trusted`, `integrity`, `complete`,
`machine_ready`, `attested` and `decision`. Malformed or tampered exports
and blocked machine checks produce a nonzero exit. A successful check can
still describe a candidate awaiting review or a recorded refusal. Check
`attested` and `decision` to distinguish those cases. Without an independent
checkpoint, `freshness` and `revocation` remain `unknown`. Verification
grants no publishing, deployment or release authority.
