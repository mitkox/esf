# Metering a protected work order invocation

[OrderRuntime.Meter](../internal/factory/order_meter.go) requires an external
operator service that enforces the spending cap and observes the workload.
ESF supplies the client and a [socket fixture](../internal/factory/order_meter_test.go).
The fixture exercises the protocol. Live cost enforcement and monitor coverage
require separate deployment evidence.

## What the operator must provide

Use the private Unix stream socket and Ed25519 public key configured in
`OrderRuntime.SocketPath` and `ObserverKey` for [order isolation](order-isolation.md)
and the V2 profile/verification role sockets.
In the shipped chart, a protected V1 installation (`orders.v2Mode: disabled`)
runs the V1 execution worker as the attempt host, so that worker mounts its own
`orders.execution.observerClaim` read-only at `/run/esf-observer`; the V1
coordinator mounts no observer socket. With a non-disabled `orders.v2Mode` the
chart renders the V2 coordinator, execution and verification roles: the
coordinator mounts its observer claim read-only, serves the admission/observer
sockets and wires the guarded attempt host, admitted observer meter and
authenticated provider guest inventory; the journal-free execution role mounts
no observer claim and registers only the attempt workflow; the journal-free
verification worker mounts its own observer claim read-only and meters each
qualification/trial phase through the observer socket plus the narrow
admission socket. Keep the observer signing key outside every worker pod.
Dispatch by protocol version on each fresh connection. Restrict access to
authorized workers. Keep signing keys, metering credentials and observation
data outside the guest. Synchronize worker and observer clocks.

The service needs an independent mapping between the worker lease, Cube,
effective policy, approved model and billable account. It must reserve a hard
cap in integer micro-USD before signing, reject repeat leases and prevent
every model call outside the reservation. Include retries and concurrent calls
in the same cap. Refuse work if attribution is ambiguous or if the provider
cannot enforce the cap. A report of past spend cannot prevent an overrun.

Arm both gate-integrity checks and behavior monitoring before admitting work.
Keep them active until the last guest process and billable call have finished.
Return a passing observation only after checking all required gates and
behavior records against the bound policy. A disabled check, lost event or
inconclusive result blocks the contribution.

## Exchange

One connection covers one invocation. Send one compact UTF-8 JSON object
per line with an LF terminator. Each reply is limited to 16 KiB including
the LF. Use the exact field order and escaping of Go's `encoding/json.Marshal`
on the [wire structs](../internal/factory/order_meter.go). Preserve zero values
and empty fields. Encode times in UTC using Go's `time.Time` JSON representation.

1. The worker sends a request with the following fields in order.

   | Field | Value |
   | --- | --- |
   | `version` | `esf.order-meter.v1` |
   | `cube_id` | Identity of the isolated Cube |
   | `policy_digest` | Digest of the expected effective policy |
   | `token_digest`, `model_digest` | Separate SHA-256 digests of the raw bytes of the lease token and model identifier |
   | `limit_micros` | Positive integer ceiling for this invocation |
   | `deadline` | Earlier of the caller's deadline and the runtime timeout, which ranges from 1 to 7,200 seconds |
   | `nonce` | Fresh random 128-bit challenge in lowercase hex |
   | `reservation` | Empty string for the first request |

   All digests use `sha256:` followed by 64 lowercase hex digits. The worker
   sends no prompt, patch, raw token, raw model name or callback error.

2. The service signs a report with fields `request`, `at`, `reserved_micros`,
   `spent_micros`, `cost`, `integrity`, `behavior`, in that order. Echo the
   complete request. Set `at` when the reservation and monitors are active.
   The reserved amount must be positive and within the limit. Set the
   remaining fields to `0`, `"reserved"`, `"armed"`, `"armed"`.
   Return an envelope containing `report` followed by `signature`. Sign the
   compact JSON bytes of the report alone with Ed25519 and encode the
   signature using standard padded base64.

3. After verifying the reservation, the worker invokes the callback. Once
   it returns, the worker sends the request again with a fresh `nonce` and
   the digest of the complete signed reservation envelope, excluding the LF,
   in `reservation`. The callback must honor cancellation and finish all
   work before it returns.

4. The service closes the window, reconciles the final bill with the gateway
   and signs a second report using the same encoding. Echo the second request,
   record the completion time and repeat the original reserved amount.
   State the measured spend explicitly, even when zero. It must fall between
   zero and the reservation inclusive. A successful report ends with
   `"reconciled"`, `"pass"`, `"pass"`. The client checks both timestamps
   against their respective request and response times and the deadline.

## Failure and reconciliation

Cancellation closes the socket. On disconnect, timeout or observer failure,
stop admitting charges, retain the reservation and reconcile any outstanding
usage before releasing funds. Do not retry an uncertain lease. A failed
callback can still incur charges. ESF attempts to collect its signed cost
record while the context remains active and still returns a workload error.

Keep both signed envelopes in the private attempt record. The coordinator
calls `VerifyUsage` with its own expected Cube, lease token, model and limit
before using `Completion.Report.SpentMicros`. It must check lease freshness
and workload success separately. Verification authenticates what the service
reported. It cannot detect a dishonest signer or prove that the configured
model gateway actually enforced the reservation.

Before enrollment, exercise a capped invocation, a denied overrun and a
cancelled invocation against the real service. Reconcile each charge with
provider records. Withhold each required observation in turn and verify
that ESF refuses the result.

## V2 project budget and first-use admission

V2 work orders do not use the V1 three-way reservation. The operator approves a
project ceiling and named phase shares. [order_budget.go](../internal/factory/order_budget.go)
keeps one visible balance for the whole project and
[order_admission.go](../internal/factory/order_admission.go) gates each billable
first use.

### Approved envelope

Put a JSON object under `options.v2_budget` in the order policy file. Unspecified
fields inherit the policy's existing `limits`, `planning_micros` and `max_plans`
values, so an activated project never falls back to an unbounded budget.

```json
{
  "schema": "esf/order/budget/policy/v2",
  "ceiling_micros": 5000000,
  "order_ceiling_micros": 1000000,
  "phases": {
    "planning": 500000,
    "attempt": 3000000,
    "verification": 1000000,
    "repair": 300000,
    "trial": 200000
  },
  "account": "team-feature-delivery",
  "max_plans": 4,
  "max_attempts": 12,
  "max_repairs": 3,
  "max_trials": 2,
  "v1_allowance_micros": 500000
}
```

All amounts are positive integer micro-USD. Phase ceilings apply to the project
as a whole and are enforced together with the project, order and grant ceilings.
Planning, attempt and repair counts live on the order and are not reset by a new
revision or grant. `max_trials: 0` means no trial count limit.

### Balance

Reservations are appended to the owning order under a project lock, after every
signed order balance has been read and the inventory anchor has been checked.
Available funds are:

```
ceiling
  - reconciled opening balance
  - settled V2 charges
  - open V2 reservations (including unresolved and failed effects)
  - V1 charges settled after the cutover
  - uncertain V1 ceilings for open pre-cutover orders
  - the disjoint future V1 allowance
```

An unreadable V2 balance, an unreadable V1 balance, a broken inventory anchor or
an unreconciled account blocks admission. It never reads as zero.

### Planning window

Pre-grant discovery and proposal work has its own reservation path. A planning
reservation (`phase: "planning"`) is legal only while the order is in
`Intake`, `Draft` or `ScopeReview`, is bounded by the project ceiling, the
order ceiling, the `planning` phase share and `max_plans`, and requires a
reconciled bound opening balance even when the project names no account or has
no V1 orders. A missing, stale, mismatched or unreadable cutover refuses
planning spend. The reservation effect and lease bind the discovery/proposal
attempt; a planning reservation never authorizes protected dispatch, an
attempt, qualification or a trial without a current grant.

`shadow` permits planning reservations and planning guest creation. `protected`
permits planning and protected work. `drain` refuses new planning spend and
planning guest creation while still serving cleanup, reconciliation and
settlement. A protected attempt, qualification or trial reservation requires
`protected` mode and a granted stage (`Approved`, `Running`, `Verified` or
`Trial`); the stage/phase matrix and the activation capability must both agree.

`V2Desk.ReservePlanning` (or `Reserve` with the planning phase), `V2Desk.
OpenPlanningGuest` and `OrderRuntime.MeterAdmitted` are the exported planning
primitives. A planning guest is created only through the guarded provider with
its single-use creation claim, carries the order/effect ownership marker and
meters through the admitted observer path with a single-use metering claim.
`V2Desk.SettlePlanningUsage` records the signed final measurement with the
discovery/proposal result; `V2Desk.SettlePlanningNoStart` closes an unused
right with signed no-start evidence and books no spend.

### Opening balance

Before V2 spends on an existing billable account, bind one reconciled opening
balance. The evidence is signed by the observer key over the
`esf/order/budget/cutover/v2` schema and includes the project, account, cutover
time, opening amount, the V1 order balances at that time and any prior charges
V1 did not book, such as a failed planning call or an older grant.

The coordinator stores the evidence once under
`<audit_root>/v2/<project>/cutover.json`. Identical evidence is recovered;
different bytes for the same project and account are refused. Do not edit the
file to reapply a cutover. Missing evidence blocks admission whenever the policy
names an account or a V1 order exists. Evidence is stale when it omits a V1
order last written before the cutover point or when a snapshot is ahead of the
V1 ledger.

As a V1 grant settles after the cutover, its uncertain ceiling converts into
settled spend at the same accounted total, so a settlement is never credited
twice. V1 orders created after the cutover draw on the disjoint future
allowance; crossing it blocks admission until the operator reconciles the share.

#### Operator commands

The observer service produces the signed file; the coordinator binds and reads
it. ESF never signs cutover evidence and the CLI has no signing-key option.
The commands need a local operator configuration with a
non-disabled `[orders].v2_mode` and explicit V2 queues; the shipped chart
renders the three V2 roles only for a non-disabled `orders.v2Mode` and rejects
unrelated or colliding V2 values. `status` opens the desk read-only and does
not need `key_file`; `bind` opens a writer desk and also needs `key_file` set
to the coordinator journal signing key. See [Monitor V2
orders](order-deployment.md#monitor-v2-orders) for the configuration
requirements and example. Real observer/meter/cutover signatures remain a
mandatory lab gate in [order-qualification.md](order-qualification.md); a
rendered chart or fixture signature is not a lab pass.

```sh
# Bind one observer-signed opening balance. Repeating the exact same bytes is
# a successful replay; different bytes for the same project and account fail.
factory --config /etc/esf/v2-writer.toml order v2 cutover bind cutover.json

# Read-only view of the bound evidence and whether admission would accept it.
factory --config /etc/esf/v2-reader.toml order v2 cutover status
```

`bind` reads one regular, non-symlinked, owner-only file of at most 1 MiB. The
file must be the exact compact JSON encoding of the `V2Cutover` struct: no
pretty printing, no unknown fields, no duplicate keys and no trailing data. The
command verifies the observer signature, the policy account and the V1
reconciliation through the same budget path admission uses before it writes.
It then calls `BindCutover` once. Nothing is written when verification or
reconciliation fails.

`status` reports `state: "missing"`, `"invalid"`, `"mismatched"`, `"stale"` or
`"bound"`, plus `valid` (admission accepts the bound evidence now) and the
opening amount, prior charges and reserved V1 share. A project that names an
account but has no bound evidence reports `missing`.

Exit classes match the other V2 commands: `0` success, `2` refused (missing,
invalid, mismatched, changed bytes or a bad file), `3` stale (evidence older
than the V1 ledger, incomplete or understated) and `5` unavailable (configuration
or coordinator storage cannot be opened). A refusal never prints private key
material or the rejected opening amount.

#### Evidence file

The observer service signs the compact JSON bytes of every field except
`signature`, prefixed with `esf/order/budget/cutover/v2\x00`, using Ed25519. The
public key must be the `runtime.observer_key` in the order policy. The signature
is standard padded base64. Field order in the file is the struct order below.
The signature value in the example is a placeholder.

```json
{"schema":"esf/order/budget/cutover/v2","project":"power","account":"acct-team","at":"2026-12-14T08:00:00Z","opening_micros":1250000,"v1_orders":{"v1-abc":400000},"prior":[{"effect_id":"failed-plan","phase":"planning","micros":5000}],"signature":"BASE64_ED25519_SIGNATURE"}
```

- `schema` is `esf/order/budget/cutover/v2`.
- `project` is the enrolled project name.
- `account` is the exact billable account in the policy's `v2_budget` option.
- `at` is the RFC 3339 UTC cutover point, after the last V1 write it reconciled.
- `opening_micros` is the reconciled amount already charged on the account. It
  must cover every `v1_orders` snapshot plus every `prior` charge.
- `v1_orders` maps each V1 order that existed at the cutover point to its spent
  micro-USD. An order last written before `at` and missing here blocks binding.
- `prior` lists V1 charges the ledger never booked, such as a failed planning
  call or an older grant. `phase` is `planning`, `attempt`, `verification`,
  `repair` or `trial`.
- `signature` covers the compact encoding with the signature field omitted.

Signing is a separate observer/site gate: a qualified operator must run the
real observer service with its protected key and reconcile the opening amount
against provider records. Fixture tests prove the file format and refusal
behavior, not a live signature.

### First-use rights

A funded effect has two separate single-use rights. The trusted creation adapter
claims and begins the `creation` right immediately before asking Cube for a
guest. The observer claims and begins the `metering` right immediately before
metering. Both rights bind the effect ID, phase, lease, Cube (once known) and
billable account.

- A claim retry returns the recorded status. It never mints a second right.
- `BeginFirstUse` is the boundary. A hold that committed first denies the right
  here, before cancellation reaches the worker. A right that began first counts
  as in flight: keep its ceiling until reconciliation.
- A creation reply lost after the guest exists is reconciled from a scoped
  inventory filtered by the order and effect metadata. Exactly one owned guest
  binds the reservation. No guest or several guests keep the ceiling until a
  signed no-start or an operator resolves it.
- A signed no-start irrevocably closes the named right and releases the unused
  ceiling. It cannot contradict a recorded guest start. A closed right refuses a
  delayed start.
- A signed final measurement releases only the difference between the reserved
  and spent amounts. Duplicate deliveries return the recorded settlement.

The creation adapter installs a create guard on the Cube provider. A direct
`Create` call without an unused claim token is refused before the API request.
The adapter completes the journal transition first and then calls Cube, so no
journal lock is held over a provider call.

### Settlement

Only a signed final measurement releases actual spend, whether it is an
observer-signed final admission/usage proof or the meter's signed completion
report. The reservation books that actual amount once, releases the unused
difference and closes its first-use claims. Replaying the same signed
measurement returns the recorded settlement; a second delivery with a
different amount, a stale measurement predating the reservation, or tampered
or mismatched evidence is refused without changing the ledger.

A signed no-start closes the named first-use claim and settles the reservation
at zero spend. A confirmed teardown is cleanup evidence, not a measurement:
`Settle` verifies the teardown binding against the reserved guest (and, for a
trial, the recorded session lease) and returns `status: "held"` with the
reservation and claims still open. It never books the full bounded ceiling. An
unconfirmed teardown is refused; a repeated teardown before measurement keeps
the hold; a teardown replayed after a signed measurement returns the recorded
settled outcome. Missing or dropped usage and unconfirmed cleanup therefore
keep the ceiling held across restart until reconciliation supplies signed
evidence.

Production attempts do not call the observer meter directly. `MeterAdmitted`
checks the budget, anchors and cutover, claims and commits the metering right
at the order's first-use boundary, calls the observer without a journal lock
and books the signed final measurement once. A hold, exhausted budget,
unavailable or mismatched cutover, or stale generation that wins before the
boundary stops the metered call before the observer is contacted. A lost
final bill leaves the reservation and metering claim open; double delivery
settles once.

### Admission socket for journal-free callers

Set `[orders].v2_admission_socket` to an absolute canonical socket path in an
owner-only directory to start the coordinator's narrow admission server beside
the coordinator worker. The path must not already exist; coordinator startup
validates it and removes the socket on shutdown. The server refuses a desk
without the coordinator signing key, applies the same service peer restriction
as the gateway socket, reads one bounded request per connection and returns
only stable error classes.

`OpenV2AdmissionClient(cfg)` builds the journal-free client for verification
callers. It holds no signing key and opens no desk; each call dials the
configured socket for one claim, begin, record or settlement exchange. The
client exposes `ClaimFirstUse`, `BeginFirstUse`, `RecordFirstUse`,
`ClaimMetering`, `BeginMetering`, `Settle` and `SettleMeterUsage`. An absent
`v2_admission_socket`, a missing socket file or a disallowed peer fails
closed. The client never creates a guest or books spend without the
coordinator server's single-use right and signed evidence.

### Operator reconciliation and cleanup

`V2Desk.ReconcileCreation` (and `ReconcileV2Creation` /
`ReconcileCreationWithProvider`) resolves a lost creation reply from the
authenticated provider guest inventory. Exactly one owned guest for the order
and effect binds the reservation; several owned guests are reported as
ambiguous and keep the ceiling held; zero guests release the ceiling only
with signed no-start evidence. An unreadable inventory resolves nothing.
`order v2 reconcile-creation` and `order v2 reconcile-trial` expose the
creation and trial callers; `order v2 cleanup-guests` removes only live
guests whose ownership marker and durable order/effect reservation or claim
binding prove them owned attempt, qualification or trial guests. Planning,
unrelated and unattributed guests are retained. Cleanup never calls Create,
reports counts only and requires a fresh provider inventory to confirm
removal.

### Reconciling a lost V2 reply

`OrderRuntime.LookupUsage` asks the observer for the signed final pair of an
original lease under a fresh 128-bit challenge. Use it after a dropped reply
instead of repeating the effect. The observer answers with
`esf.order-meter.v2` and mode `lookup`:

| Field | Value |
| --- | --- |
| `version` | `esf.order-meter.v2` |
| `mode` | `lookup` |
| `cube_id` | Identity of the isolated Cube |
| `policy_digest` | Digest of the expected effective policy |
| `token_digest`, `model_digest` | Separate SHA-256 digests of the raw lease token and model identifier |
| `limit_micros` | The original positive ceiling |
| `deadline` | Earlier of the caller's deadline and the runtime timeout |
| `nonce` | Fresh random 128-bit challenge in lowercase hex |

Sign a report containing `request`, `at`, `found` and `usage` in that order with
Ed25519 over the compact JSON of the report prefixed with
`esf/order-meter/lookup/v2\x00`, and return `report` followed by `signature`.
Set `found: false` when no final pair exists. When found, `usage` must be the
stored reservation and completion envelopes. ESF verifies the signature, the
fresh nonce, the deadline and both envelopes before booking the charge.

Withhold a final measurement and verify that admission keeps the ceiling.
Reconcile it by the original effect ID, deliver the same bill twice and check
that exactly one charge is booked.
