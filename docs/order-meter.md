# Metering a protected work order invocation

[OrderRuntime.Meter](../internal/factory/order_meter.go) requires an external
operator service that enforces the spending cap and observes the workload.
ESF supplies the client and a [socket fixture](../internal/factory/order_meter_test.go).
The fixture exercises the protocol. Live cost enforcement and monitor coverage
require separate deployment evidence.

## What the operator must provide

Use the private Unix stream socket and Ed25519 public key configured in
`OrderRuntime.SocketPath` and `ObserverKey` for [order isolation](order-isolation.md).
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
