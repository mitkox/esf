# Work order operator commands

Use `factory --config /etc/esf/factory.toml order …` on a trusted operator
host. Keep the order store, audit volume, policy and command output private.
Start with the [project setup and worked example](industrial-work-orders.md).
The [console access protocol](order-access.md) covers reviewer access.

V2 is a library preview in this release. The shipped CLI retains V2 intake,
inspection, health, restore, cutover and offline verification; V2 discovery,
planning, qualification, trial, package review and feedback are library-only,
and the internal exported APIs are library seams without production callers.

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

## V2 library preview

V2 is a library preview in this release. The shipped CLI exposes only the V2
operator surfaces that still have production wiring:

| Command | Result |
| --- | --- |
| `order v2 serve SOCKET` | Serve the private V2 gateway socket. |
| `order v2 submit ENVELOPE` | Submit one gateway-signed feature request. |
| `order v2 contribute ORDER ENVELOPE` | Add one gateway-signed contribution to an order. |
| `order v2 inspect ORDER ASSERTION` | Inspect one order through a signed read assertion. |
| `order v2 team-import ORDER FILE` | Import one signed team statement into an order. |
| `order v2 cutover bind FILE` / `status` | Bind or inspect the V2 project opening balance. |
| `order v2 health ORDER STALE_AFTER` | Report private V2 order health for an alert manager. |
| `order v2 restore baseline` / `check BASELINE` | Capture or verify V2 restore anchors. |
| `order v2 verify BUNDLE PUBLIC_KEYS [--head DIGEST --generation N --as-of RFC3339] [--require-current]` | Verify an export offline against independently trusted keys and an external head. |

V2 discovery, planning, qualification, trial, package review and feedback are
library-only in this release. They are exercised through the committed Go
packages and their tests; the internal exported APIs are library seams without
production callers. The shipped CLI does not advertise V2 package review,
export, dispatch, scan or wake commands and does not start V2 workers. Those
unwired commands remain hidden for compatibility only; `order v2 dispatch`,
`order v2 scan`, `order v2 wake`, `order v2 worker` and `order worker` with a
non-disabled V2 mode fail fast with:

```text
V2 lifecycle wiring is not available in this build; V2 is a library preview
```

The chart refuses any `orders.v2Mode` other than `disabled` with the same
message; see [deploy protected work order workers](order-deployment.md).

The `order v2 cutover`, `order v2 health` and `order v2 restore` commands open
the local V2 journal through `OpenV2OrderDesk`. Their `--config` file must be a
local library-preview operator configuration with a non-disabled
`[orders].v2_mode` (`shadow`, `protected` or `drain`) and explicit V2 queues; an
empty or `disabled` `[orders].v2_mode` fails with `V2 work orders disabled`.
The chart intentionally refuses every non-disabled `orders.v2Mode`, so use this
configuration only on a trusted local operator host; it does not deploy V2
workers. For example, `/etc/esf/v2-reader.toml` can contain this `[orders]`
section (merge it into a working factory configuration if you run
`factory config validate`):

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
requires `key_file`. The journal root and audit root must be existing canonical
private directories (`0700`), and the policy and public key must be regular
owner-only files (`chmod 600`). `order v2 health`, `order v2 restore baseline`,
`order v2 restore check` and `order v2 cutover status` open the desk read-only
and do not need `key_file`. `order v2 cutover bind` opens a writer desk and also
needs `key_file` pointing to the coordinator journal signing key plus a policy
whose `options.v2_budget` names the billable account.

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

Export production is library-only in this release: obtain the signed bundle
from the `V2Desk.V2ExportEvidence` library seam (the CLI `order v2 export`
command is hidden and not part of the shipped operator flow).

```sh
umask 077
factory order v2 verify package.json /etc/esf/trust/order-public-keys.pem \
  --head <trusted candidate digest> --generation <trusted generation> \
  --as-of <trusted RFC 3339 time>
```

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
| 2 | Refused: malformed or non-canonical file, failed signature or integrity check or unknown digest. |
| 3 | Stale or no usable anchor: the trusted head is not this candidate or the evidence is not current. |
| 4 | Closed or recorded outcome: the export records a returned or rejected candidate. |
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
