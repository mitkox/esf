# Work order operator commands

Use `factory --config /etc/esf/factory.toml order …` on a trusted operator
host. Keep the order store, audit volume, policy and command output private.
Start with the [project setup and worked example](industrial-work-orders.md).
The [console access protocol](order-access.md) covers reviewer access.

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

## Review a V2 package

The V2 path maps the sealed candidate to its review seats and records exactly
one decision: accept, return with a concrete correction, or reject. The CLI
only forwards pre-signed gateway files. It never signs a package decision and
never handles a gateway private key.

| Command | Result |
| --- | --- |
| `order v2 package route ORDER` | Record one assignment and delivery per required reviewer seat for the current candidate. |
| `order v2 package issue ORDER ASSIGNMENT PERSON ANSWER` | Issue a factory-signed invitation bound to that assignment, reviewer and frozen answer. |
| `order v2 package decide ORDER RESPONSE` | Record the gateway's signed response and print the durable outcome. |
| `order v2 package status ORDER` | Print the outcome, pending roles, counted principals, retained corrections, trial blockers and current hold. |
| `order v2 export ORDER [DIGEST]` | Write the current candidate export, or the historical candidate named by `DIGEST`, to stdout. |
| `order v2 verify BUNDLE PUBLIC_KEYS [--head DIGEST --generation N --as-of RFC3339] [--require-current]` | Verify an export offline against independently trusted keys and an external head. |

### Package answer files

`ANSWER` is one canonical JSON object in an owner-only regular file. Unknown
fields, duplicate keys, public files and invalid shapes are refused before any
configuration is read.

| Verdict | Fields | Meaning |
| --- | --- | --- |
| `accept` | `answers` maps every manual judgment assigned to the reviewer's role to `true` | Positive acceptance vote. The coordinator rechecks that the set exactly matches the assignment and that every value is positive. |
| `return` | `criterion` names the failed obligation; `correction` states the concrete corrected behavior | Return. The correction is signed into the durable correction chain and retained for every replacement. |
| `reject` | optional `reason` | Close the candidate without success. A rejection carries no correction. |

The `RESPONSE` file holds the gateway reply object:

```json
{"version":"esf/order/package-response/v2","event":{...},"answer":{...}}
```

`event` is the gateway-signed decision event and `answer` is the frozen answer
the invitation bound. The command forwards both; the coordinator verifies the
event and records at most one disposition.

### Verify a V2 export offline

```sh
umask 077
factory --config /etc/esf/factory.toml order v2 package status meter > status.json
factory --config /etc/esf/factory.toml order v2 export meter > package.json
factory order v2 verify package.json /etc/esf/trust/order-public-keys.pem \
  --head <trusted candidate digest> --generation <trusted generation> \
  --as-of <trusted RFC 3339 time>
```

Pass `--head` and `--generation` together with `--as-of` from an independently
trusted checkpoint. Add `--require-current` to fail when the export is not the
trusted active candidate. Omit the head to keep `freshness` visible as
`unknown`; a decision without a usable anchor is refused. A historical export
stays verifiable by digest after the active candidate has cleared. Verification
grants no publication, merge, deployment or release authority.

### Exit status

| Code | Meaning |
| --- | --- |
| 0 | Success; the printed JSON record is authoritative. |
| 1 | Any other command error. |
| 2 | Refused: malformed or non-canonical file, failed signature or integrity check, invalid answer shape, unknown digest or blocked routing. |
| 3 | Stale or no usable anchor: the subject changed or expired, the trusted head is not this candidate, or a decision needs a current anchor. |
| 4 | Closed or recorded outcome: the decision was already recorded, or the export records a returned or rejected candidate. |
| 5 | Unavailable dependency: configuration, authority, proof, desk or workflow access is unavailable. |

A closed or recorded result still prints the durable JSON record, so an
operator can see the winning status and reason.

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
