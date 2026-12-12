# Confirming a work order through Teams

The [work-order adapter](../internal/chat/order.go) exchanges signed JSON
files with an operator-run Teams gateway. It works before a pull request
exists. Existing pull request cards cannot authorize a work order. None of
the decisions below permit publication, merge, deployment or release.

| Stage | Human action | Meaning |
|---|---|---|
| `draft` | `resolve` | Record the source owner's choice and regenerate the draft. |
| `spec` | `authorize`, `revise`, `decline` | Decide whether to proceed under the frozen specification. |
| `review` | `attest`, `return`, `reject` | Decide on this candidate and its evidence. |

Only a registered owner of a source cited by an unresolved question can
receive a draft challenge. The selected question and choice must match
what that owner can see. A changed question needs a fresh resolution.

Before specification review, the coordinator evaluates the provisional risk
for the project's work type and environment. Both starting and final roles
must have enough distinct reviewers to meet the operator's minimum.
An undeclared work type, a tier above `MaxRisk` or insufficient seats blocks
the order. Each verification phase needs a positive spending limit, so
`VerificationMicros` must fund at least three micro-USD. The coordinator
rechecks the risk minimum before starting. Changed paths can raise the
minimum again at qualification.

## Gateway responsibilities

1. Pin the factory's Ed25519 public key at the gateway. Pin a separate
   gateway public key at the factory. Keep the gateway private key outside
   ESF and its agents. Protect both file transfers and restrict review
   material to the designated recipient.
2. Verify the factory signature, destination and validity period before
   displaying a challenge. Show the purpose, role, scope, revision and
   generation. Use a protected link to the exact review packet. Check the
   packet against the signed subject digest before asking for a decision.
3. If the person enters text, chooses an alternative or answers a manual
   check, have the coordinator freeze that content first. Obtain a fresh
   challenge bound to its digest. Show the exact frozen content and
   consequences. Require an explicit action with no preselected verdict.
4. Authenticate the Teams activity for the configured application. Derive
   tenant, conversation, user, account type and message ID from the verified
   activity. Refuse free-form messages, automated accounts, unresolved
   identities and any mismatch with the invitation. Sign only the original
   human action and return the event as one JSON object. Preserve the same
   signed event for transport retries.

## Signed bytes, version 1

Use compact UTF-8 JSON with the field order below and the escaping of Go's
`encoding/json.Marshal`. Encode timestamps in UTC as RFC 3339 with a `Z`
suffix, up to nine fractional digits and no trailing fractional zeros.
Use unsigned decimal integers for revision and generation. Preserve zero
generation. Digests use `sha256:` followed by 64 lowercase hex digits.

Each signature covers a distinct ASCII prefix, one LF byte and the JSON
object with only its own `signature` field omitted. There is no final LF.
Sign those bytes directly with Ed25519. Append `signature` as the last field,
using standard padded base64.

| Object | Prefix | JSON fields in signing order |
|---|---|---|
| Challenge | `esf.order.challenge.v1` | `version` (1), `binding`, `nonce`, `issued_at`, `expires_at` |
| Nested binding | Part of the challenge | `order_id`, `stage`, `scope`, `revision`, `generation`, `subject_digest`, `policy_digest`, `content_digest`, `tenant_id`, `conversation_id`, `user_id`, `reviewer`, `role` |
| Gateway event | `esf.order.event.v1` | `challenge` (including factory signature), `tenant_id`, `conversation_id`, `user_id`, `account_type` (`User`), `verdict`, `message_id`, `confirmed_at` |

The [wire contract test](../internal/chat/order_test.go) constructs the
signed bytes independently of the adapter. Use it as an interoperability
example. The event signature records what the gateway verified. The human
does not hold the signing key.

## Freshness and recording

The factory issues a new 128-bit random nonce per invitation. At receipt,
confirmation must fall between issuance and the current time. The challenge
must still be unexpired and within the replay window measured from issuance.
If review takes longer, request a fresh invitation for the unchanged packet
and retire the old nonce. A renewal cannot extend an underlying grant.

The coordinator must supply the independently stored outstanding challenge
to `VerifyOrderEvent`, recheck the account link, role, current permissions,
evidence access and subject, then claim the nonce atomically with the
decision. Concurrent copies may pass signature verification. Count each
eligible person once and report the durable outcome to the gateway.

At quorum each challenge must still be valid and each vote must be younger
than the effective risk policy's `approval_lifetime`, measured from
`confirmed_at`. An expired vote requires a fresh confirmation. The grant
ends at the earliest of the order's lifetime limit and the counted start
approvals' policy deadlines. Repairs share that deadline.

## Live proof access

The operator must provide a private Unix stream socket at the absolute
path in `Approvals.ProofSocket`. Restrict it to the coordinator and the
[console gateway](order-access.md). The gateway holds the Ed25519 key
corresponding to `ReadPublicKey`. Keep that private key separate from
the Teams event and factory signing keys.

The coordinator opens a fresh connection before issuing each challenge,
when accepting a decision and for every retained vote counted toward quorum.
It sends one compact UTF-8 JSON object and one LF. The object contains
the following fields in order.

| Field | Meaning |
|---|---|
| `version` | `esf.order-proof.v1` |
| `nonce` | Fresh 16-byte challenge in lowercase hexadecimal |
| `deadline` | UTC RFC 3339 timestamp, at most five seconds from the request |
| `project`, `order`, `subject` | Project ID, order ID and exact digest of the packet |
| `user`, `role`, `tenant`, `teams`, `github` | Registered person, assigned role, Teams tenant and user, GitHub account |
| `evidence` | Object mapping every required attachment name to the SHA-256 digest of its bytes with a `sha256:` prefix |

For each request, verify the current account links, project membership,
role, subject, access to the private detail view and access to every listed
file at its exact digest. Refuse an expired request, missing file or
inconclusive check by closing the connection. Synchronize clocks.

On success sign the ASCII prefix `esf.order-proof.allow.v1`, one LF and
the exact received JSON bytes excluding the final LF. Write the 64 raw
Ed25519 signature bytes and close the connection. The coordinator rejects
an unavailable service, a missing or invalid signature and late replies.
It records the signature's SHA-256 digest in the vote's `ProofAccess` field
for comparison with gateway records. This exchange cannot authorize a
console download. Use a separate signed assertion for each private read.

Before enabling a project, demonstrate a real human confirmation, a refused
wrong recipient, expired and replayed actions, and live permission readback.
Revoke proof access after a first vote and verify the next vote cannot
complete quorum. The [socket tests](../internal/factory/order_authority_test.go)
use synthetic identities and keys. Live coverage requires the operator service.
