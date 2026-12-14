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

## V2 intake: requests, contributions and private reads

V2 work orders add a separate signed intake exchange for ordinary-language
requests and ongoing team feedback. It starts or updates an order; it never
authorizes scope, a decision, a trial, acceptance, merge or publication.

The operator gateway observes a human action, verifies the provider activity,
derives the tenant, person and provider user, signs one envelope and sends it
over a private local socket. ESF maps the claimed person onto the enrolled
project before recording anything. Text is untrusted data: it is bounded,
stored with its author, never interpreted as a command and never echoed in an
error or log.

### Purpose-bound keys

Pin **public** gateway keys in the order policy, one per signed purpose:

```json
{"v2_intake_keys": {
  "request": "<base64 Ed25519 public key>",
  "contribute": "<base64 Ed25519 public key>",
  "inspect": "<base64 Ed25519 public key>"
}}
```

`request` and `contribute` authorize commands. `inspect` authorizes a private
read and nothing else, and must differ from both command keys. An envelope
signed for one purpose cannot satisfy another, and a read assertion replayed
as a command is refused. The matching private keys stay at the operator
gateway; they never enter ESF and never travel over the socket.

The coordinator also requires a registered tenant (`Approvals.Tenant`) and the
current person registry (`Approvals.People`). A gateway signature proves the
operator asserted a person; it does not enroll them.

### Signed bytes, version 2

Use the version 1 encoding rules: compact UTF-8 JSON, Go `encoding/json`
escaping, UTC RFC 3339 timestamps and unsigned decimal integers. Ed25519
signatures use standard padded base64.

| Object | Version value | Signing bytes |
|---|---|---|
| Intake envelope | `esf/order/intake/v2` | ASCII prefix `esf.order.intake.v2`, one NUL byte, then the `sha256:` content digest |
| Read assertion | `esf/order/read/v2` | ASCII prefix `esf.order.read.v2`, one LF byte, then the JSON content object without `signature` |

The intake content digest is SHA-256 over the JSON encoding of exactly these
fields, in this order, with empty values present:

`Version, Purpose, Project, TenantID, Person, TeamsUserID, AccountType,
ConversationID, Team, Sponsor, Order, Parent, Revision, CandidateDigest,
Generation, RequestID, MessageID, Text, IssuedAt`

The read content object carries:

`Version, Purpose, Project, TenantID, Person, TeamsUserID, ConversationID,
Team, Role, Order, Revision, Generation, Head, IssuedAt, ExpiresAt`

The coordinator recomputes the digest and signature independently. Every
authority-bearing field is covered, so changing a person, team, sponsor,
order, revision, candidate binding, text or timestamp invalidates the
envelope.

### Enrolled mapping and bounds

| Envelope fact | Coordinator check |
|---|---|
| `project`, `tenant_id` | Must equal the current project and configured tenant. |
| `person`, `teams_user_id` | Must exist in `Approvals.People` with the same provider user. |
| `team`, `sponsor` | Team must be enrolled; the person must be its owner, requester or sponsor; a named sponsor must match. The role is derived, never claimed. |
| `account_type` | Must be `User`; automated accounts are refused. |
| `purpose` | Must match the operation; `inspect` is read-only. |
| `issued_at` | Not in the future and inside the replay window (1s–1h; default 5m). |
| `text` | Non-empty valid UTF-8, at most 8192 bytes. |
| `request_id`, `message_id` | Required stable request ID and provider message ID. |

A new request (`request` purpose) carries no order, parent, revision or
candidate binding. It must be ordinary language: the coordinator refuses task
lists, file paths, code, links, execution-tool selectors and agent prompts.
A contribution (`contribute` purpose) binds `order` and the `revision` its
author saw. A revision from the future is refused; an older view is accepted
as feedback. A trial comment also binds the displayed `candidate_digest` and
`generation`.

### Retry, stale and closed outcomes

- The stable `request_id` derives one bounded event ID. The same signed bytes
  retried after a lost response recover the recorded receipt, one request or
  one contribution. Different bytes under the same ID fail with a conflict.
- Different people with similar wording remain distinct records, each with
  its own author, team, role and revision.
- A trial comment for a returned or replaced candidate returns that
  candidate's recorded disposition, and does not hold or retarget the
  replacement. Targeting a replacement requires a deliberate new envelope
  bound to its digest and generation. A general order contribution still
  reaches the team during planning, work and trial.
- `Accepted`, `Rejected` and `Cancelled` orders are closed: a late envelope
  returns the recorded stage and changes nothing. `Returned` is not closed;
  it still accepts feedback while the replacement is prepared.
- An imported team statement stays attributed to `team:<id>`; it never
  invents an individual author and cannot satisfy a personal action.

### Private socket

The coordinator listens on an absolute Unix stream socket inside a private
canonical directory. The socket is mode `0600` and is removed on shutdown.
On Linux every accepted peer is checked with `SO_PEERCRED` against the
coordinator's effective user; other platforms must provide an explicit peer
policy (tests inject one). A refused peer is closed before any frame is read.

Each connection carries exactly one request and one response, with no bearer
token, URL, reusable session or credential:

1. A 4-byte big-endian body length, then a canonical JSON body of at most
   2 MiB. Larger or empty frames are refused before content is read.
2. Request fields: `version` (`esf/order/gateway/v2`), `operation`
   (`submit`, `contribute`, `inspect` or `team-import`), and exactly the
   matching payload: `intake` envelope, `read` assertion, or `order` plus
   a base64 `team_input`.
3. Response fields: `version`, `ok`, an optional stable `error` class and the
   `result` or `view`. Error classes never contain text, identity, keys or a
   probe result.

### CLI

```sh
factory order v2 submit     envelope.json            [--socket PATH]
factory order v2 contribute ORDER envelope.json      [--socket PATH]
factory order v2 inspect    ORDER assertion.json     [--socket PATH]
factory order v2 team-import ORDER export.json       [--socket PATH]
factory order v2 serve      SOCKET
```

Without `--socket` the command drives the local coordinator desk; `serve`
exposes the private socket. The CLI only reads signed files: it never signs an
envelope and never handles a gateway private key. The [gateway tests](../internal/factory/order_gateway_test.go)
cover the refusals, retries and socket exchange with synthetic keys; a real
gateway, tenant and enrolled person remain a site qualification step.
