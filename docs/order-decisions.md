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
proof service (or the legacy [console gateway](order-access.md) when the
explicit legacy marker is selected). Keep every proof private key separate
from the Teams event, factory and read signing keys.

The proof verification key is selected explicitly by
`Approvals.ProofKeyMode`:

- `dedicated` verifies acknowledgements with `Approvals.ProofKey`, the
  dedicated proof service's public key. The proof key must be a 32-byte Ed25519
  key and must differ from `ReadPublicKey`; read-key reuse is refused even when
  a read key is configured. New and lab V2 configurations must select
  `dedicated` and configure a distinct proof key.
- `legacy-read` is the explicit compatibility marker for existing
  Teams-gateway deployments whose proof service signs with the read key. It
  falls back to `ReadPublicKey`, is refused by the dedicated proof service and
  must not also pin `Approvals.ProofKey`.
- An unset or invalid mode, a dedicated mode without a valid proof key, or a
  contradictory policy fails closed. A policy with no proof fields remains
  decodable for compatibility, but no proof request is accepted until the
  operator selects a mode explicitly.

The order policy decoder accepts both the documented snake_case JSON names
(`proof_key`, `proof_key_mode`) and the Go field names, refuses unknown or
duplicate fields, and rejects contradictory proof settings when a policy is
loaded. Proof private keys never enter the coordinator, the operator gateway,
the CLI or child processes.

[Console read assertions](../internal/operator/gateway.go) continue to verify
only with the gateway's `ReadPublicKey`/read key. A proof acknowledgement is
never a console read credential.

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
Ed25519 signature bytes and close the connection with no signature on denial.
The coordinator verifies the acknowledgement with the mode-selected proof key
(dedicated proof key or the explicit legacy read-key fallback), rejects an
unavailable service, a missing or invalid signature and late replies, and
records the signature's SHA-256 digest in the vote's `ProofAccess` field for
comparison with gateway records. This exchange cannot authorize a console
download. Use a separate signed assertion for each private read.

### Local proof service

`factory order gateway proof serve CONFIG` runs the separate local proof
service. Its owner-only JSON config names `project`, `policy_file`,
`public_key_file` (the trusted order journal verification key),
`journal_root` and `audit_root` (read-only canonical private V2 journal and
anchor directories), `proof_key_file` (owner-only PKCS#8 Ed25519 proof private
key) and `socket` (an absolute socket path in an owner-only directory). The
policy must select `ProofKeyMode: dedicated`, its `ProofKey` must match the
loaded proof key file, and any configured `ReadPublicKey` must be a distinct key.
Missing, malformed, world-readable, symlinked or mismatched config, policy,
key or root paths fail before a listener opens.

The service loads the policy and journal read-only for every request, so a
revoked person, role, key or unavailable journal takes effect on the next
request without a restart. It accepts only the coordinator's same-user Unix
peer credentials on its `0600` owner-only socket and never opens a writer
desk, creates directories or writes the journal. An unrelated peer or an
owner-insecure socket is refused.

Each request must be one bounded canonical UTF-8 JSON line ending in LF; the
service re-encodes the parsed request and requires the exact received bytes.
It validates the version (`esf.order-proof.v1`), a fresh 32-hex-character
nonce (single-use while its deadline can hold), a UTC deadline no more than
five seconds ahead and still in the future, the project and order, and the
evidence digest map. It then independently rechecks the current read-only V2
order state:

- the request, frozen scope and current candidate evidence digests must match
  the exact current attachments (`request.json`, `scope.json` and, when a
  current candidate exists, `candidate.json`), with no missing or extra
  entries;
- the person must be currently registered and linked with both Teams and
  GitHub identities, excluded as a requester or sponsor alias, holding the
  requested role in both the live policy and the frozen envelope, and matching
  the request tenant and identity fields;
- the subject must be one the current sealed proposal and journal state
  permits (scope, package, current checkpoint sample or dispute, or a still
  open subject whose sealed presentation binds the current scope digest,
  generation and policy digest); a held order denies scope and package proof,
  and mismatched or stale candidate/scope subjects are denied.

Unknown, revoked, stale, held or mismatched requests receive no signature and
the connection closes. The service logs only stable refusal classes, never
request bytes, people, evidence names, digests or key material (startup logs
only its bound socket path).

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
   2 MiB. Larger or empty frames are refused before content is read. Response
   frames carry the same length prefix and are bounded at 384 MiB for
   authenticated export bundles; other responses remain small and bounded.
2. Request fields: `version` (`esf/order/gateway/v2`), `operation`
   (`submit`, `contribute`, `inspect`, `team-import`, `action-inspect`,
   `inbox`, `ack`, `pickup`, `confirm`, `package-route`, `package-status`,
   `feedback`, `feedback-ask`, `resolve` or `export`), and exactly the
   matching payload: `intake` envelope, `read` assertion, `order` plus a
   base64 `team_input`, or a signed `action`.
3. Response fields: `version`, `ok`, an optional stable `error` class and the
   matching outcome: `result`, `view`, `inbox`, `delivery`, `receipt`,
   `pickup`, `confirmation`, `package_route`, `package_status`,
   `decision_route`, `feedback_outcome` or `bundle`. Error classes never
   contain text, identity, keys or a probe result.

### Signed gateway actions

Local operator-gateway actions use a separate signed envelope,
`esf/order/gateway-action/v2`. Its signing bytes are the ASCII prefix
`esf.order.gateway.action.v2`, one NUL byte, then the `sha256:` content digest
of the action fields in order:

`Version, Purpose, Project, TenantID, ConversationID, Person, TeamsUserID,
Role, Team, Sponsor, Order, RequestID, IssuedAt, ExpiresAt, Delivery,
Assignment, Decision, Package, Claim, Advice, Report, Resolution,
CandidateDigest, Event, Digest`

The operator gateway derives `Person`, `TeamsUserID`, `Role`, `Project` and
`Team` from kernel peer credentials, its owner-only registry and config; the
client request cannot supply or override them. Read-only purposes (`inspect`,
`inbox`, `package-status`, `export`) are signed with the inspect/read key.
Command and decision purposes (`ack`, `pickup`, `confirm`, `package-route`,
`feedback`, `feedback-ask`, `resolve`) are signed with the decision key; the
`confirm` action also carries the gateway-signed decision event over the exact
factory challenge and verdict. The coordinator verifies each action against
the purpose-bound public key pinned in policy, the current tenant, project,
replay window, enrolled actor and live view authority before executing it.

`submit` and `contribute` instead send the gateway-signed intake envelopes
described above. Their stable request IDs have coordinator-side semantic
replay: identical content returns the recorded outcome and changed content is
refused. For gateway actions, the local gateway reuses the exact signed bytes
for a repeated request ID and identical content, so the coordinator returns
its recorded outcome; changed content under the same request ID is refused as
a conflict before reaching the coordinator. The journal remains the durable
authority across gateway restarts.

Pickup returns the exact presentation and a fresh factory-signed challenge
without recording a vote. Confirmation is a separate explicit request: the
`--confirm-verdict` flag and answer file must match, and no verdict is
preselected or defaulted. Package `accept`, `return` and `reject` follow the
same pickup/confirm discipline. The coordinator enforces quorum, distinct
linked principals, reviewer eligibility, proof access, policy freshness,
assigned manual judgments, required trial receipts and unresolved holds.

### CLI

```sh
factory order v2 submit     envelope.json            [--socket PATH]
factory order v2 contribute ORDER envelope.json      [--socket PATH]
factory order v2 inspect    ORDER assertion.json     [--socket PATH]
factory order v2 team-import ORDER export.json       [--socket PATH]
factory order v2 serve      SOCKET
factory order v2 verify     BUNDLE PUBLIC_KEYS [--head DIGEST --generation N --as-of RFC3339]
```

Without `--socket` the command drives the local coordinator desk; `serve`
exposes the private socket. The CLI only reads signed files: it never signs an
envelope and never handles a gateway private key. The [gateway tests](../internal/factory/order_gateway_test.go)
cover the refusals, retries and socket exchange with synthetic keys; a real
gateway, tenant and enrolled person remain a site qualification step.

Production operators use the authenticated local gateway commands instead of
holding gateway keys:

```sh
factory order gateway submit --socket PATH --request-id REQ "Add a CSV export…"
factory order gateway inspect --socket PATH ORDER
factory order gateway inbox --socket PATH ORDER
factory order gateway pickup --socket PATH ORDER ASSIGNMENT answer.json > pickup.json
factory order gateway confirm --socket PATH ORDER pickup.json --confirm-verdict authorize
factory order gateway package route --socket PATH ORDER
factory order gateway package accept --socket PATH ORDER ASSIGNMENT answer.json --confirm accept
factory order gateway package status --socket PATH ORDER
factory order gateway feedback --socket PATH ORDER claim.json [advice.json]
factory order gateway resolve --socket PATH ORDER REPORT --verdict change --reason "…"
factory order gateway export --socket PATH ORDER > package.json
```

`order gateway package return|reject` use the same explicit `--confirm`
contract. `order gateway ask-owner` routes a competing-interpretation report to
its mapped owner. V2 package review, export, dispatch, scan and wake are part
of the shipped CLI surface; the direct `order v2 package …` and
`order v2 export` commands remain compatibility/local-desk commands, while the
local gateway is the production authenticated action path.

## V2 decisions: scope, checkpoints, disputes and package review

V2 separates decision routing from V1's person-and-role pending slot. A
subject is mapped to the policy's owners and eligible alternates, invitations
are delivered through a durable delivery list, a short-lived challenge is
issued only when the person is ready to act, and every counted vote is
rechecked against the current policy. Only an explicit, current decision by an
eligible person advances work.

### Purposes and verdicts

| Purpose | Verdicts | Meaning |
|---|---|---|
| `scope` | `authorize`, `revise`, `decline` | Authorize the frozen scope revision, return it to planning or close the request as rejected. |
| `checkpoint` | `approve`, `correct` | Approve the exact sample or request a specific correction. Only a change beyond the existing grant asks for a revised scope. |
| `dispute` | `uphold`, `change` | Keep the approved promise and resume work, or return to planning for a new scope authorization. |
| `package` | `accept`, `return`, `reject` | Decide the sealed candidate. Acceptance needs every assigned judgment, the required trial receipts and accessible proof; a return carries one concrete retained correction; a rejection closes without success. |

`authorize`, `approve`, `uphold` and `accept` need quorum. `revise`, `decline`,
`correct`, `change`, `return` and `reject` apply immediately from one eligible
person. Only `protected` V2 mode can authorize a scope; a shadow or declined
proposal never starts work.

### Signed bytes, version 2 decisions

Use the version 1 encoding rules. Each object is signed directly with Ed25519
over an ASCII prefix, one LF byte and the JSON object with only its own
`signature` field omitted.

| Object | Prefix | JSON fields in signing order |
|---|---|---|
| Factory decision challenge | `esf.order.decision.challenge.v2` | `version` (2), `binding`, `nonce`, `issued_at`, `deadline` |
| Decision event | `esf.order.decision.event.v2` | `challenge` (including its factory signature), `tenant_id`, `conversation_id`, `user_id`, `account_type` (`User`), `verdict`, `message_id`, `confirmed_at` |

The nested binding fixes every authority-bearing fact:

`version`, `project`, `order_id`, `purpose`, `assignment`, `reviewer`, `role`,
`tenant_id`, `conversation_id`, `user_id`, `policy_digest`,
`scope_revision`, `scope_digest`, `generation`, `subject_digest`,
`answer_digest`, `detail_digest`

`answer_digest` covers the frozen answer, including its verdict, choice or
criterion, reason, manual judgments and any correction. `detail_digest` covers the exact
owner-visible packet. The nonce is 128 random bits per invitation; a renewal
issues a new nonce and cannot extend a grant.

The factory signs challenges with its order signing key. The operator gateway
signs the event with the key pinned for the decision purpose at
`Approvals.DecisionKey`; when that field is unset, the existing
`Approvals.GatewayKey` is used. The gateway's private key never enters ESF.
The challenge deadline must be between one minute and seven days from issue.
An event must confirm between issue and the deadline, inside the configured
replay window, for the same tenant, conversation, Teams user and human account.

A read assertion or an intake envelope cannot satisfy a decision, and a
decision challenge cannot authorize an intake command.

### Assignments, deliveries and pickup

1. **Route.** The coordinator derives the exact subject from the frozen
   proposal, maps each required role seat to a policy owner and up to four
   currently eligible alternates, and records one assignment per seat. A
   missing registry mapping, requester/sponsor alias exclusion or unavailable
   owner produces a visible routing block and never pauses integration by
   itself.
2. **Deliver.** Each assignment gets one durable delivery with a stable ID. The
   inbox returns pending deliveries in stable order; repeated collection
   returns the original delivery ID. Acknowledging a delivery records it once
   and grants no authority. Redelivery never duplicates an action.
3. **Pick up.** A person who is ready to act asks for a fresh challenge bound to
   the exact assignment and frozen answer. Picking up as an eligible alternate
   reassigns the unchanged subject and retires the previous delivery and
   challenge; an explicit reassignment does the same. Automatic replacement
   requires the incumbent to have lost eligibility or an eligible person to be
   named.
4. **Confirm.** The gateway returns the signed event for the observed action.
   The coordinator matches it against the stored challenge, recomputes the
   frozen answer and advances only the current subject.

### Eligibility rechecks

Before issue and again for every counted vote, the coordinator rechecks:

- the linked GitHub and Teams identities, including the recorded requester and
  sponsor aliases (a missing mapping makes the whole set unusable);
- the role on both the operator person registry and the frozen envelope;
- current human permission at or above `write` and the risk policy's required
  permission on every enrolled repository;
- live proof access to the request, scope and any candidate attachment;
- the current risk policy, work type, environment and frozen scope risk
  against the operator ceiling and provisional approval minimum.

An unavailable authority service, a revoked permission or identity, missing
proof access, an unavailable policy or a changed policy digest denies the
action. A point-in-time GitHub read alone cannot establish revocation ordering;
that remains a site qualification requirement.

### Quorum, retirement and grants

- Count distinct linked principals only. Each scope seat counts one principal;
  a later vote by the same reviewer or principal replaces the earlier one and
  counts once.
- A positive checkpoint vote must cover exactly the manual judgment IDs
  assigned to its role, with every judgment positive. A negative or missing
  judgment requires a correction.
- A vote is retired with a durable reason when its subject, assignment,
  policy digest, challenge deadline or approval lifetime no longer holds, or
  when the voter has lost eligibility. Retired votes do not count.
- Every seat of the subject is rechecked when any vote is confirmed, so a
  voter revoked while the last vote is checked cannot remain in quorum.
- The journal write rechecks the sequence, the exact challenge and its
  deadline, the policy digest and the frozen scope digest. An authorization
  that expires between the checks and the write does not commit.
- Scope authorization commits one grant and one recoverable start request in
  the same signed transition. The grant expires at the earlier of the order's
  lifetime cap and the earliest counted approval deadline. Retrying the
  original signed event after a lost reply rechecks the voter's current
  eligibility, including after a scope revision, and only then returns the
  recorded grant and start request; it never issues a second grant and a
  no-longer-eligible voter does not receive the stale outcome.

### Package review and disposition

A package review binds the candidate, the authorized scope revision and the
retained corrections, not the order's journal counter.

1. **Route.** The coordinator records one assignment and delivery per required
   seat of the frozen envelope. Trial assignments stay separate: a trial
   receipt is reviewer evidence, never a vote.
2. **Pick up.** An eligible owner or alternate requests a fresh invitation for
   the exact assignment and frozen answer. Accepting requires the manual
   judgments assigned to that role, each positive; returning names the failed
   obligation and the concrete correction; rejecting needs no conditions.
3. **Accept.** The coordinator commits acceptance only with the complete
   current quorum, every assigned positive judgment, one cleanup-confirmed
   trial receipt per trial assignment, accessible proof, complete machine
   evidence and no unresolved impact or hold. Each retained correction must be
   carried by the candidate and must pass again.
4. **Return or reject.** A return immediately closes the candidate and signs
   its correction into the durable correction chain, which applies to every
   later replacement until an authorized owner supersedes it through an
   explicit event naming the original correction or return receipt, authority
   and reason. A rejection closes without success and carries no conditions.
5. **One winner.** The first complete disposition for a candidate wins under
   the conditional journal write. Duplicate or late actions see the recorded
   status and change nothing; a closed candidate offers no work. Corrections,
   trial receipts and dispositions stay addressable by digest, so an export of
   a returned package remains verifiable after the active candidate has cleared.

The operator CLI's shipped V2 offline command is `order v2 verify` (see
[operator commands](order-cli.md)); export through the authenticated
`order gateway export` and verify offline against trusted keys and an external
head. Package routing and decisions are available through `order gateway
package route|status|accept|return|reject` and the local-desk `order v2 package`
commands. The CLI never signs a gateway action, and a decision without a
trusted current or newer checkpoint is refused rather than guessed.

### Deployed decision lifecycle

The coordinator workflow continues past qualification. For a profile-backed
order it routes package review for the exact sealed scope revision and current
candidate generation, opens the required reviewer trials, and moves into
`review` only after every required trial receipt is complete, cleanup is
confirmed and the candidate still carries every active correction. Package
acceptance rechecks the current sealed scope, a current unexpired grant bound
to that scope seal, distinct eligible principals for every seat, complete
machine evidence, manual judgments and no pending triage, unresolved impact,
sample correction or hold. A missing trial receipt, failed check, stale scope,
revoked voter, wrong principal or incomplete quorum leaves the review open.
Duplicate and racing dispositions still commit one winner under the journal
write; late actions see the recorded state and cannot accept a superseded
candidate.

A returned candidate retains its correction and is replaced under a fresh
scope authorization. The replacement reopens only affected tasks and their
dependents, carries already confirmed unaffected outputs through signed reuse
records without charging them again, retains the correction on the new
candidate, and must pass qualification and every required check again before
package review. The export keeps the returned disposition, correction chain
and sealed trial instructions digest verifiable against the independent head.
A covered trial defect withdraws readiness, records the contributing eligible
reviewer's return of the exact candidate, and follows the same replacement
path; resolving an owner dispute with `uphold` resumes the recorded stage
without a new charge, while `change` returns to planning and requires fresh
scope authorization.

Recorded feedback is classified once per contribution set under a
deterministic event identity. Duplicate reports retain both authors on one
correction; a competing interpretation routes one packet to the mapped owner
or an eligible alternate; an unmapped impact remains visibly held; and a
closed order or candidate reports its recorded status without reopening.
Without a configured triage producer, new contributions remain in a visible
pending-triage hold until the explicit gateway or owner feedback action
reconciles them. These transitions grant no merge, deployment or release
authority.

### Packets and outcomes

The scope packet is the owner-readable comparison required by R6: the original
request text, proposed example behavior, exclusions, affected interfaces,
risks and maximum risk, limits, budget, estimated cost, planned checkpoints,
tasks, coverage gaps and digests linking the order, request, discovery, draft,
scope, envelope and evidence. The checkpoint packet binds the sample, producer
tree and fixture digests plus its assigned manual judgments. The dispute packet
binds the question, alternatives, affected requirements, consequence and
recommendation.

When a dispute was opened from recorded team feedback, the owner's decision
also settles that impact report in the same signed transition: an `uphold`
clears the mirrored pending hold and refreshes the affected invitations before
resuming the recorded stage, and a `change` records the revised-scope path.
That removes any dependency on a later separate resolution call. The
feedback-resolution operation remains an idempotent confirmation surface for
the gateway and workflow: after the decision has settled the report it reports
the recorded resolution, resumed stage and refreshed invitations instead of
applying the verdict again.

`revise` returns the order to planning; `decline` closes it as rejected.
A checkpoint `approve` releases integration only when no other subject or
correction remains open. A within-scope `correct` keeps integration paused,
retains the correction durably and requires a fresh sample with a different
sample digest. A `correct` marked as a scope change returns to planning; only a
change beyond the existing grant needs fresh scope authorization. A dispute
`uphold` resumes the recorded stage once every open subject is settled; a
`change` returns to planning.

The operator CLI forwards these coordinator operations; it never signs a
gateway private key. Live Teams, GitHub, proof and risk services remain site
checks.

These decision, package-review, feedback and rework paths are covered by
deterministic tests with fixture identities and keys; live GitHub permission
facts, proof service behavior, gateway identity and human decisions remain
mandatory real-path lab gates recorded with
[v2-lab-qualification.md](v2-lab-qualification.md). Missing, failed or
unproven mandatory gates keep lab qualification **not passed** and protected
admission closed; package acceptance grants no merge, deployment or release
authority.
