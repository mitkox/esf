# Work order console access

The console serves three read-only endpoints for both V1 and V2 work orders.
Each requires the console bearer credential. A private detail, projection or
download additionally requires a short-lived assertion signed by the operator
gateway. Local `--no-auth` evaluation leaves work orders inaccessible.

V2 is a library preview in this release: the console reads V2 journal records
produced by the library and its tests, while V2 discovery, planning,
qualification, trial, package review and feedback have no production lifecycle
caller and the shipped binary starts no V2 workers or workflows.

| GET path | Access | Response |
| --- | --- | --- |
| `/api/v1/console/orders` | Console bearer | First page as an array of `id`, `stage`, `revision`, `generation`, `updated` and `subject` (V1) or `version`, `head` (V2). Disabled orders return `[]`. |
| `/api/v1/console/orders/{id}` | Bearer and gateway assertion | Current V1 reviewer view or the role-filtered V2 team projection. A V1 eligible reader may see a link to the separate decision channel; the V2 view exposes no link. |
| `/api/v1/console/orders/{id}/artifacts/{name}` | Bearer, gateway assertion and the version's binding headers | Download as `application/octet-stream`. Encode each identifier as one path segment. Use the base filename from the authorized view. |

## Browse the order index

The index lists orders by ID, 25 per page by default and at most 100 per
request. Start with `/api/v1/console/orders?limit=25`. Supplying `limit` or
`cursor` returns an object containing the `orders` array and `page` metadata.
Pass `page.next_cursor` as the next request's `cursor` until the field is
absent. The console filters the displayed page by ID or stage. Reload the
first page to pick up orders added before the current cursor.

The detail view stays on the loaded subject until the reader refreshes.
Each observation has its own unit and status. A draft decision link requires
an eligible reviewer who owns a source of an unresolved question.

A V2 row carries `version: "v2"` and the opaque signed `head` instead of the V1
`subject`. The head is derived from the anchor-verified journal entry digest
and reveals neither the journal sequence nor the digest itself. V1 rows keep
their existing shape, so a mixed installation lists both forms in one page.

## Read the V2 team projection

The detail request binds the `head` read from the index. The console recomputes
the current head and returns the role-filtered projection, or HTTP 403 when the
head moved; the gateway then signs a fresh request from a reloaded index. The
projection reports, in order: state and reason (`waiting`, `running`, `failed`,
`missing_evidence`, `pending_judgment`, `blocked`, `expired` or `closed`); goal
and attribution; the current decision and owner or alternate; holds with the
people or roles that can clear them; attributed sources and exclusions; tasks
with code dependencies, scheduling prerequisites and state; deadlines; spend
and remaining authority; examples pairing the public expectation with the
observed behavior, proof and trial instructions; pending judgments with their
immutable decision subjects; corrections; candidate history with the recorded
winner of a repeated decision; and the artifact allowlist.

Private expectations, fixture and tool digests, raw proof and private reviewer
inputs never enter the projection or its generated exports.

The V2 team projection also reports the committed trial and closure state:

- The package obligation set: the recorded candidate and generation, the
  winning outcome when one exists, counted principals, roles still pending,
  retained corrections, trial blockers and the recorded hold.
- The online evidence verdict for the current candidate. The console exports
  the same signed bundle an offline reader can request and re-derives it with
  `VerifyV2OrderEvidence`, using the independently read active head from
  `V2ActiveHead` rather than the bundle's own anchor. `trusted`, `integrity`,
  `complete`, `machine_ready` and `current`/`historical` stay separate; a
  failed chain is reported as unverified and is never displayed as a pass.
- Every signed trial receipt for the current candidate, joined to its durable
  access and teardown records: assignment, reviewer, role, allowed input
  digests (never content), instructions digest, session counts and seconds,
  open/close times, display/input frame counts, close reason, cleanup
  confirmation and any retirement. Trial attempts whose launch failed, whose
  cleanup is uncertain or which were revoked/expired/replaced remain visible;
  a launch failure is never feature evidence.
- Candidate history: each generation keeps its signed outcome
  (`accepted`/`returned`/`rejected`), its disposition and its checkpoint. The
  head candidate is current; an older candidate is historical.
- The winning disposition: outcome, previous receipt, attributable human
  events (actor, role, purpose, subject, answer and digest), retained
  corrections and trial receipt references. A repeated decision resolves to
  the recorded winner rather than a second outcome.
- The correction chain: signed retained corrections, sample corrections and
  disposition corrections with their requirement, check, rubric, attribution,
  digest, prior event and explicit supersession.

The downloadable `trial.json`, `package.json` and `disposition.json` exports
carry the same role-filtered records as the view; they are bound by the same
head, projection digest and server-side allowlist as every other artifact.
Raw proof, fixtures, private expectations and trial input content never enter
them.

### Read roles

The gateway derives the class for the verified person and signs it. Never take
a class from the browser. The console accepts only these four classes and
recomputes the strongest class from the live policy and the recorded journal on
every request.

| Class | Who | May download |
| --- | --- | --- |
| `reader` | Any enrolled person with both linked identities | Shared exports, package, patches, sanitized media and published trial instructions |
| `contributor` | The request author or an author of a recorded contribution | The reader set |
| `reviewer` | A person holding the `reviewer` role in the live policy, or a current assignment owner, alternate or valid counted voter whose assignment role the live policy still grants and, for any role other than `reviewer`, the frozen envelope names | The reader set plus raw proof, fixtures and the sealed decision packet for a subject they may review |
| `trial` | A person holding the `trial` role in the live policy | The reader set and the published trial instructions |

A lower class may be requested deliberately: a reviewer can read as `reader`.
A higher class is refused. Assignment ownership, alternates and counted votes
derive the `reviewer` class only while the live policy still grants the role
required by the assignment or vote; for a non-`reviewer` role the frozen
envelope must still name it. Retired or blocked assignments, retired, expired
or invalid votes and roles removed from the live policy grant nothing. The
`trial` class likewise requires the live `trial` role; a frozen envelope entry
alone never grants it. Removing the person or the role from the live policy
denies the next read without restarting the console.

### Sign a V2 request

The V2 assertion uses the same `X-ESF-Order-Identity` header with its own
audience. Encode these fields in this order as compact UTF-8 JSON, using Go
`encoding/json.Marshal` string escaping and omitting `projection` and `subject`
when they are empty. Mint the payload when the person is ready to act.

| Field | Value |
| --- | --- |
| `aud` | `esf.order.read.v2` |
| `exp` | Expiration, an integer Unix timestamp in seconds, at most 60 seconds after `iat` |
| `iat` | Issue time, an integer Unix timestamp in seconds |
| `method` | `GET` |
| `path` | Exact escaped path sent to the console, including the artifact name for a download |
| `project` | Operator project identifier |
| `role` | One of `reader`, `contributor`, `reviewer` or `trial` |
| `user` | Registered person identifier |
| `head` | Opaque head from the index row |
| `projection` | Exact projection digest displayed for a download; omit for the detail request |
| `subject` | Immutable decision subject from the artifact entry; omit when the entry has none |

Sign the ASCII bytes of `esf.order.read.v2`, one LF byte, then the payload,
using Ed25519, and send the same compact `base64url(payload).base64url(signature)`
form. Then:

- Set `X-ESF-Order-Head` to the signed `head` on every V2 request.
- A detail request omits `X-ESF-Order-Projection` and `X-ESF-Order-Subject`.
- A download sets `X-ESF-Order-Projection` to the displayed projection and
  includes exactly that value in the assertion. When the artifact entry has a
  `subject`, send exactly one `X-ESF-Order-Subject` with that value and include
  it in the assertion; otherwise send neither.

The console refuses a request whose raw headers disagree with the signed
values, whose head or projection has changed, or whose projection is missing
for a download.

### Projection and download rules

- The projection digest binds the head, person, role and exact visible
  artifacts. A contribution changes the head, so an old projection no longer
  authorizes downloads. An unchanged independent vote remains counted.
- The console recomputes the role-filtered allowlist and projection before
  serving bytes. A guessed name that is not in that allowlist is refused, and
  reviewer-only names are absent from contributor projections.
- A decision packet entry carries its immutable decision subject. A packet from
  an older subject is refused; the live head never substitutes for it.
- Candidate artifacts resolve through the immutable blob store. The candidate
  reference's `digest` must name the stored signed candidate seal, which the
  console verifies with the pinned coordinator public key before showing a
  result, proof or trial instruction. Missing bytes are missing evidence; they
  are never displayed as an empty successful result.
- The response has no bearer links. Eligible gateway actions are named as data
  and the operator gateway issues every challenge and confirmation. All text
  and filenames are rendered inertly, and the SPA bundle never embeds proof
  bytes or private expectations.

## Configure the operator gateway

1. Authenticate the person over HTTPS. Remove every incoming
   `X-ESF-Order-Identity` header before forwarding. Derive the person, project
   and role from a trusted identity mapping. A shared console token only
   establishes access to the index.
2. Use a dedicated Ed25519 key pair for this gateway and deployment. Keep the
   private key at the gateway. Set `ReadPublicKey` in the operator's private
   order policy JSON to the standard base64 encoding of the 32 public key
   bytes. The console uses the journal verification key separately.
3. Use the policy's `Project`, an `Approvals.People` key for `user`, and one
   of that person's `Roles`. The person needs both Teams and GitHub account
   links. The gateway must check current identity and project membership for
   every private request, including direct download links.
4. Forward over verified HTTPS or a same-host loopback connection. Forward
   exactly one `Authorization: Bearer …` header. The console checks the actual
   transport and peer address. Forwarding headers cannot establish TLS or
   loopback.

`ReadPublicKey` verifies both the V1 and V2 read assertions; the audience and
signature domain keep them apart. For a V2 read the gateway also derives the
person's class (`reader`, `contributor`, `reviewer` or `trial`) from the live
role mapping and the order record, signs the class it derived, and forwards the
exact `X-ESF-Order-Head`, `X-ESF-Order-Projection` and `X-ESF-Order-Subject`
values the browser displayed. Never accept those values as authority or echo a
class the browser asked for.

## Sign a V1 request

Read the current `subject` digest for the order from the index. Use that exact
digest for the detail view. Each attachment request must carry one
`X-ESF-Order-Subject` header with the subject displayed in that tab.
Compare this precondition with the current digest before signing. Reject
missing, duplicate or stale values and ask the reader to refresh the detail.
Forward the original value and bind the assertion to that same subject and
the exact download path. The console checks all three values again against
the order record. The browser verifies the size and digest before saving.

Encode these nine fields in this order as compact UTF-8 JSON, using Go
`encoding/json.Marshal` string escaping, with no trailing newline.

| Field | Value |
| --- | --- |
| `aud` | `esf.order.read.v1` |
| `exp` | Expiration, an integer Unix timestamp in seconds, at most 60 seconds after `iat` |
| `iat` | Issue time, an integer Unix timestamp in seconds. The console requires `iat <= now < exp`. |
| `method` | `GET` |
| `path` | Exact escaped path sent to the console, starting with `/api/v1/console/orders/`. Omit the origin and use no query string. |
| `project` | Operator project identifier |
| `role` | Reader's current role |
| `subject` | Current order digest, including the `sha256:` prefix |
| `user` | Registered person identifier |

Let `payload` be those JSON bytes. Sign the ASCII bytes of
`esf.order.read.v1`, one LF byte (`0x0a`), then `payload`, using Ed25519.
Send exactly one header with the following value. Encode both parts using
unpadded URL-safe base64.

```text
X-ESF-Order-Identity: base64url(payload).base64url(signature)
```

Keep the assertion on the gateway-to-console connection. A captured assertion
can be reused for the same read within its lifetime if the bearer, key, role
and subject remain valid. Never put it in a link, browser storage or a log.
The console reloads the policy for each retrieval.

## Diagnose access failures

An invalid bearer returns HTTP 401. A denied private read returns HTTP 403,
including an expired identity, changed subject or unavailable attachment.
Keep the console session and check the gateway mapping and current digest.
An unavailable enabled index returns HTTP 503. All order responses carry
`Cache-Control: no-store`. Other HTTP methods return HTTP 405 after bearer
authentication. The console cannot record an approval.

For V2, HTTP 403 also covers a changed or stale head, a projection that no
longer matches (reload the index and the detail, then sign a fresh request), a
header that disagrees with the signed values, a guessed name outside the
role-filtered allowlist, and a decision subject that does not belong to the
artifact. A reviewer-only proof or packet requested by a reader or contributor
is denied without revealing its bytes or its name. Recheck the person's live
`Roles`, the assignment, and the displayed `head`/`projection` before
retrying.

Private grants record the verified user, role, project, order, subject, route
template and the hexadecimal SHA-256 of the assertion header value. Match
this hash with a gateway record to identify the exact request. Index requests
and denials log the route template and status. Protect these logs as identity
records. The console uses its configured logger or the process default.

V2 grants record the same fields plus the opaque head and projection digest.
They never log the assertion, private text, proof bytes or a protected filename.

## Reviewer trials

A reviewer trial is a separate typed effect, not a work job. In this release
the trial launch path is library-only: `V2Desk.LaunchOrderV2Trial` is an
exported library seam with no production caller, and no shipped worker or
workflow invokes it. The library path checks the sealed scope, the sealed
candidate, the exact trial instructions and a live reviewer assignment before
it records an `artifact_ready` trial lease, creates a fresh disposable guest,
installs the exact candidate bytes and trial instructions, authorizes a
short-lived signed session grant and only then makes the committed transport
reachable. A substituted package, changed instructions, missing assignment,
withdrawn reviewer or expired reviewer role launches no guest. In library
qualification runs, `ESF_ORDER_V2_TRIAL_LAUNCH=off` is the guarded off switch;
it disables the external effect, never the checks.

Each session is bound to the assignment, the reviewer's registered identity,
the approved input set, the candidate digest and generation, the instructions
digest, the candidate's machine evidence digest and the owned cube identifiers.
Two assigned reviewers receive separate sessions and guests and cannot read
each other's records. Opening, actual access, closure, usage and confirmed
teardown are recorded under the durable `trial` unit key; they never become
verifier evidence, so a trial observer cannot write a machine result.

Session states are `artifact_ready` (an authorized lease with no completed
access), `closed` (a signed receipt), `launch_failed`, `revoked`, `expired` and
`replaced`. A retryable launch failure is recorded separately from feature
evidence and blocks acceptance until a later session succeeds. Reviewer
withdrawal, the session deadline or a candidate replacement retires the receipt
and tears down the owned guest before the retirement is durable; a stale
reconnect is refused without creating another guest. If teardown cannot be
confirmed, the trial keeps that uncertainty visible and acceptance stays
blocked until `ReconcileOrderV2Trial` recovers the owned guest by its V2
ownership marker and records confirmed cleanup.

`V2Desk.CheckOrderV2Trial` is the library trial gate used by the sealed
qualification path. It requires one verifiable signed receipt for every
assignment in the sealed scope with confirmed cleanup, the same current
candidate and a currently linked reviewer. A clean receipt remains usable for
an asynchronous decision after teardown while those conditions hold; a lost
required access, an unfinished attempt or a retired receipt withholds
acceptance.
