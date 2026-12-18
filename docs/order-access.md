# Work order console access

The console serves three read-only endpoints for both V1 and V2 work orders.
Each requires the console bearer credential. A private detail, projection or
download additionally requires a short-lived assertion signed by the operator
gateway. Local `--no-auth` evaluation leaves work orders inaccessible.

V2 remains opt-in through a validated `orders.v2_mode` activation row. For a
dedicated host without Teams or an enterprise identity provider, the first-party
local operator gateway is the V2 gateway deployment: it authenticates distinct
local principals, signs V2 assertions and proxies the read-only console with
fresh assertions, and signs purpose-bound V2 operator actions for requests,
contributions, decisions, package review, feedback and export. See
[Local operator gateway](#local-operator-gateway) below. This document covers
console access, local identity, browser sessions, gateway actions and the
coordinator command socket.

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

The existing Teams-based gateway protocol remains supported. The first-party
local operator gateway uses the same signed V2 console contract without a Teams
service. Both are subject to these baseline rules:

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

### Local operator gateway

`factory order gateway serve CONFIG` runs the first-party local gateway on the
dedicated host. It requires no Teams service or enterprise identity provider.
`CONFIG` is an owner-only regular JSON file (no symlink, no group or other
permissions). Every file it names is validated before a listener opens; a
world-readable config, key, bearer or registry, a missing project or key, a
registry entry for another project, a non-private socket directory or a
missing operator registry fails closed.

The owner-only JSON config names:

| Field | Meaning |
| --- | --- |
| `project` | Enrolled operator project. Must match the policy and every registry principal. |
| `console_url` | Read-only console base URL. Non-loopback URLs require HTTPS; loopback may use HTTP. No query or fragment. |
| `console_bearer_file` | Owner-only file holding the console service bearer. Never printed or logged. |
| `listen_address` | Browser-facing `host:port`. Non-loopback listeners require TLS. |
| `tls_cert_file`, `tls_key_file` | Optional owner-only TLS certificate and key. Both are required together. Browser cookies are `Secure` when TLS is configured. |
| `socket` | Group-owned private operator Unix socket, for example `/run/esf/operator/operator.sock`. Its canonical directory must not be world-accessible or group-writable; the socket is created mode `0660` and assigned to `operator_gid` (the service user must belong to that group so the socket can be chowned). |
| `operator_gid` | Required numeric group GID that must own the operator socket and contain every authorized operator. |
| `operator_registry_file` | Owner-only JSON operator registry. |
| `coordinator_socket` | Coordinator private command socket path; its canonical directory must be owner-only (`0700`). |
| `intake_key_file`, `decision_key_file`, `read_key_file` | Owner-only PKCS#8 PEM Ed25519 private keys. The three keys must be distinct. |
| `tenant_id` | Enrolled Teams tenant identifier required for V2 gateway actions; must match the policy's `Approvals.Tenant`. |
| `team` | Enrolled work-order team used by request and contribution actions; must match a policy team. |
| `conversation_id` | Optional enrolled conversation identifier for decision event bindings (default `local`). |
| `sponsor` | Optional cohort sponsor; when set it is sent with intake envelopes and rechecked against the team policy. |
| `session_ttl_seconds`, `bootstrap_ttl_seconds` | Optional browser session lifetime (default 1800 seconds) and one-time bootstrap link lifetime (default 60 seconds). |
| `trial_socket` | Optional coordinator private trial socket path used by `trial begin`, `trial end` and the viewer bridge. Its canonical directory must be private; the gateway opens a short-lived connection per request. |
| `coordinator_public_key_file` | Owner-only regular file with the coordinator's public key; required whenever `trial_socket` is set. The gateway always verifies every returned trial grant and viewer assertion before issuing a viewer URL. |
| `trial_relay_ca_file` | Optional owner-only private CA bundle used to verify TLS when the gateway dials a non-loopback trial relay. |

The operator registry is an owner-only regular JSON document. Each distinct
local OS principal maps once to one policy person, one project and one or more
read role classes:

```json
{
  "schema": "esf/operator/registry/v1",
  "principals": [
    {"uid": 1001, "person": "ana", "project": "power", "roles": ["reviewer", "reader"], "teams_user_id": "teams-ana"},
    {"uid": 1002, "person": "tom", "project": "power", "roles": ["reader"], "teams_user_id": "teams-tom"}
  ]
}
```

The registry rejects duplicate UIDs, duplicate persons, a project that differs
from the gateway config and role classes outside `reader`, `contributor`,
`reviewer` and `trial`. `teams_user_id` is optional for read-only sessions and
required for V2 action requests and decisions; it is checked against the
policy person's linked `Teams` identity. The gateway registry grants local authentication only;
the console still reloads the live policy and recomputes the strongest class on
every request, so removing a person or role in policy denies the next read
without restarting the gateway.

#### Per-principal local identity

The operator socket is group-owned and intended for distinct OS accounts: one
account per person who must act. On Linux the gateway reads the connecting
process's kernel-captured `SO_PEERCRED` credentials and maps the UID through the
registry after checking the peer's primary or supplementary group membership
against `operator_gid`. This is not a same-effective-UID check: two operators
with different UIDs authenticate separately and map to different people.
Unknown UIDs, peers outside the operator group, malformed requests and
unenrolled role requests are refused.

Platforms without kernel peer credentials deny by default. The socket directory
must be canonical, must not grant world access and must not be group-writable;
group read/traverse access is intentional for the operator group. The coordinator command socket is not part of this
human-facing identity path.

#### Browser sessions

The gateway does not use a shared browser session. An authenticated local
operator runs:

```sh
factory order gateway session --socket /run/esf/operator/operator.sock [--role reviewer]
```

The CLI reads no gateway key and no console bearer. It prints one short-lived,
single-use link (loopback when the browser listener is loopback or wildcard). Opening the link consumes the token, sets an opaque
`HttpOnly`, `SameSite=Strict` session cookie (also `Secure` over TLS) bound
server-side to that person, project and read role class, and redirects to the
console order index. The raw session cookie is not an identity claim and is
never logged. Sessions expire independently; `POST /gateway/logout` clears only
the presented session. A consumed, expired or forged bootstrap link is refused.

#### Signed console proxy

The browser talks only to the gateway at the console order routes:

- `GET /api/v1/console/orders`
- `GET /api/v1/console/orders/{id}`
- `GET /api/v1/console/orders/{id}/artifacts/{name}`

Every request needs a current gateway session. Only `GET` is forwarded; other
methods return HTTP 405. The gateway strips and refuses incoming
`X-ESF-Order-Identity`, `X-ESF-Order-Head`, `X-ESF-Order-Projection` and
`X-ESF-Order-Subject` headers, ignores client-supplied role headers, and never
accepts a project, person or role from the browser. Only the configured order
paths are proxied; guessed paths, non-allowlisted artifact names and other
console endpoints are refused.

For a detail or artifact read the gateway reads the current head from the
console index, signs a detail assertion bound to the exact path, head, project,
person and role with the read key, and fetches the role-filtered projection.
For an artifact it verifies the name is in that projection's allowlist, then
signs a fresh download assertion bound to the exact path, head, projection and
immutable subject and forwards the exact matching headers. A stale head causes
one index/detail refresh and one retry; a persistent refusal is returned
without bytes. Changed projections are never served from an old assertion.
Private responses are not cached, the console bearer stays outbound only, and
nothing from a browser response or gateway log contains the bearer, keys,
session tokens or private bytes.

The gateway's three private keys stay at the gateway. Pin their public halves
in the operator's private order policy:

- `V2IntakeKeys.request` and `V2IntakeKeys.contribute` verify request and
  contribution envelopes signed by the gateway intake key.
- `V2IntakeKeys.inspect` verifies V2 read assertions signed by the read key; the
  console also uses `ReadPublicKey` for read identity assertions.
- `Approvals.DecisionKey` verifies V2 decision and package responses signed by
  the decision key. Write gateway actions and the gateway-signed decision
  event are signed by this key. The coordinator signs the challenges; the
  gateway signs responses only.

Each `[]byte` policy field is the standard base64 encoding of the 32 public key
bytes. A signature made for one purpose cannot verify another purpose or key.

#### Authenticated gateway actions

Authenticated local operators drive V2 writes and private reads through the
same operator socket, never the coordinator command socket:

```sh
factory order gateway submit     --socket PATH --request-id REQ "Add a CSV export…"
factory order gateway contribute --socket PATH --request-id CON --revision 0 ORDER "Feedback…"
factory order gateway inspect    --socket PATH ORDER
factory order gateway inbox      --socket PATH ORDER
factory order gateway ack        --socket PATH --request-id ACK ORDER DELIVERY
factory order gateway pickup     --socket PATH ORDER ASSIGNMENT answer.json > pickup.json
factory order gateway confirm    --socket PATH ORDER pickup.json --confirm-verdict authorize
factory order gateway package    route|status --socket PATH ORDER
factory order gateway package    accept|return|reject --socket PATH ORDER ASSIGNMENT answer.json --confirm VERDICT
factory order gateway feedback   --socket PATH ORDER claim.json [advice.json]
factory order gateway ask-owner  --socket PATH ORDER REPORT
factory order gateway resolve    --socket PATH ORDER REPORT --verdict uphold|change --reason "…"
factory order gateway export     --socket PATH ORDER [DIGEST]
factory order gateway trial begin ORDER --socket PATH --assignment ID [--candidate DIGEST] [--request-id REQ]
factory order gateway trial end   ORDER --socket PATH --session SESSION [--request-id REQ]
factory order gateway trial relay CONFIG
```

The operator CLI sends only operation facts. It carries no project, person,
role, Teams identity or key; the gateway derives all of those from the
kernel-authenticated peer, the owner-only registry and its config. `submit`
and `contribute` produce the gateway-signed intake envelopes described in
[decisions and intake](order-decisions.md). Every other action is one
`esf/order/gateway-action/v2` envelope whose purpose selects a pinned key:
read-only `inspect`, `inbox`, `package-status` and `export` use
`V2IntakeKeys.inspect`/the read key; `ack`, `pickup`, `confirm`,
`package-route`, `feedback`, `feedback-ask` and `resolve` use
`Approvals.DecisionKey`. A `confirm` action also carries the gateway-signed
decision event bound to the exact factory challenge and explicit verdict.
Each signed action is bound to the project, tenant, conversation, principal,
Teams user, derived role, team and sponsor, order, stable request ID, issue
and expiry times, and its purpose-specific payload. The coordinator rejects a
stale or expired action, a wrong key or purpose, an actor that no longer maps
to the enrolled person, or a closed subject with stable refusal classes.

The gateway caches recently signed actions by principal, purpose and request
ID. A retry with identical content sends the exact recorded bytes so the
coordinator returns its recorded outcome without a second vote or transition;
changed content under the same request ID is refused as a conflict before it
reaches the coordinator. The coordinator journal remains authoritative across
gateway restarts. Pickup returns the presentation, delivery and a fresh
factory-signed challenge without recording a vote; confirmation and package
`accept`/`return`/`reject` require an explicit matching `--confirm` verdict
flag and answer file, so no verdict is preselected or defaulted. Private keys
and the console bearer never enter the CLI response, action payload or log;
refusals carry only a stable class, and CLI exit codes map stale/expired/
policy-changed to 3, closed recorded outcomes to 4, unavailable dependencies
to 5 and other refusals to 2.

### Coordinator private command socket

Set `[orders].v2_command_socket` in the coordinator's factory configuration to
an absolute socket path in an existing canonical owner-only (`0700`) directory:

```toml
[orders]
v2_mode = "protected"
v2_command_socket = "/run/esf/coordinator/command.sock"
```

The coordinator validates the path before registering a Temporal poller and
starts the existing `V2Gateway` protocol on it alongside the worker; shutdown
closes the listener and removes the socket. The socket is service-restricted by
the existing peer-credential check (on Linux the connecting service must share
the coordinator's effective UID; other platforms deny by default). The local
gateway service connects using `coordinator_socket` in its own config. Accepting
a connection never authenticates a human operator: only gateway-signed,
purpose-bound envelopes, read assertions and gateway actions are considered,
and unsigned or wrong-purpose frames are refused. Request frames remain bounded
at 2 MiB; response frames carry a 384 MiB ceiling for authenticated export
bundles and smaller bounded responses otherwise. Human operators connect to
the group-owned operator socket, never to this command socket. Leaving `v2_command_socket`
empty preserves the previous coordinator startup behavior, and the standalone
`factory order v2 serve SOCKET` command remains available for compatibility.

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

For the local gateway, a missing, expired, logged-out or forged browser session
returns HTTP 401. HTTP 403 covers incoming identity headers, paths outside the
order read routes, a non-allowlisted artifact, a projection for another project
or a console refusal. A console failure or wrong bearer returns HTTP 502 without
forwarding console error content. Non-GET requests return HTTP 405 with
`Allow: GET`. Failure to open the operator socket or an unenrolled UID or wrong
group is refused by `factory order gateway session`; check the owner-only
gateway config, the registry entry for the operator's OS UID, and membership in
`operator_gid`.

Private grants record the verified user, role, project, order, subject, route
template and the hexadecimal SHA-256 of the assertion header value. Match
this hash with a gateway record to identify the exact request. Index requests
and denials log the route template and status. Protect these logs as identity
records. The console uses its configured logger or the process default.

V2 grants record the same fields plus the opaque head and projection digest.
They never log the assertion, private text, proof bytes or a protected filename.

## Reviewer trials

Reviewer trials are asynchronous, reviewer-bound sessions with a separable
typed effect. `V2Desk.LaunchOrderV2Trial` remains an exported library/test seam
for synchronous qualification runs; production workflows call the
`V2FlowTrial`/`V2VerificationTrial` split and never that seam. In library
qualification runs, `ESF_ORDER_V2_TRIAL_LAUNCH=off` remains a guarded off
switch for the external effect, never for validation.

### Gateway trial actions and viewer

`factory order gateway trial begin ORDER --socket PATH --assignment ID
[--candidate DIGEST] [--request-id REQ]` authenticates the local principal,
requires an enrolled `reviewer` or `trial` role, signs a short-lived
purpose-bound `trial-begin` gateway action with the decision key and calls the
coordinator's private `trial_socket`. The coordinator checks the current
sealed scope, sealed candidate, approved assignment, live reviewer role,
`trial.md` digest and profile pins, reserves a bounded ceiling and records a
durable `artifact_ready` lease before returning a coordinator-signed grant and
viewer assertion. The gateway verifies those signatures with the required
`coordinator_public_key_file`, binds a one-time ticket to the
authenticated gateway browser session and prints the viewer URL plus the
session material. Other reviewers, withdrawn roles, wrong candidates, replayed
or expired requests are refused; retrying the same request identity returns
the recorded session without creating a second lease or reservation.

`factory order gateway trial end ORDER --socket PATH --session SESSION` signs
a `trial-end` action for the authenticated reviewer and exact session, asks the
coordinator to record the reviewer end and closes the viewer bridge. A
different principal or session is refused. `trial relay CONFIG` runs the lab
relay described below.

The gateway hosts the browser viewer at `/gateway/trial/viewer?ticket=...` with
embedded `/gateway/trial/viewer.js` and `/gateway/trial/viewer.css`. The page
is self-contained: no external URL, CDN or inline script, and the response
carries `default-src 'self'; connect-src 'self'; frame-ancestors 'none'`. Every
viewer request requires a current gateway session bound to the exact reviewer,
project, reviewer/trial role class and one-time ticket, and refuses forged
identity headers, wrong reviewers, wrong roles, unknown/expired tickets and
closed sessions. The browser receives a binding document (order, session,
assignment, reviewer, candidate/package digests, fixture, origin, expiry and
same-origin stream/input/end URLs) but never the relay address, grant,
assertion, tickets after redemption or gateway/journal material.

- `GET /gateway/trial/stream?ticket=...` opens the bridge's viewer channel
  through the relay and streams display/export frames as server-sent events.
- `POST /gateway/trial/input?ticket=...` accepts a bounded JSON key or pointer
  frame for the same session; the session field must be empty or match the
  bound session, and malformed, cross-session, wrong-cookie or unsupported
  frames are refused.
- `POST /gateway/trial/end?ticket=...` ends the session through the
  coordinator and closes the viewer bridge and relay channel.

### Lab trial relay

`factory order gateway trial relay CONFIG` runs the host relay on the dedicated
lab host. `CONFIG` is an owner-only regular JSON file with strict unknown-field
refusal. Every named file is validated before a listener opens:

| Field | Meaning |
| --- | --- |
| `project` | Enrolled project; must match the coordinator and grant. |
| `listen_address` | `host:port` to bind. Every non-loopback listener requires TLS; plaintext remote listeners are refused. |
| `tls_cert_file`, `tls_key_file` | Optional owner-only TLS certificate and key. Both are required together; non-loopback listeners need them. |
| `allowed_relays` | Bounded non-empty allowlist of canonical `host:port` relay endpoints accepted in grants. |
| `allowed_origins` | Bounded non-empty allowlist of HTTPS viewer origins accepted in grants/hello frames. |
| `coordinator_trial_socket` | Absolute canonical path in a private directory for the coordinator's trial `Check`/control RPC. |
| `coordinator_public_key_file` | Owner-only regular file holding the coordinator public key used to verify grants, viewer assertions and signed control frames. |
| `limits` | Optional bounded frame/export/input/rate/display/session limits; omitted uses the default trial protocol limits. |
| `check_timeout_seconds` | Optional per-check coordinator RPC timeout (1–60 seconds, default 5). |

The relay holds no journal key, gateway private key, console bearer or
candidate evidence. It accepts allowlisted, authenticated guest and viewer
channels, verifies coordinator-signed grants/assertions, records the
ticket-authenticated guest's actual identity on the lease through the
coordinator's `Attach` RPC, and calls the coordinator's private `Check` RPC at
authorization, attachment, renewal and on every forwarded frame. The
coordinator's trial service sends signed `open`, `close` and `revoke` control
frames (`BroadcastRevoke`/`RevokeTrial` for revocation/reconciliation);
wrong-key, unsigned, forged or malformed control frames are refused. A
coordinator outage or timeout refuses frames and closes the session. Frame
limits and the relay read deadline enforce idle and grant expiry; revocation,
candidate replacement, role loss, worker loss or candidate replacement closes
affected streams and refuses stale reconnects.

### Guest runtime, receipts and reconciliation

The verification worker's `V2VerificationTrial` activity creates one guarded
disposable guest from the profile template with only the relay egress allowed,
verifies the profile-pinned immutable guest-side `trial_client` and
`trial_browser` programs and template contract, installs the exact candidate
package and trial instructions, and writes an owner-only bounded launch
manifest (session/guest IDs, relay address/TLS expectation, one-time ticket,
fixture, origin, package/instructions/evidence digests, allowed inputs and
limits). The manifest contains no gateway credential, reviewer grant, journal
key, model secret or private prompt. The pinned guest client launches the
candidate UI in the pinned browser and exchanges only bounded display, export,
keyboard and pointer frames over its outbound relay channel; the guest has no
direct ingress.

Each session is bound to the assignment, reviewer identity, allowed inputs,
candidate digest and generation, sealed scope, instructions digest, machine
evidence digest and owned cube identifier. Two reviewers receive separate
leases, guests and receipts. Session states are `artifact_ready`, `closed`,
`launch_failed`, `revoked`, `expired` and `replaced`; access records, teardown
records and signed usage remain separate from candidate evidence, so a trial
observer cannot write a machine result.

The coordinator seals a trial receipt only after verified signed usage and
confirmed teardown, while the candidate, sealed scope and reviewer role are
still current. Missing, stale or tampered signed usage, unconfirmed cleanup,
a withdrawn reviewer, an expired lease or a replaced candidate leaves the
reservation and ceiling held, records the visible failure/uncertainty and
blocks acceptance. The coordinator settles actual spend only from the verified
signed final measurement; teardown confirmation alone never settles. If
teardown is uncertain, `ReconcileOrderV2Trial` recovers the owned guest by its
V2 ownership marker and records confirmed cleanup without inventing a receipt;
`RevokeOrderV2Trial` retires receipts and tears down owned guests. Drain mode
refuses new trial guest creation and session launch while still serving
retirement, reconciliation, cleanup and settlement of in-flight sessions.

`V2Desk.CheckOrderV2Trial` is the library acceptance gate used by the sealed
qualification path. It requires one verifiable signed receipt for every
assignment in the sealed scope with confirmed cleanup, the same current
candidate and a currently linked reviewer. A clean receipt remains usable for
an asynchronous decision after teardown while those conditions hold; a lost
required access, unfinished attempt or retired receipt withholds acceptance.

The local operator gateway, per-principal identity, browser viewer, console
proxy and reviewer trial routes are exercised by fixture tests here; real
multi-account host identity, TLS relay/viewer behavior and a real reviewer
browser trial remain mandatory real-path lab gates. Record them with
[v2-lab-qualification.md](v2-lab-qualification.md); a missing, failed or
unproven mandatory gate keeps lab qualification **not passed** and protected
admission closed, and full ESF 1.0 release qualification remains separate.
