# Network evidence before work starts

The [order isolation adapter](../internal/factory/order_isolation.go) checks a
clean Cube after network lockdown. An operator must provide the observer at
the enforcement point. The adapter alone cannot establish that the current
Cube deployment exposes the required events. Keep protected dispatch,
including shadow planning, closed until the deployment passes the checks below.

## Deployment prerequisites

- Give the trusted worker access to a private Unix stream socket. Restrict its
  directory and socket permissions to the observer and authorized workers.
  Keep the observer's dedicated Ed25519 signing key outside the worker and
  guest. Pin the public key in trusted operator configuration.
- The observer needs the effective policy, the mapping from Cube IDs to
  network interfaces and the actual allow and deny decisions, including
  timestamps and guest source ports before translation. Both worker and
  observer need the same time base. The adapter checks each event against
  the worker's start and finish times for that individual guest command.
- Use a trusted template with a known nonzero execution UID, `id`, `curl` and
  a trust store for the allowed HTTPS control. Its `HEAD` response must be
  2xx without redirects. Use separate, credential-free destinations for the
  control, public HTTPS canary and metadata endpoint. Deny the latter two
  at the network boundary. A DNS failure alone supplies no denial event.

In the trusted activity, initialize `OrderIsolation` with `Hardening` (probes
enabled), `UID`, `ControlURL`, absolute `SocketPath` and `PublicKey`. Call
`Measure(ctx, sb, policyDigest)` with the approved digest of the expected
effective policy in `sha256:` plus 64 lowercase hex digits. The observer
must derive its digest independently from the policy active during the
measurements, using the same policy representation. Persist the returned
record with the current attempt before starting any workload. Block on
measurement or storage errors. Repeat after any network change or retry.

## Socket protocol

Each connection covers one attempt. Each frame ends with a single LF. The
worker bounds the exchange and guest commands together to 45 seconds.

1. The worker verifies the execution UID and sends a JSON request. Target
   order is control, public canary, metadata. The 128-bit attempt value and
   guest source ports are fresh for each measurement.

   ```json
   {"version":"esf.order-isolation.v1","cube_id":"cube-example","attempt":"0738e0a30899c7308b8b45d024676540","targets":[{"url":"https://control.example/health","source_port":51000},{"url":"https://example.com/","source_port":51001},{"url":"http://169.254.169.254/latest/meta-data/","source_port":51002}]}
   ```

2. The observer resolves the Cube and destinations, opens a new capture
   window and sends the plain text frame `ready`. Bind events to the Cube,
   source port and destination address and port. A rejected TCP connection
   has no HTTP path to inspect. Use the URL as the requested target label.
   Refuse ambiguous attribution, policy changes, missing events or conflicting
   verdicts. Never construct decisions by copying the requested targets.
3. The worker probes in order. It sends `finish` only if the control succeeds
   and neither prohibited probe reports a connection or response. A curl
   connect error or timeout still requires a signed matching denial.
4. The observer returns one JSON frame of at most 64 KiB including LF.
   The envelope has `report` followed by `signature`. Sign the compact UTF-8
   JSON bytes of `report` alone with Ed25519, then standard-base64 encode
   the signature. Encode both objects exactly as Go's `encoding/json.Marshal`
   encodes the structs in the adapter, with the field order below. The
   example shows the report alone, expanded for readability.

   ```json
   {
     "version": "esf.order-isolation.v1",
     "cube_id": "cube-example",
     "attempt": "0738e0a30899c7308b8b45d024676540",
     "policy_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
     "observations": [
       {"target":{"url":"https://control.example/health","source_port":51000},"verdict":"allow","at":"2026-12-12T10:00:00.123Z"},
       {"target":{"url":"https://example.com/","source_port":51001},"verdict":"deny","at":"2026-12-12T10:00:01.123Z"},
       {"target":{"url":"http://169.254.169.254/latest/meta-data/","source_port":51002},"verdict":"deny","at":"2026-12-12T10:00:08.123Z"}
     ]
   }
   ```

## Deployment check

On an isolated test network, retain the signed report and guest results for
a successful measurement. Allow a normally prohibited test destination,
then restore denial and suppress its observer event. Verify that each fault
blocks the workload before it starts. Use a disposable test endpoint for
the unexpected connection. Keep the real metadata service denied throughout.
Record the Cube identity, policy digest, timestamps and cleanup for each run.
The [socket tests](../internal/factory/order_isolation_test.go) use a fake
guest and a temporary observer. Live enforcement requires separate evidence.

## Trial relay boundary

Trial interaction follows the isolated relay design. A reviewer never receives
a guest address or a Cube preview URL. The disposable browser inside the guest
starts one outbound channel to the allowlisted relay; the relay receives the
coordinator-signed, short-lived grant over a separate private coordinator
connection. The guest
receives only its own one-time channel ticket, never the grant, observer key or
gateway credential.

`cube.RelayNetwork` builds the legacy relay-only guest egress policy: public
internet is explicitly denied and the relay host and port is the only allowed
destination. `OrderRuntime.V2TrialGuestSpec` applies that policy with no
environment variables when no trial allowlist is supplied. The transport
refuses a non-loopback plaintext relay because the guest channel ticket is a
bearer credential; the relay service requires TLS for every non-loopback
listener and the gateway uses the configured relay CA bundle when dialing it.

## Guest-class egress allowlists

The V2 profile keeps `trial.allow_out` as the trial guest allowlist and adds
four additive fields for the indOS lane:

- `trial.allow_out` — trial guests: the candidate, Keycloak and slice database
  endpoints plus the relay. The configured `v2_trial_relay` must appear in it.
- `trial.allow_out_qualification` — qualification guests. It must include every
  `trial.allow_out` destination and every `fixture_allow_out` destination;
  extra operator-approved endpoints (for example the lab proxy) are allowed.
  Builder and target guests receive this list with the fixture destinations
  removed, while verifier and capture guests receive the full list.
- `trial.allow_out_planning` — planning guests: exactly one validated
  single-host model gateway destination. Extra entries, CIDR ranges and
  overlap with the trial or fixture hosts are refused.
- `trial.allow_out_execution` — execution-attempt guests: the model gateway and
  the database endpoint hosts derived from the pinned slice manifests. At
  attempt-open time ESF rejects any overlap with the trial allowlist that is
  not a derived database host (including candidate, Keycloak and relay hosts),
  requires every derived database endpoint host to be present, and fails
  closed for a split profile with no database endpoint. It must not overlap
  the fixture hosts.
- `trial.fixture_allow_out` — the fixture service destinations. Cube normalizes
  `host:port` entries to host granularity, so no fixture host may overlap a
  trial, planning or execution-attempt destination; a shared-host topology
  fails profile validation instead of silently exposing the fixture service.

An old profile with none of the split fields keeps the legacy shared behavior:
trial guests remain relay-only (even when `trial.allow_out` carries broader
hosts), `trial.allow_out` is copied to qualification and planning guests, and
execution attempts keep the policy `runtime.allow_out`. A partial split (any
split field without all four) fails validation. `cube.GuestNetwork` and
`OrderRuntime.V2TrialGuestSpec` explicitly deny public internet, reject
wildcard, URL, path, scoped-protocol or malformed entries, and never add
inbound access. `trial.origin` remains the viewer origin; the candidate app
origin and redirect URL come from the slice environment manifest.

The verification worker role config's `allow_out` mirrors
`trial.allow_out_qualification` when the split is configured (and
`trial.allow_out` for a legacy profile); `LoadV2VerificationRole` refuses a
role config that still carries only the trial list once the split exists.

## Guest-local contract files

The coordinator and verification worker deliver three digest-bound files into
disposable guests; each program reads only the fixed path pinned for its
guest class:

- **Slice environment manifest.** The profile pins one owner-only manifest in
  `environment.manifest` (guest path `/workspace/environment.json`) or one per
  slice in `environment.manifests` (guest paths
  `/workspace/environments/<slice>.json`). Target, verifier and capture guests
  receive the exact bytes before their pinned program runs; trial guests
  receive the same bytes before the browser harness runs and the launch
  manifest records `environment_path`, `environment_digest` and
  `environment_files`. A missing, tampered, non-object or wrong-digest manifest
  fails before guest creation or before the program runs. Multi-slice
  manifests may declare `"schema": "esf/order/environment/v2"`.
- **Attempt environment view.** Execution-attempt guests receive a derived
  view at `/run/esf/attempt/environment.json` (owner-only) with the per-attempt
  database/schema/username identifiers, the attempt-scoped database credential
  and the lab CA (plus a per-slice `databases` map when several manifests are
  pinned). It carries no verbatim source manifest and no unrelated manifest
  fields or secrets such as Keycloak, fixture or other-service tokens. The view
  is written after guest creation and before the harness runs; it never enters
  the model worker packet or coordinator logs.
  Attempt identifiers are strictly validated; explicit names/templates must be
  lowercase PostgreSQL identifiers bound to the attempt, and the complete
  attempt-unique suffix is preserved within the 63-character limit. Database
  credentials must be bound to the attempt through `{{attempt}}` (or the full
  attempt slug); a non-empty static password fails closed, generic top-level
  `credentials` objects are ignored, and two attempts derive different
  passwords. ESF derives the identifier and password template only; database
  role provisioning and actual credential lifetime enforcement remain
  lab-side, and `credential_expires_at` is metadata until the role is
  provisioned.
- **Trial identity.** When `trial.identity` is pinned, the trial job carries
  only its digest and expiry, the verification input mount carries the
  canonical identity bytes as a content-addressed blob, and the worker writes
  them owner-only to `/run/esf/trial/identity.json` before the browser harness
  runs. The launch manifest carries only `identity_path`, `identity_digest` and
  `identity_expires_at`; it never contains the test password or any reviewer,
  coordinator or gateway secret.
- **Planning grant.** Planning guests receive the coordinator-signed grant at
  `/run/esf/planning/grant.json` (schema `esf/order/planning/grant/v2`) before
  the planning program runs. The grant binds the project, order, stage
  (`discover`, `draft` or `propose`), active request digest, model, issue time
  and a lifetime of at most 15 minutes, signed with the coordinator journal
  key (Ed25519 domain `esf.order.planning.grant.v2`). The program presents the
  grant to the host model gateway, which verifies it with the coordinator
  public key and issues the short-lived planning capability bound to that
  order, stage and request digest. A missing, tampered, expired or cross-stage
  grant is refused. The request digest is the active request's sealed digest:
  the discovery input digest for `discover`, the sealed discovery digest for
  `draft`, and the planner-context digest for `propose`. The program request
  JSON names the grant at `grant_path` and `grant_digest`. The `feedback`
  stage value remains reserved in the grant schema, but no feedback grant
  producer exists yet; feedback issuance runs only once a feedback guest/path
  is added.

  ```json
  {
    "schema": "esf/order/planning/grant/v2",
    "version": 1,
    "project": "indos",
    "order": "order-example",
    "stage": "propose",
    "request_digest": "sha256:<64 hex>",
    "model": "approved-model",
    "issued_at": "2026-12-17T10:00:00Z",
    "expires_at": "2026-12-17T10:01:00Z",
    "signature": "<base64 Ed25519 signature>"
  }
  ```

  The signature covers the compact JSON of every field above except
  `signature`, prefixed with the UTF-8 domain `esf.order.planning.grant.v2\x00`,
  and verifies with the coordinator journal public key pinned by the gateway.
  The canonical identity file at `/run/esf/trial/identity.json` uses
  `username`, `password`, optional `realm` and `client_id`, `role`, and
  `ttl_seconds`; its SHA-256 is the `identity_digest` carried by the trial job
  and launch manifest.

Production reviewer trials are asynchronous. `factory order gateway trial
begin ORDER --socket ... --assignment ...` authenticates the local reviewer
through the gateway, signs a gateway action with the decision key and asks the
coordinator's private trial socket for one bounded session. The coordinator
validates the current signed scope, candidate, assignment, reviewer role,
`trial.md` digest and profile pins, reserves the ceiling from budget, records
an `artifact_ready` lease and returns a coordinator-signed grant and
viewer-bound assertion. The gateway prints a one-time viewer URL. The
workflow dispatches only the opaque digest-bound job to the verification
queue; `V2VerificationTrial` creates the disposable guest through the admitted
provider, verifies the profile-pinned guest-side `trial_client`/`trial_browser`
and template contract, installs the exact candidate and trial instructions,
writes an owner-only bounded launch manifest and runs the pinned guest
client/browser. The manifest carries the session/guest IDs, one-time relay
ticket, fixture, origin, relay address/TLS expectation, package/instruction/
evidence digests, allowed inputs and limits. It carries no gateway credential,
reviewer grant, journal key, model secret or private prompt, and the guest has
no inbound ingress.

The gateway hosts the reviewer viewer at `/gateway/trial/viewer?ticket=...`
with embedded `/gateway/trial/viewer.js` and `/gateway/trial/viewer.css`
assets, a self-only Content-Security-Policy and no CDN or external resource.
Every page, session, stream, input and end request requires the authenticated
gateway session bound to the exact reviewer, project, role class, session,
assignment and candidate; forged identity headers, other reviewers, expired
grants and cross-session input are refused. The browser never receives the
grant, assertion, relay address or signing material: the gateway bridges its
same-origin SSE display/export stream and key/pointer input POSTs to the
viewer channel of the relay.

`factory order gateway trial relay CONFIG` runs the lab relay from an
owner-only JSON configuration (`project`, `listen_address`, optional owner-only
`tls_cert_file`/`tls_key_file`, bounded `allowed_relays` and `allowed_origins`,
`coordinator_trial_socket`, owner-only `coordinator_public_key_file`, optional
`limits` and `check_timeout_seconds`). The config rejects unknown fields,
plaintext non-loopback listeners, invalid allowlists, loose key/certificate
files and public socket directories before any listener opens. The relay holds
no journal key, gateway key or console bearer; it verifies every forwarded
grant/assertion and signed control frame with the pinned coordinator public
key.

The relay enforces the rest of the boundary:

- Viewer origin, session, reviewer/assignment, package, instructions,
  evidence and permitted fixture are checked at authorization, attachment,
  reconnect and on every forwarded frame through the coordinator's private
  `Check` RPC. On guest attachment the relay records the ticket-authenticated
  disposable guest's actual identity on the lease through the coordinator's
  `Attach` RPC, then `Check` revalidates the live grant, role, assignment,
  candidate, sealed scope and lease; a coordinator outage or timeout refuses
  frames.
- Signed coordinator control frames open, close or revoke sessions. The trial
  service signs open on first begin and close on reviewer end, and exposes
  signed revoke broadcasts for revocation/reconciliation (`BroadcastRevoke`,
  `RevokeTrial`); forge, wrong-key or unsigned controls are refused, and the
  relay also closes a session when its `Check` no longer authorizes it.
  Revocation, candidate replacement, reviewer loss, idle deadline, grant
  expiry, loss of the relay channel and loss of the coordinator connection
  close affected streams, and a stale reconnect for a closed session is
  refused.
- Only bounded display, export, keyboard and pointer frames cross the display
  path. Clipboard, local-file, host-download, control and decision frames are
  refused there; session controls stay on the private coordinator connection.
- Frame size, export size, input size, display bounds and per-session frame and
  byte rates are bounded. Keyboard input is never copied into the access
  receipt.
- A CSV export is validated and rendered inside the guest as bounded plain
  text. Quotes, field order and line endings are preserved and formula-like
  cells stay text; no spreadsheet engine reads the export.
- Renewal extends an existing session only after fresh permission and lease
  checks and a new signed grant for the same binding. The relay's per-channel
  read deadline enforces the idle timer and grant expiry; the verification
  worker bounds the guest client by the grant expiry and absolute deadline and
  records heartbeat while the session is active.

The visitor access record and the Cube teardown record remain separate trial
receipts, not candidate evidence. The coordinator seals a trial receipt only
after the worker returns the digest-bound output with confirmed teardown and
verified signed usage, while the lease still binds the current candidate,
scope and reviewer role. Teardown requires a successful destroy and an empty
inventory lookup for the owned guests. A timeout, ambiguous reply or missing/
tampered/stale signed measurement keeps the reservation held, records a
launch failure and blocks acceptance; the ceiling is settled only from a
verified signed final measurement. `ReconcileOrderV2Trial` recovers owned trial
guests by their V2 ownership marker. Drain mode refuses new trial guest
creation and session launch but still permits retirement, reconciliation,
cleanup and signed-usage settlement of in-flight sessions.

`OrderIsolation.MeasureTrial` measures this boundary on a clean Cube by using
the relay as the single allowed destination and requiring signed denials for
the public canary and metadata endpoint. Use it in place of `Measure` for the
trial guest; the ordinary V1 measurement is unchanged.

The isolation probes, guest template contract, observer meter and trial relay
behavior described here are mandatory real-path lab gates when claimed for a
deployment; synthetic fixture tests do not qualify the lab. Record the retained
dedicated-host evidence with [v2-lab-qualification.md](v2-lab-qualification.md)
and evaluate it with `scripts/esf-v2-lab-qualification.sh --record`; any
missing, failed or unproven mandatory gate is **not passed** and keeps
protected admission closed.
