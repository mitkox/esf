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
