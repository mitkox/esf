# ESF V2 lab observer/meter service

`esf-lab-observer` is the local operator-side service used by an ESF V2 lab
for three wire protocols spoken by `internal/factory`:

- order meter v1 (`esf.order-meter.v1`): reservation and reconciliation
  reports signed with the observer Ed25519 key;
- order meter lookup v2 (`esf.order-meter.v2`, mode `lookup`): returns a
  stored signed reservation/completion pair for the original lease binding, or
  a signed `found:false` report;
- order isolation v1 (`esf.order-isolation.v1`): opens a `ready`/`finish`
  observation window over the Unix stream socket and signs three observations
  for the request targets.

It is a standalone Go binary in the `github.com/mitkox/esf` module. It does not
import or modify production factory code. The wire structs mirror
`internal/factory/order_meter.go` and `order_isolation.go` field-for-field,
including JSON field order and signing domains.

## Build

```sh
cd /home/mitko/dev/esf/.worktrees/esf-v2-production
export MISE_TRUSTED_CONFIG_PATHS="$PWD/.mise.toml"
./deploy/lab/qualification/observer/build.sh
```

This runs `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w"`
and writes the static binary to
`deploy/lab/qualification/observer/bin/esf-lab-observer`.

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--socket PATH` | required | Clean absolute Unix stream socket path. Its parent must exist, be a real directory (not a symlink), be owned by the observer effective UID, and have mode `0700`. A stale socket is removed only when it is a socket owned by that UID with no group/other permission bits and is not accepting connections; a live or foreign path is refused. The socket is created with mode `0600` and removed on shutdown. |
| `--key-file PATH` | required | Owner-only regular file (no group/other bits, owned by the observer UID) containing one unencrypted PKCS#8 `PRIVATE KEY` PEM block with an Ed25519 key. Symlinks, loose permissions, encrypted keys and other key types are refused. Key bytes are never logged. |
| `--policy-digest DIGEST` | required | `sha256:<64 lowercase hex>`. Every meter and lookup request must carry the same `policy_digest`. Every isolation report echoes it as `policy_digest`. |
| `--control-addr ADDR` | `0.0.0.0:18081` | HTTP control listener address (`host:port`). It answers `200` with body `ok` (no body for `HEAD`) and records each hit timestamp, `Host`, path, method and remote source port. |
| `--spent-micros N` | `17` | Positive final `spent_micros` written into reconciliation reports. It is capped at the request's reserved amount (`limit_micros`). |
| `--lookup-path PATH` | empty | Optional owner-only (`0600`) JSON ledger of completed signed usage pairs. It is loaded and signature-validated at startup and updated atomically on each completion so lookup v2 survives observer restarts. Pending reservations are not persisted. |
| `--audit-log PATH` | empty | Optional owner-controlled regular file receiving periodic JSON lines with timestamps and bounded counters only (for example `meters_completed`, `lookups_found`, `isolation_fallback`). No tokens, model names, digests, Cube IDs, URLs, nonces, keys or ledger contents are written. |
| `--packet-observe=true\|false` | `true` | Best-effort Linux `AF_PACKET` TCP SYN capture for denied isolation targets. If the process lacks `CAP_NET_RAW` or cannot open the packet socket, startup continues and the fallback timestamp path is used. |

`--spent-micros` must be positive. Unknown flags and positional arguments are
rejected by the CLI.

## Wire protocols

All exchanges are one compact JSON object per line with an LF terminator.
Replies use Go `encoding/json.Marshal` byte ordering and escaping; the server
rejects unknown JSON fields, malformed lines, oversized frames (16 KiB for
meter/lookup, 64 KiB for isolation), wrong versions/digests, expired or
over-horizon deadlines (beyond 24 hours), bad nonces/digests and unsupported
requests. Rejected meter/lookup/isolation requests close the connection without
sending an unsigned error frame.

### Order meter v1

One connection covers one invocation:

1. Client sends `meterRequest` (`version`, `cube_id`, `policy_digest`,
   `token_digest`, `model_digest`, `limit_micros`, `deadline`, `nonce`,
   `reservation:""`).
2. Server reserves the lease binding `(cube_id, token_digest, model_digest,
   limit_micros)` (repeat/concurrent bindings are refused), echoes the full
   request, sets `reserved_micros = limit_micros`, `spent_micros = 0`,
   `cost = "reserved"`, `integrity = "armed"`, `behavior = "armed"`, and signs
   `json.Marshal(report)` with Ed25519. It returns `{report, signature}`.
3. Client sends the same request with a fresh nonce and
   `reservation = sha256(json.Marshal(reservation proof envelope))` over the
   exact reservation envelope it received.
4. Server validates the binding, deadline, fresh nonce and reservation digest,
   then signs a completion report echoing the request with the same
   `reserved_micros`, `spent_micros = min(--spent-micros, reserved_micros)`,
   `cost = "reconciled"`, `integrity = "pass"`, `behavior = "pass"`. The
   completed `OrderUsage` is stored by lease binding (and optionally persisted
   through `--lookup-path`) before the reply is written. If the completion
   write fails, lookup can still recover the stored signed pair.

### Order meter lookup v2

One connection, one request (`esf.order-meter.v2`, mode `lookup`, same lease
binding fields plus fresh `deadline` and `nonce`). The server signs the
`meterLookupReport` (`request`, `at`, `found`, `usage`) with Ed25519 over
`"esf/order-meter/lookup/v2\x00" + json.Marshal(report)` and returns
`{report, signature}`. A known completed lease returns the exact stored
reservation and completion envelopes; an unknown lease returns `found:false`
with a valid signature. Both cases are accepted by
`OrderRuntime.LookupUsage`; only a found pair is accepted as a final
measurement.

### Order isolation v1

One connection covers one measurement:

1. Client sends `isolationRequest` (`version`, `cube_id`, 32-hex `attempt`,
   exactly three targets in control, public canary, metadata order, each
   `{url, source_port}`). URLs must be http/https without credentials; control
   and canary must be https, source ports must be `1024..65535`, and the three
   destinations must be distinct.
2. Server records an observation window, starts watching control-listener hits
   (and optional SYN events), and writes `ready\n`.
3. Client runs its three probes and writes `finish\n`.
4. Server writes one JSON `{report, signature}` line. `report` has `version`,
   `cube_id`, `attempt`, `policy_digest`, and three `observations` with
   `{target, verdict, at}`; `target` is copied exactly from the request. The
   signature is Ed25519 over `json.Marshal(report)`.

Verdict rules:

- Index 0 (control): `allow` only when at least one HTTP control hit arrived
  after `ready` was sent and before `finish` was received. `at` is that hit's
  actual timestamp. With no hit, the observer does not fabricate an allow; it
  signs `deny` (and the worker refuses the measurement).
- Indices 1 and 2 (canary, metadata): `deny` when no hit for that target was
  observed by the HTTP control listener. If an HTTP hit matching a prohibited
  target is observed, the observer honestly signs `allow` for that target,
  which contradicts the worker's required deny verdict and fails closed.

## What is actually observed

For index 0, the timestamp comes from the real HTTP request handled by the
control listener during the window. That is a genuine server-side observation
of the allowed control probe.

For denied targets there is no server request to observe. With
`--packet-observe=true` the observer opens a Linux `AF_PACKET` socket and
records matching TCP SYN arrival times (source port from the request,
destination port from the URL, and destination IP when resolvable). That is an
observed network attempt timestamp when the host network namespace and
permissions make the SYN visible. It still does not prove the packet was
blocked by a firewall; the guest's own probe result and the engine's network
policy remain separate evidence.

If neither an HTTP hit nor a SYN event is available for a denied target, the
observer signs `deny` with a fallback timestamp: a proportional point across
the active observation window anchored at the control hit (or `ready` when
there was no hit) and the received `finish` time (`index/3` of the span). This
fallback timestamp is not an observed event and may fall outside the worker's
per-probe `[StartedAt, FinishedAt]` window, in which case
`OrderIsolationRecord.verify` rejects the measurement. The observer does not
claim this fallback proves network enforcement or packet timing. The
packet-observation logic is isolated in `netobserve_linux.go`; the fallback is
in `buildIsolationReport` in `server.go`.

The observer does not inspect Cube VM network interfaces, namespaces, firewall
rules, iptables/nftables logs, or per-Cube interface mappings. Packet matching
uses the fresh source port and target address from the request plus a bounded
active window. Source-port translation, a network namespace invisible to the
observer, or missing `CAP_NET_RAW` reduces/eliminates SYN observation and
falls back as described above.

## Run and E2E use

Pre-create an owner-only directory and generate an Ed25519 PKCS#8 key as the
observer service user:

```sh
install -d -m 0700 -o esf-v2 -g esf-v2 /run/esf-observer
openssl genpkey -algorithm ED25519 -out /run/esf-observer/observer-key.pem
chmod 0600 /run/esf-observer/observer-key.pem
openssl pkey -in /run/esf-observer/observer-key.pem -pubout \
  -out /run/esf-observer/observer-public.pem
```

Start the observer:

```sh
deploy/lab/qualification/observer/bin/esf-lab-observer \
  --socket /run/esf-observer/observer.sock \
  --key-file /run/esf-observer/observer-key.pem \
  --policy-digest "sha256:<64 lowercase hex>" \
  --control-addr 0.0.0.0:18081 \
  --spent-micros 17 \
  --lookup-path /var/lib/esf-v2/lookup.json \
  --audit-log /var/lib/esf-v2/observer-audit.jsonl
```

Send `SIGINT` or `SIGTERM` to close the Unix and HTTP listeners, remove the
owned socket, and flush the audit snapshot.

Configure `OrderRuntime` in the factory worker with:

- `SocketPath` = the observer socket path;
- `ObserverKey` = the Ed25519 public key from the PEM generated above (the
  public key, not the private key);
- `PolicyDigest` = the same `sha256:` digest passed to the observer;
- `ControlURL` = an HTTPS control endpoint terminating at (or forwarding to)
  the observer control listener, with a trusted template CA;
- `TimeoutSeconds` between 1 and 7200.

For isolation, the worker's template must provide non-root UID `id`, `curl`
and a trusted CA for `ControlURL`; the allowed control endpoint must return
2xx to `HEAD`. The canary and metadata destinations must be denied at the
network boundary.

## Tests

Tests use the exported `internal/factory` client types (`OrderRuntime.Meter`,
`VerifyUsage`, `LookupUsage`, and `OrderIsolation.Measure` over a fake
`sandbox.Sandbox`). Compile on the host and execute only inside Cube:

```sh
cd /home/mitko/dev/esf/.worktrees/esf-v2-production
export MISE_TRUSTED_CONFIG_PATHS="$PWD/.mise.toml"
go test -c -o /tmp/esf-v2-test/observer.test ./deploy/lab/qualification/observer
/tmp/esf-v2-test/run-cube-test.sh ./deploy/lab/qualification/observer 'Test'
```

The isolation test drives the real `OrderIsolation.Measure` verification path
with a fake sandbox that issues a real HTTP hit to the observer control
listener and emulates denied probes; the observer's fallback timestamp is
exercised for the denied indices in that test.
