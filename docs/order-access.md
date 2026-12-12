# Work order console access

The console serves three read-only endpoints. Each requires the console bearer
credential. Local `--no-auth` evaluation leaves work orders inaccessible.

| GET path | Access | Response |
| --- | --- | --- |
| `/api/v1/console/orders` | Console bearer | Array of `id`, `stage`, `revision`, `generation`, `updated` and `subject`. Disabled orders return `[]`. |
| `/api/v1/console/orders/{id}` | Bearer and gateway assertion | Current reviewer view. An eligible reader may see a link to the separate decision channel. |
| `/api/v1/console/orders/{id}/artifacts/{name}` | Bearer and separate gateway assertion | Download as `application/octet-stream`. Encode each identifier as one path segment. Use the base filename from the authorized view. |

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

## Sign the request

Read the current `subject` digest for the order from the index. Use that exact
digest for the detail view. For an attachment, bind the assertion to the
subject being reviewed and the specific download path. If the order has
advanced, reload the detail before downloading the new proof.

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

Private grants record the verified user, role, project, order, subject, route
template and the hexadecimal SHA-256 of the assertion header value. Match
this hash with a gateway record to identify the exact request. Index requests
and denials log the route template and status. Protect these logs as identity
records. The console uses its configured logger or the process default.
