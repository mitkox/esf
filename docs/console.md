# Factory admin console

The factory console is the operator-facing administrative surface for ESF. It
serves a single-page React application from the `factory` binary and exposes a
read-only JSON API over the durable artifact store.

It is deliberately **not** a second control plane:

- No endpoint mutates a run, change, sandbox, review decision or configuration.
- Review and cancellation actions remain in the authenticated `factory` CLI.
  The console shows the exact command to copy for each action.
- Lifecycle actions — merge, deploy, retry, roll back, reconcile, reopen,
  supersede, abandon and cancel — are CLI-only (`factory lifecycle ...`). The
  console never creates an approval, never approves or rejects a change, and
  never dispatches an external operation.
- It never opens a sandbox and never talks to the Cube data plane except for a
  bounded, read-only sandbox inventory (which can be disabled with `--live=false`).

## Start the console

Generate a read token and keep it in a private file:

```sh
mkdir -p ~/.config/esf
openssl rand -hex 32 > ~/.config/esf/console.token
chmod 600 ~/.config/esf/console.token
```

Serve the console (defaults: loopback `127.0.0.1:7331`, 15 second evidence
refresh, live Temporal/Cube queries enabled):

```sh
./bin/factory console \
  --read-token-file ~/.config/esf/console.token \
  --environment production
```

Open `http://127.0.0.1:7331` and enter the token. The token stays in the browser
tab's `sessionStorage` and is sent as an `Authorization: Bearer` header.

Flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--listen` | `127.0.0.1:7331` | Listen address. A non-loopback address requires a read token and native TLS. |
| `--read-token-file` | empty | Private, 0600 regular file containing a 32+ character token. |
| `--tls-cert-file` | empty | PEM certificate that enables native HTTPS (requires `--tls-key-file`). |
| `--tls-key-file` | empty | PEM private key, mode 0600 (no group/other access), paired with the certificate. |
| `--no-auth` | false | Disable auth. Only allowed on a loopback address; local evaluation only. |
| `--live` | true | Enable bounded Temporal workflow queries and Cube sandbox inventory. |
| `--environment` | `$FACTORY_ENVIRONMENT` or `self-hosted` | Badge shown in the UI. |
| `--data-dir` | `storage.data_dir` from config | Artifact store root to read. |
| `--refresh` | `15s` | Maximum age of the in-memory evidence index. |
| `--config` | `./factory.toml` | Factory configuration (global flag). |

Native HTTPS (the production single-host shape):

```sh
./bin/factory console \
  --listen 127.0.0.1:8443 \
  --read-token-file ~/.config/esf/console.token \
  --tls-cert-file ~/.config/esf/tls/console.crt \
  --tls-key-file ~/.config/esf/tls/console.key \
  --environment production
```

The certificate must be valid for the hostname clients use. The private key is
refused if it is world-readable. TLS 1.2 is the floor, HTTP/2 is negotiated, and
every response carries `Strict-Transport-Security: max-age=31536000` when the
console terminates TLS itself. Certificate and key can also be supplied through
`FACTORY_CONSOLE_TLS_CERT_FILE` and `FACTORY_CONSOLE_TLS_KEY_FILE` so a service
manager does not have to put paths in the process argument list.

Local evaluation without a token (loopback only, never for a shared host):

```sh
./bin/factory console --no-auth --environment development
```

## Build

The SPA is embedded in the binary. A release build is:

```sh
make console-build   # npm ci + vite build + go build
```

On a machine without Node.js, `make build` works when
`internal/console/web/dist` is checked in with the source (as the inherited
console assets were), so the Go binary builds on a machine without Node.js. CI
rebuilds the SPA from source and verifies the checked-in output is current.

## Screens and evidence sources

| Screen | Question it answers | Evidence |
| --- | --- | --- |
| Overview | Is the factory healthy, fast and safe right now? | All manifests in the window, `changes/`, live Temporal/Cube status, configuration posture |
| Dispatch | What exact run request would I submit, and what happens next? | Loaded operator catalog and recent run evidence; generates a CLI command, never submits |
| Runs | What happened, and why? | `runs/<id>/run.json`, conditions, verification result, patch, hardening, audit |
| Changes | What work is in flight across attempts? | `changes/<id>.json` (legacy status plus the authoritative lifecycle record when present) plus each activation's manifest |
| Reviews | What needs a human decision? | Legacy changes in `IN_REVIEW`, paused live workflows, per-run preview links. Lifecycle changes report their own state and are not counted as legacy reviews. |
| Lifecycle | What is the lifecycle, deploy and evidence state of every change? | `changes/<id>.json` lifecycle records, the triage and approval stores, merge operation receipts, deploy and rollback receipts, the signed bundle and the change audit trail. |
| Security | Did any run step outside its boundary? | Per-run hardening evidence aggregated across the window |
| Operations | Are sandboxes, budgets, harnesses and infrastructure in order? | Cleanup evidence, live Cube inventory, configuration, TCP probes |
| Settings | What policy is this factory running? | Redacted `factory.toml` catalog |

Missing evidence is always shown as **not measured / not reported**, never as a
zero or a pass. For example, a harness that reports no token usage contributes
nothing to the token KPI, and the card says so.

## Change lifecycle states

A change that carries a lifecycle record is shown with its lifecycle state, not
its run-derived legacy status. The API keeps both: `status` is the state to
display (the lifecycle state when present), and `legacy_status` carries the
run-derived value so an auditor can tell the two records apart. A legacy-only
change has no lifecycle block and its `status` is unchanged.

The console label map covers the pre-activation states (`INTAKE`, `TRIAGED`,
`SPEC_REVIEW`, `READY`), the active states (`IMPLEMENTING`, `VERIFYING`,
`REVIEW`, `MERGE_READY`, `MERGING`, `MERGED`, `DEPLOYING`,
`POST_DEPLOY_VERIFY`), `RECONCILING`, the successful terminals (`DEPLOYED`,
`MERGED_NO_DEPLOY`, `ROLLED_BACK`) and every recovery terminal
(`ROLLBACK_FAILED`, `VERIFICATION_FAILED`, `NEEDS_HUMAN`, `BLOCKED`,
`REJECTED`, `APPROVAL_EXPIRED`, `SUPERSEDED`, `ABANDONED`, `CANCELLED`,
`FAILED`). A lifecycle state written by a newer binary is displayed by name and
marked unknown; it is never hidden behind `IN_REVIEW` or `DONE`.

The change portfolio offers a filter for every status value the API reports, so
a new lifecycle state does not require a console change. The stat strip groups
the values as awaiting decision, in progress, completed and stopped.

The review queue remains the legacy durable-review view. A lifecycle change may
still have a run-derived `IN_REVIEW` status from its activation, but the
overview review count and attention panel exclude it: its lifecycle state is the
authority, and it appears on the change pages.

## Lifecycle, deploy and evidence views

The lifecycle screens read the same durable store as the rest of the console and
are strictly GET-only. `POST`, `PUT`, `PATCH` and `DELETE` on a lifecycle route
return `405 Method Not Allowed` with `Allow: GET, HEAD`; the console holds no
write credential and has no action endpoint. A read-only console reader can
therefore see lifecycle state but cannot perform a lifecycle action: every
action is a copyable command for the authenticated CLI.

Routes:

| Route | Returns |
| --- | --- |
| `GET /api/v1/console/lifecycle` | Paginated lifecycle ledger: state, stage, final risk tier and its source, approval authority, merge receipt, deployment receipt, rollback state, reconciliation, dead-man signal, bundle digest and the SPA's actions. Supports `window`, `query`, `state`, `stage`, `repository`, `scope`, `stuck=true`, `sort`, `limit` and `cursor`. |
| `GET /api/v1/console/lifecycle/{id}` | One change with the full projection plus its durable change audit trail (who acted, from which channel, with what outcome). |
| `GET /api/v1/console/lifecycle/{id}/evidence` | The read-only signed-bundle verification view: verdict, bundle digest, signing key id/ref, non-claims and the copyable offline verification command. Bundle content is never returned. |

What the views show, and what they refuse to claim:

- **Stage and final risk tier.** The stage is derived from the lifecycle state.
  The final tier is the enforced triage tier when one is recorded, the
  provisional tier when only that exists (labelled provisional), and
  **not measured** when neither exists. The console never guesses a tier from
  the work type.
- **Approvals.** Every recorded approval is shown with the authority the
  approval store derives: `current`, `stale`, `expired`, `consumed`, `refused`,
  `withdrawn`, `superseded` or `permission-lost`. Only `current` is rendered as
  current. Approvals are provider-verified forge or Teams decisions; the
  console cannot create one and there is no approve or reject route.
- **Merge receipt.** The durable merge operation receipt, its commit and
  revision, whether the gate was satisfied, and the provider verification. A
  change with no merge operation shows "no receipt"; state alone is not
  evidence of a merge.
- **Deployment receipt.** The durable deploy operation, target, environment,
  revision, observed revision/generation and prior revision (the rollback
  target). A merged or deployed change with no deploy receipt is shown as
  **not measured**, never as a successful deployment.
- **Rollback state.** The durable rollback operation, its class, restored
  revision, migration outcome and the linked revert or deploy block that
  completion requires. The restored revision is a factory observation; the
  linked revert/block is the operator's attested declaration (the record is
  labelled `operator-attested`, not verified).
- **Reconciliation.** When the change is `RECONCILING`, the view names the
  operation kind and id that must be resolved before any retry. An ambiguous
  rollback is reconciled by its rollback operation id, not by the failed
  deploy id; the rendered `--kind rollback` command accepts that id.
- **Bundle digest and key id.** The recorded digest is shown even when the
  bundle file or verification key is unavailable; verification state is
  separate and explicit.
- **Dead-man signal.** Derived from durable timestamps and the configured
  bounds: the approval timeout for a `REVIEW`/`MERGE_READY` wait, 15 minutes for
  an in-flight `MERGING`, and the configured deploy timeout for
  `DEPLOYING`, `POST_DEPLOY_VERIFY` and `RECONCILING`. An expired or stale
  approval at `REVIEW` raises the signal immediately, because no decision can
  complete the wait. The signal is a console finding, not a paging delivery;
  the CLI's `factory describe changes <id>` prints the same derivation.

The change detail page (`/changes/{id}`) carries the same projection in
`lifecycle_detail`, so the SPA can show approvals, receipts and the copyable
commands without a second request. Every command is shell-quoted with a single
argument quoter; the rendered command is exactly what the CLI accepts.

### What the console leaves to the CLI

The console is a reader. Its lifecycle surface lists the operator actions valid
for the current state, but the routes are GET-only and the binary holds no merge
or deploy credential. The actions themselves live in the authenticated CLI:

```bash
factory lifecycle reopen|supersede|abandon|cancel <change-id> --confirm ...
factory lifecycle merge|deploy|retry-deploy <change-id> --confirm
factory lifecycle rollback|force-rollback <change-id> --confirm ...
factory lifecycle reconcile <change-id> --kind <merge|deploy|rollback> --operation <id> --confirm
factory lifecycle verify-evidence <change-id>       # uses the configured key ring
factory evidence verify <bundle> --public-key <path|->  # offline, no config
```

Approvals are different: there is no lifecycle approve/reject command at all.
A human decision comes from the provider-verified forge review or Microsoft
Teams card, and the console only displays the durable approval records.
The lifecycle CLI actor shown in the change audit trail is local
operating-system attribution (`verified: false`); it is not a provider-verified
identity, and the console never renders it as one. `force-rollback` is shown
only for an active deploy state (`DEPLOYING`, `POST_DEPLOY_VERIFY`,
`RECONCILING`); a `DEPLOYED` or `ROLLBACK_FAILED` change is terminal for that
action.

Evidence retention and export are also operator CLI actions, not console
routes: `factory retention preview --kind change-evidence` lists bundles past
the configured age, `factory retention apply --kind change-evidence
--plan-digest <digest>` deletes exactly the previewed files, and export is a
manual copy of the signed bundle and the files in its `attachments` list. An
unverified bundle is shown as unverified with its error; the console never
reports it as valid.

The lifecycle is disabled by default. While `[lifecycle] enabled = false` the
console still shows durable records (it must be able to explain what happened),
but it states in the response and on the page that the lifecycle admits no new
work.

## Data refresh and scale

The console builds an in-memory index of run manifests and change records at
startup, then refreshes incrementally: each request triggers at most one refresh
when the index is older than `--refresh`, and unchanged files are reused by
mtime and size. List, overview and security queries read only the index.

Practical bounds:

- Run and change lists are paginated (25 by default, 100 maximum).
- Reviews are paginated the same way.
- Patch download is capped at 2 MiB; artifact previews are capped at 512 KiB
  (long logs return their tail).
- The security view returns at most 100 entries, observations and stops; the
  aggregate counts always cover every inspected manifest.
- The index is proportional to the number of evidence records (a few kilobytes
  per run). 10k runs fit comfortably in process memory; the design cost is the
  refresh scan, not request handling.

## Live integrations

When `--live=true`:

- Temporal is queried for running workflows. A workflow that has no durable
  manifest yet can still be opened from the run URL; its detail page labels the
  state as live and shows the workflow's own conditions query. A run paused at
  the human-review gate has already written its task, verification, patch and
  artifacts, so those are served before the final manifest appears.
- CubeSandbox is queried for the live sandbox inventory. A factory-owned sandbox
  is flagged as a **leak** only when its run has a durable manifest with a
  verified cleanup but no open workflow. Factory-owned sandboxes without a
  durable manifest are left unclassified instead of being called leaks, because
  the console cannot prove that such a sandbox is orphaned.

Both calls are bounded (6 second ceiling), cached (5–20 seconds) and fail
independently. An unreachable backend degrades the relevant card to
"unavailable" with the reason; it never blocks the rest of the console. Set
`--live=false` for a strictly offline console.

The overview also runs bounded TCP reachability probes against Temporal, the
Cube API and an OTLP endpoint if configured. They are labelled **probes**, not
health claims: a reachable port is not the same as a healthy service.

## Security posture

- Loopback by default. A read token and native TLS are mandatory for any other listener; the
  server refuses to start without one.
- Constant-time token comparison; the token is never logged or placed in a URL.
- Failed bearer attempts are throttled per client: 10 failures in 5 minutes
  block the client for one minute (`429` with `Retry-After`). The first
  `X-Forwarded-For` address is used only when the TCP peer is loopback (a local
  nginx/Tailscale proxy); direct and non-loopback clients are keyed by their
  peer address, so forging the header cannot reset the counter. Throttle state
  is bounded (4096 tracked clients plus a shared overflow bucket), so
  unauthenticated traffic cannot grow it without limit.
- Native TLS requires a certificate/key pair, refuses private keys readable by
  group or other (mode 0600), enforces a TLS 1.2 floor, and adds HSTS when it
  terminates TLS.
- Strict Content Security Policy, `X-Frame-Options: DENY`, `no-referrer`,
  denied browser permissions, no CORS.
- API responses are `Cache-Control: no-store`; hashed static assets are
  immutable.
- Artifact reads are allowlisted to known evidence paths, confined with
  `os.OpenRoot`, size-capped and text-only.
- Catalog responses are explicit DTOs, so `cube.api_key`, model credentials and
  harness environment **values** cannot be serialised even if the underlying
  config gains new secret fields. Only credential names and presence booleans
  are exposed.
- Request bodies are ignored; every endpoint is a GET.

### Behind a reverse proxy

Terminate TLS in front of the console and keep the console itself on loopback.
This is the preferred shape when an ingress/load balancer already owns
certificates and access control:

```nginx
server {
  listen 443 ssl;
  server_name factory.example.com;

  location / {
    proxy_pass http://127.0.0.1:7331;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    # Overwrite, do not append: the console trusts X-Forwarded-For from its
    # loopback proxy, so a client-supplied value must never survive.
    proxy_set_header X-Forwarded-For $remote_addr;
  }
}
```

A shared deployment should additionally put SSO in front of the proxy and keep
the bearer token as a second factor until role-aware authentication lands (see
the roadmap in `docs/plans/2026-10-27-enterprise-factory-console.md`).

### Tailscale HTTPS / funnel

A tailnet serves the console over HTTPS without another certificate manager.
Point Tailscale at the console port (plain loopback is fine because the link is
local, and Tailscale terminates the publicly trusted certificate):

```sh
# Tailnet-only (recommended): https://<host>.<tailnet>.ts.net/
tailscale serve --bg --https=443 http://127.0.0.1:7331

# Public funnel, if the operator explicitly wants internet reachability.
# Keep the bearer token and the auth throttle; Tailscale supplies
# X-Forwarded-For and the console trusts it because the peer is loopback.
tailscale funnel --bg --https=8443 http://127.0.0.1:7331
```

If the console terminates TLS itself and Tailscale should proxy to it, use the
`https+insecure` target form because the Tailscale edge validates its own
certificate, not the loopback one:

```sh
tailscale funnel --bg --https=8443 https+insecure://127.0.0.1:8443
```

### systemd

Run the console as its own service so it restarts with the host and keeps the
token out of the unit file:

```ini
# ~/.config/systemd/user/esf-console.service
[Unit]
Description=ESF factory console
After=network-online.target

[Service]
Type=simple
WorkingDirectory=%h/dev/esf
ExecStart=%h/dev/esf/bin/factory console \
  --config %h/dev/esf/factory.toml \
  --listen 127.0.0.1:8443 \
  --read-token-file %h/.config/esf/console.token \
  --tls-cert-file %h/.config/esf/tls/console.crt \
  --tls-key-file %h/.config/esf/tls/console.key \
  --environment production
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/dev/esf/.factory

[Install]
WantedBy=default.target
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `401` after login | Token changed on the server | Re-enter the token; it is not cached across restarts |
| Empty overview with a health warning | Wrong `--data-dir`, or no evidence on this host | Check the "Evidence store" health card and the path printed at startup |
| "Live orchestration unavailable" | Temporal unreachable or TLS/mTLS misconfigured | Fix Temporal connectivity, or run with `--live=false` |
| "Not reported" cost/tokens | The harness did not report usage | Expected for conformance and some harnesses; never estimated |
| Run opens with a "live orchestration state" banner | The workflow is still executing | The durable manifest appears when the run finishes |
| Review list is very large | The deployment accumulated legacy `IN_REVIEW` changes; the queue is intentionally not windowed | Page through the queue and clear decisions in the CLI. Lifecycle approvals are not in this queue. |
| Console refuses to start with a TLS error | Certificate expired/not-yet-valid, mismatched key, or world-readable key | Check `openssl x509 -enddate`, key permissions (`chmod 600`), and that both flags are supplied |
| `429 Too Many Requests` | More than 10 failed bearer attempts from one client in 5 minutes | Wait one minute, or fix the token; the block is per client and temporary |

## Validation limits

The console is host-side operator tooling. Its Go package builds and is vetted
on the host; the SPA is built with Vite. API behaviour is exercised against the
local artifact store and browser-checked with Playwright. Running the console is
not a factory execution: it creates no sandbox and changes no run evidence. The
lifecycle, deploy and evidence views are exercised against local durable
records; that is not live forge, CI, Teams or deploy acceptance, and the
branch's live staging acceptance remains outstanding.

## Production checklist

1. Generate a 32+ character token in a 0600 file; never reuse a password.
2. Provision a certificate for the exact hostname (or terminate TLS in a
   reverse proxy); keep the key 0600 (no group/other access).
3. Bind the console to loopback. If a reverse proxy runs on another host, use
   Tailscale/WireGuard or a TLS tunnel rather than exposing the port directly.
4. Restrict egress/ingress to the console port to operators; keep SSO at the
   proxy when one exists.
5. Verify `GET /api/v1/console/healthz` over the final URL before handing out
   the link, and confirm an unauthenticated API request returns `401`.
6. Restart the console after replacing the binary; it keeps no durable state.

Non-loopback plaintext listeners are rejected at startup, even with a token.
For TLS termination at a reverse proxy, keep the console backend on loopback.
Secret files (read tokens and TLS keys) must be private regular files; symlinks,
group/other permissions, and oversized files are refused.

Bearer tokens use ASCII letters/digits and `-._~+/`, optionally followed by `=`
padding. Generate a 32-byte random hex token (`openssl rand -hex 32`). Startup
rejects commas, whitespace and other characters that cannot be used as a bearer
credential; replace such legacy credentials before restarting.
