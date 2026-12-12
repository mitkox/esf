# Work order operator commands

Use `factory --config /etc/esf/factory.toml order …` on a trusted operator
host. Keep the order store, audit volume, policy and command output private.
The [console access protocol](order-access.md) covers reviewer access.

## Prepare and inspect

| Command | Result |
| --- | --- |
| `order import ORDER FILE` | Verify a signed team export and report the current revision, missing inputs and stale inputs. |
| `order plan ORDER` | Compile the current inputs using the configured planner in a protected Cube. |
| `order show ORDER` | Read the current review record as JSON, including outstanding questions, blockers and proof references. |

Use the journal public key for reads. Import, planning and decision recording
also require the private signing key. Keep those permissions separate from
the accounts running read-only commands.

## Record a human decision

Set `orders.permission_token_file` to an absolute, owner-only file holding a
dedicated GitHub token for collaborator permission reads. Configure the
provider endpoint under `[forge.github]`. The order commands never fall back
to the delivery credential. Keep both decision inputs in regular owner-only
files of at most 1 MiB each.

1. Run `order challenge ORDER REVIEWER ROLE CONTENT` for one registered
   person and role. `CONTENT` holds a JSON answer object. Use `{}` for an
   empty answer or supply the applicable `Question`, `Choice`, `Reason`,
   `Answers` and `Feedback` fields. The resulting signed challenge binds the
   reviewer, order, subject and answer.
2. Have the configured Teams gateway present the challenge to the person
   and capture their confirmed action. The gateway supplies a signed
   `Event` and the bound `Content` in a JSON response object. Issuing the
   challenge alone grants no permission.
3. Run `order decide ORDER RESPONSE`. The command verifies the gateway
   response, checks current permissions and reports the saved stage.
   Entering `Running` triggers dispatch. If the command reports that the
   decision was saved but dispatch is unavailable, restore Temporal access
   and run `order resume ORDER`. Keep the original decision in place.

Run `order worker coordinator` and `order worker execution` as separate
long-running processes with their respective operator configurations.
`order resume ORDER` reads the existing authorization and requires Temporal
access. It cannot grant an approval.

## Verify the reviewed bytes offline

Export to a new file in a private directory. Protect the file as source
material. Obtain the trusted public keys independently.

```sh
umask 077
factory --config /etc/esf/factory.toml order export meter > meter.json
factory order verify meter.json /etc/esf/trust/order-public-keys.pem
```

Verification reads only the export and the public key file. Preserve the
compact JSON exactly as exported. The final newline is optional. The
verifier accepts at most 384 MiB including base64 attachments.

The JSON verdict separates `trusted`, `integrity`, `complete`,
`machine_ready`, `attested` and `decision`. Malformed or tampered exports
and blocked machine checks produce a nonzero exit. A successful check can
still describe a candidate awaiting review or a recorded refusal. Check
`attested` and `decision` to distinguish those cases. Without an independent
checkpoint, `freshness` and `revocation` remain `unknown`. Verification
grants no publishing, deployment or release authority.
