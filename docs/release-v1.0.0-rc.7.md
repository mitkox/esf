# ESF 1.0.0-rc.7

This candidate introduces [industrial work orders](industrial-work-orders.md).
Keep the feature off outside an isolated evaluation until the
[acceptance program](release-v1.0.0.md) and [site exercises](order-qualification.md)
pass. The comparison and migration baseline remains rc.5.

## What changes

- Teams can submit signed planning revisions. A planner proposes traceable
  requirements, examples and dependent work items. Human authorization
  freezes the scope, repository bases, costs and qualification profile.
- Dedicated workers assemble an installable package and retain evidence
  of independent checks. The console displays the source links, results
  and review material. The CLI verifies exported packages offline.
- Reviewers can attest, reject or request a correction with an approved
  option or manual rubric. ESF checks all remaining conditions after every
  repair. Attestation has no delivery authority.
- Cube admission uses the template identity returned by the service.
  Confirm the site reports the expected identifier.

## Upgrade and recovery

Follow the [rc.6 upgrade procedure](release-v1.0.0-rc.6.md) for the existing
factory and retain the same security and support limits. Start with an empty
order registry. Run direct and lifecycle compatibility checks. For a pilot,
provision independent keys, checkpoint storage, gateway and observer services,
private fixture routing and pinned product programs. Apply the same protected
repository list to every admission and execution worker after draining earlier
jobs. Test a denied request before authorizing a package.

On failure, [stop and reconcile](order-cli.md#stop-and-reconcile) outstanding
orders and retain signed state, usage and checkpoint backups. Disable order
workers without removing enrollment. Isolate protected repositories from
older binaries that do not enforce the registry. Restore compatible workers
and credentials together. Verify the journal against the retained checkpoints
and check live effects before allowing another authorization.

Signed webhook intake remains excluded under [#101](https://github.com/mitkox/esf/issues/101).
Private repository cloning, optional harnesses, Teams, egress enforcement,
real workload behavior and human decisions each require live proof.
