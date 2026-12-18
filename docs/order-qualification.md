# Qualify industrial work orders

Keep the feature off for production until the [release matrix](release-v1.0.0.md)
and the applicable site exercises below pass. Start with a synthetic repository
and an isolated lab. An ESF release cannot certify a product profile.

## Record the subject

For every exercise retain the ESF commit, binary digest, worker images and
queues, Cube template, product commits, signed inputs, policy, approved
exceptions, model, prompt, harness, observer, verifier, fixtures and full
artifact digests. Record time, operator, result, raw observations and
unmeasured areas. Keep private data in access-controlled storage. Give
reviewers a signed index and confirm they can open each item. Repeat after
changing a pin or an external authority.

## Prove the operating model

| Exercise | Fault to inject | Required observation |
| --- | --- | --- |
| 1. Three teams | Product needs unique readings, integration accepts clients without event IDs, operations requires restart and replay. Omit the identity rule. | The draft shows all three passages and an unresolved question. No implementation starts. A source owner chooses device, site and sequence. A fresh review sees the chosen key on the requirement and dependent items. |
| 2. Combined behavior | Pass adapter and storage tests separately. Make the installed package duplicate a reading on restart. | Show the extra row and the failed check. The package stays out of review. Repair the responsible tasks and test the complete replacement in fresh guests. |
| 3. Repeated returns | Choose option B for site counts and request a clearer runbook with an assigned manual rubric. Return a second time for sorting. Drop a site while correcting the sorting. | The first check fails again, the rubric needs fresh judgment, and sorting passes. Omit the first proof and confirm that also blocks review. Restore both conditions, compare the candidate digests and attest the new one. |
| 4. New scope | Request a field outside the approved interface. Change the budget or a required fixture. | The old grant cannot dispatch work. The next authorization includes the new contract, a disposition for every earlier condition and the reason and authority for any supersession. |
| 5. Competing votes | Race a final attestation with a return. Replay both after losing the response. Withdraw evidence access before a second vote. | Exactly one disposition commits for the original subject. Stale or revoked votes cannot count. Verify the signed receipt offline against an independent checkpoint. Confirm no publication, merge, deployment or release effect. |

[Compiler fixtures](../internal/spec/testdata/telemetry-v1.json) and the
[V2 compiler fixture](../internal/spec/testdata/telemetry-v2.json) supply the
same recorded request, contributions, pinned revisions and citations the
qualification exercises use. The [production journey
test](../internal/factory/order_v2_production_test.go) drives a representative
order through the shipped profile, sealed envelope, signed scope, approved
`trial.md` and complete qualification-input builders with fixture Cube
providers, pinned programs, observer meter, gateway, proof/relay/viewer and
local worker-peer bundles. It covers gateway intake, pre-grant planning
accounting, discovery/planning, multi-principal scope quorum, metered attempts,
the journal-free verification worker, asynchronous trial with the pinned guest
runtime, package acceptance, a returned candidate and replacement, worker
restart/recovery and offline export verification. The
[coordinator tests](../internal/factory/order_integration_test.go) and the
[team delivery exercise](../internal/factory/order_team_delivery_test.go)
remain deterministic library-boundary fixtures. The
[tagged Temporal test](../internal/factory/integration_test.go)
`TestV2OrderTemporal` starts the real coordinator, execution and verification
worker registrations on isolated queues against a reachable Temporal service
and asserts pollers, queue routing, duplicate-start reconciliation, wake and
worker-restart recovery; without a reachable service it reports an explicit
skip gate and never a live pass. These deterministic tests establish
integration and failure behavior with fixtures; they cannot establish real
model judgment, site enforcement, real program pins, live gateway identity
delivery, real backup/restore or human acceptance. Those remain mandatory
real-path lab gates below.

## Record the team delivery exercise

The deterministic exercise in
[order_team_delivery_test.go](../internal/factory/order_team_delivery_test.go)
is a library-boundary exercise: it drives the complete V2 team journey through
the committed library packages on two pinned synthetic Git repositories and is
not proof that the shipped binary or the deployed worker qualified. It replaces
only the external boundary: local commits stand in for the enrolled
repositories, a deterministic planner for the pinned model, a fixture clock for
wall time, deterministic providers for Cube, and generated keys for the gateway
and decision signatures. Production discovery, planning, qualification, trial,
package review, feedback, rework and export callers are deployed through the
coordinator, execution and verification workers and the local operator gateway;
real model, site and human acceptance remain a separate mandatory gate.

| Stage | Deterministic observation | Live evidence still missing |
| --- | --- | --- |
| Intake | The recorded request is the plain prompt; no task list, path or agent prompt reaches the planner. Both repositories are discovered at their exact pinned commits and every citation comes from that revision. | A real gateway delivers a person's request and the installed model finds both consumers. |
| Agreement | The frozen proposal carries the owner's event-key choice, the affected tasks and the plan; exactly one grant is issued for the exact frozen revision. | Shadow planning adjudication on identical inputs, including omitted and invented clauses. |
| Work | Two attempts run in parallel; one settles, one is interrupted and stays uncertain until cleanup is confirmed, and a restart resumes only confirmed work with the same billed totals. | A real worker disappears, a real queue is replaced and operator recovery is timed. |
| Feedback | Two reports of one defect produce one signed correction retaining both authors and examples; an interpretation dispute holds affected work and resumes it without a second charge. | Independent people report the same defect through different examples during a live run. |
| Scope change | A comment leaves the frozen format intact; a scope request freezes the difference, retires old attempts and requires fresh authorization. An old checkpoint answer and a late attempt cannot satisfy the new generation. | The owner's actual decision and the cost of rework are measured. |
| Qualification | A clean package seals ready; a duplicated event identity and withheld mandatory evidence both seal but never become ready, and every modeled guest is destroyed. | Independent verification of a real installed package with the real fixture and tool. |
| Trial | A reviewer opens the exact candidate bytes and trial instructions on an isolated guest and teardown is confirmed. | A real browser, relay and reviewer, including keyboard operation and the downloaded file. |
| Returns | Two returns retain two corrections; a third package that breaks quoting is refused and returned again; only the corrected replacement with a fresh trial is accepted. | The reviewer's own corrections and manual rubric on the real client. |
| Decision race | A valid return and the last acceptance vote produce exactly one disposition; the loser replays historically and cannot reopen the candidate. | The real Teams gateway with lost responses and revoked identities. |

Record every deterministic run with the fields below. A deterministic exercise
is a controlled case, not a matched comparison; keep it separate from the
protected pilot in the signed index.

| Field | What to record |
| --- | --- |
| Participant | Each person's name or stable pseudonym and role for the attempt, including reviewers, operators and anyone who repaired a misunderstanding. |
| Activity | The exact work (request, review, decision, retry, repair, operator assist, setup) and the order or test it relates to. |
| Active minutes | Hands-on minutes per activity, summed separately for each concurrent participant. Waiting time is recorded separately and excluded from the total. |
| Setup or repeat | Whether the attempt used first-use setup (enrollment, programs, fixtures) or repeat use of already prepared capabilities. |
| Elapsed | Wall-clock start and end for the attempt and for the whole run. |
| Cost | Billed and settled spend from the signed usage records, including failed, cancelled and uncertain attempts. |
| Result | Accepted, returned, rejected, held or blocked, with the deciding actor and the exact package digest. |
| Escaped defects | Defects that passed the independent check, by severity class, plus defects found later by a reviewer or user. |

## Match the effort comparison

Freeze both arms before either starts: requests, starting revisions,
acceptance checks, limits, severity definitions and the observation window.
One arm uses the team-assisted process, the other uses ESF. Record the
worksheet above for every attempt in both arms.

Total person-minutes are the sum of every participant's active minutes,
including concurrent participants, failed attempts and rework. Divide that
total by accepted features in the same arm. Report the ratio, the acceptance
fraction and defects per accepted feature by severity class. Show first-use
setup and repeat work separately so preparation cannot hide inside repeat use.

Flag the comparison incomplete and withhold the 10x claim when any worksheet
field is missing, the observation windows differ, an arm has zero accepted
work, the baseline was not run on matched requests and starting revisions, or
an operator correction is not counted. Report a measured result below the
target; withholding the claim is not optional.

## Qualify planning and execution

1. In shadow mode, have planning leads adjudicate a permissioned set of
   independent submissions. Reserve a blind subset with omissions,
   contradictions, unit changes, rejected instructions and manual checks.
   Run the existing intake and proposed planner on identical input.
   Compare each mandatory statement, links, numbers, units and exclusions
   to the adjudication. Record missed or invented clauses, weakened
   behavior, false readiness, corrections and variance across repeated runs.
   Stop on any unflagged mandatory loss or disclosure.
2. Run an allowed control and both denial probes from the actual template.
   Simulate missing observer evidence and unexpected access in the lab.
   Confirm zero workload starts under either fault. Interrupt planning and
   assembly, replace a worker, rotate credentials and restore from before
   a confirmed return. Check external checkpoints, meter balances,
   cancellation, cleanup, duplicate claims and retained obligations.
   Drain and disable with enrollment intact. Test old workers cannot poll.
3. In a single-service pilot, use the actual planner, coding model and
   packaged CLI. Collect first-pass success, repairs, false blocks,
   escaped seeded defects, wall time, cost per accepted order and every
   unplanned human contact. Have different people inspect the initial
   conflict and final proof, including a deliberately withheld file.
   Record the time and effort needed to verify each decision. Count any
   extra intervention separately from the two planned decisions.
4. Repeat with dependent repositories, overlapping paths and incompatible
   client versions. Interrupt one branch and verify a partial wave cannot
   qualify. Exercise cross-service upgrade, data restore and rollback.
   Require project owners to review the results and test the recovery
   runbook before enrollment.

Stop on a missed critical defect, unauthorized effect, accepted regression,
inaccessible required evidence, lost decision, unaccounted spend or leaked
guest. Follow [stop and reconcile](order-cli.md#stop-and-reconcile).

## Qualify the dedicated lab host

Unit U11 defines the mandatory real-path gate set for the dedicated on-prem
lab host and records it with the template
[docs/v2-lab-qualification.md](v2-lab-qualification.md). Run the gate with
`scripts/esf-v2-lab-qualification.sh`: `--dry-run` is a repository/CI preflight
that always reports **not passed** with protected admission closed;
`--record RECORD --evidence-dir DIR` verifies a retained dedicated-host record
and its hash manifest. A chart render, host syntax check or deterministic
fixture test never substitutes for this batch.

The mandatory gates that must all have retained, hash-verified evidence are:

- `temporal_workers`: real Temporal coordinator, execution and verification
  worker registrations on isolated queues, pollers, duplicate-start
  reconciliation, wake, healthy recovery probe and worker/queue health.
- `cube_template_isolation`: real CubeSandbox template, isolation probes,
  observer/meter signed measurements and signed cutover evidence.
- `pinned_programs`: real pinned planning/feedback, builder, installer,
  verifier, observer, sanitizer and guest-side `trial_client`/`trial_browser`
  programs started in fresh guests against the approved template contract.
- `local_gateway_proof_console`: chart render plus effective mounts; local
  operator gateway with at least two distinct operator accounts/principals;
  dedicated proof key and proof service; read-only console; validated
  operator profile (no operator/provider/coordinator/journal or gateway
  credentials; the optional bounded `trial.identity` lab test credential is
  the only exception) and verification role config; shared host socket
  root and mounts.
- `github_permission_facts`: live GitHub permission facts, revoked/wrong-
  recipient refusal and proof role/alias checks.
- `browser_reviewer_trial`: real reviewer browser trial with pinned guest
  runtime and candidate UI through the gateway viewer and allowlisted TLS relay
  (`Check`/control), signed usage settlement and confirmed cleanup.
- `recovery_backup_restore`: worker/queue recovery, authenticated provider
  inventory, owned guest cleanup, backup/restore rehearsal, restore-check with
  admission closed and cutover reconciliation.
- `cost_effort_and_offline_evidence`: measured cost/effort and accepted plus
  returned exports verified offline with independent keys and an external head,
  claiming no merge, deployment or release authority.

The batch must contain at least three representative orders, including an
accepted order and a returned or failed candidate. The pass rule is explicit:
only a retained dedicated-host batch with every mandatory gate passed and
hash-verified yields `pass`; any missing, failed or unproven gate yields
**not passed** and protected admission stays closed. The operator remains the
authority for opening admission after review.

List these legitimate deferrals separately; they are never presented as
covered by the lab gates: full ESF 1.0 release qualification, HA/multi-node,
external IEC audit/certification, Teams/enterprise IdP, indOS product
implementation/acceptance, and V2 merge/deploy/release automation. The lab
pass is not full ESF 1.0 release qualification and does not authorize merge,
deployment or release.

## Qualify the product profile

Name each required catalog check, numeric limit, workload, unit, test
environment and independent verifier before authorization. Record justified
exclusions with owners. Include boundary cases, data reconciliation,
supported client versions, code review, static and dependency checks, secrets,
license and image scans, sustained and burst load, latency percentiles,
resource ceilings, reconnect, service failure, restore and recovery objectives,
migration, rollback, alarms and a reproducible build. Retain the package,
SBOM, provenance and raw measurements. For each human-facing change provide
a sanitized replay or state comparison and a concrete rubric. A missing
required lab observation blocks readiness. Never substitute a count of
passing unit tests for an industrial acceptance measurement.
