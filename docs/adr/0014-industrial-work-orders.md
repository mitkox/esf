# 0014. Authorize a work order separately from delivery

## Status

Proposed for 1.0.0. Project enrollment requires site qualification.

## Context

Planning teams own different parts of a requirement. A successful build
can still lose readings after a restart. A human must be able to trace
that failure to a requirement, require a specific repair, and see the same
check on every replacement. The change lifecycle also has authority to
publish and deploy. A reviewer accepting a package must never trigger those
operations.

## Decision

1. Keep enrollment independent of the worker switch. Check the registry at
   entry and when legacy operations resume. Drain older workers before adding
   a repository. The protected path owns no shipping adapters.
2. Keep signed team revisions and dispositions in the private project journal.
   A planner in Cube proposes a mapping to operator-defined checks and work
   items. The compiler checks coverage, examples, units, contracts, path
   conflicts and dependencies. A source owner resolves ambiguous choices.
   Reviewers validate meaning and authorize the frozen graph, repository bases,
   limits, checks and risk policy.
3. Use a separate Temporal coordinator and child queue. Pass opaque references
   and hashes across the workflow boundary. The coordinator signs state.
   Execution claims each reservation once, runs isolated programs and returns
   content digests. Execution has no journal signing key. Retain the independent
   journal checkpoints across restores. Hold ambiguous attempts for reconciliation.
4. Materialize each task from approved commits and completed ancestors.
   Replay deltas in graph order, then build, install and observe the combined
   package in separate Cubes. Trust the independently provisioned observer,
   product programs and deployment controls. Meter planning and execution.
   Keep the private acceptance oracle out of planner and author prompts.
5. Sign the mandate, candidate and final receipt separately. A verified
   decision binds a person and role to the current subject and answer.
   A return invalidates the candidate. Keep every unresolved condition,
   invalidate affected tasks and their dependents, and repeat whole-package
   verification. Changes outside the mandate need renewed authorization.
   A supersession must identify the order, signed return receipt, authority
   and reason. A replacement always needs a new final decision.

## Consequences

The [operating guide](../industrial-work-orders.md) defines additional
trust services and credentials. Protect the stores like source code.
An offline verifier needs a separately provisioned key and checkpoint to
evaluate trust and freshness. A valid signature alone cannot establish
the truth of a product measurement or a person's present authority.

The [qualification exercises](../order-qualification.md) test these
boundaries. Loss of a proof service, worker, meter or checkpoint can delay
work. Recovery favors an explicit hold over reissuing an uncertain effect.
The existing lifecycle remains available to unenrolled repositories.
