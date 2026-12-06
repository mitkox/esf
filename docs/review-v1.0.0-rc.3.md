# Independent review — ESF v1.0.0-rc.3

- **Reviewer:** independent review workstream (separate agent context; no implementation role)
- **Date:** 2026-12-06 Europe/Sofia
- **Branch:** `release/v1.0.0-rc.3`
- **Frozen implementation candidate:** `4712f518658f0dc3d71abc6361f5cdff91d16b99`, tree `1e84efe2b4e4488e7b1798e78d440a9a2131e71b`
- **Reviewed revision:** `d05960d4` plus the evidence-schema and review-record fixes that follow it; all commits after the freeze were inspected for path scope
- **Plan:** `docs/plans/2026-12-04-1322-refactor-rc3-secure-elements-upgrade-plan.md`
- **Verdict:** **Ready with residual low-severity notes** — no open blocker, high or medium finding. The first pass returned `not-ready` on evidence-contract defects only; none required a source re-freeze or image rebuild, and all were fixed in evidence/documentation commits.

## 1. Scope and method

The reviewer worked from the checkout, not from the qualification narrative:

1. Diffed the candidate against the baseline `de8762ed`, then verified that every commit after the freeze changes only `docs/`, `release/qualification/` or `.github/workflows/ci.yml`.
2. Re-ran the pin verifiers (`verify-release-inventory.py`, `verify-pi-inventory.py`), the qualification-boundary unittest, recipe-hash comparisons, SBOM generation, the two release-asset builds and `dist1`/`dist2` comparison, and the release-tooling gate.
3. Re-ran the deterministic security tools: govulncheck on the module graph and the candidate binary, `npm audit` on the three graphs, pip-audit over the frozen export with only the two documented ignores, trivy HIGH+CRITICAL on the template, runtime and intake images, and gitleaks over an exported tree of the frozen commit.
4. Extracted the template payloads from the recorded image with `docker cp` and compared envd, Unreal, OpenCode, Node and Pi runner digests against the inventory and evidence.
5. Rebuilt the console `dist` and the Pi bundle/catalog/notices from a temporary copy and compared them byte-for-byte with the committed artifacts; ran the console and Pi suites.
6. Checked the release contract: the tag regex, the inventory/binary version split, the workflow gate, and the local-only exclusion list.
7. After the first pass, re-verified every finding against the fixing commit and re-ran the focused checks.

## 2. Verified claims

- The frozen candidate is internally consistent: all evidence `candidate_commit`/`git_tree_sha` values agree, the release assets are reproducible, and the inventory verifier passes.
- The template chain was rebuilt and requalified: READY `tpl-574daa3d487e4ea28ab7661a`, envd `c90b89e8…`, Unreal `8ca5bac4…`, OpenCode `2447043d…`, Node `60d8c15f…`, Pi runner `4cdea4e5…`.
- The native agent artifacts match the recorded digests: Claude archive `9aabbc5c…`/binary `e102f575…` against the published `SHASUMS256.txt`; Codex `f7244032…`/binary `3ad531ae…` with the no-checksum limitation stated.
- The deterministic security matrix is real: all govulncheck, npm, pip-audit, trivy and gitleaks results were reproduced, and the intake image executes its glibc Python 3.15.2 venv without pip or setuptools.
- CI consistency: the Go/Node/uv versions, the setup-uv checksum pair, the `npm audit` and `dist` freshness checks all match the committed tree.

## 3. Findings and dispositions

The first pass returned `not-ready` with one blocker, two high, three medium and three low evidence/documentation findings. All were fixed in `10c69166` (evidence schema and records) and `d05960d4` (Pi CI invocation):

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | blocker | Evidence schemas dropped rc.2 key sets (`acceptance` verdict/runs/leak_check, security baseline fields, Cube summary `binaries`/`checks`/timestamps) | Restored additively; provenance fields kept; full check argv and `secret_scan.findings` restored |
| 2 | high | `template-build.json` claimed all recipes were unchanged; `Dockerfile.intake` changed after the template build | Note corrected: only `deploy/cube/*` is unchanged, and the intake recipe is not part of the template chain |
| 3 | high | Qualification record did not name the built commit or the frozen-to-built delta | Added a "Built commit and delta" section, including the later CI-only `d05960d4` as artifact-neutral |
| 4 | medium | Wrong Cube sandbox id in the record | Corrected to `ffeb4ebb…`; the acceptance sandbox `86f9fe…` is recorded separately |
| 5 | medium | `upstream.json` lacked the frozen candidate identity | Added `candidate_commit`, `git_tree_sha` and a re-baseline note |
| 6 | medium | Runtime validation claims had no retained evidence, and the local `.env` still pointed at the rollback template | `local-stack.json` now carries the exact doctor/agents-verify/smoke commands, template id, digests and output; `.env` repointed and the stale smoke run is explicitly superseded |
| 7 | low | Review link resolved to `release/docs/…` | Fixed to `../../docs/review-v1.0.0-rc.3.md` |
| 8 | low | Vendor `io.cubesandbox.envd.ref=2026.16` label contradicts the rebuilt payload | Documented in the template evidence and the record; the authoritative `io.esf.envd.*` labels are correct |
| 9 | low | Plan baseline `7d27f841` vs recorded `de8762ed` unexplained | Explained: `de8762ed` is `7d27f841` plus the two Dependabot PR #79 commits |
| 10 | low | Evidence leaf parity (`checks` argv, `container_scan.image`, `secret_scan.findings`) | Restored |

Additional CI finding from the first candidate run: the Pi suite is timing-sensitive in parallel mode and failed one interruption test on a contended runner. The workflow now uses the documented serial invocation (`node --test --test-concurrency=1 test/*.test.mjs`), which is what the rc.2 and rc.3 qualification evidence use; the test passes 17/17 serially. This is a CI-only change and touches no release artifact.

## 4. Residual risks and limits

- **Incomplete AI-assisted source security.** The OpenCyber/OpenCode path needs the hosted payload under `/opt/esf/agents`, which is absent. The model endpoint answered a liveness probe, but no AI-assisted review ran. This is recorded as incomplete, not as a pass.
- **Model-backed acceptance not run.** The conformance acceptance is deterministic and model-free; no provider-qualified agent run was executed.
- **Shared local infrastructure.** CubeSandbox stays at 0.7.3 because the host services need administrator rights; the Temporal dev stack is shared and only the UI moved.
- **Scanner evidence is dated.** The trivy, npm, pip and Go advisory databases are point-in-time; new advisories after the scan date are not covered.
- **Not re-executed by the reviewer:** the macOS CI job and the full host `go test -race` run. Their results are retained from the implementation session and covered by CI on the candidate.
- **Images are local.** The runtime and intake images were built and scanned locally; per-image GHCR publication remains a separate manual workflow and a GA gate.

## 5. Verdict

**Ready with residual low-severity notes.** No blocker, high or medium finding remains. The candidate may open its PR; the security evidence, review receipt and frozen-candidate mapping are sufficient for the rc.3 publication gate. The remaining GA gates from 1.0.0-rc.1 stay open and are listed in the qualification record.
