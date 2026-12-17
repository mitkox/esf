#!/usr/bin/env bash
# ESF V2 dedicated-lab qualification gate (plan units U11 / R21).
#
# Pass rule: ONLY a retained dedicated-host batch record whose every mandatory
# real-path gate is proven by hash-verified retained evidence yields "pass" and
# eligible protected admission. Missing, failed or unproven gates yield
# "not passed" with protected admission closed. --dry-run is a repository and
# CI preflight and NEVER yields pass or substitutes for retained lab evidence.
# No secret, credential, prompt or bearer bytes are read or printed.
set -Eeuo pipefail

script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
root_dir=$(cd -- "$script_dir/.." && pwd -P)

if ! command -v python3 >/dev/null 2>&1; then
  printf 'esf-v2-lab-qualification: python3 is required\n' >&2
  exit 2
fi

exec python3 - "$root_dir" "$@" <<'PY'
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

ROOT = sys.argv[1]
ARGS = sys.argv[2:]

SCHEMA = "esf/v2-lab-qualification/v1"
RESULT_NOT_PASSED = "not passed"
RESULT_PASS = "pass"

PASS_RULE = (
    "Only a retained dedicated-host batch record whose every mandatory "
    "real-path gate is proven by hash-verified retained evidence, with at "
    "least three representative orders including a returned or failed "
    "candidate, yields pass. Any missing, failed or unproven mandatory gate "
    "yields not passed and keeps protected admission closed. Dry-run and "
    "documentation checks never yield pass."
)

MANDATORY_GATES = [
    "temporal_workers",
    "cube_template_isolation",
    "pinned_programs",
    "local_gateway_proof_console",
    "github_permission_facts",
    "browser_reviewer_trial",
    "recovery_backup_restore",
    "cost_effort_and_offline_evidence",
]

DEFERRAL_KEYS = [
    "full_esf_1_0_release_qualification",
    "ha_multi_node",
    "external_iec_audit_certification",
    "teams_enterprise_idp",
    "indos_product_implementation_acceptance",
    "v2_merge_deploy_release_automation",
]

DEFAULT_DEFERRALS = {
    key: {"status": "deferred", "covered": False} for key in DEFERRAL_KEYS
}

GATE_REQUIRED_BOOLS = {
    "temporal_workers": [
        "pollers_observed",
        "duplicate_start_reconciled",
        "wake_observed",
        "recovery_probe_healthy",
        "worker_queue_health",
    ],
    "cube_template_isolation": [
        "real_cube_template",
        "isolation_probe_passed",
        "observer_meter_signed",
        "cutover_signed",
    ],
    "pinned_programs": [
        "template_contract_verified",
        "programs_started_in_fresh_guests",
    ],
    "local_gateway_proof_console": [
        "chart_rendered",
        "distinct_operator_accounts",
        "proof_service_verified",
        "console_read_only",
        "profile_validation_passed",
        "verification_config_validation_passed",
        "worker_mounts_verified",
    ],
    "github_permission_facts": [
        "live_permission_facts",
        "revoked_or_wrong_recipient_refused",
        "proof_role_alias_checks",
    ],
    "browser_reviewer_trial": [
        "reviewer_browser_trial",
        "pinned_guest_runtime",
        "candidate_ui_served",
        "viewer_bridge_isolated",
        "relay_check_control_verified",
        "signed_usage_settled",
        "cleanup_confirmed",
    ],
    "recovery_backup_restore": [
        "worker_queue_recovery",
        "provider_inventory_authenticated",
        "owned_guest_cleanup",
        "backup_restore_rehearsal",
        "restore_check_passed",
        "cutover_reconciled",
    ],
    "cost_effort_and_offline_evidence": [
        "offline_verify_accepted_passed",
        "offline_verify_returned_passed",
        "independent_trust_keys",
        "external_head_checked",
        "no_release_authority_claimed",
    ],
}

PINNED_PROGRAMS = [
    "planning",
    "feedback",
    "builder",
    "installer",
    "verifier",
    "observer",
    "sanitizer",
    "trial_client",
    "trial_browser",
]

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")

DOC_FILES = [
    "docs/order-cli.md",
    "docs/order-deployment.md",
    "docs/order-access.md",
    "docs/order-decisions.md",
    "docs/order-programs.md",
    "docs/order-isolation.md",
    "docs/order-meter.md",
    "docs/order-qualification.md",
    "docs/industrial-work-orders.md",
    "docs/v2-lab-qualification.md",
    "docs/release-v1.0.0.md",
    "ARCHITECTURE.md",
    "deploy/helm/esf/README.md",
    "deploy/lab/README.md",
    "README.md",
]

STALE_PREVIEW_PATTERNS = [
    r"V2 lifecycle wiring is not available",
    r"V2 is a library preview",
    r"library preview",
    r"chart refuses every",
    r"refuses every non-disabled `orders\.v2Mode`",
    r"chart intentionally refuses every",
    r"renders only the V1",
    r"no shipped worker starts",
    r"V2 worker and flow entrypoints fail fast",
    r"chart deploys no",
    r"V2 is not deployed by the chart",
    r"not deployed by the chart",
    r"no verification role",
    r"Reserved for the credential-free verification role",
    r"fails closed before a poller until its credential-free",
    r"before a poller until its credential-free",
    r"library-only",
    r"library seams? without production callers",
    r"without production callers",
    r"hidden `order v2",
    r"stay hidden",
    r"no chart pod yet",
    r"does not render V2 workers",
    r"no production implementation",
    r"no production caller",
    r"preview callers",
    r"preview in this release",
    r"V2 preview records",
    r"no shipped worker",
]

REQUIRED_DOC_TERMS = {
    "docs/order-deployment.md": [
        "scripts/esf-v2-lab-qualification.sh",
        "docs/v2-lab-qualification.md",
        "not passed",
        "protected admission",
        "v2_trial_socket",
        "v2_trial_relay",
        "trial_socket",
        "coordinator_public_key_file",
        "trial_relay_ca_file",
        "order gateway trial begin",
        "order gateway trial end",
    ],
    "docs/order-qualification.md": [
        "scripts/esf-v2-lab-qualification.sh",
        "docs/v2-lab-qualification.md",
        "not passed",
        "protected admission",
        "mandatory",
        "deferral",
        "offline",
        "cost",
    ],
    "docs/v2-lab-qualification.md": (
        ["not passed", "closed", "pass rule", "mandatory", "deferral", "offline", "cost", "effort"]
        + MANDATORY_GATES
        + DEFERRAL_KEYS
    ),
    "docs/order-access.md": [
        "trial_socket",
        "coordinator_public_key_file",
        "trial_relay_ca_file",
        "allowed_relays",
        "allowed_origins",
        "coordinator_trial_socket",
        "check_timeout_seconds",
        "order gateway trial begin",
        "order gateway trial end",
    ],
    "ARCHITECTURE.md": [
        "coordinator",
        "execution",
        "verification",
        "local operator gateway",
        "proof",
        "trial",
        "not passed",
        "mandatory",
        "deferral",
    ],
    "deploy/helm/esf/README.md": [
        "v2_trial_socket",
        "v2_trial_relay",
        "trial_socket",
        "coordinator_public_key_file",
        "trial_relay_ca_file",
        "allowed_relays",
        "check_timeout_seconds",
        "not passed",
    ],
    "deploy/lab/README.md": [
        "scripts/esf-v2-lab-qualification.sh",
        "docs/v2-lab-qualification.md",
        "not passed",
        "protected admission",
        "mandatory",
        "deferral",
    ],
}


def usage():
    print(
        """esf-v2-lab-qualification.sh - mandatory-gate lab qualification gate

Usage:
  esf-v2-lab-qualification.sh --dry-run (alias --preflight)
      Repository/CI preflight. Reports repository checks and every mandatory
      site gate as open. Always yields "not passed", protected admission
      closed, and exit 3. It never substitutes for retained lab evidence.

  esf-v2-lab-qualification.sh --record RECORD.json --evidence-dir DIR
                              [--manifest FILE] [--require-commit SHA]
      Evaluate one retained dedicated-host qualification record and verify
      its hash manifest and every mandatory real-path gate. Exit 0 only for
      "pass"; exit 3 when the record is valid but any mandatory gate is
      missing/failed/unproven; exit 4 for malformed or tampered evidence.

  esf-v2-lab-qualification.sh --check-docs
      Static documentation consistency scan (stale preview/no-verification
      claims removed, required configuration terms present, qualification
      template defaults to not passed/open). Exit 0 when clean, 1 otherwise.

  -h, --help
      Show this help.

Output is one JSON document on stdout plus a bounded summary on stderr.
No secret, token, private prompt or raw evidence content is printed."""
    )


def write_result(payload, code, summary_lines):
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    for line in summary_lines:
        sys.stderr.write(line + "\n")
    sys.stdout.flush()
    sys.stderr.flush()
    sys.exit(code)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as err:
        return None


def safe_rel_path(value):
    if not isinstance(value, str) or not value or value.startswith("/") or "\\" in value or "\x00" in value:
        return False
    if value != value.strip():
        return False
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return True


def owner_only_file(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False, "missing"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False, "not a regular file"
    if stat.S_IMODE(st.st_mode) & 0o077:
        return False, "not owner-only"
    return True, ""


def parse_manifest(path):
    errors = []
    entries = {}
    text = read_text(path)
    if text is None:
        return None, ["evidence manifest is missing or unreadable"]
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            errors.append("evidence manifest has a malformed line")
            continue
        digest, rel = match.group(1), match.group(2)
        if not safe_rel_path(rel):
            errors.append("evidence manifest has an unsafe path")
            continue
        if rel in entries:
            errors.append(f"evidence manifest duplicates a path: {rel}")
            continue
        entries[rel] = digest
    if not entries:
        errors.append("evidence manifest is empty")
    return entries, errors


def verify_evidence(root, manifest_path, record):
    errors = []
    manifest_mode_ok, manifest_mode_reason = owner_only_file(manifest_path)
    if not manifest_mode_ok:
        errors.append(f"evidence manifest must be an owner-only regular file ({manifest_mode_reason})")
    entries, manifest_errors = parse_manifest(manifest_path)
    errors.extend(manifest_errors)
    if entries is None:
        entries = {}
    root_real = os.path.realpath(root)
    if not os.path.isdir(root_real):
        errors.append("evidence directory is missing")
    verified = {}
    for rel, expected in entries.items():
        full = os.path.join(root, rel)
        try:
            st = os.lstat(full)
        except OSError:
            errors.append(f"evidence manifest lists a missing file: {rel}")
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            errors.append(f"evidence path is not a regular file: {rel}")
            continue
        if os.path.realpath(full) != os.path.join(root_real, rel):
            errors.append(f"evidence path escapes the evidence directory: {rel}")
            continue
        digest = hashlib.sha256()
        try:
            with open(full, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
        except OSError:
            errors.append(f"evidence file is unreadable: {rel}")
            continue
        actual = digest.hexdigest()
        if actual != expected:
            errors.append(f"evidence manifest hash mismatch: {rel}")
            continue
        verified[rel] = actual
    return verified, errors


def check_details(gate, details):
    reasons = []
    if not isinstance(details, dict):
        return ["details missing"]
    for key in GATE_REQUIRED_BOOLS.get(gate, []):
        if details.get(key) is not True:
            reasons.append(f"{key} not proven")
    if gate == "temporal_workers":
        roles = details.get("registered_roles")
        if not isinstance(roles, list) or sorted(r.strip() if isinstance(r, str) else "" for r in roles) != ["coordinator", "execution", "verification"]:
            reasons.append("registered_roles must be coordinator, execution and verification")
        queues = details.get("queues")
        if (
            not isinstance(queues, list)
            or len(queues) != 3
            or any(not isinstance(q, str) or not q.strip() for q in queues)
            or len(set(queues)) != 3
        ):
            reasons.append("queues must name three distinct isolated queues")
    elif gate == "pinned_programs":
        programs = details.get("programs")
        if not isinstance(programs, dict):
            reasons.append("programs pins missing")
        else:
            for name in PINNED_PROGRAMS:
                value = programs.get(name)
                if not isinstance(value, str) or not DIGEST_RE.match(value):
                    reasons.append(f"program pin {name} missing or malformed")
    elif gate == "local_gateway_proof_console":
        count = details.get("distinct_principal_count")
        if isinstance(count, bool) or not isinstance(count, int) or count < 2:
            reasons.append("distinct_principal_count must be at least two")
        if details.get("proof_key_mode") != "dedicated":
            reasons.append("proof_key_mode must be dedicated")
        root = details.get("host_socket_root")
        if not isinstance(root, str) or not root.startswith("/") or root != root.rstrip("/"):
            reasons.append("host_socket_root missing or malformed")
    elif gate == "cost_effort_and_offline_evidence":
        for key in ("measured_cost_micros", "measured_effort_minutes"):
            value = details.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                reasons.append(f"{key} must be a positive integer")
    return reasons


def validate_deferrals(raw):
    errors = []
    if not isinstance(raw, dict):
        return dict(DEFAULT_DEFERRALS), ["deferrals must be an object"]
    out = {}
    for key in DEFERRAL_KEYS:
        item = raw.get(key)
        if not isinstance(item, dict):
            errors.append(f"required deferral missing: {key}")
            out[key] = {"status": "missing", "covered": False}
            continue
        status = item.get("status")
        covered = item.get("covered")
        if status not in ("deferred", "out_of_scope", "not_claimed"):
            errors.append(f"deferral status is not a legitimate deferral: {key}")
            status = "invalid"
        if covered is not False:
            errors.append(f"deferral must never be presented as covered: {key}")
            covered = False
        out[key] = {"status": status, "covered": False}
    for key, item in raw.items():
        if key in out:
            continue
        if not isinstance(item, dict) or item.get("status") not in ("deferred", "out_of_scope", "not_claimed") or item.get("covered") is not False:
            errors.append(f"unexpected deferral entry: {key}")
            continue
        out[key] = {"status": item["status"], "covered": False}
    return out, errors


def check_template(text):
    errors = []
    blocks = re.findall(r"```json\s*\n(.*?)```", text, flags=re.S)
    template = None
    for block in blocks:
        try:
            parsed = json.loads(block)
        except Exception:
            continue
        if isinstance(parsed, dict) and parsed.get("schema") == SCHEMA:
            template = parsed
            break
    if template is None:
        errors.append("qualification record template JSON is missing")
        return errors
    if template.get("result") != RESULT_NOT_PASSED:
        errors.append("qualification record template must default to result not passed")
    if template.get("protected_admission") != "closed":
        errors.append("qualification record template must default to protected_admission closed")
    gates = template.get("gates")
    if not isinstance(gates, dict):
        errors.append("qualification record template gates object is missing")
    else:
        for gate in MANDATORY_GATES:
            item = gates.get(gate)
            if not isinstance(item, dict) or item.get("status") == "passed":
                errors.append(f"qualification record template gate must default open/unproven: {gate}")
            if isinstance(item, dict) and item.get("evidence"):
                errors.append(f"qualification record template must not carry evidence for: {gate}")
    deferrals = template.get("deferrals")
    if not isinstance(deferrals, dict):
        errors.append("qualification record template deferrals are missing")
    else:
        for key in DEFERRAL_KEYS:
            item = deferrals.get(key)
            if not isinstance(item, dict) or item.get("covered") is not False or item.get("status") == "passed":
                errors.append(f"qualification record template deferral must not be covered: {key}")
    return errors


def check_docs():
    errors = []
    for rel in DOC_FILES:
        path = os.path.join(ROOT, rel)
        text = read_text(path)
        if text is None:
            errors.append(f"required documentation file is missing: {rel}")
            continue
        for pattern in STALE_PREVIEW_PATTERNS:
            if re.search(pattern, text, flags=re.I):
                errors.append(f"stale preview/no-verification claim in {rel}: {pattern}")
        for term in REQUIRED_DOC_TERMS.get(rel, []):
            if term not in text:
                errors.append(f"required qualification boundary term missing from {rel}: {term}")
    template_text = read_text(os.path.join(ROOT, "docs/v2-lab-qualification.md"))
    if template_text is not None:
        errors.extend(check_template(template_text))
    return sorted(set(errors))


def repo_prerequisites():
    required = [
        "deploy/helm/esf/tests/order-workers.sh",
        "deploy/lab/backup.sh",
        "deploy/lab/restore-check.sh",
        "deploy/lab/tests/backup-restore.sh",
        "deploy/lab/tests/host-material.sh",
        "scripts/esf-v2-lab-qualification.sh",
        "docs/v2-lab-qualification.md",
    ]
    missing = [rel for rel in required if not os.path.isfile(os.path.join(ROOT, rel))]
    return {"ok": not missing, "missing": missing}


def dry_run():
    docs_errors = check_docs()
    prereq = repo_prerequisites()
    chart = "unavailable"
    chart_detail = "helm not found"
    if os.path.isfile(os.path.join(ROOT, "deploy/helm/esf/tests/order-workers.sh")):
        if subprocess.run(["sh", "-c", "command -v helm >/dev/null 2>&1"]).returncode == 0:
            proc = subprocess.run(
                ["sh", os.path.join(ROOT, "deploy/helm/esf/tests/order-workers.sh")],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            if proc.returncode == 0:
                chart = "passed"
                chart_detail = "chart render checks passed"
            else:
                chart = "failed"
                chart_detail = "chart render checks failed"
        else:
            chart_detail = "helm not installed; chart render not run"
    gates = {
        gate: {
            "status": "open",
            "reason": "dedicated lab host evidence not supplied; dry-run never yields pass",
        }
        for gate in MANDATORY_GATES
    }
    payload = {
        "schema": SCHEMA,
        "mode": "dry-run",
        "result": RESULT_NOT_PASSED,
        "protected_admission": "closed",
        "pass_rule": PASS_RULE,
        "dry_run": True,
        "repo_checks": {
            "prerequisites": prereq,
            "docs_consistency": {"ok": not docs_errors, "errors": docs_errors[:50]},
            "chart_render": {"status": chart, "detail": chart_detail},
        },
        "gates": gates,
        "open_gates": list(MANDATORY_GATES),
        "failed_gates": [],
        "deferrals": dict(DEFAULT_DEFERRALS),
        "note": "dry-run is a repository/CI preflight only; it never reports lab qualification passed and protected admission stays closed",
    }
    summary = [
        "esf-v2-lab-qualification (dry-run): result=not passed protected_admission=closed",
        f"open mandatory gates: {', '.join(MANDATORY_GATES)}",
        "dry-run never yields pass; retained dedicated-host evidence is required",
    ]
    write_result(payload, 3, summary)


def check_docs_mode():
    errors = check_docs()
    payload = {
        "schema": SCHEMA,
        "mode": "check-docs",
        "result": "failed" if errors else "pass",
        "errors": errors,
    }
    if errors:
        write_result(payload, 1, [f"esf-v2-lab-qualification --check-docs: failed ({len(errors)} findings)"])
    write_result(payload, 0, ["esf-v2-lab-qualification --check-docs: pass"])


def evaluate_record(record_path, evidence_dir, manifest_file, require_commit):
    payload = {
        "schema": SCHEMA,
        "mode": "qualification-record",
        "result": RESULT_NOT_PASSED,
        "protected_admission": "closed",
        "pass_rule": PASS_RULE,
        "gates": {},
        "open_gates": [],
        "failed_gates": [],
        "errors": [],
        "deferrals": dict(DEFAULT_DEFERRALS),
    }
    errors = []
    open_gates = []
    failed_gates = []
    gates_out = {}

    mode_ok, mode_reason = owner_only_file(record_path)
    if not mode_ok:
        errors.append(f"record must be an owner-only regular file ({mode_reason})")
    raw = read_text(record_path)
    if raw is None:
        errors.append("record is missing or unreadable")
        payload["errors"] = errors
        payload["open_gates"] = list(MANDATORY_GATES)
        write_result(payload, 4, ["esf-v2-lab-qualification: result=not passed protected_admission=closed (record unavailable)"])
    try:
        record = json.loads(raw)
    except Exception:
        errors.append("record is not valid JSON")
        payload["errors"] = errors
        payload["open_gates"] = list(MANDATORY_GATES)
        write_result(payload, 4, ["esf-v2-lab-qualification: result=not passed protected_admission=closed (malformed record)"])
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        errors.append(f"record schema must be {SCHEMA}")
        payload["errors"] = errors
        payload["open_gates"] = list(MANDATORY_GATES)
        write_result(payload, 4, ["esf-v2-lab-qualification: result=not passed protected_admission=closed (wrong schema)"])

    if not isinstance(record.get("candidate"), dict):
        errors.append("candidate metadata is missing")
    else:
        candidate = record["candidate"]
        for key in ("build_digest", "image_digest", "binary_digest"):
            if not isinstance(candidate.get(key), str) or not DIGEST_RE.match(candidate.get(key)):
                errors.append(f"candidate.{key} must be a sha256 digest")
        if not isinstance(candidate.get("commit"), str) or not COMMIT_RE.match(candidate.get("commit")):
            errors.append("candidate.commit must be a 40-character lowercase hex commit")
        if require_commit and candidate.get("commit") != require_commit:
            errors.append("candidate.commit differs from --require-commit")
    host = record.get("host")
    if not isinstance(host, dict) or host.get("dedicated_lab_host") is not True or not isinstance(host.get("name"), str) or not host.get("name").strip():
        errors.append("host must name a dedicated lab host with dedicated_lab_host true")
    operator = record.get("operator")
    if (
        not isinstance(operator, dict)
        or not isinstance(operator.get("recorded_by"), str)
        or not operator.get("recorded_by").strip()
        or not isinstance(operator.get("reviewed_by"), str)
        or not operator.get("reviewed_by").strip()
        or operator.get("sign_off_complete") is not True
    ):
        errors.append("operator must carry recorded_by, reviewed_by and sign_off_complete true")
    if not isinstance(record.get("recorded_at"), str) or not record.get("recorded_at").strip():
        errors.append("recorded_at is required")
    if record.get("protected_admission") not in (None, "closed") and record.get("result") != RESULT_PASS:
        errors.append("record cannot open protected admission without a computed pass")

    deferrals, deferral_errors = validate_deferrals(record.get("deferrals"))
    errors.extend(deferral_errors)
    payload["deferrals"] = deferrals

    manifest_path = manifest_file or os.path.join(evidence_dir, "manifest.sha256")
    verified, evidence_errors = verify_evidence(evidence_dir, manifest_path, record)
    errors.extend(evidence_errors)

    def evidence_ok(listing):
        reasons = []
        if not isinstance(listing, list) or not listing:
            return ["evidence references missing"]
        seen = set()
        for rel in listing:
            if not safe_rel_path(rel):
                reasons.append("evidence reference has an unsafe path")
                continue
            if rel in seen:
                continue
            seen.add(rel)
            if rel not in verified:
                reasons.append(f"evidence not verified by manifest: {rel}")
        return reasons

    gates = record.get("gates")
    if not isinstance(gates, dict):
        gates = {}
    for gate in MANDATORY_GATES:
        item = gates.get(gate)
        if not isinstance(item, dict):
            gates_out[gate] = {"status": "open", "reason": "mandatory gate missing"}
            open_gates.append(gate)
            continue
        status = item.get("status")
        reasons = []
        if status != "passed":
            reasons.append(f"gate status is {status!r}, not passed")
        reasons.extend(check_details(gate, item.get("details")))
        reasons.extend(evidence_ok(item.get("evidence")))
        if status == "passed" and not reasons:
            gates_out[gate] = {"status": "passed"}
        else:
            is_failed = status == "failed"
            gates_out[gate] = {
                "status": "failed" if is_failed else "open",
                "reason": "; ".join(sorted(set(reasons)))[:400] or "unproven",
            }
            (failed_gates if is_failed else open_gates).append(gate)
    for extra in gates:
        if extra not in MANDATORY_GATES:
            errors.append(f"unknown mandatory gate in record: {extra}")

    batch = record.get("batch")
    orders = batch.get("orders") if isinstance(batch, dict) else None
    accepted = returned_failed = 0
    if not isinstance(orders, list) or len(orders) < 3:
        errors.append("retained batch must contain at least three representative orders")
    else:
        seen_ids = set()
        for index, order in enumerate(orders):
            if not isinstance(order, dict):
                errors.append(f"batch order #{index + 1} is malformed")
                continue
            oid = order.get("id")
            if not isinstance(oid, str) or not oid.strip() or oid in seen_ids:
                errors.append(f"batch order #{index + 1} has a missing or duplicate id")
            else:
                seen_ids.add(oid)
            outcome = order.get("outcome")
            if outcome == "accepted":
                accepted += 1
            elif outcome in ("returned", "failed"):
                returned_failed += 1
            else:
                errors.append(f"batch order #{index + 1} has an unsupported outcome")
            reasons = evidence_ok(order.get("evidence"))
            if reasons:
                errors.append(f"batch order #{index + 1} evidence invalid: {reasons[0]}")
        if accepted < 1:
            errors.append("retained batch must include at least one accepted order")
        if returned_failed < 1:
            errors.append("retained batch must include at least one returned or failed candidate")

    record_result = record.get("result")
    claimed_pass = record_result in (RESULT_PASS, "passed")
    if record_result not in (RESULT_NOT_PASSED, RESULT_PASS, "passed"):
        errors.append("record result must be either 'not passed' or 'pass'")
    pass_ready = not errors and not open_gates and not failed_gates and claimed_pass
    if claimed_pass and not pass_ready:
        errors.append("record claims pass while mandatory gates or evidence are missing/failed/unproven")

    payload["gates"] = gates_out
    payload["open_gates"] = sorted(open_gates)
    payload["failed_gates"] = sorted(failed_gates)
    payload["errors"] = sorted(set(errors))
    payload["batch"] = {"order_count": len(orders) if isinstance(orders, list) else 0, "accepted": accepted, "returned_or_failed": returned_failed}
    payload["evidence_files_verified"] = len(verified)
    payload["result"] = RESULT_PASS if pass_ready else RESULT_NOT_PASSED
    payload["protected_admission"] = "eligible_after_operator_review" if pass_ready else "closed"

    if pass_ready:
        summary = [
            "esf-v2-lab-qualification: result=pass protected_admission=eligible_after_operator_review",
            f"mandatory gates passed: {len(MANDATORY_GATES)}/{len(MANDATORY_GATES)}; evidence files verified: {len(verified)}",
            "full ESF 1.0 release qualification and listed deferrals remain out of scope",
        ]
        write_result(payload, 0, summary)
    code = 4 if payload["errors"] else 3
    summary = [
        f"esf-v2-lab-qualification: result=not passed protected_admission=closed",
        f"open gates: {', '.join(payload['open_gates']) or 'none'}; failed gates: {', '.join(payload['failed_gates']) or 'none'}",
    ]
    if payload["errors"]:
        summary.append(f"validation errors: {len(payload['errors'])}")
    write_result(payload, code, summary)


def main():
    mode = None
    record = None
    evidence_dir = None
    manifest = None
    require_commit = None
    index = 0
    while index < len(ARGS):
        arg = ARGS[index]
        if arg in ("-h", "--help"):
            usage()
            sys.exit(0)
        if arg in ("--dry-run", "--preflight"):
            if mode is not None:
                usage()
                sys.exit(2)
            mode = "dry-run"
            index += 1
            continue
        if arg == "--check-docs":
            if mode is not None:
                usage()
                sys.exit(2)
            mode = "check-docs"
            index += 1
            continue
        if arg == "--record":
            if index + 1 >= len(ARGS):
                usage()
                sys.exit(2)
            mode = "record"
            record = ARGS[index + 1]
            index += 2
            continue
        if arg == "--evidence-dir":
            if index + 1 >= len(ARGS):
                usage()
                sys.exit(2)
            evidence_dir = ARGS[index + 1]
            index += 2
            continue
        if arg == "--manifest":
            if index + 1 >= len(ARGS):
                usage()
                sys.exit(2)
            manifest = ARGS[index + 1]
            index += 2
            continue
        if arg == "--require-commit":
            if index + 1 >= len(ARGS):
                usage()
                sys.exit(2)
            require_commit = ARGS[index + 1]
            index += 2
            continue
        usage()
        sys.exit(2)
    if mode == "dry-run":
        if record or evidence_dir or manifest or require_commit:
            usage()
            sys.exit(2)
        dry_run()
    elif mode == "check-docs":
        if record or evidence_dir or manifest or require_commit:
            usage()
            sys.exit(2)
        check_docs_mode()
    elif mode == "record":
        if not record or not evidence_dir:
            usage()
            sys.exit(2)
        evaluate_record(record, evidence_dir, manifest, require_commit)
    else:
        usage()
        sys.exit(2)


if __name__ == "__main__":
    main()
PY
