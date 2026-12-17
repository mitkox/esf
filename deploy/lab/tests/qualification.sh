#!/usr/bin/env bash
# Exercise the mandatory-gate lab qualification script with synthetic records.
# These are boundary tests of the pass rule, evidence verification and docs
# consistency; they do not constitute lab qualification or live evidence.
set -Eeuo pipefail

root=$(cd -- "$(dirname -- "$0")/../.." && cd .. && pwd -P)
script="$root/scripts/esf-v2-lab-qualification.sh"
template="$root/docs/v2-lab-qualification.md"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

[ -f "$script" ] || fail "qualification script is missing"
[ -f "$template" ] || fail "qualification template is missing"
bash -n "$script" || fail "qualification script has a syntax error"
bash -n "$root/deploy/lab/backup.sh" || fail "backup script has a syntax error"
bash -n "$root/deploy/lab/restore-check.sh" || fail "restore-check script has a syntax error"

# Documentation consistency, including the qualification template default.
bash "$script" --check-docs >"$tmp/docs.json" 2>"$tmp/docs.err" || fail "docs check failed: $(cat "$tmp/docs.err")"

# Dry-run is a preflight: every mandatory site gate is open, protected
# admission stays closed, deferrals stay listed separately, exit is 3.
set +e
bash "$script" --dry-run >"$tmp/dry.json" 2>"$tmp/dry.err"
dry_code=$?
set -e
[ "$dry_code" -eq 3 ] || fail "dry-run exit code = $dry_code, want 3"
python3 - "$tmp/dry.json" <<'PY' || fail "dry-run JSON contract"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["mode"] == "dry-run"
assert data["result"] == "not passed"
assert data["protected_admission"] == "closed"
gates = ["temporal_workers", "cube_template_isolation", "pinned_programs",
         "local_gateway_proof_console", "github_permission_facts",
         "browser_reviewer_trial", "recovery_backup_restore",
         "cost_effort_and_offline_evidence"]
assert sorted(data["open_gates"]) == sorted(gates), data["open_gates"]
assert all(data["gates"][g]["status"] == "open" for g in gates)
deferrals = ["full_esf_1_0_release_qualification", "ha_multi_node",
             "external_iec_audit_certification", "teams_enterprise_idp",
             "indos_product_implementation_acceptance",
             "v2_merge_deploy_release_automation"]
for key in deferrals:
    assert data["deferrals"][key]["status"] == "deferred"
    assert data["deferrals"][key]["covered"] is False
PY

# The shipped template itself must never pass: extract it, write an empty
# evidence manifest, and evaluate it.
python3 - "$template" "$tmp/template.json" <<'PY'
import json, re, sys
text = open(sys.argv[1]).read()
for block in re.findall(r"```json\s*\n(.*?)```", text, re.S):
    try:
        value = json.loads(block)
    except Exception:
        continue
    if value.get("schema") == "esf/v2-lab-qualification/v1":
        open(sys.argv[2], "w").write(json.dumps(value))
        break
else:
    raise SystemExit("template JSON block missing")
PY
chmod 600 "$tmp/template.json"
mkdir -m 700 "$tmp/template-evidence"
printf '' >"$tmp/template-evidence/manifest.sha256"
chmod 600 "$tmp/template-evidence/manifest.sha256"
set +e
bash "$script" --record "$tmp/template.json" --evidence-dir "$tmp/template-evidence" >"$tmp/template.out" 2>"$tmp/template.err"
template_code=$?
set -e
[ "$template_code" -ne 0 ] || fail "template record passed"
python3 - "$tmp/template.out" <<'PY' || fail "template result contract"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["result"] == "not passed"
assert data["protected_admission"] == "closed"
PY

# Build one synthetic complete record and evidence fixture. Completeness only
# exercises the script's pass path; it is never real lab evidence.
evidence="$tmp/evidence"
mkdir -m 700 "$evidence"
python3 - "$tmp/record.json" "$evidence" <<'PY'
import hashlib, json, os, sys
record_path, evidence = sys.argv[1], sys.argv[2]
sha = lambda value: "sha256:" + hashlib.sha256(value.encode()).hexdigest()
gates = {
    "temporal_workers": {
        "registered_roles": ["coordinator", "execution", "verification"],
        "queues": ["lab-v2", "lab-v2-execution", "lab-v2-verification"],
        "pollers_observed": True, "duplicate_start_reconciled": True,
        "wake_observed": True, "recovery_probe_healthy": True,
        "worker_queue_health": True,
    },
    "cube_template_isolation": {
        "real_cube_template": True, "isolation_probe_passed": True,
        "observer_meter_signed": True, "cutover_signed": True,
    },
    "pinned_programs": {
        "programs": {name: sha("program-" + name) for name in [
            "planning", "feedback", "builder", "installer", "verifier",
            "observer", "sanitizer", "trial_client", "trial_browser"]},
        "template_contract_verified": True,
        "programs_started_in_fresh_guests": True,
    },
    "local_gateway_proof_console": {
        "chart_rendered": True, "distinct_principal_count": 2,
        "distinct_operator_accounts": True, "proof_key_mode": "dedicated",
        "proof_service_verified": True, "console_read_only": True,
        "profile_validation_passed": True,
        "verification_config_validation_passed": True,
        "host_socket_root": "/run/esf-v2", "worker_mounts_verified": True,
    },
    "github_permission_facts": {
        "live_permission_facts": True, "revoked_or_wrong_recipient_refused": True,
        "proof_role_alias_checks": True,
    },
    "browser_reviewer_trial": {
        "reviewer_browser_trial": True, "pinned_guest_runtime": True,
        "candidate_ui_served": True, "viewer_bridge_isolated": True,
        "relay_check_control_verified": True, "signed_usage_settled": True,
        "cleanup_confirmed": True,
    },
    "recovery_backup_restore": {
        "worker_queue_recovery": True, "provider_inventory_authenticated": True,
        "owned_guest_cleanup": True, "backup_restore_rehearsal": True,
        "restore_check_passed": True, "cutover_reconciled": True,
    },
    "cost_effort_and_offline_evidence": {
        "measured_cost_micros": 123456, "measured_effort_minutes": 45,
        "offline_verify_accepted_passed": True, "offline_verify_returned_passed": True,
        "independent_trust_keys": True, "external_head_checked": True,
        "no_release_authority_claimed": True,
    },
}
files = {}
for gate, details in gates.items():
    rel = f"gates/{gate}.txt"
    files[rel] = f"synthetic evidence for {gate}\n"
    gates[gate] = {"status": "passed", "evidence": [rel], "details": details}
orders = []
for oid, outcome, suffix in [
    ("order-accepted", "accepted", "gates/temporal_workers.txt"),
    ("order-returned", "returned", "gates/pinned_programs.txt"),
    ("order-replacement", "accepted", "gates/browser_reviewer_trial.txt"),
]:
    rel = f"orders/{oid}.txt"
    files[rel] = f"synthetic order record for {oid} ({outcome})\n"
    orders.append({"id": oid, "outcome": outcome, "candidate_digest": sha("candidate-" + oid), "evidence": [rel]})
manifest = []
for rel, text in sorted(files.items()):
    full = os.path.join(evidence, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as handle:
        handle.write(text)
    os.chmod(full, 0o600)
    manifest.append(f"{hashlib.sha256(text.encode()).hexdigest()}  {rel}\n")
with open(os.path.join(evidence, "manifest.sha256"), "w") as handle:
    handle.writelines(manifest)
os.chmod(os.path.join(evidence, "manifest.sha256"), 0o600)
deferrals = {key: {"status": "deferred", "covered": False} for key in [
    "full_esf_1_0_release_qualification", "ha_multi_node",
    "external_iec_audit_certification", "teams_enterprise_idp",
    "indos_product_implementation_acceptance",
    "v2_merge_deploy_release_automation"]}
record = {
    "schema": "esf/v2-lab-qualification/v1",
    "result": "pass",
    "protected_admission": "closed",
    "recorded_at": "2026-12-16T00:00:00Z",
    "host": {"name": "synthetic-lab-host", "dedicated_lab_host": True},
    "operator": {"recorded_by": "operator-1", "reviewed_by": "reviewer-2", "sign_off_complete": True},
    "candidate": {
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "build_digest": sha("build"), "image_digest": sha("image"), "binary_digest": sha("binary"),
    },
    "batch": {"orders": orders},
    "gates": gates,
    "deferrals": deferrals,
}
with open(record_path, "w") as handle:
    json.dump(record, handle, sort_keys=True)
os.chmod(record_path, 0o600)
PY

expect_pass() {
  label=$1
  set +e
  bash "$script" --record "$tmp/record.json" --evidence-dir "$evidence" \
    --require-commit 0123456789abcdef0123456789abcdef01234567 >"$tmp/out.json" 2>"$tmp/out.err"
  code=$?
  set -e
  [ "$code" -eq 0 ] || fail "$label: exit code = $code, want 0 ($(cat "$tmp/out.err"))"
  python3 - "$tmp/out.json" "$label" <<'PY' || fail "$label JSON contract"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["result"] == "pass", data
assert data["protected_admission"] == "eligible_after_operator_review"
assert data["failed_gates"] == [] and data["open_gates"] == []
assert data["batch"]["order_count"] == 3
assert data["batch"]["returned_or_failed"] >= 1
assert all(data["gates"][k]["status"] == "passed" for k in data["gates"])
assert all(v["covered"] is False for v in data["deferrals"].values())
PY
}

expect_pass "complete synthetic record"

expect_not_passed() {
  label=$1
  expected_code=$2
  set +e
  bash "$script" --record "$tmp/record.json" --evidence-dir "$evidence" >"$tmp/out.json" 2>"$tmp/out.err"
  code=$?
  set -e
  [ "$code" -eq "$expected_code" ] || fail "$label: exit code = $code, want $expected_code"
  python3 - "$tmp/out.json" "$label" <<'PY' || fail "$label JSON contract"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["result"] == "not passed", data
assert data["protected_admission"] == "closed", data
PY
}

mutate_and_check() {
  label=$1
  expected_code=$2
  python_code=$3
  cp "$tmp/record.json" "$tmp/record.good.json"
  python3 - "$tmp/record.json" <<PY
import json, sys
path = sys.argv[1]
data = json.load(open(path))
$python_code
json.dump(data, open(path, "w"), sort_keys=True)
PY
  chmod 600 "$tmp/record.json"
  expect_not_passed "$label" "$expected_code"
  cp "$tmp/record.good.json" "$tmp/record.json"
  chmod 600 "$tmp/record.json"
}

mutate_and_check "failed mandatory gate" 3 'data["result"] = "not passed"; data["gates"]["browser_reviewer_trial"]["status"] = "failed"'
mutate_and_check "unproven detail under passed status" 3 'data["result"] = "not passed"; data["gates"]["pinned_programs"]["details"]["template_contract_verified"] = False'
mutate_and_check "missing mandatory gate" 3 'data["result"] = "not passed"; del data["gates"]["recovery_backup_restore"]'
mutate_and_check "record claims pass with open gate" 4 'data["gates"]["temporal_workers"]["status"] = "open"; data["result"] = "pass"'
mutate_and_check "deferral presented as covered" 4 'data["deferrals"]["ha_multi_node"]["covered"] = True'
mutate_and_check "batch missing returned or failed order" 4 'data["batch"]["orders"] = [o for o in data["batch"]["orders"] if o["outcome"] == "accepted"]'
mutate_and_check "batch fewer than three orders" 4 'data["batch"]["orders"] = data["batch"]["orders"][:2]'

# Tampered evidence and missing manifest entry must never pass.
cp -a "$evidence" "$tmp/evidence-tampered"
chmod 600 "$tmp/evidence-tampered/gates/temporal_workers.txt"
printf 'tampered\n' >"$tmp/evidence-tampered/gates/temporal_workers.txt"
set +e
bash "$script" --record "$tmp/record.json" --evidence-dir "$tmp/evidence-tampered" >"$tmp/out.json" 2>"$tmp/out.err"
code=$?
set -e
[ "$code" -eq 4 ] || fail "tampered evidence exit = $code, want 4"
python3 - "$tmp/out.json" <<'PY' || fail "tampered evidence result"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["result"] == "not passed" and data["protected_admission"] == "closed"
assert any("hash mismatch" in e for e in data["errors"])
PY

# Removing an evidence file or a manifest entry must be refused.
cp -a "$evidence" "$tmp/evidence-missing"
rm -f "$tmp/evidence-missing/gates/cube_template_isolation.txt"
set +e
bash "$script" --record "$tmp/record.json" --evidence-dir "$tmp/evidence-missing" >"$tmp/out.json" 2>"$tmp/out.err"
code=$?
set -e
[ "$code" -eq 4 ] || fail "missing evidence file exit = $code, want 4"
python3 - "$tmp/out.json" <<'PYCHECK' || fail "missing evidence file result"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["result"] == "not passed" and data["protected_admission"] == "closed"
assert any("missing file" in e for e in data["errors"])
PYCHECK
cp -a "$evidence" "$tmp/evidence-manifest"
grep -v 'gates/cube_template_isolation.txt' "$evidence/manifest.sha256" >"$tmp/evidence-manifest/manifest.sha256"
chmod 600 "$tmp/evidence-manifest/manifest.sha256"
set +e
bash "$script" --record "$tmp/record.json" --evidence-dir "$tmp/evidence-manifest" >"$tmp/out.json" 2>"$tmp/out.err"
code=$?
set -e
[ "$code" -eq 4 ] || fail "missing manifest entry exit = $code, want 4"

# Owner-insecure record must be refused.
chmod 644 "$tmp/record.json"
set +e
bash "$script" --record "$tmp/record.json" --evidence-dir "$evidence" >"$tmp/out.json" 2>"$tmp/out.err"
code=$?
set -e
[ "$code" -eq 4 ] || fail "owner-insecure record exit = $code, want 4"
chmod 600 "$tmp/record.json"
python3 - "$tmp/out.json" <<'PY' || fail "owner-insecure record result"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["result"] == "not passed" and data["protected_admission"] == "closed"
PY

# A required commit mismatch also refuses.
set +e
bash "$script" --record "$tmp/record.json" --evidence-dir "$evidence" \
  --require-commit ffffffffffffffffffffffffffffffffffffffff >"$tmp/out.json" 2>"$tmp/out.err"
code=$?
set -e
[ "$code" -eq 4 ] || fail "commit mismatch exit = $code, want 4"

printf 'qualification gate checks passed\n'
