# V2 dedicated-lab qualification record

This is the record template and pass rule for the dedicated on-prem ESF V2 lab
host. It is a site-gate record for the indOS lab pilot, not full ESF 1.0
release qualification and not authorization to merge, deploy or release. The
first consumer boundary is indOS; no indOS product implementation is included.

## Pass rule

Lab qualification is **not passed** until one retained dedicated-host batch on
the configured lab host exercises and proves every mandatory real-path gate
below, with hash-verified evidence retained for each gate and representative
order. Missing, failed or unproven gates keep the result `not passed` and keep
protected admission closed. Only the retained batch that passes every mandatory
gate in `scripts/esf-v2-lab-qualification.sh --record` yields `pass`; the
script never trusts a claimed status without its structured details, verified
evidence hashes, owner-only record and a complete retained batch of at least
three representative orders including an accepted order and a returned or
failed candidate. A dry run is a preflight only and always reports
`not passed` with protected admission closed.

The operator remains the authority for protected admission even after a pass.
Do not edit this template in place to claim a pass; copy the JSON block into an
owner-only record outside the repository, run the batch, attach retained
evidence and update the record only from observed facts.

## Mandatory real-path gates

| Gate key | What the retained evidence must prove |
| --- | --- |
| `temporal_workers` | Real Temporal coordinator, execution and verification worker registrations on three isolated queues; observed pollers; duplicate-start reconciliation; wake signal observed; healthy recovery probe; worker/queue health. |
| `cube_template_isolation` | Real CubeSandbox template; isolation probes; observer/meter signed measurements; signed cutover evidence. |
| `pinned_programs` | Real pinned planning/feedback, builder, installer, verifier, observer, sanitizer and guest-side `trial_client`/`trial_browser` programs started in fresh guests against the approved template contract and profile pins. |
| `local_gateway_proof_console` | Rendered chart contract and effective mounts; local operator gateway with at least two distinct local operator accounts/principals; dedicated proof key and proof service; read-only console; validated operator profile (no operator/provider/coordinator/journal or gateway credentials; the optional bounded `trial.identity` lab test credential is the only exception) and verification role config; shared host socket root and worker mounts. |
| `github_permission_facts` | Live GitHub permission facts; refusal of revoked access, wrong recipient and stale/replayed proof; proof role and alias checks. |
| `browser_reviewer_trial` | Real reviewer browser trial with the pinned guest runtime and candidate UI through the gateway-hosted viewer and allowlisted TLS trial relay (`Check`/control); signed usage settled and cleanup confirmed. |
| `recovery_backup_restore` | Worker/queue recovery; authenticated provider guest inventory; owned guest cleanup/reconciliation; real backup and restore rehearsal; restore-check against a copied data set with admission closed; cutover reconciliation. |
| `cost_effort_and_offline_evidence` | Measured cost and effort; accepted and returned exports verified offline with independently trusted keys and a checked external head; no merge, deployment, release or publication authority claimed. |

## Legitimate deferrals

These items are listed separately and are never presented as covered by a lab
qualification pass. A record must list each with `status` one of `deferred`,
`out_of_scope` or `not_claimed` and `covered: false`.

| Deferral key | Boundary |
| --- | --- |
| `full_esf_1_0_release_qualification` | The full ESF 1.0.0 acceptance and release qualification program in [release-v1.0.0.md](release-v1.0.0.md). |
| `ha_multi_node` | High availability and multi-node scheduling; the lab host is single-node. |
| `external_iec_audit_certification` | External IEC audit or certification. |
| `teams_enterprise_idp` | Teams service and enterprise identity provider integration; the lab uses the local operator gateway and distinct local OS accounts. |
| `indos_product_implementation_acceptance` | indOS product implementation and its own acceptance; indOS is only the first external consumer boundary. |
| `v2_merge_deploy_release_automation` | Automated V2 merge, deployment and release; package acceptance stops at human disposition and offline evidence. |

## Run the gate

Repository and CI preflight (never a pass, always exits 3 with `not passed` and
protected admission closed):

```sh
scripts/esf-v2-lab-qualification.sh --dry-run
scripts/esf-v2-lab-qualification.sh --check-docs
```

Dedicated-host record evaluation after the retained batch:

```sh
umask 077
chmod 600 /var/lib/esf-v2/qualification/record.json
# In /var/lib/esf-v2/qualification/evidence, write manifest.sha256 with
# `sha256sum`-compatible relative entries for every retained evidence file.
scripts/esf-v2-lab-qualification.sh \
  --record /var/lib/esf-v2/qualification/record.json \
  --evidence-dir /var/lib/esf-v2/qualification/evidence \
  --require-commit <40-hex-candidate-commit>
```

Exit codes: `0` only when the record, hash manifest, batch and every mandatory
gate pass and the record claims `pass`; `3` for a valid record with any
missing, failed or unproven mandatory gate or batch obligation (`not passed`,
protected admission closed); `4` for malformed, owner-insecure or tampered
records/evidence; `2` for usage or missing Python; `1` for `--check-docs`
findings. Output is one JSON document on stdout plus a bounded summary on
stderr.

## Record template

Copy this object to an owner-only record and fill it only after the retained
batch is complete. Every empty/false/open value below is a deliberate default
so the template cannot be evaluated as a pass.

```json
{
  "schema": "esf/v2-lab-qualification/v1",
  "result": "not passed",
  "protected_admission": "closed",
  "recorded_at": "",
  "host": {
    "name": "",
    "dedicated_lab_host": false
  },
  "operator": {
    "recorded_by": "",
    "reviewed_by": "",
    "sign_off_complete": false
  },
  "candidate": {
    "commit": "",
    "build_digest": "",
    "image_digest": "",
    "binary_digest": ""
  },
  "batch": {
    "orders": [
      {"id": "ORDER-1", "outcome": "", "candidate_digest": "", "evidence": []},
      {"id": "ORDER-2", "outcome": "", "candidate_digest": "", "evidence": []},
      {"id": "ORDER-3", "outcome": "", "candidate_digest": "", "evidence": []}
    ]
  },
  "gates": {
    "temporal_workers": {
      "status": "open",
      "evidence": [],
      "details": {
        "registered_roles": [],
        "queues": [],
        "pollers_observed": false,
        "duplicate_start_reconciled": false,
        "wake_observed": false,
        "recovery_probe_healthy": false,
        "worker_queue_health": false
      }
    },
    "cube_template_isolation": {
      "status": "open",
      "evidence": [],
      "details": {
        "real_cube_template": false,
        "isolation_probe_passed": false,
        "observer_meter_signed": false,
        "cutover_signed": false
      }
    },
    "pinned_programs": {
      "status": "open",
      "evidence": [],
      "details": {
        "programs": {
          "planning": "",
          "feedback": "",
          "builder": "",
          "installer": "",
          "verifier": "",
          "observer": "",
          "sanitizer": "",
          "trial_client": "",
          "trial_browser": ""
        },
        "template_contract_verified": false,
        "programs_started_in_fresh_guests": false
      }
    },
    "local_gateway_proof_console": {
      "status": "open",
      "evidence": [],
      "details": {
        "chart_rendered": false,
        "distinct_principal_count": 0,
        "distinct_operator_accounts": false,
        "proof_key_mode": "",
        "proof_service_verified": false,
        "console_read_only": false,
        "profile_validation_passed": false,
        "verification_config_validation_passed": false,
        "host_socket_root": "",
        "worker_mounts_verified": false
      }
    },
    "github_permission_facts": {
      "status": "open",
      "evidence": [],
      "details": {
        "live_permission_facts": false,
        "revoked_or_wrong_recipient_refused": false,
        "proof_role_alias_checks": false
      }
    },
    "browser_reviewer_trial": {
      "status": "open",
      "evidence": [],
      "details": {
        "reviewer_browser_trial": false,
        "pinned_guest_runtime": false,
        "candidate_ui_served": false,
        "viewer_bridge_isolated": false,
        "relay_check_control_verified": false,
        "signed_usage_settled": false,
        "cleanup_confirmed": false
      }
    },
    "recovery_backup_restore": {
      "status": "open",
      "evidence": [],
      "details": {
        "worker_queue_recovery": false,
        "provider_inventory_authenticated": false,
        "owned_guest_cleanup": false,
        "backup_restore_rehearsal": false,
        "restore_check_passed": false,
        "cutover_reconciled": false
      }
    },
    "cost_effort_and_offline_evidence": {
      "status": "open",
      "evidence": [],
      "details": {
        "measured_cost_micros": 0,
        "measured_effort_minutes": 0,
        "offline_verify_accepted_passed": false,
        "offline_verify_returned_passed": false,
        "independent_trust_keys": false,
        "external_head_checked": false,
        "no_release_authority_claimed": false
      }
    }
  },
  "deferrals": {
    "full_esf_1_0_release_qualification": {"status": "deferred", "covered": false},
    "ha_multi_node": {"status": "deferred", "covered": false},
    "external_iec_audit_certification": {"status": "deferred", "covered": false},
    "teams_enterprise_idp": {"status": "deferred", "covered": false},
    "indos_product_implementation_acceptance": {"status": "deferred", "covered": false},
    "v2_merge_deploy_release_automation": {"status": "deferred", "covered": false}
  }
}
```
