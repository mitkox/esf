"""Verify post-build evidence without putting an image's digest inside itself."""

from datetime import date, datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tomllib

from qualification_measurements import SHA256, TARGETS, sha256, verify_measurements

GATES = (
    "vm", "kubernetes", "soak_24h", "restore", "security", "performance",
    "temporal_replay", "agent_acceptance", "cube_lifecycle", "migration_drill",
)
SUPPORTING = (
    "source_release_set", "direct_compatibility", "live_lifecycle", "staging_rollback",
    "independent_review", "supported_scope", "license_review", "exceptions",
)
BASELINE = ("v1.0.0-rc.5", "7caa2deff7b15293ff4bab30bfed3fa6239df02a")
PLATFORMS = ("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64")
IMAGE_PLATFORMS = ("linux/amd64", "linux/arm64")


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _text(value):
    return isinstance(value, str) and value.strip()


def _verify_exceptions(root, records):
    from check_python_audit import ALLOWED

    packages = tomllib.loads((root / "uv.lock").read_text())["package"]
    locked = {(p["name"], p["version"]) for p in packages}
    tools = {name: (version, ids) for (name, version), ids in ALLOWED.items() if (name, version) in locked}
    today = datetime.now(timezone.utc).date()
    expected = {"signed_webhook_intake", *tools}
    _require(isinstance(records, list) and len(records) == len(expected)
             and {record["scope"] for record in records} == expected, "wrong or missing scope exceptions")
    for record in records:
        scope = record["scope"]
        _require(_text(record.get("owner")) and _text(record.get("reason")), f"{scope} needs an owner and reason")
        _require(today < date.fromisoformat(record["expires_on"]) <= date(2027, 1, 31),
                 f"{scope} exception expired or exceeds its deadline")
        if scope == "signed_webhook_intake":
            _require(record["until_release"] == "v1.0.1" and
                     re.fullmatch(r"https://github\.com/mitkox/esf/issues/[1-9][0-9]*", record["tracking_url"]),
                     "signed webhook exclusion needs a project issue and 1.0.1 delivery limit")
        else:
            version, ids = tools[scope]
            _require(record["owner"] == "security-auditor" and record["version"] == version
                     and sorted(record["advisories"]) == sorted(ids), f"{scope} exception does not match the audit")


def _verify_image_assessment(name, platform, image, directory, evidence):
    measured = image["platforms"][platform]
    summary, *scans = measured["security_evidence"]
    record = json.loads((directory / summary).read_text())
    subject = f"{name} {platform}"
    _require(record.get("schema") == "esf-image-assessment/v1" and record.get("name") == name
             and record.get("index_digest") == image["digest"] and record.get("platform") == platform
             and record.get("digest") == measured["digest"], f"{subject} assessment identifies a different image")
    _require(record.get("sboms") == {ref: evidence[ref] for ref in image["sboms"][platform]},
             f"{subject} SBOM differs from assessment")
    _require(scans and record.get("scans") == {ref: evidence[ref] for ref in scans},
             f"{subject} scan reports missing or different from assessment")
    _require(record.get("status") == "completed", f"{subject} scan incomplete")
    for severity in ("high", "critical"):
        count = record.get(severity)
        _require(type(count) is int and count >= 0, f"{subject} needs a measured {severity} count")
        if name in ("factory", "intake", "cube_template"):
            _require(count == 0, f"{subject} has {severity} findings")


def _verify_candidate(root, inventory, manifest, directory, assets, release, expected_distribution, expected_run_id):
    _require((manifest["baseline_release"], manifest["baseline_commit"]) == BASELINE
             and inventory["baseline"] == BASELINE[1], "the 1.0.0 baseline must be the exact rc.5 commit")
    distribution = manifest["distribution"]
    _require(distribution == release["release"] == expected_distribution
             and re.fullmatch(r"v1\.0\.0-rc\.[1-9][0-9]*", distribution) and int(distribution.split(".")[-1]) > 5
             and manifest["commit"] != BASELINE[1], "expected a frozen 1.0.0 candidate after rc.5")
    _require(expected_run_id == manifest["candidate_run_id"] and re.fullmatch(r"[1-9][0-9]*", expected_run_id),
             "wrong or missing candidate Release run")
    _require(sorted(release["targets"]) == sorted(p.replace("_", "/") for p in PLATFORMS),
             "wrong release platform set")
    # Bind the original RC checksum index as well as each file it names.
    checksums = (assets / "checksums.txt").read_text().splitlines()
    _require(sorted(checksums) == sorted(f"{digest}  {name}" for name, digest in manifest["artifacts"].items()
                                         if name != "checksums.txt"), "release checksum index mismatch")
    _require(set(inventory["images"]) == {"factory", "intake", "cube_template", "cube", "temporal", "postgresql"},
             "incomplete image inventory")
    evidence = manifest["evidence"]
    used = set()

    def claim(refs, kind):
        _require(isinstance(refs, list) and refs, f"missing {kind} evidence")
        for ref in refs:
            _require(ref in evidence and evidence[ref] not in used, f"missing or reused evidence for {kind}")
            used.add(evidence[ref])

    for collection, names in (("gates", GATES), ("supporting", SUPPORTING)):
        for kind in names:
            item = manifest[collection][kind]
            _require(item.get("status") == "passed", f"{kind} has not passed")
            refs = item["evidence"]
            claim(refs, kind)
            if kind not in ("performance", "soak_24h"):
                record = json.loads((directory / refs[0]).read_text())
                _require(record.get("schema") == "esf-qualification-record/v1" and record.get("kind") == kind
                         and record.get("distribution") == distribution and record.get("commit") == manifest["commit"]
                         and _text(record.get("observations")), f"missing candidate-specific observations for {kind}")
                if kind == "independent_review":
                    _require(record.get("reviewer") == item["reviewer"] and record.get("verdict") == item["status"]
                             and record.get("reviewed_evidence_sha256") == item["reviewed_evidence_sha256"],
                             "independent assessment does not confirm the reviewer, verdict and evidence index")
    for name in inventory["images"]:
        image = manifest["images"][name]
        for platform in ("linux/amd64",) if name == "cube_template" else IMAGE_PLATFORMS:
            claim(image["sboms"][platform], f"{name} {platform} SBOM")
            claim(image["platforms"][platform]["security_evidence"], f"{name} {platform} scan")
            _verify_image_assessment(name, platform, image, directory, evidence)
    _require(len(used) == len(evidence), "unassigned evidence file")
    _require({str(p.relative_to(directory)) for p in (directory / "evidence").rglob("*") if not p.is_dir()}
             == set(evidence), "evidence directory differs from the manifest")
    review = manifest["supporting"]["independent_review"]
    # The reviewer signs off on the input index, which excludes their own report.
    reviewed = {ref: checksum for ref, checksum in evidence.items() if ref not in review["evidence"]}
    index = json.dumps(reviewed, sort_keys=True, separators=(",", ":")).encode()
    _require(_text(review["reviewer"]) and review["reviewed_evidence_sha256"] == hashlib.sha256(index).hexdigest(),
             "independent review does not cover the evidence index")
    _verify_exceptions(root, manifest["supporting"]["exceptions"]["records"])
    verify_measurements(manifest["gates"], directory, BASELINE, (distribution, manifest["commit"]))


def verify_qualification(root: Path, inventory: dict, manifest_path: Path,
                         artifact_dir: Path | None = None, *, expected_distribution: str | None = None,
                         expected_run_id: str | None = None) -> list[str]:
    issues = []

    def require(condition, message):
        if not condition:
            issues.append(message)

    try:
        manifest_path = manifest_path.resolve(strict=True)
        manifest = json.loads(manifest_path.read_text())
        assets = (artifact_dir or manifest_path.parent).resolve(strict=True)
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        require(not subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=normal"], cwd=root, text=True).strip(),
                "qualification source checkout is not clean")
        require(manifest.get("schema") == "esf-qualification/v1", "unsupported qualification schema")
        require(manifest.get("release") == inventory["release"], "qualification release mismatch")
        candidate = inventory["release"] == "v1.0.0"
        # A final release is qualified against an RC of the same product
        # generation. A historical baseline such as 0.5.0 is not accepted.
        baseline = manifest.get("baseline_release", "")
        require(isinstance(baseline, str) and re.fullmatch(
                    re.escape(inventory["release"]) + r"-rc\.[1-9][0-9]*", baseline),
                "qualification baseline must be an RC of this release")
        require(manifest.get("commit") == commit, "qualification source commit mismatch")
        require(manifest.get("inventory_sha256") == sha256(root / "release/inventory.json"),
                "qualification inventory checksum mismatch")

        def check_files(entries, directory, kind):
            require(isinstance(entries, dict) and bool(entries), f"{kind} checksums are missing")
            verified = set()
            if not isinstance(entries, dict):
                return verified
            for name, checksum in entries.items():
                if (not isinstance(name, str) or not name or "\\" in name
                        or Path(name).is_absolute() or ".." in Path(name).parts or str(Path(name)) != name
                        or (kind == "evidence" and not name.startswith("evidence/"))
                        or not isinstance(checksum, str) or not SHA256.fullmatch(checksum)):
                    issues.append(f"invalid {kind} checksum entry")
                    continue
                original = directory / name
                path = original.resolve(strict=True)
                if (not path.is_relative_to(directory) or not path.is_file()
                        or any(part.is_symlink() for part in (original, *original.parents))):
                    issues.append(f"{kind} file escapes its directory: {name}")
                    continue
                if sha256(path) != checksum:
                    issues.append(f"{kind} checksum mismatch: {name}")
                    continue
                verified.add(name)
            return verified

        artifacts = check_files(manifest.get("artifacts"), assets, "artifact")
        release_manifest = json.loads((assets / "release-manifest.json").read_text())
        require(release_manifest.get("commit") == commit, "release assets source commit mismatch")
        require(release_manifest.get("binary_release") == inventory["release"], "release assets binary version mismatch")
        distribution = release_manifest.get("release", "")
        require(distribution == inventory["release"] or
                re.fullmatch(re.escape(inventory["release"]) + r"-rc\.[1-9][0-9]*", distribution),
                "release assets distribution version mismatch")
        expected = {f"esf_factory_{distribution.removeprefix('v')}_{platform}.tar.gz"
                    for platform in PLATFORMS}
        expected.update(("release-manifest.json", "dependency-inventory.json", "sbom.cdx.json", "checksums.txt"))
        require(expected <= artifacts, "qualification does not bind the complete release set")
        if candidate:
            require(artifacts == expected, "qualification must bind exactly the eight original RC assets")
        require((assets / "dependency-inventory.json").read_bytes() ==
                (root / "release/inventory.json").read_bytes(), "release assets inventory mismatch")

        evidence = check_files(manifest.get("evidence"), manifest_path.parent, "evidence")
        def verified_refs(refs):
            return isinstance(refs, list) and bool(refs) and all(isinstance(ref, str) and ref in evidence for ref in refs)
        gates = manifest.get("gates", {})
        require(isinstance(gates, dict), "qualification gates are missing")
        for name in GATES:
            gate = gates.get(name, {}) if isinstance(gates, dict) else {}
            require(isinstance(gate, dict) and gate.get("status") == "passed", f"qualification {name} is not passed")
            refs = gate.get("evidence", []) if isinstance(gate, dict) else []
            require(verified_refs(refs),
                    f"qualification {name} has no verified evidence")

        # Older releases recorded aggregate summaries only. The 1.0.0 gate
        # below validates each summary against the checksummed observations.
        for target in (() if candidate else TARGETS):
            soak = gates.get("soak_24h", {}).get("targets", {}).get(target, {})
            duration = soak.get("duration_seconds", 0)
            require(isinstance(duration, (int, float)) and not isinstance(duration, bool)
                    and math.isfinite(duration) and duration >= 86400,
                    f"{target} soak is shorter than 24 hours")
            require(soak.get("unexpected_failures") == 0 and soak.get("unreconciled_sandboxes") == 0,
                    f"{target} soak has failures or missing cleanup evidence")
            trials = gates.get("performance", {}).get("targets", {}).get(target, {})
            for concurrency in ("1", "4", "8"):
                trial = trials.get(concurrency, {})
                require(type(trial.get("batches")) is int and trial["batches"] >= 30,
                        f"{target} concurrency {concurrency} needs 30 batches")
                require(trial.get("unexpected_failures") == 0 and trial.get("unreconciled_sandboxes") == 0,
                        f"{target} concurrency {concurrency} has failures or missing cleanup evidence")
                for metric in ("p95_duration_seconds", "peak_worker_rss_bytes"):
                    before, after = trial.get("baseline_" + metric), trial.get("candidate_" + metric)
                    valid = all(isinstance(v, (int, float)) and not isinstance(v, bool) and
                                math.isfinite(v) and v > 0 for v in (before, after))
                    require(valid and after <= before * 1.20,
                            f"{target} concurrency {concurrency} {metric} is missing or regressed by more than 20%")

        images = manifest.get("images", {})
        for name in inventory["images"]:
            image = images.get(name, {})
            digest = image.get("digest", "")
            require(isinstance(digest, str) and digest.startswith("sha256:") and SHA256.fullmatch(digest[7:]),
                    f"image {name} has no qualified digest")
            platforms = ("linux/amd64",) if name == "cube_template" else IMAGE_PLATFORMS
            for platform in platforms:
                refs = image.get("sboms", {}).get(platform, [])
                require(verified_refs(refs),
                        f"image {name} {platform} has no verified SBOM")
                measured = image.get("platforms", {}).get(platform, {})
                platform_digest = measured.get("digest", "")
                require(isinstance(platform_digest, str) and platform_digest.startswith("sha256:")
                        and SHA256.fullmatch(platform_digest[7:]),
                        f"image {name} {platform} has no manifest digest")
                require(verified_refs(measured.get("security_evidence")),
                        f"image {name} {platform} has no verified vulnerability assessment")
        template = manifest.get("template", {})
        require(bool(template.get("id")) and SHA256.fullmatch(template.get("sha256", "")),
                "qualified template identity is missing")
        require(template.get("recipe_sha256") == inventory["templates"]["recipe_sha256"],
                "qualified template recipe mismatch")
        require(manifest.get("transitive_licenses") == "reviewed", "transitive licenses are not reviewed")
        if candidate and not issues:
            _verify_candidate(root, inventory, manifest, manifest_path.parent, assets,
                              release_manifest, expected_distribution, expected_run_id)
    except (ValueError, KeyError) as exc:
        issues.append(f"cannot verify qualification manifest: {exc}")
    except (OSError, TypeError, AttributeError, OverflowError, subprocess.SubprocessError) as exc:
        issues.append(f"cannot verify qualification manifest: {type(exc).__name__}")
    return issues
