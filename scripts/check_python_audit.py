"""Evaluate the complete pip-audit result against the release exceptions."""

from datetime import date, datetime, timezone
import json
from pathlib import Path
import sys

# Keep these decisions scoped to the exact package and version reviewed.
ALLOWED = {
    ("diskcache", "5.6.3"): {"PYSEC-2026-2447", "GHSA-w8v5-vhqr-4h9v"},
    ("orjson", "3.13.0"): {"PYSEC-2026-4403", "PYSEC-2026-4404", "PYSEC-2026-4405", "PYSEC-2026-4406"},
}


def audit_issues(dependencies, today, latest_orjson):
    issues = []
    observed = set()
    for package in dependencies:
        if "skip_reason" in package:
            issues.append(f"Skipped dependency: {package['name']}")
            continue
        key = package["name"], package["version"]
        observed.add(key)
        for finding in package["vulns"]:
            if finding["id"] not in ALLOWED.get(key, ()) or finding["fix_versions"]:
                issues.append(f"Uncovered or fixable advisory: {key} {finding['id']}")
    for key in ALLOWED.keys() - observed:
        issues.append(f"Refresh the exception for missing or changed pin: {key}")
    if latest_orjson != "3.13.0" or today >= date(2027, 1, 31):
        issues.append("The orjson exception expired. Review the current release and remove the exception.")
    return issues


if __name__ == "__main__":
    report, metadata = (json.loads(Path(arg).read_text()) for arg in sys.argv[1:])
    dependencies = report["dependencies"]
    for package in dependencies:
        for finding in package.get("vulns", []):
            print(package["name"], package["version"], finding["id"], "fixes", finding["fix_versions"])
    errors = audit_issues(dependencies, datetime.now(timezone.utc).date(), metadata["info"]["version"])
    for error in errors:
        print(error, file=sys.stderr)
    sys.exit(bool(errors))
