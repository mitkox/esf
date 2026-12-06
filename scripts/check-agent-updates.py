#!/usr/bin/env python3
"""Report upstream agent releases needing compatibility review as warnings."""

import json
import os
from pathlib import Path
import sys
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
PRIME_RELEASE_BASE = "https://pub-728493de92a943e2a9b2d17b4719f318.r2.dev"


def get_json(url):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "esf-agent-update-check"})
    with urlopen(request, timeout=20) as response:
        return json.load(response)


def get_text(url):
    request = Request(url, headers={"Accept": "text/plain", "User-Agent": "esf-agent-update-check"})
    with urlopen(request, timeout=20) as response:
        return response.read().decode()


def main():
    inventory = json.loads((ROOT / "release/inventory.json").read_text())["dependencies"]
    prime = inventory["prime_agent"]
    actual = {
        "Prime Agent": get_json(f"{PRIME_RELEASE_BASE}/latest.json")["version"].lstrip("v"),
        "OpenCode V2": get_json("https://registry.npmjs.org/%40opencode%2Fcli")["dist-tags"]["latest"],
    }
    pinned = {"Prime Agent": prime["release"], "OpenCode V2": inventory["opencode"]["version"]}
    changed = False
    for agent, version in actual.items():
        print(f"{agent}: pinned {pinned[agent]}, upstream {version}")
        if version != pinned[agent]:
            changed = True
    published = {}
    for line in get_text(f"{PRIME_RELEASE_BASE}/releases/v{prime['release']}/SHA256SUMS").splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, filename = parts
        filename = filename.lstrip("*").removeprefix("./")
        published[filename] = digest
    if published.get(prime["linux_amd64_archive"]) != prime["linux_amd64_archive_sha256"]:
        print(
            "::warning title=Prime Agent archive digest mismatch::the release feed "
            f"does not publish the pinned digest for {prime['linux_amd64_archive']}"
        )
        changed = True
    else:
        print(f"Prime Agent: pinned archive digest matches releases/v{prime['release']}/SHA256SUMS")
    if changed:
        message = (
            "An upstream agent release needs compatibility review and new hashes; "
            "qualified pins were left unchanged. See the step log for version details."
        )
        print(f"::warning title=Agent update needs qualification::{message}")
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as summary:
                summary.write(
                    "### Agent update needs qualification\n\n"
                    f"{message}\n"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
