"""Fetch only candidate-bound GitHub artifacts and reviewed qualification data."""

import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import urlopen
import zipfile

from release_qualification import PLATFORMS, sha256

ARTIFACTS = {
    "release": "esf-release-assets",
    "qualification-evidence": "esf-qualification-evidence",
    "qualification": "esf-qualification",
}


def check_run(run, repo, sha, tag, run_id, workflow):
    expected = dict(id=int(run_id), status="completed", conclusion="success",
                    path=f".github/workflows/{workflow}.yml", event="workflow_dispatch",
                    head_branch=tag, head_sha=sha)
    if run["repository"]["full_name"] != repo or any(run.get(k) != v for k, v in expected.items()):
        raise ValueError(f"{run_id} is not a successful {workflow} dispatch for {repo} at {tag} ({sha})")


def unpack_artifact(content, digest, directory):
    if digest != "sha256:" + hashlib.sha256(content).hexdigest():
        raise ValueError("workflow artifact checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        for entry in archive.infolist():
            name = Path(entry.filename)
            if name.is_absolute() or ".." in name.parts or "\\" in entry.filename:
                raise ValueError("invalid artifact path")
            if entry.is_dir():
                continue
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(archive.read(entry))


def compare_assets(dispatch, published, tag):
    expected = {f"esf_factory_{tag[1:]}_{platform}.tar.gz" for platform in PLATFORMS}
    expected.update(("release-manifest.json", "dependency-inventory.json", "sbom.cdx.json", "checksums.txt"))
    for directory in (dispatch, published):
        if {path.name for path in directory.iterdir()} != expected:
            raise ValueError(f"expected exactly the eight release assets for {tag}")
    for name in sorted(expected):
        if sha256(dispatch / name) != sha256(published / name):
            raise ValueError(f"published candidate differs from the dispatch: {name}")


def api(repo, path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}"]))


def download(repo, sha, run_id, workflow, directory, tag=None):
    if not re.fullmatch(r"[1-9][0-9]*", run_id):
        raise ValueError(f"invalid {workflow} run ID")
    run_path = f"actions/runs/{run_id}"
    run = api(repo, run_path)
    if tag is None:
        tag = run["head_branch"]
    if not re.fullmatch(r"v1\.0\.0-rc\.[1-9][0-9]*", tag):
        raise ValueError("qualification requires a 1.0.0 RC tag")
    check_run(run, repo, sha, tag, run_id, workflow)
    name = ARTIFACTS[workflow]
    matches = [a for a in api(repo, f"{run_path}/artifacts?name={name}")["artifacts"] if a["name"] == name]
    if len(matches) != 1 or matches[0]["expired"] or matches[0]["workflow_run"]["id"] != int(run_id):
        raise ValueError(f"{run_id} does not retain one current {name} artifact")
    artifact = matches[0]
    print(f"{workflow} run {run_id}, artifact {artifact['id']}, {artifact['digest']}")
    content = subprocess.check_output(["gh", "api", f"repos/{repo}/actions/artifacts/{artifact['id']}/zip"])
    unpack_artifact(content, artifact["digest"], directory)
    return tag


def import_reviewed_data(repo, commit, directory):
    # Read regular blobs by object ID. No checkout, filters, hooks or imports
    # from the data commit. Only the manifest and files it references can ship.
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("a full reviewed evidence commit SHA is required")
    tree = api(repo, f"git/commits/{commit}")["tree"]["sha"]
    listing = api(repo, f"git/trees/{tree}?recursive=1")
    if listing["truncated"]:
        raise ValueError("incomplete evidence tree")
    blobs = {e["path"]: e["sha"] for e in listing["tree"] if e["type"] == "blob" and e["mode"] == "100644"}

    def fetch(name):
        blob = api(repo, "git/blobs/" + blobs[name])
        if blob["encoding"] != "base64" or blob["sha"] != blobs[name]:
            raise ValueError("invalid evidence blob")
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(base64.b64decode(blob["content"]))
        return path

    manifest = json.loads(fetch("qualification-manifest.json").read_text())
    for name in manifest["evidence"]:
        if not re.fullmatch(r"evidence/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*", name):
            raise ValueError("invalid evidence filename")
        fetch(name)
    print(f"Imported reviewed evidence commit {commit}, tree {tree}")


def attest(path, workflow, repo, tag, sha, *options):
    subprocess.run(["gh", "attestation", "verify", str(path), "-R", repo,
                    "--signer-workflow", f"{repo}/.github/workflows/{workflow}.yml",
                    "--source-ref", "refs/tags/" + tag, "--source-digest", sha, *options], check=True)


def pypi(project):
    with urlopen(f"https://pypi.org/pypi/{project}/json", timeout=30) as response:
        return json.load(response)


def recheck_exceptions(fetch, today):
    from check_python_audit import ALLOWED, audit_issues

    dependencies = []
    for name, version in ALLOWED:
        metadata = fetch(f"{name}/{version}")
        findings = [dict(id=v["id"], fix_versions=v["fixed_in"]) for v in metadata["vulnerabilities"]
                    if not v["withdrawn"]]
        dependencies.append(dict(name=name, version=metadata["info"]["version"], vulns=findings))
    issues = audit_issues(dependencies, today, fetch("orjson")["info"]["version"])
    if issues:
        raise ValueError(", ".join(issues))


def main(mode):
    env = os.environ
    recheck_exceptions(pypi, datetime.now(timezone.utc).date())
    repo, sha = env["GITHUB_REPOSITORY"], env["GITHUB_SHA"]
    assets, companion = Path(env["ASSET_DIR"]), Path(env["QUALIFICATION_DIR"])
    tag = download(repo, sha, env["CANDIDATE_RUN_ID"], "release", assets,
                   None if mode == "promote" else env["GITHUB_REF_NAME"])
    if mode != "promote" and env["GITHUB_REF"] != "refs/tags/" + tag:
        raise ValueError("dispatch the trusted workflow at the candidate tag")
    manifest = companion / "qualification-manifest.json"
    if mode == "import":
        import_reviewed_data(repo, env["EVIDENCE_COMMIT"], companion)
    elif mode == "attest":
        download(repo, sha, env["EVIDENCE_RUN_ID"], "qualification-evidence", companion, tag)
    elif mode == "promote":
        download(repo, sha, env["QUALIFICATION_RUN_ID"], "qualification", companion, tag)
        attest(manifest, "qualification", repo, tag, sha)
    else:
        raise ValueError("unknown qualification step")
    release = api(repo, "releases/tags/" + tag)
    if release["draft"] or not release["prerelease"] or release["tag_name"] != tag:
        raise ValueError("the candidate must be a published prerelease")
    with tempfile.TemporaryDirectory() as public:
        subprocess.run(["gh", "release", "download", tag, "-R", repo, "--dir", public], check=True)
        compare_assets(assets, Path(public), tag)
    for path in sorted(assets.iterdir()):
        attest(path, "release", repo, tag, sha)
        if path.name.endswith(".tar.gz"):
            attest(path, "release", repo, tag, sha, "--predicate-type", "https://cyclonedx.org/bom")
    subprocess.run([sys.executable, "scripts/verify-release-inventory.py", "--require-qualified",
                    "--qualification-manifest", str(manifest), "--artifact-dir", str(assets),
                    "--distribution", tag, "--candidate-run-id", env["CANDIDATE_RUN_ID"]], check=True)
    if mode == "promote":
        subprocess.run([sys.executable, "scripts/promote-release.py", tag, env["RELEASE_VERSION"],
                        str(assets), "dist", str(manifest)], check=True,
                       env={**env, "ESF_PROMOTION_RUN_ID": env["CANDIDATE_RUN_ID"]})


if __name__ == "__main__":
    main(sys.argv[1])
