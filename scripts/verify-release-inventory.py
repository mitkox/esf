#!/usr/bin/env python3
"""Check pinned inputs and the requested distribution or deployment gate."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

from release_qualification import verify_qualification

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    gate = parser.add_mutually_exclusive_group()
    gate.add_argument("--require-preview", action="store_true")
    gate.add_argument("--require-qualified", action="store_true")
    parser.add_argument("--qualification-manifest", type=Path)
    parser.add_argument("--artifact-dir", type=Path)
    parser.add_argument("--distribution", help="expected immutable candidate tag")
    parser.add_argument("--candidate-run-id", help="unpublished Release workflow run")
    args = parser.parse_args()
    inventory = json.loads((ROOT / "release/inventory.json").read_text())
    embedded_inventory = ROOT / "internal/releaseinfo/inventory.json"
    dependencies = inventory["dependencies"]
    mod = (ROOT / "go.mod").read_text()
    npm_agent = json.loads((ROOT / "agents/opencode/package-lock.json").read_text())["packages"]
    python = tomllib.loads((ROOT / "uv.lock").read_text())
    example = tomllib.loads((ROOT / "internal/factory/example.toml").read_text())
    template = (ROOT / "deploy/cube/Dockerfile").read_text()
    issues = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            issues.append(message)

    require(embedded_inventory.exists() and embedded_inventory.read_bytes() == (ROOT / "release/inventory.json").read_bytes(), "embedded factory inventory differs from release inventory")
    version = inventory["release"].removeprefix("v")
    root_python = tomllib.loads((ROOT / "pyproject.toml").read_text())
    require(root_python["project"]["version"] == version, "root Python version differs from inventory")
    require(next((p.get("version") for p in python["package"] if p["name"] == "esf-optional-tools"), None) == version,
            "root Python lock version differs from inventory")
    require(re.search(rf'(?m)^var Version\s*=\s*"{re.escape(version)}"', (ROOT / "internal/factory/config.go").read_text()) is not None,
            "factory default version differs from inventory")
    chart = (ROOT / "deploy/helm/esf/Chart.yaml").read_text()
    require(re.search(rf'(?m)^version: {re.escape(version)}$', chart) is not None and
            re.search(rf'(?m)^appVersion: "{re.escape(version)}"$', chart) is not None,
            "Helm chart versions differ from inventory")
    for dockerfile in ("runtime", "intake"):
        require(f"ARG ESF_VERSION={version}" in (ROOT / f"deploy/images/Dockerfile.{dockerfile}").read_text(),
                f"{dockerfile} image version differs from inventory")

    require(re.search(rf"(?m)^go {re.escape(inventory['toolchains']['go'])}$", mod) is not None, "Go toolchain does not match inventory")
    require(dependencies["cubesandbox"]["go_sdk"] in mod, "Cube SDK does not match inventory")
    require(example["cube"].get("version") == dependencies["cubesandbox"]["release"], "example Cube version differs from inventory")
    for module, version in (("google.golang.org/grpc", "grpc"), ("go.opentelemetry.io/otel", "otel"), ("golang.org/x/net", "x_net")):
        require(re.search(rf"(?m)^\s*{re.escape(module)} v{re.escape(dependencies[version])}(?:\s|$)", mod) is not None, f"{module} does not match inventory")
    for module, key in (("go.temporal.io/sdk", "go_sdk"), ("go.temporal.io/api", "api")):
        require(re.search(rf"(?m)^\s*{re.escape(module)} v{re.escape(dependencies['temporal'][key])}(?:\s|$)", mod) is not None,
                f"{module} does not match inventory")
    mise = tomllib.loads((ROOT / ".mise.toml").read_text())["tools"]
    for tool, key in (("go", "go"), ("node", "node"), ("python", "python_optional"), ("uv", "uv")):
        require(mise[tool] == inventory["toolchains"][key], f"mise {tool} differs from inventory")
    for workflow in ("ci", "images", "release"):
        source = (ROOT / f".github/workflows/{workflow}.yml").read_text()
        versions = re.findall(r"(?m)^\s+go-version: (\S+)", source)
        require(versions and set(versions) == {inventory["toolchains"]["go"]},
                f"{workflow} Go toolchain differs from inventory")
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    require(f"node-version: {inventory['toolchains']['node']}" in ci, "CI Node differs from inventory")
    require(f"@v{inventory['security_tools']['govulncheck']}" in ci, "CI vulnerability scanner differs from inventory")
    require(f"@v{inventory['security_tools']['gitleaks']}" in ci, "CI secret scanner differs from inventory")
    for name, bases in (("runtime", ("go", "runtime")), ("intake", ("go", "python", "intake_runtime"))):
        source = (ROOT / f"deploy/images/Dockerfile.{name}").read_text()
        for base in bases:
            require(inventory["build_bases"][base] in source, f"{name} {base} base differs from inventory")
    intake = (ROOT / "deploy/images/Dockerfile.intake").read_text()
    require(f"uv=={inventory['toolchains']['uv']}" in intake, "intake uv differs from inventory")
    makefile = (ROOT / "Makefile").read_text()
    python_pin = inventory["toolchains"]["python_optional"]
    require((ROOT / ".python-version").read_text().strip() == python_pin,
            "local Python version differs from inventory")
    require(f"PYTHON_VERSION ?= {python_pin}" in makefile and
            re.search(r"sys\.version_info.*\$\(PYTHON_VERSION\)", makefile), "Makefile Python differs from inventory")
    require(f"uv python install {python_pin} " in intake and f"uv sync --locked --python {python_pin} " in intake and
            f"sys.version_info[:3] == ({python_pin.replace('.', ',')})" in intake, "intake Python differs from inventory")
    catalog = "deploy/images/python-downloads.json"
    require(f"UV_PYTHON_DOWNLOADS_JSON_URL: {catalog}" in ci and f"uv python install {python_pin}" in ci and
            f"COPY {catalog} /opt/esf/python-downloads.json" in intake and
            "UV_PYTHON_DOWNLOADS_JSON_URL=/opt/esf/python-downloads.json uv python install" in intake,
            "CI and intake must use the pinned Python downloads")
    downloads = json.loads((ROOT / catalog).read_text())
    for arch in ("x86_64", "aarch64"):
        entry = downloads.get(f"cpython-{python_pin}-linux-{arch}-gnu", {})
        build = entry.get("build", "")
        url = (f"https://github.com/astral-sh/python-build-standalone/releases/download/{build}/"
               f"cpython-{python_pin}%2B{build}-{arch}-unknown-linux-gnu-install_only_stripped.tar.gz")
        require(entry.get("arch", {}).get("family") == arch and
                ".".join(str(entry.get(k)) for k in ("major", "minor", "patch")) == python_pin and
                re.fullmatch(r"[0-9]{8}", build) is not None and entry.get("url") == url and
                re.fullmatch(r"[a-f0-9]{64}", entry.get("sha256", "")) is not None,
                f"missing or invalid Python download for {arch}")
    temporal_env = dict(line.split("=", 1) for line in (ROOT / "deployments/dev/temporal/.env.example").read_text().splitlines()
                        if line and not line.startswith("#") and "=" in line)
    for variable, key in (("TEMPORAL_VERSION", "server"), ("TEMPORAL_ADMINTOOLS_VERSION", "admin_tools"), ("TEMPORAL_UI_VERSION", "ui")):
        require(temporal_env[variable] == dependencies["temporal"][key], f"{variable} differs from inventory")
    require(temporal_env["POSTGRESQL_VERSION"] == dependencies["postgresql"] + "-alpine", "PostgreSQL differs from inventory")
    compose = (ROOT / "deployments/dev/temporal/docker-compose.yaml").read_text()
    require("${POSTGRESQL_DATA_VOLUME:?" in compose, "PostgreSQL volume must be selected explicitly before migration")
    if int(dependencies["postgresql"].split(".")[0]) >= 18:
        require("temporal-postgresql-data:/var/lib/postgresql\n" in compose, "PostgreSQL 18+ volume layout differs from recipe")
    opencode = npm_agent.get("node_modules/@opencode/cli", {})
    require(opencode.get("version") == dependencies["opencode"]["version"], "OpenCode version differs from inventory")
    require(opencode.get("integrity") == dependencies["opencode"]["npm_integrity"], "OpenCode package integrity differs from inventory")
    opencode_binary = npm_agent.get("node_modules/" + dependencies["opencode"]["linux_amd64_package"], {})
    require(opencode_binary.get("version") == dependencies["opencode"]["version"], "OpenCode binary package version differs from inventory")
    require(opencode_binary.get("integrity") == dependencies["opencode"]["linux_amd64_npm_integrity"], "OpenCode binary package integrity differs from inventory")
    require("node_modules/" + dependencies["opencode"]["linux_amd64_package"] + "/bin/opencode" in template, "Cube template OpenCode binary variant differs from inventory")
    example_agent = example["harnesses"]["opencode2"]
    require(example_agent.get("binary_sha256") == dependencies["opencode"]["linux_amd64_binary_sha256"], "example OpenCode digest differs from inventory")
    require(example_agent.get("preinstalled") is True, "example OpenCode agent is not template-installed")
    require(example_agent.get("credential_mode") == "cube_egress" and not example_agent.get("pass_env") and not example_agent.get("provider_files"), "example OpenCode credentials are agent-readable")
    require(example_agent.get("packages") == [] and not example_agent.get("catalog_cache"), "example OpenCode installs packages or uploads a catalog on every run")
    require(example["sandbox"].get("base_packages") == [], "example installs sandbox packages on every run")
    for base in ("go", "node", "cube"):
        require(inventory["build_bases"][base] in template, f"Cube template {base} base differs from inventory")
    require(dependencies["opencode"]["linux_amd64_binary_sha256"] in template,
            "Cube template opencode linux_amd64_binary_sha256 differs from inventory")
    envd = dependencies["envd"]
    require(envd["go"] == inventory["toolchains"]["go"], "envd Go version differs from inventory")
    require(re.findall(r"golang.org/x/net@v([\d.]+)", template) == [dependencies["x_net"]],
            "envd x/net differs from inventory")
    require(f'ARG ENVD_BINARY_SHA256={envd["binary_sha256"]}\n' in template,
            "envd digest argument differs from inventory")
    for binary in ("/out/envd", "/usr/bin/envd"):
        require(f"echo '{envd['binary_sha256']}  {binary}' | sha256sum -c -" in template,
                f"envd checksum check for {binary} differs from inventory")
    for field in ("commit", "source_archive_sha256", "binary_sha256"):
        require(envd[field] in template, f"Cube template envd {field} differs from inventory")
    require(hashlib.sha256(template.encode()).hexdigest() == inventory["templates"]["recipe_sha256"], "Cube template recipe differs from inventory")
    prime = dependencies.get("prime_agent", {})
    for field in ("release", "linux_amd64_archive", "linux_amd64_archive_sha256", "linux_amd64_binary_sha256", "license", "qualification"):
        require(bool(prime.get(field)), f"prime_agent {field} is missing from inventory")
    for field in ("linux_amd64_archive_sha256", "linux_amd64_binary_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", str(prime.get(field, ""))) is not None,
                f"prime_agent {field} is not a 64-character hex digest")
    require(prime.get("linux_amd64_archive") == f"prime-agent-{prime.get('release')}-linux-x64.tar.gz",
            "prime_agent archive name differs from its release pin")
    dspy = next((package.get("version") for package in python["package"] if package["name"] == "dspy"), None)
    require(dspy == dependencies["dspy"], "DSPy lock differs from inventory")
    if args.require_preview:
        require(inventory.get("release_profile") == "binary-preview", "binary preview profile is not declared")
        require(inventory["qualification"].get("temporal_replay") == "passed", "Temporal history replay is not qualified")
    if args.require_qualified and inventory.get("qualification_mode") == "companion-manifest":
        require(args.qualification_manifest is not None, "--qualification-manifest is required for production qualification")
    elif args.require_qualified:
        for name, status in inventory["qualification"].items():
            require(status == "passed", f"qualification {name} is {status}")
        for name, value in inventory["images"].items():
            require(isinstance(value, str) and value.startswith("sha256:"), f"image {name} has no digest")
        require(inventory["templates"]["template_sha256"] is not None, "template identity is missing")
        require(inventory["templates"]["cube_template_id"] is not None and inventory["templates"]["qualification"] == "passed", "Cube template is not qualified")
        require(inventory["transitive_licenses"] == "reviewed", "transitive licenses are not reviewed")
    if args.qualification_manifest is not None:
        issues.extend(verify_qualification(
            ROOT, inventory, args.qualification_manifest, args.artifact_dir,
            expected_distribution=args.distribution, expected_run_id=args.candidate_run_id,
        ))
    for issue in issues:
        print(f"inventory: {issue}", file=sys.stderr)
    if issues:
        return 1
    suffix = "; deployment qualification gates passed" if args.require_qualified else "; binary preview gate passed" if args.require_preview else ""
    print("release inventory pins match lockfiles" + suffix)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
