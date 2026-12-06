#!/usr/bin/env bash
set -euo pipefail

if [[ $(uname -s)/$(uname -m) != Linux/x86_64 ]]; then
  echo 'the current agent inventory only qualifies Linux/amd64' >&2
  exit 2
fi
command -v npm >/dev/null || { echo 'npm is required' >&2; exit 2; }
command -v curl >/dev/null || { echo 'curl is required' >&2; exit 2; }
python3 scripts/verify-release-inventory.py
mapfile -t agent_versions < <(python3 -c '
import json
dependencies = json.load(open("release/inventory.json"))["dependencies"]
prime = dependencies["prime_agent"]
print(dependencies["opencode"]["version"])
print(prime["release"])
print(prime["linux_amd64_archive"])
print(prime["linux_amd64_archive_sha256"])
print(prime["linux_amd64_binary_sha256"])
')
opencode_version=${agent_versions[0]}
prime_version=${agent_versions[1]}
prime_archive=${agent_versions[2]}
prime_archive_sha256=${agent_versions[3]}
prime_binary_sha256=${agent_versions[4]}
[[ $opencode_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $prime_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'invalid agent inventory versions' >&2; exit 2; }
[[ $prime_archive_sha256 =~ ^[0-9a-f]{64}$ && $prime_binary_sha256 =~ ^[0-9a-f]{64}$ ]] || { echo 'invalid prime-agent inventory digests' >&2; exit 2; }

install_dir=${1:-/opt/esf/agents}
prime_stage="$install_dir/.prime-agent.new.$$"
prime_backup="$install_dir/.prime-agent.old.$$"
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir" "$prime_stage"; if [ -d "$prime_backup" ] && [ ! -d "$install_dir/prime-agent" ]; then mv "$prime_backup" "$install_dir/prime-agent"; fi' EXIT
mkdir -p "$install_dir"

# npm ci verifies the tarball integrity recorded in agents/opencode/package-lock.json.
npm ci --prefix agents/opencode
opencode=agents/opencode/node_modules/@opencode/cli/bin/opencode.exe
python3 scripts/verify-agent-file.py opencode "$opencode"

# The prime-agent release archive is a Rust build whose payload extracts flat.
# It contains the runner, prime-agent-runtime/, the bundled model catalog, and
# skills. Verify the archive before extracting, then verify the extracted
# runner binary against the same inventory.
prime_base="https://pub-728493de92a943e2a9b2d17b4719f318.r2.dev/releases/v${prime_version}/"
curl --fail --location --retry 3 --output "$work_dir/$prime_archive" "${prime_base}${prime_archive}"
echo "$prime_archive_sha256  $work_dir/$prime_archive" | sha256sum -c -

rm -rf "$prime_stage"
mkdir -p "$prime_stage"
tar -xzf "$work_dir/$prime_archive" -C "$prime_stage"
(
  cd "$prime_stage"
  echo "$prime_binary_sha256  prime-agent" | sha256sum -c -
)
chmod 0755 "$prime_stage/prime-agent"
rm -rf "$prime_backup"
if [ -d "$install_dir/prime-agent" ]; then
  mv "$install_dir/prime-agent" "$prime_backup"
fi
mv "$prime_stage" "$install_dir/prime-agent"
rm -rf "$prime_backup"

install -m 0755 "$opencode" "$install_dir/.opencode2.new"
mv -f "$install_dir/.opencode2.new" "$install_dir/opencode2"
printf 'installed verified OpenCode %s and Prime %s in %s\n' "$opencode_version" "$prime_version" "$install_dir"
