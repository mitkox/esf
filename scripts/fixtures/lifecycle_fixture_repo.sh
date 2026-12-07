#!/usr/bin/env bash
# Materialise the disposable repository the lifecycle acceptance demo uses.
#
# The repository is intentionally tiny and offline: python3 is present in the
# CubeSandbox template, so the deterministic gates need no package installation.
# The conformance agent reads the task text from stdin and applies one of three
# deterministic changes selected by a marker in the task:
#
#   [lifecycle-docs]     append a line to README.md        (docs-only, low tier)
#   [lifecycle-feature]  change greeting.py                (human-approval tier)
#   [lifecycle-high]     change greeting.py + deploy/README.md (high tier)
#
# The gates pass on every variant: the fixture's test asserts the greeting
# starts with "hello" so the demo measures the lifecycle, not gate failure.
#
# Usage: lifecycle_fixture_repo.sh <destination-directory>
set -euo pipefail

DEST="${1:?usage: lifecycle_fixture_repo.sh <destination-directory>}"
if [ -e "${DEST}" ]; then
  echo "fixture destination already exists: ${DEST}" >&2
  exit 1
fi
mkdir -p "${DEST}/deploy" "${DEST}/docs"

cat >"${DEST}/README.md" <<'EOF'
# Lifecycle acceptance fixture

A tiny repository used only by scripts/factory-lifecycle-demo.sh.
EOF

cat >"${DEST}/greeting.py" <<'EOF'
"""Tiny lifecycle fixture: a greeting the conformance agent changes."""


def greeting() -> str:
    """Return the current greeting."""
    return "hello"


if __name__ == "__main__":
    print(greeting())
EOF

cat >"${DEST}/test_greeting.py" <<'EOF'
"""Deterministic gate: the greeting is a hello-family greeting.

The check is deliberately satisfied before and after the fixture change so the
lifecycle acceptance demo measures lifecycle behaviour rather than gate
red/green transitions (the Phase 1 demo owns that proof).
"""

from greeting import greeting


def test_greeting_is_hello_family() -> None:
    actual = greeting()
    assert actual.startswith("hello"), f"expected a hello greeting, got {actual!r}"


if __name__ == "__main__":
    test_greeting_is_hello_family()
    print("tests passed")
EOF

cat >"${DEST}/build.sh" <<'EOF'
#!/bin/sh
# Deterministic "build" gate: the module must import cleanly.
set -eu
python3 -c "import greeting; print('build ok')"
EOF

cat >"${DEST}/test.sh" <<'EOF'
#!/bin/sh
# Deterministic "test" gate.
set -eu
python3 test_greeting.py
EOF

cat >"${DEST}/deploy/README.md" <<'EOF'
# Deployment layout

This file exists so the high-risk fixture variant can touch a built-in
always-human path (`deploy/README.md`), which forces the enforced risk tier to
`high` regardless of the declared work type.
EOF

cat >"${DEST}/docs/notes.md" <<'EOF'
# Notes

Documentation-only changes are the low-risk unattended path.
EOF

cat >"${DEST}/.factory-agent.sh" <<'EOF'
#!/bin/sh
# Deterministic conformance agent for the lifecycle demo.
#
# Contract: read the task on stdin, modify the working tree, exit zero.
# The task carries one marker that selects the variant.
set -eu

TASK="$(cat)"
if [ -z "${TASK}" ]; then
  echo "lifecycle agent: no task provided on stdin" >&2
  exit 2
fi

apply_greeting_change() {
  python3 - <<'PY'
import pathlib
path = pathlib.Path("greeting.py")
source = path.read_text()
updated = source.replace('return "hello"', 'return "hello factory"')
if updated == source:
    raise SystemExit("lifecycle agent: expected greeting not found")
path.write_text(updated)
PY
}

case "${TASK}" in
  *"[lifecycle-docs]"*)
    printf '\nLifecycle demo: documentation-only change.\n' >>README.md
    echo "lifecycle agent: docs variant applied"
    ;;
  *"[lifecycle-feature]"*)
    apply_greeting_change
    echo "lifecycle agent: feature variant applied"
    ;;
  *"[lifecycle-high]"*)
    apply_greeting_change
    printf '\nLifecycle demo: deployment-relevant change.\n' >>deploy/README.md
    echo "lifecycle agent: high variant applied"
    ;;
  *)
    echo "lifecycle agent: task carries no known lifecycle variant marker" >&2
    exit 3
    ;;
esac
exit 0
EOF

chmod +x "${DEST}/build.sh" "${DEST}/test.sh" "${DEST}/.factory-agent.sh"
echo "fixture_repo=${DEST}"
