#!/usr/bin/env python3
"""Signing helpers for the lifecycle acceptance demo.

Two contracts are reproduced byte-for-byte so the demo can drive the real
factory binaries with locally generated evidence:

``ci-sign``
    Build one authenticated CI result and its HMAC-SHA256 signature over the
    compact JSON encoding of the result (provider, repository, run_id, commit,
    check_context, conclusion, actor, actor_kind, observed_at). This matches
    ``forge.SignCIResult``.

``teams-request``
    Build the trusted-ingress request document that ``factory teams decision``
    verifies. It takes one approval card the factory itself sent to the local
    fake Teams surface and emits the card-action envelope with the exact signed
    action (or a deliberately rejected variant: a bare message, an unlinked
    user, an expired card or a tampered signature). The canonical card-action
    bytes match ``chat.canonicalCardAction``.

Both helpers are stdlib-only and print the path they wrote. No credential is
printed and no network call is made.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timedelta, timezone

CARD_SIGNATURE_PREFIX = "hmac-sha256="
CARD_ACTION_VERSION = 1


def compact_json(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def rfc3339_seconds(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def rfc3339_nano(value: datetime) -> str:
    """Render RFC3339Nano the way Go's time.Time marshal does."""
    value = value.astimezone(timezone.utc)
    base = value.strftime("%Y-%m-%dT%H:%M:%S")
    if value.microsecond == 0:
        return base + "Z"
    fraction = f"{value.microsecond:06d}".rstrip("0")
    return f"{base}.{fraction}Z"


def read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def write_json(path: str, value) -> None:
    data = json.dumps(value, indent=2, sort_keys=True)
    if path == "-":
        print(data)
        return
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(data + "\n")


def ci_sign(args: argparse.Namespace) -> int:
    observed_at = args.observed_at or rfc3339_seconds(datetime.now(timezone.utc))
    result = {
        "provider": args.provider,
        "repository": args.repository,
        "run_id": args.run_id,
        "commit": args.commit,
        "check_context": args.check_context,
        "conclusion": args.conclusion,
        "actor": args.actor,
    }
    if args.actor_kind:
        result["actor_kind"] = args.actor_kind
    result["observed_at"] = observed_at
    key = read_secret(args.key_file)
    if len(key) < 32 or any(character.isspace() for character in key):
        print("ci-sign: key file must contain at least 32 non-whitespace bytes", file=sys.stderr)
        return 2
    signature = hmac.new(key.encode("utf-8"), compact_json(result), hashlib.sha256).hexdigest()
    write_json(args.out, {"result": result, "signature": signature})
    return 0


def canonical_card_action(action: dict) -> bytes:
    binding = action["binding"]
    canonical = {
        "version": action["version"],
        "change_id": binding["change_id"],
        "artifact_digest": binding["artifact_digest"],
        "approved_head": binding["approved_head"],
        "spec_hash": binding.get("spec_hash", ""),
        "policy_digest": binding["policy_digest"],
        "deployment_target": binding.get("deployment_target", ""),
        "decision": action["decision"],
        "nonce": action["nonce"],
        "issued_at": rfc3339_nano(_parse_time(action["issued_at"])),
        "expires_at": rfc3339_nano(_parse_time(action["expires_at"])),
    }
    return compact_json(canonical)


def _parse_time(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def sign_card_action(key: str, action: dict) -> str:
    mac = hmac.new(key.encode("utf-8"), canonical_card_action(action), hashlib.sha256)
    return CARD_SIGNATURE_PREFIX + mac.hexdigest()


def load_card(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    if isinstance(document, dict) and "cards" in document:
        cards = document["cards"]
        if not cards:
            raise SystemExit("teams-request: no card in the document")
        document = cards[-1]
    if not isinstance(document, dict):
        raise SystemExit("teams-request: the card document is not an object")
    return document


def extract_action(card: dict, decision: str) -> dict:
    actions = []
    for attachment in card.get("attachments", []):
        content = attachment.get("content", {})
        actions.extend(content.get("actions", []))
    for action in actions:
        data = action.get("data")
        if isinstance(data, dict) and data.get("decision") == decision:
            return json.loads(json.dumps(data))
    raise SystemExit(f"teams-request: the card has no signed {decision!r} action")


def teams_request(args: argparse.Namespace) -> int:
    card = load_card(args.card_file)
    action = extract_action(card, args.decision)
    key = read_secret(args.key_file)
    now = datetime.now(timezone.utc)
    mutation = args.mutation

    if mutation == "expired":
        action["issued_at"] = rfc3339_nano(now - timedelta(minutes=20))
        action["expires_at"] = rfc3339_nano(now - timedelta(minutes=10))
        action["signature"] = sign_card_action(key, action)
    elif mutation == "bad-signature":
        signature = action.get("signature", "")
        replacement = "0" if not signature.endswith("0") else "1"
        action["signature"] = signature[:-1] + replacement
    elif mutation == "binding-mismatch":
        action["binding"]["approved_head"] = "0" * 40
        action["signature"] = sign_card_action(key, action)
    elif mutation not in {"none", "bare-message", "unlinked-user"}:
        raise SystemExit(f"teams-request: unknown mutation {mutation!r}")

    envelope_type = "message" if mutation == "bare-message" else "card_action"
    user_id = "unlinked-user" if mutation == "unlinked-user" else args.user_id
    envelope = {
        "type": envelope_type,
        "tenant_id": args.tenant_id,
        "from": {
            "id": user_id,
            "name": args.user_name,
            "user_principal_name": args.user_principal_name,
            "account_type": "User",
        },
        "conversation": {"id": args.conversation_id},
        "message_id": args.message_id,
        "action": {"verb": args.decision, "data": action},
    }
    if mutation == "bare-message":
        envelope.pop("action", None)
    request = {
        "method": "POST",
        "path": "/api/teams/action",
        "headers": {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + read_secret(args.inbound_token_file),
        },
        "body": envelope,
    }
    write_json(args.out, request)
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    ci = sub.add_parser("ci-sign", help="emit one signed CI result document")
    ci.add_argument("--key-file", required=True)
    ci.add_argument("--provider", default="github-actions")
    ci.add_argument("--repository", required=True)
    ci.add_argument("--run-id", required=True)
    ci.add_argument("--commit", required=True)
    ci.add_argument("--check-context", default="esf/verified")
    ci.add_argument("--conclusion", default="success")
    ci.add_argument("--actor", default="ci-bot")
    ci.add_argument("--actor-kind", default="Bot")
    ci.add_argument("--observed-at", default="")
    ci.add_argument("--out", default="-")
    ci.set_defaults(func=ci_sign)

    teams = sub.add_parser("teams-request", help="emit one signed Teams card-action request document")
    teams.add_argument("--card-file", required=True,
                       help="card JSON (a single card, or the /__admin/cards document)")
    teams.add_argument("--key-file", required=True, help="Teams card signing key")
    teams.add_argument("--inbound-token-file", required=True)
    teams.add_argument("--tenant-id", required=True)
    teams.add_argument("--user-id", required=True)
    teams.add_argument("--user-name", default="Demo Reviewer")
    teams.add_argument("--user-principal-name", default="reviewer@example.test")
    teams.add_argument("--conversation-id", required=True)
    teams.add_argument("--message-id", default="msg-local")
    teams.add_argument("--decision", choices=["approve", "reject"], default="approve")
    teams.add_argument("--mutation", default="none",
                       choices=["none", "bare-message", "unlinked-user", "expired",
                                "bad-signature", "binding-mismatch"])
    teams.add_argument("--out", default="-")
    teams.set_defaults(func=teams_request)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
