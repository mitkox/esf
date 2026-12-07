#!/usr/bin/env python3
"""Local fake providers for the lifecycle acceptance demo.

The script serves three surfaces from one process:

  * a GitHub REST + GraphQL fake that implements only the endpoints the
    lifecycle forge adapter calls (branch create/read, draft pull request
    create/read/update, ready-for-review mutation, statuses, issue comments,
    reviews, collaborator permission and merge);
  * the generic HTTP deploy protocol (POST deploy, POST rollback, GET status)
    including the failure, lost-response and rollback-failure modes;
  * the Microsoft Teams bot connector send endpoint, recording each approval
    card so the demo can feed the exact signed action back through
    ``factory teams decision``.

Every surface binds to explicit loopback addresses, refuses to run with a
non-loopback bind, verifies the configured bearer credentials, and writes a
JSONL request log plus an admin state view under ``--state-dir``. Nothing here
talks to a live provider.

Admin endpoints (loopback only, no credential) are used by the demo script to
drive the scenarios:

  GET  /__admin/state
  GET  /__admin/cards
  POST /__admin/reset          {"keep_deploy": bool}
  POST /__admin/mode           {"deploy": "...", "rollback": "..."}
  POST /__admin/review         {"login": "alice", "state": "APPROVED"}
  POST /__admin/permission     {"login": "alice", "permission": "write"}
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

MAX_BODY_BYTES = 1 << 20
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def now_rfc3339() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_rfc3339nano() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class State:
    """Shared, lock-protected provider state."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.lock = threading.RLock()
        self.args = args
        self.github_token = _read_secret(args.github_token_file)
        self.deploy_token = _read_secret(args.deploy_token_file)
        self.teams_bot_token = _read_secret(args.teams_bot_token_file) if args.teams_bot_token_file else ""
        self.admin_token = _read_secret(args.admin_token_file)
        self.log_path = os.path.join(args.state_dir, "providers-requests.jsonl")
        self._reset_locked(keep_deploy=False)
        self.system_id = 1000

    # ── state helpers ──────────────────────────────────────────────────────
    def _reset_locked(self, keep_deploy: bool) -> None:
        self.branches = {}
        self.pulls = []
        self.reviews = {}
        self.statuses = []
        self.comments = {}
        self.permissions = {"alice": {"permission": "write", "type": "User"},
                            "bob": {"permission": "read", "type": "User"},
                            "esf-factory": {"permission": "write", "type": "User"}}
        self.cards = []
        self.next_pull = 1
        if not keep_deploy:
            self.deploy_mode = "success"
            self.rollback_mode = "success"
            self.deploy_ops = {}
            self.rollback_ops = {}
            # Current deployment is tracked per target so two demo targets do
            # not overwrite each other's baseline.
            self.current_deploy = {}

    def reset(self, keep_deploy: bool) -> None:
        with self.lock:
            self._reset_locked(keep_deploy)

    def log(self, record: dict) -> None:
        with self.lock:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "branches": dict(self.branches),
                "pulls": [dict(pull) for pull in self.pulls],
                "reviews": {str(number): list(reviews) for number, reviews in self.reviews.items()},
                "statuses": [dict(status) for status in self.statuses],
                "comments": {str(number): list(comments) for number, comments in self.comments.items()},
                "permissions": dict(self.permissions),
                "cards": [dict(card) for card in self.cards],
                "deploy": {
                    "mode": self.deploy_mode,
                    "rollback_mode": self.rollback_mode,
                    "operations": {key: dict(value) for key, value in self.deploy_ops.items()},
                    "rollbacks": {key: dict(value) for key, value in self.rollback_ops.items()},
                    "current": {name: dict(value) for name, value in self.current_deploy.items()},
                },
            }

    def pull(self, number: int) -> dict | None:
        for pull in self.pulls:
            if pull["number"] == number:
                return pull
        return None

    def next_id(self) -> int:
        with self.lock:
            self.system_id += 1
            return self.system_id

    def baseline(self) -> dict:
        return {
            "revision": self.args.prior_revision,
            "generation": self.args.prior_generation,
            "health": "healthy",
        }

    def current_for(self, target: str) -> dict:
        with self.lock:
            return dict(self.current_deploy.get(target, self.baseline()))


def _read_secret(path: str | None) -> str:
    if not path:
        return ""
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def _json(handler: BaseHTTPRequestHandler, status: int, payload) -> None:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _read_body(handler: BaseHTTPRequestHandler) -> bytes:
    length = int(handler.headers.get("Content-Length") or 0)
    if length < 0 or length > MAX_BODY_BYTES:
        raise ValueError("body too large")
    return handler.rfile.read(length)


def _bearer_ok(handler: BaseHTTPRequestHandler, expected: str) -> bool:
    header = handler.headers.get("Authorization") or ""
    scheme, _, value = header.partition(" ")
    return scheme.lower() == "bearer" and expected != "" and value.strip() == expected


def _repo_parts(spec: str) -> tuple[str, str]:
    owner, _, name = spec.partition("/")
    return owner, name


class GitHubHandler(BaseHTTPRequestHandler):
    server_version = "esf-fake-github/1"
    protocol_version = "HTTP/1.1"

    state: State

    def log_message(self, fmt: str, *args) -> None:  # noqa: D401 - silence default
        return

    # ── dispatch ───────────────────────────────────────────────────────────
    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_PUT(self):
        self._handle("PUT")

    def _handle(self, method: str) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            body = _read_body(self) if method in {"POST", "PATCH", "PUT"} else b""
        except ValueError:
            _json(self, 413, {"message": "request body too large"})
            return
        self.state.log({"surface": "github", "method": method, "path": path,
                        "query": {key: value for key, value in query.items()},
                        "body_bytes": len(body), "at": now_rfc3339nano()})

        if path.startswith("/__admin/"):
            if not _bearer_ok(self, self.state.admin_token):
                _json(self, 401, {"message": "demo admin token required"})
                return
            self._admin(method, path, body)
            return
        if not _bearer_ok(self, self.state.github_token):
            _json(self, 401, {"message": "Bad credentials"})
            return
        try:
            self._route(method, path, query, body)
        except Exception as exc:  # keep the fake honest about mistakes
            _json(self, 500, {"message": f"fake github error: {exc}"})

    # ── admin ──────────────────────────────────────────────────────────────
    def _admin(self, method: str, path: str, body: bytes) -> None:
        state = self.state
        if path == "/__admin/state" and method == "GET":
            _json(self, 200, state.snapshot())
            return
        if path == "/__admin/cards" and method == "GET":
            with state.lock:
                _json(self, 200, {"cards": state.cards})
            return
        if path == "/__admin/health":
            _json(self, 200, {"status": "ok"})
            return
        payload = {}
        if body:
            payload = json.loads(body.decode("utf-8"))
        if path == "/__admin/reset" and method == "POST":
            state.reset(keep_deploy=bool(payload.get("keep_deploy", False)))
            _json(self, 200, {"status": "reset"})
            return
        if path == "/__admin/mode" and method == "POST":
            with state.lock:
                if "deploy" in payload:
                    state.deploy_mode = str(payload["deploy"])
                if "rollback" in payload:
                    state.rollback_mode = str(payload["rollback"])
            _json(self, 200, {"status": "ok", "deploy": state.deploy_mode,
                              "rollback": state.rollback_mode})
            return
        if path == "/__admin/review" and method == "POST":
            login = str(payload.get("login") or "alice")
            state_value = str(payload.get("state") or "APPROVED")
            with state.lock:
                number = int(payload.get("pull_request") or (state.pulls[-1]["number"] if state.pulls else 1))
                pull = state.pull(number)
                commit = str(payload.get("commit_id") or (pull["head"]["sha"] if pull else ""))
                review = {
                    "id": state.next_id(),
                    "user": {"login": login, "type": "User"},
                    "state": state_value,
                    "commit_id": commit,
                    "submitted_at": str(payload.get("submitted_at") or now_rfc3339()),
                }
                state.reviews.setdefault(number, []).append(review)
            _json(self, 200, {"status": "recorded", "review": review})
            return
        if path == "/__admin/permission" and method == "POST":
            login = str(payload.get("login") or "")
            permission = str(payload.get("permission") or "write")
            kind = str(payload.get("type") or "User")
            if not login:
                _json(self, 400, {"message": "login is required"})
                return
            with state.lock:
                state.permissions[login] = {"permission": permission, "type": kind}
            _json(self, 200, {"status": "ok", "login": login,
                              "permission": permission, "type": kind})
            return
        _json(self, 404, {"message": "Not Found"})

    # ── GitHub REST / GraphQL ──────────────────────────────────────────────
    def _route(self, method: str, path: str, query, body: bytes) -> None:
        state = self.state
        repo = "/repos/%s/%s" % _repo_parts(self.state.args.repo)
        if path == "/graphql" and method == "POST":
            self._graphql(body)
            return
        if not path.startswith(repo):
            _json(self, 404, {"message": "Not Found"})
            return
        suffix = path[len(repo):]

        if suffix.startswith("/git/ref/heads/") and method == "GET":
            name = suffix[len("/git/ref/heads/"):]
            with state.lock:
                sha = state.branches.get(name)
            if sha is None:
                _json(self, 404, {"message": "Not Found"})
                return
            _json(self, 200, {"ref": "refs/heads/" + name, "object": {"sha": sha}})
            return
        if suffix == "/git/refs" and method == "POST":
            payload = json.loads(body)
            name = str(payload.get("ref", "")).removeprefix("refs/heads/")
            sha = str(payload.get("sha", ""))
            with state.lock:
                if name in state.branches:
                    _json(self, 422, {"message": "Reference already exists"})
                    return
                state.branches[name] = sha
            _json(self, 201, {"ref": "refs/heads/" + name, "object": {"sha": sha}})
            return
        if suffix == "/pulls" and method == "GET":
            self._list_pulls(query)
            return
        if suffix == "/pulls" and method == "POST":
            self._create_pull(body)
            return
        if suffix.startswith("/pulls/") and suffix.endswith("/reviews") and method == "GET":
            number = _int_segment(suffix, "/pulls/", suffix="/reviews")
            with state.lock:
                _json(self, 200, sa_list(state.reviews.get(number, [])))
            return
        if suffix.startswith("/pulls/") and method == "GET":
            number = _int_segment(suffix, "/pulls/")
            self._get_pull(number)
            return
        if suffix.startswith("/pulls/") and method == "PATCH":
            number = _int_segment(suffix, "/pulls/")
            self._patch_pull(number, body)
            return
        if suffix.startswith("/pulls/") and suffix.endswith("/merge") and method == "PUT":
            number = _int_segment(suffix, "/pulls/", suffix="/merge")
            self._merge_pull(number, body)
            return
        if suffix.startswith("/statuses/") and method == "POST":
            sha = suffix[len("/statuses/"):]
            self._create_status(sha, body)
            return
        if suffix.startswith("/issues/") and suffix.endswith("/comments"):
            number = _int_segment(suffix, "/issues/", suffix="/comments")
            if method == "GET":
                with state.lock:
                    _json(self, 200, sa_list(state.comments.get(number, [])))
                return
            if method == "POST":
                payload = json.loads(body)
                with state.lock:
                    comment = {
                        "id": state.next_id(),
                        "body": str(payload.get("body", "")),
                        "html_url": f"http://127.0.0.1/pull/{number}#comment",
                    }
                    state.comments.setdefault(number, []).append(comment)
                _json(self, 201, comment)
                return
        if suffix.startswith("/collaborators/") and suffix.endswith("/permission") and method == "GET":
            login = suffix[len("/collaborators/"):-len("/permission")]
            with state.lock:
                fact = state.permissions.get(login)
            if fact is None:
                _json(self, 404, {"message": "Not Found"})
                return
            _json(self, 200, {"permission": fact["permission"],
                              "user": {"login": login, "type": fact["type"]}})
            return
        _json(self, 404, {"message": "Not Found"})

    def _list_pulls(self, query) -> None:
        heads = query.get("head", [""])[0]
        bases = query.get("base", [""])[0]
        with self.state.lock:
            pulls = [dict(pull) for pull in self.state.pulls]
        result = []
        for pull in pulls:
            if heads and heads.split(":")[-1] != pull["head"]["ref"]:
                continue
            if bases and bases != pull["base"]["ref"]:
                continue
            result.append(pull)
        _json(self, 200, result)

    def _create_pull(self, body: bytes) -> None:
        payload = json.loads(body)
        head = str(payload.get("head", ""))
        base = str(payload.get("base", ""))
        with self.state.lock:
            sha = self.state.branches.get(head, "")
            if not sha:
                _json(self, 422, {"message": "No commits between base and head"})
                return
            number = self.state.next_pull
            self.state.next_pull += 1
            pull = {
                "number": number,
                "node_id": f"PR_node_{number}",
                "html_url": f"http://127.0.0.1/pr/{number}",
                "state": "open",
                "draft": bool(payload.get("draft", False)),
                "title": str(payload.get("title", "")),
                "body": str(payload.get("body", "")),
                "merged": False,
                "mergeable": True,
                "mergeable_state": "clean",
                "merge_commit_sha": "",
                "merged_at": None,
                "merged_by": {"login": ""},
                "head": {"ref": head, "sha": sha},
                "base": {"ref": base, "sha": self.state.args.base_sha},
            }
            self.state.pulls.append(pull)
            copy = json.loads(json.dumps(pull))
        _json(self, 201, copy)

    def _get_pull(self, number: int) -> None:
        with self.state.lock:
            pull = self.state.pull(number)
            copy = json.loads(json.dumps(pull)) if pull else None
        if copy is None:
            _json(self, 404, {"message": "Not Found"})
            return
        _json(self, 200, copy)

    def _patch_pull(self, number: int, body: bytes) -> None:
        payload = json.loads(body)
        with self.state.lock:
            pull = self.state.pull(number)
            if pull is None:
                _json(self, 404, {"message": "Not Found"})
                return
            if "body" in payload:
                pull["body"] = str(payload["body"])
            copy = json.loads(json.dumps(pull))
        _json(self, 200, copy)

    def _graphql(self, body: bytes) -> None:
        payload = json.loads(body)
        node_id = (payload.get("variables") or {}).get("id", "")
        with self.state.lock:
            for pull in self.state.pulls:
                if pull["node_id"] == node_id:
                    pull["draft"] = False
            copy = {"data": {"markPullRequestReadyForReview": {"pullRequest": {
                "id": node_id, "isDraft": False}}}}
        _json(self, 200, copy)

    def _create_status(self, sha: str, body: bytes) -> None:
        payload = json.loads(body)
        with self.state.lock:
            status = {
                "id": self.state.next_id(),
                "sha": sha,
                "state": str(payload.get("state", "")),
                "context": str(payload.get("context", "")),
                "description": str(payload.get("description", "")),
            }
            self.state.statuses.append(status)
        _json(self, 201, status)

    def _merge_pull(self, number: int, body: bytes) -> None:
        payload = json.loads(body)
        sha = str(payload.get("sha", ""))
        with self.state.lock:
            pull = self.state.pull(number)
            if pull is None:
                _json(self, 404, {"message": "Not Found"})
                return
            if pull["merged"]:
                _json(self, 405, {"message": "Pull request is already merged"})
                return
            if pull["head"]["sha"] != sha:
                _json(self, 409, {"message": "Head branch was modified"})
                return
            pull["merged"] = True
            pull["state"] = "closed"
            pull["merge_commit_sha"] = sha
            pull["merged_at"] = now_rfc3339()
            pull["merged_by"] = {"login": "esf-factory"}
        _json(self, 200, {"sha": sha, "merged": True, "message": "Pull Request successfully merged"})


def _int_segment(path: str, prefix: str, suffix: str = "") -> int:
    value = path[len(prefix):]
    if suffix:
        value = value[: -len(suffix)]
    return int(value)


def sa_list(value):
    return json.loads(json.dumps(value))


class DeployHandler(BaseHTTPRequestHandler):
    server_version = "esf-fake-deploy/1"
    protocol_version = "HTTP/1.1"

    state: State

    def log_message(self, fmt: str, *args) -> None:  # noqa: D401
        return

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method: str) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            body = _read_body(self) if method == "POST" else b""
        except ValueError:
            _json(self, 413, {"message": "request body too large"})
            return
        self.state.log({"surface": "deploy", "method": method, "path": path,
                        "operation_id": (self.headers.get("Idempotency-Key") or ""),
                        "at": now_rfc3339nano()})
        if path.startswith("/__admin/"):
            if not _bearer_ok(self, self.state.admin_token):
                _json(self, 401, {"message": "demo admin token required"})
                return
            self._admin(method, path, body)
            return
        if not _bearer_ok(self, self.state.deploy_token):
            _json(self, 401, {"message": "unauthorized"})
            return
        try:
            if path == "/deploy" and method == "POST":
                self._deploy(body)
                return
            if path == "/rollback" and method == "POST":
                self._rollback(body)
                return
            if path == "/status" and method == "GET":
                self._status(query)
                return
        except Exception as exc:
            _json(self, 500, {"message": f"fake deploy error: {exc}"})
            return
        _json(self, 404, {"message": "Not Found"})

    def _admin(self, method: str, path: str, body: bytes) -> None:
        state = self.state
        payload = json.loads(body.decode("utf-8")) if body else {}
        if path == "/__admin/mode" and method == "POST":
            with state.lock:
                if "deploy" in payload:
                    state.deploy_mode = str(payload["deploy"])
                if "rollback" in payload:
                    state.rollback_mode = str(payload["rollback"])
            _json(self, 200, {"status": "ok"})
            return
        if path == "/__admin/target" and method == "POST":
            target = str(payload.get("target") or "staging")
            with state.lock:
                state.current_deploy[target] = {
                    "revision": str(payload.get("revision") or state.args.prior_revision),
                    "generation": int(payload.get("generation") or state.args.prior_generation),
                    "health": "healthy",
                }
            _json(self, 200, {"status": "ok", "target": target,
                              "current": state.current_for(target)})
            return
        if path == "/__admin/state" and method == "GET":
            _json(self, 200, state.snapshot()["deploy"])
            return
        if path == "/__admin/reset" and method == "POST":
            state.reset(keep_deploy=False)
            _json(self, 200, {"status": "reset"})
            return
        _json(self, 404, {"message": "Not Found"})

    def _deploy(self, body: bytes) -> None:
        payload = json.loads(body)
        operation_id = str(payload.get("operation_id", ""))
        revision = str(payload.get("revision", ""))
        target = str(payload.get("target", "staging"))
        prior_generation = int(payload.get("prior_generation", 0))
        with self.state.lock:
            mode = self.state.deploy_mode
            state = "failed" if mode == "fail" else "pending" if mode == "pending" else "succeeded"
            generation = prior_generation if state == "failed" else prior_generation + 1
            record = {
                "operation_id": operation_id,
                "external_deploy_id": "ext-" + operation_id,
                "state": state,
                "revision": revision,
                "generation": generation,
                "health": "healthy" if state == "succeeded" else "unhealthy",
                "failure_class": "deploy-target-error" if state == "failed" else "",
                "detail": "fake deploy target reported a failure" if state == "failed" else "",
                "observed_at": now_rfc3339nano(),
            }
            self.state.deploy_ops[operation_id] = record
            if state == "succeeded":
                self.state.current_deploy[target] = {
                    "revision": revision, "generation": generation, "health": "healthy"}
        if mode == "lost-response":
            # Process the effect, then drop the connection before answering.
            # The adapter must classify the lost answer as ambiguous.
            self.close_connection = True
            try:
                self.connection.close()
            except OSError:
                pass
            return
        _json(self, 200, {"external_deploy_id": record["external_deploy_id"]})

    def _rollback(self, body: bytes) -> None:
        payload = json.loads(body)
        operation_id = str(payload.get("operation_id", ""))
        target = str(payload.get("target", "staging"))
        # The rollback wire request carries the restored baseline in the
        # `revision`/`generation` fields (see deploy.rollbackWireRequest).
        prior_revision = str(payload.get("revision", ""))
        prior_generation = int(payload.get("generation", 0))
        with self.state.lock:
            mode = self.state.rollback_mode
            failed = mode == "fail"
            record = {
                "operation_id": operation_id,
                "external_deploy_id": "ext-" + operation_id,
                "state": "failed" if failed else "succeeded",
                "revision": prior_revision if not failed else str(payload.get("failed_revision", "")),
                "generation": prior_generation if failed else prior_generation + 1,
                "health": "unhealthy" if failed else "healthy",
                "failure_class": "rollback-target-error" if failed else "",
                "detail": "fake rollback target reported a failure" if failed else "",
                "observed_at": now_rfc3339nano(),
            }
            self.state.rollback_ops[operation_id] = record
            if not failed:
                self.state.current_deploy[target] = {
                    "revision": prior_revision, "generation": prior_generation + 1,
                    "health": "healthy"}
        _json(self, 200, {"external_deploy_id": record["external_deploy_id"]})

    def _status(self, query) -> None:
        operation_id = (query.get("operation_id") or [""])[0]
        target = (query.get("target") or ["staging"])[0]
        with self.state.lock:
            if operation_id:
                record = self.state.deploy_ops.get(operation_id) or self.state.rollback_ops.get(operation_id)
                if record is None:
                    _json(self, 404, {"message": "operation not found"})
                    return
                payload = dict(record)
                payload["failure_class"] = payload.get("failure_class", "")
                payload["detail"] = payload.get("detail", "")
            else:
                current = self.state.current_for(target)
                payload = {
                    "operation_id": "",
                    "external_deploy_id": "current",
                    "state": "",
                    "revision": current["revision"],
                    "generation": current["generation"],
                    "health": current["health"],
                    "failure_class": "",
                    "detail": "",
                    "observed_at": now_rfc3339nano(),
                }
        _json(self, 200, payload)


class TeamsHandler(BaseHTTPRequestHandler):
    server_version = "esf-fake-teams/1"
    protocol_version = "HTTP/1.1"

    state: State

    def log_message(self, fmt: str, *args) -> None:  # noqa: D401
        return

    def do_POST(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            body = _read_body(self)
        except ValueError:
            _json(self, 413, {"message": "request body too large"})
            return
        self.state.log({"surface": "teams", "method": "POST", "path": path,
                        "body_bytes": len(body), "at": now_rfc3339nano()})
        if path.startswith("/__admin/"):
            _json(self, 404, {"message": "Not Found"})
            return
        if not _bearer_ok(self, self.state.teams_bot_token):
            _json(self, 401, {"message": "unauthorized"})
            return
        if "/v3/conversations/" in path and path.endswith("/activities"):
            try:
                card = json.loads(body)
            except json.JSONDecodeError:
                _json(self, 400, {"message": "invalid card"})
                return
            with self.state.lock:
                self.state.cards.append(card)
                message_id = f"msg-{len(self.state.cards)}"
            _json(self, 200, {"id": message_id})
            return
        _json(self, 404, {"message": "Not Found"})


def _make_server(handler, host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def _recv_exact(conn: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise ConnectionError("connection closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _pump(source, sink) -> None:
    # BufferedReader.read(n) waits for n bytes (or EOF); the git advertisement
    # is smaller than that. read1 returns whatever is available.
    reader = getattr(source, "read1", source.read)
    try:
        while True:
            data = reader(65536)
            if not data:
                break
            sink.write(data)
            sink.flush()
    except (OSError, ValueError):
        return
    finally:
        try:
            sink.close()
        except OSError:
            pass


def _serve_git(conn: socket.socket, git_base: str) -> None:
    """Handle one git:// connection by proxying to git upload/receive-pack.

    The lifecycle needs the clone host and the forge API host to be the same
    host:port (the factory cross-checks them), so one TCP port speaks the
    plaintext git protocol for the sandbox and the publication git child, and
    TLS HTTP for the forge adapter. The first bytes decide which: a TLS
    ClientHello starts with 0x16, the git protocol starts with a 4-hex-digit
    pkt-line length.
    """
    conn.settimeout(120)
    try:
        header = _recv_exact(conn, 4)
        length = int(header, 16)
        if length < 4 or length > 65520:
            raise ValueError("bad pkt-line length")
        payload = _recv_exact(conn, length - 4)
    except (OSError, ValueError, ConnectionError):
        conn.close()
        return
    request_line = payload.split(b"\x00", 1)[0].decode("utf-8", "replace")
    service, _, raw_path = request_line.partition(" ")
    if service not in {"git-upload-pack", "git-receive-pack"}:
        conn.close()
        return
    environment = dict(os.environ)
    for part in payload.split(b"\x00"):
        if part.startswith(b"version="):
            environment["GIT_PROTOCOL"] = part.decode("ascii", "replace")
    real_base = os.path.realpath(git_base)
    repo = os.path.realpath(os.path.join(real_base, raw_path.lstrip("/")))
    if not repo.startswith(real_base + os.sep) or not os.path.exists(os.path.join(repo, "HEAD")):
        conn.close()
        return
    command = ["git", service.removeprefix("git-"), repo]
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=environment)
    except OSError:
        conn.close()
        return
    to_client = threading.Thread(target=_pump, args=(process.stdout, conn.makefile("wb")),
                                 daemon=True)
    to_client.start()
    try:
        reader = conn.makefile("rb")
        _pump(reader, process.stdin)
    finally:
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
        try:
            conn.close()
        except OSError:
            pass


class MuxServer(ThreadingMixIn, HTTPServer):
    """One TCP port: TLS HTTP for the forge API, plaintext git:// for clones."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler_class, git_base: str, tls_context: ssl.SSLContext):
        self.git_base = git_base
        self.tls_context = tls_context
        super().__init__(address, handler_class)

    def finish_request(self, request, client_address):  # noqa: N802 - stdlib name
        try:
            first = request.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        if first == b"\x16":
            try:
                tls = self.tls_context.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                return
            self.RequestHandlerClass(tls, client_address, self)
            return
        _serve_git(request, self.git_base)


def serve(args: argparse.Namespace) -> int:
    if args.git_host in LOOPBACK_HOSTS:
        print("--git-host must be an address the Cube sandbox can reach; "
              "a loopback address is only reachable inside the sandbox itself",
              file=sys.stderr)
        return 2
    for flag, host in (("--deploy-bind", args.deploy_bind), ("--teams-bind", args.teams_bind)):
        if host not in LOOPBACK_HOSTS:
            print(f"{flag} must be a loopback host, got {host!r}", file=sys.stderr)
            return 2
    os.makedirs(args.state_dir, exist_ok=True)
    state = State(args)
    GitHubHandler.state = state  # type: ignore[attr-defined]
    DeployHandler.state = state  # type: ignore[attr-defined]
    TeamsHandler.state = state  # type: ignore[attr-defined]

    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.load_cert_chain(args.tls_cert, args.tls_key)

    mux = MuxServer((args.git_host, args.git_port), GitHubHandler, args.git_base, tls_context)
    deploy = _make_server(DeployHandler, args.deploy_bind, args.deploy_port)
    teams = _make_server(TeamsHandler, args.teams_bind, args.teams_port)

    ports = {
        "forge": mux.server_address[1],
        "deploy": deploy.server_address[1],
        "teams": teams.server_address[1],
    }
    with open(args.ports_file, "w", encoding="utf-8") as handle:
        json.dump(ports, handle)
    print(json.dumps({"status": "ready", **ports}), flush=True)

    stop = threading.Event()

    def _shutdown(_signum, _frame):
        stop.set()
        for server in (mux, deploy, teams):
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    threads = [threading.Thread(target=server.serve_forever, daemon=True)
               for server in (mux, deploy, teams)]
    for thread in threads:
        thread.start()
    stop.wait()
    for server in (mux, deploy, teams):
        server.server_close()
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    serve_parser = sub.add_parser("serve", help="serve the fake GitHub, deploy and Teams surfaces")
    serve_parser.add_argument("--state-dir", required=True)
    serve_parser.add_argument("--ports-file", required=True)
    serve_parser.add_argument("--git-host", required=True,
                              help="address the Cube sandbox and the factory worker can reach")
    serve_parser.add_argument("--git-port", type=int, default=0)
    serve_parser.add_argument("--git-base", required=True,
                              help="directory containing the served bare repositories")
    serve_parser.add_argument("--tls-cert", required=True)
    serve_parser.add_argument("--tls-key", required=True)
    serve_parser.add_argument("--deploy-port", type=int, default=0)
    serve_parser.add_argument("--teams-port", type=int, default=0)
    serve_parser.add_argument("--deploy-bind", default="127.0.0.1")
    serve_parser.add_argument("--teams-bind", default="127.0.0.1")
    serve_parser.add_argument("--repo", required=True, help="provider owner/name")
    serve_parser.add_argument("--base-sha", required=True)
    serve_parser.add_argument("--base-branch", required=True)
    serve_parser.add_argument("--prior-revision", required=True)
    serve_parser.add_argument("--prior-generation", type=int, required=True)
    serve_parser.add_argument("--github-token-file", required=True)
    serve_parser.add_argument("--deploy-token-file", required=True)
    serve_parser.add_argument("--admin-token-file", required=True,
                              help="bearer token required by the /__admin endpoints")
    serve_parser.add_argument("--teams-bot-token-file", default="")
    serve_parser.set_defaults(func=serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
