#!/usr/bin/env python3
"""Federation sync worker outcome tests.

Runs `sync.py` against scripted in-process source and destination relays and
checks how each submission outcome is counted and reported:

    accepted (200, 202), idempotent duplicate, policy rejection (4xx), a 4xx
    that is not a verdict on the assertion, server failure (5xx), refused
    connection, unfollowed redirect, a failure part-way through a run, an
    unreadable channel description, and the --log copy of the diagnostics.

A destination that never gave a verdict must not look like a successful run:
`ok` is false and the exit status is 1. A policy rejection is a verdict.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VEC = json.loads((ROOT / "tests" / "conformance" / "vectors" / "source.json").read_text(encoding="utf-8"))

sys.path.insert(0, str(HERE))
import sync  # noqa: E402

CHANNEL_ENV = VEC["A1_channel"]["envelope"]
POINTER_ENV = VEC["A2_pointer"]["envelope"]
CHANNEL = POINTER_ENV["channel"]


class ScriptedRelay(ThreadingHTTPServer):
    """Serves `items` for every GET and answers POSTs from `replies` in order.

    Each reply is (status, body, extra headers); the last one repeats. `routes`
    maps a GET path to a (status, body) that replaces the default.
    """

    daemon_threads = True

    def __init__(self, items: list | None = None, replies: list | None = None,
                 routes: dict | None = None) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.items = items or []
        self.replies = replies or []
        self.routes = routes or {}
        self.posts: list[bytes] = []
        self.gets: list[str] = []
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def __exit__(self, *exc) -> None:
        self.shutdown()
        super().__exit__(*exc)


class _Handler(BaseHTTPRequestHandler):
    server: ScriptedRelay

    def log_message(self, fmt: str, *args) -> None:
        pass

    def _reply(self, code: int, body, headers: dict | None = None) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self.server.gets.append(self.path)
        default = (200, {"items": self.server.items, "next": None})
        self._reply(*self.server.routes.get(self.path, default))

    def do_POST(self) -> None:
        self.server.posts.append(self.rfile.read(int(self.headers["Content-Length"])))
        replies = self.server.replies
        self._reply(*(replies.pop(0) if len(replies) > 1 else replies[0]))


def run_sync(source: str, destination: str, *extra: str,
             channel: str | None = CHANNEL) -> tuple[int, dict]:
    if channel is not None:
        extra = ("--channel", channel, *extra)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = sync.main(["--source", source, "--destination", destination, *extra])
    lines = out.getvalue().splitlines()
    assert len(lines) == 1, f"expected one JSON line, got {lines}"
    return code, json.loads(lines[0])


def sync_with(replies: list, items: list | None = None) -> tuple[int, dict, ScriptedRelay]:
    with ScriptedRelay(items=items or [POINTER_ENV]) as src, ScriptedRelay(replies=replies) as dst:
        code, summary = run_sync(src.url, dst.url)
    return code, summary, dst


def expect(code: int, summary: dict, *, exit_code: int, **counts: int) -> None:
    want = {"forwarded": 0, "duplicates": 0, "rejected": 0, "failed": 0, **counts}
    got = {k: summary.get(k, 0) for k in want}
    assert got == want, f"counts {got}, expected {want}"
    assert code == exit_code, f"exit {code}, expected {exit_code}"
    assert summary["ok"] is (exit_code == 0), f"ok={summary['ok']} with exit {code}"
    assert bool(summary["errors"]) is (exit_code != 0), f"errors {summary['errors']}"


def test_accepted_is_forwarded() -> None:
    code, s, dst = sync_with([(200, {"id": "x", "duplicate": False})])
    expect(code, s, exit_code=0, forwarded=1)
    assert s["results"][0]["forwarded"] is True
    assert json.loads(dst.posts[0]) == POINTER_ENV, "assertion mutated in transit"


def test_accepted_pending_index_is_forwarded() -> None:
    code, s, _ = sync_with([(202, {"id": "x"})])
    expect(code, s, exit_code=0, forwarded=1)
    assert s["results"][0]["destination_status"] == 202


def test_duplicate_is_success() -> None:
    code, s, _ = sync_with([(200, {"id": "x", "duplicate": True})])
    expect(code, s, exit_code=0, duplicates=1)


def test_policy_rejection_is_not_a_failure() -> None:
    for status in (400, 403, 413, 422):
        code, s, _ = sync_with([(status, {"error": "policy", "message": "no"})])
        expect(code, s, exit_code=0, rejected=1)
        r = s["results"][0]
        assert (r["valid"], r["reason"], r["destination_status"], r["destination_error"]) == (
            True, "destination-rejected", status, "policy"), r


def test_4xx_without_a_verdict_is_a_failure() -> None:
    # Wrong path, missing credentials, throttling: the relay never judged the
    # assertion, so a later run may well deliver it.
    for status in (401, 404, 405, 407, 408, 421, 425, 426, 429, 431):
        code, s, _ = sync_with([(status, {"error": "not_found"})])
        expect(code, s, exit_code=1, failed=1)
        assert s["results"][0]["reason"] == "destination-failed", s["results"]


def test_edge_block_is_a_failure() -> None:
    # A CDN or proxy refusing the client answers 403 without the §28 error body.
    for body in ("<html>Access denied</html>", {"detail": "blocked"}, None,
                 {"error": None}, {"error": {"code": 1010}}):
        code, s, _ = sync_with([(403, body)])
        expect(code, s, exit_code=1, failed=1)


def test_oversized_record_is_a_rejection() -> None:
    # Commonly enforced by the proxy, and resubmitting can never succeed.
    code, s, _ = sync_with([(413, "<html>Too large</html>")])
    expect(code, s, exit_code=0, rejected=1)


def test_server_error_is_a_failure() -> None:
    for status in (500, 503):
        code, s, _ = sync_with([(status, {"error": "unavailable"})])
        expect(code, s, exit_code=1, failed=1)
        r = s["results"][0]
        assert (r["valid"], r["reason"], r["destination_status"], r["forwarded"]) == (
            True, "destination-failed", status, False), r
        assert str(status) in s["errors"][0], s["errors"]


def test_refused_connection_is_a_failure() -> None:
    # Port 1 is reserved (tcpmux); unlike a released ephemeral port, no other
    # process will be handed it while the test runs.
    with ScriptedRelay(items=[POINTER_ENV]) as src:
        code, s = run_sync(src.url, "http://127.0.0.1:1")
    expect(code, s, exit_code=1, failed=1)
    assert s["results"][0]["destination_status"] == 0
    assert s["valid"] == 1 and s["invalid"] == 0, "outage reclassified the assertion"


def test_redirected_submission_is_a_failure() -> None:
    # urllib replays a redirected POST as a GET, so nothing is submitted even
    # though the redirect target answers 200.
    for status in (301, 302, 303, 307, 308):
        with ScriptedRelay() as target:
            code, s, _ = sync_with([(status, {}, {"Location": target.url + "/v1/assertions"})])
            assert not target.gets and not target.posts, f"{status} redirect was followed"
        expect(code, s, exit_code=1, failed=1)
        assert s["results"][0]["destination_status"] == status


def test_failure_part_way_keeps_going() -> None:
    code, s, dst = sync_with(
        [(503, {"error": "unavailable"}), (200, {"id": "x", "duplicate": False})],
        items=[POINTER_ENV, CHANNEL_ENV],
    )
    expect(code, s, exit_code=1, failed=1, forwarded=1)
    assert len(dst.posts) == 2, "run stopped at the first failure"
    assert len(s["errors"]) == 1, s["errors"]


def sync_advertised(description: tuple[int, object]) -> tuple[int, dict]:
    routes = {
        "/v1/channels": (200, {"items": [CHANNEL], "next": None}),
        "/v1/assertions/sha256/" + CHANNEL.split(":", 1)[1]: description,
    }
    with ScriptedRelay(items=[POINTER_ENV], routes=routes) as src, \
            ScriptedRelay(replies=[(200, {"id": "x", "duplicate": False})]) as dst:
        return run_sync(src.url, dst.url, channel=None)


def test_advertised_channel_description_is_forwarded() -> None:
    code, s = sync_advertised((200, CHANNEL_ENV))
    expect(code, s, exit_code=0, forwarded=2)


def test_unreadable_channel_description_is_a_failure() -> None:
    for description in ((503, {"error": "unavailable"}), (200, ["not an assertion"])):
        code, s = sync_advertised(description)
        expect(code, s, exit_code=1, forwarded=1)
        assert "/v1/assertions/sha256/" in s["errors"][0], s["errors"]


def test_absent_channel_description_is_not_a_failure() -> None:
    # §28: a relay may advertise a channel without holding its description.
    code, s = sync_advertised((404, {"error": "not_found"}))
    expect(code, s, exit_code=0, forwarded=1)


def test_log_file_matches_stdout() -> None:
    with tempfile.TemporaryDirectory(prefix="spp-sync-test-") as tmp:
        log = Path(tmp) / "sync.jsonl"
        with ScriptedRelay(items=[POINTER_ENV]) as src, ScriptedRelay(replies=[(503, {})]) as dst:
            _, s = run_sync(src.url, dst.url, "--log", str(log))
        logged = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert logged == [s]
    assert logged[0]["ok"] is False


TESTS = [
    test_accepted_is_forwarded,
    test_accepted_pending_index_is_forwarded,
    test_duplicate_is_success,
    test_policy_rejection_is_not_a_failure,
    test_4xx_without_a_verdict_is_a_failure,
    test_edge_block_is_a_failure,
    test_oversized_record_is_a_rejection,
    test_server_error_is_a_failure,
    test_refused_connection_is_a_failure,
    test_redirected_submission_is_a_failure,
    test_failure_part_way_keeps_going,
    test_advertised_channel_description_is_forwarded,
    test_unreadable_channel_description_is_a_failure,
    test_absent_channel_description_is_not_a_failure,
    test_log_file_matches_stdout,
]


def main() -> int:
    failed = 0
    for test in TESTS:
        label = test.__name__.removeprefix("test_").replace("_", "-")
        try:
            test()
            print(f"PASS {label}", flush=True)
        except Exception as e:  # noqa: BLE001 - report every case
            failed += 1
            print(f"FAIL {label}: {type(e).__name__}: {e}", flush=True)
    print(f"{'FAIL' if failed else 'ok'}: {len(TESTS) - failed}/{len(TESTS)} federation-sync cases")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
