"""Integration test: proves policy_lock prevents the exemption-tool ↔ test-harness collision.

Spins up a threaded fake Prisma Console with deliberate PUT latency so the
race window is wide.  N worker processes each do GET → modify → PUT:

* **Without the lock**: multiple workers overlap; PUTs clobber one another.
  Final policy has fewer rules than workers, proving the data-loss mode.
* **With the lock**: every worker serialises through the filelock; final
  policy contains every appended rule.

This test is the contract: if a future refactor breaks cross-process
serialisation, this test fails before the harness ships.
"""
from __future__ import annotations

import copy
import http.server
import json
import multiprocessing as mp
import os
import threading
import time
import uuid
from pathlib import Path

import pytest

from prisma_client import (
    ClientSettings,
    HttpClient,
    PolicyClient,
    PolicyRule,
)

_INITIAL = {"policyType": "ciVulnerability", "rules": [{"name": "seed", "effect": "alert"}]}


class _SharedState:
    """In-memory policy with simulated PUT latency to widen the race window."""

    def __init__(self, put_delay_seconds: float) -> None:
        self._policy = copy.deepcopy(_INITIAL)
        self._lock = threading.Lock()
        self._put_delay = put_delay_seconds

    def get(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._policy)

    def put(self, payload: dict) -> None:
        time.sleep(self._put_delay)
        with self._lock:
            self._policy = copy.deepcopy(payload)

    def rule_count(self) -> int:
        with self._lock:
            return len(self._policy["rules"])


def _handler_factory(state: _SharedState):
    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: object, **k: object) -> None:  # silence
            pass

        def do_GET(self) -> None:
            if self.path.endswith("/policies/vulnerability/ci/images"):
                self._reply(200, state.get())
            else:
                self._reply(404, {"err": "not found"})

        def do_POST(self) -> None:
            if self.path.endswith("/authenticate"):
                self._reply(200, {"token": "test-token"})
            else:
                self._reply(404, {"err": "not found"})

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length) or b"{}")
            state.put(payload)
            self._reply(200, {})

        def _reply(self, status: int, body: dict) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

    return _H


def _worker(base_url: str, use_lock: bool, rule_name: str, lock_dir: str) -> None:
    """Run in a child process (forked from the test)."""
    os.environ["PRISMA_LOCK_DIR"] = lock_dir
    import importlib

    import prisma_client.locks as locks_mod
    importlib.reload(locks_mod)

    settings = ClientSettings(api_version="v34.03", prisma_url=base_url)
    http_client = HttpClient(base_url=base_url, max_retries=0)
    http_client.set_token("test-token")
    client = PolicyClient(settings, http_client)

    def rmw() -> None:
        snap = client.get_policy()
        time.sleep(0.1)  # deliberate gap to expose the race
        snap.rules.append(PolicyRule(name=rule_name, effect="alert"))
        client.update_policy(snap)

    if use_lock:
        with locks_mod.policy_lock("race-test", timeout=30):
            rmw()
    else:
        rmw()


def _run(use_lock: bool, n_workers: int, tmp_path: Path) -> int:
    state = _SharedState(put_delay_seconds=0.3)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(state))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base = f"http://127.0.0.1:{port}"
        lock_dir = tmp_path / "locks"
        lock_dir.mkdir()

        ctx = mp.get_context("fork")
        procs = [
            ctx.Process(
                target=_worker,
                args=(base, use_lock, f"rule-{i}-{uuid.uuid4().hex[:4]}", str(lock_dir)),
            )
            for i in range(n_workers)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=60)
            assert p.exitcode == 0, f"worker exited {p.exitcode}"

        return state.rule_count()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.slow
def test_without_lock_loses_writes(tmp_path: Path) -> None:
    n_workers = 5
    final = _run(use_lock=False, n_workers=n_workers, tmp_path=tmp_path)
    # Without the lock, at least one worker's PUT clobbers another's.  The
    # exact number that survive varies; the invariant is: strictly fewer
    # than 1 (seed) + n_workers rules end up in the document.
    assert final < 1 + n_workers, (
        f"expected data loss without the lock, but all {final} rules survived "
        f"(simulation may need a wider race window)"
    )


@pytest.mark.slow
def test_with_lock_preserves_every_write(tmp_path: Path) -> None:
    n_workers = 5
    final = _run(use_lock=True, n_workers=n_workers, tmp_path=tmp_path)
    # 1 seed + every worker's rule — no exceptions, no losses.
    assert final == 1 + n_workers, (
        f"policy_lock failed to serialise writes: expected {1 + n_workers} rules, got {final}"
    )
