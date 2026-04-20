"""Unit test for the cross-process policy lock.

Uses subprocesses to prove that a second acquirer blocks until the first
releases — a ``multiprocessing`` thread inside the same pytest process
would share the filelock state which would defeat the test.
"""
from __future__ import annotations

import multiprocessing as mp
import os
import time
from pathlib import Path

import pytest

from prisma_client.locks import policy_lock


def _hold_lock(scope: str, sentinel: str, hold_seconds: float) -> None:
    with policy_lock(scope, timeout=30):
        Path(sentinel).write_text("locked", encoding="utf-8")
        time.sleep(hold_seconds)
        Path(sentinel).write_text("released", encoding="utf-8")


def test_lock_serialises_two_concurrent_processes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRISMA_LOCK_DIR", str(tmp_path))
    # Force the module to see the new dir.
    import importlib

    import prisma_client.locks as locks_mod
    importlib.reload(locks_mod)

    sentinel = tmp_path / "sentinel"
    ctx = mp.get_context("fork")

    p1 = ctx.Process(target=locks_mod.policy_lock.__wrapped__.__func__ if False else _hold_lock_driver,
                     args=("scope-a", str(sentinel), 1.0, str(tmp_path)))
    p2 = ctx.Process(target=_hold_lock_driver, args=("scope-a", str(sentinel), 0.1, str(tmp_path)))

    p1.start()
    time.sleep(0.2)  # let p1 acquire the lock
    start = time.monotonic()
    p2.start()
    p2.join(timeout=30)
    elapsed = time.monotonic() - start
    p1.join(timeout=30)

    # p2 had to wait roughly ``1.0 - 0.2`` seconds for p1 to release.
    assert elapsed >= 0.6, f"lock did not serialise: p2 elapsed={elapsed}"


def _hold_lock_driver(scope: str, sentinel: str, hold_seconds: float, lock_dir: str) -> None:
    """Runs in a child process.  Imports the module fresh so env takes effect."""
    os.environ["PRISMA_LOCK_DIR"] = lock_dir
    import importlib

    import prisma_client.locks as mod
    importlib.reload(mod)
    with mod.policy_lock(scope, timeout=30):
        Path(sentinel).write_text("locked", encoding="utf-8")
        time.sleep(hold_seconds)
        Path(sentinel).write_text("released", encoding="utf-8")
