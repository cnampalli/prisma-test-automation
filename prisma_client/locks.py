"""Cross-process locking for the Prisma policy read-modify-write cycle.

PUT on ``/policies/*`` is a full replacement.  The exemption tool and the
test harness both write CI-vuln policies; if they overlap a concurrent
PUT by either side silently erases what the other just appended.  A
``filelock`` at a well-known path serialises the GET→modify→PUT cycle
across any process, anywhere on the Jenkins agent, that imports this
module.

Usage::

    from prisma_client import policy_lock

    with policy_lock("ci-images"):
        snapshot = client.get_policy()
        snapshot.rules.append(new_rule)
        client.update_policy(snapshot)
"""
from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from filelock import FileLock

DEFAULT_LOCK_DIR = os.environ.get(
    "PRISMA_LOCK_DIR",
    os.environ.get("XDG_RUNTIME_DIR", "/tmp"),
)


def _lock_path(name: str) -> Path:
    safe = name.replace("/", "_").replace(" ", "_")
    return Path(DEFAULT_LOCK_DIR) / f"prisma-{safe}.lock"


@contextmanager
def policy_lock(scope: str, timeout: float = 120.0) -> Iterator[None]:
    """Advisory file lock keyed on ``scope``.

    Args:
        scope:   Short identifier for the resource (e.g. ``"ci-images"``,
                 ``"runtime-container"``, ``"settings-logging"``).
        timeout: Seconds to wait before giving up.  Default 120 s matches
                 the worst-case Prisma PUT latency observed in the exemption
                 repo's production telemetry.
    """
    path = _lock_path(scope)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = FileLock(str(path), timeout=timeout)
    with lock:
        yield
