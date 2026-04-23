"""Shared helpers used across step defs.

Kept in a *test-side* module rather than ``prisma_client/`` because it is
harness-specific and must not leak into the production exemption tool.
"""
from __future__ import annotations

import os
import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

_CREDENTIAL_PATTERNS = re.compile(
    r"("
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"  # JWT tokens
    r"|(?:password|passwd|secret|token|api_key|apikey)[\s]*[=:]\s*\S+"  # key=value creds
    r"|Authorization:\s*Bearer\s+\S+"  # Bearer headers
    r"|VAULT_SECRET_ID=\S+"
    r"|PRISMA_PASSWORD=\S+"
    r"|JIRA_TOKEN=\S+"
    r"|VENAFI_APPROLE_SECRET=\S+"
    r")",
    re.IGNORECASE,
)


def scrub_credentials(text: str) -> str:
    """Replace credential patterns with [REDACTED] to prevent leakage in
    evidence files, JIRA descriptions, and log output."""
    return _CREDENTIAL_PATTERNS.sub("[REDACTED]", text)


def scoped_name(prefix: str, run_id: str, worker_id: str) -> str:
    """Produce a collision-free resource name.

    The name is unique across runs (``run_id``), workers within a run
    (``worker_id``), and individual calls (``uuid4``).  Use this for every
    collection, alert profile, rule, or registry record the harness
    creates so that a crashed worker leaves no state that can poison a
    subsequent run.
    """
    return f"tla-{prefix}-{run_id}-{worker_id}-{uuid.uuid4().hex[:6]}"


@contextmanager
def record(evidence: dict[str, Any], label: str) -> Iterator[dict[str, Any]]:
    """Append a labeled entry to the evidence dict and yield it for population.

    Usage::

        with record(evidence, "get /scans") as entry:
            entry["request"] = {"params": {...}}
            entry["response"] = prisma_client.request("GET", "/api/v.../scans")
    """
    entry: dict[str, Any] = {"label": label}
    evidence.setdefault("responses", []).append(entry)
    try:
        yield entry
    finally:
        pass  # caller populated in-place


def jira_configured() -> bool:
    """True when every JIRA env var is populated — otherwise tests skip loudly."""
    required = ("JIRA_URL", "JIRA_USER", "JIRA_TOKEN", "JIRA_PROJECT_KEY_DEV")
    return all(os.environ.get(v, "").strip() for v in required)
