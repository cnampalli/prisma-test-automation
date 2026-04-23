"""Runtime-configurable settings for the Prisma client.

Single source of truth for the API version used across every request.
Reads ``PRISMA_API_VERSION`` once at import time; tests and callers must not
hard-code ``v34.03``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache

DEFAULT_API_VERSION = "v34.03"


@dataclass(frozen=True)
class ClientSettings:
    """Immutable settings resolved from environment variables.

    Attributes:
        api_version:  Path segment used between ``/api/`` and the resource
                      (e.g. ``"v34.03"``). Read from ``PRISMA_API_VERSION``.
        prisma_url:   Prisma Console base URL from ``PRISMA_URL``.
        request_timeout_seconds: Per-request socket timeout.
        max_retries:  Transient-error retry count.
    """

    api_version: str = DEFAULT_API_VERSION
    prisma_url: str = ""
    request_timeout_seconds: int = 30
    max_retries: int = 3

    def api_path(self, suffix: str) -> str:
        """Return ``/api/{api_version}/<suffix>`` with no double slashes."""
        s = suffix.lstrip("/")
        return f"/api/{self.api_version}/{s}"


@lru_cache(maxsize=1)
def get_settings() -> ClientSettings:
    """Resolve ``ClientSettings`` from environment variables (cached).

    The result is cached after the first call. Tests that patch env vars
    must call ``reset_settings_cache()`` before calling this function
    again, or they will receive stale values.
    """
    return ClientSettings(
        api_version=os.environ.get("PRISMA_API_VERSION", DEFAULT_API_VERSION).strip() or DEFAULT_API_VERSION,
        prisma_url=os.environ.get("PRISMA_URL", "").rstrip("/"),
        request_timeout_seconds=int(os.environ.get("PRISMA_TIMEOUT_SECONDS", "30")),
        max_retries=int(os.environ.get("PRISMA_MAX_RETRIES", "3")),
    )


def reset_settings_cache() -> None:
    """Test hook — clear the lru_cache so a test can override env vars."""
    get_settings.cache_clear()
