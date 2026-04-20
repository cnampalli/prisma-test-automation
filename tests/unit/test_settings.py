"""Unit tests for ``prisma_client.settings``."""
from __future__ import annotations

import pytest

from prisma_client.settings import (
    DEFAULT_API_VERSION,
    ClientSettings,
    get_settings,
    reset_settings_cache,
)


def _reload(monkeypatch: pytest.MonkeyPatch, **env: str) -> ClientSettings:
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    reset_settings_cache()
    return get_settings()


def test_defaults_are_stable(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("PRISMA_API_VERSION", "PRISMA_URL", "PRISMA_TIMEOUT_SECONDS", "PRISMA_MAX_RETRIES"):
        monkeypatch.delenv(var, raising=False)
    reset_settings_cache()
    s = get_settings()
    assert s.api_version == DEFAULT_API_VERSION
    assert s.prisma_url == ""
    assert s.request_timeout_seconds == 30
    assert s.max_retries == 3


def test_api_path_injects_version(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _reload(monkeypatch, PRISMA_API_VERSION="v34.04", PRISMA_URL="https://prisma.example")
    assert s.api_path("authenticate") == "/api/v34.04/authenticate"
    assert s.api_path("/authenticate") == "/api/v34.04/authenticate"
    assert s.api_path("policies/vulnerability/ci/images") == "/api/v34.04/policies/vulnerability/ci/images"


def test_blank_api_version_falls_back_to_default(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _reload(monkeypatch, PRISMA_API_VERSION="   ")
    assert s.api_version == DEFAULT_API_VERSION


def test_url_trailing_slash_stripped(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _reload(monkeypatch, PRISMA_URL="https://prisma.example/")
    assert s.prisma_url == "https://prisma.example"


def test_custom_timeout_and_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _reload(
        monkeypatch,
        PRISMA_TIMEOUT_SECONDS="75",
        PRISMA_MAX_RETRIES="7",
    )
    assert s.request_timeout_seconds == 75
    assert s.max_retries == 7
