"""Unit tests for the PrismaAuthenticator token lifecycle."""
from __future__ import annotations

import time
from unittest.mock import patch

import pytest
import responses

from prisma_client.auth import PrismaAuthenticator
from prisma_client.exceptions import AuthenticationError
from prisma_client.http import HttpClient
from prisma_client.settings import ClientSettings

BASE = "https://prisma.test"
SETTINGS = ClientSettings(api_version="v34.03", prisma_url=BASE)


def _make_auth() -> tuple[PrismaAuthenticator, HttpClient]:
    http = HttpClient(base_url=BASE, max_retries=0)
    return PrismaAuthenticator(SETTINGS, "svc-test", "hunter2", http), http


@responses.activate
def test_successful_authenticate_stores_token() -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/authenticate",
                  json={"token": "jwt.xyz"}, status=200)
    auth, _ = _make_auth()
    assert auth.authenticate() == "jwt.xyz"


@responses.activate
def test_missing_token_raises_authentication_error() -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/authenticate",
                  json={"other": "shape"}, status=200)
    auth, _ = _make_auth()
    with pytest.raises(AuthenticationError):
        auth.authenticate()


@responses.activate
def test_ensure_token_caches_until_near_expiry() -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/authenticate",
                  json={"token": "first"}, status=200)
    responses.add(responses.POST, f"{BASE}/api/v34.03/authenticate",
                  json={"token": "second"}, status=200)
    auth, _ = _make_auth()

    # First call authenticates.
    assert auth.ensure_token() == "first"
    # Immediately re-calling must reuse the cached token.
    assert auth.ensure_token() == "first"
    assert len(responses.calls) == 1

    # Fast-forward past the refresh threshold (25 min elapsed → 5 min remains).
    fake = time.monotonic() + 25 * 60 + 1
    with patch("prisma_client.auth.time.monotonic", return_value=fake):
        assert auth.ensure_token() == "second"
    assert len(responses.calls) == 2


@responses.activate
def test_api_version_is_used_in_auth_path() -> None:
    """Auth path must honour ClientSettings.api_version (parameterisation check)."""
    settings_new = ClientSettings(api_version="v35.00", prisma_url=BASE)
    responses.add(responses.POST, f"{BASE}/api/v35.00/authenticate",
                  json={"token": "v35-tok"}, status=200)
    http = HttpClient(base_url=BASE, max_retries=0)
    auth = PrismaAuthenticator(settings_new, "u", "p", http)
    assert auth.authenticate() == "v35-tok"
