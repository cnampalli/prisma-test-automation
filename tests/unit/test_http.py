"""Unit tests for the HttpClient.

Uses ``responses`` to stub the transport and prove header injection,
retry behaviour, and error-code mapping.
"""
from __future__ import annotations

import pytest
import responses
from responses import matchers

from prisma_client.exceptions import ApiError, AuthenticationError
from prisma_client.http import HttpClient

BASE = "https://prisma.test"


@pytest.fixture()
def client() -> HttpClient:
    # max_retries=2, base_delay=0 so retry tests don't sleep.
    return HttpClient(base_url=BASE, max_retries=2, base_delay_seconds=0)


@responses.activate
def test_get_returns_parsed_json(client: HttpClient) -> None:
    responses.add(responses.GET, f"{BASE}/api/v34.03/scans", json={"hits": 2}, status=200)
    out = client.request("GET", "/api/v34.03/scans")
    assert out == {"hits": 2}


@responses.activate
def test_bearer_token_is_injected(client: HttpClient) -> None:
    client.set_token("abc.def")
    responses.add(
        responses.GET, f"{BASE}/api/v34.03/scans",
        match=[matchers.header_matcher({"Authorization": "Bearer abc.def"})],
        json={"ok": True}, status=200,
    )
    assert client.request("GET", "/api/v34.03/scans") == {"ok": True}


@responses.activate
def test_401_raises_authentication_error(client: HttpClient) -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/authenticate",
                  json={"err": "bad creds"}, status=401)
    with pytest.raises(AuthenticationError) as exc:
        client.request("POST", "/api/v34.03/authenticate", body={"u": "x", "p": "y"})
    assert exc.value.status_code == 401


@responses.activate
def test_500_is_retried_then_raises_api_error(client: HttpClient) -> None:
    url = f"{BASE}/api/v34.03/scans"
    # Three 500s — client retries twice, fails on third attempt.
    for _ in range(3):
        responses.add(responses.GET, url, json={"err": "down"}, status=500)
    with pytest.raises(ApiError) as exc:
        client.request("GET", "/api/v34.03/scans")
    assert exc.value.status_code == 500
    # 1 initial + 2 retries == 3 calls
    assert len(responses.calls) == 3


@responses.activate
def test_500_then_200_succeeds(client: HttpClient) -> None:
    url = f"{BASE}/api/v34.03/scans"
    responses.add(responses.GET, url, json={}, status=502)
    responses.add(responses.GET, url, json={"ok": True}, status=200)
    assert client.request("GET", "/api/v34.03/scans") == {"ok": True}
    assert len(responses.calls) == 2


@responses.activate
def test_auth_failure_is_never_retried(client: HttpClient) -> None:
    url = f"{BASE}/api/v34.03/scans"
    responses.add(responses.GET, url, json={"err": "no"}, status=401)
    with pytest.raises(AuthenticationError):
        client.request("GET", "/api/v34.03/scans")
    # Exactly one call — no retries.
    assert len(responses.calls) == 1


@responses.activate
def test_204_returns_empty_dict(client: HttpClient) -> None:
    responses.add(responses.DELETE, f"{BASE}/api/v34.03/scans/123", status=204)
    assert client.request("DELETE", "/api/v34.03/scans/123") == {}
