"""Thin client around the CI / image scan endpoints.

Endpoints covered:

* ``GET /api/{api_version}/scans``           — CI scan results
* ``GET /api/{api_version}/images``          — deployed image inventory
* ``GET /api/{api_version}/stats/vulnerabilities``            — JSON stats
* ``GET /api/{api_version}/stats/vulnerabilities/download``   — CSV download
* ``GET /api/{api_version}/scans/download``  — CI scan CSV download
* ``GET /api/{api_version}/images/download`` — deployed image CSV download

Use this module for scenarios 1, 3, 4, 6, 17, 21, 24, 29, 41, 42.
"""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class ScansClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def list_ci_scans(self, **params: Any) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("scans"), params=params) or []

    def list_images(self, **params: Any) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("images"), params=params) or []

    def vuln_stats(self, **params: Any) -> dict[str, Any]:
        return self._http.request("GET", self._s.api_path("stats/vulnerabilities"), params=params) or {}

    # Download endpoints return bytes (CSV).  ``HttpClient.request`` returns
    # parsed JSON; these helpers need raw bytes, so they go through the
    # underlying session directly.
    def download_vuln_csv(self, **params: Any) -> bytes:
        return self._raw("GET", self._s.api_path("stats/vulnerabilities/download"), params=params)

    def download_ci_csv(self, **params: Any) -> bytes:
        return self._raw("GET", self._s.api_path("scans/download"), params=params)

    def download_images_csv(self, **params: Any) -> bytes:
        return self._raw("GET", self._s.api_path("images/download"), params=params)

    def _raw(self, method: str, path: str, params: dict[str, Any] | None = None) -> bytes:
        # Use the session on HttpClient directly — we want bytes, not JSON.
        # ``HttpClient._session`` is private but documented contractually here
        # as the thread-safe transport.
        url = f"{self._http._base_url}{path}"
        resp = self._http._session.request(
            method, url, params=params,
            headers={"Authorization": f"Bearer {self._http._token}"} if self._http._token else {},
            timeout=self._http._timeout,
        )
        resp.raise_for_status()
        return resp.content
