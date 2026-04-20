"""Registry settings + on-demand scan (scenarios 2, 20, 26, 28)."""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class RegistryClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def get_settings(self) -> dict[str, Any]:
        return self._http.request("GET", self._s.api_path("settings/registry")) or {}

    def put_settings(self, payload: dict[str, Any]) -> None:
        self._http.request("PUT", self._s.api_path("settings/registry"), body=payload)

    def list_images(self, **params: Any) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("registry"), params=params) or []

    def trigger_scan(self) -> None:
        # Prisma 34: POST /registry/scan triggers an on-demand scan of all
        # configured registries.  No body.
        self._http.request("POST", self._s.api_path("registry/scan"))
