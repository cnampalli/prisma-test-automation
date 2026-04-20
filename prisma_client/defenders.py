"""Defender inventory + system status (scenarios 1, 22, 35, 39)."""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class DefendersClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def list(self) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("defenders")) or []

    def system_status(self) -> dict[str, Any]:
        return self._http.request("GET", self._s.api_path("settings/system/status")) or {}

    def ping(self) -> dict[str, Any]:
        return self._http.request("GET", self._s.api_path("_ping")) or {}
