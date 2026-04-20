"""Collections client for scoped policy enforcement (scenario 11)."""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class CollectionsClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def list(self) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("collections")) or []

    def create(self, name: str, filters: dict[str, Any]) -> dict[str, Any]:
        payload = {"name": name, **filters}
        return self._http.request("POST", self._s.api_path("collections"), body=payload) or {}

    def delete(self, name: str) -> None:
        # Prisma uses name-in-path for the delete.
        self._http.request("DELETE", self._s.api_path(f"collections/{name}"))
