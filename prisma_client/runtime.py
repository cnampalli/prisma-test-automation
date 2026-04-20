"""Runtime-defense policy + audit client.

Endpoints covered:

* ``GET /api/{api_version}/policies/runtime/container``
* ``PUT /api/{api_version}/policies/runtime/container``  (full replacement)
* ``GET /api/{api_version}/audits/runtime/container``    (with type filter)

Used for scenarios 7, 8, 9, 10, 14, 15.
"""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class RuntimeClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def get_container_policy(self) -> dict[str, Any]:
        return self._http.request("GET", self._s.api_path("policies/runtime/container")) or {}

    def put_container_policy(self, payload: dict[str, Any]) -> None:
        self._http.request("PUT", self._s.api_path("policies/runtime/container"), body=payload)

    def audits(self, audit_type: str | None = None, **params: Any) -> list[dict[str, Any]]:
        if audit_type:
            params["type"] = audit_type
        return self._http.request("GET", self._s.api_path("audits/runtime/container"), params=params) or []
