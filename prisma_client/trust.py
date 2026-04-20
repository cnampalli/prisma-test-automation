"""Trusted-images / signature settings (scenarios 37, 43)."""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class TrustClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def get_trust_data(self) -> dict[str, Any]:
        return self._http.request("GET", self._s.api_path("trust/data")) or {}

    def put_trust_data(self, payload: dict[str, Any]) -> None:
        self._http.request("PUT", self._s.api_path("trust/data"), body=payload)

    def admission_audits(self, **params: Any) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("audits/admission"), params=params) or []
