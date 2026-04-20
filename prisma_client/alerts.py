"""Alert profiles + JIRA provider client (scenarios 13, 15, 18)."""
from __future__ import annotations

from typing import Any

from .http import HttpClient
from .settings import ClientSettings


class AlertProfilesClient:
    def __init__(self, settings: ClientSettings, http: HttpClient) -> None:
        self._s = settings
        self._http = http

    def list(self) -> list[dict[str, Any]]:
        return self._http.request("GET", self._s.api_path("alert-profiles")) or []

    def create_jira(
        self,
        name: str,
        jira_url: str,
        project_key: str,
        user: str,
        token: str,
        issue_type: str = "Task",
        event_types: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create a JIRA alert profile.

        Refuses to create a profile when ``jira_url`` or ``project_key`` is
        empty — that would silently post to a bogus target.  Callers MUST
        resolve these via env vars before calling.
        """
        if not jira_url or not project_key:
            raise ValueError("jira_url and project_key are required for JIRA alert profiles")
        payload = {
            "name": name,
            "jira": {
                "baseUrl": jira_url,
                "projectKey": project_key,
                "username": user,
                "token": token,
                "issueType": issue_type,
            },
            "policy": {
                "vulnerability": {"enabled": True, "allRules": True},
                "runtime": {"enabled": True, "allRules": True},
            },
        }
        if event_types:
            payload["policy"]["eventTypes"] = event_types  # type: ignore[index]
        return self._http.request("POST", self._s.api_path("alert-profiles"), body=payload) or {}

    def delete(self, profile_id: str) -> None:
        self._http.request("DELETE", self._s.api_path(f"alert-profiles/{profile_id}"))

    def test(self, profile_id: str) -> dict[str, Any]:
        return self._http.request("POST", self._s.api_path(f"alert-profiles/{profile_id}/test")) or {}
