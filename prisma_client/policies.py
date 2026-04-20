"""CI vulnerability policy client with read-modify-write discipline.

The Prisma PUT on ``/policies/vulnerability/ci/images`` replaces the entire
policy; callers MUST GET first, mutate locally, then PUT.  This module
provides no enforcement of that rule — the lock in ``prisma_client.locks``
plus the ``@pytest.mark.xdist_group`` annotation are the guards that keep
the harness and the production exemption tool from clobbering each other.
"""
from __future__ import annotations

import logging

from .exceptions import ApiError
from .http import HttpClient
from .models import PolicySnapshot
from .settings import ClientSettings

_log = logging.getLogger(__name__)


class PolicyClient:
    def __init__(
        self,
        settings: ClientSettings,
        http: HttpClient,
        dry_run: bool = False,
    ) -> None:
        self._settings = settings
        self._http = http
        self._dry_run = dry_run

    def get_policy(self) -> PolicySnapshot:
        path = self._settings.api_path("policies/vulnerability/ci/images")
        try:
            raw = self._http.request("GET", path)
        except ApiError as exc:
            raise ApiError(
                f"Failed to GET CI image vuln policy: {exc.message}",
                status_code=exc.status_code, response_body=exc.response_body,
            ) from exc
        snap = PolicySnapshot.from_dict(raw)
        _log.info("Retrieved CI vuln policy (rules=%d type=%s)", len(snap.rules), snap.policy_type)
        return snap

    def update_policy(self, snapshot: PolicySnapshot) -> None:
        payload = snapshot.to_dict()
        rule_count = len(snapshot.rules)
        path = self._settings.api_path("policies/vulnerability/ci/images")

        if self._dry_run:
            _log.info("[DRY RUN] would PUT policy (rules=%d path=%s)", rule_count, path)
            return

        _log.info("PUT CI vuln policy (rules=%d path=%s)", rule_count, path)
        try:
            self._http.request("PUT", path, body=payload)
        except ApiError as exc:
            raise ApiError(
                f"Failed to PUT CI image vuln policy: {exc.message}",
                status_code=exc.status_code, response_body=exc.response_body,
            ) from exc
