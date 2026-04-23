"""LDAP authenticator for the Prisma Cloud Compute REST API.

Ports ``twistlock-exemption/scripts/prisma/auth.py`` with the hard-coded
``/api/v34.03/authenticate`` replaced by the version-aware helper on
``ClientSettings``.
"""
from __future__ import annotations

import logging
import time

from .exceptions import ApiError, AuthenticationError
from .http import HttpClient
from .settings import ClientSettings

_log = logging.getLogger(__name__)

# Prisma Cloud Compute JWT tokens are valid for 30 minutes.
_TOKEN_TTL_SECONDS = 30 * 60
# Refresh when this many seconds remain before expiry.
_REFRESH_BEFORE_EXPIRY_SECONDS = 5 * 60


class PrismaAuthenticator:
    """Holds a JWT with proactive refresh semantics.

    Each pytest-xdist worker owns its own instance (see ``conftest.py``).
    ``ensure_token()`` short-circuits when a still-valid token is cached;
    callers only pay the LDAP round-trip on the first call of a worker or
    when a token is within five minutes of expiry.
    """

    def __init__(
        self,
        settings: ClientSettings,
        username: str,
        password: str,
        http_client: HttpClient,
    ) -> None:
        self._settings = settings
        self._username = username
        self._password = password
        self._http = http_client
        self._token: str | None = None
        self._token_obtained_at: float | None = None

    # ------------------------------------------------------------------

    def authenticate(self) -> str:
        _log.info(
            "Authenticating with Prisma (url=%s user=%s api=%s)",
            self._settings.prisma_url, self._username[:3] + "***", self._settings.api_version,
        )
        path = self._settings.api_path("authenticate")

        try:
            response = self._http.request(
                "POST", path, body={"username": self._username, "password": self._password},
            )
        except AuthenticationError as exc:
            raise AuthenticationError(
                f"Prisma LDAP auth failed for '{self._username}' (HTTP {exc.status_code})",
                status_code=exc.status_code,
                response_body=exc.response_body,
            ) from exc
        except ApiError as exc:
            raise ApiError(
                f"Prisma auth request failed: {exc.message}",
                status_code=exc.status_code,
                response_body=exc.response_body,
            ) from exc

        token = response.get("token") if isinstance(response, dict) else None
        if not token:
            raise AuthenticationError(
                "Prisma auth response missing 'token' field",
                status_code=None,
                response_body="<redacted — missing token field>",
            )

        self._token = token
        self._token_obtained_at = time.monotonic()
        return token

    def ensure_token(self) -> str:
        if self._token is not None and self._token_obtained_at is not None:
            elapsed = time.monotonic() - self._token_obtained_at
            remaining = _TOKEN_TTL_SECONDS - elapsed
            if remaining > _REFRESH_BEFORE_EXPIRY_SECONDS:
                return self._token
            _log.info("Prisma JWT nearing expiry (%ds left); refreshing", int(remaining))
        return self.authenticate()

    def get_authenticated_client(self) -> HttpClient:
        token = self.ensure_token()
        self._http.set_token(token)
        return self._http
