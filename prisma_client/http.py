"""HTTP client — ``requests.Session``-backed.

Mirrors the exemption repo's ``scripts/http.py`` contract (``set_token`` /
``request`` / JSON in-out) but switches the transport to ``requests.Session``
so that under pytest-xdist the TCP connection pool is reused across the many
quick calls a test run generates.

When the shared wheel is published, the exemption repo will adopt this
implementation and its own ``urllib``-based module will be retired.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any

import requests

from .exceptions import ApiError, AuthenticationError, ConfigError

_log = logging.getLogger(__name__)
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


class HttpClient:
    """Thin JSON-over-HTTPS client with retries and Bearer-token injection.

    Thread- and process-safe when each worker owns its own instance.  The
    test harness constructs one per pytest-xdist worker (see ``conftest.py``).
    """

    def __init__(
        self,
        base_url: str,
        timeout: int = 30,
        max_retries: int = 3,
        base_delay_seconds: float = 1.0,
        verify: bool | str = True,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._max_retries = max_retries
        self._base_delay = base_delay_seconds
        if isinstance(verify, str) and not os.path.isfile(verify):
            raise ConfigError(f"CA bundle path does not exist: {verify}")
        self._session = requests.Session()
        self._session.verify = verify
        self._token: str | None = None

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    def set_token(self, token: str) -> None:
        self._token = token

    def clear_token(self) -> None:
        self._token = None

    def close(self) -> None:
        self._session.close()

    # ------------------------------------------------------------------
    # Public request interface
    # ------------------------------------------------------------------

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | list[Any] | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        url = path if path.startswith("http") else f"{self._base_url}{path}"
        attempt = 0
        last_exc: Exception | None = None

        while True:
            try:
                return self._execute(method, url, body, headers, params)
            except AuthenticationError:
                # Never retry auth failures.
                raise
            except ApiError as exc:
                last_exc = exc
                if attempt >= self._max_retries or not self._is_retryable(exc):
                    raise
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_exc = exc
                if attempt >= self._max_retries:
                    raise ApiError(
                        f"Network error after {attempt + 1} attempt(s): {exc}"
                    ) from exc

            delay = min(self._base_delay * (2 ** attempt), 60.0)
            _log.warning(
                "transient failure on %s %s -> retrying in %.1fs (attempt %d/%d): %s",
                method, url, delay, attempt + 1, self._max_retries, last_exc,
            )
            time.sleep(delay)
            attempt += 1

    def request_raw(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> bytes:
        """Like ``request()`` but returns raw bytes instead of parsed JSON.

        Used for CSV download endpoints where ``resp.json()`` would fail.
        """
        url = path if path.startswith("http") else f"{self._base_url}{path}"
        headers = self._build_headers(None)
        resp = self._session.request(
            method=method.upper(),
            url=url,
            headers=headers,
            timeout=self._timeout,
            params=params,
        )
        if resp.status_code >= 400:
            raise ApiError(
                f"HTTP {resp.status_code} from {method.upper()} {url}",
                status_code=resp.status_code,
                response_body=resp.text,
            )
        return resp.content

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _execute(
        self,
        method: str,
        url: str,
        body: dict[str, Any] | list[Any] | None,
        extra_headers: dict[str, str] | None,
        params: dict[str, Any] | None,
    ) -> Any:
        headers = self._build_headers(extra_headers)
        resp = self._session.request(
            method=method.upper(),
            url=url,
            json=body,
            headers=headers,
            timeout=self._timeout,
            params=params,
        )

        if resp.status_code in {401, 403}:
            raise AuthenticationError(
                f"Authentication failed for {method.upper()} {url}",
                status_code=resp.status_code,
                response_body=resp.text,
            )

        if resp.status_code >= 400:
            raise ApiError(
                f"HTTP {resp.status_code} from {method.upper()} {url}",
                status_code=resp.status_code,
                response_body=resp.text,
            )

        if resp.status_code == 204 or not resp.content:
            return {}

        try:
            return resp.json()
        except requests.exceptions.JSONDecodeError as exc:
            raise ApiError(
                f"Non-JSON response from {method.upper()} {url}: {resp.text[:200]}",
                status_code=resp.status_code,
            ) from exc

    def _build_headers(self, extra: dict[str, str] | None) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if extra:
            headers.update(extra)
        return headers

    @staticmethod
    def _is_retryable(exc: ApiError) -> bool:
        return exc.status_code is not None and exc.status_code in _RETRYABLE_STATUS_CODES
