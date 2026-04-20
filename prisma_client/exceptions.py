"""Exception hierarchy for the Prisma client."""
from __future__ import annotations


class PrismaClientError(Exception):
    """Base class for every error raised by ``prisma_client``."""


class ConfigError(PrismaClientError):
    """Misconfigured settings or missing credentials."""


class ApiError(PrismaClientError):
    """HTTP or network failure against the Prisma API."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        response_body: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.response_body = response_body


class AuthenticationError(ApiError):
    """Prisma rejected the LDAP credentials or the JWT was invalid."""
