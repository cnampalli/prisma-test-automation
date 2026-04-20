"""Step defs for features/element_manager.feature (cluster 4.6).

Scenario 22 is active; 5, 16, 19, 23 are deferred and carry the
@deferred marker which pytest skips automatically via the hook below.

The deferred scenarios exist only so the traceability matrix remains
46-wide — they emit a clear skip message citing the delivery scope.
"""
from __future__ import annotations

from typing import Any

import pytest
from pytest_bdd import given, scenarios, then, when

from tests._helpers import record

scenarios("../../features/element_manager.feature")


@given("Prisma Cloud Compute is reachable and I am authenticated")
def _auth(prisma_client: Any, defenders: Any, evidence: dict[str, Any]) -> None:
    with record(evidence, "defenders.ping") as e:
        e["response"] = defenders.ping()


# --------------------------------------------------------------------------
# T-22 — REST coverage across element-manager surfaces
# --------------------------------------------------------------------------

@when("I GET /defenders")
def _when_get_defenders(scenario_ctx: dict[str, Any], defenders: Any) -> None:
    scenario_ctx["defenders"] = defenders.list()


@when("I GET /settings/system/status")
def _when_get_system_status(scenario_ctx: dict[str, Any], defenders: Any) -> None:
    scenario_ctx["system_status"] = defenders.system_status()


@when("I GET /settings/logging")
def _when_get_logging(scenario_ctx: dict[str, Any], prisma_client: Any, prisma_settings: Any) -> None:
    path = prisma_settings.api_path("settings/logging")
    scenario_ctx["logging_settings"] = prisma_client.request("GET", path) or {}


@when("I GET /users")
def _when_get_users(scenario_ctx: dict[str, Any], prisma_client: Any, prisma_settings: Any) -> None:
    path = prisma_settings.api_path("users")
    scenario_ctx["users"] = prisma_client.request("GET", path) or []


@then("every response returns a success status")
def _then_all_ok(scenario_ctx: dict[str, Any]) -> None:
    # Each GET above would have raised ApiError on a non-2xx status; surviving
    # to here proves success.  We simply assert that each response field is set
    # (even if empty list/dict).
    for key in ("defenders", "system_status", "logging_settings", "users"):
        assert key in scenario_ctx, f"Missing {key} — earlier step failed silently"


@then("system status reports a non-empty version string")
def _then_version(scenario_ctx: dict[str, Any]) -> None:
    status = scenario_ctx["system_status"]
    version = status.get("console", {}).get("version") or status.get("version")
    assert version, f"No version string in system status: {status}"


# --------------------------------------------------------------------------
# Deferred scenarios — 5, 16, 19, 23.
# --------------------------------------------------------------------------

@given("splunk is not in this delivery's scope")
@given("anchore enterprise is not in this delivery's scope")
@given("soar integration is not in this delivery's scope")
def _given_deferred(request: pytest.FixtureRequest) -> None:
    pytest.skip(
        f"Scenario is deferred and out of delivery scope: {request.node.name}"
    )


@then("this scenario is marked deferred")
def _then_deferred_noop() -> None:
    # Unreachable — the @given step already skipped.  Present to satisfy the
    # feature file grammar.
    raise AssertionError("Unreachable — deferred scenario should have skipped")
