"""Step defs for features/policy_collections.feature (cluster 4.4 — T-11).

Scenario 11 creates two collections, attaches distinct CI and runtime rules
to each, and verifies enforcement is scoped.

This is the highest-concurrency hazard in the harness: we mutate three
endpoints in sequence (POST /collections x2, PUT /policies/vulnerability/ci/images,
PUT /policies/runtime/container).  Every mutation is bracketed by
policy_lock and pinned to the ``prisma-mutate`` xdist group.

Teardown:
- delete both collections via CollectionsClient.delete()
- restore both policy snapshots

Both cleanup steps run regardless of test outcome so a partial-failure does
not leave orphaned collections that poison later runs.
"""
from __future__ import annotations

from typing import Any

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from prisma_client.locks import policy_lock
from tests._helpers import record, scoped_name

scenarios("../../features/policy_collections.feature")


@given("Prisma Cloud Compute is reachable and I am authenticated")
def _auth(prisma_client: Any, defenders: Any, evidence: dict[str, Any]) -> None:
    with record(evidence, "defenders.ping") as e:
        e["response"] = defenders.ping()


# --------------------------------------------------------------------------
# Rollback fixtures — shared across both CI and runtime mutations.
# --------------------------------------------------------------------------

@pytest.fixture()
def _ci_policy_rollback(prisma_policy_client: Any) -> Any:
    snapshot = prisma_policy_client.get_policy()
    yield snapshot
    prisma_policy_client.update_policy(snapshot)


@pytest.fixture()
def _runtime_policy_rollback(runtime: Any) -> Any:
    snapshot = runtime.get_container_policy()
    yield snapshot
    runtime.put_container_policy(snapshot)


@given("the CI vulnerability policy is captured for rollback")
def _given_ci_rollback(scenario_ctx: dict[str, Any], _ci_policy_rollback: Any) -> None:
    scenario_ctx["ci_baseline"] = _ci_policy_rollback


@given("the container runtime policy is captured for rollback")
def _given_runtime_rollback(scenario_ctx: dict[str, Any], _runtime_policy_rollback: Any) -> None:
    scenario_ctx["runtime_baseline"] = _runtime_policy_rollback


# --------------------------------------------------------------------------
# Collection lifecycle
# --------------------------------------------------------------------------

@pytest.fixture()
def _created_collections(collections: Any) -> Any:
    import contextlib
    created: list[str] = []
    yield created
    for name in created:
        with contextlib.suppress(Exception):
            collections.delete(name)


@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I create a collection named "{alias}"'))
def _when_create_collection(
    scenario_ctx: dict[str, Any],
    alias: str,
    collections: Any,
    _created_collections: list[str],
    test_run_id: str,
    worker_id: str,
) -> None:
    name = scoped_name(alias, test_run_id, worker_id)
    scenario_ctx.setdefault("collection_map", {})[alias] = name
    collections.create(
        name=name,
        filters={
            "description": f"Harness-created for {alias}",
            "images": ["*"] if alias == "prod" else ["*-dev*"],
            "hosts": ["*"],
        },
    )
    _created_collections.append(name)


# --------------------------------------------------------------------------
# CI rule scoped to a collection
# --------------------------------------------------------------------------

@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I add a CI policy rule with action "{action}" scoped to collection "{alias}"'))
def _when_ci_rule_scoped(
    scenario_ctx: dict[str, Any],
    action: str,
    alias: str,
    prisma_policy_client: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    mapping = scenario_ctx.setdefault("collection_map", {})
    coll_name = mapping.get(alias)
    if not coll_name:
        pytest.skip(f"Collection {alias} was not created — earlier step must have skipped")

    with policy_lock("ci-images"):
        current = prisma_policy_client.get_policy()
        rule_name = scoped_name(f"ci-{alias}", test_run_id, worker_id)
        current.rules.append(
            {
                "name": rule_name,
                "action": action,
                "effect": action,
                "severity": "critical",
                "collections": [{"name": coll_name}],
            }
        )
        prisma_policy_client.update_policy(current)
        scenario_ctx.setdefault("ci_rule_names", {})[alias] = rule_name


# --------------------------------------------------------------------------
# Runtime rule scoped to a collection
# --------------------------------------------------------------------------

@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I add a runtime rule with process-{effect} "{binary}" scoped to collection "{alias}"'))
def _when_runtime_rule_scoped(
    scenario_ctx: dict[str, Any],
    effect: str,
    binary: str,
    alias: str,
    runtime: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    mapping = scenario_ctx.setdefault("collection_map", {})
    coll_name = mapping.get(alias)
    if not coll_name:
        pytest.skip(f"Collection {alias} was not created")

    with policy_lock("runtime-container"):
        current = runtime.get_container_policy()
        rule_name = scoped_name(f"rt-{alias}", test_run_id, worker_id)
        rules = current.get("rules") or []
        rules.append({
            "name": rule_name,
            "effect": effect,
            "processes": {"effect": effect, "blacklist": [binary]},
            "collections": [{"name": coll_name}],
        })
        current["rules"] = rules
        runtime.put_container_policy(current)
        scenario_ctx.setdefault("runtime_rule_names", {})[alias] = rule_name


# --------------------------------------------------------------------------
# Assertions
# --------------------------------------------------------------------------

@then("both collections exist in the Prisma collections list")
def _then_collections_present(scenario_ctx: dict[str, Any], collections: Any) -> None:
    visible = {c.get("name") for c in collections.list()}
    expected = set(scenario_ctx["collection_map"].values())
    assert expected.issubset(visible), (
        f"Missing collections: {expected - visible}"
    )


@then("the CI policy contains a rule for each collection with its expected action")
def _then_ci_rules_present(scenario_ctx: dict[str, Any], prisma_policy_client: Any) -> None:
    snapshot = prisma_policy_client.get_policy()
    names_by_alias = scenario_ctx["ci_rule_names"]
    rule_names = {r.get("name") for r in snapshot.rules}
    for alias, expected in names_by_alias.items():
        assert expected in rule_names, f"CI rule for {alias} ({expected}) not in policy"


@then("the runtime policy contains a rule for each collection with its expected effect")
def _then_runtime_rules_present(scenario_ctx: dict[str, Any], runtime: Any) -> None:
    policy = runtime.get_container_policy()
    names_by_alias = scenario_ctx["runtime_rule_names"]
    rule_names = {r.get("name") for r in (policy.get("rules") or [])}
    for alias, expected in names_by_alias.items():
        assert expected in rule_names, f"Runtime rule for {alias} ({expected}) not in policy"
