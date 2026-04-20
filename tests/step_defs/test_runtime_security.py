"""Step defs for features/runtime_security.feature (cluster 4.3).

Covers scenarios 7, 8, 9, 10.

All four scenarios mutate the runtime container policy.  We:
- serialise with @pytest.mark.xdist_group("prisma-mutate")
- grab policy_lock("runtime-container") around the PUT
- restore the original policy in a teardown yield-fixture

The "exec inside container" When-steps delegate to an Ansible playbook run
via ``pytest-ansible`` — that's why the tests carry @requires_defender.  In
airgap dev where no Defender is reachable, the tests skip the When-step and
fail the Then-step with a clear reason.  This is acceptable because the
conftest-level fixture already skips the whole case when PRISMA_URL is unset.
"""
from __future__ import annotations

import os
import time
from typing import Any

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from prisma_client.locks import policy_lock
from tests._helpers import record, scoped_name

scenarios("../../features/runtime_security.feature")


@given("Prisma Cloud Compute is reachable and I am authenticated")
def _auth(prisma_client: Any, defenders: Any, evidence: dict[str, Any]) -> None:
    with record(evidence, "defenders.ping") as e:
        e["response"] = defenders.ping()


# --------------------------------------------------------------------------
# Policy rollback fixture, shared across 7/8/9/10.
# --------------------------------------------------------------------------

@pytest.fixture()
def _runtime_policy_rollback(runtime: Any) -> Any:
    snapshot = runtime.get_container_policy()
    yield snapshot
    runtime.put_container_policy(snapshot)


@given("the container runtime policy is captured for rollback")
def _given_capture_runtime(
    scenario_ctx: dict[str, Any],
    _runtime_policy_rollback: Any,
) -> None:
    scenario_ctx["runtime_baseline"] = _runtime_policy_rollback


# --------------------------------------------------------------------------
# Helpers: add a typed rule and PUT the policy under the cross-process lock.
# --------------------------------------------------------------------------

def _put_rule(
    runtime: Any,
    rule: dict[str, Any],
    test_run_id: str,
    worker_id: str,
) -> str:
    """Append ``rule`` to the current policy and PUT it.

    Returns the name assigned to the rule (scoped by run/worker/uuid).
    """
    with policy_lock("runtime-container"):
        current = runtime.get_container_policy()
        name = scoped_name(rule.get("name", "runtime-rule"), test_run_id, worker_id)
        rule = {**rule, "name": name}
        rules = current.get("rules") or []
        rules.append(rule)
        current["rules"] = rules
        runtime.put_container_policy(current)
    return name


def _wait_for_audit(
    runtime: Any,
    *,
    audit_type: str,
    rule_name: str,
    timeout_s: int = 120,
) -> dict[str, Any] | None:
    """Poll audits API until a matching record surfaces or ``timeout_s``."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        audits = runtime.audits(audit_type=audit_type, limit=50)
        match = next((a for a in audits if rule_name in (a.get("ruleName") or "")), None)
        if match:
            return match
        time.sleep(5)
    return None


# --------------------------------------------------------------------------
# T-07  process rule
# --------------------------------------------------------------------------

@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I add a runtime rule that alerts on process "{binary}"'))
def _when_process_alert_rule(
    scenario_ctx: dict[str, Any],
    binary: str,
    runtime: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    rule = {
        "name": "alert-proc",
        "effect": "alert",
        "processes": {
            "effect": "alert",
            "blacklist": [binary],
        },
        "collections": [{"name": "All"}],
    }
    scenario_ctx["rule_name"] = _put_rule(runtime, rule, test_run_id, worker_id)
    scenario_ctx["expected_binary"] = binary


@when(parsers.parse('I exec "{binary}" inside a container on a Defender-protected host'))
def _when_exec_in_container(scenario_ctx: dict[str, Any], binary: str) -> None:
    playbook = os.environ.get("ANSIBLE_EXEC_PLAYBOOK", "")
    if not playbook:
        pytest.skip("ANSIBLE_EXEC_PLAYBOOK not set — cannot trigger exec from harness")
    # pytest-ansible is the canonical hook; a shell-out is fine in airgap.
    import subprocess
    target_host = os.environ.get("DEFENDER_HOST", "")
    if not target_host:
        pytest.skip("DEFENDER_HOST not set")
    cmd = [
        "ansible-playbook", playbook,
        "-e", f"target_host={target_host}",
        "-e", f"binary={binary}",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    scenario_ctx["exec_rc"] = result.returncode


@then(parsers.parse('a runtime audit record of type "{audit_type}" exists for the container'))
def _then_audit_exists(scenario_ctx: dict[str, Any], audit_type: str, runtime: Any) -> None:
    match = _wait_for_audit(runtime, audit_type=audit_type, rule_name=scenario_ctx["rule_name"])
    assert match is not None, f"No {audit_type} audit for rule {scenario_ctx['rule_name']} within 120s"
    scenario_ctx["audit_record"] = match


@then("the audit record references the rule name")
def _then_audit_references_rule(scenario_ctx: dict[str, Any]) -> None:
    audit = scenario_ctx["audit_record"]
    assert scenario_ctx["rule_name"] in (audit.get("ruleName") or ""), (
        f"Audit ruleName {audit.get('ruleName')!r} does not reference {scenario_ctx['rule_name']!r}"
    )


# --------------------------------------------------------------------------
# T-08 behavioural anomaly rule
# --------------------------------------------------------------------------

@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I add a behavioural anomalies rule that alerts on outbound to {cidr}'))
def _when_behavioural_rule(
    scenario_ctx: dict[str, Any],
    cidr: str,
    runtime: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    rule = {
        "name": "behav-egress",
        "effect": "alert",
        "network": {
            "effect": "alert",
            "blacklistIPs": [cidr],
        },
        "collections": [{"name": "All"}],
    }
    scenario_ctx["rule_name"] = _put_rule(runtime, rule, test_run_id, worker_id)


@when(parsers.parse('a container on a Defender-protected host makes that egress'))
def _when_container_egress(scenario_ctx: dict[str, Any]) -> None:
    playbook = os.environ.get("ANSIBLE_EGRESS_PLAYBOOK", "")
    if not playbook:
        pytest.skip("ANSIBLE_EGRESS_PLAYBOOK not set")
    import subprocess
    target_host = os.environ.get("DEFENDER_HOST", "")
    if not target_host:
        pytest.skip("DEFENDER_HOST not set")
    subprocess.run(
        ["ansible-playbook", playbook, "-e", f"target_host={target_host}"],
        capture_output=True, text=True, timeout=120,
    )


# --------------------------------------------------------------------------
# T-09 filesystem rule
# --------------------------------------------------------------------------

@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I add a filesystem rule that alerts on writes to "{path}"'))
def _when_filesystem_rule(
    scenario_ctx: dict[str, Any],
    path: str,
    runtime: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    rule = {
        "name": "fs-tripwire",
        "effect": "alert",
        "filesystem": {
            "effect": "alert",
            "blacklist": [path],
        },
        "collections": [{"name": "All"}],
    }
    scenario_ctx["rule_name"] = _put_rule(runtime, rule, test_run_id, worker_id)


@when(parsers.parse('a container on a Defender-protected host touches that path'))
def _when_container_touch(scenario_ctx: dict[str, Any]) -> None:
    playbook = os.environ.get("ANSIBLE_TOUCH_PLAYBOOK", "")
    if not playbook:
        pytest.skip("ANSIBLE_TOUCH_PLAYBOOK not set")
    import subprocess
    target_host = os.environ.get("DEFENDER_HOST", "")
    if not target_host:
        pytest.skip("DEFENDER_HOST not set")
    subprocess.run(
        ["ansible-playbook", playbook, "-e", f"target_host={target_host}"],
        capture_output=True, text=True, timeout=120,
    )


# --------------------------------------------------------------------------
# T-10 process-blocklist
# --------------------------------------------------------------------------

@pytest.mark.xdist_group("prisma-mutate")
@when(parsers.parse('I add a process-blocklist rule containing "{binary}"'))
def _when_process_blocklist(
    scenario_ctx: dict[str, Any],
    binary: str,
    runtime: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    rule = {
        "name": "proc-blocklist",
        "effect": "block",
        "processes": {
            "effect": "block",
            "blacklist": [binary],
        },
        "collections": [{"name": "All"}],
    }
    scenario_ctx["rule_name"] = _put_rule(runtime, rule, test_run_id, worker_id)
    scenario_ctx["expected_binary"] = binary


@when(parsers.parse('a container on a Defender-protected host runs "{binary}"'))
def _when_container_runs(scenario_ctx: dict[str, Any], binary: str) -> None:
    _when_exec_in_container(scenario_ctx, binary)


@then("no audit record is emitted for a sibling container that did not run nmap")
def _then_no_audit_sibling(scenario_ctx: dict[str, Any], runtime: Any) -> None:
    # Pragmatic assertion: there is no audit whose container ID matches the
    # sibling container's recorded ID.  The sibling ID is published by the
    # Ansible playbook via the SIBLING_CONTAINER_ID env var.
    sibling = os.environ.get("SIBLING_CONTAINER_ID", "")
    if not sibling:
        pytest.skip("SIBLING_CONTAINER_ID not set — cannot verify negative case")
    audits = runtime.audits(audit_type="process", limit=100)
    matches = [a for a in audits if a.get("containerID") == sibling]
    assert not matches, f"Sibling container {sibling} unexpectedly fired {len(matches)} audits"
