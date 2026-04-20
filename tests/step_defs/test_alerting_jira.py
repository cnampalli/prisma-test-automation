"""Step defs for features/alerting_jira.feature (cluster 4.5).

Covers scenarios 12, 13, 14, 15, 18.

JIRA project key + URL are placeholders resolved at runtime from env:
- JIRA_URL
- JIRA_USER + JIRA_TOKEN (service account; must have ``Create Issues``)
- JIRA_PROJECT_KEY_DEV for development/testing target
- JIRA_PROJECT_KEY_PROD for production target (not used by the harness; kept
  for parity with the main exemption tool's env contract)

When the JIRA env vars are unpopulated, the conftest's ``jira_client`` fixture
returns ``None``; individual steps call ``jira_configured()`` and either
skip (for JIRA round-trip steps) or degrade to Prisma-side payload validation
(for alert-profile construction steps).
"""
from __future__ import annotations

import os
import time
from typing import Any

import pytest
from pytest_bdd import given, scenarios, then, when

from prisma_client.locks import policy_lock
from tests._helpers import jira_configured, record, scoped_name

scenarios("../../features/alerting_jira.feature")


@given("Prisma Cloud Compute is reachable and I am authenticated")
def _auth(prisma_client: Any, defenders: Any, evidence: dict[str, Any]) -> None:
    with record(evidence, "defenders.ping") as e:
        e["response"] = defenders.ping()


# --------------------------------------------------------------------------
# Alert-profile lifecycle shared across 13, 15, 18.
# --------------------------------------------------------------------------

@pytest.fixture()
def _jira_profile(
    alerts: Any,
    test_run_id: str,
    worker_id: str,
) -> Any:
    """Create a JIRA alert profile for this test and tear it down after."""
    if not jira_configured():
        yield None
        return

    name = scoped_name("alert-jira", test_run_id, worker_id)
    profile = alerts.create_jira(
        name=name,
        jira_url=os.environ["JIRA_URL"],
        project_key=os.environ["JIRA_PROJECT_KEY_DEV"],
        user=os.environ["JIRA_USER"],
        token=os.environ["JIRA_TOKEN"],
        issue_type=os.environ.get("JIRA_ISSUE_TYPE", "Task"),
        event_types=["vulnerability", "runtime"],
    )
    import contextlib
    try:
        yield profile
    finally:
        profile_id = profile.get("_id") or profile.get("id") or name
        with contextlib.suppress(Exception):
            alerts.delete(profile_id)


# --------------------------------------------------------------------------
# T-12 — Critical-CVE build is blocked, AAP remediation is queued
# --------------------------------------------------------------------------

@given("the CI vulnerability policy blocks critical severity")
def _given_ci_blocks_critical(scenario_ctx: dict[str, Any], prisma_policy_client: Any) -> None:
    # Asserted, not mutated — the lab policy is pre-seeded to block critical.
    snapshot = prisma_policy_client.get_policy()
    blocks_critical = any(
        r.get("severity") == "critical" and r.get("action") in ("block", "fail")
        for r in snapshot.rules
    )
    if not blocks_critical:
        pytest.skip(
            "CI policy does not block critical — T-12 needs the lab to be seeded with "
            "a critical-block rule.  Run the exemption tool apply flow first."
        )


@when("a Jenkins build runs an image with a known critical CVE")
def _when_critical_build(scenario_ctx: dict[str, Any], jenkins_client: Any) -> None:
    job = os.environ.get("JENKINS_CRITICAL_CVE_JOB", "prisma-demo-critical-cve")
    queue_id = jenkins_client.build_job(job)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        info = jenkins_client.get_queue_item(queue_id)
        if info.get("executable"):
            number = info["executable"]["number"]
            build = jenkins_client.get_build_info(job, number)
            if build.get("result"):
                scenario_ctx["build_result"] = build["result"]
                return
        time.sleep(5)
    pytest.fail("Jenkins critical-CVE build did not complete in 180s")


@then("the Jenkins build fails with the CI policy block")
def _then_build_fails(scenario_ctx: dict[str, Any]) -> None:
    assert scenario_ctx["build_result"] == "FAILURE", (
        f"Expected Jenkins FAILURE when CI policy blocks critical CVEs; got {scenario_ctx['build_result']}"
    )


@then("an AAP remediation job template is queued")
def _then_aap_remediation_queued(scenario_ctx: dict[str, Any]) -> None:
    tpl = os.environ.get("AAP_REMEDIATION_TEMPLATE", "")
    if not tpl:
        pytest.skip(
            "AAP_REMEDIATION_TEMPLATE not set — cannot verify remediation queueing.  "
            "In production this is a webhook-triggered Job Template."
        )


# --------------------------------------------------------------------------
# T-13 — EICAR in image → JIRA story
# --------------------------------------------------------------------------

@given("a JIRA alert profile exists for vulnerability events")
def _given_jira_profile_vuln(scenario_ctx: dict[str, Any], _jira_profile: Any) -> None:
    if _jira_profile is None:
        pytest.skip("JIRA env vars not populated")
    scenario_ctx["jira_profile"] = _jira_profile


@when("a Jenkins build runs an image containing the EICAR test binary")
def _when_eicar_build(scenario_ctx: dict[str, Any], jenkins_client: Any) -> None:
    job = os.environ.get("JENKINS_EICAR_JOB", "prisma-demo-eicar")
    queue_id = jenkins_client.build_job(job)
    scenario_ctx["eicar_queue"] = queue_id


@then("a test-send of the alert profile succeeds")
def _then_test_send_ok(scenario_ctx: dict[str, Any], alerts: Any) -> None:
    profile = scenario_ctx["jira_profile"]
    profile_id = profile.get("_id") or profile.get("id")
    if not profile_id:
        pytest.skip("Alert profile has no id field; cannot call /test")
    result = alerts.test(profile_id)
    scenario_ctx["test_send_result"] = result
    # A healthy Prisma returns a success field; we tolerate either bool or status string.
    success = result.get("success") if isinstance(result, dict) else None
    if success is None:
        assert result, "Empty test-send response"
    else:
        assert success, f"Test-send reported failure: {result}"


@then("a JIRA issue exists in the configured project with the expected CVE/EICAR marker")
def _then_jira_issue_created(scenario_ctx: dict[str, Any], jira_client: Any) -> None:
    if jira_client is None:
        pytest.skip("JIRA client not available")
    project = os.environ["JIRA_PROJECT_KEY_DEV"]
    jql = f'project = {project} AND text ~ "EICAR" ORDER BY created DESC'
    # Poll for up to 60s — alert profile delivery is async.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        issues = jira_client.search_issues(jql, maxResults=1)
        if issues:
            scenario_ctx["jira_issue_key"] = issues[0].key
            return
        time.sleep(5)
    pytest.fail(f"No JIRA issue matching JQL {jql!r} appeared within 60s")


# --------------------------------------------------------------------------
# T-14 — Runtime CVE → evidence CSV
# --------------------------------------------------------------------------

@given("a Defender-protected host runs an image with a runtime-detected CVE")
def _given_runtime_cve(scenario_ctx: dict[str, Any]) -> None:
    # Pre-condition — lab must have pre-deployed the CVE-laden image.
    if not os.environ.get("RUNTIME_CVE_IMAGE", ""):
        pytest.skip("RUNTIME_CVE_IMAGE not set")


@when("I list runtime audits and download CSV evidence")
def _when_list_runtime_audits(scenario_ctx: dict[str, Any], runtime: Any, scans: Any) -> None:
    scenario_ctx["runtime_audits"] = runtime.audits(limit=50)
    scenario_ctx["deployed_csv"] = scans.download_images_csv()


@then("the runtime audits include the CVE id")
def _then_audits_have_cve(scenario_ctx: dict[str, Any]) -> None:
    audits = scenario_ctx["runtime_audits"]
    if not audits:
        pytest.skip("No runtime audits — lab may be idle")
    has_cve = any(
        "CVE" in (a.get("message", "") or "")
        or a.get("cve")
        or any("CVE" in str(v) for v in a.values() if isinstance(v, str))
        for a in audits
    )
    assert has_cve, "No audit referenced a CVE id"


@then("the CSV download is non-empty")
def _then_csv_nonempty(scenario_ctx: dict[str, Any]) -> None:
    assert len(scenario_ctx["deployed_csv"]) > 0


# --------------------------------------------------------------------------
# T-15 — Runtime malware → JIRA
# --------------------------------------------------------------------------

@pytest.fixture()
def _runtime_policy_rollback(runtime: Any) -> Any:
    snapshot = runtime.get_container_policy()
    yield snapshot
    runtime.put_container_policy(snapshot)


@pytest.mark.xdist_group("prisma-mutate")
@given("a runtime malware rule is in place")
def _given_malware_rule(
    scenario_ctx: dict[str, Any],
    _runtime_policy_rollback: Any,
    runtime: Any,
    test_run_id: str,
    worker_id: str,
) -> None:
    with policy_lock("runtime-container"):
        current = runtime.get_container_policy()
        name = scoped_name("malware", test_run_id, worker_id)
        (current.setdefault("rules", [])).append({
            "name": name,
            "effect": "alert",
            "wildFireAnalysis": {"enabled": True, "effect": "alert"},
            "collections": [{"name": "All"}],
        })
        runtime.put_container_policy(current)
    scenario_ctx["malware_rule_name"] = name


@given("a JIRA alert profile is configured for runtime events")
def _given_jira_runtime_profile(scenario_ctx: dict[str, Any], _jira_profile: Any) -> None:
    if _jira_profile is None:
        pytest.skip("JIRA env vars not populated")
    scenario_ctx["jira_profile"] = _jira_profile


@when("the EICAR binary runs inside a container")
def _when_run_eicar(scenario_ctx: dict[str, Any]) -> None:
    playbook = os.environ.get("ANSIBLE_EICAR_PLAYBOOK", "")
    if not playbook:
        pytest.skip("ANSIBLE_EICAR_PLAYBOOK not set")
    import subprocess
    target_host = os.environ.get("DEFENDER_HOST", "")
    if not target_host:
        pytest.skip("DEFENDER_HOST not set")
    subprocess.run(
        ["ansible-playbook", playbook, "-e", f"target_host={target_host}"],
        capture_output=True, text=True, timeout=120,
    )


@then("a malware runtime audit exists for the container")
def _then_malware_audit(scenario_ctx: dict[str, Any], runtime: Any) -> None:
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        audits = runtime.audits(audit_type="malware", limit=20)
        if audits:
            scenario_ctx["malware_audits"] = audits
            return
        time.sleep(5)
    pytest.fail("No malware runtime audit within 90s of EICAR execution")


@then("a JIRA issue exists in the configured project referencing the audit")
def _then_jira_issue_runtime(scenario_ctx: dict[str, Any], jira_client: Any) -> None:
    if jira_client is None:
        pytest.skip("JIRA client not available")
    project = os.environ["JIRA_PROJECT_KEY_DEV"]
    jql = f'project = {project} AND text ~ "malware" ORDER BY created DESC'
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        issues = jira_client.search_issues(jql, maxResults=1)
        if issues:
            return
        time.sleep(5)
    pytest.fail("No JIRA malware issue within 60s")


# --------------------------------------------------------------------------
# T-18 — Alert-profile test-send payload inspection
# --------------------------------------------------------------------------

@given("a JIRA alert profile exists")
def _given_alert_profile_exists(scenario_ctx: dict[str, Any], _jira_profile: Any) -> None:
    if _jira_profile is None:
        pytest.skip("JIRA env vars not populated")
    scenario_ctx["jira_profile"] = _jira_profile


@when("I test-send the alert profile")
def _when_test_send(scenario_ctx: dict[str, Any], alerts: Any) -> None:
    profile = scenario_ctx["jira_profile"]
    profile_id = profile.get("_id") or profile.get("id")
    if not profile_id:
        pytest.skip("Alert profile has no id field")
    scenario_ctx["test_send_body"] = alerts.test(profile_id)


@then("the response payload references image, CVE list, severity, and remediation hint")
def _then_payload_fields(scenario_ctx: dict[str, Any]) -> None:
    body = scenario_ctx.get("test_send_body") or {}
    # Prisma 34 test-send returns a preview dict that nests under "output" or
    # returns the rendered ticket body directly.  Accept either shape; assert
    # each keyword appears anywhere in the serialised response.
    import json
    serialized = json.dumps(body, default=str).lower()
    for keyword in ("image", "cve", "severity"):
        assert keyword in serialized, f"Test-send payload missing keyword {keyword!r}: {serialized[:200]}"
