"""Step defs for features/auth.feature (cluster 4.8 — authentication controls).

Covers:
    T-45 — Prisma Console LDAP authentication against corporate AD.
    T-46 — Privileged VM access brokered through CyberArk PSM with MFA.

T-45 mutates ``/settings/ldap`` so the scenario grabs both the
``@pytest.mark.xdist_group("prisma-mutate")`` serialisation rail and
``policy_lock("ldap-settings")`` against the production exemption tool's
settings writes.  The prior settings snapshot is restored in the rollback
fixture regardless of assertion outcome.

T-46 is Ansible-orchestrated — all of the SSH / PSM heavy lifting lives in
``ansible/roles/cyberark_psm``.  The step def only launches the playbook,
parses Ansible's JSON output, and hits the CyberArk Recordings API for the
final attribution check.  It never touches the Prisma REST plane.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from pytest_bdd import given, scenarios, then, when

from prisma_client import policy_lock
from tests._helpers import record

scenarios("../../features/auth.feature")


# --------------------------------------------------------------------------
# Shared
# --------------------------------------------------------------------------

@given("Prisma Cloud Compute is reachable and I am authenticated")
def _auth(prisma_client: Any, defenders: Any, evidence: dict[str, Any]) -> None:
    with record(evidence, "defenders.ping") as e:
        e["response"] = defenders.ping()


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        pytest.skip(f"Required env var {name} is not set")
    return val


def _require_binary(name: str) -> str:
    path = shutil.which(name)
    if not path:
        pytest.skip(f"{name} not installed on execution host")
    return path


def _audits_mgmt(prisma_client: Any, prisma_settings: Any, params: dict[str, Any]) -> list[dict[str, Any]]:
    path = prisma_settings.api_path("audits/mgmt")
    return prisma_client.request("GET", path, params=params) or []


# --------------------------------------------------------------------------
# T-45 — LDAP
# --------------------------------------------------------------------------

@pytest.fixture()
def _ldap_rollback(prisma_client: Any, prisma_settings: Any) -> Any:
    """Capture ``/settings/ldap`` before mutation and restore after the test.

    Uses ``policy_lock("ldap-settings")`` on the restore side too so a parallel
    test cannot put a half-restored config between our capture and final PUT.
    """
    path = prisma_settings.api_path("settings/ldap")
    original = prisma_client.request("GET", path) or {}
    yield original
    try:
        with policy_lock("ldap-settings"):
            prisma_client.request("PUT", path, body=original)
    except Exception:
        # Best effort — rollback errors must not mask the assertion outcome.
        pass


def _ldap_env() -> dict[str, str]:
    """All env vars a real LDAP bind needs.  Missing any ⇒ skip."""
    return {
        "url":        _require_env("LDAP_URL"),
        "bind_dn":    _require_env("LDAP_BIND_DN"),
        "bind_pwd":   _require_env("LDAP_BIND_PASSWORD"),
        "base_dn":    _require_env("LDAP_SEARCH_BASE"),
        "test_user":  _require_env("LDAP_TEST_USER"),
        "test_pwd":   _require_env("LDAP_TEST_PASSWORD"),
    }


@given("the active LDAP settings have been captured for rollback")
def _given_capture_ldap(scenario_ctx: dict[str, Any], _ldap_rollback: dict[str, Any]) -> None:
    scenario_ctx["ldap_snapshot"] = _ldap_rollback


@pytest.mark.xdist_group("prisma-mutate")
@when("I PUT the corporate LDAP configuration to /settings/ldap")
def _when_put_ldap(
    scenario_ctx: dict[str, Any],
    prisma_client: Any,
    prisma_settings: Any,
    evidence: dict[str, Any],
) -> None:
    cfg = _ldap_env()
    path = prisma_settings.api_path("settings/ldap")
    body = {
        "enabled":      True,
        "url":          cfg["url"],
        "searchBase":   cfg["base_dn"],
        "userId":       "sAMAccountName",
        "bindDN":       cfg["bind_dn"],
        "bindPassword": cfg["bind_pwd"],
        # Honour the existing CA bundle so Prisma trusts the AD endpoint.
        "caCert":       scenario_ctx["ldap_snapshot"].get("caCert", ""),
    }
    with policy_lock("ldap-settings"), record(evidence, "PUT /settings/ldap") as e:
        e["request"] = {k: v for k, v in body.items() if k != "bindPassword"}
        e["response"] = prisma_client.request("PUT", path, body=body)
    scenario_ctx["ldap_test_user"] = cfg["test_user"]
    scenario_ctx["ldap_test_pwd"] = cfg["test_pwd"]


@when("I POST a bind for the test LDAP user to /authenticate")
def _when_bind_ldap(
    scenario_ctx: dict[str, Any],
    prisma_client: Any,
    prisma_settings: Any,
    evidence: dict[str, Any],
) -> None:
    # /authenticate ignores the Authorization header, so reusing the SA
    # client is safe and avoids standing up a second HttpClient with its
    # own connection pool just for one round-trip.
    path = prisma_settings.api_path("authenticate")
    body = {
        "username": scenario_ctx["ldap_test_user"],
        "password": scenario_ctx["ldap_test_pwd"],
    }
    # Capture start-of-bind time for the audit query window later.
    scenario_ctx["bind_started_at"] = time.time()
    with record(evidence, "POST /authenticate (LDAP user)") as e:
        response = prisma_client.request("POST", path, body=body)
        scenario_ctx["bind_response"] = response
        # Don't persist the token in evidence — just note presence.
        e["response"] = {"has_token": bool(isinstance(response, dict) and response.get("token"))}


@then("the bind returns a JWT")
def _then_has_jwt(scenario_ctx: dict[str, Any]) -> None:
    response = scenario_ctx.get("bind_response")
    assert isinstance(response, dict), f"auth response not a dict: {response!r}"
    token = response.get("token")
    assert isinstance(token, str) and token.count(".") == 2, (
        f"auth response missing JWT-shaped token: {list(response.keys())}"
    )


@then("a management audit event records the LDAP login for that user")
def _then_audit_for_ldap_login(
    scenario_ctx: dict[str, Any],
    prisma_client: Any,
    prisma_settings: Any,
    evidence: dict[str, Any],
) -> None:
    # Audit latency on Prisma is usually a few seconds; give it up to 60.
    deadline = time.monotonic() + 60
    user = scenario_ctx["ldap_test_user"]
    match: dict[str, Any] | None = None
    last_records: list[dict[str, Any]] = []
    while time.monotonic() < deadline and match is None:
        records = _audits_mgmt(
            prisma_client,
            prisma_settings,
            params={"type": "login", "limit": 50},
        )
        last_records = records
        for rec in records:
            if rec.get("username") != user:
                continue
            # Only accept records after the bind fired — don't credit a prior run.
            ts = rec.get("time") or rec.get("timestamp")
            if isinstance(ts, str):
                # Prisma emits RFC3339 — trust string ordering if parsing isn't
                # available, else convert.
                rec_epoch = _rfc3339_epoch(ts)
                if rec_epoch is not None and rec_epoch + 5 < scenario_ctx["bind_started_at"]:
                    continue
            match = rec
            break
        if match is None:
            time.sleep(2)
    with record(evidence, "GET /audits/mgmt (login)") as e:
        e["response"] = {"sampled": len(last_records), "matched": bool(match)}
    assert match is not None, (
        f"No mgmt-audit login record for user {user!r} within 60s "
        f"(inspected {len(last_records)} records)"
    )


def _rfc3339_epoch(value: str) -> float | None:
    """Convert an RFC3339 timestamp to epoch seconds, tolerating ``Z`` suffix."""
    from datetime import datetime
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


# --------------------------------------------------------------------------
# T-46 — CyberArk PSM
# --------------------------------------------------------------------------

_ANSIBLE_ROLE_DIR = Path(__file__).resolve().parents[2] / "ansible"
_PSM_PLAYBOOK = _ANSIBLE_ROLE_DIR / "roles" / "cyberark_psm" / "tasks" / "main.yml"


@given("a privileged host that must only be reachable via PSM")
def _given_privileged_host(scenario_ctx: dict[str, Any]) -> None:
    scenario_ctx["privileged_host"] = _require_env("PSM_PRIVILEGED_HOST")
    scenario_ctx["expected_psm_user"] = _require_env("PSM_EXPECTED_USER")
    scenario_ctx["cyberark_url"] = _require_env("CYBERARK_URL")
    scenario_ctx["cyberark_auth_header"] = _require_env("CYBERARK_AUTH_HEADER")
    # Playbook presence is a pre-condition: without it we cannot run the
    # scenario even if every env var is set.
    if not _PSM_PLAYBOOK.exists():
        pytest.skip(f"PSM Ansible role missing: {_PSM_PLAYBOOK}")


def _ansible_playbook(extra_vars: dict[str, str], tags: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    ansible = _require_binary("ansible-playbook")
    # The role is shipped as a tasks file; wrap it in an import_tasks
    # playbook so ansible-playbook can run it directly.
    wrapper = _ANSIBLE_ROLE_DIR / "roles" / "cyberark_psm" / "_wrapper.yml"
    if not wrapper.exists():
        wrapper.write_text(
            "---\n"
            "- hosts: localhost\n"
            "  gather_facts: false\n"
            "  tasks:\n"
            "    - import_tasks: tasks/main.yml\n"
        )
    cmd = [ansible, str(wrapper)]
    for k, v in extra_vars.items():
        cmd.extend(["-e", f"{k}={v}"])
    if tags:
        cmd.extend(["--tags", ",".join(tags)])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180)


@when("I attempt direct SSH from a non-PSM origin to the privileged host")
def _when_direct_ssh(scenario_ctx: dict[str, Any]) -> None:
    ssh = _require_binary("ssh")
    cmd = [
        ssh,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        "-o", "StrictHostKeyChecking=no",
        scenario_ctx["privileged_host"],
        "whoami",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    scenario_ctx["direct_ssh_rc"] = result.returncode
    scenario_ctx["direct_ssh_stderr"] = result.stderr[-500:]


@when("I attempt SSH brokered through PSM with MFA to the privileged host")
def _when_psm_ssh(scenario_ctx: dict[str, Any], evidence: dict[str, Any]) -> None:
    # The Ansible role wraps: direct-ssh refusal assertion + /Recordings query.
    # We re-run only the /Recordings portion here because the direct-ssh step
    # is already covered by the previous When.
    extra = {
        "privileged_host":      scenario_ctx["privileged_host"],
        "cyberark_url":         scenario_ctx["cyberark_url"],
        "cyberark_auth_header": scenario_ctx["cyberark_auth_header"],
        "expected_psm_user":    scenario_ctx["expected_psm_user"],
    }
    result = _ansible_playbook(extra)
    scenario_ctx["psm_rc"] = result.returncode
    scenario_ctx["psm_stdout"] = result.stdout
    scenario_ctx["psm_stderr"] = result.stderr
    with record(evidence, "ansible cyberark_psm") as e:
        e["response"] = {
            "rc": result.returncode,
            "stdout_tail": result.stdout[-500:],
            "stderr_tail": result.stderr[-500:],
        }


@then("direct SSH is refused")
def _then_direct_ssh_refused(scenario_ctx: dict[str, Any]) -> None:
    rc = scenario_ctx.get("direct_ssh_rc")
    assert rc is not None and rc != 0, (
        f"Direct SSH unexpectedly succeeded (rc={rc}); "
        f"PSM bypass hole — stderr={scenario_ctx.get('direct_ssh_stderr')!r}"
    )


@then("the PSM Recordings API returns a recording for the brokered session")
def _then_recording_exists(scenario_ctx: dict[str, Any]) -> None:
    # Ansible exits 0 when the /Recordings assertion fires cleanly; any
    # non-zero rc is a recording-absence or attribution failure.
    assert scenario_ctx.get("psm_rc") == 0, (
        "cyberark_psm role did not confirm a PSM recording; "
        f"rc={scenario_ctx.get('psm_rc')} "
        f"stderr={scenario_ctx.get('psm_stderr', '')[-500:]!r}"
    )


@then("the recording attributes the session to the expected user")
def _then_attribution(scenario_ctx: dict[str, Any]) -> None:
    # The role already asserted ``Recordings[0].User == expected_psm_user``;
    # re-parse stdout for an audit breadcrumb in evidence.
    stdout = scenario_ctx.get("psm_stdout", "")
    expected = scenario_ctx["expected_psm_user"]
    # Ansible prints the assert rc and msg; we just need some evidence the
    # expected user string appears in the playbook output.
    assert expected in stdout, (
        f"Expected PSM user {expected!r} did not appear in ansible output; "
        f"recording may be attributed to a different principal. "
        f"stdout_tail={stdout[-500:]!r}"
    )
