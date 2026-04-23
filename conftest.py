"""Top-level conftest for the Prisma Cloud Compute v34 test harness.

Design rules (enforced implicitly by the fixtures below):

1. **Worker-scoped auth.** Each pytest-xdist worker owns its own
   ``HttpClient`` + ``PrismaAuthenticator``.  The ``prisma_client`` fixture
   is ``scope="session"`` but effectively one instance per worker because
   xdist spins a distinct pytest session per worker.

2. **Policy mutations are serialised.** Tests that mutate shared Prisma
   state use ``@pytest.mark.xdist_group("prisma-mutate")`` to ensure they
   run on one worker, AND grab the cross-process ``policy_lock`` context
   manager from ``prisma_client`` so concurrent runs of the production
   exemption tool cannot clobber them.

3. **UUID-scoped resources.** ``test_run_id`` yields a stable ID per test
   session.  Combine it with ``worker_id`` and a per-test ``uuid4()`` when
   creating collections, alert profiles, or rules — see
   ``tests/step_defs/_helpers.py``.

4. **Placeholders are loud, not silent.** Required env vars are validated
   at fixture-construction time.  Optional vars (JIRA project keys) fall
   back to dry-run assertions with a clear skip reason.
"""
from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from prisma_client import (
    ClientSettings,
    HttpClient,
    PolicyClient,
    PrismaAuthenticator,
    get_settings,
)

_log = logging.getLogger("conftest")


# --------------------------------------------------------------------------
# Diagnostics — printed once per session so a failing run is self-describing.
# --------------------------------------------------------------------------

def pytest_configure(config: pytest.Config) -> None:
    """Log resolved configuration at startup."""
    settings = get_settings()
    _log.info(
        "harness startup: prisma_url=%s api_version=%s",
        settings.prisma_url or "<UNSET>", settings.api_version,
    )


def pytest_report_header(config: pytest.Config) -> list[str]:
    s = get_settings()
    return [
        f"prisma_url={s.prisma_url or '<UNSET>'}",
        f"api_version={s.api_version}",
        f"max_retries={s.max_retries}",
        f"timeout_s={s.request_timeout_seconds}",
    ]


# --------------------------------------------------------------------------
# Session-scoped identifiers
# --------------------------------------------------------------------------

@pytest.fixture(scope="session")
def test_run_id() -> str:
    """A short unique ID threaded into every test-created resource name.

    Explicit env override (``TEST_RUN_ID``) wins so a Jenkins build can pin
    the ID to its build number, which makes post-run cleanup trivial.
    """
    return os.environ.get("TEST_RUN_ID") or f"run-{uuid.uuid4().hex[:8]}"


@pytest.fixture(scope="session")
def worker_id(request: pytest.FixtureRequest) -> str:
    """``gw0``, ``gw1``, … under xdist; ``master`` in serial mode."""
    return os.environ.get("PYTEST_XDIST_WORKER", "master")


# --------------------------------------------------------------------------
# Prisma client — the backbone every scenario uses
# --------------------------------------------------------------------------

def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        pytest.skip(f"Required env var {name} is not set", allow_module_level=False)
    return val


def _require_https_url(name: str) -> str:
    """Read an env var and validate it uses HTTPS to prevent credential leakage."""
    url = _require_env(name)
    if not url.lower().startswith("https://"):
        pytest.fail(f"{name} must use HTTPS (got {url[:20]}...)")
    return url


@pytest.fixture(scope="session")
def prisma_settings() -> ClientSettings:
    """Resolve settings once per session — concrete values exposed to tests."""
    return get_settings()


@pytest.fixture(scope="session")
def prisma_credentials() -> tuple[str, str]:
    """Return ``(username, password)`` sourced from Vault or env.

    Real implementation resolves Vault AppRole creds via ``hvac``; the stub
    here lets tests run against a mock Prisma if both vars are set directly.
    """
    u = os.environ.get("PRISMA_USERNAME")
    p = os.environ.get("PRISMA_PASSWORD")
    if u and p:
        return u, p

    # Vault path (sketch — wired for real in Phase 1).  Imported lazily so
    # tests that never touch the creds still import conftest cheaply.
    try:
        import hvac  # type: ignore
    except ImportError:
        pytest.skip("hvac not installed and no direct PRISMA_USERNAME/PASSWORD set")

    vault_url = _require_env("VAULT_URL")
    role_id = _require_env("VAULT_ROLE_ID")
    secret_id = _require_env("VAULT_SECRET_ID")
    secret_path = os.environ.get("VAULT_SECRET_PATH", "secret/prisma-cloud/test-automation-sa")

    client = hvac.Client(url=vault_url)
    client.auth.approle.login(role_id=role_id, secret_id=secret_id)
    data = client.secrets.kv.v2.read_secret_version(path=secret_path.removeprefix("secret/"))
    creds = data["data"]["data"]
    return creds["username"], creds["password"]


@pytest.fixture(scope="session")
def prisma_http(prisma_settings: ClientSettings) -> Iterator[HttpClient]:
    if not prisma_settings.prisma_url:
        pytest.skip("PRISMA_URL is not set")
    client = HttpClient(
        base_url=prisma_settings.prisma_url,
        timeout=prisma_settings.request_timeout_seconds,
        max_retries=prisma_settings.max_retries,
    )
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def prisma_authenticator(
    prisma_settings: ClientSettings,
    prisma_credentials: tuple[str, str],
    prisma_http: HttpClient,
) -> PrismaAuthenticator:
    username, password = prisma_credentials
    return PrismaAuthenticator(prisma_settings, username, password, prisma_http)


@pytest.fixture(scope="session")
def prisma_client(prisma_authenticator: PrismaAuthenticator) -> HttpClient:
    """Authenticated HttpClient ready for any ``/api/{api_version}/*`` call."""
    return prisma_authenticator.get_authenticated_client()


@pytest.fixture()
def prisma_policy_client(
    prisma_settings: ClientSettings,
    prisma_client: HttpClient,
) -> PolicyClient:
    """Per-test client so ``dry_run`` flips don't leak across tests."""
    return PolicyClient(prisma_settings, prisma_client)


# --------------------------------------------------------------------------
# Evidence capture — attaches the last JSON body seen on failure.
# --------------------------------------------------------------------------

@pytest.fixture()
def evidence() -> dict[str, Any]:
    """Tests append responses here; a failure hook serialises it to disk."""
    return {"responses": [], "run_metadata": {}}


# --------------------------------------------------------------------------
# Phase 3 — compliance evidence, session summary, JIRA-on-failure.
# --------------------------------------------------------------------------
#
# Evidence layout per run (under ``evidence/{TEST_RUN_ID}/``):
#
#     tests_step_defs_test_ci_scanning.py__test_t17[...].json   ← per-failure
#     summary.{worker_id}.json                                  ← session-end
#
# Per-failure JSON carries the ``evidence`` fixture contents plus a
# truncated traceback.  summary.json carries counts, scenario-tag coverage,
# and the JIRA issues (if any) opened by the on-failure hook.

_JIRA_ISSUES_OPENED: dict[str, str] = {}  # nodeid -> issue-key, idempotent
_SESSION_OUTCOMES: list[dict[str, Any]] = []


def _evidence_dir() -> Any:
    from pathlib import Path
    run_dir = Path("evidence") / os.environ.get("TEST_RUN_ID", "local")
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def _extract_scenario_tag(item: pytest.Item) -> str | None:
    """Pull the ``scenario_NN`` marker (applied by pytest-bdd) off a test."""
    for marker in item.iter_markers():
        if marker.name.startswith("scenario_"):
            return marker.name
    return None


def _maybe_open_jira(item: pytest.Item, report: Any, evidence_path: Any) -> str | None:
    """Create a JIRA issue for a failed test when ``JIRA_ON_FAILURE=true``.

    Guards:
      * Skipped unless JIRA env + ``JIRA_ON_FAILURE=true`` are set.
      * Idempotent per ``item.nodeid`` within a single session — the second
        failure of the same node (retry, re-run) updates nothing and
        returns the previously-opened key.
      * All errors swallowed; JIRA instability must never mask the real
        assertion failure.
    """
    if os.environ.get("JIRA_ON_FAILURE", "").lower() not in {"1", "true", "yes"}:
        return None
    if item.nodeid in _JIRA_ISSUES_OPENED:
        return _JIRA_ISSUES_OPENED[item.nodeid]

    from tests._helpers import jira_configured
    if not jira_configured():
        return None

    try:
        from jira import JIRA  # type: ignore
    except ImportError:
        return None

    project_key = os.environ.get("JIRA_PROJECT_KEY_PROD") or os.environ.get("JIRA_PROJECT_KEY_DEV", "")
    if not project_key:
        return None
    issue_type = os.environ.get("JIRA_ISSUE_TYPE", "Bug")
    scenario_tag = _extract_scenario_tag(item) or "(no scenario tag)"

    try:
        from tests._helpers import scrub_credentials

        jira = JIRA(
            server=os.environ["JIRA_URL"],
            basic_auth=(os.environ["JIRA_USER"], os.environ["JIRA_TOKEN"]),
        )
        traceback = scrub_credentials(str(getattr(report, "longrepr", ""))[:8000])
        summary = f"[twistlock-test-automation] {scenario_tag} failed: {item.nodeid}"
        description = (
            f"Scenario: {scenario_tag}\n"
            f"Node: {item.nodeid}\n"
            f"Run: {os.environ.get('TEST_RUN_ID', 'local')}\n"
            f"Evidence: {evidence_path}\n\n"
            f"{{code}}\n{traceback}\n{{code}}\n"
        )
        issue = jira.create_issue(
            project=project_key,
            summary=summary,
            description=description,
            issuetype={"name": issue_type},
            labels=["twistlock-automation", scenario_tag],
        )
        _JIRA_ISSUES_OPENED[item.nodeid] = issue.key
        return issue.key
    except Exception as exc:
        _log.warning("JIRA-on-failure suppressed exception for %s: %s", item.nodeid, exc)
        return None


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> Any:
    outcome = yield
    report = outcome.get_result()

    # Record every call-phase outcome for the session summary regardless of
    # pass/fail so the compliance roll-up is complete.
    if report.when == "call":
        _SESSION_OUTCOMES.append({
            "nodeid": item.nodeid,
            "scenario_tag": _extract_scenario_tag(item),
            "outcome": report.outcome,
            "duration_s": round(getattr(report, "duration", 0.0), 3),
        })

    if report.when != "call" or not report.failed:
        return

    import json
    from tests._helpers import scrub_credentials

    fixture = item.funcargs.get("evidence") if hasattr(item, "funcargs") else None
    payload: dict[str, Any] = {
        "nodeid": item.nodeid,
        "scenario_tag": _extract_scenario_tag(item),
        "traceback": scrub_credentials(str(getattr(report, "longrepr", ""))[:4000]),
    }
    if fixture:
        payload["evidence"] = fixture

    run_dir = _evidence_dir()
    evidence_path = run_dir / f"{item.nodeid.replace('/', '_').replace('::', '__')}.json"
    scrubbed = scrub_credentials(json.dumps(payload, indent=2, default=str))
    with evidence_path.open("w") as f:
        f.write(scrubbed)

    issue_key = _maybe_open_jira(item, report, evidence_path)
    if issue_key and _SESSION_OUTCOMES:
        _SESSION_OUTCOMES[-1]["jira_issue"] = issue_key


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Emit a per-worker summary.json alongside the per-failure evidence.

    Under xdist this hook fires per worker — we namespace the summary by
    worker_id so multi-worker runs don't trample each other.  A small
    aggregator in ``bin/aggregate_summaries.py`` rolls them into a single
    run-level summary for the compliance folder.
    """
    import json
    worker = os.environ.get("PYTEST_XDIST_WORKER", "master")
    run_dir = _evidence_dir()

    counts = {"passed": 0, "failed": 0, "skipped": 0, "errored": 0}
    scenario_tags: dict[str, str] = {}
    for row in _SESSION_OUTCOMES:
        counts[row["outcome"]] = counts.get(row["outcome"], 0) + 1
        tag = row["scenario_tag"]
        if tag:
            # If the same tag appears twice (outline rows), prefer the worst
            # outcome so compliance never silently upgrades a failure.
            current = scenario_tags.get(tag)
            order = {"passed": 0, "skipped": 1, "failed": 2, "errored": 3}
            if current is None or order.get(row["outcome"], 0) > order.get(current, 0):
                scenario_tags[tag] = row["outcome"]

    summary = {
        "run_id": os.environ.get("TEST_RUN_ID", "local"),
        "worker_id": worker,
        "exit_status": exitstatus,
        "counts": counts,
        "scenario_tag_outcomes": scenario_tags,
        "jira_issues_opened": _JIRA_ISSUES_OPENED,
        "tests": _SESSION_OUTCOMES,
    }
    summary_path = run_dir / f"summary.{worker}.json"
    with summary_path.open("w") as f:
        json.dump(summary, f, indent=2, default=str)


# ==========================================================================
# Extended external-service fixtures added in Phase 1.
# ==========================================================================

@pytest.fixture(scope="session")
def jenkins_client() -> Any:
    """Lazy Jenkins client — import only when a test actually needs it.

    Required envs: ``JENKINS_URL``, ``JENKINS_USER``, ``JENKINS_TOKEN``.
    """
    url = os.environ.get("JENKINS_URL", "").strip()
    user = os.environ.get("JENKINS_USER", "").strip()
    token = os.environ.get("JENKINS_TOKEN", "").strip()
    if not (url and user and token):
        pytest.skip("Jenkins env vars not populated")
    if not url.lower().startswith("https://"):
        pytest.fail("JENKINS_URL must use HTTPS to protect credentials")
    import jenkins  # type: ignore
    return jenkins.Jenkins(url, username=user, password=token, timeout=30)


@pytest.fixture(scope="session")
def jira_client() -> Any:
    """Lazy JIRA client.  Returns ``None`` (not skip!) when unconfigured.

    Scenarios 13/15/18 assert the *payload structure* even without JIRA
    reachability by inspecting the alert-profile's test-send response.
    Only the tests that actually need a real JIRA round-trip mark themselves
    with ``@pytest.mark.requires_jira`` and call ``pytest.importorskip`` if
    this fixture is ``None``.
    """
    from tests._helpers import jira_configured
    if not jira_configured():
        return None
    jira_url = os.environ["JIRA_URL"]
    if not jira_url.lower().startswith("https://"):
        pytest.fail("JIRA_URL must use HTTPS to protect credentials")
    from jira import JIRA  # type: ignore
    return JIRA(
        server=jira_url,
        basic_auth=(os.environ["JIRA_USER"], os.environ["JIRA_TOKEN"]),
    )


@pytest.fixture(scope="session")
def venafi_config() -> dict[str, str]:
    """Venafi CodeSign Protect connection settings (scenarios 27, 31, 33, 36)."""
    required = {
        "url":             os.environ.get("VENAFI_URL", ""),
        "approle_id":      os.environ.get("VENAFI_APPROLE_ID", ""),
        "approle_secret":  os.environ.get("VENAFI_APPROLE_SECRET", ""),
    }
    if not all(required.values()):
        pytest.skip("Venafi env vars not populated")
    if not required["url"].lower().startswith("https://"):
        pytest.fail("VENAFI_URL must use HTTPS to protect credentials")
    return required


@pytest.fixture(scope="session")
def cyberark_config() -> dict[str, str]:
    """CyberArk PSM Recordings API config (scenario 46)."""
    required = {
        "url":    os.environ.get("CYBERARK_URL", ""),
        "app_id": os.environ.get("CYBERARK_APP_ID", ""),
    }
    if not all(required.values()):
        pytest.skip("CyberArk env vars not populated")
    if not required["url"].lower().startswith("https://"):
        pytest.fail("CYBERARK_URL must use HTTPS to protect credentials")
    return required


# --------------------------------------------------------------------------
# Clients scoped to the endpoint group they cover.  Each ring-fenced fixture
# builds on ``prisma_client`` so they share the same JWT / session / pool.
# --------------------------------------------------------------------------

from prisma_client import (  # noqa: E402
    AlertProfilesClient,
    CollectionsClient,
    DefendersClient,
    RegistryClient,
    RuntimeClient,
    ScansClient,
    TrustClient,
)


@pytest.fixture()
def scans(prisma_settings: ClientSettings, prisma_client: HttpClient) -> ScansClient:
    return ScansClient(prisma_settings, prisma_client)


@pytest.fixture()
def runtime(prisma_settings: ClientSettings, prisma_client: HttpClient) -> RuntimeClient:
    return RuntimeClient(prisma_settings, prisma_client)


@pytest.fixture()
def collections(prisma_settings: ClientSettings, prisma_client: HttpClient) -> CollectionsClient:
    return CollectionsClient(prisma_settings, prisma_client)


@pytest.fixture()
def alerts(prisma_settings: ClientSettings, prisma_client: HttpClient) -> AlertProfilesClient:
    return AlertProfilesClient(prisma_settings, prisma_client)


@pytest.fixture()
def registry(prisma_settings: ClientSettings, prisma_client: HttpClient) -> RegistryClient:
    return RegistryClient(prisma_settings, prisma_client)


@pytest.fixture()
def defenders(prisma_settings: ClientSettings, prisma_client: HttpClient) -> DefendersClient:
    return DefendersClient(prisma_settings, prisma_client)


@pytest.fixture()
def trust(prisma_settings: ClientSettings, prisma_client: HttpClient) -> TrustClient:
    return TrustClient(prisma_settings, prisma_client)
