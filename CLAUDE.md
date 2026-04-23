# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

Acceptance test harness for 46 Prisma Cloud Compute v34 scenarios. Uses pytest + pytest-bdd + pytest-xdist. Sibling project of `twistlock-exemption`; shares the `prisma_client/` library (will eventually be extracted to an internal PyPI wheel).

## Commands

```bash
# Setup
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'

# Lint & typecheck
ruff check .
mypy prisma_client

# Unit tests (no Prisma connection needed)
pytest tests/unit -n auto

# Run a single unit test
pytest tests/unit/test_auth.py::test_function_name -v

# Smoke tests (needs PRISMA_URL + creds)
pytest -m smoke --timeout=60

# Run a specific feature file
pytest features/ci_scanning.feature -n auto

# Run by scenario marker
pytest -m scenario_07 -v

# Run all non-deferred scenarios
pytest -m 'not deferred' -n auto

# Full suite via Jenkins params
# PYTEST_MARKERS='not deferred', XDIST_WORKERS='auto'
```

## Architecture

**Test layers:**
- `features/*.feature` — Gherkin scenarios, one file per cluster (auth, CI scanning, registry, runtime, alerting, etc.)
- `tests/step_defs/test_*.py` — pytest-bdd step implementations; share state via `scenario_ctx` fixture (dict passed between Given/When/Then)
- `tests/unit/` — offline tests for `prisma_client` and helpers; no Prisma connection required
- `tests/integration/` — cross-cutting tests (e.g., policy lock race conditions)

**Client library (`prisma_client/`):**
- `HttpClient` — requests wrapper with retries, base URL, auth header injection
- `PrismaAuthenticator` — JWT auth against Prisma Console (creds from Vault or env)
- Domain clients (`PolicyClient`, `ScansClient`, `RuntimeClient`, `CollectionsClient`, `AlertProfilesClient`, `RegistryClient`, `DefendersClient`, `TrustClient`) — each wraps a Prisma API endpoint group
- `ClientSettings` — env-driven config resolved once via `get_settings()`; `PRISMA_API_VERSION` defaults to `v34.03`

**Fixture hierarchy (conftest.py):**
`prisma_settings` → `prisma_credentials` (Vault or env) → `prisma_http` → `prisma_authenticator` → `prisma_client` → per-endpoint fixtures (`scans`, `runtime`, `collections`, etc.)

All fixtures are session-scoped except per-endpoint clients (function-scoped to isolate dry_run state).

## Parallel Execution Contract

- Tests that mutate Prisma state must carry `@pytest.mark.xdist_group("prisma-mutate")` to pin to one worker
- `mutates_*` markers (e.g., `mutates_ci_policy`, `mutates_runtime_policy`) flag which shared state is touched
- Cross-process `filelock` on `$XDG_RUNTIME_DIR/prisma-policy.lock` protects against concurrent runs with the exemption tool
- Read-only tests scatter freely across workers

## Security Controls

- All external URLs (`JIRA_URL`, `JENKINS_URL`, `VENAFI_URL`, `CYBERARK_URL`) validated to require HTTPS
- Evidence JSON and JIRA tracebacks are scrubbed of credentials via `scrub_credentials()` in `tests/_helpers.py`
- Service account usernames masked in log output; auth response bodies fully redacted
- Ansible CyberArk tasks use `no_log: true`; runtime stimulus commands validated against an allowlist
- See `SECURITY.md` for credential rotation policy and build log sanitization details

## Evidence & Compliance

- Failed tests dump credential-scrubbed JSON evidence to `evidence/{TEST_RUN_ID}/`
- Per-worker `summary.{worker_id}.json` emitted at session end
- `bin/aggregate_summaries.py` rolls worker summaries into a single run-level report
- `JIRA_ON_FAILURE=true` auto-creates JIRA issues for failures (idempotent per node)

## Key Env Vars

`PRISMA_URL` (required), `PRISMA_API_VERSION` (default `v34.03`), `VAULT_URL`/`VAULT_ROLE_ID`/`VAULT_SECRET_ID` for creds. Optional: `JENKINS_*`, `JIRA_*`, `VENAFI_*`, `CYBERARK_*` — fixtures auto-skip when unset. `TEST_RUN_ID` defaults to a random UUID; Jenkins sets it to job+build number.

## Deferred Scenarios

Scenarios 5 (Splunk), 16 (Anchore), 19/23 (SOAR) are out of scope — marked `@deferred` and excluded by default.
