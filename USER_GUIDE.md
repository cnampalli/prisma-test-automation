# User Guide — twistlock-test-automation

End-to-end walkthrough for running the Prisma Cloud Compute v34.03
acceptance harness. Covers everything from "I just cloned the repo" to
"Jenkins is running it nightly and feeding compliance evidence into the
audit folder".

If you only need the operator cheatsheet (env-var matrix, Jenkins
invocation, failure triage), see `RUNBOOK.md` instead. This guide is the
on-ramp.

## 1. What this repository is

A pytest-bdd harness that exercises 46 Gherkin scenarios against a live
Prisma Cloud Compute console. The scenarios cover nine clusters:

| Cluster | Theme | Feature file |
|---|---|---|
| 4.1 | CI image scanning | `features/ci_scanning.feature` |
| 4.2 | Registry scanning | `features/registry_scanning.feature` |
| 4.3 | Runtime rules | `features/runtime_security.feature` |
| 4.4 | Collections & scoped policy | `features/policy_collections.feature` |
| 4.5 | Alerting & JIRA remediation | `features/alerting_jira.feature` |
| 4.6 | Element-manager REST surface | `features/element_manager.feature` |
| 4.7 | Scan-sign-release (cosign + Venafi) | `features/scan_sign_release.feature` |
| 4.8 | Auth — LDAP + CyberArk PSM | `features/auth.feature` |
| 4.9 | Reporting parity (JSON/CSV/XML) | `features/reporting.feature` |

Four scenarios (T-05, 16, 19, 23) are *deferred by design* — they stay
in the feature files as placeholders so the traceability matrix remains
46-wide, and their step handlers skip automatically via an `@deferred`
tag.

Under the hood the harness is designed for parallel, race-free
execution against a shared Prisma console:

- Every mutation grabs a cross-process `policy_lock(scope=...)` that is
  also honoured by the production exemption tool, so concurrent runs of
  either cannot clobber each other.
- Every mutation-marked test carries
  `@pytest.mark.xdist_group("prisma-mutate")` so pytest-xdist pins them
  to a single worker.
- Every test-created resource name (collections, rules, alert profiles)
  is produced by `scoped_name(prefix, run_id, worker_id)` so
  cross-worker collisions are impossible.
- Policy snapshots captured at the start of a mutation test are
  restored by a rollback fixture regardless of assertion outcome.

## 2. Prerequisites

### 2.1 System

- **Python 3.10 or newer**. The harness uses PEP 604 unions and
  `from __future__ import annotations` throughout.
- **Git** (for cloning and for the pre-commit hook you may add later).
- **A Unix-like shell.** macOS, Linux, or WSL2 on Windows all work.
  Windows-native Python should also work but is untested.

### 2.2 Optional system binaries

These are only required for the scenarios that invoke them — tests
skip cleanly with a descriptive reason when the binary is absent.

| Binary | Used by | Install hint |
|---|---|---|
| `cosign` | T-25, 27, 30, 31, 33, 36, 37, 38, 43, 44 | `brew install cosign` or static binary from Sigstore releases |
| `podman` | T-30, 38, 44 | `brew install podman` or distro package |
| `ansible-playbook` | T-07, 08, 09, 10, 12, 14, 25, 26, 28, 32, 33, 39, 40, 46 | `pip install ansible` |
| `ssh` | T-46 | usually preinstalled |

### 2.3 Accounts and credentials

You will need *some* subset of the following depending on which clusters
you want to exercise. Scenarios whose credentials are missing skip with
a clear reason; nothing errors.

| Account | Minimum permissions |
|---|---|
| Prisma Cloud Compute service account | Console admin (or per-endpoint roles covering /policies, /settings, /collections, /alert-profiles, /scans, /audits) |
| HashiCorp Vault AppRole | Read on the secret path holding the Prisma SA creds |
| Jenkins API token | Build + read on the target jobs |
| Venafi CodeSign Protect AppRole | Fetch certificate + request signature |
| CyberArk REST API credential | Read on `/PasswordVault/api/Recordings` |
| JIRA project + API token | Create issues in `JIRA_PROJECT_KEY_DEV` / `JIRA_PROJECT_KEY_PROD` |
| Container registry pull credentials | Read on the test images |
| LDAP/AD test bind user | No privilege needed; just needs to authenticate |

## 3. Installation

### 3.1 Clone

```bash
git clone https://github.com/cnampalli/vachan-homelab.git
cd vachan-homelab/projects/twistlock-test-automation
git checkout feature/test-automation
```

### 3.2 Virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

### 3.3 Dependencies

For a typical run you need the main dependency set:

```bash
pip install -e '.[dev]'
```

The `-e` (editable) flag means you can edit `prisma_client/` or
`tests/` and re-run pytest without a reinstall. The `[dev]` extra
pulls in `ruff`, `mypy`, `pytest-mock`, and `responses` which the unit
tests use to mock HTTP.

If you want the lean runtime-only install (Jenkins build agents, for
example):

```bash
pip install -e .
```

### 3.4 Smoke test (no live Prisma)

Every unit test and the policy-lock race simulation run entirely
offline. Use this as a gate before touching a live console.

```bash
.venv/bin/python -m pytest tests/unit tests/integration -q
```

You should see 47 tests pass in under five seconds. If any fail, your
environment is broken — do not continue to the live-run steps.

## 4. Configuration

All configuration is environment-variable-driven. There is no YAML or
JSON config file; this keeps the harness CI-friendly and makes it
trivial to rotate credentials without committing diffs.

### 4.1 The required minimum

To run anything against a live Prisma, at minimum you need:

```bash
export PRISMA_URL="https://prisma.corp.example.com"
export PRISMA_API_VERSION="v34.03"   # default; override for v34.xx rolls
```

For credentials, choose one of two paths.

**Path A — direct creds (simplest, fine for smoke tests):**

```bash
export PRISMA_USERNAME="test-automation-sa"
export PRISMA_PASSWORD="..."
```

**Path B — Vault AppRole (production default):**

```bash
export VAULT_URL="https://vault.corp.example.com"
export VAULT_ROLE_ID="..."
export VAULT_SECRET_ID="..."
# Optional — defaults to 'secret/prisma-cloud/test-automation-sa'
export VAULT_SECRET_PATH="secret/prisma-cloud/test-automation-sa"
```

The harness tries Path A first; if `PRISMA_USERNAME`/`PRISMA_PASSWORD`
are set, Vault is skipped entirely.

### 4.2 Optional integrations

Set any subset — the matching tests run if all their env vars are set,
and skip with a clear reason if not.

```bash
# Jenkins (T-01, 04, 12, 24, 25, 26, 28, 29, 31, 33, 34, 41, 43)
export JENKINS_URL="https://jenkins.corp.example.com"
export JENKINS_USER="test-automation"
export JENKINS_TOKEN="..."

# Venafi CodeSign Protect (T-25, 27, 30, 31, 33, 36, 37, 38, 40, 43, 44)
export VENAFI_URL="https://venafi.corp.example.com"
export VENAFI_APPROLE_ID="..."
export VENAFI_APPROLE_SECRET="..."
export COSIGN_PUBKEY_PATH="/path/to/cosign.pub"

# CyberArk PSM (T-46)
export CYBERARK_URL="https://cyberark.corp.example.com"
export CYBERARK_APP_ID="TwistlockAutomation"
export CYBERARK_AUTH_HEADER="Basic ..."  # pre-built Authorization header
export PSM_PRIVILEGED_HOST="prod-db-01.corp.example.com"
export PSM_EXPECTED_USER="corp\\alice"

# LDAP (T-45)
export LDAP_URL="ldaps://ad.corp.example.com:636"
export LDAP_BIND_DN="CN=prisma-bind,OU=ServiceAccounts,DC=corp,DC=example,DC=com"
export LDAP_BIND_PASSWORD="..."
export LDAP_SEARCH_BASE="OU=Users,DC=corp,DC=example,DC=com"
export LDAP_TEST_USER="ldaptest"
export LDAP_TEST_PASSWORD="..."

# Defender-protected host (@requires_defender scenarios)
export DEFENDER_HOST="defender-host-01.corp.example.com"
export ANSIBLE_EXEC_PLAYBOOK="/path/to/trigger_exec.yml"

# Registry (@requires_registry scenarios)
export REGISTRY_URL="https://registry.corp.example.com"
export REGISTRY_USER="test-automation"
export REGISTRY_PASSWORD="..."

# JIRA (@requires_jira + JIRA-on-failure hook)
export JIRA_URL="https://jira.corp.example.com"
export JIRA_USER="test-automation"
export JIRA_TOKEN="..."
export JIRA_PROJECT_KEY_DEV="PRISMADEV"
export JIRA_PROJECT_KEY_PROD="PRISMA"
export JIRA_ISSUE_TYPE="Bug"

# Pin the run ID (defaults to 'run-<uuid>')
export TEST_RUN_ID="$(date +%Y%m%d-%H%M%S)"
```

### 4.3 A clean .env for local use

A convenient pattern is a gitignored `.env` in the repo root plus a one
-liner loader:

```bash
set -a; source .env; set +a
```

`.env` is already ignored in `.gitignore`. Never check credentials in.

## 5. Running the suite

All commands below assume the venv is activated
(`source .venv/bin/activate`) or that you prefix with `.venv/bin/`.

### 5.1 Collect-only sanity check

Confirm every scenario parses and every marker is registered before
touching the console:

```bash
pytest --collect-only -q
```

Expected output ends with `99 tests collected in 0.08s`. If you see
`PytestUnknownMarkWarning`, a Gherkin tag is unregistered — add it to
`pytest.ini` under `markers =`.

### 5.2 Full suite, parallel

```bash
pytest -n auto
```

- `-n auto` asks pytest-xdist to use one worker per CPU.
- Mutation tests automatically serialise onto a single worker via
  `xdist_group("prisma-mutate")`, so you do not need to cap worker
  count for safety.
- Expect roughly 3–5 min wall time end-to-end against a reachable
  console.

### 5.3 Run one cluster

The tag filtering uses the `scenario_NN` markers applied by pytest-bdd.

```bash
# CI scanning only (cluster 4.1)
pytest -m "scenario_01 or scenario_03 or scenario_04 or scenario_17 or scenario_21 or scenario_24 or scenario_29 or scenario_34 or scenario_35 or scenario_41 or scenario_42"

# All scan-sign-release (cluster 4.7)
pytest -m "scenario_25 or scenario_27 or scenario_30 or scenario_31 or scenario_33 or scenario_36 or scenario_37 or scenario_38 or scenario_43 or scenario_44"
```

### 5.4 Run a single test

```bash
pytest -m "scenario_17" -v                          # all T-17 parameterised rows
pytest tests/step_defs/test_auth.py -v              # just the auth module
pytest tests/step_defs/test_auth.py::test_t45_prisma_authenticates_against_corporate_ad_via_ldap -v
```

### 5.5 Filter by capability

```bash
pytest -m "not requires_jenkins and not requires_venafi"  # console-only subset
pytest -m "requires_defender"                              # runtime subset
pytest -m "deferred"                                       # nothing will run — they skip
```

### 5.6 Unit tests only

Useful in a PR pipeline where no Prisma is reachable:

```bash
pytest tests/unit tests/integration -q
```

### 5.7 Generate Allure or JUnit artefacts

pytest-html, junit.xml, and allure-pytest output are all pre-wired in
`pytest.ini`. Each run drops:

- `reports/pytest.html` — human-readable
- `reports/junit.xml` — for CI ingestion
- `allure-results/` — for `allure serve allure-results`

## 6. Understanding the results

After a run completes, three things land on disk.

### 6.1 Per-failure evidence

```
evidence/<TEST_RUN_ID>/<nodeid>.json
```

Each file contains the scenario tag, the Prisma request/response bodies
captured through the `record()` helper, and the first 4KB of the
traceback. This is the *primary* compliance artefact — auditors look
here first.

### 6.2 Per-worker session summary

```
evidence/<TEST_RUN_ID>/summary.gw0.json
evidence/<TEST_RUN_ID>/summary.gw1.json
...
evidence/<TEST_RUN_ID>/summary.master.json  # when running without xdist
```

Each carries counts, per-scenario-tag worst outcome, and JIRA issues
opened during the run.

### 6.3 Aggregated summary

```bash
python bin/aggregate_summaries.py --run-id $TEST_RUN_ID
```

Produces `evidence/<TEST_RUN_ID>/summary.json` merging every worker's
numbers. The script exits **non-zero if any test failed or errored**,
so Jenkins can use `sh 'python bin/aggregate_summaries.py --run-id
${BUILD_NUMBER}'` as a gate before promoting to the compliance upload
step.

### 6.4 Coverage matrix

```bash
python bin/gen_coverage_matrix.py
```

Rewrites `compliance/coverage_matrix.md` from the current feature
files. Commit this any time you add or rename a scenario; reviewers use
the diff to confirm scope coverage.

## 7. Optional — JIRA-on-failure hook

Turning this on makes the harness open a JIRA issue per failed test,
tagged with the scenario and the run ID, so triage goes directly from
the alert email to the ticket.

```bash
export JIRA_ON_FAILURE=true
# Plus the JIRA_* vars from section 4.2
pytest -n auto
```

Guarantees:

- **Idempotent per nodeid** — a second failure of the same node within
  the same run does not open a duplicate.
- **Defensive** — any exception raised by the JIRA client is swallowed
  so JIRA outages cannot mask an assertion failure.
- **Tagged** — each issue carries the labels `twistlock-automation` +
  the scenario tag (e.g. `scenario_17`), so a JQL filter like
  `labels = scenario_17` surfaces the entire historical trail.

Each issue includes the scenario tag, nodeid, TEST_RUN_ID, the evidence
file path, and the truncated traceback.

## 8. Running under Jenkins

The `Jenkinsfile.tests` declarative pipeline is pre-wired. Point a new
pipeline job at the repo, tell it to use `Jenkinsfile.tests` as the
script path, and configure parameterised credentials (Jenkins
credential bindings → env vars) so Vault / Venafi / etc. are available
to the job.

The pipeline does roughly:

1. Check out the branch.
2. Build the venv and install `-e '.[dev]'`.
3. Export `TEST_RUN_ID=${BUILD_NUMBER}`.
4. Run `pytest -n auto` under a 20-minute timeout.
5. Run `python bin/aggregate_summaries.py --run-id ${BUILD_NUMBER}` —
   the non-zero exit on any failure gates the pipeline.
6. Archive `reports/`, `evidence/${BUILD_NUMBER}/`, and
   `allure-results/` as build artefacts.

## 9. Adding or editing a scenario

The usual workflow:

1. **Add the Gherkin.** Append a `Scenario:` block to the most relevant
   `features/*.feature` file. Give it a `@scenario_NN` tag + any
   infra-requirement tags (`@requires_jenkins`, etc.) and — if it
   mutates Prisma state — a `@mutates_<thing>` tag.
2. **Register the marker.** If the tag is new, add it to the
   `markers =` block in `pytest.ini`. Missing this causes
   `PytestUnknownMarkWarning` under `--strict-markers`.
3. **Add step defs.** Open the matching `tests/step_defs/test_<feature>.py`
   and add `@given/@when/@then` handlers. Reuse the patterns from a
   neighbouring scenario — every cluster has a canonical example.
4. **For mutations:**
   - Apply `@pytest.mark.xdist_group("prisma-mutate")` to the `@when`
     that writes.
   - Wrap the HTTP call in a `with policy_lock("<scope>"):` block.
   - Use `scoped_name(prefix, run_id, worker_id)` for every created
     resource so parallel workers cannot collide.
   - Add a rollback fixture that captures current state in `Given` and
     restores it in the fixture teardown.
5. **Regenerate the coverage matrix:**
   ```bash
   python bin/gen_coverage_matrix.py
   git add compliance/coverage_matrix.md
   ```
6. **Verify:**
   ```bash
   ruff check .
   pytest --collect-only -q     # confirm the new scenario collects
   pytest -m scenario_NN -v     # run it against a live Prisma
   pytest -n auto               # full suite — watch for new flakes
   ```

## 10. Troubleshooting

### 10.1 "Required env var VAULT_URL is not set"

You set `PRISMA_URL` but neither `PRISMA_USERNAME`/`PRISMA_PASSWORD`
nor the Vault AppRole vars. Either set the direct creds (quick path)
or fill out the Vault ones.

### 10.2 "PytestUnknownMarkWarning: Unknown pytest.mark.scenario_47"

You added a Gherkin `@scenario_47` tag but forgot to register it in
`pytest.ini`. Add `scenario_47: Trace to Prisma test case T-47` under
`markers =` and it disappears.

### 10.3 A mutation test passes locally but fails in CI

Almost always a missing `policy_lock(scope=...)` wrap. Inspect the
step def and compare against the pattern used by neighbouring
scenarios in the same cluster. Run
`pytest tests/integration/test_policy_lock_race.py -n 8` five times in
a row — if that stays green and your scenario is still flaky, look for
missing `scoped_name()` usage on a created resource.

### 10.4 Tests hang forever

Most API steps are bounded by a 60-second `_wait_for_audit()` or
similar deadline; scenarios that call Ansible are bounded by a 180s
`subprocess.run(timeout=180)`. If something hangs beyond that, the
Prisma console itself is most likely unreachable — check
`curl -I $PRISMA_URL/api/v34.03/settings/system/status` from the host
the harness runs on.

### 10.5 JIRA issue creation throws but tests keep going

By design. The `_maybe_open_jira` helper swallows every exception so a
JIRA outage cannot mask a real failure. Look at the conftest log output
at the end of the run for lines like
`JIRA-on-failure suppressed exception for ...:`.

### 10.6 Resources left behind from a crashed run

Every test-created resource is prefixed with `tla-<scope>-<run_id>-`.
To clean up after a crash, run (TODO ship this as a helper script):

```bash
# For every created-collection prefix:
curl -X DELETE "$PRISMA_URL/api/v34.03/collections/tla-..."
# Or script it — every resource name contains the run_id so grep
# against the relevant GET /collections / /alert-profiles etc. is easy.
```

## 11. Repository layout

```
twistlock-test-automation/
├── ansible/                  # Ansible roles invoked by step defs
│   ├── ansible.cfg
│   ├── inventory/hosts.yml
│   └── roles/
│       ├── cyberark_psm/
│       ├── podman_verify/
│       └── runtime_trigger/
├── bin/                      # Helper scripts
│   ├── aggregate_summaries.py
│   └── gen_coverage_matrix.py
├── compliance/               # Generated — commit the matrix
│   └── coverage_matrix.md
├── conftest.py               # Session fixtures + evidence hooks
├── features/                 # Gherkin files (the source of truth)
├── fixtures/                 # Sample registry / image fixtures
├── Jenkinsfile.tests         # Declarative CI pipeline
├── prisma_client/            # Reusable Prisma REST client package
├── pyproject.toml            # Package metadata + ruff / mypy config
├── pytest.ini                # Marker registry + xdist config
├── README.md                 # Short project overview
├── RUNBOOK.md                # Operator cheatsheet
├── USER_GUIDE.md             # ← you are here
└── tests/
    ├── _helpers.py           # scoped_name, record, jira_configured
    ├── _xml_transformer.py   # JSON→XML harness for T-06
    ├── integration/          # Race-condition simulations
    ├── step_defs/            # pytest-bdd step handlers
    └── unit/                 # Offline unit tests for prisma_client
```

## 12. Where to go next

- `RUNBOOK.md` — operator cheatsheet for on-call / Jenkins triage.
- `compliance/coverage_matrix.md` — scenario ↔ feature file map.
- `prisma_client/__init__.py` — the HTTP client surface you extend
  when Prisma adds a new endpoint.
- `tests/step_defs/test_ci_scanning.py` — the cleanest canonical
  example of mutation tests with lock + rollback.

Good testing.
