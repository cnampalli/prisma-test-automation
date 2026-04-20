# Prisma Cloud Compute v34 Test-Automation — Runbook

Operator-facing runbook for the pytest-bdd + Ansible + Jenkins harness.
Covers setup, live-run invocation, evidence layout, failure triage, and
the JIRA-on-failure hook.

## 1. Scope

The harness exercises 46 Gherkin scenarios against a live Prisma Cloud
Compute v34.03 console. Four scenarios (T-05, T-16, T-19, T-23) are
*deferred* by design — they are preserved in the feature files so the
traceability matrix stays 46-wide, and the step handlers skip them
automatically via an `@deferred` tag.

The suite is **idempotent** and **parallel-safe** by construction:

1. Every mutation step grabs a `policy_lock(scope=...)` from the shared
   `prisma_client` package — this cross-process file-lock is also
   honoured by the production exemption tool, so a concurrent audit run
   cannot clobber a test, and vice-versa.
2. Every mutation-marked test carries `@pytest.mark.xdist_group("prisma-mutate")`
   so pytest-xdist serialises them onto a single worker.
3. Every resource name — collection, alert profile, rule, etc. — is
   produced by `scoped_name()` with `TEST_RUN_ID`, `worker_id`, and a
   uuid suffix so cross-worker collisions are impossible.
4. Policy snapshots captured at the start of a mutation test are
   restored by the rollback fixture regardless of assertion outcome.

## 2. Environment variables

### Required (harness refuses to run without these)

| Variable | Purpose |
|---|---|
| `PRISMA_URL` | Console base URL, e.g. `https://prisma.corp.example.com` |
| `PRISMA_API_VERSION` | API version (default `v34.03`) |
| `PRISMA_USERNAME` / `PRISMA_PASSWORD` | Direct creds (overrides Vault) |
| `VAULT_URL` / `VAULT_ROLE_ID` / `VAULT_SECRET_ID` | If Prisma creds are fetched from Vault AppRole |

### Optional (tests that need them skip when missing)

| Variable | Scenarios |
|---|---|
| `JENKINS_URL` / `JENKINS_USER` / `JENKINS_TOKEN` | `@requires_jenkins` |
| `VENAFI_URL` / `VENAFI_APPROLE_ID` / `VENAFI_APPROLE_SECRET` | `@requires_venafi` |
| `COSIGN_PUBKEY_PATH` | T-30, T-37, T-38, T-44 |
| `CYBERARK_URL` / `CYBERARK_APP_ID` / `CYBERARK_AUTH_HEADER` | T-46 |
| `PSM_PRIVILEGED_HOST` / `PSM_EXPECTED_USER` | T-46 |
| `LDAP_URL` / `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` / `LDAP_SEARCH_BASE` / `LDAP_TEST_USER` / `LDAP_TEST_PASSWORD` | T-45 |
| `DEFENDER_HOST` | `@requires_defender` + Ansible-triggered runtime events |
| `REGISTRY_URL` / `REGISTRY_USER` / `REGISTRY_PASSWORD` | `@requires_registry` |
| `ANSIBLE_EXEC_PLAYBOOK` | Path to the exec-in-container trigger playbook |
| `JIRA_URL` / `JIRA_USER` / `JIRA_TOKEN` / `JIRA_PROJECT_KEY_DEV` / `JIRA_PROJECT_KEY_PROD` / `JIRA_ISSUE_TYPE` | `@requires_jira` + JIRA-on-failure |
| `JIRA_ON_FAILURE` | `true` enables JIRA issue creation per failed test |
| `TEST_RUN_ID` | Override run ID (default `run-<uuid>`) — Jenkins pins this to `${BUILD_NUMBER}` |

## 3. Invocation

### Local smoke run

```
.venv/bin/python -m pytest -n auto                     # full suite, parallel
.venv/bin/python -m pytest -m "smoke"                  # smoke subset only
.venv/bin/python -m pytest -m "scenario_17" -v         # single scenario
.venv/bin/python -m pytest --collect-only -q           # verify nothing is mis-tagged
```

### Jenkins

Pipeline entry point is `Jenkinsfile.tests`. It pins `TEST_RUN_ID` to
`${BUILD_NUMBER}`, runs pytest under xdist, and publishes
`evidence/${BUILD_NUMBER}/` as a build artefact alongside the JUnit XML
and pytest-html reports.

### Unit tests only (no Prisma)

```
.venv/bin/python -m pytest tests/unit tests/integration -q
```

These cover the `prisma_client` package, the policy-lock race-condition
simulation, and the XML transformer, and must pass in any PR regardless
of console reachability.

## 4. Evidence layout

Each run writes into `evidence/${TEST_RUN_ID}/`:

```
evidence/<run>/
  tests_step_defs_test_<feature>.py__test_<scenario>[...].json   # per-failure
  summary.gw0.json                                               # per-worker
  summary.gw1.json
  summary.master.json
  summary.json                                                   # aggregated
```

- **Per-failure JSON** — `nodeid`, `scenario_tag`, `traceback` (truncated
  to 4KB), and the `evidence` fixture dict (captured Prisma request /
  response bodies).
- **Per-worker summary** — emitted by `pytest_sessionfinish` per xdist
  worker; carries pass/fail/skip counts and the scenario-tag → worst
  outcome map.
- **Aggregate summary** — produced by `bin/aggregate_summaries.py` and
  gated in Jenkins. Exit code is non-zero if any scenario failed or
  errored; Jenkins uses this to block promotion to the compliance
  upload step.

Rebuild the scenario ↔ feature file matrix with:

```
python bin/gen_coverage_matrix.py      # writes compliance/coverage_matrix.md
```

## 5. Failure triage

1. **Open the aggregate summary.** Identify the failing `scenario_tag`
   and the corresponding `nodeid`.
2. **Open the per-failure JSON** to get the traceback and the Prisma
   round-trips (`evidence.responses`) leading to the failure.
3. **Reproduce locally:**
   ```
   .venv/bin/python -m pytest "$NODEID" -v -s
   ```
4. **Check for shared-state contention.** A mutation scenario that
   *passed locally but fails in CI* is almost always a missing
   `policy_lock(scope=...)` call; inspect the step def and compare
   against the pattern used by the other tests in the same cluster.
5. **Quarantine carefully.** If a scenario must be skipped temporarily,
   mark it with the `@deferred` tag and extend
   `tests/step_defs/test_element_manager.py::_given_deferred` with the
   new Given text. Do *not* remove the scenario from the feature file —
   the coverage matrix stays 46-wide on purpose.

## 6. JIRA-on-failure hook

When `JIRA_ON_FAILURE=true` and the JIRA env vars are populated, the
conftest opens one issue per failed test per run. The hook is:

- **Idempotent** — a second failure of the same nodeid (retry, re-run)
  reuses the already-opened issue key rather than opening a duplicate.
- **Defensive** — any exception from the JIRA client is swallowed so
  JIRA instability never masks an assertion failure.
- **Labeled** — issues carry `twistlock-automation` + the scenario tag,
  so a filter like `labels = scenario_17` trivially surfaces every
  historical failure of T-17.

Each issue includes the scenario tag, nodeid, `TEST_RUN_ID`, the
per-failure evidence path, and the truncated traceback.

## 7. Housekeeping

- **Clean stale resources** — run `bin/cleanup_test_resources.py
  --run-id <id>` (TODO — not yet shipped) to remove any collections,
  alert profiles, or rules whose name matches
  `tla-*-<run_id>-*`. Crashes cannot orphan resources outside this
  prefix because every `scoped_name()` call threads `run_id` in.
- **Rotate evidence** — Jenkins archives `evidence/` for 30 days;
  compliance uploads grab a copy at 7 days.
- **Re-generate coverage matrix** — any time a feature file is added
  or a scenario is renamed, run `bin/gen_coverage_matrix.py` and commit
  the diff alongside the feature change.

## 8. Known gaps

- **Per-scenario parallelism limit** — `prisma-mutate` is a single
  group; all mutation tests run serially. If mutation count grows,
  split into per-endpoint groups (`prisma-mutate-ci`,
  `prisma-mutate-runtime`, etc.).
- **Vault rate limit** — one worker hitting Vault at start-up is fine;
  eight workers on a cold cache each fetch creds in parallel. Token
  caching is session-scoped per worker, so steady-state is one Vault
  call per worker per JWT TTL (30 min).
- **PSM step re-use** — T-46's Ansible wrapper playbook is written at
  run-time if absent. If the cowork runner is running on read-only
  filesystems, pre-ship the wrapper alongside the role.
