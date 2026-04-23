# Sample Test Results — What You'll Actually See

This is a walkthrough of every artifact the harness emits, rendered as a
mock of one synthetic run (`TEST_RUN_ID=run-a1b2c3d4`, 4 xdist workers,
46 scenarios). Outcomes are chosen to exercise every output type:

| Outcome   | Count | Notable examples                                 |
|-----------|-------|--------------------------------------------------|
| passed    | 42    | T-17 (vuln export), T-22 (REST element-manager)  |
| failed    | 2     | T-02 (registry 500), T-11 (policy-scope mismatch)|
| skipped   | 2     | T-26 (AAP env unset), T-19 (`@deferred`)         |

Jump to: [Console](#1-console-output) · [pytest HTML](#2-pytest-html-dashboard)
· [JUnit](#3-junit-xml--jenkins-test-results) · [Allure](#4-allure-report)
· [Evidence pass](#5-evidence-json--passing-scenario)
· [Evidence fail](#6-evidence-json--failing-scenario)
· [Per-worker summary](#7-per-worker-summary) · [Aggregated summary](#8-aggregated-summary)
· [JIRA ticket](#9-auto-created-jira-issue) · [Jenkins stage view](#10-jenkins-blue-ocean-pipeline-view)
· [Coverage matrix](#11-coverage-matrix-with-run-overlay) · [Artifact map](#12-where-each-artifact-ends-up)

---

## 1. Console output

Invocation (what a developer runs locally, identical to the Jenkins step):

```
$ pytest -n 4 -m "not deferred" --tb=short
```

Header (from `pytest.ini` `log_cli_format` + `pytest_report_header` in `conftest.py:59`):

```
============================= test session starts ==============================
platform linux -- Python 3.11.9, pytest-8.3.3, pluggy-1.5.0
rootdir: /workspace/twistlock-test-automation
configfile: pytest.ini
plugins: bdd-7.3.0, xdist-3.6.1, html-4.1.1, metadata-3.1.1, allure-pytest-2.13.5,
         timeout-2.3.1, cov-5.0.0
prisma_url=https://prisma.internal.example.com
api_version=v34.03
max_retries=3
timeout_s=30
timeout: 300.0s
timeout method: thread
4 workers [49 items / 3 deselected]
scheduling tests via LoadGroupScheduling
```

Live log stream (timestamp, level, logger). This is the **scrolling output** while
tests run — every line is emitted by `log_cli=true`:

```
2026-04-20 14:02:11,073 [    INFO] prisma_client.auth: authenticated as svc***  (gw0)
2026-04-20 14:02:11,091 [    INFO] prisma_client.locks: acquired policy_lock(registry-settings) in 0.02s
2026-04-20 14:02:11,144 [    INFO] prisma_client.http: PUT /api/v34.03/settings/registry → 500 (1 retry left)
2026-04-20 14:02:13,298 [    INFO] prisma_client.http: PUT /api/v34.03/settings/registry → 500 (0 retries left)
2026-04-20 14:02:13,301 [   ERROR] prisma_client.http: giving up: ApiError 500 at settings/registry
2026-04-20 14:02:13,318 [    INFO] prisma_client.locks: released policy_lock(registry-settings)
2026-04-20 14:02:13,512 [    INFO] conftest: evidence: wrote evidence/run-a1b2c3d4/tests_step_defs_test_registry_scanning.py__test_t02.json
2026-04-20 14:02:14,001 [    INFO] prisma_client.scans: GET /api/v34.03/stats/vulnerabilities → 200 in 142ms
```

Per-worker progress (pytest-xdist interleaves these as tests complete):

```
tests/step_defs/test_auth.py::test_t45[scenario_45] PASSED     [gw3] [  2%]
tests/step_defs/test_ci_scanning.py::test_t17 PASSED           [gw1] [  4%]
tests/step_defs/test_registry_scanning.py::test_t02 FAILED     [gw2] [  6%]
tests/step_defs/test_element_manager.py::test_t22 PASSED       [gw0] [  8%]
tests/step_defs/test_policy_collections.py::test_t11 FAILED    [gw2] [ 14%]
tests/step_defs/test_element_manager.py::test_t19 SKIPPED      [gw1] [ 22%]
tests/step_defs/test_registry_scanning.py::test_t26 SKIPPED    [gw3] [ 44%]
...
tests/step_defs/test_scan_sign_release.py::test_t44 PASSED     [gw0] [100%]
```

Final summary block (driven by `-ra` in `addopts`, `--tb=short`):

```
=========================== short test summary info ============================
SKIPPED [1] tests/step_defs/test_registry_scanning.py:148: AAP_TWISTCLI_TEMPLATE not set
SKIPPED [1] tests/step_defs/test_element_manager.py:67: Scenario is deferred and out of delivery scope: test_t19[scenario_19]
FAILED tests/step_defs/test_registry_scanning.py::test_t02 - prisma_client.errors.ApiError: 500 at settings/registry
FAILED tests/step_defs/test_policy_collections.py::test_t11 - AssertionError: Runtime rule for prod (tla-rt-prod-run-a1b2c3d4-gw2-f8e9aa) not in policy
================== 42 passed, 2 failed, 2 skipped in 312.47s ===================
```

Exit code: **1** (any failure flips it; Jenkins sees this too).

---

## 2. pytest-html dashboard

Opened from `reports/pytest.html` (self-contained single file, shareable). Layout:

```
┌──────────────────────────────────────────────────────────────────────────┐
│  pytest HTML Report — 2026-04-20 14:07:23                                │
├──────────────────────────────────────────────────────────────────────────┤
│  Environment                                                             │
│    Python          3.11.9                                                │
│    Platform        Linux-5.14.0-el8-x86_64                               │
│    Packages        pytest-8.3.3, pytest-bdd-7.3.0, pytest-xdist-3.6.1    │
│    Plugins         html, metadata, allure-pytest, timeout, cov           │
│    prisma_url      https://prisma.internal.example.com                   │
│    api_version     v34.03                                                │
├──────────────────────────────────────────────────────────────────────────┤
│  Summary                                                                 │
│    ████████████████████████████████████████░░░░░  42 passed              │
│    ██                                             2 failed               │
│    ██                                             2 skipped              │
│    Total: 46    Duration: 5m 12s                                         │
├──────────────────────────────────────────────────────────────────────────┤
│  ▼ Results  [ ☐ passed  ☑ failed  ☑ skipped  ☐ xfailed  ☐ xpassed ]      │
│  ┌────┬────────────────────────────────────────────┬─────────┬─────────┐ │
│  │ ✖  │ test_registry_scanning.py::test_t02         │ 3.52s   │ gw2    │ │
│  │ ✖  │ test_policy_collections.py::test_t11        │ 12.84s  │ gw2    │ │
│  │ ⊘  │ test_registry_scanning.py::test_t26         │ 0.04s   │ gw3    │ │
│  │ ⊘  │ test_element_manager.py::test_t19           │ 0.03s   │ gw1    │ │
│  └────┴────────────────────────────────────────────┴─────────┴─────────┘ │
│                                                                          │
│  ▶ test_t02   (click to expand)                                          │
│                                                                          │
│  ▼ test_t11                                                              │
│    captured log call ────────────────────────────────────────            │
│    14:03:02 INFO  prisma_client.locks: acquired runtime-container        │
│    14:03:02 INFO  prisma_client.runtime: PUT /policies/runtime/container │
│    14:03:03 INFO  prisma_client.locks: released runtime-container        │
│                                                                          │
│    traceback ────────────────────────────────────────────────            │
│    AssertionError: Runtime rule for prod (tla-rt-prod-run-a1b2c3d4-      │
│                   gw2-f8e9aa) not in policy                              │
│                                                                          │
│    links: evidence/run-a1b2c3d4/...test_t11.json                         │
└──────────────────────────────────────────────────────────────────────────┘
```

`--self-contained-html` means the file is ~2 MB and can be mailed or stored
anywhere; no asset directory to carry along.

---

## 3. JUnit XML → Jenkins Test Results

Raw XML at `reports/junit.xml` (two representative testcases shown; Jenkins
consumes this via `junit allowEmptyResults: true, testResults: 'reports/junit.xml'`
in `Jenkinsfile.tests:115`):

```xml
<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="46" failures="2" skipped="2" errors="0"
             time="312.473" timestamp="2026-04-20T14:02:10" hostname="jenkins-agent-03">
    <testcase classname="tests.step_defs.test_ci_scanning"
              name="test_t17[scenario_17]" time="2.104">
      <properties>
        <property name="scenario_tag" value="scenario_17"/>
        <property name="worker" value="gw1"/>
      </properties>
    </testcase>
    <testcase classname="tests.step_defs.test_registry_scanning"
              name="test_t02[scenario_02]" time="3.521">
      <failure message="ApiError: 500 at settings/registry">
prisma_client.errors.ApiError: 500 at settings/registry
  File "tests/step_defs/test_registry_scanning.py", line 62, in _when_put_registry
    registry.put_settings({**current, "specifications": specs})
  File "prisma_client/registry.py", line 44, in put_settings
    return self._http.request("PUT", path, json=settings)
# Authorization header scrubbed: <redacted>
      </failure>
    </testcase>
    <testcase classname="tests.step_defs.test_registry_scanning"
              name="test_t26[scenario_26]" time="0.04">
      <skipped message="AAP_TWISTCLI_TEMPLATE not set"/>
    </testcase>
  </testsuite>
</testsuites>
```

Jenkins Test Results tab (Build #147 → *Test Result*):

```
┌────────────────────────────────────────────────────────────────────────┐
│  Test Result                                                            │
│  46 tests   (+2 failures, no diff in skips since last build)            │
│                                                                         │
│  ┌───────────────────────────────────────────────┬──────┬──────┬──────┐ │
│  │ Package                                       │ Pass │ Fail │ Skip │ │
│  ├───────────────────────────────────────────────┼──────┼──────┼──────┤ │
│  │ tests.step_defs.test_alerting_jira            │  5   │  0   │  0   │ │
│  │ tests.step_defs.test_auth                     │  2   │  0   │  0   │ │
│  │ tests.step_defs.test_ci_scanning              │ 11   │  0   │  0   │ │
│  │ tests.step_defs.test_element_manager          │  4   │  0   │  1   │ │
│  │ tests.step_defs.test_policy_collections       │  0   │  1   │  0   │ │
│  │ tests.step_defs.test_registry_scanning        │  5   │  1   │  1   │ │
│  │ tests.step_defs.test_reporting                │  4   │  0   │  0   │ │
│  │ tests.step_defs.test_runtime_security         │  4   │  0   │  0   │ │
│  │ tests.step_defs.test_scan_sign_release        │ 10   │  0   │  0   │ │
│  ├───────────────────────────────────────────────┼──────┼──────┼──────┤ │
│  │ Total                                         │ 45   │  2   │  2   │ │
│  └───────────────────────────────────────────────┴──────┴──────┴──────┘ │
│                                                                         │
│  Failed Tests                                                           │
│  ✖ test_registry_scanning.test_t02  — ApiError: 500 at settings/registry│
│  ✖ test_policy_collections.test_t11 — AssertionError: Runtime rule...   │
└────────────────────────────────────────────────────────────────────────┘
```

Jenkins trends this; two consecutive failures on `test_t02` will show as a
red line on the Build History graph.

---

## 4. Allure report

Served from `allure-results/**` (archived by `Jenkinsfile.tests:122`). Open with
`allure serve allure-results`.

Dashboard:

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Allure — run-a1b2c3d4                                        4m 12s     │
├──────────────────────────────────────────────────────────────────────────┤
│    Overview          ╭───────╮                                           │
│                      │       │    ● 42  Passed   (91.3%)                 │
│                      │  46   │    ● 2   Failed   (4.3%)                  │
│                      │ tests │    ● 2   Skipped  (4.3%)                  │
│                      ╰───────╯                                           │
│                                                                          │
│    Trend (last 30 runs):  ▂▃▄▅▆▇██▇▆▇█▇▆▇▇▇█▇▆▇▇█▇▆▆▆▅▄▂  (2 fail today) │
├──────────────────────────────────────────────────────────────────────────┤
│  ▼ Behaviors    (grouped by Feature > Scenario)                          │
│   ├─ ci_scanning.feature              [11 / 11 ✓]                        │
│   ├─ registry_scanning.feature        [ 5 / 7  — 1 ✖  1 ⊘]               │
│   │    ├─ T-02 Configure trusted registry ... ......... ✖ 3.52s         │
│   │    ├─ T-20 After scheduled scan, every image ...... ✓ 1.88s         │
│   │    ├─ T-26 Ansible playbook triggers Jenkins ....... ⊘ 0.04s        │
│   │    └─ ...                                                            │
│   ├─ policy_collections.feature       [ 0 / 1 — 1 ✖]                     │
│   ├─ runtime_security.feature         [ 4 / 4 ✓]                         │
│   ├─ scan_sign_release.feature        [10 /10 ✓]                         │
│   ├─ alerting_jira.feature            [ 5 / 5 ✓]                         │
│   ├─ auth.feature                     [ 2 / 2 ✓]                         │
│   ├─ reporting.feature                [ 4 / 4 ✓]                         │
│   └─ element_manager.feature          [ 4 / 5 — 1 ⊘ (deferred)]          │
├──────────────────────────────────────────────────────────────────────────┤
│  Timeline (xdist lanes — each bar = one test)                            │
│   gw0  ▓▓░░▓▓░▓▓▓▓▓░▓▓▓▓░▓▓░▓▓▓▓░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓             │
│   gw1  ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░             │
│   gw2  ▓▓▓██░░░░░░░░▓▓▓▓▓▓▓▓██████░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓             │
│   gw3  ▓░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░             │
│                                                                          │
│    Legend: ▓ pass  █ fail  ░ idle                                        │
└──────────────────────────────────────────────────────────────────────────┘
```

Expanded view of the failing T-02 test (Behaviors → registry_scanning → T-02):

```
┌──────────────────────────────────────────────────────────────────────────┐
│  T-02 Configure trusted registry via API then trigger scheduled scan     │
│  ● Failed   3.52s   worker=gw2                                           │
│                                                                          │
│  Steps (from Gherkin)                                                    │
│   ✓ Given Prisma Cloud Compute is reachable and I am authenticated 0.01s │
│   ✓ Given the registry "nexus-internal" is captured for rollback   0.12s │
│   ✖ When  I put registry settings for "nexus-internal" with...     3.38s │
│          └─ ApiError: 500 at settings/registry                           │
│   ○ When  I trigger an on-demand registry scan                     —     │
│   ○ Then  the registry list includes "nexus-internal"              —     │
│   ○ Then  at least one image entry for that registry has...        —     │
│                                                                          │
│  Tags: scenario_02, requires_registry, mutates_registry                  │
│  Links: jira SEC-4412 (auto-opened)                                      │
│                                                                          │
│  Attachments                                                             │
│    ▸ evidence.json   (2.1 KB — credential-scrubbed responses)            │
│    ▸ traceback.txt   (1.4 KB)                                            │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Evidence JSON — passing scenario

Path: `evidence/run-a1b2c3d4/tests_step_defs_test_ci_scanning.py__test_t17[scenario_17].json`

Passing tests **do not** produce an evidence file by default — the
`pytest_runtest_makereport` hook in `conftest.py:303` early-returns unless
`report.failed`. The pass entry shows up in `summary.*.json` (§7) instead.

Shown for completeness — this is what the payload *would* look like if a test
appended responses to the `evidence` fixture and then failed late; structure
is identical whether file exists or not:

```json
{
  "nodeid": "tests/step_defs/test_ci_scanning.py::test_t17[scenario_17]",
  "scenario_tag": "scenario_17",
  "traceback": null,
  "evidence": {
    "responses": [
      {
        "label": "get ci policy",
        "request":  { "method": "GET",  "path": "/api/v34.03/policies/vulnerability/ci/images" },
        "response": { "status": 200, "rules": ["<truncated 14 rules>"] }
      },
      {
        "label": "put ci policy (dry_run)",
        "request":  { "method": "PUT",  "path": "/api/v34.03/policies/vulnerability/ci/images",
                      "headers": { "Authorization": "<redacted>" } },
        "response": { "status": 200 }
      },
      {
        "label": "get vuln stats",
        "request":  { "method": "GET",  "path": "/api/v34.03/stats/vulnerabilities" },
        "response": { "status": 200, "stats": ["<truncated 300 rows>"] }
      }
    ],
    "run_metadata": {
      "run_id": "run-a1b2c3d4",
      "worker_id": "gw1"
    }
  }
}
```

Note the `"Authorization": "<redacted>"` — `tests/_helpers.scrub_credentials()`
is applied before the file is written (see `conftest.py:320`).

---

## 6. Evidence JSON — failing scenario

Path: `evidence/run-a1b2c3d4/tests_step_defs_test_registry_scanning.py__test_t02[scenario_02].json`

This file **is** written by the hook on failure. The JIRA ticket later
references this path verbatim.

```json
{
  "nodeid": "tests/step_defs/test_registry_scanning.py::test_t02[scenario_02]",
  "scenario_tag": "scenario_02",
  "traceback": "tests/step_defs/test_registry_scanning.py:62: in _when_put_registry\n    registry.put_settings({**current, \"specifications\": specs})\nprisma_client/registry.py:44: in put_settings\n    return self._http.request(\"PUT\", path, json=settings)\nprisma_client/http.py:118: in request\n    raise ApiError(f\"{resp.status_code} at {path}\") from None\nE   prisma_client.errors.ApiError: 500 at settings/registry\n# credentials scrubbed: <redacted>",
  "evidence": {
    "responses": [
      {
        "label": "get registry settings (baseline)",
        "request":  { "method": "GET", "path": "/api/v34.03/settings/registry" },
        "response": { "status": 200, "specifications": ["<3 existing specs>"] }
      },
      {
        "label": "put registry settings",
        "request": {
          "method": "PUT",
          "path":   "/api/v34.03/settings/registry",
          "headers": { "Authorization": "<redacted>" },
          "body":   {
            "specifications": [
              { "registry":"https://nexus.internal.example.com",
                "repository":"*","tag":"*","cap":5,"scanners":2,
                "hostname":"nexus-internal" }
            ]
          }
        },
        "response": {
          "status": 500,
          "body":   { "err": "internal: scanner pool exhausted",
                      "request_id": "8a9f2ce0-..." }
        }
      }
    ],
    "run_metadata": { "run_id": "run-a1b2c3d4", "worker_id": "gw2" }
  }
}
```

The rollback fixture (`_registry_settings_rollback`) still runs at teardown
and restores the baseline — the failure does not corrupt shared state.

---

## 7. Per-worker summary

Path: `evidence/run-a1b2c3d4/summary.gw2.json` (one file per xdist worker,
written by `pytest_sessionfinish` at `conftest.py:329`).

```json
{
  "run_id": "run-a1b2c3d4",
  "worker_id": "gw2",
  "exit_status": 1,
  "counts":   { "passed": 10, "failed": 2, "skipped": 0, "errored": 0 },
  "scenario_tag_outcomes": {
    "scenario_02": "failed",
    "scenario_11": "failed",
    "scenario_20": "passed",
    "scenario_28": "passed",
    "scenario_32": "passed"
  },
  "jira_issues_opened": {
    "tests/step_defs/test_registry_scanning.py::test_t02[scenario_02]":  "SEC-4412",
    "tests/step_defs/test_policy_collections.py::test_t11[scenario_11]": "SEC-4413"
  },
  "tests": [
    { "nodeid": "tests/step_defs/test_registry_scanning.py::test_t02[scenario_02]",
      "scenario_tag": "scenario_02", "outcome": "failed",
      "duration_s": 3.521, "jira_issue": "SEC-4412" },
    { "nodeid": "tests/step_defs/test_policy_collections.py::test_t11[scenario_11]",
      "scenario_tag": "scenario_11", "outcome": "failed",
      "duration_s": 12.843, "jira_issue": "SEC-4413" },
    { "nodeid": "tests/step_defs/test_registry_scanning.py::test_t20[scenario_20]",
      "scenario_tag": "scenario_20", "outcome": "passed",
      "duration_s": 1.882 }
  ]
}
```

Three more per-worker files exist alongside: `summary.gw0.json`,
`summary.gw1.json`, `summary.gw3.json`.

---

## 8. Aggregated summary

Produced by the pipeline's final step (`bin/aggregate_summaries.py --run-id run-a1b2c3d4`),
which merges all four per-worker files into one authoritative file:

```
$ python3 bin/aggregate_summaries.py --run-id run-a1b2c3d4
[aggregate] run=run-a1b2c3d4 passed=42 failed=2 skipped=2 errored=0
            -> evidence/run-a1b2c3d4/summary.json
```

Exit code **1** (non-zero because failures > 0 — Jenkins gates compliance
upload on this).

`evidence/run-a1b2c3d4/summary.json`:

```json
{
  "run_id": "run-a1b2c3d4",
  "counts": { "passed": 42, "failed": 2, "skipped": 2, "errored": 0 },
  "scenario_tag_outcomes": {
    "scenario_01": "passed", "scenario_02": "failed", "scenario_03": "passed",
    "scenario_04": "passed", "scenario_06": "passed", "scenario_07": "passed",
    "scenario_08": "passed", "scenario_09": "passed", "scenario_10": "passed",
    "scenario_11": "failed", "scenario_12": "passed", "scenario_13": "passed",
    "scenario_14": "passed", "scenario_15": "passed", "scenario_17": "passed",
    "scenario_18": "passed", "scenario_19": "skipped", "scenario_20": "passed",
    "scenario_21": "passed", "scenario_22": "passed", "scenario_24": "passed",
    "scenario_25": "passed", "scenario_26": "skipped","scenario_27": "passed",
    "scenario_28": "passed", "scenario_29": "passed", "scenario_30": "passed",
    "scenario_31": "passed", "scenario_32": "passed", "scenario_33": "passed",
    "scenario_34": "passed", "scenario_35": "passed", "scenario_36": "passed",
    "scenario_37": "passed", "scenario_38": "passed", "scenario_39": "passed",
    "scenario_40": "passed", "scenario_41": "passed", "scenario_42": "passed",
    "scenario_43": "passed", "scenario_44": "passed", "scenario_45": "passed",
    "scenario_46": "passed"
  },
  "jira_issues_opened": {
    "tests/step_defs/test_registry_scanning.py::test_t02[scenario_02]":  "SEC-4412",
    "tests/step_defs/test_policy_collections.py::test_t11[scenario_11]": "SEC-4413"
  },
  "tests": [ "<... 46 entries from all four workers ...>" ]
}
```

Deferred scenarios (T-05, T-16, T-19, T-23) are not present in
`scenario_tag_outcomes` because `@deferred` tests `pytest.skip()` at the Given
step before the outcome is recorded — except T-19 which we explicitly ran to
show the skip path. T-05/T-16/T-23 are deselected by `-m "not deferred"`.

---

## 9. Auto-created JIRA issue

Only created when `JIRA_ON_FAILURE=true` and JIRA creds are configured.
One issue per failing nodeid per session (deduped via `_JIRA_ISSUES_OPENED`
in `conftest.py:208`).

```
┌──────────────────────────────────────────────────────────────────────────┐
│  SEC-4412    [Bug]    Open                                   nampallic   │
├──────────────────────────────────────────────────────────────────────────┤
│  [twistlock-test-automation] scenario_02 failed:                         │
│  tests/step_defs/test_registry_scanning.py::test_t02[scenario_02]        │
├──────────────────────────────────────────────────────────────────────────┤
│  Description                                                             │
│  ─────────────────────────────────────────────────────────────────       │
│  Scenario: scenario_02                                                   │
│  Node:     tests/step_defs/test_registry_scanning.py::test_t02[...]      │
│  Run:      run-a1b2c3d4                                                  │
│  Evidence: evidence/run-a1b2c3d4/                                        │
│            tests_step_defs_test_registry_scanning.py__test_t02[...].json │
│                                                                          │
│  {code}                                                                  │
│  tests/step_defs/test_registry_scanning.py:62: in _when_put_registry     │
│      registry.put_settings({**current, "specifications": specs})         │
│  prisma_client/registry.py:44: in put_settings                           │
│      return self._http.request("PUT", path, json=settings)               │
│  prisma_client/http.py:118: in request                                   │
│      raise ApiError(f"{resp.status_code} at {path}") from None           │
│  E   prisma_client.errors.ApiError: 500 at settings/registry             │
│  # credentials scrubbed: <redacted>                                      │
│  {code}                                                                  │
├──────────────────────────────────────────────────────────────────────────┤
│  Labels:  twistlock-automation · scenario_02                             │
│  Project: SEC (from JIRA_PROJECT_KEY_PROD or _DEV)                       │
└──────────────────────────────────────────────────────────────────────────┘
```

Credential scrubbing happens **before** submission — `tests/_helpers.scrub_credentials()`
strips JWTs, `Authorization: Bearer …`, `password=…`, and the env-var tokens
(`VAULT_SECRET_ID=…`, `JIRA_TOKEN=…`, etc.) out of the traceback at
`conftest.py:265`.

If JIRA is unreachable, the failure is logged at WARNING and swallowed
(`conftest.py:283`) so instability in JIRA never masks the real assertion
failure — the evidence file and summary.json still get written.

---

## 10. Jenkins Blue Ocean pipeline view

Stage flow as it appears in Blue Ocean (from `Jenkinsfile.tests:69`):

```
   Checkout         Install          Lint, Typecheck & Security              Pre-flight          Scenario clusters                                                Publish
   ─────────        ─────────        ─────────────────────────────          ────────────        ───────────────────────────────────────────────────────────       ────────────
   ┌──────┐         ┌───────┐        ┌────────┐ ruff            ✓ 0:14       ┌─────────┐        ┌─────────────────┐ CI scanning           ✓  2:41                   ┌────────┐
   │      │         │       │        ├────────┤ mypy            ✓ 0:22       │         │        ├─────────────────┤ Registry scanning     ✖  1:49                   │        │
   │  ✓   │───────▶ │   ✓   │──────▶ ├────────┤ unit (cov≥80)   ✓ 0:48 ─────▶│    ✓    │──────▶ ├─────────────────┤ Runtime defense       ✓  2:04 ─────▶            │   ✓    │
   │ 0:08 │         │ 0:31  │        ├────────┤ bandit          ✓ 0:06       │  0:39   │        ├─────────────────┤ Policy & collections  ✖  0:52                   │ 0:17   │
   │      │         │       │        ├────────┤ pip-audit       ✓ 0:04       │         │        ├─────────────────┤ Alerting & JIRA       ✓  0:58                   │        │
   └──────┘         └───────┘        ├────────┤ detect-secrets  ✓ 0:09       └─────────┘        ├─────────────────┤ Scan-sign-release     ✓  3:21                   └────────┘
                                     └────────┘                                                 ├─────────────────┤ Auth + CyberArk PSM   ✓  0:44
                                                                                                ├─────────────────┤ Export formats        ✓  0:33
                                                                                                └─────────────────┘
```

Legend: `✓` passed, `✖` contains failing tests (stage itself is `UNSTABLE`,
build is `FAILURE`), `0:00` format is `M:SS`.

Post-actions (always, from `Jenkinsfile.tests:113`):

- `junit reports/junit.xml`          → **Test Result** tab (§3)
- `publishHTML reports/pytest.html`  → **pytest HTML** link in sidebar (§2)
- `archiveArtifacts evidence/**,reports/**,allure-results/**`
  → artifacts retained per `artifactNumToKeepStr: '15'`

Post-failure (only on `FAILURE`):

- `mail to: params.NOTIFICATION_EMAIL ?: 'security-automation@yourorg.com'`
  Subject: `[FAILED] Prisma test harness — Build #147`
  Body: `See https://jenkins.internal.example.com/job/.../147/`

Build History sidebar shows `#147 ✖` next to the two prior green builds.

---

## 11. Coverage matrix with run overlay

The committed matrix (`compliance/coverage_matrix.md`) is static and describes
*what* the suite covers. A `Last Run` column is overlaid from
`summary.scenario_tag_outcomes` during compliance roll-up so you can trace
which test cases actually executed:

| Scenario | Feature file | Title (abbrev.) | Status | Last Run |
|---|---|---|---|---|
| scenario_01 | `ci_scanning.feature` | T-01 Jenkins build → scan + Defender | in-scope | ✓ passed |
| scenario_02 | `registry_scanning.feature` | T-02 Configure registry → scheduled scan | in-scope | ✖ **failed** (SEC-4412) |
| scenario_03 | `ci_scanning.feature` | T-03 Single scan: vuln + compliance | in-scope | ✓ passed |
| scenario_05 | `element_manager.feature` | T-05 Syslog → Splunk | deferred | — (not run) |
| scenario_11 | `policy_collections.feature` | T-11 Two collections distinct rules | in-scope | ✖ **failed** (SEC-4413) |
| scenario_17 | `ci_scanning.feature` | T-17 PUT CI policy by severity | in-scope | ✓ passed |
| scenario_19 | `element_manager.feature` | T-19 XSOAR ingestion | deferred | ⊘ skipped (deferred) |
| scenario_20 | `registry_scanning.feature` | T-20 Every image has fresh scanTime | in-scope | ✓ passed |
| scenario_22 | `element_manager.feature` | T-22 Element-manager REST coverage | in-scope | ✓ passed |
| scenario_26 | `registry_scanning.feature` | T-26 AAP → Jenkins → twistcli | in-scope | ⊘ skipped (AAP env unset) |
| ... | ... | ... | ... | ... |
| scenario_46 | `auth.feature` | T-46 CyberArk PSM MFA broker | in-scope | ✓ passed |

Full 46-row table is in `compliance/coverage_matrix.md`; the overlay is a
post-run rendering, not a committed artifact.

---

## 12. Where each artifact ends up

| Artifact | Generated path | Surfaces in |
|---|---|---|
| Console log | stdout/stderr | Jenkins "Console Output"; `docker logs` on local runs |
| pytest HTML | `reports/pytest.html` | Jenkins sidebar ("pytest HTML"); mailable single file |
| JUnit XML | `reports/junit.xml` | Jenkins **Test Result** tab; trend graphs |
| Allure raw | `allure-results/**` | Archived artifact; run `allure serve allure-results` |
| Coverage XML | `coverage.xml` (from `--cov-report=xml`) | SonarQube / Codecov (unit stage only) |
| Bandit report | `reports/bandit.json` | Jenkins artifact; reviewed by security engineer |
| Per-failure evidence | `evidence/{TEST_RUN_ID}/*.json` | Archived; linked in JIRA ticket; kept ≤30 builds |
| Per-worker summary | `evidence/{TEST_RUN_ID}/summary.{worker_id}.json` | Input to aggregator |
| Aggregated summary | `evidence/{TEST_RUN_ID}/summary.json` | Compliance roll-up; gate for exit code |
| JIRA ticket | JIRA project `SEC` (or `JIRA_PROJECT_KEY_DEV`) | Labels: `twistlock-automation`, `scenario_NN` |
| Failure email | SMTP | `NOTIFICATION_EMAIL` build parameter |
| Build artifacts | Jenkins archive (15 retained) | `{BUILD_URL}/artifact/` |

---

## Running it yourself

Smoke-only (2 min), no Vault or JIRA required once `PRISMA_*` is set:

```
pytest -m smoke -n 2
```

Full local run with evidence + summary, JIRA off:

```
TEST_RUN_ID=local pytest -n 4 -m "not deferred"
python3 bin/aggregate_summaries.py --run-id local
open reports/pytest.html
```

Jenkins parameters to tweak from the *Build with Parameters* page:

- `PYTEST_MARKERS` — default `not deferred`; set to `smoke` for fast checks
- `XDIST_WORKERS` — default `auto`; drop to `2` on a constrained agent
- `NOTIFICATION_EMAIL` — comma-separated failure recipients
