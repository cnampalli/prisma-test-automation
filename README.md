# twistlock-test-automation

Sibling project of `twistlock-exemption`. Implements the acceptance-test harness
for the 46 Prisma Cloud Compute v34 test scenarios defined in
`Prisma-Test-Case-Scenarios.xlsx`.

## Design

- **Framework:** pytest + pytest-bdd + pytest-xdist (parallel by default)
- **Shared client:** `prisma_client/` wraps authenticated HTTP access. Uses the
  exemption repo's proven auth pattern with API version parameterised via the
  `PRISMA_API_VERSION` env var (default `v34.03`). Once the shared library is
  extracted to an internal PyPI wheel, this local copy will be deleted and the
  exemption repo will depend on the same wheel.
- **Orchestration:** Ansible roles under `ansible/` execute remote triggers on
  Defender-protected RHEL 8 targets (runtime process / file / behavioural
  stimuli; CyberArk PSM assertions for scenario 46).
- **Runner:** `Jenkinsfile.tests` declarative pipeline, one stage per scenario
  cluster. Results published as JUnit + HTML + Allure.

## Parallel execution contract

Every worker starts its own authenticator (session-scoped, `worker_id`-keyed).
Tests that mutate shared Prisma state carry the marker
`@pytest.mark.xdist_group("prisma-mutate")` so xdist pins them to a single
worker. A `filelock` on `$XDG_RUNTIME_DIR/prisma-policy.lock` additionally
protects the read-modify-write cycle from concurrency with the exemption tool
running on the same Prisma Console.

## Directory layout

```
twistlock-test-automation/
├── prisma_client/          Shared Prisma HTTP/auth/models (extracted copy)
├── tests/                  Python step defs + unit tests
├── features/               pytest-bdd feature files, one per scenario cluster
├── fixtures/               Docker build contexts, reference payloads
├── ansible/                Playbooks, inventory, roles
├── conftest.py             Fixtures with race-condition safeguards
├── pyproject.toml
├── pytest.ini
├── Jenkinsfile.tests
└── .gitignore
```

## Configuration (env vars, read at startup)

| Var | Purpose | Default |
| :-- | :-- | :-- |
| `PRISMA_URL` | Prisma Console base URL | (required) |
| `PRISMA_API_VERSION` | API path segment (`v34.03`, `v34.04`, …) | `v34.03` |
| `VAULT_URL` / `VAULT_ROLE_ID` / `VAULT_SECRET_ID` | Vault AppRole auth | (required) |
| `VAULT_SECRET_PATH` | Test-automation service-account creds | `secret/prisma-cloud/test-automation-sa` |
| `JENKINS_URL` / `JENKINS_USER` / `JENKINS_TOKEN` | Jenkins API | (required) |
| `JIRA_URL` / `JIRA_USER` / `JIRA_TOKEN` | JIRA API (placeholders until provided) | (optional — fixtures fall back to dry-run) |
| `JIRA_PROJECT_KEY_SECURITY` / `JIRA_PROJECT_KEY_DEV` | Target project keys | (optional — see above) |
| `VENAFI_URL` / `VENAFI_APPROLE_ID` / `VENAFI_APPROLE_SECRET` | Venafi CodeSign Protect | (required for sign-release scenarios) |
| `CYBERARK_URL` / `CYBERARK_APP_ID` | CyberArk PSM Recordings API | (required for scenario 46) |
| `TEST_RUN_ID` | Unique ID threaded into every test-created resource | auto-generated UUID |

## Deferred scenarios

The harness does **not** cover scenarios 5 (Splunk), 16 (Anchore), 19 / 23
(SOAR). These are tracked as future work and should be added as separate
stories.
