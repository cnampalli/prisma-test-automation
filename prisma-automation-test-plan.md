# Prisma Cloud Compute v34 — Test-Scenario Automation Plan

**Document version:** 1.1
**Date:** 2026-04-20
**Scope:** Map the 46 test scenarios from `Prisma-Test-Case-Scenarios.xlsx` to the Prisma Cloud Compute v34 REST API surface, identify gaps in the existing `twistlock-exemption` repo, and produce a prioritised implementation to-do list.

---

## 0. Errata / corrections superseding v1.0

The following clarifications from the product owner supersede any conflicting text below — the conflicting sections are being rewritten in place but this block is the authoritative change log:

- **API version is a variable.** In an airgap rollout the pinned API version may change between refreshes. All paths are parameterised as `/api/{api_version}/...` with the concrete value supplied by the `PRISMA_API_VERSION` environment variable (default `v34.03`). The `prisma_client` helper appends `api_version` to every request automatically; tests MUST NOT hard-code the string `v34.03`.
- **No dual-tool Anchore coverage in scope.** Anchore Enterprise is future work. Scenario **16** is deferred; it appears in the mapping below for completeness but is excluded from Phases 0–3 deliverables.
- **No SIEM / SOAR coverage in scope.** Splunk / Splunk SOAR / XSOAR integration testing is deferred. Scenarios **5**, **19**, **23** are deferred; their rows remain in the mapping for traceability only.
- **MFA scenario (46) is about VM access via CyberArk Privileged Session Manager (PSM), NOT Prisma GUI login.** Prisma Console authenticates via LDAP only. MFA applies when a human operator logs in to the RHEL 8 host(s) through CyberArk PSM to perform privileged operations. The test asserts that (a) direct SSH to privileged VMs is blocked, (b) PSM brokered sessions require MFA, (c) a session recording is produced, and (d) audit trails land where expected. The scenario does not call any Prisma endpoint; it is orchestrated with an Ansible playbook that attempts the forbidden direct path, then the PSM-brokered path, and verifies CyberArk audit records.
- **JIRA URLs and project keys are placeholders.** Fixtures will read `JIRA_URL`, `JIRA_PROJECT_KEY_SECURITY`, `JIRA_PROJECT_KEY_DEV` from environment / Vault and will fail fast when any are missing. No internal URLs are committed.
- **No CND reference.** Section 8's CND line is struck; it was speculative. Signature policies use Venafi-rooted public material only; no separate directory service.

## 1. Executive summary

The 46 test scenarios define the acceptance bar for a container-security capability built on **Prisma Cloud Compute Edition v34**, running in an **airgapped** environment with **LDAP authentication to the Prisma Console** and **CyberArk Privileged Session Manager (PSM) + MFA governing human access to Prisma host VMs**. Scenarios exercise five in-scope capability dimensions: (1) CI/CD pipeline scanning, (2) registry/repository scheduled scanning, (3) runtime security (behavioural, file, process), (4) vulnerability / compliance management and JIRA alerting, and (5) the scan-sign-release pipeline wiring Jenkins + cosign + Venafi CodeSign Protect. Anchore dual-tool assurance and Splunk/SOAR integration are out-of-scope for this delivery and are flagged as deferred throughout.

The existing `twistlock-exemption` repository is a narrowly-scoped GitOps tool for **CI vulnerability policy exemptions only** — the entire functional surface it touches is `POST /api/{api_version}/authenticate`, `GET/PUT /api/{api_version}/policies/vulnerability/ci/images`, and `GET /api/{api_version}/collections`. It is well-engineered (dataclasses, dry-run, Vault-backed auth, structured logging, unit tests, Jenkinsfile with safe read-modify-write), but **none of its unit tests exercise any of the 46 scenarios directly**. The 46 scenarios require a *separate, sibling* test-automation harness.

This plan recommends creating a new sibling project `twistlock-test-automation/` that reuses the exemption repo's Prisma HTTP/auth primitives (`HttpClient`, `PrismaAuthenticator`) and layers in a pytest + pytest-bdd scenario harness, Ansible playbooks for remote-host execution on AAP Execution Nodes, and a Jenkins declarative pipeline as the runner.

---

## 2. Environment baseline (assumed)

| Component | Product / Version | Notes |
| :-- | :-- | :-- |
| Container security — primary | Prisma Cloud Compute Edition v34 (airgapped) | Console on RHEL 8 VM; `/api/{api_version}/` base path; JWT 30-min TTL. `api_version` default `v34.03` but held as env var for airgap refresh cycles |
| Defenders — VM | RHEL 8 VMs with Prisma Defender agent | Runtime protection; podman-based where relevant |
| Defenders — Kubernetes | Tanzu Kubernetes Grid clusters | DaemonSet deployment |
| Image scanning nodes | Separate RHEL 8 VMs receiving scan delegation from the Console | |
| Sandbox analysis | Dedicated RHEL 8 VM | Behavioural malware analysis |
| CI/CD | CloudBees Jenkins | Prisma plugin + cosign CLI installed |
| Signing — keys | Venafi CodeSign Protect | Key custody / HSM-backed signing |
| Signing — client | cosign | Uses Venafi-backed keys; produces OCI signatures |
| Source control | GitLab (on-prem) | Webhook → Jenkins on merge |
| Automation | Red Hat Ansible Automation Platform; Execution Nodes on RHEL 8 with podman | |
| Ticketing | JIRA | Receives Prisma scan reports as attachments on dev stories. URL + project keys held as env vars / Vault — never committed |
| Auth — Prisma Console | LDAP only | No MFA at the Prisma API / GUI layer |
| Auth — privileged VM access | CyberArk Privileged Session Manager (PSM) + MFA | Gates all human SSH to Prisma host VMs; direct SSH prohibited |
| **Out of scope (deferred)** | Anchore Enterprise, Splunk, Splunk SOAR / XSOAR | Listed for awareness; no code paths in this delivery |

---

## 3. Authentication & transport pattern used by every test

All automated tests authenticate once per **xdist worker** and reuse a single JWT until it is within 5 minutes of the 30-minute TTL, at which point the worker-scoped fixture re-authenticates automatically. The pattern is already implemented in `scripts/prisma/auth.py` of the exemption repo and will be lifted into a shared `prisma_client` Python package for the test harness, with the hard-coded API version replaced by a configurable value.

| Step | Method | Endpoint | Notes |
| :-- | :-- | :-- | :-- |
| 1. Retrieve service-account credentials | — | Vault KV at `secret/prisma-cloud/test-automation-sa` | AppRole auth; credentials never written to disk |
| 2. Exchange for JWT | `POST` | `/api/{api_version}/authenticate` | Body: `{"username":"…","password":"…"}`; returns `{"token":"…"}` |
| 3. All subsequent calls | any | any `/api/{api_version}/*` | `Authorization: Bearer <jwt>` header |
| 4. Verify health before tests | `GET` | `/api/{api_version}/_ping` and `/api/{api_version}/settings/system/status` | Pre-flight assertion fixture |

**Versioning:** `api_version` is read once at harness start from `PRISMA_API_VERSION` (default `v34.03`) and injected into every request by the `prisma_client` helper. Tests MUST NOT hard-code `v34.03`. When an airgap refresh pins a new API version, rotating the env var rotates both this harness and the exemption tool.

**Parallel execution safety (applies to every scenario below):**

- Each pytest-xdist worker instantiates its own `HttpClient` / `PrismaAuthenticator` (session-scoped per worker via `worker_id`-keyed cache in `conftest.py`). This avoids JWT races under load.
- Read-only endpoints (`GET /scans`, `GET /registry`, `GET /audits/*`) are free to run in parallel.
- Policy-mutating endpoints (`PUT /policies/*`, `PUT /settings/*`, `PUT /trust/*`, `POST /collections`, `POST /alert-profiles`) are marked `@pytest.mark.xdist_group("prisma-mutate")` — xdist groups keep every test in that group on the same worker, which eliminates intra-test concurrency on the endpoint.
- A cross-process `filelock` on `$XDG_RUNTIME_DIR/prisma-policy.lock` wraps every GET→modify→PUT cycle. This is required because the production exemption tool's Jenkins job may run concurrently with the test harness on the same Prisma Console; without the file lock, the exemption tool's PUT could wipe rules the harness just added (the Prisma PUT is a full replacement).
- Test-created resources are UUID-suffixed (e.g. `test-collection-{run_id}-{worker_id}-{uuid4()}`) and their cleanup is idempotent so a crashed worker never leaves stale state that poisons a rerun.

---

## 4. Scenario → steps → API mapping

The 46 scenarios cluster naturally into nine capability groups. Each row below gives the verification steps (what the test does) and the concrete Prisma API endpoints it touches. Endpoints without an explicit HTTP verb are `GET`.

### 4.1 CI/CD vulnerability & compliance scanning (scenarios 1, 3, 4, 17, 21, 24, 29, 34, 35, 41, 42)

| Test ID | Verification steps | Prisma API endpoints |
| :-- | :-- | :-- |
| 1 | Trigger Jenkins job that builds a known-vulnerable image → invoke Prisma Jenkins plugin → assert scan ran (non-zero CVE count returned) → assert Defender was consulted (runtime protection active in Console) | `GET /api/{api_version}/scans` (CI scan results) · `GET /api/{api_version}/defenders` · `GET /api/{api_version}/settings/system/status` |
| 3 | Push CVE-laden image through the build pipeline → confirm both vulnerability and compliance results are returned by the same scan invocation | `GET /api/{api_version}/scans` · `GET /api/{api_version}/policies/vulnerability/ci/images` · `GET /api/{api_version}/policies/compliance/ci/images` |
| 4 | Build an image that violates a CIS Docker benchmark check → assert compliance finding in CI scan payload and the corresponding `checkID` appears | `GET /api/{api_version}/scans?complianceID=<id>` · `GET /api/{api_version}/policies/compliance/ci/images` · `GET /api/{api_version}/custom-compliance` |
| 17 | For each severity band (critical/high/medium/low), PUT a CI policy rule with different action (`block`/`alert`/`ignore`) then run a build that breaches the band → assert Jenkins exit code matches expected outcome | `PUT /api/{api_version}/policies/vulnerability/ci/images` · `GET /api/{api_version}/scans` (to read pass/fail) |
| 21 | Run scan during build (CI) AND verify the same image (once deployed) is rescanned at runtime → results for both contexts queryable via API | `GET /api/{api_version}/scans` (CI) · `GET /api/{api_version}/images` (deployed) · `GET /api/{api_version}/stats/vulnerabilities` |
| 24 | Confirm twistcli / Prisma Jenkins plugin is callable from the pre-prod Jenkins master (reachability + auth) | `POST /api/{api_version}/authenticate` · `GET /api/{api_version}/scans` · twistcli `images scan --address <console>` |
| 29 | On every Jenkins build, the plugin emits a scan request and the Console records it → record count increases per build | `GET /api/{api_version}/scans` (before/after delta) |
| 34 | Ansible-AAP-triggered Jenkins job reaches the "pipeline platform" (Prisma Console for CI scans) and succeeds | `POST /api/{api_version}/authenticate` (from Jenkins agent) · `GET /api/{api_version}/scans` |
| 35 | Ansible-AAP-triggered Jenkins job reaches the "runtime platform" (Defenders list / runtime audits) | `GET /api/{api_version}/defenders` · `GET /api/{api_version}/audits/runtime/container` |
| 41 | Confirm both build and "secure" (post-build rescan) phases invoke image scanning | `GET /api/{api_version}/scans` (CI) · `GET /api/{api_version}/registry` (registry rescan) |
| 42 | Same as 41 but specifically asserts the runtime platform piece — image scanned again after it reaches a Defender-protected host | `GET /api/{api_version}/images` · `GET /api/{api_version}/audits/runtime/container` |

### 4.2 Registry / scheduled repository scanning (scenarios 2, 20, 26, 28, 32, 39, 40)

| Test ID | Verification steps | Prisma API endpoints |
| :-- | :-- | :-- |
| 2 | Configure a trusted registry via API; set schedule; wait for cron tick; assert scan ran and results are present | `PUT /api/{api_version}/settings/registry` · `POST /api/{api_version}/registry/scan` · `GET /api/{api_version}/settings/scan` · `GET /api/{api_version}/registry?name=<registry>` |
| 20 | After scheduled scan completes, confirm per-image vuln records exist and `scanTime` is recent | `GET /api/{api_version}/registry` · `GET /api/{api_version}/stats/vulnerabilities` |
| 26 | Ansible playbook triggers Jenkins → Jenkins invokes `twistcli images scan` → scan report lands in Console | `POST /api/{api_version}/authenticate` · `GET /api/{api_version}/scans` |
| 28 | Same as 26 — assertion on registry scan data specifically | `GET /api/{api_version}/registry` |
| 32 | Ansible-orchestrated Jenkins build invokes CI scan AND verifies the deployed image's vuln list via Console | `GET /api/{api_version}/scans` (CI) · `GET /api/{api_version}/images` (deployed) |
| 39 | AAP integrates with *both* image-scan (registry/CI) services AND runtime-scan services | `GET /api/{api_version}/registry` · `GET /api/{api_version}/scans` · `GET /api/{api_version}/images` · `GET /api/{api_version}/audits/runtime/container` |
| 40 | AAP → Jenkins → scan + sign + release, and separately AAP invokes runtime checks | `GET /api/{api_version}/scans` · cosign verify · `GET /api/{api_version}/audits/runtime/container` |

### 4.3 Runtime security — behavioural, file, process (scenarios 7, 8, 9, 10)

Prisma builds a per-image behavioural model during a one-hour learning window followed by a 24-hour dry-run, then enforces the model at runtime. Custom runtime rules augment the model.

| Test ID | Verification steps | Prisma API endpoints |
| :-- | :-- | :-- |
| 7 | PUT a custom runtime rule that alerts on a specific process → exec that process in a container on a Defender-protected host → assert audit event is emitted | `PUT /api/{api_version}/policies/runtime/container` · `GET /api/{api_version}/audits/runtime/container` |
| 8 | Same as 7 but specifically for a behavioural rule (file-read pattern, network egress); validate with a controlled trigger | `PUT /api/{api_version}/policies/runtime/container` (type `behavioralAnomalies`) · `GET /api/{api_version}/audits/runtime/container` |
| 9 | File-system rule: `touch /etc/shadow_tripwire` in a container → audit record appears | `PUT /api/{api_version}/policies/runtime/container` (type `filesystem`) · `GET /api/{api_version}/audits/runtime/container?type=filesystem` |
| 10 | Process rule: run a blocklisted binary (e.g. `nmap`) → audit record appears; no impact on other containers | `PUT /api/{api_version}/policies/runtime/container` (type `processes`) · `GET /api/{api_version}/audits/runtime/container?type=process` |

### 4.4 Policy enforcement & rule sets (scenario 11)

| Test ID | Verification steps | Prisma API endpoints |
| :-- | :-- | :-- |
| 11 | Create two collections (Prod, Dev); PUT different runtime rule sets scoped to each via `collections[].name` field; verify enforcement differs per collection | `POST /api/{api_version}/collections` · `PUT /api/{api_version}/policies/runtime/container` · `PUT /api/{api_version}/policies/vulnerability/ci/images` · `GET /api/{api_version}/audits/runtime/container?collections=<name>` |

### 4.5 Preventative / detective + JIRA automation (scenarios 12, 13, 14, 15, 18)

| Test ID | Verification steps | Prisma API endpoints |
| :-- | :-- | :-- |
| 12 | Push a critical-CVE image → CI pipeline blocks (policy action `block`) → an Ansible playbook invoked from AAP remediates via rebuild | `GET /api/{api_version}/scans` · `PUT /api/{api_version}/policies/vulnerability/ci/images` · AAP job template (out-of-band) |
| 13 | Plant an EICAR / known-malware binary in an image layer → CI scan fails → Prisma JIRA alert profile auto-creates a story | `GET /api/{api_version}/scans` · `POST /api/{api_version}/alert-profiles` (JIRA profile) · `POST /api/{api_version}/alert-profiles/<id>/test` · JIRA REST `POST /rest/api/2/issue` (evidence) |
| 14 | Runtime agent detects a CVE on a deployed image; the audit event is fetched and fed to AAP for remediation | `GET /api/{api_version}/audits/runtime/container` · `GET /api/{api_version}/images/download` (CSV evidence) |
| 15 | EICAR-style binary runs in a live container → runtime malware detection fires → alert lands in JIRA via alert profile | `PUT /api/{api_version}/policies/runtime/container` (malware rule) · `GET /api/{api_version}/audits/runtime/container?type=malware` · `POST /api/{api_version}/alert-profiles` (JIRA) |
| 18 | Confirm the Prisma-to-JIRA alert profile payload includes: image name, CVE list, severity, remediation hint, scan-report attachment URL | `GET /api/{api_version}/alert-profiles` · `POST /api/{api_version}/alert-profiles/<id>/test` · JIRA issue inspected |

### 4.6 Element-manager API coverage (scenario 22)  ·  Deferred: 5, 16, 19, 23

| Test ID | Verification steps | Prisma API endpoints / other | Status |
| :-- | :-- | :-- | :-- |
| 22 | All Prisma elements (Console, Defenders, scanners) are manageable through the REST API — pull config, health, versions via API only | `GET /api/{api_version}/defenders` · `GET /api/{api_version}/settings/system/status` · `GET /api/{api_version}/settings/logging` · `GET /api/{api_version}/users` | **Active** |
| 5 | Configure syslog forwarder in Prisma → tail Splunk index and confirm audit + runtime events arrive within SLA | `PUT /api/{api_version}/settings/logging` · `GET /api/{api_version}/audits/mgmt` · Splunk REST `/services/search/jobs` | **Deferred** — no Splunk coverage in this delivery |
| 16 | Scan the same image with Prisma AND Anchore; reconcile findings on CVE-ID | `GET /api/{api_version}/scans` · Anchore Enterprise `GET /v2/images/<digest>/vulnerabilities` | **Deferred** — Anchore is future work |
| 19 | Configure Cortex/XSOAR alert profile; fire an audit event; confirm playbook ingests via fetch-incidents | `POST /api/{api_version}/alert-profiles` (provider `cortex`) · Splunk SOAR REST `POST /rest/container` | **Deferred** — no SOAR coverage in this delivery |
| 23 | SOAR pauses a runtime rule or isolates a host via element-manager plane | `PUT /api/{api_version}/policies/runtime/container` (from SOAR) · `POST /api/{api_version}/defenders/<id>/restart` · `GET /api/{api_version}/audits/mgmt` | **Deferred** — no SOAR coverage in this delivery |

### 4.7 Scan-sign-release pipeline (Venafi CodeSign Protect + cosign) (scenarios 25, 27, 30, 31, 33, 36, 37, 38, 43, 44)

Signing flow under test: a Jenkins build produces an OCI image → cosign signs the image using a key custodied in Venafi CodeSign Protect → cosign publishes the signature to the OCI registry → Podman on the AAP Execution Node verifies the signature against the Venafi public-key material before running the container. Prisma's role here is to block unsigned or badly-signed images at admission and at CI using `trust` settings.

| Test ID | Verification steps | Prisma API endpoints / other |
| :-- | :-- | :-- |
| 25 | End-to-end: AAP → Jenkins → scan (Prisma) → sign (cosign + Venafi) → release to registry; assert each stage's log record | `GET /api/{api_version}/scans` · cosign `sign` · registry push · `GET /api/{api_version}/audits/mgmt` |
| 27 | Same as 25; extra assertion that signing certificate came from Venafi (not a local keypair) | cosign verify `--key venafi://...` · Venafi CodeSign Protect log |
| 30 | On an AAP Execution Node, `podman pull` then `cosign verify` — pass when signed, fail when tampered | cosign `verify` (client-side); no Prisma call |
| 31 | Jenkins stage invokes Venafi-backed cosign; assert a cosign signature blob is present for the produced image | cosign `sign --key vaas://...` · registry `HEAD /v2/<image>/manifests/sha256:<sig>` |
| 33 | Full AAP orchestration: Prisma scan + Venafi sign + runtime protection all present in one pipeline execution | `GET /api/{api_version}/scans` · Venafi API · `GET /api/{api_version}/defenders` |
| 36 | Jenkins can retrieve a Venafi code-signing cert through the Venafi CodeSign Protect API | Venafi CodeSign Protect REST (`/vedsdk/` endpoints); no Prisma call |
| 37 | AAP → Jenkins scan-sign-release end-to-end with Prisma trust enforcement — unsigned images are admission-denied | `GET /api/{api_version}/trust/data` · `PUT /api/{api_version}/trust/data` · `POST /api/{api_version}/signatures` · `GET /api/{api_version}/audits/admission` |
| 38 | Podman on the AAP Execution Node validates signatures against Venafi-rooted public key material distributed to the node | podman `--signature-policy` · cosign public-key fetched from internal Nexus / configured sig-policy path |
| 43 | Same as 37 but test explicitly targets build and "secure" phase (post-build rescan) | `GET /api/{api_version}/scans` · `GET /api/{api_version}/trust/data` |
| 44 | Same as 38 — redundant scenario text, asserts podman runtime signature validation | podman `--signature-policy` (no Prisma API) |

### 4.8 Authentication — Prisma Console LDAP (45) + privileged-VM CyberArk PSM+MFA (46)

| Test ID | Verification steps | API endpoints / systems |
| :-- | :-- | :-- |
| 45 | Configure LDAP against a test AD bind via the Prisma API; authenticate a user that exists in AD; authenticate a user that does not; assert success/failure; confirm auth events are recorded | `PUT /api/{api_version}/settings/ldap` · `POST /api/{api_version}/authenticate` · `GET /api/{api_version}/audits/mgmt` |
| 46 | CyberArk Privileged Session Manager (PSM) governs human access to Prisma host VMs (Console + Defender hosts). Test: (a) direct SSH from a non-PSM origin to a privileged VM is refused, (b) SSH brokered through PSM prompts for MFA (RSA SecurID / Duo / Azure MFA — whichever the enterprise IdP is configured with), (c) after successful MFA the session is recorded in PSM, (d) a matching session record appears in the CyberArk audit trail. **No Prisma endpoint is invoked.** Test is an Ansible playbook: (1) tries direct SSH and asserts failure, (2) uses the PSM connector to start a session and asserts MFA is prompted, (3) queries CyberArk Vault's session-recordings API for a record with the session GUID. | PSM connector · CyberArk Vault REST (`/PasswordVault/api/Recordings`) · Ansible `ansible.posix.ssh` (controlled to prove direct-path denial) |

### 4.9 Reporting / export format compliance (scenario 6)

| Test ID | Verification steps | Prisma API endpoints |
| :-- | :-- | :-- |
| 6 | Export vulnerability report as CSV, JSON, and (if supported) XML; assert each format parses and contains the same CVE set | `GET /api/{api_version}/stats/vulnerabilities/download` (CSV) · `GET /api/{api_version}/stats/vulnerabilities` (JSON native) · `GET /api/{api_version}/scans/download` (CI CSV) · `GET /api/{api_version}/images/download` (deployed CSV) |

**Note:** Prisma Compute natively exports JSON and CSV. XML is not a first-class output — scenario 6 likely accepts CSV+JSON; if XML is mandated, a thin Python transformer (`dicttoxml`) in the test harness closes the gap.

---

## 5. Gap analysis — `twistlock-exemption` repo vs. 46 scenarios

### 5.1 What the repo covers today

| Area | Status |
| :-- | :-- |
| Prisma API auth (LDAP + Vault + JWT refresh) | **Implemented** — reusable `scripts/prisma/auth.py` |
| Prisma HTTP client with retries + error mapping | **Implemented** — `scripts/http.py` |
| CI vulnerability policy GET/PUT with read-modify-write safety | **Implemented** — `scripts/prisma/policies.py` |
| Collections read | **Implemented** — `scripts/prisma/collections.py` |
| Policy snapshot dataclass + round-trip | **Implemented** — `scripts/models.py` |
| Structured logging + audit events | **Implemented** — `scripts/logging_config.py`, `scripts/audit.py` |
| Dry-run mode | **Implemented** — CLI flag, honoured by `PolicyClient` |
| Jenkinsfile (webhook apply + daily expiry cron) | **Implemented** |
| Unit tests for exemption-automation internals | **Implemented** — `tests/test_*.py` (models, validation, diff, merger, backup, config) |

### 5.2 What the repo does **not** cover (the gap)

| Scenario cluster | Covered today? | Gap |
| :-- | :-- | :-- |
| 4.1 — CI scanning (scenarios 1, 3, 4, 17, 21, 24, 29, 34, 35, 41, 42) | **No** | No test that *drives* a Jenkins build and asserts Prisma scan outcomes. Unit tests validate the exemption tool's internal merge logic, not end-to-end CI behaviour. |
| 4.2 — Registry / scheduled scans (2, 20, 26, 28, 32, 39, 40) | **No** | No scanner configuration, no registry scan trigger, no scan-result assertion. |
| 4.3 — Runtime behavioural/file/process (7, 8, 9, 10) | **No** | No Ansible playbook to plant a trigger on a Defender-protected RHEL 8 VM and poll `/audits/runtime/container`. |
| 4.4 — Policy enforcement (11) | **Partial** | Repo can GET/PUT *CI-vuln* policies; no test for *runtime* policy rule sets or *collection-scoped* enforcement. |
| 4.5 — Preventative/detective + JIRA (12, 13, 14, 15, 18) | **No** | Exemption repo emits JIRA tickets only on expiry (scenario-adjacent but not a coverage test). No EICAR-style malware test; no alert-profile assertion. |
| 4.6 — Dual-tool / SIEM / SOAR (5, 16, 19, 22, 23) | **No** | No Anchore client, no Splunk search integration, no XSOAR round-trip. |
| 4.7 — Scan-sign-release (25, 27, 30, 31, 33, 36, 37, 38, 43, 44) | **No** | No cosign invocation, no Venafi-CodeSign-Protect client, no trust/signatures-policy assertion, no podman verify step. |
| 4.8 — LDAP + MFA (45, 46) | **Partial** | Auth *uses* LDAP but no test *asserts* its configuration or MFA enforcement. |
| 4.9 — Export formats (6) | **No** | No `/stats/download` exercise and no JSON/CSV/XML parity test. |

### 5.3 Cross-cutting concerns missing from both the repo and the scenarios

These are process/infra gaps surfaced by the scenarios but not owned by any one test:

1. **Hard-coded API version in the exemption tool** — `scripts/prisma/policies.py` and `scripts/prisma/auth.py` pin `v34.03`. Phase 0.2 extracts these into `prisma_client` with the version read from `PRISMA_API_VERSION`.
2. **No Venafi CodeSign Protect client** — scenarios 30, 31, 36, 37, 43 depend on it; cosign alone is insufficient.
3. **No CyberArk client for scenario 46** — needs a thin wrapper around `/PasswordVault/api/Recordings` plus an Ansible role that exercises the PSM connector.
4. **No admission-control coverage** — `/audits/admission` is never queried; unsigned-image block (scenario 37) cannot be proved without it.
5. **No test data fixtures** — there is no curated set of known-vulnerable images, EICAR-laden images, or CIS-failing images in an internal registry for repeatable runs.
6. **No airgap mirror plan for pytest / Ansible collections** — the scenarios must run on a network-isolated Jenkins agent.
7. **No evidence-bundle generator** — each scenario must produce a JUnit record + HTML report + JSON evidence artefact for compliance reviewers.
8. **No RBAC coverage** — scenario 22 implicitly requires a test that enumerates `/users`, `/groups`, `/roles` and proves least-privilege.
9. **No cross-tool concurrency story** — the exemption tool and the test harness both issue `PUT /policies/vulnerability/ci/images`. Without a shared lock they can clobber each other during nightly runs. Addressed with a `filelock` on `$XDG_RUNTIME_DIR/prisma-policy.lock` used by both projects via `prisma_client`.

**Out of scope in 5.3 (deferred):** Anchore Enterprise client, SIEM/SOAR assertion layer.

---

## 6. Implementation to-do list (prioritised)

Ordering is dependency-driven: scaffolding first, then foundational helpers, then scenario families that share helpers, then the integration-heavy clusters.

### Phase 0 — Scaffolding (week 1)

| # | Task | Owner cue | Deliverable |
| :-: | :-- | :-- | :-- |
| 0.1 | Create sibling project `projects/twistlock-test-automation/` in `vachan-homelab` | New PR | Directory + initial README + pyproject.toml |
| 0.2 | Extract `HttpClient`, `PrismaAuthenticator`, `PolicySnapshot` from `twistlock-exemption/scripts/` into a shared `prisma_client` package installable from internal PyPI | Refactor MR across both projects | `prisma_client` wheel on internal PyPI; both projects depend on it |
| 0.3 | Bootstrap pytest with `pytest-bdd`, `pytest-html`, `pytest-xdist`, `allure-pytest`, `pytest-ansible` | — | `pyproject.toml` + `pytest.ini` |
| 0.4 | Mirror all Python + Ansible dependencies to internal PyPI + Automation Hub for airgap | — | Offline install bundle + verification script |
| 0.5 | Create `Jenkinsfile.tests` declarative pipeline: checkout → pre-flight (`/settings/system/status`) → pytest stages (one per scenario cluster) → publish JUnit + HTML + Allure → JIRA on failure | — | Jenkinsfile committed |
| 0.6 | Create `ansible/` directory with an inventory, one role per Defender-protected target group (VM, TKG), and `requirements.yml` | — | Minimal playbook that `ping`s each target |

### Phase 1 — Foundational test helpers (week 1–2)

| # | Task | Covers scenarios |
| :-: | :-- | :-- |
| 1.1 | `conftest.py` fixtures: `prisma_client` (authenticated, worker-scoped), `jenkins_client`, `jira_client` (placeholder-driven), `vault_client`, `venafi_client`, `cyberark_client`, `test_run_id`, `evidence_capture`, `policy_lock` (filelock). Deferred: `splunk_client`, `soar_client`, `anchore_client`. | all |
| 1.2 | Evidence fixture: auto-attaches JSON response bodies, HAR, and Prisma audit rows to the pytest report for every assertion failure | all |
| 1.3 | Scenario ID marker: `@pytest.mark.scenario("T-01")` plumbed to Allure + JUnit so the spreadsheet ID appears in every test name | all |
| 1.4 | Curated test-image fixtures: `known-vuln-high:1.0`, `eicar-laden:1.0`, `cis-failing:1.0`, `golden-clean:1.0`, all built from Dockerfiles in `fixtures/images/` and mirrored to internal Nexus | 1, 3, 4, 13, 15, 17 |
| 1.5 | CI scan helper `trigger_jenkins_job(name, params)` + `wait_for_scan_record(image, timeout)` | 1, 3, 4, 17, 24, 29, 34 |
| 1.6 | Runtime-trigger Ansible role: `roles/runtime_trigger/` with tasks to plant process/file/network triggers on a Defender-protected host | 7, 8, 9, 10, 15 |

### Phase 2 — Scenario coverage (weeks 2–4)

| # | Task | Scenarios | Primary endpoints |
| :-: | :-- | :-- | :-- |
| 2.1 | CI-scanning scenarios — pytest-bdd feature file + step defs | 1, 3, 4, 17, 21, 24, 29, 34, 35, 41, 42 | `/scans`, `/policies/vulnerability/ci/images`, `/policies/compliance/ci/images`, `/custom-compliance` |
| 2.2 | Registry/scheduled-scan scenarios | 2, 20, 26, 28, 32, 39, 40 | `/settings/registry`, `/registry`, `/registry/scan`, `/settings/scan` |
| 2.3 | Runtime behavioural/file/process | 7, 8, 9, 10 | `/policies/runtime/container`, `/audits/runtime/container` |
| 2.4 | Policy enforcement via collections | 11 | `/collections`, `/policies/runtime/container`, `/policies/vulnerability/ci/images` |
| 2.5 | Preventative/detective + JIRA | 12, 13, 14, 15, 18 | `/alert-profiles`, `/scans`, `/audits/runtime/container`, JIRA `/rest/api/2/issue` |
| 2.6 | Dual-tool assurance (Anchore parity) | 16 | **Deferred** — future work |
| 2.7 | SIEM forwarding assertion | 5 | **Deferred** — future work |
| 2.8 | SOAR round-trip | 19, 23 | **Deferred** — future work |
| 2.9 | Element-manager API coverage | 22 | `/defenders`, `/settings/system/status`, `/users`, `/groups`, `/roles` |
| 2.10 | Scan-sign-release end-to-end (cosign + Venafi) | 25, 27, 31, 33, 37, 43 | `/scans`, `/trust/data`, `/signatures`, `/audits/admission`; Venafi CodeSign Protect REST; cosign CLI |
| 2.11 | Podman signature verification on AAP nodes | 30, 38, 44 | Ansible role with `cosign verify` + podman `--signature-policy` |
| 2.12 | Jenkins → Venafi cert retrieval | 36 | Venafi CodeSign Protect REST `/vedsdk/Certificates` |
| 2.13 | Export format parity | 6 | `/stats/vulnerabilities`, `/stats/vulnerabilities/download`, `/scans/download`, `/images/download` |
| 2.14 | Prisma LDAP auth | 45 | `/settings/ldap`, `/authenticate`, `/audits/mgmt` |
| 2.15 | CyberArk PSM + MFA for privileged VM access | 46 | Ansible playbook + CyberArk Vault `/PasswordVault/api/Recordings` |

### Phase 3 — Process & compliance deliverables (week 4)

| # | Task | Rationale |
| :-: | :-- | :-- |
| 3.1 | Compliance evidence bundle generator: produces a ZIP with JUnit XML, Allure HTML, Prisma audit JSON, and per-scenario `result.md` for auditor consumption | Most scenarios are "Demonstration" verifiable; auditors will want replayable evidence |
| 3.2 | Runbook: how to rotate service-account credentials, refresh the mirrored PyPI cache, and extend the harness for a new scenario | Ops handover |
| 3.3 | GitLab MR template: requires linkage to scenario ID(s) being exercised | Prevents drift between spreadsheet and code |
| 3.4 | Coverage dashboard (simple static HTML from JUnit) showing scenario-ID → pass/fail over time | Continuous visibility |
| 3.5 | JIRA automation: on test failure, auto-open a JIRA ticket with the scenario ID, failing assertion, and attached evidence (uses the existing Jenkins JIRA plugin pattern from `Jenkinsfile.expiry`) | Closes the loop on scenario 18 style workflow |

### Phase 4 — Quality gates & stretch (post-GA)

| # | Task |
| :-: | :-- |
| 4.1 | Anchore-parity assertion: flag divergence between Prisma CVE set and Anchore CVE set per image beyond an agreed tolerance |
| 4.2 | Chaos tests: restart a Defender mid-test; assert retry behaviour |
| 4.3 | Scale tests: 100 concurrent CI scans — verify Prisma rate limits are respected by the harness (`/registry` is 30 req/30 s; other endpoints vary) |
| 4.4 | Compliance drift detector: daily job that diffs current policies against a known-good snapshot in GitLab and raises on drift |

---

## 7. Recommended repo layout (sibling to `twistlock-exemption`)

```
projects/
├── twistlock-exemption/          (existing — unchanged)
└── twistlock-test-automation/    (new)
    ├── README.md
    ├── pyproject.toml            # depends on shared prisma_client wheel
    ├── pytest.ini
    ├── conftest.py
    ├── Jenkinsfile.tests
    ├── ansible/
    │   ├── ansible.cfg
    │   ├── inventory/
    │   ├── requirements.yml
    │   └── roles/
    │       ├── runtime_trigger/
    │       ├── podman_verify/
    │       └── defender_health/
    ├── features/                 # pytest-bdd .feature files, 1 per cluster
    │   ├── ci_scanning.feature
    │   ├── registry_scanning.feature
    │   ├── runtime_defense.feature
    │   ├── alerting_jira.feature
    │   ├── siem_soar.feature
    │   ├── scan_sign_release.feature
    │   └── auth_mfa.feature
    ├── tests/
    │   ├── step_defs/            # pytest-bdd step definitions
    │   ├── fixtures/
    │   │   ├── images/           # Dockerfiles for test images
    │   │   └── payloads/         # Reference JSON for policy PUTs
    │   └── helpers/              # client wrappers (splunk, jira, anchore, venafi)
    └── evidence/                 # (gitignored) generated per run
```

Shared `prisma_client` package (Phase 0.2) lives either as a sibling project or as a top-level package under `core/` alongside the `pdm-interrogator` skill.

---

## 8. Open items that still need confirmation

A few pieces were not pinned down in the kickoff; flagging here so the plan can be refined:

- **PRISMA_API_VERSION rotation drill:** need agreement on a change-management runbook step for rotating the env var after an airgap refresh, plus a smoke test that runs before full-suite execution.
- **CyberArk PSM endpoint + auth method for the test harness** (scenario 46): Vault path for the PSM admin API creds; expected PSM `application_id` / `safe` names for the assertion query against the Recordings API.
- **MFA factor for CyberArk PSM** — Duo / RSA SecurID / Azure MFA / PingID. Needed only to tune expected prompts; all test assertions are on the audit trail, not the factor itself.
- **JIRA project keys** for (a) Security team expiry notifications and (b) dev-team vulnerability tickets — passed via `JIRA_PROJECT_KEY_SECURITY` and `JIRA_PROJECT_KEY_DEV` env vars; real values are never committed. Until supplied, scenarios 13 / 15 / 18 run with a dry-run flag that asserts the payload structure only.
- **Venafi CodeSign Protect API base URL + AppRole** for the Venafi client fixture (scenarios 27, 31, 33, 36).
- **Known-vulnerable image source:** whether the internal Nexus already hosts a curated set, or whether Phase 1 needs to build and publish them from `fixtures/images/`.
- **Deferred scope confirmation:** scenarios 5, 16, 19, 23 are excluded from delivery. Confirm they are tracked as separate stories so coverage is not silently dropped.

---

## 9. References (official sources, credibility-verified)

All links below were confirmed during plan authoring; paths marked *(blocked)* could not be fetched directly but are documented via Palo Alto's official documentation index and search snippets.

| Topic | URL |
| :-- | :-- |
| Prisma Cloud Compute Edition v34 API landing page | https://docs.prismacloud.io/en/compute-edition/34/admin-guide/api/api |
| Prisma Cloud Compute API developer portal | https://pan.dev/compute/api/ |
| Stable endpoints list | https://pan.dev/compute/api/stable-endpoints/ |
| CI image vuln policy — PUT | https://pan.dev/prisma-cloud/api/cwpp/ (search: "Update CI Image Vulnerability Policy") |
| Runtime container policy — PUT | https://pan.dev/prisma-cloud/api/cwpp/post-policies-runtime-container/ |
| Registry scanning | https://docs.paloaltonetworks.com/prisma/prisma-cloud/prisma-cloud-admin-compute/vulnerability_management/registry_scanning |
| twistcli scan images | https://docs.paloaltonetworks.com/prisma/prisma-cloud/prisma-cloud-admin-compute/tools/twistcli_scan_images |
| Syslog / SIEM integration | https://docs.prismacloud.io/en/compute-edition/33/admin-guide/audit/logging |
| Splunk integration | https://docs.paloaltonetworks.com/prisma/prisma-cloud/prisma-cloud-admin-compute/alerts/splunk |
| JIRA alerts | https://docs.prismacloud.io/en/compute-edition/31/admin-guide/alerts/jira |
| Webhook alerts | https://docs.paloaltonetworks.com/prisma/prisma-cloud/prisma-cloud-admin-compute/alerts/webhook |
| XSOAR / Cortex integration | https://xsoar.pan.dev/docs/reference/integrations/palo-alto-networks-prisma-cloud-compute |
| Trusted images | https://docs.prismacloud.io/en/classic/compute-admin-guide/compliance/trusted-images |
| SAML settings | https://pan.dev/compute/api/post-settings-saml/ |
| Collections | https://pan.dev/compute/api/collections/ |
| Custom compliance checks | https://pan.dev/compute/api/custom-compliance/ |
| CIS benchmarks | https://docs.paloaltonetworks.com/prisma/prisma-cloud/prisma-cloud-admin-compute/compliance/cis_benchmarks |
| Vulnerability stats download (CSV) | https://pan.dev/prisma-cloud/api/cwpp/get-stats-vulnerabilities-download/ |
| CI scans download (CSV) | https://pan.dev/prisma-cloud/api/cwpp/get-scans-download/ |
| Malware runtime incidents | https://docs.paloaltonetworks.com/prisma/prisma-cloud/prisma-cloud-admin-compute/runtime_defense/incident_types/malware |
| Trusted images list (XSOAR remote script) | https://xsoar.pan.dev/docs/reference/scripts/prisma-cloud-remote-trusted-images-list-update |

---

**End of plan.**
