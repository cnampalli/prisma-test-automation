# Security Policy

## Credential Management

### Service Accounts

| Credential | Storage | Jenkins Credential ID | Rotation Interval |
|------------|---------|----------------------|-------------------|
| Prisma Cloud SA | Vault AppRole | `vault-role-id`, `vault-secret-id` | 90 days |
| Jenkins API token | Jenkins credential store | `jenkins-user`, `jenkins-token` | 90 days |
| JIRA API token | Jenkins credential store | `jira-user`, `jira-token` | 90 days |
| Venafi AppRole | Vault AppRole | `venafi-approle-id`, `venafi-approle-secret` | 90 days |
| CyberArk App ID | Jenkins credential store | `cyberark-app-id` | As per CyberArk policy |

### Vault AppRole Scope

The test automation service account uses a Vault AppRole with:
- **Secret path:** `secret/prisma-cloud/test-automation-sa`
- **Capabilities:** `read` only on the secret path
- **Token TTL:** 30 minutes (Prisma JWT), refreshed proactively at 25 minutes

### Direct Credentials (Dev Only)

`PRISMA_USERNAME` / `PRISMA_PASSWORD` env vars bypass Vault for local development.
**Never use direct credentials in CI/CD or shared environments.**

## Build Log Sanitization

- Service account usernames are masked in log output (`auth.py` logs only first 3 characters)
- Auth response bodies are redacted in error messages
- Ansible tasks that handle auth headers use `no_log: true`
- Jenkins `credentials()` bindings mask values in console output
- Evidence JSON files are scrubbed for JWT tokens, passwords, and Bearer headers before writing to disk

## Evidence Retention & Deletion

- Jenkins retains the last 15 build artifacts (`artifactNumToKeepStr: '15'`)
- Evidence JSON files are written to `evidence/{TEST_RUN_ID}/` and archived by Jenkins
- Evidence files are scrubbed of credential patterns before serialization
- JIRA issue descriptions created by the on-failure hook are also scrubbed
- **Manual cleanup:** Delete `evidence/` directories older than 30 days from Jenkins agent workspaces

## HTTPS Enforcement

All external service URLs (`PRISMA_URL`, `JIRA_URL`, `JENKINS_URL`, `VENAFI_URL`, `CYBERARK_URL`)
are validated at fixture initialization to require `https://`. HTTP URLs will cause test failure.

## SSH Host Verification

Ansible playbooks require SSH host key verification (no `host_key_checking = False`).
Jenkins agents must have target host keys pre-populated in `~/.ssh/known_hosts` during provisioning.

## Reporting Security Issues

Report security issues in this test harness to the security automation team.
Do not create public issues for credential leaks or infrastructure vulnerabilities.
