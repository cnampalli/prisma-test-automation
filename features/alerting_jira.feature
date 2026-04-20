# Cluster 4.5 — Preventative / detective + JIRA automation.
# Covers scenarios: 12, 13, 14, 15, 18.
#
# JIRA is the only external integration these scenarios require.  The
# conftest's ``jira_client`` fixture returns ``None`` (not skip) when JIRA
# env is unpopulated so scenarios can still exercise Prisma-side payload
# construction; only the "JIRA issue lands" steps require a live JIRA.

Feature: Preventative and detective alerts with JIRA automation
  As a security engineer
  I want CI blocks, runtime audits, and malware detections to open JIRA
  stories for triage
  So that on-call teams see a ticket-per-incident rather than a log dump.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_12 @requires_jenkins
  Scenario: T-12 Critical-CVE image is blocked by CI policy and remediation is triggered
    Given the CI vulnerability policy blocks critical severity
    When a Jenkins build runs an image with a known critical CVE
    Then the Jenkins build fails with the CI policy block
    And an AAP remediation job template is queued

  @scenario_13 @requires_jira
  Scenario: T-13 EICAR-in-image triggers JIRA story via alert profile
    Given a JIRA alert profile exists for vulnerability events
    When a Jenkins build runs an image containing the EICAR test binary
    Then a test-send of the alert profile succeeds
    And a JIRA issue exists in the configured project with the expected CVE/EICAR marker

  @scenario_14 @requires_defender
  Scenario: T-14 Runtime CVE detection feeds AAP for remediation
    Given a Defender-protected host runs an image with a runtime-detected CVE
    When I list runtime audits and download CSV evidence
    Then the runtime audits include the CVE id
    And the CSV download is non-empty

  @scenario_15 @requires_defender @requires_jira @mutates_runtime_policy
  Scenario: T-15 Runtime malware detection opens JIRA via alert profile
    Given a runtime malware rule is in place
    And a JIRA alert profile is configured for runtime events
    When the EICAR binary runs inside a container
    Then a malware runtime audit exists for the container
    And a JIRA issue exists in the configured project referencing the audit

  @scenario_18
  Scenario: T-18 Alert-profile test-send payload includes expected fields
    Given a JIRA alert profile exists
    When I test-send the alert profile
    Then the response payload references image, CVE list, severity, and remediation hint
