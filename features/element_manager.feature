# Cluster 4.6 — Element-manager API coverage.
# Covers scenario: 22.  Scenarios 5, 16, 19, 23 are deferred.
#
# The deferred scenarios are present as placeholder rows so the traceability
# matrix stays 46-wide; they carry @deferred which pytest skips automatically.

Feature: Element-manager API coverage
  As a Prisma administrator
  I want to pull Console/Defender/Scanner configuration, versions, and health
  through the REST API exclusively
  So that the platform remains manageable even when the Console UI is unavailable.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_22
  Scenario: T-22 All element configuration is reachable over REST
    When I GET /defenders
    And I GET /settings/system/status
    And I GET /settings/logging
    And I GET /users
    Then every response returns a success status
    And system status reports a non-empty version string

  @scenario_05 @deferred
  Scenario: T-05 Syslog forwarder delivers events to Splunk (deferred)
    Given splunk is not in this delivery's scope
    Then this scenario is marked deferred

  @scenario_16 @deferred
  Scenario: T-16 Reconcile findings with Anchore (deferred)
    Given anchore enterprise is not in this delivery's scope
    Then this scenario is marked deferred

  @scenario_19 @deferred
  Scenario: T-19 XSOAR ingests alert-profile events (deferred)
    Given soar integration is not in this delivery's scope
    Then this scenario is marked deferred

  @scenario_23 @deferred
  Scenario: T-23 SOAR isolates a host via element-manager plane (deferred)
    Given soar integration is not in this delivery's scope
    Then this scenario is marked deferred
