# Cluster 4.4 — Policy enforcement scoped by collection.
# Covers scenario: 11.

Feature: Collection-scoped policy enforcement
  As a security engineer
  I want Prisma to apply different runtime and CI rules to Prod vs Dev
  So that a blanket block rule does not halt Dev experimentation while Prod stays strict.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_11 @mutates_runtime_policy @mutates_ci_policy @requires_defender
  Scenario: T-11 Two collections receive distinct rule sets
    Given the CI vulnerability policy is captured for rollback
    And the container runtime policy is captured for rollback
    When I create a collection named "prod"
    And I create a collection named "dev"
    And I add a CI policy rule with action "block" scoped to collection "prod"
    And I add a CI policy rule with action "alert" scoped to collection "dev"
    And I add a runtime rule with process-block "wget" scoped to collection "prod"
    And I add a runtime rule with process-alert "wget" scoped to collection "dev"
    Then both collections exist in the Prisma collections list
    And the CI policy contains a rule for each collection with its expected action
    And the runtime policy contains a rule for each collection with its expected effect
