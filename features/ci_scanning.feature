# Cluster 4.1 — CI/CD vulnerability & compliance scanning.
# Covers scenarios: 1, 3, 4, 17, 21, 24, 29, 34, 35, 41, 42.

Feature: CI/CD image vulnerability and compliance scanning
  As a security engineer
  I want Prisma Cloud Compute to scan every image produced by Jenkins for
  vulnerabilities and CIS benchmark violations
  So that vulnerable or non-compliant images never reach the registry.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_01 @requires_jenkins @requires_defender
  Scenario: T-01 Trigger Jenkins build of a known-vulnerable image and confirm scan + Defender presence
    Given a Jenkins job "prisma-demo-vuln-image" that builds a CVE-laden image
    When the job runs to completion
    Then the CI scan record exists for that build
    And the scan reports a non-zero CVE count
    And at least one Defender is reported as "connected" in system status

  @scenario_03
  Scenario: T-03 Single scan returns both vulnerability and compliance results
    Given a CI scan has been recorded by Jenkins within the last 24 hours
    When I read that scan via the scans API
    Then the payload contains a non-empty "vulnerabilities" array
    And the payload contains a non-empty "complianceIssues" array

  @scenario_04 @requires_jenkins
  Scenario: T-04 Image that violates CIS Docker benchmark produces compliance finding
    Given an image built without a non-root USER directive
    When a CI scan is run against that image
    Then the scan contains a compliance finding with checkID 41
    And the checkID appears in the compliance/ci/images policy rule set

  @scenario_17 @mutates_ci_policy
  Scenario Outline: T-17 PUT CI policy action <action> for severity <severity> enforces match
    Given the CI vulnerability policy is captured for rollback
    When I put a CI policy rule with severity "<severity>" and action "<action>"
    And a Jenkins build runs a fixture image with a known <severity> CVE
    Then the Jenkins exit code matches expected outcome for "<action>"

    Examples:
      | severity | action |
      | critical | block  |
      | high     | alert  |
      | medium   | ignore |
      | low      | ignore |

  @scenario_21 @requires_defender
  Scenario: T-21 Same image scanned in CI and at runtime produces consistent finding set
    Given a CI scan exists for image "quay.io/prisma-demo/vulnhub:nginx-1.14"
    And the same image is deployed to a Defender-protected host
    When I list deployed images
    Then the runtime record for that image exists
    And the CVE sets from CI and runtime agree on at least one CVE ID

  @scenario_24 @requires_jenkins
  Scenario: T-24 twistcli / Prisma Jenkins plugin is reachable from pre-prod Jenkins master
    Given pre-prod Jenkins has the Prisma Compute plugin installed
    When I authenticate from the Jenkins agent to Prisma
    Then authentication returns a valid JWT
    And a subsequent GET on /scans succeeds with HTTP 200

  @scenario_29 @requires_jenkins
  Scenario: T-29 Scan count increases by at least one per successful Jenkins build
    Given I have recorded the current CI scan count
    When a Jenkins build completes successfully
    Then the CI scan count has increased by at least one

  @scenario_34 @requires_jenkins
  Scenario: T-34 Ansible-AAP-triggered Jenkins job reaches Prisma CI plane
    Given an AAP job template that wraps a Jenkins build
    When the job template runs
    Then Prisma records a scan attributed to that Jenkins build id
    And the scan payload includes the expected image tag

  @scenario_35 @requires_defender
  Scenario: T-35 Ansible-AAP-triggered Jenkins job reaches Prisma runtime plane
    Given an AAP job template that runs the image on a Defender-protected host
    When the job template completes
    Then the runtime Defender list contains the host
    And at least one runtime audit exists for that host within 5 minutes

  @scenario_41 @requires_jenkins @requires_registry
  Scenario: T-41 Build and secure phases both invoke image scanning
    Given a pipeline that scans during build and rescans during release
    When the pipeline completes
    Then a CI scan record exists for the build phase
    And a registry scan record exists for the release phase

  @scenario_42 @requires_defender
  Scenario: T-42 Image scanned again at runtime after deployment to Defender host
    Given an image has been pushed to the registry and deployed
    When a Defender observes the image
    Then the image appears in the deployed images list
    And a runtime audit record exists within 5 minutes of deployment
