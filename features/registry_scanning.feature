# Cluster 4.2 — Registry / scheduled repository scanning.
# Covers scenarios: 2, 20, 26, 28, 32, 39, 40.

Feature: Registry and scheduled repository scanning
  As a security engineer
  I want Prisma to scan registries on a schedule and produce per-image records
  So that images not routed through Jenkins still benefit from vulnerability scanning.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_02 @requires_registry @mutates_registry
  Scenario: T-02 Configure trusted registry via API then trigger scheduled scan
    Given the registry "nexus-internal" is captured for rollback
    When I put registry settings for "nexus-internal" with a daily schedule
    And I trigger an on-demand registry scan
    Then the registry list includes "nexus-internal"
    And at least one image entry for that registry has a recent scanTime

  @scenario_20 @requires_registry
  Scenario: T-20 After scheduled scan, every image has a per-image vuln record with fresh scanTime
    Given a registry scan has completed within the last 24 hours
    When I list registry images
    Then every returned image has a non-null scanTime
    And the oldest scanTime is within 24 hours

  @scenario_26 @requires_jenkins @requires_registry
  Scenario: T-26 Ansible playbook triggers Jenkins → twistcli scan lands in Console
    Given an AAP job template wraps a twistcli scan invocation
    When the AAP run completes
    Then Prisma records a new CI scan within the last 5 minutes

  @scenario_28 @requires_jenkins @requires_registry
  Scenario: T-28 Ansible playbook → Jenkins → twistcli scan produces registry-scan data
    Given an AAP job template pushes an image to the registry
    When the AAP run completes
    Then Prisma has a registry scan record for the pushed image

  @scenario_32 @requires_jenkins @requires_defender
  Scenario: T-32 AAP-orchestrated build: CI scan + deployed-image vuln list both visible
    Given an AAP-orchestrated Jenkins build has run
    When I query CI scans and deployed images for the built tag
    Then a CI scan record exists for the tag
    And a deployed-image record exists for the same tag

  @scenario_39 @requires_defender @requires_registry
  Scenario: T-39 AAP integrates with both image-scan and runtime-scan surfaces
    Given AAP orchestrates a full scan-deploy flow
    When the flow completes
    Then a registry scan record exists for the built image
    And a CI scan record exists for the same image
    And the deployed-images list contains the image
    And at least one runtime audit record exists for the image

  @scenario_40 @requires_defender @requires_registry @requires_venafi
  Scenario: T-40 AAP scan-sign-release pipeline exercises scan and runtime checks
    Given AAP runs an end-to-end scan-sign-release pipeline
    When the pipeline completes
    Then a CI scan record exists for the released image
    And cosign verify succeeds for the released image
    And at least one runtime audit record exists for the released image
