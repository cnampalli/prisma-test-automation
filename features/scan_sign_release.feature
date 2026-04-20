# Cluster 4.7 — Scan-sign-release pipeline.
# Covers scenarios: 25, 27, 30, 31, 33, 36, 37, 38, 43, 44.
#
# Signing flow: Jenkins → cosign (Venafi-custodied key) → OCI registry →
# podman verify on AAP Execution Node → Prisma trust enforcement at
# admission and CI.

Feature: Scan-sign-release with Prisma trust, cosign, and Venafi CodeSign Protect
  As a security engineer
  I want every released image to be signed with a Venafi-custodied key and
  for Prisma to reject unsigned images at admission
  So that untrusted images cannot reach production even if they pass scanning.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_25 @requires_jenkins @requires_venafi @requires_registry
  Scenario: T-25 End-to-end AAP → Jenkins → scan → sign → release
    Given AAP has orchestrated a scan-sign-release pipeline
    When I read CI scans for the pipeline image
    And I run cosign verify against the published image
    Then a CI scan record exists
    And cosign verify exits zero
    And a management audit event documents the pipeline completion

  @scenario_27 @requires_venafi
  Scenario: T-27 Signing certificate originates from Venafi CodeSign Protect
    Given cosign has signed an image in the published pipeline
    When I inspect the cosign signature annotations
    Then the signature references a Venafi-rooted certificate

  @scenario_30 @requires_venafi
  Scenario: T-30 podman + cosign verify on AAP Execution Node — pass and tampered cases
    Given a signed image and a tampered copy are available
    When I run cosign verify against the signed image
    And I run cosign verify against the tampered image
    Then cosign verify passes for the signed image
    And cosign verify fails for the tampered image

  @scenario_31 @requires_jenkins @requires_venafi @requires_registry
  Scenario: T-31 Jenkins stage produces a cosign signature blob in the registry
    Given a Jenkins pipeline invokes cosign sign with a Venafi key reference
    When the pipeline completes
    Then a signature manifest exists in the registry for the signed image

  @scenario_33 @requires_jenkins @requires_venafi @requires_defender
  Scenario: T-33 Full pipeline exercises scan + sign + runtime protection
    Given AAP orchestrates a scan-sign-release with runtime deployment
    When the pipeline completes
    Then a CI scan record exists
    And the signed image was deployed to a Defender-protected host
    And runtime audits include a record for the image

  @scenario_36 @requires_venafi
  Scenario: T-36 Jenkins retrieves a Venafi code-signing certificate via the Venafi API
    When a Jenkins job fetches a certificate from Venafi CodeSign Protect
    Then the job succeeds and the PEM certificate parses

  @scenario_37 @requires_venafi @mutates_trust
  Scenario: T-37 Prisma trust admits signed images and denies unsigned
    Given Prisma trust is configured with the Venafi public key
    And the Prisma trust data is captured for rollback
    When an unsigned image attempts to start on a Defender-protected host
    And a signed image attempts to start on a Defender-protected host
    Then an admission-deny audit exists for the unsigned image
    And no admission-deny audit exists for the signed image

  @scenario_38 @requires_venafi
  Scenario: T-38 Podman on AAP Execution Node validates signatures against Venafi-rooted material
    Given a podman signature policy pointed at Venafi-rooted public-key material
    When podman pulls a signed image
    And podman pulls a tampered image
    Then the signed pull succeeds
    And the tampered pull fails

  @scenario_43 @requires_jenkins @requires_venafi
  Scenario: T-43 Build and secure phases both enforce trust
    Given a pipeline that enforces trust during build and during release
    When the pipeline completes
    Then a CI scan record exists for the build phase
    And a trust-data query returns the Venafi public key

  @scenario_44 @requires_venafi
  Scenario: T-44 Podman runtime signature validation (duplicate assertion of T-38)
    Given a podman signature policy pointed at Venafi-rooted public-key material
    When podman pulls a signed image
    Then the signed pull succeeds
