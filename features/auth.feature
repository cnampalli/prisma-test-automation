# Cluster 4.8 — Authentication controls.
# Covers scenarios: 45, 46.
#
# Scenario 45 — Prisma Console honours an Active-Directory-backed LDAP
# configuration: PUT /settings/ldap, round-trip a bind via /authenticate,
# and verify a management audit event records the login.
#
# Scenario 46 — Privileged access to a cluster VM must flow through
# CyberArk PSM with MFA; direct SSH must be refused and PSM must have a
# recording of the brokered session. This is orchestrated by Ansible
# (roles/cyberark_psm) because it touches OS-level SSH rather than the
# Prisma REST plane.

Feature: Authentication controls (LDAP + privileged-access MFA)
  As a security engineer
  I want Prisma's Console to authenticate against our corporate AD and
  privileged VM access to be brokered through CyberArk PSM with MFA
  So that shared break-glass accounts and direct SSH never become a
  back-door into production.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_45 @requires_ldap @mutates_ldap
  Scenario: T-45 Prisma authenticates against corporate AD via LDAP
    Given the active LDAP settings have been captured for rollback
    When I PUT the corporate LDAP configuration to /settings/ldap
    And I POST a bind for the test LDAP user to /authenticate
    Then the bind returns a JWT
    And a management audit event records the LDAP login for that user

  @scenario_46 @requires_cyberark
  Scenario: T-46 Privileged VM access is brokered through CyberArk PSM with MFA
    Given a privileged host that must only be reachable via PSM
    When I attempt direct SSH from a non-PSM origin to the privileged host
    And I attempt SSH brokered through PSM with MFA to the privileged host
    Then direct SSH is refused
    And the PSM Recordings API returns a recording for the brokered session
    And the recording attributes the session to the expected user
