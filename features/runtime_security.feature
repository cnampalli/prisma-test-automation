# Cluster 4.3 — Runtime security rules (behavioural, file, process).
# Covers scenarios: 7, 8, 9, 10.
#
# All scenarios mutate /api/{api_version}/policies/runtime/container.  Every
# "When I put …" step is tagged @mutates_runtime_policy so the harness can
# pin them to a single xdist worker AND bracket them with policy_lock().

Feature: Runtime security — custom rules, behavioural detection, file + process controls
  As a security engineer
  I want Prisma runtime Defenders to enforce custom rules for processes,
  file access, and behavioural anomalies
  So that rule-violating behaviour inside a running container is audited.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated
    And the container runtime policy is captured for rollback

  @scenario_07 @mutates_runtime_policy @requires_defender
  Scenario: T-07 Custom alert-on-process runtime rule fires an audit event
    When I add a runtime rule that alerts on process "curl"
    And I exec "curl" inside a container on a Defender-protected host
    Then a runtime audit record of type "process" exists for the container
    And the audit record references the rule name

  @scenario_08 @mutates_runtime_policy @requires_defender
  Scenario: T-08 Behavioural rule detects anomalous egress
    When I add a behavioural anomalies rule that alerts on outbound to 10.255.255.1
    And a container on a Defender-protected host makes that egress
    Then a runtime audit record of type "behavioralAnomaly" exists for the container

  @scenario_09 @mutates_runtime_policy @requires_defender
  Scenario: T-09 Filesystem rule detects sensitive file creation
    When I add a filesystem rule that alerts on writes to "/etc/shadow_tripwire"
    And a container on a Defender-protected host touches that path
    Then a runtime audit record of type "filesystem" exists for the container

  @scenario_10 @mutates_runtime_policy @requires_defender
  Scenario: T-10 Process-blocklist rule audits blocklisted binary execution
    When I add a process-blocklist rule containing "nmap"
    And a container on a Defender-protected host runs "nmap"
    Then a runtime audit record of type "process" exists for the container
    And no audit record is emitted for a sibling container that did not run nmap
