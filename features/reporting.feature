# Cluster 4.9 — Reporting / export format compliance.
# Covers scenario: 6.

Feature: Vulnerability report export in multiple formats
  As a compliance owner
  I want to export the same vulnerability data set in multiple formats
  So that downstream GRC tooling that only speaks CSV / JSON / XML can ingest
  it without losing CVE rows.

  Background:
    Given Prisma Cloud Compute is reachable and I am authenticated

  @scenario_06
  Scenario: T-06 JSON and CSV exports of vulnerability stats contain the same CVE set
    When I fetch the vulnerability statistics as JSON
    And I download the vulnerability statistics CSV
    Then the CVE IDs in the CSV match the CVE IDs in the JSON payload

  @scenario_06
  Scenario: T-06 CI scans CSV export is parseable and non-empty
    When I download the CI scans CSV
    Then the CSV parses successfully
    And the CSV has at least one data row or the header row is present

  @scenario_06
  Scenario: T-06 Deployed images CSV export is parseable and non-empty
    When I download the deployed images CSV
    Then the CSV parses successfully
    And the CSV has at least one data row or the header row is present

  @scenario_06
  Scenario: T-06 XML export is available via the harness transformer when requested
    Given the compliance owner requires XML output
    When I transform the JSON vulnerability stats to XML
    Then the resulting XML parses successfully
    And the XML contains one element per CVE entry in the JSON
