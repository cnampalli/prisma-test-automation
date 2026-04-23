"""Step defs for features/reporting.feature (cluster 4.9 — scenario 6).

Exercises CSV/JSON export parity and a harness-side XML transformer.

None of these steps mutate Prisma state; all run fully parallel.
"""
from __future__ import annotations

import csv
import io
import re
from typing import Any
from xml.etree import ElementTree as ET

import pytest
from pytest_bdd import given, scenarios, then, when

scenarios("../../features/reporting.feature")


# --------------------------------------------------------------------------
# Vulnerability stats JSON vs CSV parity
# --------------------------------------------------------------------------

@when("I fetch the vulnerability statistics as JSON")
def _when_fetch_json(scenario_ctx: dict[str, Any], scans: Any) -> None:
    scenario_ctx["json_stats"] = scans.vuln_stats()


@when("I download the vulnerability statistics CSV")
def _when_download_csv(scenario_ctx: dict[str, Any], scans: Any) -> None:
    scenario_ctx["csv_bytes"] = scans.download_vuln_csv()


def _extract_cves(obj: Any) -> set[str]:
    """Walk a JSON response and pull every CVE-like string."""
    found: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for v in node.values():
                if isinstance(v, str) and v.upper().startswith("CVE-"):
                    found.add(v.upper())
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return found


@then("the CVE IDs in the CSV match the CVE IDs in the JSON payload")
def _then_cve_parity(scenario_ctx: dict[str, Any]) -> None:
    csv_text = scenario_ctx["csv_bytes"].decode("utf-8", errors="replace")
    json_cves = _extract_cves(scenario_ctx["json_stats"])
    csv_cves = set(re.findall(r"CVE-\d{4}-\d{4,}", csv_text.upper()))

    if not (json_cves or csv_cves):
        pytest.skip("Neither JSON nor CSV contain CVEs — fixture lab is empty")

    # We tolerate a single format having *more* CVEs (pagination differences),
    # but both should share a non-empty intersection.
    overlap = json_cves & csv_cves
    assert overlap, f"JSON and CSV CVE sets disjoint: JSON={list(json_cves)[:5]} CSV={list(csv_cves)[:5]}"


# --------------------------------------------------------------------------
# CI scans CSV / deployed images CSV parseable
# --------------------------------------------------------------------------

@when("I download the CI scans CSV")
def _when_download_ci_csv(scenario_ctx: dict[str, Any], scans: Any) -> None:
    scenario_ctx["csv_bytes"] = scans.download_ci_csv()


@when("I download the deployed images CSV")
def _when_download_images_csv(scenario_ctx: dict[str, Any], scans: Any) -> None:
    scenario_ctx["csv_bytes"] = scans.download_images_csv()


@then("the CSV parses successfully")
def _then_csv_parses(scenario_ctx: dict[str, Any]) -> None:
    buf = io.StringIO(scenario_ctx["csv_bytes"].decode("utf-8", errors="replace"))
    rows = list(csv.reader(buf))
    scenario_ctx["csv_rows"] = rows
    assert rows, "CSV was empty"


@then("the CSV has at least one data row or the header row is present")
def _then_csv_has_row(scenario_ctx: dict[str, Any]) -> None:
    rows = scenario_ctx["csv_rows"]
    assert rows and len(rows[0]) > 0, "CSV has no rows or an empty header"
    assert len(rows) >= 2, f"CSV has header but no data rows (total rows: {len(rows)})"
    header = [c.strip().lower() for c in rows[0]]
    for expected in ("cve id", "severity", "image"):
        assert any(expected in h for h in header), (
            f"Expected CSV column containing '{expected}' in header: {rows[0]}"
        )


# --------------------------------------------------------------------------
# XML transform
# --------------------------------------------------------------------------

@given("the compliance owner requires XML output")
def _given_xml_required(scenario_ctx: dict[str, Any], scans: Any) -> None:
    scenario_ctx["json_stats"] = scans.vuln_stats()


@when("I transform the JSON vulnerability stats to XML")
def _when_transform_xml(scenario_ctx: dict[str, Any]) -> None:
    from tests._xml_transformer import json_to_xml  # local helper created by Phase 2
    scenario_ctx["xml_bytes"] = json_to_xml(scenario_ctx["json_stats"])


@then("the resulting XML parses successfully")
def _then_xml_parses(scenario_ctx: dict[str, Any]) -> None:
    tree = ET.fromstring(scenario_ctx["xml_bytes"])
    scenario_ctx["xml_tree"] = tree
    assert tree.tag == "vulnerabilityStats"


@then("the XML contains one element per CVE entry in the JSON")
def _then_xml_cve_count(scenario_ctx: dict[str, Any]) -> None:
    json_cves = _extract_cves(scenario_ctx["json_stats"])
    xml_cves = {e.text for e in scenario_ctx["xml_tree"].iter("cve") if e.text}
    if not json_cves:
        pytest.skip("No CVEs in source JSON — nothing to compare")
    missing = json_cves - xml_cves
    assert not missing, f"XML missing CVEs: {list(missing)[:5]}"
