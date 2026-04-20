"""Fast offline tests for the JSON → XML transformer."""
from __future__ import annotations

from xml.etree import ElementTree as ET

from tests._xml_transformer import json_to_xml


def test_cves_emit_as_cve_elements() -> None:
    payload = {
        "critical": [{"cve": "CVE-2024-12345"}, {"cve": "CVE-2023-0001"}],
        "high": {"cve": "CVE-2022-99999"},
    }
    xml = json_to_xml(payload)
    root = ET.fromstring(xml)
    cves = sorted(e.text for e in root.iter("cve") if e.text)
    assert cves == ["CVE-2022-99999", "CVE-2023-0001", "CVE-2024-12345"]


def test_root_is_vulnerability_stats() -> None:
    xml = json_to_xml({})
    root = ET.fromstring(xml)
    assert root.tag == "vulnerabilityStats"


def test_non_cve_strings_become_element_text() -> None:
    xml = json_to_xml({"image": "nginx:1.14", "tag": "prod"})
    root = ET.fromstring(xml)
    assert root.find("image").text == "nginx:1.14"
    assert root.find("tag").text == "prod"


def test_invalid_tag_keys_are_sanitised() -> None:
    xml = json_to_xml({"1-field-starting-with-digit": "v", "has space": "w"})
    root = ET.fromstring(xml)
    tags = {child.tag for child in root}
    # Sanitiser prefixes digit-first keys with field_ and replaces invalid chars.
    assert any(t.startswith("field_") for t in tags)
    assert "has_space" in tags


def test_lists_become_item_elements() -> None:
    xml = json_to_xml({"findings": ["a", "b", "c"]})
    root = ET.fromstring(xml)
    items = [e.text for e in root.find("findings").iter("item")]
    assert items == ["a", "b", "c"]
