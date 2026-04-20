"""JSON → XML transformer for scenario 6.

Prisma natively exports JSON and CSV.  Scenario 6 nominally asks for XML too;
the plan agrees to close the gap with a thin harness-side transformer rather
than modify Prisma.  The transformer is tested by the reporting feature file.

Design choices:

* Every CVE string encountered (``CVE-YYYY-NNNNN``) is emitted as a ``<cve>``
  element whose text is the literal CVE ID.  This makes the assertion "one
  element per CVE" trivial.
* Non-CVE scalar keys become attributes on their parent element.
* Lists are preserved as repeated child elements.
* Output root is always ``<vulnerabilityStats>``.
"""
from __future__ import annotations

import re
from typing import Any
from xml.etree import ElementTree as ET

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def json_to_xml(payload: Any) -> bytes:
    """Serialise ``payload`` as XML bytes with root ``<vulnerabilityStats>``."""
    root = ET.Element("vulnerabilityStats")
    _walk(root, payload)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _walk(parent: ET.Element, node: Any) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            tag = _safe_tag(str(key))
            child = ET.SubElement(parent, tag)
            _walk(child, value)
    elif isinstance(node, list):
        for item in node:
            child = ET.SubElement(parent, "item")
            _walk(child, item)
    elif isinstance(node, str) and _CVE_RE.fullmatch(node.strip()):
        cve_el = ET.SubElement(parent, "cve")
        cve_el.text = node.strip().upper()
    else:
        parent.text = str(node) if node is not None else ""


def _safe_tag(key: str) -> str:
    """Sanitise a dict key into a valid XML element tag.

    XML tags cannot start with a digit or contain most punctuation.  We strip
    anything non-alphanumeric/_/- and fall back to "field" for empty results.
    """
    cleaned = re.sub(r"[^A-Za-z0-9_\-]", "_", key)
    if not cleaned or cleaned[0].isdigit():
        cleaned = "field_" + cleaned
    return cleaned
