"""Unit tests for PolicySnapshot / PolicyRule round-trip invariants."""
from __future__ import annotations

from prisma_client.models import PolicyRule, PolicySnapshot


def test_rule_round_trip_preserves_unknown_fields() -> None:
    raw = {"name": "exempt-CVE-2024-1234", "effect": "ignore", "owner": "appsec", "expiry": "2026-12-31"}
    r = PolicyRule.from_dict(raw)
    assert r.name == "exempt-CVE-2024-1234"
    assert r.effect == "ignore"
    # Unknown keys survive the round-trip untouched.
    out = r.to_dict()
    assert out == raw


def test_snapshot_round_trip_preserves_top_level_extras() -> None:
    raw = {
        "policyType": "ciVulnerability",
        "_id": "abc",
        "version": 7,
        "rules": [
            {"name": "r1", "effect": "block"},
            {"name": "r2", "effect": "alert", "notes": "keep me"},
        ],
    }
    s = PolicySnapshot.from_dict(raw)
    assert s.policy_type == "ciVulnerability"
    assert [r.name for r in s.rules] == ["r1", "r2"]
    assert s._extra["_id"] == "abc"
    assert s._extra["version"] == 7
    out = s.to_dict()
    # Equality on the full document proves no field was dropped.
    assert out == raw


def test_snapshot_append_rule_preserves_order() -> None:
    raw = {
        "policyType": "ciVulnerability",
        "rules": [{"name": "existing-rule", "effect": "alert"}],
    }
    s = PolicySnapshot.from_dict(raw)
    s.rules.append(PolicyRule(name="new-rule", effect="ignore"))
    out = s.to_dict()
    assert [r["name"] for r in out["rules"]] == ["existing-rule", "new-rule"]


def test_rule_falls_back_to_action_key() -> None:
    # Older Prisma responses use ``action`` instead of ``effect``.
    r = PolicyRule.from_dict({"name": "r", "action": "alert"})
    assert r.effect == "alert"
