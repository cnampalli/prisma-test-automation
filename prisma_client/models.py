"""Dataclass shims for the Prisma CI vulnerability policy payload.

Only the fields the harness cares about are typed; every other field is
preserved in ``_extra`` so a round-trip ``from_dict()`` → ``to_dict()``
leaves the document byte-identical (except for field ordering).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PolicyRule:
    """One rule inside a CI-image vulnerability policy."""
    name: str
    effect: str  # block | alert | ignore
    _extra: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyRule:
        if not isinstance(raw, dict):
            raise TypeError(f"PolicyRule expected dict, got {type(raw).__name__}")
        name = raw.get("name", "")
        effect = raw.get("effect") or raw.get("action") or "alert"
        extra = {k: v for k, v in raw.items() if k not in {"name", "effect"}}
        return cls(name=name, effect=effect, _extra=extra)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "effect": self.effect}
        out.update(self._extra)
        return out


@dataclass
class PolicySnapshot:
    """A full ``/policies/vulnerability/ci/images`` document."""
    policy_type: str
    rules: list[PolicyRule] = field(default_factory=list)
    _extra: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicySnapshot:
        if not isinstance(raw, dict):
            raise TypeError(f"PolicySnapshot expected dict, got {type(raw).__name__}")
        rules = [PolicyRule.from_dict(r) for r in raw.get("rules", [])]
        extra = {k: v for k, v in raw.items() if k not in {"policyType", "rules"}}
        return cls(
            policy_type=raw.get("policyType", "ciVulnerability"),
            rules=rules,
            _extra=extra,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"policyType": self.policy_type}
        out.update(self._extra)
        out["rules"] = [r.to_dict() for r in self.rules]
        return out
