"""Unit tests for tests/_helpers.py."""
from __future__ import annotations

import pytest

from tests._helpers import jira_configured, record, scoped_name


def test_scoped_name_is_unique() -> None:
    a = scoped_name("coll", "run-123", "gw0")
    b = scoped_name("coll", "run-123", "gw0")
    assert a != b
    assert a.startswith("tla-coll-run-123-gw0-")


def test_record_appends_entry_with_label() -> None:
    evidence: dict = {}
    with record(evidence, "GET /scans") as entry:
        entry["status"] = 200
    assert evidence["responses"][0]["label"] == "GET /scans"
    assert evidence["responses"][0]["status"] == 200


def test_jira_configured_detects_missing_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for v in ("JIRA_URL", "JIRA_USER", "JIRA_TOKEN", "JIRA_PROJECT_KEY_DEV"):
        monkeypatch.delenv(v, raising=False)
    assert jira_configured() is False


def test_jira_configured_true_when_populated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JIRA_URL", "https://jira.example")
    monkeypatch.setenv("JIRA_USER", "bot")
    monkeypatch.setenv("JIRA_TOKEN", "t")
    monkeypatch.setenv("JIRA_PROJECT_KEY_DEV", "DEV")
    assert jira_configured() is True
