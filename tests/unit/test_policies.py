"""Unit tests for PolicyClient GET/PUT."""
from __future__ import annotations

import json

import responses

from prisma_client.http import HttpClient
from prisma_client.models import PolicyRule, PolicySnapshot
from prisma_client.policies import PolicyClient
from prisma_client.settings import ClientSettings

BASE = "https://prisma.test"
SETTINGS = ClientSettings(api_version="v34.03", prisma_url=BASE)


def _client(dry_run: bool = False) -> tuple[PolicyClient, HttpClient]:
    http = HttpClient(base_url=BASE, max_retries=0)
    http.set_token("t")
    return PolicyClient(SETTINGS, http, dry_run=dry_run), http


@responses.activate
def test_get_policy_hydrates_snapshot() -> None:
    responses.add(
        responses.GET, f"{BASE}/api/v34.03/policies/vulnerability/ci/images",
        json={"policyType": "ciVulnerability", "rules": [{"name": "r1", "effect": "alert"}]},
        status=200,
    )
    client, _ = _client()
    snap = client.get_policy()
    assert snap.policy_type == "ciVulnerability"
    assert [r.name for r in snap.rules] == ["r1"]


@responses.activate
def test_dry_run_does_not_call_put() -> None:
    client, _ = _client(dry_run=True)
    client.update_policy(PolicySnapshot(policy_type="ciVulnerability"))
    # No PUT was issued.
    assert len(responses.calls) == 0


@responses.activate
def test_update_policy_issues_put() -> None:
    responses.add(
        responses.PUT, f"{BASE}/api/v34.03/policies/vulnerability/ci/images",
        json={}, status=200,
    )
    client, _ = _client()
    snap = PolicySnapshot(policy_type="ciVulnerability",
                          rules=[PolicyRule(name="x", effect="block")])
    client.update_policy(snap)
    assert len(responses.calls) == 1
    body = json.loads(responses.calls[0].request.body)
    assert body["policyType"] == "ciVulnerability"
    assert body["rules"][0]["name"] == "x"


@responses.activate
def test_api_version_honoured_in_policy_path() -> None:
    settings_new = ClientSettings(api_version="v34.04", prisma_url=BASE)
    http = HttpClient(base_url=BASE, max_retries=0)
    http.set_token("t")
    client = PolicyClient(settings_new, http)
    responses.add(
        responses.GET, f"{BASE}/api/v34.04/policies/vulnerability/ci/images",
        json={"policyType": "ciVulnerability", "rules": []}, status=200,
    )
    snap = client.get_policy()
    assert snap.policy_type == "ciVulnerability"
