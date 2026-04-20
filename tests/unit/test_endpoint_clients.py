"""Unit tests for the endpoint-group client classes added in Phase 1.

Each test hits the right URL, passes through the ``api_version`` setting,
and maps the response shape we rely on.  Uses ``responses`` to stub HTTP.
"""
from __future__ import annotations

import json

import pytest
import responses

from prisma_client import (
    AlertProfilesClient,
    ClientSettings,
    CollectionsClient,
    DefendersClient,
    HttpClient,
    RegistryClient,
    RuntimeClient,
    ScansClient,
    TrustClient,
)

BASE = "https://prisma.test"
SETTINGS = ClientSettings(api_version="v34.03", prisma_url=BASE)


def _http() -> HttpClient:
    c = HttpClient(base_url=BASE, max_retries=0)
    c.set_token("t")
    return c


# ---------- scans ----------

@responses.activate
def test_scans_list_ci() -> None:
    responses.add(responses.GET, f"{BASE}/api/v34.03/scans",
                  json=[{"image": "a", "cves": 3}], status=200)
    s = ScansClient(SETTINGS, _http())
    assert s.list_ci_scans()[0]["cves"] == 3


@responses.activate
def test_scans_download_csv_returns_bytes() -> None:
    responses.add(responses.GET, f"{BASE}/api/v34.03/stats/vulnerabilities/download",
                  body=b"image,cve\nfoo,CVE-1\n", status=200)
    s = ScansClient(SETTINGS, _http())
    assert s.download_vuln_csv().startswith(b"image,cve")


# ---------- runtime ----------

@responses.activate
def test_runtime_get_container_policy() -> None:
    responses.add(responses.GET, f"{BASE}/api/v34.03/policies/runtime/container",
                  json={"rules": []}, status=200)
    r = RuntimeClient(SETTINGS, _http())
    assert r.get_container_policy() == {"rules": []}


@responses.activate
def test_runtime_audits_with_type_filter() -> None:
    responses.add(responses.GET, f"{BASE}/api/v34.03/audits/runtime/container",
                  json=[{"type": "process"}], status=200)
    r = RuntimeClient(SETTINGS, _http())
    out = r.audits(audit_type="process")
    # Assert the ``type`` param was actually sent.
    params = responses.calls[0].request.url.split("?", 1)[-1]
    assert "type=process" in params
    assert out[0]["type"] == "process"


# ---------- collections ----------

@responses.activate
def test_collections_create_and_delete() -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/collections",
                  json={"name": "prod"}, status=201)
    responses.add(responses.DELETE, f"{BASE}/api/v34.03/collections/prod",
                  body=b"", status=204)
    c = CollectionsClient(SETTINGS, _http())
    assert c.create("prod", {"images": ["*:*"]})["name"] == "prod"
    c.delete("prod")
    assert len(responses.calls) == 2


# ---------- alert profiles ----------

@responses.activate
def test_alerts_create_jira_rejects_empty_config() -> None:
    a = AlertProfilesClient(SETTINGS, _http())
    with pytest.raises(ValueError):
        a.create_jira(name="n", jira_url="", project_key="", user="u", token="t")


@responses.activate
def test_alerts_create_jira_sends_profile() -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/alert-profiles",
                  json={"id": "abc"}, status=201)
    a = AlertProfilesClient(SETTINGS, _http())
    out = a.create_jira(
        name="sec-alerts",
        jira_url="https://jira.example",
        project_key="SEC",
        user="bot",
        token="***",
    )
    assert out["id"] == "abc"
    body = json.loads(responses.calls[0].request.body)
    assert body["jira"]["projectKey"] == "SEC"
    assert body["jira"]["baseUrl"] == "https://jira.example"
    # Token MUST be in the body (Prisma requires it server-side) but never
    # logged — logging masking lives in HttpClient.
    assert body["jira"]["token"] == "***"


# ---------- registry ----------

@responses.activate
def test_registry_trigger_scan() -> None:
    responses.add(responses.POST, f"{BASE}/api/v34.03/registry/scan",
                  json={}, status=200)
    r = RegistryClient(SETTINGS, _http())
    r.trigger_scan()
    assert responses.calls[0].request.method == "POST"


# ---------- defenders / system status ----------

@responses.activate
def test_defenders_list_and_status() -> None:
    responses.add(responses.GET, f"{BASE}/api/v34.03/defenders",
                  json=[{"hostname": "d1"}, {"hostname": "d2"}], status=200)
    responses.add(responses.GET, f"{BASE}/api/v34.03/settings/system/status",
                  json={"twistlock": {"version": "v34.03"}}, status=200)
    d = DefendersClient(SETTINGS, _http())
    assert [x["hostname"] for x in d.list()] == ["d1", "d2"]
    assert d.system_status()["twistlock"]["version"] == "v34.03"


# ---------- trust / admission ----------

@responses.activate
def test_trust_data_roundtrip() -> None:
    current = {"images": ["registry.internal/trusted/*"]}
    responses.add(responses.GET, f"{BASE}/api/v34.03/trust/data",
                  json=current, status=200)
    responses.add(responses.PUT, f"{BASE}/api/v34.03/trust/data",
                  json={}, status=200)
    t = TrustClient(SETTINGS, _http())
    out = t.get_trust_data()
    out["images"].append("registry.internal/new/*")
    t.put_trust_data(out)
    put_body = json.loads(responses.calls[1].request.body)
    assert "registry.internal/new/*" in put_body["images"]


# ---------- version parameterisation sanity ----------

@responses.activate
def test_all_clients_honour_non_default_api_version() -> None:
    ver = "v34.04"
    settings = ClientSettings(api_version=ver, prisma_url=BASE)
    http = _http()
    url_prefix = f"{BASE}/api/{ver}"

    responses.add(responses.GET, f"{url_prefix}/scans", json=[], status=200)
    responses.add(responses.GET, f"{url_prefix}/policies/runtime/container",
                  json={"rules": []}, status=200)
    responses.add(responses.GET, f"{url_prefix}/collections", json=[], status=200)
    responses.add(responses.GET, f"{url_prefix}/alert-profiles", json=[], status=200)
    responses.add(responses.GET, f"{url_prefix}/registry", json=[], status=200)
    responses.add(responses.GET, f"{url_prefix}/defenders", json=[], status=200)
    responses.add(responses.GET, f"{url_prefix}/trust/data", json={}, status=200)

    assert ScansClient(settings, http).list_ci_scans() == []
    assert RuntimeClient(settings, http).get_container_policy() == {"rules": []}
    assert CollectionsClient(settings, http).list() == []
    assert AlertProfilesClient(settings, http).list() == []
    assert RegistryClient(settings, http).list_images() == []
    assert DefendersClient(settings, http).list() == []
    assert TrustClient(settings, http).get_trust_data() == {}
