"""HTTP surface for the remote-repository and live-endpoint target kinds."""

from __future__ import annotations

import socket
import time

import pytest

from app import netpolicy, remote
from app.scanners import network

from remotelab import (
    API, OWNER, REPO, SHA, FakeTransport, demo_entries, github_routes, json_response,
    make_tar, self_signed_pem,
)

URL = f"https://github.com/{OWNER}/{REPO}"


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from app.api import app
    with TestClient(app) as c:
        yield c


def _wait(client, scan_id):
    for _ in range(200):
        status = client.get(f"/api/scan/{scan_id}/status").json()
        if status["state"] in ("done", "error", "refused"):
            return status
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {status}")


@pytest.fixture
def github(monkeypatch):
    transport = FakeTransport(github_routes(make_tar(demo_entries())))
    monkeypatch.setattr(remote, "HttpsTransport", lambda **kw: transport)
    return transport


# --------------------------------------------------------------------------
# Synchronous refusals
# --------------------------------------------------------------------------

@pytest.mark.parametrize("body,needle", [
    ({"target_kind": "github", "repo_url": ""}, "required"),
    ({"target_kind": "github", "repo_url": "http://github.com/a/b"}, "HTTPS"),
    ({"target_kind": "github", "repo_url": "https://gitlab.com/a/b"}, "github.com"),
    ({"target_kind": "github", "repo_url": "https://u:p@github.com/a/b"}, "credentials"),
    ({"target_kind": "github", "repo_url": URL, "repo_ref": "../etc"}, "valid"),
    ({"target_kind": "github", "repo_url": URL, "endpoints": ["http://x.example"]},
     "https"),
    ({"target_kind": "endpoint", "endpoints": []}, "at least one"),
    ({"target_kind": "endpoint", "endpoints": ["http://shop.example"]}, "https"),
    ({"target_kind": "endpoint", "endpoints": ["shop.example:0"]}, "outside"),
    ({"target_kind": "github", "repo_url": URL, "sensors": ["sourse"]}, "sourse"),
])
def test_bad_remote_and_endpoint_targets_are_400(client, body, needle):
    r = client.post("/api/scan", json=body)
    assert r.status_code == 400, r.text
    assert needle.lower() in r.json()["detail"].lower()


def test_directory_target_still_requires_a_path(client):
    r = client.post("/api/scan", json={"target_kind": "directory"})
    assert r.status_code == 400


def test_unknown_target_kind_is_rejected(client):
    r = client.post("/api/scan", json={"target_kind": "gitlab", "path": "/tmp"})
    assert r.status_code == 422


# --------------------------------------------------------------------------
# A remote repository through the API
# --------------------------------------------------------------------------

def test_github_scan_through_the_api(client, github):
    before = {s["id"] for s in client.get("/api/scans").json()["scans"]}

    r = client.post("/api/scan", json={"target_kind": "github", "repo_url": URL})
    assert r.status_code == 200, r.text
    scan_id = r.json()["scan_id"]
    status = _wait(client, scan_id)
    assert status["state"] == "done", status

    payload = client.get(f"/api/scan/{scan_id}").json()
    assert payload["scan"]["target_kind"] == "github"
    assert payload["scan"]["target_value"] == URL
    prov = payload["provenance"]["repository"]
    assert prov["commit"] == SHA and prov["url"] == URL
    assert payload["provenance"]["evidence_domains"]["repository"] > 0
    assert any(e["location"] == "src/app.py"
               for f in payload["findings"] for e in f["evidence"])

    cbom = client.get(f"/api/scan/{scan_id}/cbom").json()
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert props["repository:commit"] == SHA
    assert client.get(f"/api/scan/{scan_id}/cbom/validate").json()["structural"]["valid"]
    assert SHA in client.get(f"/api/scan/{scan_id}/report").text

    # Earlier scans are kept: a new scan adds a record and deletes none.
    after = {s["id"] for s in client.get("/api/scans").json()["scans"]}
    assert before <= after and scan_id in after


def test_unavailable_repository_reports_a_refusal(client, monkeypatch):
    transport = FakeTransport({API: json_response({"message": "Not Found"}, 404)})
    monkeypatch.setattr(remote, "HttpsTransport", lambda **kw: transport)
    scan_id = client.post("/api/scan", json={"target_kind": "github",
                                             "repo_url": URL}).json()["scan_id"]
    status = _wait(client, scan_id)
    assert status["state"] == "error" and status["refused"] is True
    assert status["error_kind"] == "not_found"
    assert "public" in status["error"]


def test_unsafe_archive_reports_a_refusal_and_saves_nothing(client, monkeypatch):
    evil = make_tar([("ok.py", "file", "x=1\n"), ("../../evil", "raw", "x")])
    transport = FakeTransport(github_routes(evil))
    monkeypatch.setattr(remote, "HttpsTransport", lambda **kw: transport)
    scan_id = client.post("/api/scan", json={"target_kind": "github",
                                             "repo_url": URL}).json()["scan_id"]
    status = _wait(client, scan_id)
    assert status["state"] == "error" and status["error_kind"] == "unsafe_archive"
    assert client.get(f"/api/scan/{scan_id}").status_code == 404


# --------------------------------------------------------------------------
# A standalone endpoint through the API
# --------------------------------------------------------------------------

def test_endpoint_scan_through_the_api(client, monkeypatch):
    _pem, der = self_signed_pem("api.example")
    monkeypatch.setattr(netpolicy, "_resolve",
                        lambda h, p, t: [(socket.AF_INET, "93.184.216.34")])
    monkeypatch.setattr(network, "_probe_version", lambda d, v, t: (
        {"version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "bits": 128,
         "peercert_der": der} if v == network.ssl.TLSVersion.TLSv1_3 else None))
    monkeypatch.setattr(network, "_probe_pq_group", lambda d, t: (True, "X25519MLKEM768"))
    monkeypatch.setattr(network, "_observe_negotiated_group",
                        lambda d, t: ("X25519MLKEM768", "read from the completed handshake"))
    monkeypatch.setattr(network, "_verify_trust", lambda d, t: (True, "chain verified"))

    r = client.post("/api/scan", json={"target_kind": "endpoint",
                                       "endpoints": ["https://api.example"]})
    assert r.status_code == 200, r.text
    scan_id = r.json()["scan_id"]
    assert _wait(client, scan_id)["state"] == "done"
    payload = client.get(f"/api/scan/{scan_id}").json()
    assert payload["scan"]["target_kind"] == "endpoint"
    assert payload["completeness"]["state"] == "COMPLETE"
    [summary] = payload["provenance"]["endpoints"]
    assert summary["observed"]["hybrid_pq_group_negotiated"] == "X25519MLKEM768"
    assert payload["provenance"]["evidence_domains"] == {
        "runtime": payload["total_findings"]}


def test_refused_endpoint_is_saved_as_failed_with_the_reason(client, monkeypatch):
    monkeypatch.setattr(netpolicy, "_resolve",
                        lambda h, p, t: [(socket.AF_INET, "127.0.0.1")])
    scan_id = client.post("/api/scan", json={
        "target_kind": "endpoint", "endpoints": ["localhost:443"]}).json()["scan_id"]
    assert _wait(client, scan_id)["state"] == "done"
    payload = client.get(f"/api/scan/{scan_id}").json()
    assert payload["completeness"]["state"] == "FAILED"
    assert any("loopback" in w for w in payload["warnings"])


def test_meta_advertises_the_target_kinds_and_remote_limits(client):
    meta = client.get("/api/meta").json()
    assert meta["target_kinds"] == ["directory", "github", "endpoint", "image"]
    assert meta["remote"]["limits"]["allowed_hosts"] == [
        "api.github.com", "codeload.github.com"]
