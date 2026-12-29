"""Live endpoints as a standalone target, and endpoints associated with a repository.

The network is never touched: resolution and every TLS probe are replaced, so
the tests assert the policy and the reporting, not the internet.
"""

from __future__ import annotations

import socket

import pytest

from app import cbom, completeness, netpolicy, orchestrator, report
from app.models import ScanTarget
from app.scanners import network

from remotelab import FakeTransport, demo_entries, github_routes, make_tar, self_signed_pem

PUBLIC = "93.184.216.34"


def _resolve_to(addresses):
    def fake(host, port, timeout):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, a) for a in addresses]
    return fake


@pytest.fixture
def no_sockets(monkeypatch):
    """Fail loudly if anything tries to connect."""
    def refuse(*a, **k):
        raise AssertionError("no connection may be attempted in this test")
    monkeypatch.setattr(netpolicy, "connect", refuse)


@pytest.fixture
def fake_endpoint(monkeypatch):
    """A public endpoint that completes TLS 1.3 with a classical group."""
    pem, der = self_signed_pem("shop.example")
    monkeypatch.setattr(netpolicy, "_resolve", _resolve_to([PUBLIC]))

    def probe(dest, version, timeout):
        if version == network.ssl.TLSVersion.TLSv1_3:
            return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                    "bits": 256, "peercert_der": der}
        if version == network.ssl.TLSVersion.TLSv1_2:
            return {"version": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
                    "bits": 128, "peercert_der": der}
        return None
    monkeypatch.setattr(network, "_probe_version", probe)
    monkeypatch.setattr(network, "_probe_pq_group",
                        lambda d, t: (False, "no hybrid group accepted"))
    monkeypatch.setattr(network, "_observe_negotiated_group",
                        lambda d, t: (None, "no OpenSSL 3.5+ available locally"))
    monkeypatch.setattr(network, "_verify_trust",
                        lambda d, t: (False, "self-signed certificate"))
    return pem, der


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------

@pytest.mark.parametrize("given", [
    ["https://shop.example"], ["https://shop.example/some/page?q=1"],
    ["shop.example:443"], ["[2001:4860::8888]:443"], ["tls://mail.example:993"],
    [" shop.example:8443 ", "shop.example:8443"],
])
def test_valid_endpoint_lists(given):
    assert orchestrator.validate_endpoints(given)


@pytest.mark.parametrize("given", [
    [], [""], ["   "],
    ["http://shop.example"], ["ftp://shop.example"], ["file:///etc/passwd"],
    ["gopher://shop.example:70"],
    ["shop.example:99999"], ["shop.example:abc"], ["shop example:443"],
])
def test_invalid_endpoint_lists(given):
    with pytest.raises(orchestrator.EndpointTargetError):
        orchestrator.validate_endpoints(given)


# --------------------------------------------------------------------------
# Policy enforcement through the standalone target
# --------------------------------------------------------------------------

@pytest.mark.parametrize("endpoint,resolved,needle", [
    ("127.0.0.1:443", ["127.0.0.1"], "loopback"),
    ("metadata.internal:443", ["169.254.169.254"], "metadata"),
    ("intranet.example:443", ["10.1.2.3"], "private"),
    ("rebind.example:443", [PUBLIC, "192.168.0.10"], "rebinding"),
    ("shop.example:8080", [PUBLIC], "Port 8080"),       # unrelated port
])
def test_endpoint_policy_refuses_before_connecting(monkeypatch, no_sockets,
                                                   endpoint, resolved, needle):
    monkeypatch.setattr(netpolicy, "_resolve", _resolve_to(resolved))
    result = orchestrator.scan_endpoints([endpoint])
    stats = result.stats
    assert stats["completeness"]["state"] == completeness.FAILED
    refused = stats["endpoints_refused"]
    assert len(refused) == 1 and needle in refused[0]["reason"]
    assert result.findings == []


def test_endpoint_allowlist_is_honoured(monkeypatch, no_sockets):
    monkeypatch.setattr(netpolicy, "_resolve", _resolve_to([PUBLIC]))
    policy = netpolicy.NetPolicy(allowed_hosts=frozenset({"allowed.example"}))
    result = orchestrator.scan_endpoints(["other.example:443"], net_policy=policy)
    assert "authorized destination list" in result.stats["endpoints_refused"][0]["reason"]


def test_failed_tls_connection_is_reported_not_hidden(monkeypatch):
    monkeypatch.setattr(netpolicy, "_resolve", _resolve_to([PUBLIC]))

    def refused(dest, timeout):
        raise ConnectionRefusedError(61, "Connection refused")
    monkeypatch.setattr(netpolicy, "connect", refused)
    monkeypatch.setattr(network, "openssl_bin", lambda: None)

    result = orchestrator.scan_endpoints(["down.example:443"])
    stats = result.stats
    assert stats["endpoints_unreachable"] == ["down.example:443"]
    assert stats["completeness"]["state"] == completeness.FAILED
    assert any("did not complete a TLS handshake" in r
               for r in stats["completeness"]["reasons"])
    [f] = result.findings
    assert f.rule_id == "net.unreachable"
    assert stats["endpoint_summaries"][0]["reachable"] is False


def test_one_bad_endpoint_does_not_discard_the_rest(fake_endpoint, monkeypatch):
    result = orchestrator.scan_endpoints(["shop.example:443", "shop.example:8080"])
    stats = result.stats
    assert stats["endpoints_probed"] == 1
    assert stats["completeness"]["state"] == completeness.PARTIAL
    assert result.target.kind == "endpoint"


# --------------------------------------------------------------------------
# Observed against inferred
# --------------------------------------------------------------------------

def test_standalone_endpoint_scan_separates_observed_from_inferred(fake_endpoint):
    result = orchestrator.scan_endpoints(["https://shop.example/checkout"])
    stats = result.stats

    assert result.target == ScanTarget(kind="endpoint", value="shop.example:443",
                                       label="shop.example:443")
    assert stats["sensors_run"] == ["network"]
    assert stats["completeness"]["state"] == completeness.COMPLETE
    assert stats["evidence_domains"] == {"runtime": len(result.findings)}

    by_rule = {}
    for f in result.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
        assert f.extra["evidence_domain"] == "runtime"
        assert f.extra["observation"] in (network.OBSERVED, network.INFERRED,
                                          network.UNDETERMINED)

    assert all(f.extra["observation"] == network.OBSERVED for f in by_rule["net.tlsversion"])
    assert by_rule["net.cert"][0].extra["observation"] == network.OBSERVED
    # A refused hybrid offer is an inference about the key exchange, never an
    # observation of a specific classical group.
    [pq] = by_rule["net.pqgroup"]
    assert pq.extra["observation"] == network.INFERRED
    assert pq.algorithm == "unknown"
    assert pq.extra["observed_group"] is None

    [summary] = stats["endpoint_summaries"]
    assert summary["observed"]["tls_versions_accepted"] == ["TLSv1.3", "TLSv1.2"]
    assert summary["observed"]["certificate"]["public_key"].startswith("rsa")
    assert summary["observed"]["certificate"]["trusted"] is False
    assert "classical" in summary["inferred"]["key_exchange"]
    assert "key_exchange_group" not in summary["observed"]


def test_observed_pq_group_is_reported_as_observed(fake_endpoint, monkeypatch):
    monkeypatch.setattr(network, "_probe_pq_group", lambda d, t: (True, "X25519MLKEM768"))
    result = orchestrator.scan_endpoints(["shop.example:443"])
    [pq] = [f for f in result.findings if f.rule_id == "net.pqgroup"]
    assert pq.extra["observation"] == network.OBSERVED
    assert pq.algorithm == "x25519-ml-kem-768"
    assert result.stats["endpoint_summaries"][0]["observed"][
        "hybrid_pq_group_negotiated"] == "X25519MLKEM768"


def test_untestable_pq_is_undetermined(fake_endpoint, monkeypatch):
    monkeypatch.setattr(network, "_probe_pq_group",
                        lambda d, t: (None, "not tested: no OpenSSL 3.5+"))
    result = orchestrator.scan_endpoints(["shop.example:443"])
    [pq] = [f for f in result.findings if f.rule_id == "net.pqgroup"]
    assert pq.extra["observation"] == network.UNDETERMINED
    assert any("hybrid" in u for u in result.stats["endpoint_summaries"][0]["undetermined"])


def test_endpoint_scan_reaches_cbom_and_report(fake_endpoint):
    result = orchestrator.scan_endpoints(["shop.example:443"])
    doc = cbom.build(result)
    ok, problems = cbom.validate(doc)
    assert ok, problems
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert props["scan:targetKind"] == "endpoint"
    assert props["endpoint:probed"] == "shop.example:443"
    for c in doc["components"]:
        names = {p["name"]: p["value"] for p in c["properties"]}
        assert names["evidence:domain"] == "runtime"
        assert names["evidence:basis"] in ("observed", "inferred", "undetermined")
    html = report.build(result)
    assert "Runtime evidence" in html and "Inferred:" in html and "Observed:" in html


def test_endpoint_target_never_crawls(fake_endpoint, monkeypatch):
    """The URL's path is ignored: only TLS handshakes to the named port happen."""
    seen = []
    original = network._probe_version

    def recording(dest, version, timeout):
        seen.append((dest.host, dest.port))
        return original(dest, version, timeout)
    monkeypatch.setattr(network, "_probe_version", recording)
    orchestrator.scan_endpoints(["https://shop.example/a/b/c?x=1#frag"])
    assert set(seen) == {("shop.example", 443)}


# --------------------------------------------------------------------------
# Combined assessment: repository plus an associated endpoint
# --------------------------------------------------------------------------

URL = "https://github.com/octo-org/crypto-demo"


def test_association_is_recorded_but_assumes_nothing(fake_endpoint):
    """A repository and an unrelated endpoint: both reported, never linked."""
    archive = make_tar(demo_entries())        # no certificate in the repository
    t = FakeTransport(github_routes(archive))
    result = orchestrator.scan_github(URL, endpoints=["shop.example:443"],
                                      transport=t, time_budget=60)
    stats = result.stats
    assoc = stats["endpoint_association"]
    assert assoc["basis"] == "operator-asserted"
    assert assoc["verified_deployment"] is False
    assert assoc["key_matches"] == 0
    domains = stats["evidence_domains"]
    assert domains["repository"] > 0 and domains["runtime"] > 0
    assert "network" in stats["sensors_run"]
    # No runtime finding is linked to a repository finding.
    for f in result.findings:
        corr = f.extra.get("correlation") or {}
        assert not any(b.startswith("key:") for b in corr.get("basis", []))
        if f.extra["evidence_domain"] == "runtime":
            assert "commit" not in f.extra["provenance"]


def test_identical_public_key_links_repository_and_endpoint(fake_endpoint):
    """The only link correlation makes across domains: the same key bytes."""
    pem, _der = fake_endpoint                 # the endpoint serves this certificate
    archive = make_tar(demo_entries(cert_pem=pem))
    t = FakeTransport(github_routes(archive))
    result = orchestrator.scan_github(URL, endpoints=["shop.example:443"],
                                      transport=t, time_budget=60)
    assert result.stats["endpoint_association"]["key_matches"] >= 1

    linked = [f for f in result.findings
              if any(b.startswith("key:spki-sha256:")
                     for b in (f.extra.get("correlation") or {}).get("basis", []))]
    domains = {f.extra["evidence_domain"] for f in linked}
    assert domains == {"repository", "runtime"}
    # Linking changes no one's standing: each keeps its own evidence domain,
    # assurance and location.
    for f in linked:
        assert f.extra["correlation"]["own_assurance_unchanged"] == f.assurance
    repo_side = next(f for f in linked if f.extra["evidence_domain"] == "repository")
    assert repo_side.primary_location == "deploy/server.pem"


def test_local_directory_with_endpoint_is_also_an_association(fake_endpoint, tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    result = orchestrator.scan_target(tmp_path, endpoints=["shop.example:443"],
                                      time_budget=60)
    assert result.stats["endpoint_association"]["basis"] == "operator-asserted"


@pytest.mark.usefixtures("broad_rules")
def test_local_scan_without_endpoints_opens_no_socket(tmp_path, monkeypatch):
    """Offline operation of the existing modes is preserved."""
    def refuse(*a, **k):
        raise AssertionError("a local scan must not open a network connection")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    result = orchestrator.scan_target(tmp_path, time_budget=60)
    assert result.stats["completeness"]["state"] == completeness.COMPLETE
    assert "endpoint_association" not in result.stats
    assert {f.extra["evidence_domain"] for f in result.findings} == {"repository"}
