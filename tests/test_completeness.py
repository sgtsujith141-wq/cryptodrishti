"""Completeness semantics (audit A-02 to A-05, A-07).

COMPLETE means the declared scope was fully inspected. Every test here builds
a situation in which something requested was *not* inspected and checks that
the scan says so, in the one block every surface reads.
"""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest

from app import completeness as C
from app import config, orchestrator
from app.fspolicy import FsPolicy
from app.netpolicy import NetPolicy
from app.scanners import certs, source


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(
        "import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    return tmp_path


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                      # nothing listens here now
    return port


def _loopback_policy(port: int) -> NetPolicy:
    return NetPolicy(allowed_ports=frozenset({port}), allow_private=True)


# ---- the states ----------------------------------------------------------

@pytest.mark.usefixtures("broad_rules")
def test_clean_directory_scan_is_complete(tmp_path):
    r = orchestrator.scan_target(_tree(tmp_path), time_budget=60)
    block = r.stats["completeness"]
    assert block["state"] == C.COMPLETE, block
    assert r.stats["complete"] is True
    assert "declared scope" in block["meaning"]


def test_unreachable_endpoint_cannot_produce_complete(tmp_path):
    port = _closed_port()
    r = orchestrator.scan_target(
        _tree(tmp_path), sensors=["source"], endpoints=[f"127.0.0.1:{port}"],
        net_policy=_loopback_policy(port), time_budget=60)
    block = r.stats["completeness"]
    assert block["state"] == C.PARTIAL, block
    assert r.stats["complete"] is False
    assert r.stats["endpoints_probed"] == 0
    assert r.stats["endpoints_unreachable"] == [f"127.0.0.1:{port}"]
    assert any("did not complete a TLS handshake" in x for x in block["reasons"])
    # The observation itself is kept: an unreachable endpoint is a fact.
    assert any(f.rule_id == "net.unreachable" for f in r.findings)


def test_endpoint_probe_exception_is_partial(tmp_path, monkeypatch):
    from app.scanners import network

    def boom(dest, timeout=4.0):
        raise RuntimeError("synthetic probe failure")

    monkeypatch.setattr(network, "scan_endpoint", boom)
    port = _closed_port()
    r = orchestrator.scan_target(
        _tree(tmp_path), sensors=["source"], endpoints=[f"127.0.0.1:{port}"],
        net_policy=_loopback_policy(port), time_budget=60)
    assert r.stats["completeness"]["state"] == C.PARTIAL
    assert r.stats["endpoint_errors"][0]["error"].startswith("RuntimeError")


def test_endpoint_only_scan_with_nothing_reachable_is_failed(tmp_path):
    port = _closed_port()
    r = orchestrator.scan_target(
        _tree(tmp_path), sensors=["source"], endpoints=[f"127.0.0.1:{port}"],
        net_policy=_loopback_policy(port), time_budget=60)
    # source ran, so this is PARTIAL. Now ask the pure function about a scan
    # where the network was the only thing requested.
    stats = {"sensors_run": [], "endpoints_unreachable": ["h:1"]}
    assert C.assess(stats, ["network"])["state"] == C.FAILED


def test_every_sensor_failing_is_failed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("synthetic sensor failure")
    monkeypatch.setitem(orchestrator.SENSORS, "source",
                        (boom, 40, "Scanning source code"))
    r = orchestrator.scan_target(_tree(tmp_path), sensors=["source"], time_budget=60)
    assert r.stats["completeness"]["state"] == C.FAILED
    assert r.stats["complete"] is False


def test_one_sensor_failing_is_partial(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("synthetic sensor failure")
    monkeypatch.setitem(orchestrator.SENSORS, "binary",
                        (boom, 20, "Analysing binaries"))
    r = orchestrator.scan_target(_tree(tmp_path), time_budget=60)
    assert r.stats["completeness"]["state"] == C.PARTIAL
    assert any("binary" in x for x in r.stats["completeness"]["reasons"])


# ---- invalid sensors -----------------------------------------------------

def test_invalid_sensor_name_is_refused_not_dropped(tmp_path):
    with pytest.raises(orchestrator.InvalidSensor, match="sourse"):
        orchestrator.scan_target(_tree(tmp_path), sensors=["sourse"])
    with pytest.raises(orchestrator.InvalidSensor, match="bogus"):
        orchestrator.scan_target(_tree(tmp_path), sensors=["source", "bogus"])


def test_api_rejects_invalid_sensor(tmp_path):
    from fastapi.testclient import TestClient
    from app.api import app
    with TestClient(app) as client:
        r = client.post("/api/scan", json={"path": str(_tree(tmp_path)),
                                           "sensors": ["nope"]})
    assert r.status_code == 400
    assert "nope" in r.json()["detail"]


# ---- silent skips inside sensors ----------------------------------------

def test_source_file_cap_is_reported(tmp_path):
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("import hashlib\nhashlib.md5()\n")
    r = orchestrator.scan_target(tmp_path, sensors=["source"], max_files=2,
                                 time_budget=60)
    assert r.stats["completeness"]["state"] == C.PARTIAL
    assert any("source file limit reached" in x
               for x in r.stats["completeness"]["reasons"])


@pytest.mark.usefixtures("broad_rules")
def test_source_cap_equal_to_file_count_is_not_partial(tmp_path):
    for i in range(2):
        (tmp_path / f"m{i}.py").write_text("x = 1\n")
    r = orchestrator.scan_target(tmp_path, sensors=["source"], max_files=2,
                                 time_budget=60)
    assert r.stats["completeness"]["state"] == C.COMPLETE


def test_oversized_source_file_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MAX_FILE_BYTES", 100)
    (tmp_path / "big.py").write_text("x = 1\n" * 100)
    (tmp_path / "ok.py").write_text("x = 1\n")
    r = orchestrator.scan_target(tmp_path, sensors=["source"], time_budget=60)
    reasons = r.stats["completeness"]["reasons"]
    assert r.stats["completeness"]["state"] == C.PARTIAL
    assert any("source file limit" in x and "1 artefact" in x for x in reasons), reasons


def test_unparseable_certificate_is_reported(tmp_path):
    (tmp_path / "broken.pem").write_bytes(
        b"-----BEGIN CERTIFICATE-----\nU1lOVEhFVElDIGJyb2tlbg==\n-----END CERTIFICATE-----\n")
    r = orchestrator.scan_target(tmp_path, sensors=["certificate"], time_budget=60)
    reasons = r.stats["completeness"]["reasons"]
    assert r.stats["completeness"]["state"] == C.PARTIAL
    assert any("certificate could not be parsed" in x for x in reasons)


def test_missing_cryptography_makes_certificate_sensor_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(certs, "_import_x509", lambda: None)
    r = orchestrator.scan_target(_tree(tmp_path), sensors=["source", "certificate"],
                                 time_budget=60)
    block = r.stats["completeness"]
    assert block["state"] == C.PARTIAL
    assert "certificate" not in r.stats["sensors_run"]
    assert any("cryptography" in x for x in block["reasons"])


@pytest.mark.usefixtures("broad_rules")
def test_symlink_escape_is_an_exclusion_not_incompleteness(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("x = 1\n")
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.py").write_text("x = 1\n")
    (root / "link.py").symlink_to(outside / "secret.py")
    r = orchestrator.scan_target(root, sensors=["source"], time_budget=60)
    block = r.stats["completeness"]
    assert block["state"] == C.COMPLETE, block
    assert block["exclusions"].get("symlink escaping the scan root")


def test_coverage_from_each_sensor_is_kept(tmp_path):
    r = orchestrator.scan_target(_tree(tmp_path), time_budget=60)
    # One sensor's stats must not overwrite another's coverage block.
    assert {"source", "dependency", "certificate", "config", "binary"} <= set(
        r.stats["coverage"])


def test_stored_scan_without_block_maps_to_legacy_boolean():
    assert C.state_of({"complete": False}) == C.PARTIAL
    assert C.state_of({}) == C.COMPLETE
    assert C.state_of({"completeness": {"state": "FAILED"}}) == C.FAILED


# ---- deadline ------------------------------------------------------------

def test_source_deadline_stops_queued_work(tmp_path):
    """No file starts after the deadline; the overrun is one window at most."""
    n = 60
    for i in range(n):
        (tmp_path / f"f{i:03}.py").write_text("x = 1\n")
    started: list[float] = []
    lock = threading.Lock()

    def slow(path, root):
        with lock:
            started.append(time.monotonic())
        time.sleep(0.05)
        return []

    workers = 2
    deadline = time.monotonic() + 0.12
    policy = FsPolicy(root=tmp_path.resolve(), deadline=deadline)
    t0 = time.monotonic()
    _, stats = source.scan(tmp_path, workers=workers, policy=policy, scan_one=slow)
    elapsed = time.monotonic() - t0

    assert "source_incomplete" in stats
    assert stats["files_scanned"] < n
    # Nothing was started after the deadline (5 ms allows for the gap between
    # the expiry check and the timestamp below it)...
    assert all(s <= deadline + 0.005 for s in started), \
        [round(s - deadline, 3) for s in started if s > deadline]
    # ...and returning did not wait for the other ~50 queued files
    # (sequentially that would be 60 x 0.05 / 2 = 1.5 s).
    assert elapsed < 0.6, elapsed
    # Every started file is counted; nothing ran that the stats do not show.
    assert len(started) == stats["files_scanned"]


# ---- nothing inspected ---------------------------------------------------

def test_an_empty_directory_is_not_a_clean_estate(tmp_path):
    block = orchestrator.scan_target(tmp_path, time_budget=60).stats["completeness"]
    assert block["state"] == C.FAILED
    assert block["nothing_inspected"] is True
    assert "contains no files" in block["reasons"][0]


def test_a_directory_of_unsupported_files_is_not_complete(tmp_path):
    (tmp_path / "notes.txt").write_text("hello\n")
    block = orchestrator.scan_target(tmp_path, time_budget=60).stats["completeness"]
    assert block["state"] == C.FAILED
    assert "no file of a kind" in block["reasons"][0]


def test_an_unsupported_single_file_is_named(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("hello\n")
    block = orchestrator.scan_target(path, time_budget=60).stats["completeness"]
    assert block["state"] == C.FAILED
    assert "notes.txt" in block["reasons"][0]


def test_a_single_file_is_read_by_the_sensors_that_apply(tmp_path):
    tree = _tree(tmp_path)
    (tree / "other.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    (tree / "requirements.txt").write_text("cryptography==42.0\n")
    r = orchestrator.scan_target(tree / "app.py", time_budget=60)
    assert r.stats["files_scanned"] == 1
    assert {e.location for f in r.findings for e in f.evidence} == {"app.py"}
    assert {f.algorithm for f in r.findings} == {"md5"}
    deps = orchestrator.scan_target(tree / "requirements.txt", time_budget=60)
    assert deps.stats["manifests_scanned"] == 1
    assert any(f.rule_id == "dep.library" for f in deps.findings)


def test_key_stores_are_counted_and_named_in_one_line(tmp_path):
    for i in range(12):
        (tmp_path / f"s{i:02}.p12").write_bytes(b"\x30\x03\x02\x01\x03")
    (tmp_path / "vault.kdbx").write_bytes(b"x")           # excluded by policy
    (tmp_path / "text.asc").write_text("= An AsciiDoc page\n")
    _tree(tmp_path)
    block = orchestrator.scan_target(tmp_path, time_budget=60).stats["completeness"]
    named = [r for r in block["reasons"] if "PKCS#12" in r]
    assert len(named) == 1 and "12 artefact" in named[0] and "s00.p12" in named[0]
    assert not any("vault" in r or "text.asc" in r for r in block["reasons"])
    assert block["exclusions"]["credential store, never read"]
    assert block["state"] == C.PARTIAL


def test_unread_pem_blocks_and_der_keys_are_reported(tmp_path):
    (tmp_path / "req.pem").write_text(
        "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")
    (tmp_path / "k.der").write_bytes(b"\x30\x03\x02\x01\x03")
    (tmp_path / "us.key").write_text("0123 a keyboard map\n")
    r = orchestrator.scan_target(tmp_path, sensors=["certificate"], time_budget=60)
    reasons = " ".join(r.stats["completeness"]["reasons"])
    assert "req.pem: CERTIFICATE REQUEST" in reasons and "k.der" in reasons
    assert "us.key" not in reasons


def test_skipped_directories_are_listed_as_exclusions(tmp_path):
    _tree(tmp_path)
    for name in ("dist", ".git"):
        (tmp_path / name).mkdir()
    block = orchestrator.scan_target(tmp_path, sensors=["source"]).stats["completeness"]
    assert block["exclusions"] == {"directory skipped by name: dist": 1}


# ---- language depth ------------------------------------------------------

def test_shallow_languages_make_a_scan_partial_in_two_lines_at_most():
    stats = {"sensors_run": ["source"], "files_scanned": 60,
             "languages": {"csharp": 41, "ruby": 12, "c": 5, "python": 2},
             "language_depth": {"csharp": "limited", "ruby": "limited",
                                "c": "generic", "python": "broad"}}
    block = C.assess(stats, ["source"])
    assert block["state"] == C.PARTIAL
    assert block["reasons"][0].startswith("source: 41 C#, 12 Ruby file(s) read with limited")
    assert len(block["reasons"]) == 2
    assert not any("Python" in r for r in block["reasons"])


def test_a_scan_without_depth_information_is_still_assessed():
    stats = {"sensors_run": ["source"], "files_scanned": 1, "languages": {"go": 1}}
    assert C.assess(stats, ["source"])["state"] == C.COMPLETE
