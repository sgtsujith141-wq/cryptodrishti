"""One row per distinct thing, and the same rows in whatever order hits arrive.

Both properties were broken on real projects: the 115 certificates in Debian's
ca-certificates.crt became 10 rows, and scanning the same commit of ts-jose
gave its top row 88.0 or 40.4 depending on directory listing order.
"""

from __future__ import annotations

import copy
import datetime as dt
import itertools
import json
import random

import pytest

from app import assessment as A
from app import cbom, orchestrator, store
from app.engine import risk
from app.engine.normalize import normalize
from app.models import (
    ASSET_LIBRARY, ASSET_MATERIAL, ASSURANCE_OBSERVED, Evidence, Finding,
    ScanResult, ScanTarget,
)

from conftest import make_finding

pytest.importorskip("cryptography")


def _key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1())


def _cert_pem(key, name: str) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _material(rule_id: str, location: str, line: int, symbol: str = "") -> Finding:
    return Finding(algorithm="unknown", asset_type=ASSET_MATERIAL, rule_id=rule_id,
                   title=rule_id, evidence=[Evidence(
                       location=location, line=line, symbol=symbol or rule_id,
                       assurance=ASSURANCE_OBSERVED, confidence=0.9)])


def _by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


# ---- certificates and keys -----------------------------------------------

def test_every_certificate_in_a_bundle_is_its_own_asset(tmp_path):
    pems = [_cert_pem(_key(), f"ca{i}") for i in range(6)]
    (tmp_path / "bundle.pem").write_bytes(b"# roots\n" + b"\n".join(pems))
    found = orchestrator.scan_target(tmp_path, sensors=["certificate"]).findings
    certs = _by_rule(found, "cert.x509")
    assert len(certs) == 6
    assert len({f.extra["serial"] for f in certs}) == 6
    assert len({f.evidence[0].line for f in certs}) == 6
    # The digest is one asset that still knows all six certificates using it.
    digest, = _by_rule(found, "cert.digest")
    assert digest.occurrences == 6


def test_one_certificate_in_two_places_is_one_asset(tmp_path):
    pem = _cert_pem(_key(), "ca")
    for name in ("a.pem", "b.crt"):
        (tmp_path / name).write_bytes(pem)
    cert, = _by_rule(orchestrator.scan_target(
        tmp_path, sensors=["certificate"]).findings, "cert.x509")
    assert [e.location for e in cert.evidence] == ["a.pem", "b.crt"]


def test_a_renewed_certificate_over_the_same_key_is_a_second_asset(tmp_path):
    key = _key()
    (tmp_path / "old.pem").write_bytes(_cert_pem(key, "svc"))
    (tmp_path / "new.pem").write_bytes(_cert_pem(key, "svc"))
    certs = _by_rule(orchestrator.scan_target(
        tmp_path, sensors=["certificate"]).findings, "cert.x509")
    assert len(certs) == 2
    assert len({f.extra["spki_sha256"] for f in certs}) == 1


def test_private_keys_are_told_apart_by_content(tmp_path):
    one, two = _key_pem(_key()), _key_pem(_key())
    (tmp_path / "one.key").write_bytes(one)
    (tmp_path / "copy.key").write_bytes(one.replace(b"\n", b"\r\n"))
    (tmp_path / "both.pem").write_bytes(one + two)
    keys = _by_rule(orchestrator.scan_target(
        tmp_path, sensors=["certificate"]).findings, "cert.privatekey")
    assert sorted(f.occurrences for f in keys) == [1, 3]


def test_a_key_pasted_into_source_has_the_identity_of_its_file(tmp_path):
    pem = _key_pem(_key())
    (tmp_path / "server.key").write_bytes(pem)
    body = "\n".join(f'  "{line}\\n"' for line in pem.decode().splitlines())
    (tmp_path / "keys.c").write_text(f"static const char k[] =\n{body};\n")
    found = orchestrator.scan_target(tmp_path).findings
    inline, = _by_rule(found, "any.private.key.inline")
    on_disk, = _by_rule(found, "cert.privatekey")
    assert inline.extra["identity"] == on_disk.extra["identity"]
    assert inline.extra["identity"].startswith("key-sha256:")


# ---- unlike things stay apart --------------------------------------------

def test_key_certificate_and_secret_never_share_a_row():
    out = normalize([
        _material("any.certificate.inline", "a.py", 1),
        _material("any.private.key.inline", "a.py", 9),
        _material("any.hardcoded.secret", "a.py", 20, "SECRET_KEY = 'aaaaaaaaaaaaaaaa'"),
        _material("any.hardcoded.secret", "a.py", 30, "api_secret: 'aaaaaaaaaaaaaaaa'"),
    ])
    assert len(out) == 4


def test_a_secret_value_does_not_reach_its_identity():
    """A hash of a guessable secret in an exported id could be tested offline."""
    a, = normalize([_material("any.hardcoded.secret", "a.py", 1, "aes_key = 'one'")])
    b, = normalize([_material("any.hardcoded.secret", "a.py", 1, "aes_key = 'two'")])
    assert (a.id, a.extra["identity"]) == (b.id, b.extra["identity"])


def test_unresolved_hits_merge_by_rule_only():
    out = normalize([
        make_finding("unknown", rule_id="java.import.crypto", location="A.java"),
        make_finding("unknown", rule_id="java.import.crypto", location="B.java"),
        make_finding("unknown", rule_id="java.bouncycastle", location="C.java"),
    ])
    assert sorted((f.rule_id, f.occurrences) for f in out) == [
        ("java.bouncycastle", 1), ("java.import.crypto", 2)]


def test_two_libraries_are_two_rows():
    def lib(name):
        return Finding(algorithm="unknown", asset_type=ASSET_LIBRARY,
                       scanner="dependency", rule_id="dep.library", title=name,
                       evidence=[Evidence(location="pom.xml", symbol=name)],
                       extra={"library": name, "version": "1"})
    assert len(normalize([lib("bcprov"), lib("tink")])) == 2


# ---- order ----------------------------------------------------------------

def _mixed_hits() -> list[Finding]:
    return [
        make_finding("aes", mode="ecb", rule_id="any.ecb.mode",
                     location="tests/x.py", line=3, title="ECB"),
        make_finding("aes", mode="ecb", rule_id="py.aes", location="src/x.py",
                     line=7, title="AES"),
        make_finding("aes", mode="ecb", rule_id="py.aes", location="src/b.py",
                     line=2, title="AES", confidence=0.4),
        _material("any.private.key.inline", "a.py", 9),
        _material("any.certificate.inline", "a.py", 1),
        make_finding("unknown", rule_id="r1", location="c.py"),
        make_finding("unknown", rule_id="r2", location="b.py"),
    ]


def _document(hits) -> str:
    result = ScanResult(target=ScanTarget("repository", "/x", "x"), id="fixed",
                        started_at=0, finished_at=1)
    orchestrator._finish(hits, result, {}, "general", None, None)
    doc = cbom.build(result)
    doc["metadata"]["timestamp"] = ""
    return json.dumps(doc)


def test_the_document_does_not_depend_on_hit_order():
    hits = _mixed_hits()
    orders = [hits, hits[::-1]]
    for seed in range(6):
        shuffled = hits[:]
        random.Random(seed).shuffle(shuffled)
        orders.append(shuffled)
    assert len({_document(copy.deepcopy(o)) for o in orders}) == 1


def test_defect_floor_covers_every_merged_rule_and_production_leads():
    for order in itertools.permutations(_mixed_hits()[:3]):
        row, = normalize(copy.deepcopy(list(order)))
        assert row.primary_location == "src/b.py"
        assert row.rule_id == "py.aes"
        assert row.extra["rule_ids"] == ["any.ecb.mode", "py.aes"]
        risk.score_finding(row, risk.QDayModel())
        assert row.risk_score >= risk.CLASSICAL_DEFECT_FLOOR["any.ecb.mode"]


def test_ids_survive_edits_that_move_lines():
    a, = normalize([make_finding("rsa-2048", line=10)])
    b, = normalize([make_finding("rsa-2048", line=400)])
    assert a.id == b.id


def test_image_findings_are_labelled_as_image_evidence():
    f = make_finding("aes", scanner="container/binary")
    orchestrator._tag_evidence_domain([f])
    assert f.extra["evidence_domain"] == orchestrator.DOMAIN_IMAGE


# ---- overrides saved under an older identity -----------------------------

def _v2_key(finding) -> str:
    return A._legacy_keys(finding, finding.primary_location)[1]


def _cert_finding(n: int, location: str) -> Finding:
    return Finding(algorithm="rsa-2048", asset_type="certificate",
                   scanner="certificate", rule_id="cert.x509", key_size=2048,
                   evidence=[Evidence(location=location, line=n, symbol="s")],
                   extra={"certificate_sha256": f"{n:064x}"})


def test_an_override_for_one_unsplit_asset_still_applies():
    rows = normalize([_cert_finding(1, "a.pem")])
    key = _v2_key(rows[0])
    saved = {key: A.AssetOverride(asset_key=key, shelf_life_years=25)}
    assert A.match_overrides(rows, saved)[0][0] == key
    assert A.unresolved_overrides(rows, saved) == []


def test_an_override_for_a_row_that_split_is_kept_and_not_guessed():
    # Under version 2 these three were one row, headed by a.pem.
    rows = normalize([_cert_finding(1, "a.pem"), _cert_finding(2, "b.pem"),
                      _cert_finding(3, "a.pem")])
    key = _v2_key(rows[0]) if rows[0].primary_location == "a.pem" else _v2_key(rows[1])
    saved = {key: A.AssetOverride(asset_key=key, shelf_life_years=25)}
    assert A.rescore(rows, risk.QDayModel(), saved) == 0
    pending, = A.unresolved_overrides(rows, saved)
    assert len(pending["candidates"]) == 3
    assert all(f.extra["override_unresolved"] == key for f in rows)

    # Deciding for one asset settles that asset and leaves the rest listed.
    mine = A.asset_key(rows[0])
    saved[mine] = A.AssetOverride(asset_key=mine, shelf_life_years=30)
    assert A.rescore(rows, risk.QDayModel(), saved) == 1
    pending, = A.unresolved_overrides(rows, saved)
    assert len(pending["candidates"]) == 2


def test_resetting_an_asset_removes_the_override_it_inherited(tmp_path, monkeypatch):
    monkeypatch.setattr(store.config, "DB_PATH", tmp_path / "s.sqlite3")
    store.init()
    rows = normalize([_cert_finding(1, "a.pem")])
    key = _v2_key(rows[0])
    store.save_override(A.AssetOverride(asset_key=key, shelf_life_years=25))
    A.rescore(rows, risk.QDayModel(), store.list_overrides())
    store.save_scan(ScanResult(target=ScanTarget("repository", "/x"), findings=rows))
    store.delete_override(rows[0].extra["asset_key"])
    assert store.list_overrides() == {}


def test_no_two_rows_share_an_asset_key():
    rows = normalize(_mixed_hits() + [_cert_finding(i, "a.pem") for i in range(4)])
    assert len({A.asset_key(f) for f in rows}) == len(rows)


def test_a_certificate_keeps_its_override_when_its_file_moves():
    a, = normalize([_cert_finding(1, "certs/a.pem")])
    b, = normalize([_cert_finding(1, "deploy/tls/a.pem")])
    assert A.asset_key(a) == A.asset_key(b)
