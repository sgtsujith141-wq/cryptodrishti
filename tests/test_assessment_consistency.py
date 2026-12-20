"""Assessment, override and persistence consistency (audit A-06, A-08 to A-11,
A-13 to A-15, A-17, A-24).

Each test states the property it protects. Most of them failed, or could not
be expressed, against the audited snapshot.
"""

from __future__ import annotations

import json
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import assessment as A
from app import cbom, config, orchestrator, store
from app.api import app
from app.engine import normalize, risk
from app.knowledge import algorithms as K
from app.models import (
    ASSURANCE_USED, Evidence, Finding, ScanResult, ScanTarget,
)


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _clean_overrides():
    store.init()
    with store.connect() as conn:
        conn.execute("DELETE FROM asset_overrides")
    yield
    with store.connect() as conn:
        conn.execute("DELETE FROM asset_overrides")


def _tree(tmp_path):
    (tmp_path / "svc").mkdir(exist_ok=True)
    (tmp_path / "svc" / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "k = ec.generate_private_key(ec.SECP256R1())\n"
        "import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    return tmp_path


def _scan_and_save(tmp_path):
    r = orchestrator.scan_target(_tree(tmp_path), time_budget=60)
    store.save_scan(r, risk.portfolio_summary(r.findings))
    return r


def _vulnerable(findings):
    return [f for f in findings
            if K.get(f.algorithm).quantum_class in (K.BROKEN, K.WEAKENED)]


# ---- A-06: no silent truncation ------------------------------------------

def _big_result(n: int) -> ScanResult:
    findings = []
    for i in range(n):
        f = Finding(algorithm="rsa-2048", scanner="source", rule_id="t.rsa",
                    purpose="signature",
                    evidence=[Evidence(location=f"src/m{i:05}.py", line=1,
                                       confidence=0.9, assurance=ASSURANCE_USED)])
        findings.append(f)
    r = ScanResult(target=ScanTarget(kind="repository", value="/synthetic", label="big"))
    A.rescore(findings, risk.QDayModel(), {})
    r.findings = findings
    r.finished_at = r.started_at + 1
    r.stats = {"complete": True, "sensors_run": ["source"]}
    return r


def test_more_than_5000_findings_survive_a_persisted_rescore(client):
    n = 5_050
    r = _big_result(n)
    store.save_scan(r, risk.portfolio_summary(r.findings))

    resp = client.post("/api/qday", json={"scan_id": r.id, "earliest": 2030,
                                          "likely": 2036, "latest": 2044,
                                          "persist": True})
    assert resp.status_code == 200
    assert resp.json()["summary"]["total"] == n

    # SQLite
    assert store.count_findings(r.id) == n
    # API: summaries cover everything, pages are labelled
    payload = client.get(f"/api/scan/{r.id}").json()
    assert payload["total_findings"] == n
    assert payload["summary"]["total"] == n
    assert len(payload["findings"]) == n
    page = client.get(f"/api/scan/{r.id}?offset=5000&limit=100").json()
    assert page["page"]["returned"] == 50
    assert page["page"]["total_filtered"] == n
    # Stored summary, export and report
    assert store.get_scan(r.id)["summary"]["total"] == n
    loaded = store.load_result(r.id)
    assert len(loaded.findings) == n
    from_store = cbom.build(loaded)
    in_memory = cbom.build(r)
    assert len(from_store["components"]) == len(in_memory["components"])
    report_html = client.get(f"/api/scan/{r.id}/report").text
    assert f"<div class=\"v\">{n}</div>" in report_html
    store.delete_scan(r.id)


def test_paged_reads_are_ordered_and_complete():
    r = _big_result(30)
    store.save_scan(r)
    seen = []
    for off in range(0, 30, 7):
        page, total = store.get_findings_page(r.id, off, 7)
        assert total == 30
        seen += [f.id for f in page]
    assert seen == [f.id for f in store.get_findings(r.id)]
    store.delete_scan(r.id)


# ---- A-08, A-09, A-12: overrides and scenario consistency ---------------

def test_override_survives_rescan(tmp_path):
    first = orchestrator.scan_target(_tree(tmp_path), time_budget=60)
    target = _vulnerable(first.findings)[0]
    store.save_override(A.AssetOverride.parse(
        A.asset_key(target), {"shelf_life_years": 40}))

    again = orchestrator.scan_target(_tree(tmp_path), time_budget=60)
    match = [f for f in again.findings if A.asset_key(f) == A.asset_key(target)]
    assert match and again.stats["overrides_applied"] == 1
    inputs = match[0].extra["risk_inputs"]["shelf_life_years"]
    assert inputs["provenance"] == A.OPERATOR and inputs["value"] == 40


def test_page_reload_keeps_reviewed_inputs(tmp_path, client):
    r = _scan_and_save(tmp_path)
    target = _vulnerable(r.findings)[0]
    key = A.asset_key(target)
    assert client.put(f"/api/assessment/override/{key}",
                      json={"shelf_life_years": 50, "criticality": 1.8}).status_code == 200

    html = client.get("/").text
    blob = re.search(r"window\.__PRELOAD__ = (\{.*?\});</script>", html, re.S).group(1)
    pre = json.loads(blob.replace("<\\/", "</"))
    f = next(x for x in pre["scan"]["findings"] if x["extra"]["asset_key"] == key)
    assert f["extra"]["risk_inputs"]["shelf_life_years"]["provenance"] == A.OPERATOR
    assert f["extra"]["risk_inputs"]["criticality"]["value"] == 1.8
    assert f["extra"]["assessment"]["override_applied"] is True
    # The explanation and the score describe the same scenario.
    assert f"X={f['extra']['mosca']['shelf_life']}y" in \
        f["recommendation"]["exposure_explanation"]
    store.delete_scan(r.id)


def test_preview_changes_nothing_on_disk(tmp_path, client):
    r = _scan_and_save(tmp_path)
    target = _vulnerable(r.findings)[0]
    key = A.asset_key(target)
    before_rows = [f.to_dict() for f in store.get_findings(r.id)]
    resp = client.post("/api/assessment/preview", json={
        "scan_id": r.id, "asset_key": key,
        "override": {"shelf_life_years": 70, "constraints": ["third-party"]}})
    assert resp.status_code == 200
    body = resp.json()
    assert body["persisted"] is False
    assert body["after"]["risk_inputs"]["shelf_life_years"]["value"] == 70
    # The preview's recommendation was recomputed with the proposed inputs.
    assert body["after"]["recommendation"]["constraints_applied"] == ["third-party"]
    assert [f.to_dict() for f in store.get_findings(r.id)] == before_rows
    assert store.list_overrides() == {}
    store.delete_scan(r.id)


def test_qday_change_leaves_no_contradictory_explanation(tmp_path, client):
    r = _scan_and_save(tmp_path)
    resp = client.post("/api/qday", json={"scan_id": r.id, "earliest": 2031,
                                          "likely": 2040, "latest": 2050,
                                          "persist": True})
    assert resp.status_code == 200
    for d in resp.json()["deltas"]:
        m = d["mosca"]
        if d["quantum_class"] in (K.BROKEN, K.WEAKENED):
            assert f"Z={m['years_to_qday']}y" in d["recommendation"]["exposure_explanation"]
    # The persisted findings and the export agree with the response.
    stored = {f.id: f for f in store.get_findings(r.id)}
    for d in resp.json()["deltas"]:
        assert stored[d["id"]].risk_score == d["risk_score"]
        assert stored[d["id"]].recommendation == d["recommendation"]
    doc = client.get(f"/api/scan/{r.id}/cbom").json()
    assert doc["components"]
    store.delete_scan(r.id)


def test_preview_qday_does_not_persist(tmp_path, client):
    r = _scan_and_save(tmp_path)
    before = [(f.id, f.risk_score) for f in store.get_findings(r.id)]
    client.post("/api/qday", json={"scan_id": r.id, "earliest": 2028,
                                   "likely": 2029, "latest": 2030})
    assert [(f.id, f.risk_score) for f in store.get_findings(r.id)] == before
    store.delete_scan(r.id)


# ---- A-10, A-11: the risk maths -----------------------------------------

def test_triangular_cdf_matches_hand_calculation():
    # a=2030, c=2034, b=2044. Independently:
    #   F(2034) = (2034-2030)^2 / ((14)(4))  = 16/56  = 0.285714...
    #   F(2040) = 1 - (2044-2040)^2/((14)(10)) = 1 - 16/140 = 0.885714...
    assert risk.triangular_cdf(2034, 2030, 2034, 2044) == pytest.approx(16 / 56)
    assert risk.triangular_cdf(2040, 2030, 2034, 2044) == pytest.approx(1 - 16 / 140)
    assert risk.triangular_cdf(2029, 2030, 2034, 2044) == 0.0
    assert risk.triangular_cdf(2044, 2030, 2034, 2044) == 1.0
    # Degenerate scenarios
    assert risk.triangular_cdf(2035, 2035, 2035, 2035) == 1.0
    assert risk.triangular_cdf(2034.9, 2035, 2035, 2035) == 0.0
    assert risk.triangular_cdf(2032, 2030, 2030, 2040) == pytest.approx(1 - 64 / 100)
    assert risk.triangular_cdf(2032, 2030, 2040, 2040) == pytest.approx(4 / 100)


def test_exact_probability_agrees_with_historical_sampler():
    q = risk.QDayModel()
    for x, y in ((2, 1), (5, 2), (10, 3), (25, 2)):
        exact = risk.mosca(x, y, q, now_year=2026.5).probability_exposed
        sampled = risk.mosca_sampled(x, y, q, now_year=2026.5, trials=20000)
        # 20,000 draws: standard error <= 0.0036; 4 SE tolerance.
        assert abs(exact - sampled) < 0.015, (x, y, exact, sampled)


def test_median_of_triangular_is_its_half_point():
    q = risk.QDayModel(earliest=2030, likely=2034, latest=2044)
    assert q.cdf(q.median_year) == pytest.approx(0.5)


@pytest.mark.parametrize("alg", ["aes-256", "sha256", "sha384", "ml-kem-768",
                                 "x25519-ml-kem-768", "ml-dsa-65"])
def test_quantum_safe_algorithms_get_no_exposure(alg):
    f = Finding(algorithm=alg, scanner="config", rule_id="t",
                purpose=K.get(alg).purposes[0],
                evidence=[Evidence(location="etc/x.conf", line=1,
                                   assurance=ASSURANCE_USED)])
    risk.score_finding(f, risk.QDayModel(), now_year=2026.0)
    m = f.extra["mosca"]
    assert f.exposure_years == 0 and m["probability_exposed"] == 0
    assert m["model"] == risk.MODEL_NOT_APPLICABLE
    assert "exposed" not in m["verdict"].lower().replace("no quantum exposure", "")


def test_unknown_algorithm_keeps_the_urgent_model():
    f = Finding(algorithm="unknown", scanner="source", rule_id="t",
                evidence=[Evidence(location="a.py", line=1, assurance=ASSURANCE_USED)])
    risk.score_finding(f, risk.QDayModel(), now_year=2026.0)
    assert f.extra["mosca"]["model"] == risk.MODEL_UNRESOLVED
    assert f.exposure_years > 0


def test_scores_are_labelled_heuristic():
    f = Finding(algorithm="rsa-2048", scanner="source", rule_id="t",
                evidence=[Evidence(location="a.py", line=1, assurance=ASSURANCE_USED)])
    risk.score_finding(f, risk.QDayModel(), now_year=2026.0)
    assert "not a validated probability" in f.extra["factors"]["interpretation"]
    assert 0.0 <= f.risk_score <= 100.0


# ---- A-13, A-14, A-15, A-17: identity ------------------------------------

def _f(alg="aes-128", **kw):
    ev = kw.pop("evidence", None) or [Evidence(location="svc/c.py", line=3,
                                                assurance=ASSURANCE_USED)]
    return Finding(algorithm=alg, scanner=kw.pop("scanner", "source"),
                   rule_id=kw.pop("rule_id", "t.aes"),
                   purpose=kw.pop("purpose", "encryption"), evidence=ev, **kw)


def test_asset_key_separates_parameters_at_one_location():
    a = _f("aes", key_size=128, mode="cbc")
    b = _f("aes", key_size=256, mode="gcm")
    assert A.legacy_asset_key(a) == A.legacy_asset_key(b)   # the old collision
    assert A.asset_key(a) != A.asset_key(b)


def test_legacy_override_applies_only_when_unambiguous():
    a = _f("aes", key_size=128, mode="cbc")
    b = _f("aes", key_size=256, mode="gcm")
    legacy = A.legacy_asset_key(a)
    ov = {legacy: A.AssetOverride.parse(legacy, {"shelf_life_years": 30})}
    # Two assets share the v1 key: neither inherits it.
    assert A.match_overrides([a, b], ov) == {}
    # One asset: the old override still applies after the identity change.
    assert A.match_overrides([a], ov)[0][0] == legacy


def test_container_effective_and_historical_do_not_merge():
    live = _f("rsa-2048", purpose="signature", scanner="container/source",
              extra={"container": {"effective": True}})
    gone = _f("rsa-2048", purpose="signature", scanner="container/source",
              evidence=[Evidence(location="svc/old.py", line=1, assurance=ASSURANCE_USED)],
              extra={"container": {"effective": False}})
    out = normalize.normalize([live, gone])
    assert len(out) == 2
    assert {f.extra["container"]["effective"] for f in out} == {True, False}


def test_endpoint_specific_conclusions_do_not_merge():
    def pq(host, title):
        return Finding(algorithm="unknown", asset_type="protocol", scanner="network",
                       rule_id="net.pqgroup", title=title, purpose="key-establishment",
                       evidence=[Evidence(location=host, assurance="observed")])
    out = normalize.normalize([pq("a:443", "No hybrid key exchange"),
                               pq("b:443", "Post-quantum support not determined")])
    assert sorted(f.title for f in out) == ["No hybrid key exchange",
                                            "Post-quantum support not determined"]


def test_colliding_finding_ids_are_disambiguated_and_saveable():
    a = _f("aes", key_size=128)
    b = _f("aes", key_size=256)
    assert a.id == b.id                      # fingerprint ignores key size
    out = normalize.normalize([a, b])
    assert len({f.id for f in out}) == 2
    r = ScanResult(target=ScanTarget(kind="repository", value="/x"))
    A.rescore(out, risk.QDayModel(), {})
    r.findings = out
    store.save_scan(r)                       # used to raise IntegrityError
    assert store.count_findings(r.id) == 2
    store.delete_scan(r.id)


# ---- A-24: schema migration ----------------------------------------------

_V1_DDL = """
CREATE TABLE scans (id TEXT PRIMARY KEY, target_kind TEXT NOT NULL,
  target_value TEXT NOT NULL, target_label TEXT NOT NULL, started_at REAL NOT NULL,
  finished_at REAL, stats TEXT NOT NULL DEFAULT '{}', summary TEXT NOT NULL DEFAULT '{}');
CREATE TABLE findings (id TEXT NOT NULL, scan_id TEXT NOT NULL, payload TEXT NOT NULL,
  risk_score REAL NOT NULL DEFAULT 0, PRIMARY KEY (scan_id, id),
  FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE);
CREATE TABLE asset_overrides (asset_key TEXT PRIMARY KEY, shelf_life_years REAL,
  migration_years REAL, criticality REAL, sensitivity TEXT,
  constraints TEXT NOT NULL DEFAULT '[]', note TEXT NOT NULL DEFAULT '',
  updated_at REAL NOT NULL);
"""


def test_v1_database_migrates_without_loss(tmp_path, monkeypatch):
    db = tmp_path / "old.sqlite3"
    finding = _f("rsa-2048", purpose="signature")
    legacy = A.legacy_asset_key(finding)
    conn = sqlite3.connect(db)
    conn.executescript(_V1_DDL)
    conn.execute("INSERT INTO scans VALUES ('s1','repository','/x','x',1,2,'{}','{}')")
    conn.execute("INSERT INTO findings VALUES (?,?,?,?)",
                 (finding.id, "s1", json.dumps(finding.to_dict()), 50.0))
    conn.execute("INSERT INTO asset_overrides VALUES (?,?,?,?,?,?,?,?)",
                 (legacy, 25.0, None, None, None, "[]", "reviewed", 1.0))
    conn.commit()
    conn.close()

    monkeypatch.setattr(config, "DB_PATH", db)
    assert store.init() == store.SCHEMA_VERSION
    assert store.schema_version() == store.SCHEMA_VERSION
    assert store.init() == store.SCHEMA_VERSION          # idempotent
    assert store.count_findings("s1") == 1
    ov = store.list_overrides()
    assert ov[legacy].shelf_life_years == 25.0 and ov[legacy].note == "reviewed"
    # The pre-migration override still drives scoring of that asset.
    loaded = store.load_result("s1")
    applied = A.rescore(loaded.findings, risk.QDayModel(), ov)
    assert applied == 1
    assert loaded.findings[0].extra["risk_inputs"]["shelf_life_years"]["value"] == 25.0
    with store.connect() as c:
        assert c.execute("SELECT key_version FROM asset_overrides").fetchone()[0] == 1
    # A new save records the current identity version.
    store.save_override(A.AssetOverride.parse(A.asset_key(finding), {"criticality": 1.5}))
    with store.connect() as c:
        assert c.execute("SELECT key_version FROM asset_overrides WHERE asset_key=?",
                         (A.asset_key(finding),)).fetchone()[0] == A.ASSET_KEY_VERSION


def test_app_startup_and_shutdown_run_migrations(tmp_path, monkeypatch):
    db = tmp_path / "fresh.sqlite3"
    monkeypatch.setattr(config, "DB_PATH", db)
    with TestClient(app) as c:
        assert c.get("/healthz").status_code == 200
    assert store.schema_version() == store.SCHEMA_VERSION


# ---- A-34: a saved override reaches the viewed scan's exports at once -----

def _inputs(client, scan_id, key):
    f = next(x for x in client.get(f"/api/scan/{scan_id}").json()["findings"]
             if x["extra"]["asset_key"] == key)
    return f["extra"]["risk_inputs"]["migration_years"], f["risk_score"]


def test_saving_with_scan_id_updates_stored_scan_and_exports(tmp_path, client):
    r = _scan_and_save(tmp_path)
    try:
        key = A.asset_key(_vulnerable(r.findings)[0])
        before_inputs, before_score = _inputs(client, r.id, key)
        assert before_inputs["provenance"] != A.OPERATOR

        resp = client.put(f"/api/assessment/override/{key}?scan_id={r.id}",
                          json={"migration_years": 9.5}).json()
        assert resp["applied_to_scan"] == r.id
        inputs, score = _inputs(client, r.id, key)
        assert inputs == {**inputs, "value": 9.5, "provenance": A.OPERATOR}
        assert score != before_score

        # The stored scan, which the CBOM and report are built from, agrees.
        stored = next(f for f in store.load_result(r.id).findings
                      if A.asset_key(f) == key)
        assert stored.risk_score == score
        assert stored.extra["risk_inputs"]["migration_years"]["value"] == 9.5
        cbom = client.get(f"/api/scan/{r.id}/cbom").json()
        assert cbom["components"]

        # Reset applies too.
        client.delete(f"/api/assessment/override/{key}?scan_id={r.id}")
        inputs, score = _inputs(client, r.id, key)
        assert inputs["provenance"] != A.OPERATOR and score == before_score
    finally:
        store.delete_scan(r.id)


def test_saving_keeps_the_scans_persisted_scenario(tmp_path, client):
    r = _scan_and_save(tmp_path)
    try:
        client.post("/api/qday", json={"scan_id": r.id, "earliest": 2028,
                                       "likely": 2030, "latest": 2036, "persist": True})
        key = A.asset_key(_vulnerable(r.findings)[0])
        client.put(f"/api/assessment/override/{key}?scan_id={r.id}",
                   json={"criticality": 1.5})
        for f in store.load_result(r.id).findings:
            q = f.extra["assessment"]["qday"]
            assert (q["earliest"], q["likely"], q["latest"]) == (2028, 2030, 2036)
    finally:
        store.delete_scan(r.id)


def test_unknown_scan_id_is_refused_before_saving(client):
    r = client.put("/api/assessment/override/" + "a" * 16 + "?scan_id=nope",
                   json={"migration_years": 4})
    assert r.status_code == 404
    assert store.list_overrides() == {}


def test_saving_without_scan_id_leaves_stored_scans_unchanged(tmp_path, client):
    r = _scan_and_save(tmp_path)
    try:
        key = A.asset_key(_vulnerable(r.findings)[0])
        _, before = _inputs(client, r.id, key)
        client.put(f"/api/assessment/override/{key}", json={"migration_years": 9.5})
        _, after = _inputs(client, r.id, key)
        assert after == before        # applied on the next rescore, as before
    finally:
        store.delete_scan(r.id)
