"""Differential scans (C4)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import cli, diff, orchestrator, store
from app.api import app
from app.engine import risk


@pytest.fixture(autouse=True)
def _db():
    store.init()


def _write(root, files):
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


BASE_FILES = {
    "svc/crypto.py": ("from cryptography.hazmat.primitives.ciphers import algorithms\n"
                      "import hashlib\nhashlib.md5(b'x')\n"),
    "etc/nginx.conf": "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n",
}


def _scan(root, **kw):
    r = orchestrator.scan_target(root, time_budget=60, **kw)
    store.save_scan(r, risk.portfolio_summary(r.findings))
    return r


def test_identical_scans_have_no_changes(tmp_path):
    _write(tmp_path, BASE_FILES)
    a, b = _scan(tmp_path), _scan(tmp_path)
    out = diff.compare(a, b)
    assert out["summary"]["added"] == out["summary"]["removed"] == 0
    assert out["summary"]["changed"] == 0
    assert out["summary"]["unchanged"] == len(a.findings)


@pytest.mark.usefixtures("broad_rules")
def test_added_removed_and_parameter_change(tmp_path):
    _write(tmp_path, BASE_FILES)
    base = _scan(tmp_path)
    (tmp_path / "svc/crypto.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    (tmp_path / "etc/nginx.conf").write_text("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA256;\n")
    head = _scan(tmp_path)
    out = diff.compare(base, head)
    assert out["removal_confirmable"] is True
    params = [c for c in out["changed"] if "parameters" in c["changed"]]
    assert any(c["parameters"].get("algorithm") == ["aes-128", "aes-256"] for c in params), \
        out["changed"]
    added_algs = {a["asset"]["algorithm"] for a in out["added"]}
    removed_algs = {a["algorithm"] for a in out["removed"]}
    # md5 -> sha1 at the same site pairs as a parameter change (different
    # family names are not paired); either way neither is silently lost.
    assert "md5" in removed_algs | {c["previous"]["algorithm"] for c in params}
    assert "sha1" in added_algs | {c["asset"]["algorithm"] for c in params}


def test_missing_from_partial_scan_is_not_observed_not_removed(tmp_path):
    _write(tmp_path, BASE_FILES)
    base = _scan(tmp_path)
    head = _scan(tmp_path, sensors=["source"])         # config sensor not run
    head.stats["completeness"] = {"state": "PARTIAL"}  # e.g. a deadline was hit
    out = diff.compare(base, head)
    assert out["removed"] == [] and out["summary"]["removed"] == 0
    assert out["not_observed"]
    assert out["scope_changed"].get("sensors")


def test_qday_change_is_attributed_to_assumptions(tmp_path):
    _write(tmp_path, BASE_FILES)
    base = _scan(tmp_path)
    head = _scan(tmp_path, qday=risk.QDayModel(earliest=2028, likely=2029, latest=2032))
    out = diff.compare(base, head)
    assert "qday" in out["assumption_changes"]
    assert out["summary"]["added"] == 0 and out["summary"]["removed"] == 0
    assert out["risk_changes"], "an earlier Q-Day must move some stored score"
    assert out["summary"]["risk_changed"] == len(out["risk_changes"])
    for c in out["risk_changes"]:
        # Nothing in the estate changed, so all of it is the assumption.
        assert c["estate_delta"] == 0.0
        assert c["assumption_delta"] == c["stored_delta"]


def test_different_targets_are_refused(tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    _write(tmp_path / "a", BASE_FILES); _write(tmp_path / "b", BASE_FILES)
    a, b = _scan(tmp_path / "a"), _scan(tmp_path / "b")
    with pytest.raises(diff.IncomparableScans):
        diff.compare(a, b)
    assert diff.compare(a, b, allow_different_targets=True)["same_target"] is False


def test_scans_made_under_different_asset_identities_are_refused(tmp_path):
    """Otherwise an upgrade reads as nearly every asset removed and re-added."""
    _write(tmp_path, BASE_FILES)
    base, head = _scan(tmp_path), _scan(tmp_path)
    del base.stats["asset_key_version"]             # saved before the field existed
    with pytest.raises(diff.IncomparableScans, match="Rescan"):
        diff.compare(base, head)


def test_api_and_cli_diff(tmp_path, capsys):
    _write(tmp_path, BASE_FILES)
    a, b = _scan(tmp_path), _scan(tmp_path)
    with TestClient(app) as c:
        r = c.get(f"/api/diff?base={a.id}&head={b.id}")
        assert r.status_code == 200 and r.json()["summary"]["changed"] == 0
        assert c.get(f"/api/diff?base={a.id}&head=nope").status_code == 404
    assert cli.main(["diff", a.id, b.id]) == 0
    assert "unchanged" in capsys.readouterr().out
