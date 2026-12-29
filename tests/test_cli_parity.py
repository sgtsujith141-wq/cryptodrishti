"""CLI and API run the same pipeline (audit A-01)."""

from __future__ import annotations

import json

import pytest

from app import cli, orchestrator


def _tree(tmp_path):
    (tmp_path / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "requirements.txt").write_text("cryptography==41.0.0\n")
    return tmp_path


@pytest.mark.usefixtures("broad_rules")
def test_cli_and_orchestrator_produce_the_same_inventory(tmp_path):
    root = _tree(tmp_path / "t") if (tmp_path / "t").mkdir() is None else None
    out = tmp_path / "cbom.json"
    assert cli.main(["scan", str(root), "--cbom", str(out), "--time-budget", "60"]) == 0
    doc = json.loads(out.read_text())
    direct = orchestrator.scan_target(root, label=root.name, time_budget=60)
    cli_assets = sorted(c["name"] for c in doc["components"]
                        if c.get("type") == "cryptographic-asset")
    from app import cbom
    api_assets = sorted(c["name"] for c in cbom.build(direct)["components"]
                        if c.get("type") == "cryptographic-asset")
    assert cli_assets == api_assets
    props = {p["name"]: p["value"] for p in doc["metadata"].get("properties", [])}
    assert props.get("scan:completeness") == "COMPLETE"
    # The dependency sensor ran, which the old CLI never did.
    assert "dependency" in direct.stats["sensors_run"]


def test_cli_rejects_unknown_sensor(tmp_path, capsys):
    root = _tree(tmp_path)
    assert cli.main(["scan", str(root), "--sensors", "sourse"]) == 2
    assert "sourse" in capsys.readouterr().err
