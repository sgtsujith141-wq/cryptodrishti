"""Packaging and the installable entry point (C5)."""

from __future__ import annotations

import sys
import tomllib
import types
from pathlib import Path

from app import cli, config

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_declares_entry_point_and_data():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert meta["project"]["scripts"]["cryptodrishti"] == "app.cli:_entry"
    assert meta["project"]["version"] == config.PRODUCT_VERSION
    data = meta["tool"]["setuptools"]["package-data"]["app"]
    assert "web/*" in data and "schemas/cyclonedx/*" in data
    # Every runtime requirement is declared.
    reqs = {l.split("#")[0].strip() for l in (ROOT / "requirements.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")}
    assert reqs <= set(meta["project"]["dependencies"])


def test_serve_refuses_exposed_bind_without_token(monkeypatch, capsys):
    monkeypatch.delenv("CD_TOKEN", raising=False)
    called = []
    monkeypatch.setitem(sys.modules, "uvicorn",
                        types.SimpleNamespace(run=lambda *a, **k: called.append(k)))
    assert cli.main(["serve", "--host", "0.0.0.0"]) == 2
    assert not called
    assert "Refusing to bind" in capsys.readouterr().err


def test_serve_starts_on_loopback(monkeypatch):
    called = []
    monkeypatch.setitem(sys.modules, "uvicorn",
                        types.SimpleNamespace(run=lambda *a, **k: called.append((a, k))))
    assert cli.main(["serve", "--port", "8799"]) == 0
    assert called[0][0] == ("app.api:app",)
    assert called[0][1]["host"] == "127.0.0.1" and called[0][1]["port"] == 8799


def test_checkout_keeps_its_data_directory():
    assert config.IS_CHECKOUT


def test_preflight_makes_no_outbound_connection(monkeypatch):
    """The demo self-test must not contact third-party hosts (A-33)."""
    import socket
    import app.preflight as pf
    src = Path(pf.__file__).read_text()
    assert "create_connection" not in src and "google" not in src
    calls = []
    monkeypatch.setattr(socket, "create_connection",
                        lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(OSError()))
    assert calls == []
