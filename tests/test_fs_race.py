"""Check-then-read race on scanned files (audit A-23)."""

from __future__ import annotations

import os

import pytest

from app import fspolicy
from app.fspolicy import PathRefused


def test_file_swapped_for_outside_symlink_after_check_is_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("SECRET-MATERIAL")
    target = root / "config.py"
    target.write_text("x = 1\n")

    # The walker vetted the path while it was an ordinary file...
    assert fspolicy.readable(target, root.resolve())
    # ...and it is replaced by a symlink before the sensor opens it.
    target.unlink()
    target.symlink_to(outside)

    with pytest.raises(PathRefused):
        fspolicy.open_checked(target, root.resolve())


def test_in_root_symlink_is_still_readable(tmp_path):
    root = tmp_path.resolve()
    real = root / "real.py"
    real.write_text("x = 1\n")
    (root / "alias.py").symlink_to(real)
    assert fspolicy.read_text_checked(root / "alias.py", root) == "x = 1\n"


def test_max_bytes_is_honoured(tmp_path):
    root = tmp_path.resolve()
    (root / "big.bin").write_bytes(b"A" * 5000)
    assert len(fspolicy.open_checked(root / "big.bin", root, 100)) == 100


def test_identity_change_between_stat_and_open_is_refused(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    f = root / "a.py"
    f.write_text("x\n")
    other = root / "b.py"
    other.write_text("y\n")
    real_stat = os.stat

    def fake_stat(p, *a, **k):          # the file is replaced in the gap
        return real_stat(other) if str(p) == str(f) else real_stat(p, *a, **k)

    monkeypatch.setattr(fspolicy.os, "stat", fake_stat)
    with pytest.raises(PathRefused, match="changed between check and open"):
        fspolicy.open_checked(f, root)
