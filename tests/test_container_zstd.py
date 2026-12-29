"""zstd container layers (C3): decoded when possible, bounded, never silent."""

from __future__ import annotations

import pytest

from app import completeness, container, orchestrator
from app.scanners import container as sensor

import imagelab as L

ZSTD = "application/vnd.oci.image.layer.v1.tar+zstd"
CODE = b"import hashlib\nhashlib.md5(b'x')\n"


def _image(tmp_path, layer: bytes, name="z.tar"):
    b = L.OCIBuilder()
    b.add_image([layer], tag="z:1", layer_media=ZSTD)
    return b.write_tar(tmp_path / name)


def _zstd(raw: bytes) -> bytes:
    zstandard = pytest.importorskip("zstandard")
    return zstandard.ZstdCompressor(level=3).compress(raw)


@pytest.mark.usefixtures("broad_rules")
def test_zstd_layer_is_decoded_and_scanned(tmp_path):
    archive = _image(tmp_path, _zstd(L.tar_bytes([("app/main.py", CODE)])))
    findings, stats = sensor.scan(archive)
    assert any(f.algorithm == "md5" for f in findings)
    assert not stats["container_archive_stats"].get("refused")
    r = orchestrator.scan_image(archive, time_budget=60)
    assert completeness.state_of(r.stats) == completeness.COMPLETE


def test_zstd_bomb_is_stopped_at_the_budget(tmp_path, monkeypatch):
    # 64 MB of zeros compresses to a few kB. The member is far over the
    # per-file limit, so the tar reader would skip it -- by decompressing it.
    # The decoder's own cap must stop that.
    big = L.tar_bytes([("bomb.bin", b"\0" * (64 << 20))])
    archive = _image(tmp_path, _zstd(big))
    limits = container.ArchiveLimits(max_total_bytes=8 << 20, max_member_bytes=1 << 20)
    findings, stats = sensor.scan(archive, limits=limits)
    st = stats["container_archive_stats"]
    assert any(r.startswith("zstd layer decompressed past") for r in st["refused"]), st
    assert st.get("truncated")


def test_corrupt_zstd_stream_is_refused_by_name(tmp_path):
    pytest.importorskip("zstandard")
    archive = _image(tmp_path, b"\x28\xb5\x2f\xfd" + b"garbage" * 20)
    findings, stats = sensor.scan(archive)
    assert findings == []
    assert any("zstd" in r for r in stats["container_archive_stats"]["refused"])


def test_without_a_decoder_the_layer_is_refused_and_the_scan_partial(tmp_path, monkeypatch):
    archive = _image(tmp_path, b"(not decoded)")
    monkeypatch.setattr(container, "_zstd_backend", lambda: "")
    r = orchestrator.scan_image(archive, time_budget=60)
    assert completeness.state_of(r.stats) != completeness.COMPLETE
    refused = r.stats["container_archive_stats"]["refused"]
    assert any("zstd" in k for k in refused)
