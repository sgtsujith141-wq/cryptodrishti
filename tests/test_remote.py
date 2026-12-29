"""Remote GitHub repository acquisition and scanning.

Every test is deterministic: GitHub is a fake transport and archives are built
in memory. Nothing here opens a socket except the tests that prove the
production transport refuses to.
"""

from __future__ import annotations

import io
import json
import os
import socket
import tarfile
import threading
from pathlib import Path

import pytest

from app import cbom, completeness, netpolicy, orchestrator, remote, report

from remotelab import (
    API, ARCHIVE, OWNER, REPO, SHA, FakeTransport, demo_entries, github_routes,
    json_response, make_tar, repo_meta, self_signed_pem,
)

URL = f"https://github.com/{OWNER}/{REPO}"


@pytest.fixture
def workdir(tmp_path):
    d = tmp_path / "remote-work"
    d.mkdir()
    return d


def _leftovers(workdir: Path) -> list[str]:
    return [p.name for p in workdir.iterdir()]


# --------------------------------------------------------------------------
# URL and revision validation
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url,owner,repo,ref", [
    (URL, OWNER, REPO, ""),
    (URL + ".git", OWNER, REPO, ""),
    (URL + "/", OWNER, REPO, ""),
    (f"https://www.github.com/{OWNER}/{REPO}", OWNER, REPO, ""),
    (f"https://GitHub.com/{OWNER}/{REPO}", OWNER, REPO, ""),
    (URL + "/tree/release/2.x", OWNER, REPO, "release/2.x"),
    (URL + "/commit/" + SHA, OWNER, REPO, SHA),
])
def test_valid_repository_urls(url, owner, repo, ref):
    parsed = remote.parse_repo_url(url)
    assert (parsed.owner, parsed.repo, parsed.ref) == (owner, repo, ref)
    assert parsed.url == f"https://github.com/{owner}/{repo}"


def test_explicit_ref_wins_over_url_ref():
    assert remote.parse_repo_url(URL + "/tree/main", "v1.2.3").ref == "v1.2.3"


@pytest.mark.parametrize("url", [
    "",
    f"http://github.com/{OWNER}/{REPO}",                 # plain HTTP
    f"git@github.com:{OWNER}/{REPO}.git",                 # SSH
    f"ssh://git@github.com/{OWNER}/{REPO}",
    f"git://github.com/{OWNER}/{REPO}",
    f"https://gitlab.com/{OWNER}/{REPO}",                 # another provider
    f"https://github.com.evil.example/{OWNER}/{REPO}",     # suffix trick
    f"https://evil.example/github.com/{OWNER}/{REPO}",
    f"https://user:ghp_secret@github.com/{OWNER}/{REPO}",  # credentials
    f"https://ghp_secret@github.com/{OWNER}/{REPO}",
    f"https://github.com:8443/{OWNER}/{REPO}",             # odd port
    f"https://github.com/{OWNER}/{REPO}?ref=main",         # query
    f"https://github.com/{OWNER}/{REPO}#readme",           # fragment
    f"https://github.com/{OWNER}",                         # no repository
    f"https://github.com/{OWNER}/{REPO}/blob/main/x.py",   # file link
    "https://github.com/-bad-/repo",                       # invalid owner
    "https://github.com/owner/..",                         # traversal as a name
    "https://github.com/owner/re%2e%2epo",                 # encoded
    f"https://github.com/{OWNER}/{REPO} extra",            # whitespace
    "https://github.com/" + "a" * 600,
    f"https://127.0.0.1/{OWNER}/{REPO}",                   # an address, not github
    f"https://[::1]/{OWNER}/{REPO}",
])
def test_invalid_repository_urls_are_refused(url):
    with pytest.raises(remote.RemoteError) as exc:
        remote.parse_repo_url(url)
    assert exc.value.kind == "invalid"


def test_credentials_are_refused_without_being_echoed():
    with pytest.raises(remote.RemoteError) as exc:
        remote.parse_repo_url(f"https://x:ghp_TOPSECRET@github.com/{OWNER}/{REPO}")
    assert "ghp_TOPSECRET" not in str(exc.value)
    assert "credentials" in str(exc.value)


@pytest.mark.parametrize("ref", ["../main", "a..b", "-rf", "/abs", "main/", "x.lock",
                                 "a//b", "has space", "semi;colon", "a" * 201, ".hidden",
                                 "ref@{1}", "back\\slash"])
def test_invalid_refs_are_refused(ref):
    with pytest.raises(remote.RemoteError):
        remote.validate_ref(ref)


@pytest.mark.parametrize("ref", ["main", "release/2.x", "v1.2.3", SHA, SHA[:7],
                                 "feature/PQC-41_hybrid+tls"])
def test_ordinary_refs_are_accepted(ref):
    assert remote.validate_ref(ref) == ref


# --------------------------------------------------------------------------
# Resolution to an exact commit
# --------------------------------------------------------------------------

def _resolve(routes, ref=""):
    t = FakeTransport(routes)
    res = remote.resolve(remote.RepoRef(OWNER, REPO, ref), t, remote.RemoteLimits(),
                         deadline=__import__("time").monotonic() + 30)
    return res, t


def test_default_branch_resolves_to_a_full_sha():
    res, t = _resolve(github_routes(b""))
    assert res.commit == SHA and res.ref_type == "default branch"
    assert res.requested_ref == "main"
    assert t.calls == [API, f"{API}/commits/main"]


def test_short_sha_resolves_and_is_recorded_as_a_commit():
    res, _ = _resolve(github_routes(b"", ref=SHA[:8]), ref=SHA[:8])
    assert res.commit == SHA and res.ref_type == "commit"


def test_tag_resolves_as_branch_or_tag():
    res, _ = _resolve(github_routes(b"", ref="v1.0.0"), ref="v1.0.0")
    assert res.ref_type == "branch or tag" and res.requested_ref == "v1.0.0"


def test_unavailable_repository_is_not_found():
    with pytest.raises(remote.RemoteError) as exc:
        _resolve({API: json_response({"message": "Not Found"}, 404)})
    assert exc.value.kind == "not_found"
    assert "public" in str(exc.value)


def test_unknown_revision_is_not_found():
    routes = {API: json_response(repo_meta()),
              f"{API}/commits/nope": json_response({"message": "No commit"}, 422)}
    with pytest.raises(remote.RemoteError) as exc:
        _resolve(routes, ref="nope")
    assert exc.value.kind == "not_found"


def test_private_repository_is_refused():
    with pytest.raises(remote.RemoteError) as exc:
        _resolve({API: json_response(repo_meta(private=True, visibility="private"))})
    assert "not public" in str(exc.value)


def test_rate_limit_is_reported_as_such():
    routes = {API: json_response({"message": "rate limit"}, 403,
                                 {"x-ratelimit-remaining": "0",
                                  "x-ratelimit-reset": "1893456000"})}
    with pytest.raises(remote.RemoteError) as exc:
        _resolve(routes)
    assert exc.value.kind == "rate_limited"
    assert "credentials" in str(exc.value)


def test_a_non_sha_answer_is_refused():
    routes = github_routes(b"")
    routes[f"{API}/commits/main"] = remote.Response(200, {}, b"<html>oops</html>")
    with pytest.raises(remote.RemoteError) as exc:
        _resolve(routes)
    assert exc.value.kind == "upstream"


def test_non_json_metadata_is_refused():
    with pytest.raises(remote.RemoteError):
        _resolve({API: remote.Response(200, {}, b"not json")})


# --------------------------------------------------------------------------
# Redirects
# --------------------------------------------------------------------------

def _redirect(to: str, status: int = 301) -> remote.Response:
    return remote.Response(status, {"location": to}, b"")


def test_redirect_within_the_allowlist_is_followed():
    moved = "https://api.github.com/repositories/42"
    routes = github_routes(b"")
    routes[API] = _redirect(moved)
    routes[moved] = json_response(repo_meta())
    res, t = _resolve(routes)
    assert res.commit == SHA and moved in t.calls


@pytest.mark.parametrize("target", [
    "https://evil.example/repo",
    "http://api.github.com/repos/x/y",                  # downgrade
    "https://169.254.169.254/latest/meta-data/",         # cloud metadata
    "https://127.0.0.1/",
    "https://api.github.com:8443/x",
    "https://user:pw@api.github.com/x",
    "file:///etc/passwd",
])
def test_unsafe_redirects_are_refused_before_any_request(target):
    routes = {API: _redirect(target)}
    t = FakeTransport(routes)
    with pytest.raises(remote.RemoteError) as exc:
        remote.resolve(remote.RepoRef(OWNER, REPO), t, remote.RemoteLimits(),
                       deadline=__import__("time").monotonic() + 30)
    assert exc.value.kind == "unsafe_redirect"
    assert t.calls == [API]               # the redirect target was never contacted


def test_redirect_loops_are_bounded():
    routes = {API: _redirect(API + "/a"), API + "/a": _redirect(API + "/b"),
              API + "/b": _redirect(API + "/c"), API + "/c": _redirect(API + "/d"),
              API + "/d": _redirect(API)}
    with pytest.raises(remote.RemoteError) as exc:
        _resolve(routes)
    assert exc.value.kind == "unsafe_redirect"


# --------------------------------------------------------------------------
# Download and extraction
# --------------------------------------------------------------------------

def _checkout(archive: bytes, workdir: Path, limits=None, **kw):
    t = FakeTransport(github_routes(archive))
    return remote.checkout(remote.RepoRef(OWNER, REPO), transport=t,
                           limits=limits, workdir=workdir, **kw), t


def test_snapshot_is_extracted_repository_relative_and_cleaned_up(workdir):
    cm, t = _checkout(make_tar(demo_entries()), workdir)
    with cm as snap:
        root = snap.root
        assert (root / "src" / "app.py").read_text().startswith("import hashlib")
        assert (root / "requirements.txt").exists()
        # The GitHub prefix directory is stripped.
        assert not any(p.name.startswith(OWNER) for p in root.iterdir())
        # Symlinks are never written; nothing is executable.
        assert not (root / "docs" / "link-to-app").exists()
        assert not os.access(root / "src" / "app.py", os.X_OK)
        assert snap.extract.excluded == {remote.EXCLUDED_SYMLINK: 1}
        assert snap.extract.submodules_declared == 1
        assert snap.resolution.commit == SHA
        assert len(snap.archive_sha256) == 64
        prov = snap.provenance()
        assert prov["executed_repository_code"] is False
        assert prov["followed_submodules"] is False
        assert prov["archive_url"] == ARCHIVE
    assert not root.exists()
    assert _leftovers(workdir) == []
    assert t.calls[-1] == ARCHIVE      # the archive of the resolved SHA, not a branch


def test_cleanup_happens_when_the_scan_fails(workdir):
    cm, _ = _checkout(make_tar(demo_entries()), workdir)
    with pytest.raises(RuntimeError):
        with cm as snap:
            assert snap.root.exists()
            raise RuntimeError("sensor exploded")
    assert _leftovers(workdir) == []


def test_oversized_download_is_refused_and_cleaned_up(workdir):
    big = make_tar([("blob.bin", "file", os.urandom(300_000))])
    cm, _ = _checkout(big, workdir, limits=remote.RemoteLimits(max_download_bytes=100_000))
    with pytest.raises(remote.RemoteError) as exc:
        with cm:
            pass
    assert exc.value.kind == "too_large"
    assert _leftovers(workdir) == []


@pytest.mark.parametrize("entries,needle", [
    ([("x/../../escape.txt", "file", "x")], "climbs"),
    ([("../escape.txt", "raw", "x")], "climbs"),
    ([("/etc/cron.d/evil", "raw", "x")], "absolute"),
    ([("C:/Windows/evil", "raw", "x")], "absolute"),
    ([("other-prefix/file.txt", "raw", "x")], "top-level"),
    ([("dir\\..\\evil", "file", "x")], "backslash"),
])
def test_unsafe_archive_entries_abort_the_whole_extraction(workdir, entries, needle):
    cm, _ = _checkout(make_tar([("ok.py", "file", "x=1\n")] + entries), workdir)
    with pytest.raises(remote.RemoteError) as exc:
        with cm:
            pass
    assert exc.value.kind == "unsafe_archive"
    assert needle in str(exc.value)
    assert _leftovers(workdir) == []
    assert not (workdir.parent / "escape.txt").exists()


def test_links_and_special_files_are_excluded_not_written(workdir):
    entries = [("real.py", "file", "x=1\n"),
               ("abs-link", "symlink", "/etc/passwd"),
               ("up-link", "symlink", "../../outside"),
               ("hard", "hardlink", "real.py"),
               ("pipe", "fifo")]
    cm, _ = _checkout(make_tar(entries), workdir)
    with cm as snap:
        names = sorted(p.name for p in snap.root.iterdir())
        assert names == ["real.py"]
        assert snap.extract.excluded == {remote.EXCLUDED_SYMLINK: 2,
                                         remote.EXCLUDED_HARDLINK: 1,
                                         remote.EXCLUDED_SPECIAL: 1}


def test_a_symlink_cannot_be_used_to_write_outside(workdir):
    # The classic two-step: a link to outside, then a file "through" it.
    entries = [("evil", "symlink", str(workdir.parent)),
               ("evil/pwned.txt", "file", "owned")]
    cm, _ = _checkout(make_tar(entries), workdir)
    with cm as snap:
        assert not (workdir.parent / "pwned.txt").exists()
        assert (snap.root / "evil").is_dir()          # a real directory, not a link
        assert not (snap.root / "evil").is_symlink()
    assert not (workdir.parent / "pwned.txt").exists()


@pytest.mark.parametrize("entries", [
    [("a", "file", "x"), ("a/b.py", "file", "y")],        # file, then a child of it
    [("a", "file", "x"), ("a", "dir")],                   # file, then a directory
    [("a", "dir"), ("a", "file", "x")],                   # directory, then a file
])
def test_conflicting_paths_are_skipped_and_counted_not_fatal(workdir, entries):
    cm, _ = _checkout(make_tar(entries + [("ok.py", "file", "z=1\n")]), workdir)
    with cm as snap:
        assert (snap.root / "ok.py").exists()
        assert snap.extract.not_inspected.get(remote.SKIPPED_DUPLICATE, 0) >= 1
    assert _leftovers(workdir) == []


def test_file_count_limit_truncates_and_says_so(workdir):
    entries = [(f"f{i}.py", "file", "x=1\n") for i in range(20)]
    cm, _ = _checkout(make_tar(entries), workdir, limits=remote.RemoteLimits(max_files=5))
    with cm as snap:
        assert snap.extract.files == 5
        assert "file-count limit" in snap.extract.truncated


def test_uncompressed_size_limit_stops_a_decompression_bomb(workdir):
    # Highly compressible: a small download that expands far past the limit.
    entries = [(f"zero{i}.bin", "file", b"\0" * 400_000) for i in range(10)]
    archive = make_tar(entries)
    assert len(archive) < 100_000
    cm, _ = _checkout(archive, workdir,
                      limits=remote.RemoteLimits(max_uncompressed_bytes=1_000_000))
    with cm as snap:
        assert snap.extract.bytes <= 1_000_000
        assert "uncompressed-size limit" in snap.extract.truncated


def test_per_file_limit_skips_and_counts(workdir):
    entries = [("big.bin", "file", b"x" * 5000), ("small.py", "file", "x=1\n")]
    cm, _ = _checkout(make_tar(entries), workdir,
                      limits=remote.RemoteLimits(max_file_bytes=1000))
    with cm as snap:
        assert not (snap.root / "big.bin").exists()
        assert snap.extract.not_inspected == {remote.SKIPPED_LARGE: 1}


def test_corrupt_archive_is_refused(workdir):
    good = make_tar(demo_entries())
    for bad in (b"definitely not gzip", good[: len(good) // 2]):
        cm, _ = _checkout(bad, workdir)
        with pytest.raises(remote.RemoteError) as exc:
            with cm:
                pass
        assert exc.value.kind == "unsafe_archive"
        assert _leftovers(workdir) == []


def test_concurrency_limit(monkeypatch, workdir):
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(remote, "_SLOTS", slots)
    slots.acquire()
    try:
        cm, t = _checkout(make_tar(demo_entries()), workdir)
        with pytest.raises(remote.RemoteError) as exc:
            with cm:
                pass
        assert exc.value.kind == "busy"
        assert t.calls == []          # refused before any request
    finally:
        slots.release()


# --------------------------------------------------------------------------
# The production transport: pinned, vetted, never relaxed
# --------------------------------------------------------------------------

def _fake_resolve(addresses):
    def fake(host, port, timeout):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, a) for a in addresses]
    return fake


@pytest.mark.parametrize("addresses", [
    ["127.0.0.1"], ["10.0.0.7"], ["169.254.169.254"], ["::1"],
    ["140.82.112.5", "192.168.1.1"],              # rebinding shape: mixed answers
])
def test_transport_refuses_internal_addresses_for_github_hosts(monkeypatch, addresses):
    monkeypatch.setattr(netpolicy, "_resolve", _fake_resolve(addresses))
    monkeypatch.setenv("CD_ALLOW_PRIVATE_TARGETS", "1")   # must NOT relax this path

    def no_connect(*a, **k):
        raise AssertionError("a refused destination must never be connected to")
    monkeypatch.setattr(netpolicy, "connect", no_connect)

    with pytest.raises(remote.RemoteError) as exc:
        remote.HttpsTransport().get(API, accept="*/*", max_bytes=1000,
                                    deadline=__import__("time").monotonic() + 5)
    assert exc.value.kind == "network"


def test_transport_refuses_hosts_off_the_allowlist():
    with pytest.raises(remote.RemoteError) as exc:
        remote.HttpsTransport().get("https://example.com/", accept="*/*",
                                    max_bytes=10, deadline=1e18)
    assert exc.value.kind == "unsafe_redirect"


class _FakeHTTPResponse:
    def __init__(self, status, headers, body):
        self.status, self._headers, self._body = status, headers, io.BytesIO(body)

    def getheaders(self):
        return list(self._headers.items())

    def read(self, n=-1):
        return self._body.read(n)


def _pinned(monkeypatch, status=200, headers=None, body=b""):
    sent = {}

    class FakeConn:
        def __init__(self, dest, timeout):
            sent["dest"] = dest

        def request(self, method, path, headers):
            sent.update(method=method, path=path, headers=headers)

        def getresponse(self):
            return _FakeHTTPResponse(status, headers or {}, body)

        def close(self):
            sent["closed"] = True

    monkeypatch.setattr(netpolicy, "_resolve", _fake_resolve(["140.82.112.5"]))
    monkeypatch.setattr(remote, "_PinnedHTTPSConnection", FakeConn)
    return sent


def test_transport_connects_to_the_vetted_address_and_sends_no_credentials(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_never_be_sent")
    sent = _pinned(monkeypatch, body=b"ok")
    resp = remote.HttpsTransport().get(API, accept="application/json",
                                       max_bytes=100, deadline=1e18)
    assert resp.body == b"ok"
    assert sent["dest"].addresses == ("140.82.112.5",)
    assert sent["dest"].host == "api.github.com"
    assert "Authorization" not in sent["headers"]
    assert "ghp_" not in json.dumps(sent["headers"])
    assert sent["closed"]


def test_transport_enforces_declared_and_actual_size(monkeypatch):
    _pinned(monkeypatch, headers={"Content-Length": "999999"}, body=b"x")
    with pytest.raises(remote.RemoteError) as exc:
        remote.HttpsTransport().get(ARCHIVE, accept="*/*", max_bytes=1000, deadline=1e18)
    assert exc.value.kind == "too_large"

    _pinned(monkeypatch, body=b"x" * 5000)        # no length header, too long anyway
    with pytest.raises(remote.RemoteError) as exc:
        remote.HttpsTransport().get(ARCHIVE, accept="*/*", max_bytes=1000,
                                    deadline=1e18, sink=lambda c: None)
    assert exc.value.kind == "too_large"


def test_transport_returns_redirects_unfollowed(monkeypatch):
    _pinned(monkeypatch, status=302, headers={"Location": "https://evil.example/"})
    resp = remote.HttpsTransport().get(API, accept="*/*", max_bytes=100, deadline=1e18)
    assert resp.status == 302 and resp.headers["location"] == "https://evil.example/"


def test_transport_reports_connection_failures(monkeypatch):
    monkeypatch.setattr(netpolicy, "_resolve", _fake_resolve(["140.82.112.5"]))

    def refused(dest, timeout):
        raise ConnectionRefusedError(61, "Connection refused")
    monkeypatch.setattr(netpolicy, "connect", refused)
    with pytest.raises(remote.RemoteError) as exc:
        remote.HttpsTransport().get(API, accept="*/*", max_bytes=100, deadline=1e18)
    assert exc.value.kind == "network"


# --------------------------------------------------------------------------
# The full pipeline over a remote snapshot
# --------------------------------------------------------------------------

def _scan(archive=None, cert_pem=None, routes=None, **kw):
    archive = archive if archive is not None else make_tar(demo_entries(cert_pem))
    t = FakeTransport(routes or github_routes(archive))
    result = orchestrator.scan_github(URL, transport=t, time_budget=60, **kw)
    return result, t


@pytest.mark.usefixtures("broad_rules")
def test_remote_scan_runs_the_full_pipeline_with_provenance():
    pem, _ = self_signed_pem()
    result, _ = _scan(cert_pem=pem)
    stats = result.stats

    assert result.target.kind == "github"
    assert result.target.value == URL
    assert result.target.label == f"{OWNER}/{REPO}"
    repo = stats["repository"]
    assert repo["commit"] == SHA and repo["url"] == URL
    assert repo["ref_type"] == "default branch"
    assert stats["scan_request"]["resolved_commit"] == SHA

    # The whole sensor array ran, not a source-only scanner.
    assert {"source", "dependency", "certificate", "config", "binary"} <= set(
        stats["sensors_run"])
    algorithms = {f.algorithm for f in result.findings}
    assert {"md5"} <= algorithms
    assert any(f.scanner == "certificate" for f in result.findings)
    assert any(f.scanner == "dependency" for f in result.findings)

    # Locations are repository-relative and the temporary root is gone.
    locations = {e.location for f in result.findings for e in f.evidence}
    assert "src/app.py" in locations
    blob = json.dumps(stats) + json.dumps([f.to_dict() for f in result.findings])
    assert "cryptodrishti-remote-" not in blob
    assert stats["scan_root"] == f"{URL}@{SHA}"
    assert result.duration >= stats["repository"]["fetch_seconds"]

    for f in result.findings:
        assert f.extra["evidence_domain"] == "repository"
        assert f.extra["provenance"] == {"repository": URL, "commit": SHA}

    # Exclusions by design keep the scan COMPLETE but are visible.
    block = stats["completeness"]
    assert block["state"] == completeness.COMPLETE, block
    assert "repository: " + remote.EXCLUDED_SYMLINK in block["exclusions"]
    assert any("submodule" in k for k in block["exclusions"])


def test_remote_provenance_reaches_cbom_and_report():
    result, _ = _scan()
    doc = cbom.build(result)
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert props["repository:commit"] == SHA
    assert props["repository:url"] == URL
    assert props["repository:executedCode"] == "false"
    assert props["scan:targetKind"] == "github"
    assert SHA in doc["metadata"]["component"]["description"]
    comp_props = [{p["name"]: p["value"] for p in c.get("properties", [])}
                  for c in doc["components"]]
    assert all(p.get("provenance:commit") == SHA for p in comp_props)
    assert all(p.get("evidence:domain") == "repository" for p in comp_props)
    ok, problems = cbom.validate(doc)
    assert ok, problems

    html = report.build(result)
    assert SHA in html and URL in html
    assert "No repository code was executed" in html


def test_remote_scan_is_stable_across_runs():
    a, _ = _scan()
    b, _ = _scan()
    assert sorted(f.id for f in a.findings) == sorted(f.id for f in b.findings)
    assert ({(e.location, e.line) for f in a.findings for e in f.evidence}
            == {(e.location, e.line) for f in b.findings for e in f.evidence})
    assert a.stats["repository"]["archive_sha256"] == b.stats["repository"]["archive_sha256"]


def test_remote_and_local_scans_of_the_same_tree_agree(tmp_path):
    """Same files, same pipeline: the inventory must not depend on where they came from."""
    pem, _ = self_signed_pem()
    remote_result, _ = _scan(cert_pem=pem)

    local = tmp_path / "same-tree"
    (local / "src").mkdir(parents=True)
    (local / "src" / "app.py").write_text(
        __import__("remotelab").SOURCE)
    (local / "requirements.txt").write_text("cryptography==41.0.0\n")
    (local / "deploy").mkdir()
    (local / "deploy" / "server.pem").write_bytes(pem)
    (local / ".gitmodules").write_text('[submodule "vendor/lib"]\n')
    local_result = orchestrator.scan_target(local, time_budget=60)

    def inventory(r):
        return sorted((f.algorithm, f.scanner, f.rule_id, f.primary_location)
                      for f in r.findings)
    assert inventory(remote_result) == inventory(local_result)


def test_truncated_snapshot_makes_the_scan_partial():
    entries = [(f"f{i}.py", "file", "import hashlib\nhashlib.md5(b'x')\n")
               for i in range(10)]
    result, _ = _scan(archive=make_tar(entries),
                      limits=remote.RemoteLimits(max_files=3))
    block = result.stats["completeness"]
    assert block["state"] == completeness.PARTIAL
    assert any("repository snapshot truncated" in r for r in block["reasons"])


def test_remote_scan_with_an_unavailable_repository_raises_and_leaves_nothing(tmp_path):
    with pytest.raises(remote.RemoteError) as exc:
        _scan(routes={API: json_response({"message": "Not Found"}, 404)})
    assert exc.value.kind == "not_found"


def test_requested_ref_is_carried_through():
    archive = make_tar(demo_entries())
    result, t = _scan(routes=github_routes(archive, ref="v2.0"), ref="v2.0")
    assert result.stats["repository"]["requested_ref"] == "v2.0"
    assert result.stats["scan_request"]["requested_ref"] == "v2.0"
    assert f"{API}/commits/v2.0" in t.calls


def test_repository_code_is_never_executed(monkeypatch):
    """A setup.py, a Makefile and a conftest that would leave a trace if run."""
    import subprocess
    marker = Path(__import__("tempfile").gettempdir()) / "cd-remote-executed-marker"
    marker.unlink(missing_ok=True)
    payload = f"open({str(marker)!r}, 'w').write('ran')\n"
    entries = [("setup.py", "file", payload), ("conftest.py", "file", payload),
               ("pkg/__init__.py", "file", payload),
               ("Makefile", "file", f"all:\n\ttouch {marker}\n"),
               ("install.sh", "file", f"#!/bin/sh\ntouch {marker}\n")]

    calls = []
    real_run = subprocess.run

    def guarded_run(cmd, *a, **k):
        calls.append(cmd)
        # The network sensor's OpenSSL lookup is the only subprocess the tool
        # ever starts, and it is never given a path inside a snapshot.
        assert "cryptodrishti-remote-" not in " ".join(map(str, cmd))
        return real_run(cmd, *a, **k)
    monkeypatch.setattr(subprocess, "run", guarded_run)

    _scan(archive=make_tar(entries))
    assert not marker.exists()
