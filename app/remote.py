"""Remote repository acquisition: public GitHub over HTTPS, and nothing else.

A remote repository is not scanned remotely. It is turned into an ordinary
directory -- one exact commit, downloaded once, extracted under a strict
policy into a private temporary directory -- and that directory is handed to
the same pipeline a local scan uses. There is no second scanner to drift.

What this module will and will not do
-------------------------------------

* **One provider, one transport.** ``https://github.com/<owner>/<repo>``
  only. No other host, no plain HTTP, no SSH, no ``git://``, and no
  credentials: a URL carrying a user name or password is refused rather than
  stripped, and no ``Authorization`` header is ever sent. Only public
  repositories are reachable, which is the stated scope.

* **Two destinations, pinned.** Requests go to ``api.github.com`` (to resolve
  the revision) and ``codeload.github.com`` (to fetch the archive), and to
  nothing else. Each hostname passes through :mod:`app.netpolicy` -- resolved
  once, every address vetted, the connection made to the vetted literal
  address -- so DNS rebinding cannot turn the download into a request to an
  internal service. The private-network relaxation that the TLS sensor
  honours (``CD_ALLOW_PRIVATE_TARGETS``) is deliberately *not* honoured here.
  TLS is verified against the system trust store with hostname checking on.

* **Redirects are re-vetted, not followed blindly.** A redirect is accepted
  only to HTTPS on an allowlisted host, up to a small fixed count.

* **An exact commit, always.** A branch, tag or short SHA is resolved to a
  40-character commit SHA before anything is downloaded, and the archive
  requested is the archive *of that SHA*. The scan therefore describes one
  immutable revision, and saying which one is part of the result.

* **Bytes are never executed.** The archive is read as data. Nothing in it is
  run, imported, installed or built; submodules are not followed (GitHub's
  archives do not contain them, and their declaration is reported).

* **Extraction is an allowlist, not a filter.** Regular files and directories
  are written; symbolic links, hard links, devices and FIFOs are not. Any
  member whose path is absolute, climbs with ``..``, or does not sit under
  the archive's single top-level directory aborts the whole extraction,
  because a GitHub-generated archive never contains one and an archive that
  does is not the archive we asked for. Files are created exclusively, with
  ``O_NOFOLLOW`` and no execute bits.

* **Everything is bounded.** Download size, total uncompressed size, file
  count, per-file size, path length and depth, wall-clock time and the number
  of concurrent downloads all have limits (see :class:`RemoteLimits`). A limit
  reached during extraction ends extraction cleanly and is reported, so the
  scan is marked PARTIAL instead of silently describing part of a tree.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import tarfile
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator, Optional, Protocol
from urllib.parse import quote, urljoin, urlsplit

from . import config, netpolicy
from .netpolicy import DestinationRefused, NetPolicy

PROVIDER = "github"

# The web host an operator pastes, and the only hosts a request may reach.
GITHUB_WEB_HOSTS = frozenset({"github.com", "www.github.com"})
API_HOST = "api.github.com"
ARCHIVE_HOST = "codeload.github.com"
ALLOWED_HOSTS = frozenset({API_HOST, ARCHIVE_HOST})

# GitHub's own naming rules, slightly tightened. An owner is 1-39 characters
# of alphanumerics and single hyphens; a repository name is 1-100 characters
# of alphanumerics, '.', '_' and '-'. Anything outside them is refused before
# it can be spliced into a request path.
_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
# A conservative subset of git's ref grammar: enough for every ordinary
# branch, tag and SHA, and nothing that could be read as a path trick.
_REF = re.compile(r"^[A-Za-z0-9._/+-]{1,200}$")
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_HEX = re.compile(r"^[0-9a-fA-F]{7,40}$")

_REDIRECTS = {301, 302, 303, 307, 308}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


@dataclass
class RemoteLimits:
    """Bounds on one remote acquisition. All are enforced, none are advisory."""

    max_download_bytes: int = field(default_factory=lambda: _env_int(
        "CD_REMOTE_MAX_DOWNLOAD_MB", 100) * 1024 * 1024)
    max_uncompressed_bytes: int = field(default_factory=lambda: _env_int(
        "CD_REMOTE_MAX_UNCOMPRESSED_MB", 512) * 1024 * 1024)
    max_files: int = field(default_factory=lambda: _env_int(
        "CD_REMOTE_MAX_FILES", 50_000))
    max_file_bytes: int = config.MAX_BINARY_BYTES
    max_path_length: int = 1024
    max_depth: int = 64
    # Whole acquisition: resolve, download and extract.
    timeout_seconds: float = field(default_factory=lambda: float(_env_int(
        "CD_REMOTE_TIMEOUT", 180)))
    # Any single socket operation.
    io_timeout: float = 20.0
    max_api_bytes: int = 1024 * 1024
    max_redirects: int = 3

    def describe(self) -> dict[str, Any]:
        return {
            "max_download_bytes": self.max_download_bytes,
            "max_uncompressed_bytes": self.max_uncompressed_bytes,
            "max_files": self.max_files,
            "max_file_bytes": self.max_file_bytes,
            "timeout_seconds": self.timeout_seconds,
            "allowed_hosts": sorted(ALLOWED_HOSTS),
            "max_concurrent": MAX_CONCURRENT,
        }


MAX_CONCURRENT = max(1, _env_int("CD_REMOTE_MAX_CONCURRENT", 2))
_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT)


class RemoteError(ValueError):
    """A remote acquisition failed or was refused. The message is operator-facing.

    ``kind`` is a stable machine-readable category: ``invalid``,
    ``not_found``, ``rate_limited``, ``too_large``, ``unsafe_archive``,
    ``unsafe_redirect``, ``network``, ``timeout``, ``busy`` or ``upstream``.
    """

    def __init__(self, message: str, kind: str = "upstream"):
        super().__init__(message)
        self.kind = kind


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RepoRef:
    """A validated public GitHub repository and an optional requested revision."""

    owner: str
    repo: str
    ref: str = ""

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


def validate_ref(ref: str) -> str:
    """Return ``ref`` stripped, or raise. Empty means the default branch."""
    ref = (ref or "").strip()
    if not ref:
        return ""
    if not _REF.match(ref):
        raise RemoteError(
            "The branch, tag or commit may contain only letters, digits and "
            "'. _ / + -', up to 200 characters.", "invalid")
    if (".." in ref or "//" in ref or ref.startswith(("/", "-", "."))
            or ref.endswith(("/", ".", ".lock"))):
        raise RemoteError(f"{ref!r} is not a valid branch, tag or commit name.",
                          "invalid")
    return ref


def parse_repo_url(url: str, ref: str = "") -> RepoRef:
    """Validate an operator-supplied repository URL. Refuses anything unusual.

    Accepts ``https://github.com/<owner>/<repo>``, with an optional ``.git``
    suffix, a trailing slash, or a ``/tree/<ref>`` path as GitHub's own web
    links have. An explicit ``ref`` argument wins over one in the URL.
    """
    text = (url or "").strip()
    if not text:
        raise RemoteError("A GitHub repository URL is required.", "invalid")
    if len(text) > 512:
        raise RemoteError("Repository URL exceeds 512 characters.", "invalid")
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in text):
        raise RemoteError("Repository URL contains whitespace or control characters.",
                          "invalid")
    if text.startswith("git@") or "://" not in text:
        raise RemoteError(
            "Give the repository as an HTTPS URL, for example "
            "https://github.com/owner/repository.", "invalid")

    parts = urlsplit(text)
    if parts.scheme.lower() != "https":
        raise RemoteError(
            f"Only HTTPS repository URLs are supported; got {parts.scheme or 'none'}://.",
            "invalid")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        # Refused, not stripped: an operator who pasted a token into a URL
        # should be told, and the token must not reach a log either way.
        raise RemoteError(
            "Repository URLs must not contain credentials. Only public repositories "
            "are supported, and no GitHub credentials are collected.", "invalid")
    try:
        port = parts.port
    except ValueError:
        raise RemoteError("Repository URL has an invalid port.", "invalid")
    host = (parts.hostname or "").lower().rstrip(".")
    if host not in GITHUB_WEB_HOSTS or port not in (None, 443):
        raise RemoteError(
            f"Only public repositories on github.com are supported; {host or 'no host'} "
            f"is not github.com.", "invalid")
    if parts.query or parts.fragment:
        raise RemoteError("Repository URL must not carry a query string or fragment.",
                          "invalid")

    segments = [s for s in parts.path.split("/") if s]
    if len(segments) < 2:
        raise RemoteError("Repository URL must name an owner and a repository: "
                          "https://github.com/owner/repository.", "invalid")
    owner, repo = segments[0], segments[1]
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    url_ref = ""
    rest = segments[2:]
    if rest:
        if rest[0] in ("tree", "commit") and len(rest) >= 2:
            url_ref = "/".join(rest[1:])
        else:
            raise RemoteError(
                "Repository URL has an unexpected path after the repository name. "
                "Use https://github.com/owner/repository and give the branch, tag or "
                "commit separately.", "invalid")
    if not _OWNER.match(owner):
        raise RemoteError(f"{owner!r} is not a valid GitHub owner name.", "invalid")
    if not _REPO.match(repo) or repo in (".", ".."):
        raise RemoteError(f"{repo!r} is not a valid GitHub repository name.", "invalid")

    chosen = validate_ref(ref) if (ref or "").strip() else validate_ref(url_ref)
    return RepoRef(owner=owner, repo=repo, ref=chosen)


# --------------------------------------------------------------------------
# Transport
#
# Abstracted so tests can supply deterministic responses without a network.
# The production transport is the only thing that opens a socket.
# --------------------------------------------------------------------------

@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes = b""


class Transport(Protocol):
    def get(self, url: str, *, accept: str, max_bytes: int, deadline: float,
            sink: Optional[Callable[[bytes], None]] = None) -> Response: ...


def _check_url(url: str) -> tuple[str, str]:
    """(host, path-with-query) for a URL this module may request, or raise."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in ALLOWED_HOSTS:
        raise RemoteError(f"Refusing to contact {parts.scheme}://{host or '?'}: only "
                          f"{', '.join(sorted(ALLOWED_HOSTS))} over HTTPS are permitted.",
                          "unsafe_redirect")
    if parts.username or parts.password:
        raise RemoteError("Refusing a URL that carries credentials.", "unsafe_redirect")
    try:
        port = parts.port
    except ValueError:
        port = -1
    if port not in (None, 443):
        raise RemoteError(f"Refusing to contact {host} on port {port}.", "unsafe_redirect")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, path


_NET_POLICY = NetPolicy(allowed_ports=frozenset({443}), allowed_hosts=ALLOWED_HOSTS,
                        allow_private=False, max_endpoints=2)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection to an address that has already passed policy.

    ``http.client`` would resolve the hostname itself at connect time, which
    reopens the rebinding window ``netpolicy`` exists to close. This connects
    to the vetted literal address and uses the hostname for SNI and
    certificate verification only.
    """

    def __init__(self, dest: netpolicy.Destination, timeout: float):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(dest.host, 443, timeout=timeout, context=ctx)
        self._dest = dest
        self._ctx = ctx

    def connect(self) -> None:  # noqa: D401 - http.client hook
        raw = netpolicy.connect(self._dest, self.timeout)
        try:
            self.sock = self._ctx.wrap_socket(raw, server_hostname=self._dest.host)
        except Exception:
            raw.close()
            raise


class HttpsTransport:
    """The production transport. Every request is vetted and pinned."""

    def __init__(self, policy: NetPolicy = _NET_POLICY, io_timeout: float = 20.0):
        self.policy = policy
        self.io_timeout = io_timeout

    def get(self, url: str, *, accept: str, max_bytes: int, deadline: float,
            sink: Optional[Callable[[bytes], None]] = None) -> Response:
        host, path = _check_url(url)
        try:
            dest = netpolicy.vet(f"{host}:443", self.policy)
        except DestinationRefused as exc:
            raise RemoteError(f"Destination refused by network policy: {exc}", "network")

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RemoteError("Remote acquisition timed out.", "timeout")
        conn = _PinnedHTTPSConnection(dest, timeout=min(self.io_timeout, remaining))
        try:
            conn.request("GET", path, headers={
                # Generic on purpose: nothing identifying the operator.
                "User-Agent": f"{config.PRODUCT_NAME}/{config.PRODUCT_VERSION}",
                "Accept": accept,
                "Accept-Encoding": "identity",
                "Connection": "close",
            })
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in _REDIRECTS or resp.status >= 400:
                # Status and headers are all a redirect or an error needs; the
                # body is read only a little, and never logged.
                body = resp.read(min(max_bytes, 64 * 1024))
                return Response(resp.status, headers, body)

            declared = headers.get("content-length", "")
            if declared.isdigit() and int(declared) > max_bytes:
                raise RemoteError(
                    f"Response of {int(declared):,} bytes exceeds the "
                    f"{max_bytes:,}-byte limit.", "too_large")

            buf = bytearray()
            total = 0
            while True:
                if time.monotonic() > deadline:
                    raise RemoteError("Remote acquisition timed out.", "timeout")
                chunk = resp.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RemoteError(
                        f"Download exceeds the {max_bytes:,}-byte limit; refused.",
                        "too_large")
                if sink is not None:
                    sink(chunk)
                else:
                    buf.extend(chunk)
            return Response(resp.status, headers, bytes(buf))
        except RemoteError:
            raise
        except ssl.SSLCertVerificationError as exc:
            raise RemoteError(f"TLS certificate verification failed for {host}: "
                              f"{exc.verify_message or exc}", "network")
        except (OSError, http.client.HTTPException) as exc:
            if isinstance(exc, TimeoutError) or "timed out" in str(exc):
                raise RemoteError(f"Connection to {host} timed out.", "timeout")
            raise RemoteError(f"Could not reach {host}: {type(exc).__name__}: {exc}",
                              "network")
        finally:
            conn.close()


def _get(transport: Transport, url: str, *, accept: str, max_bytes: int,
         deadline: float, max_redirects: int,
         sink: Optional[Callable[[bytes], None]] = None) -> Response:
    """GET with redirects re-vetted at every hop."""
    for _ in range(max_redirects + 1):
        _check_url(url)
        resp = transport.get(url, accept=accept, max_bytes=max_bytes,
                             deadline=deadline, sink=sink)
        if resp.status not in _REDIRECTS:
            return resp
        location = resp.headers.get("location", "")
        if not location:
            raise RemoteError("Redirect without a destination.", "upstream")
        url = urljoin(url, location)
        _check_url(url)        # raises unsafe_redirect for anything off the allowlist
    raise RemoteError(f"More than {max_redirects} redirects; refused.", "unsafe_redirect")


def _api_error(resp: Response, what: str) -> RemoteError:
    remaining = resp.headers.get("x-ratelimit-remaining")
    if resp.status in (403, 429) and (remaining == "0" or resp.status == 429):
        reset = resp.headers.get("x-ratelimit-reset", "")
        when = ""
        if reset.isdigit():
            when = " Try again after " + time.strftime(
                "%H:%M UTC", time.gmtime(int(reset))) + "."
        return RemoteError(
            "GitHub's unauthenticated API rate limit has been reached. This tool "
            "does not use GitHub credentials, so it must wait." + when, "rate_limited")
    if resp.status == 404:
        return RemoteError(
            f"{what} was not found. It may not exist, or it may be private: only "
            f"public repositories are supported.", "not_found")
    if resp.status == 422:
        return RemoteError(f"{what} was not found.", "not_found")
    if resp.status == 451:
        return RemoteError(f"{what} is unavailable for legal reasons.", "not_found")
    return RemoteError(f"GitHub answered HTTP {resp.status} for {what}.", "upstream")


# --------------------------------------------------------------------------
# Resolution
# --------------------------------------------------------------------------

@dataclass
class Resolution:
    owner: str
    repo: str
    requested_ref: str
    ref_type: str
    commit: str
    default_branch: str

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


def resolve(ref: RepoRef, transport: Transport, limits: RemoteLimits,
            deadline: float) -> Resolution:
    """Resolve a repository and revision to one exact commit SHA."""
    base = f"https://{API_HOST}/repos/{quote(ref.owner)}/{quote(ref.repo)}"
    resp = _get(transport, base, accept="application/vnd.github+json",
                max_bytes=limits.max_api_bytes, deadline=deadline,
                max_redirects=limits.max_redirects)
    if resp.status != 200:
        raise _api_error(resp, f"Repository {ref.full_name}")
    try:
        meta = json.loads(resp.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RemoteError("GitHub returned repository metadata that is not JSON.",
                          "upstream")
    if not isinstance(meta, dict):
        raise RemoteError("GitHub returned unexpected repository metadata.", "upstream")
    if meta.get("private") is True or meta.get("visibility") not in (None, "public"):
        raise RemoteError(f"{ref.full_name} is not public; only public repositories "
                          f"are supported.", "not_found")

    # Canonical capitalisation comes from GitHub, but only if it still passes
    # the same validation the operator's input did.
    owner, repo = ref.owner, ref.repo
    full = meta.get("full_name")
    if isinstance(full, str) and full.count("/") == 1:
        o, r = full.split("/")
        if _OWNER.match(o) and _REPO.match(r):
            owner, repo = o, r

    default_branch = meta.get("default_branch") or ""
    if not isinstance(default_branch, str) or (default_branch
                                               and not _REF.match(default_branch)):
        default_branch = ""
    wanted = ref.ref or default_branch
    if not wanted:
        raise RemoteError(f"{ref.full_name} has no default branch; name a revision.",
                          "not_found")

    sha_url = (f"https://{API_HOST}/repos/{quote(owner)}/{quote(repo)}/commits/"
               f"{quote(wanted, safe='/')}")
    resp = _get(transport, sha_url, accept="application/vnd.github.sha",
                max_bytes=4096, deadline=deadline, max_redirects=limits.max_redirects)
    if resp.status != 200:
        raise _api_error(resp, f"Revision {wanted!r} of {owner}/{repo}")
    sha = resp.body.decode("ascii", "replace").strip().lower()
    if not _FULL_SHA.match(sha):
        raise RemoteError("GitHub did not return a commit SHA for that revision.",
                          "upstream")

    if not ref.ref:
        ref_type = "default branch"
    elif _HEX.match(ref.ref) and sha.startswith(ref.ref.lower()):
        ref_type = "commit"
    else:
        ref_type = "branch or tag"
    return Resolution(owner=owner, repo=repo, requested_ref=ref.ref or default_branch,
                      ref_type=ref_type, commit=sha, default_branch=default_branch)


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------

# Reasons that are exclusions by design: the policy never writes these, and
# what they point at is either inside the snapshot already or not part of it.
EXCLUDED_SYMLINK = "symbolic link, not extracted by policy"
EXCLUDED_HARDLINK = "hard link, not extracted by policy"
EXCLUDED_SPECIAL = "device, FIFO or special entry, not extracted by policy"

# Reasons that mean a supported file in the snapshot was not inspected.
SKIPPED_LARGE = "file larger than the per-file extraction limit"
SKIPPED_DUPLICATE = ("duplicate path in archive (for example, names that differ "
                     "only by letter case on this filesystem)")
SKIPPED_NAME = "path too long, too deep, or not representable on this filesystem"


@dataclass
class ExtractStats:
    files: int = 0
    directories: int = 0
    bytes: int = 0
    excluded: dict[str, int] = field(default_factory=dict)
    not_inspected: dict[str, int] = field(default_factory=dict)
    truncated: Optional[str] = None
    submodules_declared: int = 0

    def _bump(self, bucket: dict[str, int], reason: str) -> None:
        bucket[reason] = bucket.get(reason, 0) + 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_extracted": self.files, "directories": self.directories,
            "bytes_extracted": self.bytes, "excluded": dict(self.excluded),
            "not_inspected": dict(self.not_inspected), "truncated": self.truncated,
            "submodules_declared": self.submodules_declared,
        }


def _unsafe(msg: str) -> RemoteError:
    return RemoteError(f"Unsafe repository archive refused: {msg}", "unsafe_archive")


def _member_parts(name: str) -> list[str]:
    """Split a member path, refusing every escape form."""
    if "\x00" in name:
        raise _unsafe("an entry name contains a NUL byte")
    if "\\" in name:
        # Legal in a POSIX name but a traversal on Windows, and GitHub never
        # emits one. Refusing is cheaper than reasoning about it.
        raise _unsafe(f"an entry name contains a backslash: {name[:120]!r}")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise _unsafe(f"an entry has an absolute path: {name[:120]!r}")
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    if ".." in parts:
        raise _unsafe(f"an entry climbs out of the archive: {name[:120]!r}")
    return parts


def extract(archive: Path, dest: Path, limits: RemoteLimits, deadline: float,
            on_progress: Optional[Callable[[int, int], None]] = None) -> ExtractStats:
    """Extract a GitHub tarball into ``dest`` under the allowlist policy.

    The archive's single top-level directory (``owner-repo-sha/``) is
    stripped, so ``dest`` becomes the repository root and every location the
    sensors record is repository-relative.
    """
    stats = ExtractStats()
    dest_real = os.path.realpath(dest)
    prefix: Optional[str] = None
    members_seen = 0

    try:
        tf = tarfile.open(archive, mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise RemoteError(f"Downloaded archive could not be opened: {exc}",
                          "unsafe_archive")

    with tf:
        try:
            for member in tf:
                members_seen += 1
                if time.monotonic() > deadline:
                    stats.truncated = "time limit reached during extraction"
                    break
                if members_seen > limits.max_files * 2 + 1000:
                    # Bounds the walk over entries we would skip anyway.
                    stats.truncated = (f"archive has more than "
                                       f"{limits.max_files * 2 + 1000:,} entries")
                    break

                if member.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                    continue
                parts = _member_parts(member.name)
                if not parts:
                    continue
                if prefix is None:
                    prefix = parts[0]
                if parts[0] != prefix:
                    raise _unsafe("entries do not share one top-level directory")
                rel = parts[1:]
                if not rel:
                    continue

                if member.issym():
                    stats._bump(stats.excluded, EXCLUDED_SYMLINK)
                    continue
                if member.islnk():
                    stats._bump(stats.excluded, EXCLUDED_HARDLINK)
                    continue
                if not (member.isreg() or member.isdir()):
                    stats._bump(stats.excluded, EXCLUDED_SPECIAL)
                    continue

                rel_text = "/".join(rel)
                if (len(rel_text) > limits.max_path_length or len(rel) > limits.max_depth
                        or any(len(p.encode("utf-8", "surrogateescape")) > 255
                               for p in rel)):
                    stats._bump(stats.not_inspected, SKIPPED_NAME)
                    continue

                target = os.path.join(dest_real, *rel)
                # Belt and braces: with no links written, nothing can resolve
                # outside, but the check costs nothing.
                if os.path.commonpath([dest_real, os.path.realpath(
                        os.path.dirname(target))]) != dest_real:
                    raise _unsafe(f"an entry resolves outside the snapshot: {rel_text!r}")

                if member.isdir():
                    try:
                        os.makedirs(target, mode=0o755, exist_ok=True)
                    except OSError:
                        # A file already occupies this name (or a parent of
                        # it): the archive names one path twice.
                        stats._bump(stats.not_inspected, SKIPPED_DUPLICATE)
                        continue
                    stats.directories += 1
                    continue

                if stats.files >= limits.max_files:
                    stats.truncated = (f"file-count limit reached: {limits.max_files:,} "
                                       f"files extracted, the rest were not")
                    break
                if member.size > limits.max_file_bytes:
                    stats._bump(stats.not_inspected, SKIPPED_LARGE)
                    continue
                if stats.bytes + member.size > limits.max_uncompressed_bytes:
                    stats.truncated = (f"uncompressed-size limit reached: "
                                       f"{limits.max_uncompressed_bytes:,} bytes")
                    break

                try:
                    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                except OSError:
                    stats._bump(stats.not_inspected, SKIPPED_DUPLICATE)
                    continue
                try:
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | getattr(os, "O_NOFOLLOW", 0), 0o644)
                except (FileExistsError, IsADirectoryError):
                    stats._bump(stats.not_inspected, SKIPPED_DUPLICATE)
                    continue
                except OSError:
                    stats._bump(stats.not_inspected, SKIPPED_NAME)
                    continue

                written = 0
                src = tf.extractfile(member)
                with os.fdopen(fd, "wb") as out:
                    if src is not None:
                        while True:
                            chunk = src.read(256 * 1024)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > member.size:
                                raise _unsafe(f"{rel_text!r} is longer than its header "
                                              f"declares")
                            out.write(chunk)
                stats.files += 1
                stats.bytes += written

                if rel_text == ".gitmodules" and written <= 1024 * 1024:
                    try:
                        text = Path(target).read_text("utf-8", "replace")
                        stats.submodules_declared = len(
                            re.findall(r"^\s*\[submodule\b", text, re.M))
                    except OSError:
                        pass
                if on_progress and stats.files % 200 == 0:
                    on_progress(stats.files, stats.bytes)
        except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
            raise RemoteError(f"Downloaded archive is corrupt or truncated: {exc}",
                              "unsafe_archive")

    if prefix is None:
        raise RemoteError("Downloaded archive is empty.", "unsafe_archive")
    return stats


# --------------------------------------------------------------------------
# The whole acquisition
# --------------------------------------------------------------------------

@dataclass
class Snapshot:
    """One exact commit, on disk, with everything needed to cite it."""

    root: Path
    resolution: Resolution
    archive_bytes: int
    archive_sha256: str
    extract: ExtractStats
    fetched_at: float
    duration: float
    limits: RemoteLimits

    def provenance(self) -> dict[str, Any]:
        r = self.resolution
        return {
            "provider": PROVIDER,
            "url": r.url,
            "owner": r.owner,
            "repository": r.repo,
            "requested_ref": r.requested_ref,
            "ref_type": r.ref_type,
            "default_branch": r.default_branch,
            "commit": r.commit,
            "archive_url": f"https://{ARCHIVE_HOST}/{r.owner}/{r.repo}/tar.gz/{r.commit}",
            "archive_bytes": self.archive_bytes,
            "archive_sha256": self.archive_sha256,
            "fetched_at": self.fetched_at,
            "fetch_seconds": round(self.duration, 2),
            "extraction": self.extract.to_dict(),
            "limits": self.limits.describe(),
            "executed_repository_code": False,
            "followed_submodules": False,
        }


ProgressFn = Callable[[str, str], None]


@contextlib.contextmanager
def checkout(ref: RepoRef, *, transport: Optional[Transport] = None,
             limits: Optional[RemoteLimits] = None,
             progress: Optional[ProgressFn] = None,
             workdir: Optional[Path] = None) -> Iterator[Snapshot]:
    """Fetch one commit into a private temporary directory; always clean up.

    The directory is removed when the block exits, normally or by exception.
    """
    limits = limits or RemoteLimits()
    transport = transport or HttpsTransport(io_timeout=limits.io_timeout)
    say = progress or (lambda phase, detail="": None)

    if not _SLOTS.acquire(blocking=False):
        raise RemoteError(
            f"{MAX_CONCURRENT} remote repository download(s) already in progress. "
            f"Wait for one to finish, or raise CD_REMOTE_MAX_CONCURRENT.", "busy")
    tmp: Optional[Path] = None
    try:
        started = time.monotonic()
        deadline = started + limits.timeout_seconds

        say("Resolving repository revision", f"{ref.full_name}"
            + (f" @ {ref.ref}" if ref.ref else " @ default branch"))
        resolution = resolve(ref, transport, limits, deadline)

        tmp = Path(tempfile.mkdtemp(prefix="cryptodrishti-remote-",
                                    dir=str(workdir) if workdir else None))
        os.chmod(tmp, 0o700)
        archive = tmp / "snapshot.tar.gz"
        root = tmp / "tree"
        root.mkdir(mode=0o700)

        digest = hashlib.sha256()
        received = {"n": 0, "last": 0.0}
        fh = open(archive, "wb")

        def sink(chunk: bytes) -> None:
            fh.write(chunk)
            digest.update(chunk)
            received["n"] += len(chunk)
            now = time.monotonic()
            if now - received["last"] > 0.25:
                received["last"] = now
                say("Downloading repository snapshot",
                    f"{received['n'] / 1048576:.1f} MB of commit {resolution.commit[:12]}")

        say("Downloading repository snapshot", f"commit {resolution.commit[:12]}")
        try:
            resp = _get(transport,
                        f"https://{ARCHIVE_HOST}/{quote(resolution.owner)}/"
                        f"{quote(resolution.repo)}/tar.gz/{resolution.commit}",
                        accept="application/x-gzip, application/octet-stream",
                        max_bytes=limits.max_download_bytes, deadline=deadline,
                        max_redirects=limits.max_redirects, sink=sink)
        finally:
            fh.close()
        if resp.status != 200:
            raise _api_error(resp, f"Archive of {resolution.owner}/{resolution.repo}"
                                   f"@{resolution.commit[:12]}")
        if resp.body:           # a transport that buffered instead of streaming
            with open(archive, "ab") as more:
                more.write(resp.body)
            digest.update(resp.body)
            received["n"] += len(resp.body)
        if received["n"] > limits.max_download_bytes:
            raise RemoteError(f"Download exceeds the {limits.max_download_bytes:,}-byte "
                              f"limit; refused.", "too_large")

        say("Extracting snapshot", f"{received['n'] / 1048576:.1f} MB archive, "
            "regular files only")
        stats = extract(archive, root, limits, deadline,
                        on_progress=lambda n, b: say(
                            "Extracting snapshot", f"{n:,} files, {b / 1048576:.1f} MB"))
        archive.unlink(missing_ok=True)

        yield Snapshot(root=root, resolution=resolution, archive_bytes=received["n"],
                       archive_sha256=digest.hexdigest(), extract=stats,
                       fetched_at=time.time(), duration=time.monotonic() - started,
                       limits=limits)
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
        _SLOTS.release()
