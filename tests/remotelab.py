"""Deterministic stand-ins for GitHub: a fake transport and archive builders.

Nothing here opens a socket. The fake transport answers exactly the URLs a
test registers and records every request, so a test can assert both what was
fetched and that nothing else was.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import tarfile
from typing import Callable, Optional, Union

from app import remote

SHA = "0123456789abcdef0123456789abcdef01234567"
OWNER, REPO = "octo-org", "crypto-demo"
API = f"https://api.github.com/repos/{OWNER}/{REPO}"
ARCHIVE = f"https://codeload.github.com/{OWNER}/{REPO}/tar.gz/{SHA}"


class FakeTransport:
    """Answers registered URLs; anything else is a test failure."""

    def __init__(self, routes: dict[str, Union[remote.Response, Callable[[], remote.Response]]]):
        self.routes = routes
        self.calls: list[str] = []

    def get(self, url: str, *, accept: str, max_bytes: int, deadline: float,
            sink: Optional[Callable[[bytes], None]] = None) -> remote.Response:
        self.calls.append(url)
        if url not in self.routes:
            raise AssertionError(f"unexpected request to {url}")
        r = self.routes[url]
        resp = r() if callable(r) else r
        if resp.status != 200:
            return resp
        # Mirror the production transport's byte limit, so a test of the
        # limit exercises the same contract.
        if len(resp.body) > max_bytes:
            raise remote.RemoteError(
                f"Download exceeds the {max_bytes:,}-byte limit; refused.", "too_large")
        if sink is not None:
            for i in range(0, len(resp.body), 64 * 1024):
                sink(resp.body[i:i + 64 * 1024])
            return remote.Response(200, resp.headers, b"")
        return resp


def json_response(obj, status: int = 200, headers: Optional[dict] = None) -> remote.Response:
    return remote.Response(status, headers or {}, json.dumps(obj).encode())


def repo_meta(**overrides) -> dict:
    meta = {"full_name": f"{OWNER}/{REPO}", "private": False,
            "visibility": "public", "default_branch": "main"}
    meta.update(overrides)
    return meta


def make_tar(entries: list[tuple], prefix: str = f"{OWNER}-{REPO}-{SHA[:7]}") -> bytes:
    """Build a gzip tarball shaped like GitHub's.

    Each entry is ``(name, kind, payload)`` where kind is ``file``, ``dir``,
    ``symlink``, ``hardlink``, ``fifo`` or ``raw`` (name used verbatim, with
    no prefix). Names are placed under ``prefix/`` like a GitHub archive.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if prefix:
            d = tarfile.TarInfo(prefix + "/")
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            tf.addfile(d)
        for entry in entries:
            name, kind = entry[0], entry[1]
            payload = entry[2] if len(entry) > 2 else b""
            full = name if kind == "raw" or not prefix else f"{prefix}/{name}"
            info = tarfile.TarInfo(full)
            if kind in ("file", "raw"):
                data = payload if isinstance(payload, bytes) else payload.encode()
                info.size = len(data)
                info.mode = 0o755        # an exec bit the extractor must drop
                tf.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                tf.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tf.addfile(info)
            else:
                raise ValueError(kind)
    return buf.getvalue()


def self_signed_pem(cn: str = "demo.example") -> tuple[bytes, bytes]:
    """(PEM, DER) for a fresh self-signed RSA-2048 certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            cert.public_bytes(serialization.Encoding.DER))


SOURCE = (
    "import hashlib\n"
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "def k():\n"
    "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    "def h(d):\n"
    "    return hashlib.md5(d).hexdigest()\n"
)


def demo_entries(cert_pem: Optional[bytes] = None) -> list[tuple]:
    entries = [
        ("src", "dir"),
        ("src/app.py", "file", SOURCE),
        ("requirements.txt", "file", "cryptography==41.0.0\n"),
        ("docs/link-to-app", "symlink", "../src/app.py"),
        (".gitmodules", "file", '[submodule "vendor/lib"]\n\tpath = vendor/lib\n'
                                "\turl = https://github.com/x/y\n"),
    ]
    if cert_pem:
        entries.append(("deploy/server.pem", "file", cert_pem))
    return entries


def github_routes(archive: bytes, *, ref: str = "", meta: Optional[dict] = None,
                  sha: str = SHA) -> dict:
    wanted = ref or (meta or repo_meta())["default_branch"]
    return {
        API: json_response(meta or repo_meta()),
        f"{API}/commits/{wanted}": remote.Response(200, {}, sha.encode()),
        f"https://codeload.github.com/{OWNER}/{REPO}/tar.gz/{sha}":
            remote.Response(200, {}, archive),
    }
