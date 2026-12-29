"""Dependency scanner.

Most applications do not call cryptography directly -- they depend on a
library that does, often several levels down. A source scan that only reads
first-party code therefore misses the majority of an estate's real
cryptographic surface.

This sensor reads package manifests and maps each library to what it can do
and whether it has post-quantum support, which turns "we use BouncyCastle"
into "we use BouncyCastle 1.68, which predates ML-KEM; the upgrade path is
1.79 or later".
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator, Optional

from .. import completeness as C
from .. import config, fspolicy
from ..fspolicy import FsPolicy
from ..knowledge import algorithms as K
from ..models import (
    ASSET_LIBRARY, ASSURANCE_CAPABILITY, ASSURANCE_DECLARED,
    Evidence, Finding, TECH_MANIFEST,
)

SCANNER = "dependency"

# library -> (algorithms it provides, minimum version with PQC support, note)
CRYPTO_LIBRARIES: dict[str, tuple[list[str], Optional[str], str]] = {
    "cryptography":  (["rsa", "ecdsa", "aes", "sha256"], "43.0",
                      "pyca/cryptography. PQC exposure depends on the linked OpenSSL."),
    "pycryptodome":  (["rsa", "aes", "3des", "md5"], None,
                      "No post-quantum primitives. Migration requires a different library."),
    "pycrypto":      (["rsa", "aes", "des"], None,
                      "Unmaintained since 2014 and known-vulnerable. Replace outright."),
    "paramiko":      (["rsa", "ecdsa", "ed25519"], None, "SSH implementation."),
    "pyopenssl":     (["rsa", "ecdsa", "tls1.2"], None, "Wrapper over the linked OpenSSL."),
    "rsa":           (["rsa"], None, "Pure-Python RSA."),
    "ecdsa":         (["ecdsa"], None, "Pure-Python ECDSA."),
    "bcrypt":        (["sha256"], None, "Password hashing; not affected by Shor."),
    "bouncycastle":  (["rsa", "ecdsa", "aes", "3des"], "1.79",
                      "BouncyCastle gained ML-KEM and ML-DSA in 1.79."),
    "bcprov-jdk18on": (["rsa", "ecdsa", "aes"], "1.79", "BouncyCastle provider."),
    "openssl":       (["rsa", "ecdsa", "dh", "aes"], "3.5",
                      "OpenSSL gained native ML-KEM, ML-DSA and SLH-DSA in 3.5."),
    "libssl-dev":    (["rsa", "ecdsa", "aes"], "3.5", "OpenSSL development package."),
    "node-forge":    (["rsa", "aes", "md5", "sha1"], None, "Pure-JavaScript crypto."),
    "crypto-js":     (["aes", "md5", "sha1", "3des"], None,
                      "Includes MD5, SHA-1 and Triple-DES; commonly misused."),
    "jsonwebtoken":  (["rsa", "ecdsa", "hmac"], None, "JWT signing."),
    "jose":          (["rsa", "ecdsa", "aes"], None, "JOSE/JWT suite."),
    "golang.org/x/crypto": (["ed25519", "aes", "sha256"], None, "Go extended crypto."),
    "openssl-sys":   (["rsa", "ecdsa", "aes"], "3.5", "Rust OpenSSL bindings."),
    "ring":          (["ecdsa", "ed25519", "aes"], None, "Rust crypto primitives."),
    "rustls":        (["ecdsa", "tls1.3"], None, "Rust TLS stack."),
    "liboqs":        (["ml-kem-768", "ml-dsa-65"], "0.9",
                      "Open Quantum Safe. Presence indicates active PQC work."),
    "oqs-provider":  (["ml-kem-768", "ml-dsa-65"], None,
                      "OpenSSL provider for post-quantum algorithms."),
}

MANIFESTS = {
    "requirements.txt": "pip", "pyproject.toml": "pip", "setup.py": "pip",
    "Pipfile": "pip", "package.json": "npm", "package-lock.json": "npm",
    "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "go.mod": "go", "Cargo.toml": "cargo", "composer.json": "composer",
    "Gemfile": "bundler",
}

_PIP = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:[=<>!~]=?\s*([0-9][\w.\-]*))?", re.M)
_MAVEN = re.compile(
    r"<artifactId>\s*([^<]+?)\s*</artifactId>\s*(?:<version>\s*([^<]+?)\s*</version>)?",
    re.S)
_GRADLE = re.compile(r"['\"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['\"]")
_GO = re.compile(r"^\s*([\w./\-]+)\s+v([\w.\-]+)", re.M)
_CARGO = re.compile(r'^\s*([A-Za-z0-9_\-]+)\s*=\s*["{]?\s*(?:version\s*=\s*)?"?([0-9][\w.\-]*)?',
                    re.M)


def iter_manifests(root: Path, max_files: int = 500,
                   policy: Optional[FsPolicy] = None,
                   state: Optional[dict] = None) -> Iterator[tuple[Path, str]]:
    count = 0
    for dirpath, dirnames, filenames in fspolicy.walk(root, policy):
        if policy and policy.exhausted():
            return
        fspolicy.filter_dirnames(dirpath, dirnames, config.SKIP_DIRS, root, policy)
        for name in filenames:
            if policy and not policy.count_entry():
                return
            kind = MANIFESTS.get(name)
            if kind:
                p = Path(dirpath) / name
                if policy and not fspolicy.readable(p, root, policy):
                    continue
                if count >= max_files:
                    if state is not None:
                        state["capped"] = True
                    return
                yield p, kind
                count += 1


def _extract(text: str, kind: str, path: Path) -> list[tuple[str, str]]:
    """Return (package, version) pairs from a manifest."""
    out: list[tuple[str, str]] = []
    try:
        if kind == "pip":
            out = [(m.group(1), m.group(2) or "") for m in _PIP.finditer(text)
                   if m.group(1) and not m.group(1).startswith("#")]
        elif kind == "npm":
            data = json.loads(text)
            for section in ("dependencies", "devDependencies"):
                for k, v in (data.get(section) or {}).items():
                    out.append((k, str(v).lstrip("^~>=< ")))
        elif kind == "maven":
            out = [(m.group(1), m.group(2) or "") for m in _MAVEN.finditer(text)]
        elif kind == "gradle":
            out = [(m.group(2), m.group(3)) for m in _GRADLE.finditer(text)]
        elif kind == "go":
            out = [(m.group(1), m.group(2)) for m in _GO.finditer(text)]
        elif kind == "cargo":
            out = [(m.group(1), m.group(2) or "") for m in _CARGO.finditer(text)]
        elif kind in ("composer", "bundler"):
            out = [(m.group(1), m.group(2) or "") for m in _PIP.finditer(text)]
    except (json.JSONDecodeError, ValueError):
        return []
    return out


def _version_tuple(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", v)[:4]
    return tuple(int(p) for p in parts) if parts else (0,)


def scan(root: str | Path, max_files: int = 500,
         policy: Optional[FsPolicy] = None) -> tuple[list[Finding], dict]:
    root = Path(root).resolve()
    findings: list[Finding] = []
    n = 0
    coverage = C.new_coverage()
    walk: dict = {}

    for path, kind in iter_manifests(root, max_files, policy, walk):
        n += 1
        try:
            text = fspolicy.read_text_checked(path, root, 4_000_000)
        except (OSError, fspolicy.PathRefused):
            C.count(coverage, "not_inspected", "manifest could not be read")
            continue
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)

        findings.extend(analyse_manifest(text, kind, rel))

    stats: dict = {"manifests_scanned": n, "coverage": {"dependency": coverage}}
    if walk.get("capped"):
        stats["dependency_incomplete"] = (
            f"dependency manifest limit reached ({max_files:,}); more manifests exist")
    return findings, stats


def manifest_kind(filename: str) -> Optional[str]:
    """Which ecosystem a manifest filename belongs to, if any."""
    return MANIFESTS.get(filename)


def analyse_manifest(text: str, kind: str, rel: str) -> list[Finding]:
    """Read a manifest held in memory, for callers without a file.

    Split out so the container sensor reads a layer's requirements.txt with
    the same code, and therefore the same assurance semantics: the manifest
    declares a dependency and the algorithms it provides remain capability.
    """
    findings: list[Finding] = []
    for package, version in _extract(text, kind, None):
        key = package.lower().strip()
        entry = CRYPTO_LIBRARIES.get(key)
        if entry is None:
            # Match a coordinate like org.bouncycastle:bcprov-jdk18on
            key = key.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
            entry = CRYPTO_LIBRARIES.get(key)
        if entry is None:
            continue

        algorithms, pqc_min, note = entry
        detail = note
        if pqc_min and version:
            if _version_tuple(version) < _version_tuple(pqc_min):
                detail += (f" Detected {version}, which is below {pqc_min}; "
                           f"post-quantum algorithms are unavailable until upgrade.")
            else:
                detail += f" Detected {version}, which has post-quantum support."
        elif pqc_min:
            detail += f" Post-quantum support requires {pqc_min} or later."

        # The dependency itself is DECLARED: the manifest is a statement
        # of intent that this library is linked, and the line in the
        # manifest is the thing you would change.
        findings.append(Finding(
            algorithm="unknown", asset_type=ASSET_LIBRARY, scanner=SCANNER,
            title=f"Cryptographic library: {package}"
                  + (f" {version}" if version else ""),
            detail=detail, rule_id="dep.library",
            evidence=[Evidence(location=rel, symbol=package,
                               technique=TECH_MANIFEST, confidence=0.9,
                               context=f"{kind} manifest"
                                       + (f", version {version}" if version else ""),
                               assurance=ASSURANCE_DECLARED)],
            extra={"library": key, "version": version, "ecosystem": kind,
                   "provides": algorithms},
        ))

        # What the library *can* do is CAPABILITY and nothing stronger.
        # Depending on a package that implements RSA is not evidence that
        # RSA is used, and an inventory that counts it as use inflates
        # every total it reports. The finding is still worth recording --
        # it is the reachable surface -- but it must be labelled for what
        # it is so a reader never mistakes it for a call site.
        for alg in algorithms:
            findings.append(Finding(
                algorithm=alg, asset_type=ASSET_LIBRARY, scanner=SCANNER,
                title=f"{alg} reachable via {package}",
                detail=(f"Provided by the {package} dependency declared in {rel}. "
                        f"This shows the algorithm is reachable, not that any code "
                        f"calls it; confirm against a call site before treating it "
                        f"as part of the estate in use."),
                rule_id="dep.provides",
                purpose=K.default_purpose(alg),
                purpose_evidence=("implied by the algorithm where it serves only "
                                  "one purpose; the manifest itself says nothing "
                                  "about use"),
                evidence=[Evidence(location=rel, symbol=f"{package}:{alg}",
                                   technique=TECH_MANIFEST, confidence=0.55,
                                   context="library capability, not a call site",
                                   assurance=ASSURANCE_CAPABILITY)],
                extra={"library": key, "version": version},
            ))

    return findings
