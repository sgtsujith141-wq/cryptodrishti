"""Source code scanner.

Two passes:

1. **AST pass** (Python only). Parses the file and inspects real call nodes, so
   a match cannot come from a comment, a docstring or a string literal, and
   keyword arguments such as ``key_size=2048`` resolve to actual values. High
   confidence.

2. **Pattern pass** (every language). Applies the rule pack from
   ``knowledge.rules``. A match inside a comment or a docstring is
   dropped, which removes the bulk of false positives in C and Java codebases
   where licence headers and design notes mention algorithms by name.

Where both passes see the same line, the AST result wins. Python that
``ast.parse`` rejects gets the pattern pass alone and is counted as such.

**One file cannot hold a scan.** Work per file is linear in its size, and both
passes check a budget as they go: the scan's deadline, and a limit on the
processor time spent on any single file. A file that runs out keeps the
findings already made and is counted as not inspected. What cannot be
interrupted is a single ``ast.parse`` or one pattern over one file, so a scan
can overrun by the longest of those: two to three seconds for a file at the
size limit.
"""

from __future__ import annotations

import ast
import os
import re
import threading
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Iterable, Iterator, Optional

from .. import completeness as C
from .. import config, fspolicy
from ..fspolicy import FsPolicy
from ..knowledge import rules_source as rs
from ..knowledge import algorithms as K
from ..knowledge import purposes as P
from ..models import (
    ASSET_ALGORITHM, ASSET_PROTOCOL, ASSURANCE_USED, Evidence, Finding,
    TECH_AST, TECH_PATTERN,
)
from .sourcetext import SourceText

SCANNER = "source"

# Processor seconds one file may take. The slowest real file seen in 24 projects
# needs under one; this is for the file nobody has seen yet.
FILE_SECONDS = float(os.environ.get("CD_FILE_SECONDS", 10))

UNPARSED = "Python file could not be parsed; pattern rules only"
FILE_LIMIT = "file exceeded the per-file analysis limit"
DEADLINE = "scan deadline reached while the file was being analysed"
UNREADABLE = "file could not be read or analysed"
RULE_RAISED = "rule match could not be resolved (match dropped)"


class _CutShort(Exception):
    """Analysis of one file stopped before the end. ``str()`` is the reason."""


class _Budget:
    """How long one file may be worked on."""

    def __init__(self, deadline: Optional[float] = None) -> None:
        self.deadline = deadline
        # Processor time of this thread, so that a file is not charged for
        # the other files being read at the same moment.
        self.limit = time.thread_time() + FILE_SECONDS

    def check(self) -> None:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise _CutShort(DEADLINE)
        if time.thread_time() >= self.limit:
            raise _CutShort(FILE_LIMIT)


def iter_source_files(root: Path, max_files: int = config.MAX_FILES,
                      policy: Optional[FsPolicy] = None,
                      coverage: Optional[dict] = None,
                      state: Optional[dict] = None) -> Iterator[Path]:
    """Walk a tree, yielding files we know how to read.

    ``policy`` enforces the scan boundary. Without it the walk is unbounded and
    a symlinked file pointing outside the root would be read and its contents
    carried into ``evidence.snippet``; with it, such a file is skipped and
    counted so the operator sees the inventory is partial.

    ``coverage`` receives a count for every supported file that is *not*
    yielded, by reason. ``state["capped"]`` is set when ``max_files`` stopped
    the walk while supported files may remain -- previously both were silent.
    Files in a programming language there are no rules for are counted as
    excluded, by extension.

    ``root`` may be a single file. Directories and files are visited in name
    order, so that a capped walk covers the same files on every machine.
    """
    count = 0
    tree = ([(str(root.parent), [], [root.name])] if root.is_file()
            else os.walk(root))
    for dirpath, dirnames, filenames in tree:
        if policy and policy.exhausted():
            return
        dirnames.sort()
        fspolicy.filter_dirnames(dirpath, dirnames, config.SKIP_DIRS, root, policy)
        for name in sorted(filenames):
            if policy and not policy.count_entry():
                return
            if rs.language_for(name) is None:
                ext = os.path.splitext(name)[1].lower()
                if ext in rs.NO_RULES_EXT:
                    C.count(coverage, "excluded", f"no rules for this language ({ext})")
                continue
            p = Path(dirpath) / name
            if policy and not fspolicy.readable(p, root, policy):
                continue
            try:
                size = p.stat().st_size
            except OSError:
                C.count(coverage, "not_inspected", "could not stat file")
                continue
            if size > config.MAX_FILE_BYTES:
                C.count(coverage, "not_inspected",
                        f"larger than the {config.MAX_FILE_BYTES:,}-byte source file limit")
                continue
            if count >= max_files:
                # A supported file exists beyond the cap: the cap truncated
                # the scope rather than happening to equal it.
                if state is not None:
                    state["capped"] = True
                return
            yield p
            count += 1
        if policy and policy.expired():
            return


# --------------------------------------------------------------------------
# Python AST pass
# --------------------------------------------------------------------------

_PY_HASH_WEAK = {"md5": "md5", "sha1": "sha1", "sha224": "sha224",
                 "new": None}  # hashlib.new("md5") handled separately

_PY_CURVES = {
    "SECP256R1": "ecdsa-p-256", "SECP384R1": "ecdsa-p-384",
    "SECP521R1": "ecdsa-p-521", "SECP256K1": "ecdsa-secp256k1",
}

_PY_SSL_PROTO = {
    "PROTOCOL_TLSv1": "tls1.0", "PROTOCOL_TLSv1_1": "tls1.1",
    "PROTOCOL_TLSv1_2": "tls1.2", "PROTOCOL_SSLv3": "ssl3.0",
    "PROTOCOL_SSLv23": "tls1.2",
}

# pyca/cryptography hazmat primitives, referenced as attributes.
# Real algorithms, named. Blowfish, CAST5, IDEA, SEED and Camellia were
# previously all reported as "unknown", which turned five identifiable ciphers
# -- three of them with a 64-bit block and a concrete birthday-bound weakness
# -- into an unresolved finding a reviewer could do nothing with.
_PY_CIPHERS = {
    "AES": "aes", "AES128": "aes-128", "AES256": "aes-256",
    "TripleDES": "3des", "ARC4": "rc4", "Blowfish": "blowfish",
    "CAST5": "cast5", "IDEA": "idea", "SEED": "seed",
    "ChaCha20": "chacha20", "Camellia": "camellia",
}

# pyca/cryptography asymmetric padding -> the purpose it settles.
#
# PSS signs and OAEP encrypts, so either resolves the purpose outright.
# PKCS1v15 does *both* -- `padding.PKCS1v15()` is passed to `sign()` and to
# `encrypt()` alike -- so it resolves nothing and must not be guessed.
_PY_PADDING_PURPOSE = {
    "PSS": (P.SIGNATURE, "RSA-PSS padding is a signature scheme"),
    "OAEP": (P.KEY_ESTABLISHMENT, "RSA-OAEP padding is encryption / key transport"),
    "PKCS1v15": ("", "PKCS#1 v1.5 padding is used for both signing and encryption, "
                     "so it does not resolve the purpose"),
    "MGF1": ("", "a mask generation function, shared by PSS and OAEP"),
}

# Method names on a key object that settle purpose.
_PY_METHOD_PURPOSE = {
    "sign": (P.SIGNATURE, "the key is used to sign"),
    "verify": (P.SIGNATURE, "the key is used to verify a signature"),
    "exchange": (P.KEY_ESTABLISHMENT, "the key is used for key agreement"),
    "encrypt": (P.KEY_ESTABLISHMENT,
                "public-key encryption of a short value is key transport"),
    "decrypt": (P.KEY_ESTABLISHMENT,
                "public-key decryption of a short value is key transport"),
}

_PY_MODES = {"ECB", "CBC", "CTR", "GCM", "OFB", "CFB", "CFB8", "XTS", "CCM"}

# Each entry is the algorithm the API actually names. Three of these were
# previously wrong: SHA3_512 mapped onto sha3-256, BLAKE2b onto sha512 and
# BLAKE2s onto sha256. Those are not approximations, they are different
# algorithms -- BLAKE2b is a 64-bit-word sponge-free design with no
# relationship to SHA-2 beyond producing 512 bits -- and a CBOM that names the
# wrong one is a defective record of the estate.
_PY_HASHES = {
    "MD5": "md5", "SHA1": "sha1",
    "SHA224": "sha224", "SHA256": "sha256",
    "SHA384": "sha384", "SHA512": "sha512",
    "SHA512_224": "sha512-224", "SHA512_256": "sha512-256",
    "SHA3_224": "sha3-224", "SHA3_256": "sha3-256",
    "SHA3_384": "sha3-384", "SHA3_512": "sha3-512",
    "SHAKE128": "shake128", "SHAKE256": "shake256",
    "BLAKE2b": "blake2b", "BLAKE2s": "blake2s",
    "SM3": "sm3",
}

# hashlib function names, which use a different spelling from the hazmat
# classes above.
_PY_HASHLIB = {
    "md5": "md5", "sha1": "sha1", "sha224": "sha224", "sha256": "sha256",
    "sha384": "sha384", "sha512": "sha512",
    "sha3_224": "sha3-224", "sha3_256": "sha3-256",
    "sha3_384": "sha3-384", "sha3_512": "sha3-512",
    "shake_128": "shake128", "shake_256": "shake256",
    "blake2b": "blake2b", "blake2s": "blake2s",
}

_PY_PADDINGS = {"PKCS1v15": "rsa", "OAEP": "rsa", "PSS": "rsa", "MGF1": "rsa"}


def _dotted(node: ast.AST) -> str:
    """Render ``a.b.c`` from an Attribute/Name chain."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _const_int(node: ast.AST) -> Optional[int]:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    return None


def _names(*names: str) -> re.Pattern:
    return re.compile(r"\b(?:" + "|".join(sorted(names, key=len, reverse=True)) + r")\b")


# Every finding of the AST pass needs one of these words in the file. The walk
# costs far more than this search and most files in a real tree contain none
# of them, so a name the pass learns to recognise must be added here too.
_PY_WORDS = _names("hashlib", "generate_private_key", "ECDSA", "ECDH", "random",
                   "AES", "DES", "DES3", "ARC4", "Blowfish",
                   "algorithms", "modes", "hashes", "padding",
                   *_PY_CURVES, *_PY_SSL_PROTO)

_PY_RANDOM = {"random", "randint", "choice", "randrange", "getrandbits", "shuffle"}

# The last name of every call the pass acts on.
_PY_CALLS = {"new", "generate_private_key", "ECDSA", "ECDH",
             *_PY_HASHLIB, *_PY_CURVES, *_PY_RANDOM}

_CHECK_EVERY = 512          # syntax nodes, or matches, between budget checks


def _parse_python(src: SourceText) -> Optional[ast.AST]:
    """The syntax tree, or ``None`` when Python itself rejects the file."""
    try:
        return ast.parse(src.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _within(budget: _Budget, items: Iterable) -> Iterator:
    """Pass ``items`` through, checking the budget every so often."""
    for n, item in enumerate(items):
        if n % _CHECK_EVERY == 0:
            budget.check()
        yield item


def _docstrings(tree: ast.AST, budget: _Budget) -> set[tuple[int, int]]:
    """Where the strings that are statements begin: (line, column)."""
    return {(node.value.lineno, node.value.col_offset)
            for node in _within(budget, ast.walk(tree))
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}


def _last_name(node: ast.AST) -> str:
    """``c`` of ``a.b.c``. Cheap, so it can be asked before ``_dotted``."""
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _scan_python_ast(src: SourceText, tree: ast.AST, rel: str,
                     out: list[Finding], budget: _Budget) -> None:
    """Append findings to ``out``, so that those made before the budget ran
    out survive."""
    if not _PY_WORDS.search(src.text):
        return

    calls: list[ast.Call] = []
    attributes: list[ast.Attribute] = []
    for node in _within(budget, ast.walk(tree)):
        if isinstance(node, ast.Call):
            calls.append(node)
        elif isinstance(node, ast.Attribute):
            attributes.append(node)

    def emit(alg: str, line: int, symbol: str, title: str, detail: str = "",
             conf: float = 0.95, asset: str = ASSET_ALGORITHM, **extra) -> None:
        snippet = src.snippet(line)
        purpose = extra.pop("purpose", "") or K.default_purpose(alg)
        why = extra.pop("purpose_evidence", "")
        if not why and purpose != P.UNKNOWN:
            why = f"implied by the algorithm: {K.get(alg).name} serves only this purpose"
        out.append(Finding(
            algorithm=alg, asset_type=asset, scanner=SCANNER,
            title=title, detail=detail, rule_id="py.ast." + symbol,
            key_size=extra.pop("key_size", None),
            mode=extra.pop("mode", None),
            purpose=purpose, purpose_evidence=why,
            evidence=[Evidence(location=rel, line=line, symbol=symbol,
                               snippet=snippet, technique=TECH_AST,
                               confidence=conf, context=extra.pop("context", ""),
                               assurance=ASSURANCE_USED)],
            extra=extra,
        ))

    for node in _within(budget, calls):
        tail = _last_name(node.func)
        if tail not in _PY_CALLS:
            continue
        name = _dotted(node.func)
        line = getattr(node, "lineno", 0)

        # hashlib.md5() / hashlib.sha3_512() / hashlib.new("blake2b")
        if name.startswith("hashlib."):
            if tail in _PY_HASHLIB:
                key = _PY_HASHLIB[tail]
                broken = key in ("md5", "sha1", "md2", "md4")
                emit(key, line, name,
                     "Weak hash function" if broken else "Hash function selected",
                     ("MD5 and SHA-1 are collision-broken classically and unacceptable "
                      "for any signature or integrity purpose." if broken else ""),
                     context=tail)
            elif tail == "new" and node.args:
                a0 = node.args[0]
                if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                    emit(rs._norm_alg(a0.value), line, name, "Hash function selected",
                         context=a0.value)

        # cryptography: rsa.generate_private_key(public_exponent=..., key_size=N)
        elif tail == "generate_private_key" and "rsa" in name:
            size = None
            for kw in node.keywords:
                if kw.arg == "key_size":
                    size = _const_int(kw.value)
            emit(f"rsa-{size}" if size else "rsa", line, name,
                 "RSA key pair generated",
                 "Key generation is where a quantum-vulnerable key enters the system. "
                 "It does not reveal whether the key will sign or transport keys, so "
                 "the purpose is left unresolved rather than assumed -- the two have "
                 "different replacements.",
                 key_size=size, purpose=P.UNKNOWN,
                 purpose_evidence="key generation does not determine use")

        # ec.SECP256R1()
        elif tail in _PY_CURVES:
            # A curve object serves ECDSA or ECDH; which one is decided where
            # the key is used, not here (A-32). Recorded under the registry's
            # ECDSA entry for the curve, with the purpose left unresolved.
            emit(_PY_CURVES[tail], line, name, "Elliptic curve selected",
                 "Elliptic-curve discrete log is polynomial-time under Shor. "
                 "The curve object alone serves ECDSA or ECDH, so the purpose "
                 "is left unresolved.",
                 context=tail, purpose=P.UNKNOWN, purpose_evidence="",
                 purpose_unresolved=rs._CURVE_ONLY)

        # ec.ECDSA(hashes.SHA256()) / ec.ECDH(): the object that settles
        # what an EC key is for. Missed entirely until A-32 stopped the curve
        # object from implying a signature on its behalf.
        elif tail in ("ECDSA", "ECDH") and (name == f"ec.{tail}"
                                            or name.endswith(f".ec.{tail}")):
            if tail == "ECDSA":
                emit("ecdsa", line, name, "ECDSA signature algorithm selected",
                     "An ECDSA object passed to sign() or verify().",
                     context=tail, purpose=P.SIGNATURE,
                     purpose_evidence="ec.ECDSA is the pyca signature algorithm object")
            else:
                emit("ecdh", line, name, "ECDH key agreement selected",
                     "An ECDH object passed to exchange().",
                     context=tail, purpose=P.KEY_ESTABLISHMENT,
                     purpose_evidence="ec.ECDH is the pyca key-exchange algorithm object")

        # Crypto.Cipher.AES.new(...) / DES3.new(...)
        elif tail == "new" and any(
                f".{fam}." in "." + name + "." for fam in ("AES", "DES", "DES3", "ARC4", "Blowfish")):
            fam = next(f for f in ("AES", "DES3", "DES", "ARC4", "Blowfish")
                       if f".{f}." in "." + name + ".")
            emit(rs._norm_alg(fam), line, name, "Block cipher instantiated", context=fam)

        # random.random(), random.randint(...)
        elif name.startswith("random.") and tail in _PY_RANDOM:
            emit("weak-rng", line, name, "Non-cryptographic random number generator",
                 "Python's random module is a Mersenne Twister; observing a few "
                 "outputs recovers its internal state. Use secrets or os.urandom.",
                 conf=0.85)

    # ---- pyca/cryptography hazmat idioms -------------------------------
    #
    # These are attribute references, not calls -- `algorithms.AES` is passed
    # *into* Cipher(...) rather than invoked on its own -- so they need their
    # own pass. This is the dominant crypto library in modern Python and
    # missing it means missing most real findings.
    for node in _within(budget, attributes):
        head, attr = _last_name(node.value), node.attr
        line = node.lineno

        alg = title = None
        detail = ""
        mode = None
        purpose = ""
        why = ""

        if head == "algorithms" and attr in _PY_CIPHERS:
            alg, title = _PY_CIPHERS[attr], "Block cipher selected"
            purpose, why = P.ENCRYPTION, "passed to a symmetric cipher construction"
        elif head == "modes" and attr in _PY_MODES:
            alg, title = "aes", "Cipher mode of operation"
            mode = attr.lower()
            purpose, why = P.ENCRYPTION, "a block cipher mode of operation"
            if attr == "ECB":
                detail = ("ECB leaks plaintext structure: identical blocks encrypt "
                          "identically. A defect regardless of key size.")
        elif head == "hashes" and attr in _PY_HASHES:
            alg, title = _PY_HASHES[attr], "Hash function selected"
            purpose, why = P.HASHING, "a hash construction"
        elif head == "padding" and attr in _PY_PADDINGS:
            alg, title = _PY_PADDINGS[attr], "Asymmetric padding scheme"
            # The padding scheme is the strongest static signal of what an RSA
            # key is doing: PSS only ever signs, OAEP only ever encrypts.
            # PKCS#1 v1.5 does both, so it resolves nothing and says so.
            purpose, why = _PY_PADDING_PURPOSE.get(attr, ("", ""))
            if attr == "PKCS1v15":
                detail = ("PKCS#1 v1.5 padding is used for both signing and encryption, "
                          "so this call site does not reveal the key's purpose. Its "
                          "encryption mode is also vulnerable to Bleichenbacher oracle "
                          "attacks; prefer OAEP.")

        if alg and title:
            full = _dotted(node)
            out.append(Finding(
                algorithm=alg, asset_type=ASSET_ALGORITHM, scanner=SCANNER,
                title=title, detail=detail, rule_id=f"py.ast.hazmat.{head}",
                mode=mode,
                purpose=purpose or K.default_purpose(alg),
                purpose_evidence=why if purpose else "",
                evidence=[Evidence(location=rel, line=line, symbol=full,
                                   snippet=src.snippet(line), technique=TECH_AST,
                                   confidence=0.92, context=attr,
                                   assurance=ASSURANCE_USED)],
            ))

    # ssl.PROTOCOL_* referenced as attributes rather than calls
    for node in attributes:
        if node.attr in _PY_SSL_PROTO:
            full = _dotted(node)
            if full.startswith("ssl."):
                out.append(Finding(
                    algorithm=_PY_SSL_PROTO[node.attr], asset_type=ASSET_PROTOCOL,
                    scanner=SCANNER, title="Legacy TLS protocol constant",
                    rule_id="py.ast.ssl_proto",
                    purpose=P.TRANSPORT,
                    purpose_evidence="a TLS protocol version constant",
                    evidence=[Evidence(location=rel, line=node.lineno, symbol=full,
                                       technique=TECH_AST, confidence=0.9,
                                       context=node.attr, assurance=ASSURANCE_USED)],
                ))


# --------------------------------------------------------------------------
# Pattern pass
# --------------------------------------------------------------------------

def _scan_patterns(src: SourceText, rel: str, seen: dict[int, set],
                   out: list[Finding], budget: _Budget,
                   problems: Optional[list] = None) -> None:
    """Append findings to ``out``, so that those made before the budget ran
    out survive.

    ``seen`` maps each line the AST pass reported to the cipher modes it named
    there. The language's own rules have nothing to add on such a line; the
    rules common to all languages look for other things -- a key, a secret, ECB
    -- and are only silenced by the same mode.
    """
    for rule in rs.rules_for(src.lang):
        budget.check()
        for m in _within(budget, rule.matches(src.text)):
            line_no = src.line_of(m.start())
            if line_no in seen and "*" not in rule.languages:
                continue
            # Code in a comment does not run, but a private key pasted into one
            # has leaked all the same.
            if rule.id != "any.private.key.inline" and src.in_comment(m.start()):
                continue
            try:
                res = rule.resolve(m)
            except Exception as exc:
                # A match the resolver could not interpret is a match we did
                # not report. Recorded, so the gap is visible.
                if problems is not None:
                    problems.append(f"{RULE_RAISED}: {rule.id} at {rel}:{line_no}: "
                                    f"{type(exc).__name__}")
                continue
            if res.get("skip"):
                continue           # the resolver judged the match not a finding
            if res.get("mode") and res["mode"] in seen.get(line_no, ()):
                continue
            alg = res.get("algorithm") or "unknown"

            # Purpose resolution order, most specific first:
            #   1. what the resolver worked out from this exact match,
            #   2. what the matched API is for, when the API settles it,
            #   3. what the algorithm can only be for, when it has one purpose.
            # RSA reaches none of the three from a bare key-generation call, so
            # it stays unknown -- which is the whole point.
            purpose = res.get("purpose") or rule.purpose or K.default_purpose(alg)
            why = res.get("purpose_evidence") or ""
            if not why and purpose != P.UNKNOWN:
                why = (f"the {rule.id} rule matches an API used only for "
                       f"{P.LABEL[purpose].lower()}" if rule.purpose else
                       f"implied by the algorithm: {K.get(alg).name} serves only "
                       f"this purpose")

            out.append(Finding(
                algorithm=alg,
                asset_type=rule.asset_type,
                scanner=SCANNER,
                title=rule.title,
                detail=rule.detail,
                rule_id=rule.id,
                key_size=res.get("key_size"),
                mode=res.get("mode"),
                padding=res.get("padding"),
                purpose=purpose,
                purpose_evidence=why,
                evidence=[Evidence(
                    location=rel, line=line_no,
                    symbol=m.group(0)[:80].strip(),
                    snippet=src.snippet(line_no),
                    technique=TECH_PATTERN,
                    confidence=rule.confidence,
                    context=res.get("context", ""),
                    assurance=rule.assurance,
                )],
                extra=res.get("extra", {}) or {},
            ))


def analyse_text(text: str, rel: str, filename: str = "",
                 problems: Optional[list] = None,
                 deadline: Optional[float] = None) -> list[Finding]:
    """Run both passes over source held in memory.

    Split out of ``scan_file`` so a caller that already has the bytes -- the
    container sensor reading a layer -- gets exactly the same detection as a
    file on disk, rather than a second implementation that drifts from it.

    ``problems`` receives one ``reason: detail`` string for everything that
    kept the file from being inspected in full. ``deadline`` is a
    ``time.monotonic()`` value after which work on the file stops.
    """
    lang = rs.language_for(filename or rel)
    if lang is None or not text.strip():
        return []

    problems = [] if problems is None else problems
    findings: list[Finding] = []
    budget = _Budget(deadline)
    try:
        budget.check()
        src = SourceText(text, lang)
        seen: dict[int, set] = {}
        if lang == "python":
            tree = _parse_python(src)
            if tree is None:
                problems.append(f"{UNPARSED}: {rel}")
            else:
                src.docstrings = lambda: _docstrings(tree, budget)
                _scan_python_ast(src, tree, rel, findings, budget)
                for f in findings:
                    seen.setdefault(f.evidence[0].line, set()).add(f.mode)
        _scan_patterns(src, rel, seen, findings, budget, problems)
    except _CutShort as stop:
        problems.append(f"{stop}: {rel}")
    return findings


def scan_file(path: Path, root: Path,
              problems: Optional[list] = None,
              deadline: Optional[float] = None) -> list[Finding]:
    """Scan one file. A read failure is appended to ``problems`` if given."""
    lang = rs.language_for(path.name)
    if lang is None:
        return []
    try:
        text = fspolicy.read_text_checked(path, root)
    except (OSError, fspolicy.PathRefused) as exc:
        if problems is not None:
            problems.append(f"{UNREADABLE}: {type(exc).__name__}")
        return []

    try:
        # A root that is itself the file is reported by its name, not as ".".
        rel = path.name if path == root else str(path.relative_to(root))
    except ValueError:
        rel = str(path)

    return analyse_text(text, rel, path.name, problems, deadline)


def scan(root: str | Path, max_files: int = config.MAX_FILES,
         workers: int = config.SCAN_WORKERS,
         on_progress=None,
         policy: Optional[FsPolicy] = None,
         scan_one=None) -> tuple[list[Finding], dict]:
    """Scan a directory tree. Returns (findings, stats).

    `on_progress(done, total, noun)` is called as files complete. Without it a
    large tree reports nothing for a minute and is indistinguishable from a
    hang, which is the single most common thing to go wrong on stage.

    **Deadline.** Work is submitted in a bounded window of ``2 x workers``
    files, and the deadline is checked before every submission. Once it has
    passed nothing new starts and queued work is cancelled. Python threads
    cannot be killed safely, so files already being read stop at their next
    budget check (see the module docstring): the overrun is bounded by one
    uninterruptible step in the files already *started* (at most ``workers``),
    not by the size of the tree. A file that was queued but not yet started
    when the deadline passed is declined when it is reached. (The earlier
    ``pool.map`` submitted every file up front, and leaving the ``with`` block
    waited for all of them.)

    ``scan_one`` replaces ``scan_file`` for tests.
    """
    root = Path(root).resolve()
    coverage = C.new_coverage()
    walk_state: dict = {}
    files = list(iter_source_files(root, max_files, policy, coverage, walk_state))
    findings: list[Finding] = []

    stats: dict = {"files_scanned": 0, "files_enumerated": len(files),
                   "languages": {}, "coverage": {"source": coverage}}
    if walk_state.get("capped"):
        stats["source_incomplete"] = (
            f"source file limit reached: {max_files:,} files inspected and more "
            f"supported files exist (raise --max-files / CD_MAX_FILES)")
    if not files:
        return findings, stats

    langs: dict[str, int] = {}
    for f in files:
        lang = rs.language_for(f.name) or "other"
        langs[lang] = langs.get(lang, 0) + 1
    stats["languages"] = dict(sorted(langs.items(), key=lambda kv: -kv[1]))
    stats["language_depth"] = {lang: rs.LANGUAGE_DEPTH.get(lang, "generic")
                               for lang in stats["languages"]}

    one = scan_one or scan_file
    problems: list[str] = []
    lock = threading.Lock()

    def task(p: Path) -> Optional[list[Finding]]:
        # Cooperative cancellation: a file queued before the deadline but
        # reached after it is declined rather than started.
        if policy and policy.expired():
            return None
        local: list[str] = []
        out = (one(p, root, local, policy.deadline if policy else None)
               if scan_one is None else one(p, root))
        if local:
            with lock:
                problems.extend(local)
        return out

    total = len(files)
    if on_progress:
        on_progress(0, total, "files")
    done = 0
    stopped_early = False
    window = max(1, workers) * 2
    pending = set()
    it = iter(files)
    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        exhausted = False
        while True:
            while not exhausted and len(pending) < window:
                if policy and policy.expired():
                    stopped_early = True
                    exhausted = True
                    break
                nxt = next(it, None)
                if nxt is None:
                    exhausted = True
                    break
                pending.add(pool.submit(task, nxt))
            if not pending:
                break
            finished, pending = wait(pending, return_when=FIRST_COMPLETED)
            for fut in finished:
                try:
                    got = fut.result()
                except Exception as exc:          # one bad file never ends the scan
                    problems.append(f"{UNREADABLE}: {type(exc).__name__}")
                    got = []
                if got is None:                   # declined at the deadline
                    stopped_early = True
                    continue
                findings.extend(got)
                done += 1
                if on_progress and (done % 25 == 0 or done == total):
                    on_progress(done, total, "files")
    finally:
        pool.shutdown(wait=True, cancel_futures=True)

    stats["files_scanned"] = done
    if stopped_early and done < total:
        stats["source_incomplete"] = (
            f"stopped after {done:,} of {total:,} files: scan deadline reached")

    reasons = Counter(p.partition(": ")[0] for p in problems)
    for reason, n in reasons.items():
        C.count(coverage, "not_inspected", reason, n)
    for key, reason in (("source_resolver_errors", RULE_RAISED),
                        ("source_unparsed", UNPARSED),
                        ("source_cut_short", FILE_LIMIT)):
        if reasons[reason]:
            stats[key] = [p.partition(": ")[2] for p in problems
                          if p.startswith(reason)][:20]
    return findings, stats
