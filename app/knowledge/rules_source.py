"""Source-code detection rules.

Each rule is a compiled pattern plus a resolver that turns the match into a
concrete algorithm key and any parameters it can determine (mode, padding,
key size). Resolvers are what separate this from grep: a match on
``Cipher.getInstance("AES/ECB/PKCS5Padding")`` must yield *aes*, *ecb* and
*pkcs5*, not merely "something crypto happened here".

Confidence is assigned per rule and reflects how specific the pattern is. A
rule that matches an unambiguous API call earns a high score; one that matches
a bare identifier earns a low one and is reported as such. We would rather
report `unknown` at 0.4 than claim RSA at 1.0 and be wrong in front of a
cryptographer.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

try:
    from re import _parser          # not public; without it rules only run slower
except ImportError:                 # pragma: no cover
    _parser = None

from . import purposes as P
from ..models import (
    ASSET_ALGORITHM, ASSET_MATERIAL, ASSET_PROTOCOL,
    ASSURANCE_CAPABILITY, ASSURANCE_OBSERVED, ASSURANCE_USED, TECH_PATTERN,
)

# --------------------------------------------------------------------------
# Language mapping
# --------------------------------------------------------------------------

EXT_LANG = {
    # Kotlin, Scala and Groovy call the same JCE classes as Java.
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".groovy": "java",
    ".py": "python", ".pyi": "python",
    # Python's grammar does not cover Cython, so these get pattern rules only:
    # the Python ones and, because Cython exists to call C, the C ones.
    ".pyx": "cython", ".pxd": "cython", ".pxi": "cython",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c",
    ".hh": "c", ".hpp": "c", ".hxx": "c", ".m": "c", ".mm": "c",
    ".go": "go",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
    ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js",
    ".cs": "csharp",
    ".rb": "ruby", ".rake": "ruby", ".gemspec": "ruby",
    ".php": "php", ".phtml": "php",
    ".rs": "rust",
    ".swift": "swift",
}

# A language read with the rules of others, in addition to rules of its own.
_ALSO_READ_AS = {"cython": ("python", "c")}

# Source code this tool has no rules for. Named so that a scan can say it
# passed over them; anything in neither table is not taken for source code.
NO_RULES_EXT = frozenset({
    ".asm", ".s", ".pl", ".pm", ".sh", ".bash", ".ps1", ".lua", ".dart", ".vb",
    ".fs", ".ex", ".exs", ".erl", ".clj", ".hs", ".ml", ".jl", ".zig", ".nim",
    ".d", ".sol", ".pas", ".f90", ".cob", ".cbl", ".vue", ".svelte", ".jsp",
})

# --------------------------------------------------------------------------
# Resolvers
# --------------------------------------------------------------------------

# Normalised names for algorithms as they appear in source strings.
# Every alias maps onto the algorithm it actually names. Earlier versions
# folded distinct algorithms together -- MD2 onto MD5, BLAKE2b onto SHA-512 --
# which produced an inventory that named the wrong artefact. For a CBOM, whose
# whole purpose is to be a record of what is present, that is a correctness
# failure rather than a cosmetic one.
_ALG_ALIASES = {
    "aes": "aes", "aes128": "aes-128", "aes192": "aes-192", "aes256": "aes-256",
    "rijndael": "aes",
    "rsa": "rsa", "dsa": "dsa", "ec": "ecdsa", "ecdsa": "ecdsa", "ecdh": "ecdh",
    "eddsa": "ed25519",
    "dh": "dh", "diffiehellman": "dh", "elgamal": "elgamal",
    "des": "des", "desede": "3des", "tripledes": "3des", "3des": "3des",
    "desede3": "3des",
    "rc4": "rc4", "arcfour": "rc4", "arc4": "rc4", "rc2": "rc2",
    "blowfish": "blowfish", "bf": "blowfish", "cast128": "cast5", "cast5": "cast5", "cast": "cast5",
    "idea": "idea", "seed": "seed", "camellia": "camellia",
    "chacha20": "chacha20", "chacha": "chacha20",

    # Hashes. Each output length is its own algorithm.
    "md2": "md2", "md4": "md4", "md5": "md5",
    "sha1": "sha1", "sha-1": "sha1",
    "sha224": "sha224", "sha-224": "sha224",
    "sha256": "sha256", "sha-256": "sha256",
    "sha384": "sha384", "sha-384": "sha384",
    "sha512": "sha512", "sha-512": "sha512",
    "sha512224": "sha512-224", "sha512-224": "sha512-224",
    "sha512256": "sha512-256", "sha512-256": "sha512-256",
    "sha3224": "sha3-224", "sha3-224": "sha3-224", "sha3_224": "sha3-224",
    "sha3256": "sha3-256", "sha3-256": "sha3-256", "sha3_256": "sha3-256",
    "sha3384": "sha3-384", "sha3-384": "sha3-384", "sha3_384": "sha3-384",
    "sha3512": "sha3-512", "sha3-512": "sha3-512", "sha3_512": "sha3-512",
    "shake128": "shake128", "shake-128": "shake128", "shake_128": "shake128",
    "shake256": "shake256", "shake-256": "shake256", "shake_256": "shake256",
    "blake2b": "blake2b", "blake2b512": "blake2b", "blake2b-512": "blake2b",
    "blake2s": "blake2s", "blake2s256": "blake2s", "blake2s-256": "blake2s",
    "blake3": "blake3",

    "ed25519": "ed25519", "ed448": "ed448",
    "x25519": "x25519", "x448": "x448",
    "hmac": "hmac", "cmac": "cmac", "aescmac": "cmac", "poly1305": "poly1305",
    "chacha20poly1305": "chacha20-poly1305",
    "ripemd160": "ripemd160", "rmd160": "ripemd160",
    "twofish": "twofish", "aria": "aria", "sm2": "sm2", "sm3": "sm3", "sm4": "sm4",

    "pbkdf2": "pbkdf2", "hkdf": "hkdf", "scrypt": "scrypt", "bcrypt": "bcrypt",
    "argon2": "argon2", "argon2i": "argon2", "argon2d": "argon2",
    "argon2id": "argon2", "kbkdf": "kbkdf", "concatkdf": "concat-kdf",
}

# Names that look parameterised but are indivisible. `sha3-512` must never be
# reduced to a family called `sha3`, which is what the generic fallback did.
_ATOMIC_PREFIXES = ("sha3", "shake", "blake2", "blake3", "sha512-", "sha512_")

_MODES = {"ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "ccm", "ocb", "xts", "gcm-siv"}


def _norm_alg(raw: str) -> str:
    """Map a source-level algorithm name onto a registry key.

    The last step used to truncate at the first dash or underscore, which is
    right for ``aes_gcm`` and catastrophic for ``sha3-512``: it produced the
    family ``sha3``, which is not registered, so every SHA-3 variant except
    SHA3-256 resolved to ``unknown``. Compound hash names are now atomic.
    """
    s = re.sub(r"[^a-z0-9_-]", "", raw.strip().lower())
    if not s:
        return "unknown"
    if s in _ALG_ALIASES:
        return _ALG_ALIASES[s]
    if s == "sha":
        return "sha1"       # the JCA name; not an alias, or `sha-2` would match it

    # Normalise separators before the atomic check: SHA3_512, SHA3-512 and
    # SHA3512 are the same algorithm written three ways.
    flat = s.replace("_", "").replace("-", "")
    if flat in _ALG_ALIASES:
        return _ALG_ALIASES[flat]

    # AES_256, AES-256 and friends.
    m = re.match(r"^(aes|rsa|camellia)[-_]?(\d{3,4})$", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}"

    # HMAC names its digest: HmacSHA256, HMAC-SHA3-512. The construction is
    # HMAC whichever digest it wraps, and reporting `unknown` for a MAC whose
    # name states exactly what it is was a plain miss.
    if flat.startswith("hmac"):
        return "hmac"
    if flat.startswith("pbkdf2"):
        return "pbkdf2"     # PBKDF2WithHmacSHA256

    # An indivisible name that did not match above is genuinely unrecognised.
    # Truncating it would manufacture a different algorithm's identity.
    if flat.startswith(_ATOMIC_PREFIXES):
        return "unknown"

    base = re.sub(r"[-_].*$", "", s)
    return _ALG_ALIASES.get(base, "unknown")


# Public-key algorithms passed to a *cipher* API are doing key transport,
# whatever the padding says. Symmetric algorithms there are bulk encryption.
_ASYMMETRIC_KEYS = ("rsa", "elgamal")

_CURVE_ONLY = ("a curve object serves ECDSA (signature) or ECDH (key "
               "establishment); the call site does not say which")


def resolve_java_transform(m: re.Match) -> dict:
    """``AES/ECB/PKCS5Padding`` -> algorithm, mode, padding.

    A ``Cipher.getInstance`` call settles purpose: an asymmetric algorithm
    reached through the cipher API is transporting a key, and a symmetric one
    is encrypting data. That is why this resolver can name a purpose while
    ``KeyPairGenerator.getInstance("RSA")`` cannot.
    """
    transform = (m.groupdict().get("transform") or m.group(1) or "").strip()
    parts = [p.strip() for p in transform.split("/")]
    alg = _norm_alg(parts[0]) if parts else "unknown"
    mode = parts[1].lower() if len(parts) > 1 and parts[1].lower() in _MODES else None
    padding = parts[2].lower() if len(parts) > 2 else None

    if alg.startswith(_ASYMMETRIC_KEYS):
        mode = None          # `RSA/ECB/...`: a JCE placeholder, not a mode
        purpose = P.KEY_ESTABLISHMENT
        why = (f"reached through the JCE Cipher API as {transform!r}; a public-key "
               f"algorithm used as a cipher is transporting a symmetric key")
    else:
        purpose = P.ENCRYPTION
        why = f"reached through the JCE Cipher API as {transform!r}"

    return {"algorithm": alg, "mode": mode, "padding": padding,
            "context": transform, "purpose": purpose, "purpose_evidence": why}


# Signature algorithm names that do not use the `<digest>with<signer>` form.
_SIGNATURE_NAMES = {
    "rsassapss": "rsa", "rsapss": "rsa", "pss": "rsa",
    "ed25519": "ed25519", "ed448": "ed448",
    "eddsa": "ed25519", "ecdsa": "ecdsa", "dsa": "dsa",
    "mldsa": "ml-dsa-65", "mldsa44": "ml-dsa-44", "mldsa65": "ml-dsa-65",
    "mldsa87": "ml-dsa-87", "slhdsa": "slh-dsa-128s",
}


def resolve_java_signature(m: re.Match) -> dict:
    """``SHA1withRSA`` -> the *signing* algorithm, noting the digest.

    The whole point of this resolver is that a ``Signature.getInstance`` call
    is unambiguously a signature, so RSA reached this way gets a signature
    recommendation rather than a KEM. It also keeps the digest half as its own
    recorded algorithm, because ``SHA3-512withRSA`` names two artefacts.
    """
    raw = (m.groupdict().get("transform") or m.group(1) or "").strip()
    low = raw.lower()
    out: dict = {"context": raw, "purpose": P.SIGNATURE,
                 "purpose_evidence": f"selected through the JCE Signature API as {raw!r}"}

    if "with" in low:
        digest_raw, _, signer_raw = low.partition("with")
        # `SHA256withRSAandMGF1` is RSASSA-PSS; the trailing `and<MGF>` names
        # the mask generation function, not a second signature algorithm.
        signer_raw = re.split(r"and(?:mgf|MGF)", signer_raw)[0].strip("-_ ")
        alg = _norm_alg(signer_raw)
        if alg == "unknown":
            alg = _SIGNATURE_NAMES.get(re.sub(r"[^a-z0-9]", "", signer_raw), "unknown")
        out["algorithm"] = alg
        digest = _norm_alg(digest_raw)
        if digest != "unknown":
            out["extra"] = {"digest": digest}
        return out

    flat = re.sub(r"[^a-z0-9]", "", low)
    out["algorithm"] = _SIGNATURE_NAMES.get(flat) or _norm_alg(raw)
    return out


# What stands to the left of a match, close enough to say what it is part of.
_BEFORE = 300
_AFTER = 40

# Calls that ask about their argument, or print it, instead of using it.
_NOT_A_USE = re.compile(
    r"equal|same|compare|contains?$|includes?$|include\?|in_?array|index_?of"
    r"|starts_?with|ends_?with|str(?:n|case|ncase|i)?cmp|strlen|sizeof|is_a$"
    r"|match|alias|print|echo|log$|error|skip|describe"
    r"|^(?:if|elif|elsif|elseif|while|switch|unless|catch|test|it)$", re.IGNORECASE)

_COMPARED = re.compile(r"(?:[=!]==?|<>|=~|\b(?:case|const|define|is|in|not|eq|when))$")
_MODE_LABEL = re.compile(r"mode[\"']?\s*(?:=>|:)$", re.IGNORECASE)


def _enclosing_call(before: str) -> Optional[tuple[str, str]]:
    """The bracket still open at the end of ``before``, and what precedes it.

    ``new AES(`` gives ``("(", "AES")``. ``None`` when a statement ends before
    any bracket is found.
    """
    depth = 0
    for i in range(len(before) - 1, -1, -1):
        c = before[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                name = re.search(r"([\w$.:>\\-]*[\w$?])\s*$", before[:i])
                return c, name.group(1) if name else ""
            depth -= 1
        elif c == ";" and depth == 0:
            return None
    return None


def _first_known(name: str) -> str:
    """``OpenSSL::Cipher::AES`` -> ``aes``; the last part that names one wins."""
    for part in reversed(re.split(r"[^A-Za-z0-9_]+", name)):
        alg = _norm_alg(part)
        if alg != "unknown":
            return alg
    return "unknown"


def resolve_ecb(m: re.Match) -> dict:
    """Decide whether an ECB mention selects the mode, and for which cipher.

    ECB is named in more places than it is used: a library that supports it
    declares a constant, lists it in an enum, and compares against it to
    refuse it. Only a value that goes somewhere counts -- assigned, passed to
    a call, or given as the ``mode`` of something -- together with the full
    cipher names (``aes-128-ecb``) that exist to be handed to a library.

    The algorithm comes from the match, or from the constructor or constant's
    owner next to it, and is ``unknown`` when neither says. ``MODE_ECB`` on
    its own genuinely does not say which cipher; reporting the mode and
    admitting the rest is the honest answer.
    """
    drop = {"skip": True}
    raw = (m.groupdict().get("alg") or "").strip()
    alg = _norm_alg(raw) if raw else "unknown"
    if alg.startswith(_ASYMMETRIC_KEYS):
        # `RSA/ECB/...` is the JCE spelling of "no mode": RSA encrypts one
        # block and has no ECB weakness. The Cipher rule reports the key
        # transport itself; an ECB defect here would be invented.
        return drop
    if raw and alg == "unknown":
        return drop                              # "ACVP-AES-ECB": an identifier

    before = m.string[max(0, m.start() - _BEFORE):m.start()]
    after = m.string[m.end():m.end() + _AFTER].lstrip()
    if not raw:
        # The constant's owner: `AES.` of `AES.MODE_ECB`, `Cipher` of
        # `CipherMode.ECB`.
        owner = re.search(r"[\w$\\]*(?:(?:\.|::|->)[\w$\\]*)*$", before).group(0)
        before = before[:len(before) - len(owner)]
        alg = _first_known(owner)
    before = before.rstrip()

    if after.startswith(("=", "!=")) or _COMPARED.search(before):
        return drop                              # compared, or being defined
    if after.startswith(":") and not before.endswith("?"):
        return drop                              # a dictionary key or a case
    call = _enclosing_call(before)
    if call and call[0] == "(" and _NOT_A_USE.search(re.split(r"\W+(?=\w)", call[1])[-1]):
        return drop

    if not raw:
        if (_MODE_LABEL.search(before) or before.endswith("=")
                or m.group(0)[1] in "-_"):               # '-ecb', part of a name
            used = True
        elif before.endswith(("(", ",")) and call and call[0] == "(":
            # A bare 'ecb' means nothing outside a call about ciphers: it is
            # also a bank.
            used = (m.lastgroup != "word" or _first_known(call[1]) != "unknown"
                    or re.search(r"crypt|cipher|mode|static|self", call[1], re.I))
        else:
            used = False
        if not used:
            return drop
        if alg == "unknown" and call and call[0] == "(":
            alg = _first_known(call[1])
    return {"algorithm": alg, "mode": "ecb", "context": m.group(0)[:80]}


# What separates the pieces of a key written as several string literals, and
# the escapes inside them.
_LITERAL_JOINTS = re.compile(
    r"""\\+[nrt]|[\s"'`,;()\[\]\\]+|(?<=["'`\s])[+.&]+(?=["'`\s])""")

# Base64 of a DER SEQUENCE, or of "openssh-key-v1". The shortest private key
# there is, an Ed25519 one, takes 64 characters.
_KEY_BODY = re.compile(r"(?:M[A-P]|b3BlbnNzaC1rZXktdjE)[A-Za-z0-9+/]{38}")
_ENCRYPTED_BODY = re.compile(r"Proc-Type:4ENCRYPTED.{0,80}?[A-Za-z0-9+/]{40}")


def resolve_pem(material_type: str) -> Callable[[re.Match], dict]:
    """A PEM header counts only when the encoded object follows it.

    The header text on its own is what every parser, writer and test of a
    file format contains.
    """
    def _r(m: re.Match) -> dict:
        rest = m.string[m.end():m.end() + 1000].partition("-----")[0]
        body = _LITERAL_JOINTS.sub("", rest)[:300]
        if not (_KEY_BODY.search(body) or _ENCRYPTED_BODY.search(body)):
            return {"skip": True}
        return {"algorithm": "unknown", "context": m.group(0),
                "extra": {"material_type": material_type}}
    return _r


def resolve_named(alg: str) -> Callable[[re.Match], dict]:
    """A rule whose algorithm is fixed regardless of what matched."""
    def _r(m: re.Match) -> dict:
        return {"algorithm": alg, "context": m.group(0)[:120]}
    return _r


def resolve_capture(m: re.Match) -> dict:
    """Take the algorithm name straight from the first named/first group."""
    raw = m.groupdict().get("transform") or (m.group(1) if m.re.groups else m.group(0))
    return {"algorithm": _norm_alg(raw or ""), "context": (raw or "").strip()}


def resolve_openssl_evp(m: re.Match) -> dict:
    """``EVP_aes_128_cbc`` -> aes-128 + cbc."""
    raw = m.group(0)
    body = raw.replace("EVP_", "").lower()
    bits = re.search(r"_(\d{3,4})_", "_" + body + "_")
    mode = None
    for md in _MODES:
        if body.endswith("_" + md) or ("_" + md + "_") in body:
            mode = md
            break
    fam = "3des" if "_ede" in body else body.split("_")[0]
    alg = _norm_alg(f"{fam}{bits.group(1)}" if bits and fam == "aes" else fam)
    return {"algorithm": alg, "mode": mode, "context": raw}


def resolve_mlkem(m: re.Match) -> dict:
    """The parameter set is in the name or it is not known."""
    size = re.search(r"512|768|1024", m.group(0))
    return {"algorithm": f"ml-kem-{size.group(0)}" if size else "ml-kem",
            "context": m.group(0)[:120]}


def resolve_node_cipher(m: re.Match) -> dict:
    """``aes-128-cbc`` -> aes-128 + cbc."""
    raw = (m.groupdict().get("transform") or m.group(1) or "").strip().lower()
    parts = raw.split("-")
    mode = parts[-1] if parts and parts[-1] in _MODES else None
    alg = _norm_alg("-".join(parts[:2]) if len(parts) > 1 and parts[1].isdigit() else parts[0])
    return {"algorithm": alg, "mode": mode, "context": raw}


def resolve_keysize(alg: str) -> Callable[[re.Match], dict]:
    """A generator call with an explicit key size, e.g. ``initialize(1024)``."""
    def _r(m: re.Match) -> dict:
        try:
            size = int(m.groupdict().get("size") or m.group(1))
        except (TypeError, ValueError):
            size = None
        key = f"{alg}-{size}" if size else alg
        return {"algorithm": key, "key_size": size, "context": m.group(0)[:120]}
    return _r


# --------------------------------------------------------------------------
# Rule definition
# --------------------------------------------------------------------------

def _literal_sets(items, exact: set, found: list) -> set:
    """Follow a parsed pattern, extending the literal strings matched so far.

    ``exact`` holds the texts the pattern can have matched up to here since it
    last matched something that is not literal. When that happens the set is
    complete: it is added to ``found`` and a new one is begun.
    """
    for op, arg in items:
        name = str(op)
        if name == "LITERAL":
            exact = {e + chr(arg) for e in exact}
            continue
        if (name == "IN" and all(str(kind) == "LITERAL" for kind, _ in arg)
                and len(exact) * len(arg) <= 60):
            exact = {e + chr(c) for e in exact for _, c in arg}
            continue
        if name in ("AT", "ASSERT", "ASSERT_NOT"):
            continue                             # matches no text of its own
        if name == "SUBPATTERN" and not arg[1] & re.IGNORECASE:
            exact = _literal_sets(arg[-1], exact, found)
            continue
        if name == "BRANCH":
            alternatives = []
            for alternative in arg[1]:
                inner: list[set] = []
                inner.append(_literal_sets(alternative, {""}, inner))
                alternatives.append(inner)
            tails = set().union(*(inner[-1] for inner in alternatives))
            if (all(len(inner) == 1 for inner in alternatives)
                    and len(exact) * len(tails) <= 60):
                exact = {e + t for e in exact for t in tails}
                continue
            # Whichever alternative matched, one of its own strings is there.
            found += [exact, set().union(*map(_best, alternatives))]
        else:
            found.append(exact)
            if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and arg[0]:
                found.append(_literal_sets(arg[2], {""}, found))
        exact = {""}
    return exact


def _best(sets: list) -> set:
    """The most selective set: the one whose shortest string is longest, and
    of equals the last, because the end of a name says more than its start."""
    return max(reversed(sets), key=lambda s: min(map(len, s)))


def required_literals(pattern: str, flags: int = 0) -> tuple[str, ...]:
    """Strings of which every match contains at least one; empty if unknown."""
    if _parser is None:
        return ()
    parsed = _parser.parse(pattern, flags)
    if parsed.state.flags & re.IGNORECASE:
        return ()
    found: list[set] = []
    found.append(_literal_sets(parsed, {""}, found))
    best = _best(found)
    return tuple(sorted(best)) if min(map(len, best)) >= 3 else ()


@dataclass
class SourceRule:
    id: str
    languages: tuple[str, ...]
    pattern: str
    resolve: Callable[[re.Match], dict]
    title: str
    detail: str = ""
    confidence: float = 0.75
    asset_type: str = ASSET_ALGORITHM
    flags: int = 0
    # What the matched API is *for*, when the API itself settles it. An
    # `RSA_sign` call is a signature whatever the key is; a
    # `KeyPairGenerator.getInstance("RSA")` call settles nothing, so it leaves
    # this empty and the finding stays purpose-unknown.
    purpose: str = ""
    # What the match proves. Source rules match call sites, so the default is
    # USED; rules that match an import or a provider reference override it.
    assurance: str = ASSURANCE_USED
    _compiled: Optional[re.Pattern] = None
    _literals: tuple[str, ...] = ()

    def compiled(self) -> re.Pattern:
        if self._compiled is None:
            self._literals = required_literals(self.pattern, self.flags)
            self._compiled = re.compile(self.pattern, self.flags)
        return self._compiled

    def matches(self, text: str) -> Iterator[re.Match]:
        """Every match in ``text``.

        Asking whether a word is in a file is ten times cheaper than searching
        the file for a pattern, and for most rules in most files it is all
        that has to be asked.
        """
        pattern = self.compiled()
        if self._literals and not any(w in text for w in self._literals):
            return iter(())
        return pattern.finditer(text)

    def applies_to(self, lang: str) -> bool:
        return "*" in self.languages or lang in self.languages


R = SourceRule
RULES: list[SourceRule] = []


def _add(*rules: SourceRule) -> None:
    RULES.extend(rules)


# ---- Java / JVM ----------------------------------------------------------

_add(
    R("java.cipher.getinstance", ("java",),
      r'Cipher\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,80})"',
      resolve_java_transform,
      "JCE cipher instantiated",
      "The transform string fixes the algorithm, mode and padding at this call site.",
      0.95),

    R("java.keypairgen", ("java",),
      r'KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,40})"',
      resolve_capture,
      "Asymmetric key pair generated",
      "Key pair generation is the point at which a quantum-vulnerable key enters the system.",
      0.95),

    R("java.keygen", ("java",),
      r'KeyGenerator\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,40})"',
      resolve_capture,
      "Symmetric key generated", "", 0.9, purpose=P.ENCRYPTION),

    R("java.signature", ("java",),
      r'Signature\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,50})"',
      resolve_java_signature,
      "Digital signature algorithm selected",
      "Signature schemes are Shor-broken; the digest half only affects collision resistance.",
      0.95),

    R("java.digest", ("java",),
      r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,30})"',
      resolve_capture,
      "Hash function selected", "", 0.95, purpose=P.HASHING),

    R("java.mac", ("java",),
      r'Mac\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,40})"',
      resolve_capture, "MAC algorithm selected", "", 0.9, purpose=P.AUTHENTICATION),

    R("java.keysize", ("java",),
      r'\.\s*initialize\s*\(\s*(?P<size>\d{3,5})\s*[,)]',
      resolve_keysize("rsa"),
      "Key size fixed at generation",
      "Reported as RSA unless a nearby getInstance resolves a different family.",
      0.55),

    R("java.ssl.context", ("java",),
      r'SSLContext\s*\.\s*getInstance\s*\(\s*"(?P<transform>TLS[^"]{0,10}|SSL[^"]{0,10})"',
      lambda m: {"algorithm": _tls_key(m.group("transform")),
                 "context": m.group("transform")},
      "TLS/SSL context created", "", 0.9, ASSET_PROTOCOL, purpose=P.TRANSPORT),

    R("java.random.weak", ("java",),
      r'new\s+java\.util\.Random\s*\(|(?<![\w.])new\s+Random\s*\(',
      resolve_named("weak-rng"),
      "Non-cryptographic random number generator",
      "java.util.Random is a linear congruential generator and is predictable from "
      "a small number of outputs. Use SecureRandom.",
      0.8, purpose=P.RANDOMNESS),

    R("java.bouncycastle", ("java",),
      r'org\.bouncycastle\.[\w.]+',
      resolve_named("unknown"),
      "BouncyCastle provider referenced",
      "Provider-level reference; the concrete algorithm depends on the call site.",
      0.4, assurance=ASSURANCE_CAPABILITY),

    # Framework wrapper classes. Application frameworks routinely hide the
    # primitive behind a domain class -- Shiro's Sha256Hash, AesCipherService
    # and so on. A scanner that only knows the JCE API misses all of it, which
    # is the single largest blind spot in rule-based crypto detection.
    R("java.wrapper.hash", ("java",),
      r'\bnew\s+(?P<transform>Md5|Sha1|Sha224|Sha256|Sha384|Sha512|'
      r'Sha3_?224|Sha3_?256|Sha3_?384|Sha3_?512|Blake2b|Blake2s)Hash\s*\(',
      resolve_capture,
      "Hash via framework wrapper class",
      "The primitive is hidden behind a framework class rather than a JCE call. "
      "Resolved from the class name.",
      0.85, purpose=P.HASHING),

    R("java.wrapper.cipher", ("java",),
      r'\bnew\s+(?P<transform>Aes|Blowfish|Des|TripleDes|Rc4)CipherService\s*\(',
      resolve_capture,
      "Cipher via framework wrapper class", "", 0.85, purpose=P.ENCRYPTION),

    R("java.secretkeyspec", ("java",),
      r'new\s+SecretKeySpec\s*\([^)]{0,120}?"(?P<transform>[A-Za-z0-9]{2,20})"\s*\)',
      resolve_capture,
      "Symmetric key material constructed", "", 0.85, purpose=P.ENCRYPTION),

    R("java.securerandom.algo", ("java",),
      r'SecureRandom\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,30})"',
      resolve_named("weak-rng"),
      "Explicit PRNG algorithm selected",
      "SHA1PRNG is not a NIST-approved DRBG and its behaviour varies by provider. "
      "Prefer the platform default constructor or an SP 800-90A DRBG.",
      0.75, purpose=P.RANDOMNESS),

    R("java.keystore", ("java",),
      r'KeyStore\s*\.\s*getInstance\s*\(\s*"(?P<transform>[A-Za-z0-9]{2,12})"',
      resolve_named("unknown"),
      "Key store opened",
      "Key stores hold long-lived private keys and certificates; each is a "
      "migration unit in its own right.",
      0.7, ASSET_MATERIAL),

    # A getInstance call whose argument is *not* a literal. We cannot resolve
    # the algorithm statically, so we report it as unresolved rather than
    # guessing. These are exactly the sites a human reviewer must look at.
    R("java.getinstance.dynamic", ("java",),
      r'\b(?:Cipher|MessageDigest|Signature|KeyGenerator|KeyPairGenerator|Mac)\s*\.\s*'
      r'getInstance\s*\(\s*(?![\'"])(?P<transform>[A-Za-z_][\w.()]{2,40})\s*[,)]',
      resolve_named("unknown"),
      "Cryptographic algorithm selected at runtime",
      "The algorithm is supplied by a variable or method call, so it cannot be "
      "resolved by static analysis. Reported as unresolved for manual review "
      "rather than guessed.",
      0.55),

    R("java.import.crypto", ("java",),
      r'^import\s+(?:javax\.crypto|java\.security)\.[\w.]+;',
      resolve_named("unknown"),
      "Cryptographic API imported",
      "File-level signal that this compilation unit performs cryptography.",
      0.3, ASSET_ALGORITHM, re.MULTILINE, assurance=ASSURANCE_CAPABILITY),
)


def _tls_key(raw: str) -> str:
    r = raw.strip().lower().replace("v", "").replace("tls", "").replace("ssl", "")
    return {"1": "tls1.0", "1.0": "tls1.0", "1.1": "tls1.1",
            "1.2": "tls1.2", "1.3": "tls1.3"}.get(r, "tls1.2")


# ---- Python (pattern rules; the AST pass in scanners/source.py is primary) -

_add(
    R("py.hashlib.weak", ("python",),
      r'hashlib\s*\.\s*(?P<transform>md5|sha1)\s*\(',
      resolve_capture,
      "Weak hash function",
      "MD5 and SHA-1 are collision-broken classically. Never acceptable for signatures.",
      0.95, purpose=P.HASHING),

    R("py.crypto.cipher", ("python",),
      r'(?:Crypto|Cryptodome)\.Cipher\.(?P<transform>AES|DES|DES3|ARC4|Blowfish)',
      resolve_capture, "PyCryptodome cipher used", "", 0.9, purpose=P.ENCRYPTION),

    R("py.rsa.generate", ("python",),
      r'rsa\.generate_private_key\s*\([^)]{0,2000}key_size\s*=\s*(?P<size>\d{3,5})',
      resolve_keysize("rsa"),
      "RSA key pair generated", "", 0.95),

    R("py.ec.curve", ("python",),
      r'ec\.(?P<transform>SECP256R1|SECP384R1|SECP521R1|SECP256K1)\s*\(',
      lambda m: {"algorithm": {"SECP256R1": "ecdsa-p-256", "SECP384R1": "ecdsa-p-384",
                               "SECP521R1": "ecdsa-p-521", "SECP256K1": "ecdsa-secp256k1"}
                 .get(m.group("transform"), "ecdsa"),
                 "context": m.group("transform"),
                 "purpose": P.UNKNOWN,
                 "purpose_evidence": "",
                 "extra": {"purpose_unresolved": _CURVE_ONLY}},
      "Elliptic curve selected",
      "Recorded under the ECDSA registry entry for this curve. The curve object "
      "alone serves ECDSA or ECDH, so the purpose is left unresolved.", 0.95),

    R("py.ec.ecdsa", ("python",), r'\bec\.ECDSA\s*\(',
      resolve_named("ecdsa"), "ECDSA signature algorithm selected", "", 0.9,
      purpose=P.SIGNATURE),
    R("py.ec.ecdh", ("python",), r'\bec\.ECDH\s*\(',
      resolve_named("ecdh"), "ECDH key agreement selected", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),

    R("py.ssl.legacy", ("python",),
      r'ssl\.PROTOCOL_(?P<transform>TLSv1(?:_1|_2)?|SSLv23|SSLv3)',
      lambda m: {"algorithm": {"TLSv1": "tls1.0", "TLSv1_1": "tls1.1",
                               "TLSv1_2": "tls1.2", "SSLv3": "ssl3.0",
                               "SSLv23": "tls1.2"}.get(m.group("transform"), "tls1.2"),
                 "context": m.group("transform")},
      "Legacy TLS protocol constant", "", 0.9, ASSET_PROTOCOL, purpose=P.TRANSPORT),

    R("py.random.weak", ("python",),
      r'(?<![\w.])random\s*\.\s*(?:random|randint|choice|randrange)\s*\(',
      resolve_named("weak-rng"),
      "Non-cryptographic random number generator",
      "Python's random module is a Mersenne Twister; its state is recoverable. "
      "Use the secrets module or os.urandom for anything security-bearing.",
      0.55, purpose=P.RANDOMNESS),
)

# ---- C / C++ / OpenSSL ---------------------------------------------------

_add(
    R("c.openssl.evp", ("c",),
      r'\bEVP_(?:aes|des|rc4|chacha)[a-z0-9_]*\b',
      resolve_openssl_evp, "OpenSSL EVP cipher", "", 0.9, purpose=P.ENCRYPTION),

    # RSA is split by API because the API is what settles the purpose.
    # RSA_sign and RSA_public_encrypt are the same algorithm doing two jobs
    # with two different post-quantum replacements.
    R("c.openssl.rsa.sign", ("c",),
      r'\bRSA_(?:sign|verify|sign_ASN1_OCTET_STRING|verify_ASN1_OCTET_STRING)\b'
      r'|\bEVP_(?:DigestSign|DigestVerify)[A-Za-z]*\s*\(',
      resolve_named("rsa"), "OpenSSL RSA signing API",
      "A signing call site. The replacement is a signature scheme, not a KEM.",
      0.9, purpose=P.SIGNATURE),

    R("c.openssl.rsa.encrypt", ("c",),
      r'\bRSA_(?:public_encrypt|private_decrypt)\b'
      r'|\bEVP_PKEY_(?:encrypt|decrypt)(?:_init)?\s*\(',
      resolve_named("rsa"), "OpenSSL RSA key transport API",
      "Public-key encryption of a short value is key transport. The "
      "replacement is a KEM or a hybrid group.",
      0.9, purpose=P.KEY_ESTABLISHMENT),

    R("c.openssl.rsa.keygen", ("c",),
      r'\bRSA_(?:generate_key(?:_ex)?|new)\b',
      resolve_named("rsa"), "OpenSSL RSA key generation",
      "Key generation is where a quantum-vulnerable key enters the system, but "
      "it does not reveal what the key will be used for. Purpose is left "
      "unresolved rather than assumed.",
      0.9),

    R("c.openssl.ecdsa", ("c",),
      r'\bECDSA_(?:do_sign|do_verify|sign|verify)\b|\bEC_KEY_(?:new|generate_key)\b',
      resolve_named("ecdsa"), "OpenSSL ECDSA / EC key API", "", 0.9,
      purpose=P.SIGNATURE),

    R("c.openssl.dh", ("c",),
      r'\bDH_(?:generate_key|compute_key|new)\b|\bECDH_compute_key\b',
      resolve_named("dh"), "OpenSSL Diffie-Hellman API", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),

    R("c.openssl.digest.weak", ("c",),
      r'\b(?P<transform>MD5|SHA1)_(?:Init|Update|Final)\b|\bEVP_(?P<t2>md5|sha1)\b',
      lambda m: {"algorithm": _norm_alg(m.group("transform") or m.group("t2") or ""),
                 "context": m.group(0)},
      "Weak hash function", "", 0.9, purpose=P.HASHING),

    R("c.openssl.des", ("c",),
      r'\bDES_(?:set_key|ecb_encrypt|ncbc_encrypt|ede3_cbc_encrypt)\b',
      resolve_named("3des"), "DES / Triple-DES API", "", 0.9, purpose=P.ENCRYPTION),

    R("c.rand.weak", ("c",),
      r'\bRAND_pseudo_bytes\b|(?<![\w.])\brand\s*\(\s*\)',
      resolve_named("weak-rng"),
      "Non-cryptographic random number generator",
      "RAND_pseudo_bytes is deprecated and rand() is not cryptographically secure.",
      0.6, purpose=P.RANDOMNESS),

    R("c.pqc.mlkem", ("c",),
      r'\b(?:OQS_KEM_kyber|ML_KEM|EVP_PKEY_ML_KEM|mlkem)[a-z0-9_]*\b',
      resolve_mlkem,
      "Post-quantum KEM in use",
      "Evidence of an already-migrated code path. Recorded so the CBOM shows "
      "progress, not only debt.",
      0.85, purpose=P.KEY_ESTABLISHMENT),
)

# ---- Go ------------------------------------------------------------------

_add(
    R("go.rsa.sign", ("go",),
      r'\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\b',
      resolve_named("rsa"), "Go crypto/rsa signing",
      "A signing call site. The replacement is ML-DSA, not a KEM.",
      0.9, purpose=P.SIGNATURE),
    R("go.rsa.encrypt", ("go",),
      r'\brsa\.(?:EncryptPKCS1v15|DecryptPKCS1v15|EncryptOAEP|DecryptOAEP|'
      r'DecryptPKCS1v15SessionKey)\b',
      resolve_named("rsa"), "Go crypto/rsa key transport",
      "Public-key encryption of a session key. The replacement is a KEM or a "
      "hybrid group.",
      0.9, purpose=P.KEY_ESTABLISHMENT),
    R("go.rsa.keygen", ("go",), r'\brsa\.GenerateKey\b',
      resolve_named("rsa"), "Go crypto/rsa key generation",
      "Generation does not reveal the key's purpose; left unresolved.",
      0.9),
    R("go.ecdsa", ("go",), r'\becdsa\.(?:GenerateKey|Sign|Verify|SignASN1|VerifyASN1)\b',
      resolve_named("ecdsa"), "Go crypto/ecdsa used", "", 0.9,
      purpose=P.SIGNATURE),
    R("go.ecdh", ("go",), r'\becdh\.(?:P256|P384|P521|X25519)\s*\(',
      resolve_named("ecdh"), "Go crypto/ecdh key agreement", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),
    R("go.ed25519", ("go",), r'\bed25519\.(?:GenerateKey|Sign|Verify)\b',
      resolve_named("ed25519"), "Go crypto/ed25519 used", "", 0.9,
      purpose=P.SIGNATURE),
    R("go.weakhash", ("go",), r'"crypto/(?P<transform>md5|sha1)"|\b(?P<t2>md5|sha1)\.(?:New|Sum)\b',
      lambda m: {"algorithm": _norm_alg(m.group("transform") or m.group("t2") or ""),
                 "context": m.group(0)},
      "Weak hash function", "", 0.9, purpose=P.HASHING),
    R("go.des", ("go",), r'"crypto/des"|\bdes\.New(?:TripleDES)?Cipher\b',
      resolve_named("3des"), "DES / Triple-DES used", "", 0.9, purpose=P.ENCRYPTION),
    R("go.mathrand", ("go",), r'"math/rand"',
      resolve_named("weak-rng"),
      "Non-cryptographic random number generator",
      "math/rand is deterministic. Use crypto/rand for key material.", 0.7, purpose=P.RANDOMNESS),
)

# ---- Node / JavaScript ---------------------------------------------------

_add(
    R("js.createcipher", ("js",),
      r'createCipheriv\s*\(\s*[\'"](?P<transform>[a-z0-9\-]{3,30})[\'"]',
      resolve_node_cipher, "Node cipher instantiated", "", 0.9, purpose=P.ENCRYPTION),
    R("js.createhash", ("js",),
      r'createHash\s*\(\s*[\'"](?P<transform>md4|md5|sha1|sha224|sha256|sha384|sha512|'
      r'sha3-224|sha3-256|sha3-384|sha3-512|shake128|shake256|'
      r'blake2b512|blake2s256)[\'"]',
      resolve_capture, "Hash function selected", "", 0.9, purpose=P.HASHING),
    R("js.generatekeypair", ("js",),
      r'generateKeyPair(?:Sync)?\s*\(\s*[\'"](?P<transform>rsa|ec|ed25519|dsa)[\'"]',
      resolve_capture, "Key pair generated", "", 0.9),
    R("js.mathrandom", ("js",),
      r'\bMath\.random\s*\(\s*\)',
      resolve_named("weak-rng"),
      "Non-cryptographic random number generator",
      "Math.random is not seeded from a secure source and must never produce key "
      "material, tokens or nonces.", 0.6, purpose=P.RANDOMNESS),
)

# ---- C# / Ruby / PHP -----------------------------------------------------

_add(
    R("cs.crypto", ("csharp",),
      r'\bnew\s+(?P<transform>RSACryptoServiceProvider|DSACryptoServiceProvider|'
      r'MD5CryptoServiceProvider|SHA1Managed|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\b',
      lambda m: {"algorithm": _norm_alg(
          m.group("transform").replace("CryptoServiceProvider", "").replace("Managed", "")),
          "context": m.group("transform")},
      ".NET cryptographic provider", "", 0.9),
    R("php.weakhash", ("php",),
      r'\b(?P<transform>md5|sha1)\s*\(', resolve_capture,
      "Weak hash function", "", 0.85, purpose=P.HASHING),
    R("php.hash", ("php",),
      r'\bhash\s*\(\s*[\'"](?P<transform>[a-z0-9\-]{3,12})[\'"]',
      resolve_capture, "Hash function selected",
      "PHP's hash() names the algorithm in its first argument.", 0.9,
      purpose=P.HASHING),
    R("php.mcrypt", ("php",),
      r'\bmcrypt_[a-z_]+\s*\(', resolve_named("unknown"),
      "Removed mcrypt extension", "mcrypt was removed in PHP 7.2.", 0.7, purpose=P.ENCRYPTION),
    R("ruby.digest", ("ruby",),
      r'\bDigest::(?P<transform>MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\b',
      resolve_capture, "Hash function selected", "", 0.9, purpose=P.HASHING),
)

# ---- Modern digests -------------------------------------------------------
#
# Previously unreachable. The registry knew only SHA3-256 and the scanner
# mapped SHA3-512 onto it, so no SHA-3 variant except one could be reported at
# its real identity and BLAKE2 could not be reported at all.

_add(
    R("java.digest.sha3", ("java",),
      r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?P<transform>SHA3-(?:224|256|384|512))"',
      resolve_capture, "SHA-3 hash function selected",
      "Recorded at its actual output length. SHA3-512 is not SHA3-256.",
      0.95, purpose=P.HASHING),

    R("py.hashlib.modern", ("python",),
      r'hashlib\s*\.\s*(?P<transform>sha3_224|sha3_256|sha3_384|sha3_512|'
      r'shake_128|shake_256|blake2b|blake2s)\s*\(',
      resolve_capture, "Hash function selected",
      "Resolved to the exact variant named at the call site.",
      0.95, purpose=P.HASHING),

    R("go.hash.modern", ("go",),
      r'"golang\.org/x/crypto/(?P<transform>sha3|blake2b|blake2s)"'
      r'|\b(?P<t2>sha3|blake2b|blake2s)\.(?:New|Sum|New256|New512|Sum256|Sum512)\b',
      lambda m: {"algorithm": _norm_alg(m.group("transform") or m.group("t2") or ""),
                 "context": m.group(0)},
      "Hash function selected", "", 0.85, purpose=P.HASHING),

    R("c.openssl.digest.modern", ("c",),
      r'\bEVP_(?P<transform>sha3_224|sha3_256|sha3_384|sha3_512|'
      r'shake128|shake256|blake2b512|blake2s256)\b',
      resolve_capture, "Hash function selected", "", 0.9, purpose=P.HASHING),

    R("java.keyagreement", ("java",),
      r'KeyAgreement\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,30})"',
      resolve_capture, "Key agreement algorithm selected",
      "A key agreement call site. The replacement is a KEM or a hybrid group.",
      0.95, purpose=P.KEY_ESTABLISHMENT),
)

# ---- Rust ------------------------------------------------------------------
#
# Pattern rules over the RustCrypto crates (rsa, aes, aes-gcm, sha1, md-5,
# sha2, des, p256/p384, ed25519-dalek, x25519-dalek, ml-kem), ring and the
# openssl crate. Pattern matching only: a type that is imported and never
# constructed is not reached by these rules, and a value passed through a
# generic parameter is not followed. See docs/research/LIMITATIONS.md.

def _resolve_rust_aes(m: re.Match) -> dict:
    bits = m.group("bits")
    mode = "gcm-siv" if m.group("siv") else ("gcm" if m.group("gcm") else None)
    return {"algorithm": f"aes-{bits}", "key_size": int(bits), "mode": mode,
            "context": m.group(0)}


def _resolve_suffix_size(prefix: str) -> Callable[[re.Match], dict]:
    def _r(m: re.Match) -> dict:
        return {"algorithm": f"{prefix}{m.group('n')}", "context": m.group(0)}
    return _r


_RING_SIG = {
    "ECDSA_P256": "ecdsa-p-256", "ECDSA_P384": "ecdsa-p-384",
    "ED25519": "ed25519", "RSA_PKCS1": "rsa", "RSA_PSS": "rsa",
}
_RING_AGREE = {"X25519": "x25519", "ECDH_P256": "ecdh", "ECDH_P384": "ecdh"}


def _resolve_ring(table: dict, padding: bool = False) -> Callable[[re.Match], dict]:
    def _r(m: re.Match) -> dict:
        name = m.group("transform").upper()
        alg = next((v for k, v in table.items() if name.startswith(k)), "unknown")
        out = {"algorithm": alg, "context": m.group(0)}
        if padding and name.startswith("RSA_PSS"):
            out["padding"] = "pss"
        elif padding and name.startswith("RSA_PKCS1"):
            out["padding"] = "pkcs1v15"
        return out
    return _r


def _resolve_rust_openssl_cipher(m: re.Match) -> dict:
    return resolve_openssl_evp(re.match(r".*", "EVP_" + m.group("transform")))


_add(
    R("rust.rsa.keygen", ("rust",),
      r'\bRsaPrivateKey\s*::\s*new\s*\([^,()]*,\s*(?P<size>\d{3,5})\s*\)',
      resolve_keysize("rsa"), "Rust rsa crate key generation",
      "Generation does not reveal the key's purpose; left unresolved.", 0.9),
    R("rust.rsa.keygen.unsized", ("rust",),
      r'\bRsaPrivateKey\s*::\s*new\s*\((?![^,()]*,\s*\d{3,5}\s*\))',
      resolve_named("rsa"), "Rust rsa crate key generation",
      "Key size is not a literal at the call site.", 0.85),
    R("rust.rsa.sign", ("rust",),
      r'\b(?:Pkcs1v15Sign|pss\s*::\s*(?:Blinded)?SigningKey|pkcs1v15\s*::\s*SigningKey|'
      r'pss\s*::\s*VerifyingKey|pkcs1v15\s*::\s*VerifyingKey)\b',
      resolve_named("rsa"), "Rust rsa crate signing",
      "A signing call site. The replacement is ML-DSA, not a KEM.", 0.9,
      purpose=P.SIGNATURE),
    R("rust.rsa.encrypt", ("rust",),
      r'\b(?:Pkcs1v15Encrypt|Oaep\s*::\s*new(?:_with_mgf_hash)?)\b',
      lambda m: {"algorithm": "rsa", "context": m.group(0),
                 "padding": "oaep" if "Oaep" in m.group(0) else "pkcs1v15"},
      "Rust rsa crate key transport",
      "Public-key encryption of a key. The replacement is a KEM-based construction.",
      0.9, purpose=P.KEY_ESTABLISHMENT),
    R("rust.ring.signature", ("rust",),
      r'\bsignature\s*::\s*(?P<transform>ECDSA_P256_SHA256_\w+|ECDSA_P384_SHA384_\w+|'
      r'ED25519|RSA_PKCS1_\w+|RSA_PSS_\w+)\b',
      _resolve_ring(_RING_SIG, padding=True), "ring signature algorithm", "", 0.9,
      purpose=P.SIGNATURE),
    R("rust.ring.agreement", ("rust",),
      r'\bagreement\s*::\s*(?P<transform>X25519|ECDH_P256|ECDH_P384)\b',
      _resolve_ring(_RING_AGREE), "ring key agreement", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),
    R("rust.ecdsa", ("rust",),
      r'\bp(?P<n>256|384|521)\s*::\s*ecdsa\s*::\s*(?:SigningKey|VerifyingKey|Signature)\b',
      _resolve_suffix_size("ecdsa-p-"), "Rust ECDSA (RustCrypto)", "", 0.9,
      purpose=P.SIGNATURE),
    R("rust.ecdh", ("rust",),
      r'\bp(?:256|384|521)\s*::\s*ecdh\s*::\s*(?:EphemeralSecret|diffie_hellman)\b',
      resolve_named("ecdh"), "Rust ECDH (RustCrypto)", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),
    R("rust.ed25519", ("rust",),
      r'\bed25519_dalek\s*::\s*(?:SigningKey|VerifyingKey|Signature|Keypair)\b',
      resolve_named("ed25519"), "Ed25519 (ed25519-dalek)", "", 0.9,
      purpose=P.SIGNATURE),
    R("rust.x25519", ("rust",),
      r'\bx25519_dalek\s*::\s*(?:EphemeralSecret|StaticSecret|PublicKey|ReusableSecret)\b',
      resolve_named("x25519"), "X25519 (x25519-dalek)", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),
    R("rust.weakhash", ("rust",),
      r'\b(?P<transform>Md5|Sha1)\s*::\s*(?:new|digest)\b|\bmd5\s*::\s*compute\s*\(',
      lambda m: {"algorithm": "md5" if (m.group("transform") or "md5").lower() == "md5"
                 else "sha1", "context": m.group(0)},
      "Weak hash function", "", 0.9, purpose=P.HASHING),
    R("rust.sha2", ("rust",),
      r'\bSha(?P<transform>224|256|384|512)\s*::\s*(?:new|digest)\b',
      lambda m: {"algorithm": f"sha{m.group('transform')}", "context": m.group(0)},
      "Hash function selected", "", 0.9, purpose=P.HASHING),
    R("rust.aes", ("rust",),
      r'\bAes(?P<bits>128|192|256)(?P<gcm>Gcm)?(?P<siv>Siv)?\b(?=\s*(?:::|<|\{|\())',
      _resolve_rust_aes, "AES (RustCrypto)", "", 0.85, purpose=P.ENCRYPTION),
    R("rust.chacha", ("rust",),
      r'\b(?:X?ChaCha20Poly1305)\s*::\s*new\b',
      resolve_named("chacha20"), "ChaCha20-Poly1305 (RustCrypto)", "", 0.9,
      purpose=P.ENCRYPTION),
    R("rust.des", ("rust",),
      r'\bdes\s*::\s*(?:Des|TdesEde3|TdesEde2)\b',
      resolve_named("3des"), "DES / Triple-DES (RustCrypto)", "", 0.9,
      purpose=P.ENCRYPTION),
    R("rust.openssl.rsa", ("rust",),
      r'\bRsa\s*::\s*generate\s*\(\s*(?P<size>\d{3,5})\s*\)',
      resolve_keysize("rsa"), "openssl crate RSA key generation", "", 0.9),
    R("rust.openssl.digest", ("rust",),
      r'\bMessageDigest\s*::\s*(?P<transform>md5|sha1|sha224|sha256|sha384|sha512|'
      r'sha3_256|sha3_512)\s*\(\s*\)',
      resolve_capture, "openssl crate digest", "", 0.9, purpose=P.HASHING),
    R("rust.openssl.cipher", ("rust",),
      r'\bCipher\s*::\s*(?P<transform>(?:aes_(?:128|192|256)|des_ede3|des|rc4|bf|chacha20)'
      r'(?:_[a-z0-9]+)*)\s*\(\s*\)',
      lambda m: resolve_openssl_evp(re.search(r".+", "EVP_" + m.group("transform"))),
      "openssl crate cipher", "", 0.9, purpose=P.ENCRYPTION),
    R("rust.smallrng", ("rust",),
      r'\b(?:SmallRng|rand_pcg\s*::\s*Pcg\w*)\b',
      resolve_named("weak-rng"), "Non-cryptographic random number generator",
      "SmallRng and PCG are fast, predictable generators; use OsRng or a CSPRNG "
      "for key material.", 0.7, purpose=P.RANDOMNESS),
    R("rust.mlkem", ("rust",),
      r'\bMlKem(?P<n>512|768|1024)\b',
      _resolve_suffix_size("ml-kem-"), "Post-quantum KEM in use (ml-kem crate)",
      "Evidence of an already-migrated code path.", 0.85,
      purpose=P.KEY_ESTABLISHMENT),
)

# ---- Swift -----------------------------------------------------------------
#
# CryptoKit, CommonCrypto and the Security framework. Pattern matching only,
# with the same limits as the Rust rules.

_SWIFT_CURVE = {"256": "p-256", "384": "p-384", "521": "p-521"}

_add(
    R("swift.cryptokit.hash", ("swift",),
      r'\b(?:Insecure\s*\.\s*)?(?P<transform>MD5|SHA1|SHA256|SHA384|SHA512)\s*\.\s*hash\s*\(',
      resolve_capture, "CryptoKit hash", "", 0.9, purpose=P.HASHING),
    R("swift.cryptokit.hmac", ("swift",),
      r'\bHMAC\s*<\s*(?:Insecure\s*\.\s*)?(?P<transform>MD5|SHA1|SHA256|SHA384|SHA512)\s*>',
      resolve_capture, "CryptoKit HMAC",
      "A MAC: security rests on the hash's keyed behaviour, not on collision "
      "resistance.", 0.9, purpose=P.AUTHENTICATION),
    R("swift.cryptokit.aesgcm", ("swift",),
      r'\bAES\s*\.\s*GCM\s*\.\s*(?:seal|open|SealedBox)\b',
      lambda m: {"algorithm": "aes", "mode": "gcm", "context": m.group(0)},
      "CryptoKit AES-GCM", "Key size is set by the SymmetricKey, not at this call.",
      0.9, purpose=P.ENCRYPTION),
    R("swift.cryptokit.chachapoly", ("swift",),
      r'\bChaChaPoly\s*\.\s*(?:seal|open|SealedBox)\b',
      resolve_named("chacha20"), "CryptoKit ChaChaPoly", "", 0.9, purpose=P.ENCRYPTION),
    R("swift.cryptokit.ecdsa", ("swift",),
      r'\bP(?P<n>256|384|521)\s*\.\s*Signing\s*\.',
      lambda m: {"algorithm": f"ecdsa-{_SWIFT_CURVE[m.group('n')]}", "context": m.group(0)},
      "CryptoKit ECDSA", "", 0.9, purpose=P.SIGNATURE),
    R("swift.cryptokit.ecdh", ("swift",),
      r'\bP(?:256|384|521)\s*\.\s*KeyAgreement\s*\.',
      resolve_named("ecdh"), "CryptoKit ECDH", "", 0.9, purpose=P.KEY_ESTABLISHMENT),
    R("swift.cryptokit.ed25519", ("swift",),
      r'\bCurve25519\s*\.\s*Signing\s*\.',
      resolve_named("ed25519"), "CryptoKit Ed25519", "", 0.9, purpose=P.SIGNATURE),
    R("swift.cryptokit.x25519", ("swift",),
      r'\bCurve25519\s*\.\s*KeyAgreement\s*\.',
      resolve_named("x25519"), "CryptoKit X25519", "", 0.9, purpose=P.KEY_ESTABLISHMENT),
    R("swift.cryptokit.mlkem", ("swift",),
      r'\bMLKEM(?P<n>768|1024)\b',
      _resolve_suffix_size("ml-kem-"), "CryptoKit ML-KEM",
      "Evidence of an already-migrated code path.", 0.85, purpose=P.KEY_ESTABLISHMENT),
    R("swift.cryptokit.mldsa", ("swift",),
      r'\bMLDSA(?P<n>65|87)\b',
      _resolve_suffix_size("ml-dsa-"), "CryptoKit ML-DSA",
      "Evidence of an already-migrated code path.", 0.85, purpose=P.SIGNATURE),
    R("swift.commoncrypto.digest", ("swift",),
      r'\bCC_(?P<transform>MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\s*\(',
      resolve_capture, "CommonCrypto digest", "", 0.9, purpose=P.HASHING),
    R("swift.commoncrypto.cipher", ("swift",),
      r'\bkCCAlgorithm(?P<transform>AES128|AES|3DES|DES|RC4|RC2|Blowfish|CAST)\b',
      lambda m: {"algorithm": {"AES128": "aes", "AES": "aes"}.get(
          m.group("transform"), _norm_alg(m.group("transform"))), "context": m.group(0)},
      "CommonCrypto cipher",
      "kCCAlgorithmAES128 names the 128-bit block, not the key size.", 0.9,
      purpose=P.ENCRYPTION),
    R("swift.commoncrypto.ecb", ("swift",),
      r'\bkCCOptionECBMode\b',
      lambda m: {"algorithm": "unknown", "mode": "ecb", "context": m.group(0)},
      "ECB mode of operation",
      "ECB leaks plaintext structure; a defect regardless of key size.", 0.85,
      purpose=P.ENCRYPTION),
    R("swift.security.rsa.sign", ("swift",),
      r'\bkSecKeyAlgorithmRSASignature\w*',
      lambda m: {"algorithm": "rsa", "context": m.group(0),
                 "padding": "pss" if "PSS" in m.group(0) else "pkcs1v15"},
      "Security framework RSA signature", "", 0.9, purpose=P.SIGNATURE),
    R("swift.security.rsa.encrypt", ("swift",),
      r'\bkSecKeyAlgorithmRSAEncryption\w*',
      lambda m: {"algorithm": "rsa", "context": m.group(0),
                 "padding": "oaep" if "OAEP" in m.group(0) else "pkcs1v15"},
      "Security framework RSA encryption",
      "Public-key encryption of a key. The replacement is a KEM-based construction.",
      0.9, purpose=P.KEY_ESTABLISHMENT),
    R("swift.security.ecdsa", ("swift",),
      r'\bkSecKeyAlgorithmECDSASignature\w*',
      resolve_named("ecdsa"), "Security framework ECDSA", "", 0.9, purpose=P.SIGNATURE),
    R("swift.security.ecdh", ("swift",),
      r'\bkSecKeyAlgorithmECDHKeyExchange\w*',
      resolve_named("ecdh"), "Security framework ECDH", "", 0.9,
      purpose=P.KEY_ESTABLISHMENT),
)

# ---- Cross-language: key material and dangerous constructs ---------------

_add(
    R("any.private.key.inline", ("*",),
      r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',
      resolve_pem("private-key"),
      "Private key embedded in source",
      "A private key committed to a repository is compromised the moment the "
      "repository is cloned, independent of any quantum consideration.",
      0.98, ASSET_MATERIAL, assurance=ASSURANCE_OBSERVED),

    R("any.certificate.inline", ("*",),
      r'-----BEGIN CERTIFICATE-----',
      resolve_pem("certificate"),
      "Certificate embedded in source", "", 0.9, ASSET_MATERIAL, assurance=ASSURANCE_OBSERVED),

    R("any.hardcoded.secret", ("*",),
      r'(?i)\b(?:secret_key|private_key|api_secret|encryption_key|aes_key|passphrase)\s*'
      r'[=:]\s*[\'"][A-Za-z0-9+/=_\-]{16,}[\'"]',
      lambda m: {"algorithm": "unknown", "context": m.group(0)[:120],
                 "extra": {"material_type": "credential"}},
      "Hardcoded secret",
      "Key material in source cannot be rotated without a code change, which is "
      "the opposite of crypto-agility.",
      0.7, ASSET_MATERIAL, assurance=ASSURANCE_OBSERVED),

    R("any.ecb.mode", ("*",),
      # "AES/ECB/PKCS5Padding", 'aes-128-ecb', and the tail of a name that is
      # put together from pieces: '-ecb'.
      r'["\'](?:(?P<alg>[A-Za-z][A-Za-z0-9]{1,15}(?:[-_][A-Za-z0-9]{1,8}){0,2})[-_/]|[-_])'
      r'(?:ECB|ecb)(?:/[A-Za-z0-9]{0,40})?["\']'
      # AES.MODE_ECB, CipherMode.ECB, blockMode: ECB()
      r'|MODE_ECB\b|[Mm]odes?(?:\.|::)(?:ECB|Ecb)\b|\bECB\s*\(\s*\)'
      # new AES('ecb')
      r'|(?P<word>["\'](?:ECB|ecb)["\'])',
      resolve_ecb,
      "ECB mode of operation",
      "ECB leaks plaintext structure because identical blocks encrypt identically. "
      "It is a defect regardless of key size or quantum threat.",
      0.85, purpose=P.ENCRYPTION),
)

# Rules indexed by language for fast dispatch.
_BY_LANG: dict[str, list[SourceRule]] = {}


def rules_for(lang: str) -> list[SourceRule]:
    if lang not in _BY_LANG:
        names = (lang, *_ALSO_READ_AS.get(lang, ()))
        _BY_LANG[lang] = [r for r in RULES if any(r.applies_to(n) for n in names)]
    return _BY_LANG[lang]


def language_for(path: str) -> Optional[str]:
    return EXT_LANG.get(os.path.splitext(path)[1].lower())
