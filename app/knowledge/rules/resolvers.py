"""From a matched name to a registry key.

These helpers are shared by the rules of several languages. A resolver that
only one language needs lives next to that language's rules.
"""

from __future__ import annotations

import re
from typing import Callable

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


def _resolve_suffix_size(prefix: str) -> Callable[[re.Match], dict]:
    def _r(m: re.Match) -> dict:
        return {"algorithm": f"{prefix}{m.group('n')}", "context": m.group(0)}
    return _r
