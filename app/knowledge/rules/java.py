"""Java, Kotlin, Scala and Groovy: the JCE, and wrappers around it."""

from __future__ import annotations

import re

from ...models import (
    ASSET_ALGORITHM, ASSET_MATERIAL, ASSET_PROTOCOL, ASSURANCE_CAPABILITY,
)
from .. import purposes as P
from .base import SourceRule as R
from .resolvers import (
    _ASYMMETRIC_KEYS, _MODES, _norm_alg, resolve_capture,
    resolve_keysize, resolve_named,
)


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


def _tls_key(raw: str) -> str:
    r = raw.strip().lower().replace("v", "").replace("tls", "").replace("ssl", "")
    return {"1": "tls1.0", "1.0": "tls1.0", "1.1": "tls1.1",
            "1.2": "tls1.2", "1.3": "tls1.3"}.get(r, "tls1.2")


RULES = [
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

    R("java.digest.sha3", ("java",),
      r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?P<transform>SHA3-(?:224|256|384|512))"',
      resolve_capture, "SHA-3 hash function selected",
      "Recorded at its actual output length. SHA3-512 is not SHA3-256.",
      0.95, purpose=P.HASHING),

    R("java.keyagreement", ("java",),
      r'KeyAgreement\s*\.\s*getInstance\s*\(\s*"(?P<transform>[^"]{2,30})"',
      resolve_capture, "Key agreement algorithm selected",
      "A key agreement call site. The replacement is a KEM or a hybrid group.",
      0.95, purpose=P.KEY_ESTABLISHMENT),
]
