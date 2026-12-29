"""Rust: the RustCrypto crates (rsa, aes, aes-gcm, sha1, md-5, sha2, des,
p256/p384, ed25519-dalek, x25519-dalek, ml-kem), ring and the openssl crate.

Pattern matching only: a type that is imported and never constructed is not
reached by these rules, and a value passed through a generic parameter is not
followed. See docs/research/LIMITATIONS.md.
"""

from __future__ import annotations

import re
from typing import Callable

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import (
    _resolve_suffix_size, resolve_capture, resolve_keysize, resolve_named,
    resolve_openssl_evp,
)


def _resolve_rust_aes(m: re.Match) -> dict:
    bits = m.group("bits")
    mode = "gcm-siv" if m.group("siv") else ("gcm" if m.group("gcm") else None)
    return {"algorithm": f"aes-{bits}", "key_size": int(bits), "mode": mode,
            "context": m.group(0)}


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


RULES = [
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
]
