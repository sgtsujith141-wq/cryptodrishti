"""C, C++ and Objective-C: OpenSSL."""

from __future__ import annotations

import re

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import _norm_alg, resolve_capture, resolve_named, resolve_openssl_evp


def resolve_mlkem(m: re.Match) -> dict:
    """The parameter set is in the name or it is not known."""
    size = re.search(r"512|768|1024", m.group(0))
    return {"algorithm": f"ml-kem-{size.group(0)}" if size else "ml-kem",
            "context": m.group(0)[:120]}


RULES = [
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

    R("c.openssl.digest.modern", ("c",),
      r'\bEVP_(?P<transform>sha3_224|sha3_256|sha3_384|sha3_512|'
      r'shake128|shake256|blake2b512|blake2s256)\b',
      resolve_capture, "Hash function selected", "", 0.9, purpose=P.HASHING),
]
