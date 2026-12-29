"""Go: the standard library and golang.org/x/crypto."""

from __future__ import annotations

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import _norm_alg, resolve_named

RULES = [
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

    R("go.hash.modern", ("go",),
      r'"golang\.org/x/crypto/(?P<transform>sha3|blake2b|blake2s)"'
      r'|\b(?P<t2>sha3|blake2b|blake2s)\.(?:New|Sum|New256|New512|Sum256|Sum512)\b',
      lambda m: {"algorithm": _norm_alg(m.group("transform") or m.group("t2") or ""),
                 "context": m.group(0)},
      "Hash function selected", "", 0.85, purpose=P.HASHING),
]
