"""Swift: CryptoKit, CommonCrypto and the Security framework.

Pattern matching only, with the same limits as the Rust rules.
"""

from __future__ import annotations

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import _norm_alg, _resolve_suffix_size, resolve_capture, resolve_named

_SWIFT_CURVE = {"256": "p-256", "384": "p-384", "521": "p-521"}


RULES = [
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
]
