"""Python pattern rules.

The AST pass in ``scanners/source.py`` is primary. These are all there is for
Cython and for Python that does not parse.
"""

from __future__ import annotations

from ...models import ASSET_PROTOCOL
from .. import purposes as P
from .base import SourceRule as R
from .resolvers import _CURVE_ONLY, resolve_capture, resolve_keysize, resolve_named

RULES = [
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

    R("py.hashlib.modern", ("python",),
      r'hashlib\s*\.\s*(?P<transform>sha3_224|sha3_256|sha3_384|sha3_512|'
      r'shake_128|shake_256|blake2b|blake2s)\s*\(',
      resolve_capture, "Hash function selected",
      "Resolved to the exact variant named at the call site.",
      0.95, purpose=P.HASHING),
]
