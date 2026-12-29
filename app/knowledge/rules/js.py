"""JavaScript and TypeScript: the Node crypto module."""

from __future__ import annotations

import re

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import _MODES, _norm_alg, resolve_capture, resolve_named


def resolve_node_cipher(m: re.Match) -> dict:
    """``aes-128-cbc`` -> aes-128 + cbc."""
    raw = (m.groupdict().get("transform") or m.group(1) or "").strip().lower()
    parts = raw.split("-")
    mode = parts[-1] if parts and parts[-1] in _MODES else None
    alg = _norm_alg("-".join(parts[:2]) if len(parts) > 1 and parts[1].isdigit() else parts[0])
    return {"algorithm": alg, "mode": mode, "context": raw}


RULES = [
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
]
