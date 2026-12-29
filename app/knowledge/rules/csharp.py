"""C#: the .NET providers."""

from __future__ import annotations

from .base import SourceRule as R
from .resolvers import _norm_alg

RULES = [
    R("cs.crypto", ("csharp",),
      r'\bnew\s+(?P<transform>RSACryptoServiceProvider|DSACryptoServiceProvider|'
      r'MD5CryptoServiceProvider|SHA1Managed|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\b',
      lambda m: {"algorithm": _norm_alg(
          m.group("transform").replace("CryptoServiceProvider", "").replace("Managed", "")),
          "context": m.group("transform")},
      ".NET cryptographic provider", "", 0.9),
]
