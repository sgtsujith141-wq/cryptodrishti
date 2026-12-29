"""PHP: built-in digests and mcrypt."""

from __future__ import annotations

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import resolve_capture, resolve_named

RULES = [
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
]
