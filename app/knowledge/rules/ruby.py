"""Ruby: the Digest module."""

from __future__ import annotations

from .. import purposes as P
from .base import SourceRule as R
from .resolvers import resolve_capture

RULES = [
    R("ruby.digest", ("ruby",),
      r'\bDigest::(?P<transform>MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\b',
      resolve_capture, "Hash function selected", "", 0.9, purpose=P.HASHING),
]
