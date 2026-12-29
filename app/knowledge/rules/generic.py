"""Rules for every language: key material and dangerous constructs."""

from __future__ import annotations

import re
from typing import Callable, Optional

from ...models import ASSET_MATERIAL, ASSURANCE_OBSERVED
from .. import algorithms as K
from .. import purposes as P
from .base import SourceRule as R
from .resolvers import _ASYMMETRIC_KEYS, _norm_alg

# What stands to the left of a match, close enough to say what it is part of.
_BEFORE = 300

_AFTER = 40

# Calls that ask about their argument, or print it, instead of using it.
_NOT_A_USE = re.compile(
    r"equal|same|compare|contains?$|includes?$|include\?|in_?array|index_?of"
    r"|starts_?with|ends_?with|str(?:n|case|ncase|i)?cmp|strlen|sizeof|is_a$"
    r"|match|alias|print|echo|log$|error|skip|describe"
    r"|^(?:if|elif|elsif|elseif|while|switch|unless|catch|test|it)$", re.IGNORECASE)

_COMPARED = re.compile(r"(?:[=!]==?|<>|=~|\b(?:case|const|define|is|in|not|eq|when))$")

_MODE_LABEL = re.compile(r"mode[\"']?\s*(?:=>|:)$", re.IGNORECASE)


def _enclosing_call(before: str) -> Optional[tuple[str, str]]:
    """The bracket still open at the end of ``before``, and what precedes it.

    ``new AES(`` gives ``("(", "AES")``. ``None`` when a statement ends before
    any bracket is found.
    """
    depth = 0
    for i in range(len(before) - 1, -1, -1):
        c = before[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                name = re.search(r"([\w$.:>\\-]*[\w$?])\s*$", before[:i])
                return c, name.group(1) if name else ""
            depth -= 1
        elif c == ";" and depth == 0:
            return None
    return None


def _block_cipher(name: str) -> str:
    """``OpenSSL::Cipher::AES`` -> ``aes``; the last part that names one wins.

    Only a block cipher has modes: the BCRYPT of ``BCRYPT_CHAIN_MODE_ECB`` is
    a Windows library, not a password hash.
    """
    for part in reversed(re.split(r"[^A-Za-z0-9_]+", name)):
        alg = _norm_alg(part)
        if K.get(alg).primitive == K.PRIM_BLOCK_CIPHER:
            return alg
    return "unknown"


def resolve_ecb(m: re.Match) -> dict:
    """Decide whether an ECB mention selects the mode, and for which cipher.

    ECB is named in more places than it is used: a library that supports it
    declares a constant, lists it in an enum, and compares against it to
    refuse it. Only a value that goes somewhere counts -- assigned, passed to
    a call, or given as the ``mode`` of something -- together with the full
    cipher names (``aes-128-ecb``) that exist to be handed to a library.

    The algorithm comes from the match, or from the constructor or constant's
    owner next to it, and is ``unknown`` when neither says. ``MODE_ECB`` on
    its own genuinely does not say which cipher; reporting the mode and
    admitting the rest is the honest answer.
    """
    drop = {"skip": True}
    raw = (m.groupdict().get("alg") or "").strip()
    alg = _norm_alg(raw) if raw else "unknown"
    if alg.startswith(_ASYMMETRIC_KEYS):
        # `RSA/ECB/...` is the JCE spelling of "no mode": RSA encrypts one
        # block and has no ECB weakness. The Cipher rule reports the key
        # transport itself; an ECB defect here would be invented.
        return drop
    if raw and alg == "unknown":
        return drop                              # "ACVP-AES-ECB": an identifier

    before = m.string[max(0, m.start() - _BEFORE):m.start()]
    after = m.string[m.end():m.end() + _AFTER].lstrip()
    if not raw:
        # The constant's owner: `AES.` of `AES.MODE_ECB`, `Cipher` of
        # `CipherMode.ECB`.
        owner = re.search(r"[\w$\\]*(?:(?:\.|::|->)[\w$\\]*)*$", before).group(0)
        before = before[:len(before) - len(owner)]
        alg = _block_cipher(owner)
    before = before.rstrip()

    if after.startswith(("=", "!=")) or _COMPARED.search(before):
        return drop                              # compared, or being defined
    if after.startswith(":") and not before.endswith("?"):
        return drop                              # a dictionary key or a case
    call = _enclosing_call(before)
    if call and call[0] == "(" and _NOT_A_USE.search(re.split(r"\W+(?=\w)", call[1])[-1]):
        return drop

    if not raw:
        if (_MODE_LABEL.search(before) or before.endswith("=")
                or m.group(0)[1] in "-_"):               # '-ecb', part of a name
            used = True
        elif before.endswith(("(", ",")) and call and call[0] == "(":
            # A bare 'ecb' means nothing outside a call about ciphers: it is
            # also a bank.
            used = (m.lastgroup != "word" or _block_cipher(call[1]) != "unknown"
                    or re.search(r"crypt|cipher|mode|static|self", call[1], re.I))
        else:
            used = False
        if not used:
            return drop
        if alg == "unknown" and call and call[0] == "(":
            alg = _block_cipher(call[1])
    return {"algorithm": alg, "mode": "ecb", "context": m.group(0)[:80]}


# What separates the pieces of a key written as several string literals, and
# the escapes inside them; and what starts each line of a comment.
_LITERAL_JOINTS = re.compile(
    r"""^[ \t]*(?://+|\#+|\*+)|\\+[nrt]|[\s"'`,;()\[\]\\]+|(?<=["'`\s])[+.&]+(?=["'`\s])""",
    re.MULTILINE)

# Base64 of a DER SEQUENCE, or of "openssh-key-v1". The shortest private key
# there is, an Ed25519 one, takes 64 characters.
_KEY_BODY = re.compile(r"(?:M[A-P]|b3BlbnNzaC1rZXktdjE)[A-Za-z0-9+/]{38}")

_ENCRYPTED_BODY = re.compile(r"Proc-Type:4ENCRYPTED.{0,80}?[A-Za-z0-9+/]{40}")


def resolve_pem(material_type: str) -> Callable[[re.Match], dict]:
    """A PEM header counts only when the encoded object follows it.

    The header text on its own is what every parser, writer and test of a
    file format contains.
    """
    def _r(m: re.Match) -> dict:
        rest = m.string[m.end():m.end() + 1000].partition("-----")[0]
        body = _LITERAL_JOINTS.sub("", rest)[:300]
        if "..." in rest:                   # an example with its middle left out
            return {"skip": True}
        if not (_KEY_BODY.search(body) or _ENCRYPTED_BODY.search(body)):
            return {"skip": True}
        return {"algorithm": "unknown", "context": m.group(0),
                "extra": {"material_type": material_type}}
    return _r


RULES = [
    R("any.private.key.inline", ("*",),
      r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',
      resolve_pem("private-key"),
      "Private key embedded in source",
      "A private key committed to a repository is compromised the moment the "
      "repository is cloned, independent of any quantum consideration.",
      0.98, ASSET_MATERIAL, assurance=ASSURANCE_OBSERVED),

    R("any.certificate.inline", ("*",),
      r'-----BEGIN CERTIFICATE-----',
      resolve_pem("certificate"),
      "Certificate embedded in source", "", 0.9, ASSET_MATERIAL, assurance=ASSURANCE_OBSERVED),

    R("any.hardcoded.secret", ("*",),
      r'(?i)\b(?:secret_key|private_key|api_secret|encryption_key|aes_key|passphrase)\s*'
      r'[=:]\s*[\'"][A-Za-z0-9+/=_\-]{16,}[\'"]',
      lambda m: {"algorithm": "unknown", "context": m.group(0)[:120],
                 "extra": {"material_type": "credential"}},
      "Hardcoded secret",
      "Key material in source cannot be rotated without a code change, which is "
      "the opposite of crypto-agility.",
      0.7, ASSET_MATERIAL, assurance=ASSURANCE_OBSERVED),

    R("any.ecb.mode", ("*",),
      # "AES/ECB/PKCS5Padding", 'aes-128-ecb', and the tail of a name that is
      # put together from pieces: '-ecb'.
      r'["\'](?:(?P<alg>[A-Za-z][A-Za-z0-9]{1,15}(?:[-_][A-Za-z0-9]{1,8}){0,2})[-_/]|[-_])'
      r'(?:ECB|ecb)(?:/[A-Za-z0-9]{0,40})?["\']'
      # AES.MODE_ECB, CipherMode.ECB, blockMode: ECB()
      r'|MODE_ECB\b|[Mm]odes?(?:\.|::)(?:ECB|Ecb)\b|\bECB\s*\(\s*\)'
      # new AES('ecb')
      r'|(?P<word>["\'](?:ECB|ecb)["\'])',
      resolve_ecb,
      "ECB mode of operation",
      "ECB leaks plaintext structure because identical blocks encrypt identically. "
      "It is a defect regardless of key size or quantum threat.",
      0.85, purpose=P.ENCRYPTION),
]
