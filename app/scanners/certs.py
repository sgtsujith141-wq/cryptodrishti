"""Certificate and key material scanner.

Certificates are the most directly quantifiable quantum liability in an
estate. Each one carries two algorithms -- the subject's public key and the
algorithm that signed it -- plus an explicit expiry date. A certificate signed
with RSA-2048 and valid until 2039 is not an abstract risk; it is a dated one,
and the date is written on the artefact.

Handles PEM and DER encoded X.509 and PEM private keys. Key stores and other
containers it cannot open are counted and named, never passed over in silence.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import re
import warnings
from pathlib import Path
from typing import Callable, Iterator, Optional

from .. import completeness as C
from .. import config, fspolicy
from ..fspolicy import FsPolicy
from ..knowledge import purposes as P
from ..models import (
    ASSET_CERTIFICATE, ASSET_MATERIAL, ASSURANCE_OBSERVED,
    Evidence, Finding, TECH_CERT_PARSE,
)

SCANNER = "certificate"

CERT_EXTS = {".pem", ".crt", ".cer", ".der", ".cert"}
KEY_EXTS = {".key", ".pk8", ".p8"}
KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "server.key", "privkey.pem"}

# Cryptographic containers no sensor can read, by what they are. They are
# evidence that keys or certificates exist which the inventory does not list.
_UNREAD_FORMATS = {
    "PKCS#12 key store": (".p12", ".pfx", ".pkcs12"),
    "Java key store": (".jks", ".jceks", ".keystore", ".truststore", ".bks",
                       ".bcfks", ".uber", ".ubr"),
    "PKCS#7 certificate bundle": (".p7b", ".p7c", ".spc"),
    "OpenPGP key ring or encrypted file": (".gpg", ".kbx"),
    "PuTTY private key": (".ppk",),
    "IBM key database": (".kdb",),
    "Microsoft private key": (".pvk",),
    "certificate signing request": (".csr",),
}
_UNREAD_BY_SUFFIX = {ext: label for label, exts in _UNREAD_FORMATS.items()
                     for ext in exts}
_UNREAD_NAMES = {"cacerts": "Java key store"}
# Extensions shared with ordinary text: only the content says which it is.
_SNIFFED = {
    ".asc": (re.compile(rb"-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----"),
             "OpenPGP key ring or encrypted file"),
    ".pgp": (re.compile(rb"-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----"),
             "OpenPGP key ring or encrypted file"),
    ".pub": (re.compile(rb"\A(?:ssh-|ecdsa-|sk-)"), "SSH public key"),
}

_PEM_ANY = re.compile(rb"-----BEGIN ([A-Z0-9][A-Z0-9 #]*)-----")
# EC PARAMETERS precedes an EC key in the same file and repeats its curve.
_PEM_READ = re.compile(
    r"CERTIFICATE|(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|EC PARAMETERS")

_PEM_CERT = re.compile(
    rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)
_PEM_KEY = re.compile(
    rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----", re.DOTALL)

# Signature algorithm OID -> our registry key.
_SIGALG = {
    "sha1WithRSAEncryption": ("rsa", "sha1"),
    "sha256WithRSAEncryption": ("rsa", "sha256"),
    "sha384WithRSAEncryption": ("rsa", "sha384"),
    "sha512WithRSAEncryption": ("rsa", "sha512"),
    "md5WithRSAEncryption": ("rsa", "md5"),
    "ecdsa-with-SHA1": ("ecdsa", "sha1"),
    "ecdsa-with-SHA256": ("ecdsa", "sha256"),
    "ecdsa-with-SHA384": ("ecdsa", "sha384"),
    "ecdsa-with-SHA512": ("ecdsa", "sha512"),
    "dsa-with-sha1": ("dsa", "sha1"),
    "dsa-with-sha256": ("dsa", "sha256"),
    "ed25519": ("ed25519", "sha512"),
}


def _import_x509():
    """Import lazily so the rest of the tool works without the dependency."""
    # Real estates are full of certificates that violate RFC 5280 in small
    # ways. We parse them anyway and report what we find; the library's
    # deprecation warnings about them are noise on a projector.
    warnings.filterwarnings(
        "ignore", category=DeprecationWarning, module="cryptography.*")
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
        return x509, rsa, ec, dsa, ed25519
    except ImportError:
        return None


def unread_format(path: Path, root: Path) -> str:
    """What kind of unreadable cryptographic container this is, or ""."""
    def head() -> bytes:
        try:
            return fspolicy.open_checked(path, root, 4096)
        except (OSError, fspolicy.PathRefused):
            return b""
    return unread_format_named(path.name, head)


def unread_format_named(name: str, head: Callable[[], bytes]) -> str:
    """The same, for a file that may not be on disk.

    Decided by name. Only the extensions that ordinary text files share need
    content, so ``head`` -- the file's first bytes -- is called for those alone.
    """
    low = name.lower()
    suffix = Path(low).suffix
    if low in _UNREAD_NAMES:
        return _UNREAD_NAMES[low]
    if suffix in _UNREAD_BY_SUFFIX:
        return _UNREAD_BY_SUFFIX[suffix]
    if suffix in _SNIFFED:
        marker, label = _SNIFFED[suffix]
        if marker.search(head()):
            return label
    return ""


def _maybe_unread(name: str) -> bool:
    low = name.lower()
    suffix = Path(low).suffix
    return low in _UNREAD_NAMES or suffix in _UNREAD_BY_SUFFIX or suffix in _SNIFFED


def iter_cert_files(root: Path, max_files: int = 4000,
                    policy: Optional[FsPolicy] = None,
                    coverage: Optional[dict] = None,
                    state: Optional[dict] = None) -> Iterator[Path]:
    count = 0
    for dirpath, dirnames, filenames in fspolicy.walk(root, policy):
        if policy and policy.exhausted():
            return
        # Certificate directories are worth descending into even when the
        # generic skip list would prune them.
        always = {d for d in dirnames if d in ("certs", "pki", "ssl", "tls")}
        fspolicy.filter_dirnames(dirpath, dirnames, config.SKIP_DIRS - always,
                                 root, policy)
        for name in filenames:
            if policy and not policy.count_entry():
                return
            low = name.lower()
            p = Path(dirpath) / name
            if _maybe_unread(name):
                # The policy decides first: a credential store is excluded, not
                # reported as something this sensor failed to open.
                if policy and not fspolicy.readable(p, root, policy):
                    continue
                label = unread_format(p, root)
                if label:
                    C.count(coverage, "not_inspected", f"{label}, a format not read",
                            example=str(p.relative_to(root)))
                continue
            if (Path(low).suffix in CERT_EXTS or Path(low).suffix in KEY_EXTS
                    or low in KEY_NAMES):
                if policy and not fspolicy.readable(p, root, policy):
                    continue
                try:
                    if p.stat().st_size > 4_000_000:
                        C.count(coverage, "not_inspected",
                                "certificate or key file larger than 4,000,000 bytes")
                        continue
                except OSError:
                    C.count(coverage, "not_inspected", "could not stat file")
                    continue
                if count >= max_files:
                    if state is not None:
                        state["capped"] = True
                    return
                yield p
                count += 1


# NIST post-quantum algorithm OIDs, under the 2.16.840.1.101.3.4 arc.
# Certificates using these are *already migrated*, and detecting them is how
# the inventory reports progress rather than only debt. Installed versions of
# the cryptography library often cannot parse these key types yet, so we
# resolve them from the OID directly.
PQC_OIDS = {
    "2.16.840.1.101.3.4.3.17": ("ml-dsa-44", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ml-dsa-65", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ml-dsa-87", "ML-DSA-87"),
    "2.16.840.1.101.3.4.4.1": ("ml-kem-512", "ML-KEM-512"),
    "2.16.840.1.101.3.4.4.2": ("ml-kem-768", "ML-KEM-768"),
    "2.16.840.1.101.3.4.4.3": ("ml-kem-1024", "ML-KEM-1024"),
}
# 2.16.840.1.101.3.4.3.20 through .31 are the twelve SLH-DSA parameter sets.
# We resolve the family with certainty and do not claim a specific parameter
# set we have not verified.
_SLH_DSA_ARC = tuple(f"2.16.840.1.101.3.4.3.{n}" for n in range(20, 32))


def oid_to_algorithm(oid: str) -> Optional[tuple[str, str]]:
    if oid in PQC_OIDS:
        return PQC_OIDS[oid]
    if oid in _SLH_DSA_ARC:
        return "slh-dsa-128s", "SLH-DSA"
    return None


def key_usage_purpose(cert) -> tuple[str, str]:
    """Resolve what a certificate's subject key is for, from its KeyUsage.

    This is the one place where a certificate tells you, in a field designed
    for the question, what the key inside it does. ``keyEncipherment`` and
    ``keyAgreement`` mean key establishment; ``digitalSignature``,
    ``keyCertSign`` and ``cRLSign`` mean signing. RSA certificates are the
    reason this matters: without KeyUsage there is nothing in an RSA
    certificate that distinguishes a TLS server key used for key transport
    from a CA key used for signing, and the two need different replacements.

    A certificate asserting *both* is genuinely dual-use, which is a real and
    common configuration, and is reported as unresolved rather than as
    whichever we happened to check first.
    """
    try:
        from cryptography import x509
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except Exception:
        return P.UNKNOWN, ("the certificate carries no KeyUsage extension, so it "
                           "does not state what its key is for")

    signing = bool(getattr(ku, "digital_signature", False)
                   or getattr(ku, "key_cert_sign", False)
                   or getattr(ku, "crl_sign", False)
                   or getattr(ku, "content_commitment", False))
    establishment = bool(getattr(ku, "key_encipherment", False)
                         or getattr(ku, "key_agreement", False)
                         or getattr(ku, "data_encipherment", False))

    flags = [n for n, v in (
        ("digitalSignature", getattr(ku, "digital_signature", False)),
        ("contentCommitment", getattr(ku, "content_commitment", False)),
        ("keyEncipherment", getattr(ku, "key_encipherment", False)),
        ("dataEncipherment", getattr(ku, "data_encipherment", False)),
        ("keyAgreement", getattr(ku, "key_agreement", False)),
        ("keyCertSign", getattr(ku, "key_cert_sign", False)),
        ("cRLSign", getattr(ku, "crl_sign", False)),
    ) if v]
    named = ", ".join(flags) or "none set"

    if signing and establishment:
        return P.UNKNOWN, (f"KeyUsage asserts both signing and key establishment "
                           f"({named}); the key is dual-use, so a single "
                           f"replacement cannot be chosen for it")
    if signing:
        return P.SIGNATURE, f"KeyUsage asserts {named}"
    if establishment:
        return P.KEY_ESTABLISHMENT, f"KeyUsage asserts {named}"
    return P.UNKNOWN, f"KeyUsage sets no usage this tool can interpret ({named})"


def _key_details(pubkey, rsa, ec, dsa, ed25519) -> tuple[str, Optional[int]]:
    """Resolve a public key object to (algorithm key, size in bits)."""
    if isinstance(pubkey, rsa.RSAPublicKey):
        return f"rsa-{pubkey.key_size}", pubkey.key_size
    if isinstance(pubkey, ec.EllipticCurvePublicKey):
        name = pubkey.curve.name.lower()
        mapping = {"secp256r1": "ecdsa-p-256", "secp384r1": "ecdsa-p-384",
                   "secp521r1": "ecdsa-p-521", "secp256k1": "ecdsa-secp256k1"}
        return mapping.get(name, "ecdsa"), pubkey.curve.key_size
    if isinstance(pubkey, dsa.DSAPublicKey):
        return "dsa", pubkey.key_size
    if isinstance(pubkey, ed25519.Ed25519PublicKey):
        return "ed25519", 256
    return "unknown", None


def _safe_key_details(cert, mods) -> tuple[str, Optional[int], str]:
    """Resolve the subject key, tolerating algorithms the library cannot load.

    Returns (algorithm key, bits, note). A parser that dies on an unfamiliar
    key type is useless precisely where it matters most -- on the certificates
    that have already moved to post-quantum algorithms.
    """
    _, rsa, ec, dsa, ed25519 = mods
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return (*_key_details(cert.public_key(), rsa, ec, dsa, ed25519), "")
    except Exception as exc:
        oid = ""
        message = str(exc)
        match = re.search(r"([0-9]+(?:\.[0-9]+){3,})", message)
        if match:
            oid = match.group(1)
        try:
            oid = oid or cert.public_key_algorithm_oid.dotted_string
        except Exception:
            pass

        resolved = oid_to_algorithm(oid) if oid else None
        if resolved:
            key, label = resolved
            return key, None, (
                f"Subject key is {label} (OID {oid}), a NIST post-quantum algorithm. "
                f"The installed cryptography library cannot parse this key type, so it "
                f"was resolved from the OID.")
        return "unknown", None, (
            f"Subject key algorithm could not be resolved"
            + (f" (OID {oid})" if oid else "") + ". Reported as unresolved.")


def spki_sha256(cert) -> str:
    """``spki-sha256:<hex>`` for a certificate's public key, or "".

    The subject public key info is the key's identity independent of the
    certificate wrapped around it, so a renewed certificate over the same key
    still matches. This is the identity correlation uses to say that a key
    in a repository is the key a live endpoint served -- an observed equality
    of bytes, not an assumption that the repository is what is deployed.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        der = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        return "spki-sha256:" + hashlib.sha256(der).hexdigest()
    except Exception:
        return ""


def cert_sha256(cert) -> str:
    """Hex SHA-256 of the whole certificate: what makes it *this* certificate."""
    from cryptography.hazmat.primitives import serialization
    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _serial(cert) -> str:
    """The serial in hex. Old roots carry a zero or negative one, which the
    library warns about each time; it identifies the certificate regardless."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return format(cert.serial_number, "x")


# Long enough for an RSA-16384 or SLH-DSA key, short enough that a stray
# marker cannot make the reader hash the rest of a large file.
_MAX_PEM_BLOCK = 64_000
_PEM_NOISE = re.compile(rb"\\[nrt]|[^A-Za-z0-9+/=]")
_PEM_HEADER = re.compile(rb"^[A-Za-z-]+: .*(?:\r?\n[ \t].*)*$", re.MULTILINE)


def pem_body(data: bytes, start: int) -> bytes:
    """The decoded body of the PEM block whose BEGIN marker is at ``start``.

    Returns b"" when no key material follows the marker, which is how a parser
    that merely mentions a PEM header differs from a file that holds a key.
    String-literal decoration (quotes, ``\\n`` escapes, concatenation) is
    dropped, so a block embedded in source decodes to the same bytes as the
    file it was copied from.
    """
    block = data[start:start + _MAX_PEM_BLOCK]
    opened = block.find(b"-----", len(b"-----BEGIN"))
    closed = block.find(b"-----END", opened)
    if opened < 0 or closed < 0:
        return b""
    body = _PEM_NOISE.sub(b"", _PEM_HEADER.sub(b"", block[opened + 5:closed]))
    try:
        return base64.b64decode(body, validate=True)
    except binascii.Error:
        return b""


def key_identity(data: bytes, start: int) -> str:
    """``key-sha256:<hex>`` for a private key block, or "" if it has no body.

    The digest is over the encoded block, so an encrypted key needs no
    passphrase to be told apart from another. It discloses nothing useful:
    the input is a full key, not something a reader could enumerate.
    """
    body = pem_body(data, start)
    return "key-sha256:" + hashlib.sha256(body).hexdigest() if len(body) >= 32 else ""


def identify_inline(findings: list[Finding], root: Path) -> None:
    """Give PEM blocks found in source the content identity a key file has.

    The source sensor reports the line a PEM marker is on. Reading the block
    that follows tells one embedded key from another, and recognises the same
    key pasted into two files. A marker with no body keeps no identity, and a
    detector that already supplied one is left alone.
    """
    wanted: dict[str, list[tuple[Finding, Evidence]]] = {}
    for f in findings:
        if f.rule_id in ("any.private.key.inline", "any.certificate.inline"):
            for e in f.evidence:
                if e.line and not e.artefact:
                    wanted.setdefault(e.location, []).append((f, e))
    for location, items in wanted.items():
        try:
            data = fspolicy.open_checked(root / location, root, config.MAX_FILE_BYTES)
        except (OSError, fspolicy.PathRefused):
            continue
        lines = data.split(b"\n")
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)
        for f, e in items:
            if e.line > len(lines):
                continue
            start = data.find(b"-----BEGIN", offsets[e.line - 1], offsets[e.line])
            if start < 0:
                continue
            if f.rule_id == "any.private.key.inline":
                e.artefact = key_identity(data, start)
            else:
                body = pem_body(data, start)
                if len(body) >= 32:
                    e.artefact = "cert-sha256:" + hashlib.sha256(body).hexdigest()


def _parse_certificate(der_or_pem: bytes, rel: str, mods,
                       line: Optional[int] = None) -> list[Finding]:
    x509, rsa, ec, dsa, ed25519 = mods
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if b"-----BEGIN" in der_or_pem:
                cert = x509.load_pem_x509_certificate(der_or_pem)
            else:
                cert = x509.load_der_x509_certificate(der_or_pem)
    except Exception:
        return []

    try:
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
    except Exception:
        subject = issuer = "<unparseable>"

    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:                     # older cryptography
        not_before = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)

    now = dt.datetime.now(dt.timezone.utc)
    expired = not_after < now
    remaining_years = (not_after - now).days / 365.25

    try:
        sig_oid = cert.signature_algorithm_oid.dotted_string
    except Exception:
        sig_oid = ""
    sig_name = getattr(cert.signature_algorithm_oid, "_name", "") or sig_oid or "unknown"
    sig_alg, sig_digest = _SIGALG.get(sig_name, ("unknown", "unknown"))
    pqc = oid_to_algorithm(sig_oid) if sig_oid else None
    if pqc:
        sig_alg, sig_digest = pqc[0], "n/a"
        sig_name = pqc[1]

    key_alg, key_bits, key_note = _safe_key_details(cert, mods)

    problems = []
    if expired:
        problems.append(f"expired {abs(remaining_years):.1f} years ago")
    if sig_digest in ("sha1", "md5"):
        problems.append(f"signed with {sig_digest.upper()}, which is collision-broken")
    if key_bits and key_alg.startswith("rsa") and key_bits < 2048:
        problems.append(f"{key_bits}-bit RSA is below the classical minimum")
    if remaining_years > 100:
        # Test and root CA material routinely carries a year-3000 expiry. Saying
        # "988.7 years" reads as a bug rather than as the finding it is.
        problems.append(
            f"expires {not_after.date()}, an implausible lifetime that guarantees "
            f"the key outlives its algorithm")
    elif remaining_years > 4:
        problems.append(
            f"valid for a further {remaining_years:.0f} years, past the 2030 "
            f"NIST IR 8547 deprecation of classical public key algorithms")

    detail = ("Certificate carries two algorithms -- the subject key and the signature "
              "over it -- and an explicit expiry, which makes its exposure directly "
              "datable.")
    if key_note:
        detail += " " + key_note
    if problems:
        detail += " Issues: " + "; ".join(problems) + "."

    digest = cert_sha256(cert)
    spki = spki_sha256(cert)

    key_purpose, key_purpose_why = key_usage_purpose(cert)
    if key_purpose == P.UNKNOWN:
        detail += (" The key's purpose is not resolved: " + key_purpose_why + ".")

    ev = Evidence(
        location=rel, line=line, symbol=sig_name, technique=TECH_CERT_PARSE,
        confidence=0.98,
        context=f"{key_alg} key, {sig_name} signature, expires {not_after.date()}",
        snippet=f"subject={subject[:120]}",
        assurance=ASSURANCE_OBSERVED,
        artefact=spki,
    )

    out = [Finding(
        algorithm=key_alg, asset_type=ASSET_CERTIFICATE, scanner=SCANNER,
        title="X.509 certificate", detail=detail, rule_id="cert.x509",
        key_size=key_bits, evidence=[ev],
        purpose=key_purpose, purpose_evidence=key_purpose_why,
        extra={
            "subject": subject[:200], "issuer": issuer[:200],
            "certificate_sha256": digest, "spki_sha256": spki,
            "serial": _serial(cert),
            "not_before": str(not_before.date()), "not_after": str(not_after.date()),
            "signature_algorithm": sig_name, "expired": expired,
            "remaining_years": round(remaining_years, 2),
            # `subject == issuer` is an observation about two name fields. It is
            # not a verified self-signature, and it is not a trust decision.
            "self_issued": subject == issuer,
            "self_signed": subject == issuer,
            # Stated on every certificate finding so no reader has to infer it.
            # Parsing a certificate establishes what it contains, never that it
            # is trusted: no chain was built, no CA store consulted, no
            # revocation checked, no name matched against a host.
            "trust_verified": False,
            "trust_note": ("Parsed from disk. Chain building, CA trust, revocation "
                           "and name matching were not attempted, so this is an "
                           "observation of the certificate's contents only."),
            "key_usage_purpose": key_purpose,
            "problems": problems, "format": "X.509",
        },
    )]

    # The signing algorithm is its own migration unit: re-issuing the
    # certificate is a different action from rotating the subject key.
    if sig_alg != "unknown" and sig_alg != key_alg:
        out.append(Finding(
            algorithm=sig_alg, asset_type=ASSET_CERTIFICATE, scanner=SCANNER,
            title="Certificate signature algorithm",
            detail=f"This certificate was signed using {sig_name}.",
            rule_id="cert.sigalg",
            purpose=P.SIGNATURE,
            purpose_evidence=("this algorithm produced the signature over the "
                              "certificate, which is a signing operation by "
                              "definition"),
            evidence=[Evidence(location=rel, line=line, symbol=sig_name,
                               artefact="cert-sha256:" + digest,
                               technique=TECH_CERT_PARSE, confidence=0.98,
                               context=sig_name, assurance=ASSURANCE_OBSERVED)],
            extra={"format": "X.509", "trust_verified": False},
        ))
    # The digest inside the signature is its own cryptographic asset. Only the
    # broken ones were inventoried, which meant a CBOM of a healthy estate
    # listed no hash functions at all from its certificates -- and "which
    # digest are our certificates signed with" is a question a migration
    # programme has to answer for every certificate, not only the bad ones.
    if sig_digest not in ("unknown", "n/a", "") and sig_digest not in ("sha1", "md5"):
        out.append(Finding(
            algorithm=sig_digest, asset_type=ASSET_CERTIFICATE, scanner=SCANNER,
            title=f"Certificate signature digest ({sig_digest.upper()})",
            detail=(f"This certificate's signature is computed over a "
                    f"{sig_digest.upper()} digest. The digest is a migration unit "
                    f"in its own right: re-issuing with a different signature "
                    f"algorithm changes it."),
            rule_id="cert.digest",
            purpose=P.HASHING,
            purpose_evidence="the digest inside the certificate signature algorithm",
            evidence=[Evidence(location=rel, line=line, symbol=sig_name,
                               artefact="cert-sha256:" + digest,
                               technique=TECH_CERT_PARSE, confidence=0.98,
                               context=f"{sig_name} over {sig_digest}",
                               assurance=ASSURANCE_OBSERVED)],
            extra={"format": "X.509", "trust_verified": False,
                   "digest": sig_digest},
        ))

    if sig_digest in ("sha1", "md5"):
        out.append(Finding(
            algorithm=sig_digest, asset_type=ASSET_CERTIFICATE, scanner=SCANNER,
            title=f"Certificate signed with {sig_digest.upper()}",
            detail=("A collision-broken digest in a certificate signature is a "
                    "present-tense forgery risk, independent of quantum computing."),
            rule_id="cert.weakdigest",
            purpose=P.HASHING,
            purpose_evidence="the digest used inside the certificate signature",
            evidence=[Evidence(location=rel, line=line, symbol=sig_name,
                               artefact="cert-sha256:" + digest,
                               technique=TECH_CERT_PARSE, confidence=0.98,
                               assurance=ASSURANCE_OBSERVED)],
            extra={"format": "X.509", "trust_verified": False},
        ))
    return out


def _is_der(data: bytes) -> bool:
    """Whether the bytes are one ASN.1 SEQUENCE and nothing else.

    The first byte alone is not enough: 0x30 is also the character "0".
    """
    if len(data) < 2 or data[0] != 0x30:
        return False
    if data[1] < 0x80:
        size = 2 + data[1]
    else:
        width = data[1] & 0x7F
        if width == 0:
            return data.rstrip(b"\r\n").endswith(b"\x00\x00")     # indefinite length
        size = 2 + width + int.from_bytes(data[2:2 + width], "big")
    return size <= len(data) <= size + 2


def _scan_der(data: bytes, path: Path, rel: str, mods, findings: list[Finding],
              coverage: Optional[dict]) -> None:
    """A certificate or key file with no PEM block in it."""
    if not _is_der(data):
        # Not a DER structure either: a keyboard map called us.key, a template,
        # an empty placeholder. Nothing cryptographic was missed.
        C.count(coverage, "excluded",
                "named like a key or certificate but holds neither")
        return
    if path.suffix.lower() in CERT_EXTS:
        parsed = _parse_certificate(data, rel, mods)
        if parsed:
            findings.extend(parsed)
            return
    C.count(coverage, "not_inspected",
            "DER file that is not a readable certificate", example=rel)


def scan_file(path: Path, root: Path, mods,
              coverage: Optional[dict] = None) -> list[Finding]:
    try:
        data = fspolicy.open_checked(path, root)
    except (OSError, fspolicy.PathRefused):
        C.count(coverage, "not_inspected", "certificate or key file could not be read")
        return []
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = str(path)

    findings: list[Finding] = []

    pem_blocks = 0
    line, counted = 1, 0
    for m in _PEM_CERT.finditer(data):
        pem_blocks += 1
        line += data.count(b"\n", counted, m.start())
        counted = m.start()
        parsed = _parse_certificate(m.group(0), rel, mods, line)
        if not parsed:
            # A certificate block we could not parse is a certificate we did
            # not inventory. Previously this returned nothing and said nothing.
            C.count(coverage, "not_inspected", "certificate could not be parsed")
        findings.extend(parsed)

    labels = sorted({m.decode("ascii") for m in _PEM_ANY.findall(data)})
    unread = [x for x in labels if not _PEM_READ.fullmatch(x)]
    if unread:
        C.count(coverage, "not_inspected",
                "PEM block of a type this tool does not read",
                example=f"{rel}: {', '.join(unread)}")
    elif not labels:
        _scan_der(data, path, rel, mods, findings, coverage)

    for m in _PEM_KEY.finditer(data):
        label = m.group(1).decode("ascii", "ignore")
        findings.append(Finding(
            algorithm="unknown", asset_type=ASSET_MATERIAL, scanner=SCANNER,
            title=f"Private key file ({label.title()})",
            detail=("Private key material on disk. Every such key is a migration "
                    "unit: it must be regenerated, not merely reconfigured."),
            rule_id="cert.privatekey",
            purpose_evidence=("a private key file does not state what the key is "
                              "used for"),
            evidence=[Evidence(location=rel, symbol=label,
                               line=data.count(b"\n", 0, m.start()) + 1,
                               artefact=key_identity(data, m.start()),
                               technique=TECH_CERT_PARSE, confidence=0.95,
                               assurance=ASSURANCE_OBSERVED)],
            extra={"material_type": "private-key", "format": "PEM"},
        ))

    return findings


def scan(root: str | Path, max_files: int = 4000,
         policy: Optional[FsPolicy] = None) -> tuple[list[Finding], dict]:
    mods = _import_x509()
    if mods is None:
        # A requested sensor that could not run is incomplete coverage, not a
        # footnote: the orchestrator turns this into a PARTIAL scan.
        return [], {"certificates_scanned": 0,
                    "sensors_unavailable": {
                        "certificate": "the `cryptography` library is not installed"}}

    root = Path(root).resolve()
    findings: list[Finding] = []
    n = 0
    coverage = C.new_coverage()
    walk: dict = {}
    for path in iter_cert_files(root, max_files, policy, coverage, walk):
        n += 1
        findings.extend(scan_file(path, root, mods, coverage))
    stats: dict = {"certificate_files_scanned": n,
                   "coverage": {"certificate": coverage}}
    if walk.get("capped"):
        stats["certificate_incomplete"] = (
            f"certificate file limit reached ({max_files:,}); more files exist")
    return findings, stats
