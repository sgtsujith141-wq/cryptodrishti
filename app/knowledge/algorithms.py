"""The cryptographic algorithm registry.

This is the tool's ground truth. Every finding resolves to an entry here, and
the entry decides how the finding is classified, scored and remediated.

Classification follows the standard three-way split:

  * Shor-broken     -- public-key schemes whose hardness assumption (integer
                       factorisation or discrete logarithm) collapses under
                       Shor's algorithm. Key size is irrelevant; these are a
                       total break.
  * Grover-weakened -- symmetric primitives and hashes. Grover gives a
                       quadratic speed-up on unstructured search, so effective
                       security halves. Doubling the key size restores it.
  * Quantum-safe    -- schemes with no known quantum advantage beyond Grover,
                       at parameters that leave adequate margin.

NIST quantum security levels (used by the CBOM field of the same name) run
1-5; we use 0 to mean "broken", which is our own extension and is reported as
such rather than as a NIST claim.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from . import purposes as P

# --------------------------------------------------------------------------
# Quantum vulnerability classes
# --------------------------------------------------------------------------

BROKEN = "shor-broken"
WEAKENED = "grover-weakened"
SAFE = "quantum-safe"
HYBRID = "hybrid"
UNKNOWN = "unknown"

CLASS_ORDER = [BROKEN, WEAKENED, UNKNOWN, HYBRID, SAFE]

CLASS_LABEL = {
    BROKEN: "Broken by Shor",
    WEAKENED: "Weakened by Grover",
    SAFE: "Quantum-safe",
    HYBRID: "Hybrid (classical + PQC)",
    UNKNOWN: "Unknown / unresolved",
}

CLASS_DESCRIPTION = {
    BROKEN: (
        "A cryptographically relevant quantum computer running Shor's algorithm "
        "recovers the private key in polynomial time. Increasing the key size "
        "does not help. Must be replaced."
    ),
    WEAKENED: (
        "Grover's algorithm gives a quadratic speed-up, halving effective "
        "security. Mitigated by moving to a larger parameter set rather than a "
        "different algorithm family."
    ),
    SAFE: (
        "No known quantum attack beyond generic search. Adequate margin at the "
        "parameters detected."
    ),
    HYBRID: (
        "Combines a classical and a post-quantum scheme so the construction "
        "holds if either component holds. Currently the recommended default "
        "for transport security."
    ),
    UNKNOWN: (
        "Detected as cryptographic but not resolved to a specific algorithm. "
        "Reported rather than guessed; needs manual review."
    ),
}

# Weight applied to the risk score. Ordered, not arbitrary.
CLASS_WEIGHT = {
    BROKEN: 1.0,
    WEAKENED: 0.45,
    UNKNOWN: 0.35,
    HYBRID: 0.08,
    SAFE: 0.02,
}

# --------------------------------------------------------------------------
# Primitives -- what the algorithm is *for*. Mirrors the CycloneDX
# cryptoProperties.algorithmProperties.primitive enum.
# --------------------------------------------------------------------------

PRIM_KEM = "kem"
PRIM_KEY_AGREE = "key-agree"
PRIM_SIGNATURE = "signature"
PRIM_PKE = "pke"
PRIM_BLOCK_CIPHER = "block-cipher"
PRIM_STREAM_CIPHER = "stream-cipher"
PRIM_HASH = "hash"
PRIM_MAC = "mac"
PRIM_KDF = "kdf"
PRIM_DRBG = "drbg"
PRIM_AE = "ae"


@dataclass(frozen=True)
class Algorithm:
    """One cryptographic algorithm at a specific parameter set."""

    key: str                          # canonical internal id, e.g. "rsa-2048"
    name: str                         # display name, e.g. "RSA-2048"
    family: str                       # "RSA", "ECDSA", "AES", "ML-KEM", ...
    primitive: str
    quantum_class: str
    # Classical security strength in bits. For hash functions this is the
    # COLLISION strength (NIST IR 8547 Table 8, SP 800-107), which is what
    # signatures and most integrity uses depend on; preimage strength is
    # recorded separately below. Earlier versions stored the output length
    # here, which overstated SHA-256 as 256-bit secure for collisions.
    classical_bits: Optional[int] = None
    nist_level: Optional[int] = None       # NIST PQC category, 0 = broken
    oid: Optional[str] = None
    standard: Optional[str] = None         # e.g. "FIPS 203"
    note: str = ""
    # Sizes in bytes, where meaningful. Used by the recommender to reason about
    # protocol impact -- this is the data that makes a recommendation credible.
    public_key_bytes: Optional[int] = None
    signature_bytes: Optional[int] = None
    ciphertext_bytes: Optional[int] = None
    deprecated_after: Optional[int] = None  # NIST IR 8547 deprecation year
    disallowed_after: Optional[int] = None
    # Multiplier on the base risk score. Used where membership of a class is
    # correct but the severity is not uniform across it: a TLS 1.3 endpoint is
    # Shor-broken in its key exchange, yet plainly less urgent than a TLS 1.0
    # one, and scoring them identically would discredit the whole ranking.
    risk_adjust: float = 1.0
    # Hash functions only: classical preimage strength, bits (IR 8547 Table 8).
    preimage_bits: Optional[int] = None
    # What this algorithm *can* be used for. A single entry means the purpose
    # is implied by the algorithm; more than one means it is not, and a finding
    # must carry its own resolved purpose or stay unknown. RSA is the reason
    # this field exists -- it signs and it transports keys, and the two have
    # entirely different replacements.
    purposes: tuple[str, ...] = ()

    @property
    def purpose_is_implied(self) -> bool:
        """True when the algorithm name alone settles what it is used for."""
        return len(self.purposes) == 1


def _a(**kw) -> Algorithm:
    return Algorithm(**kw)


# --------------------------------------------------------------------------
# The registry
# --------------------------------------------------------------------------

ALGORITHMS: dict[str, Algorithm] = {}


def _register(alg: Algorithm) -> Algorithm:
    ALGORITHMS[alg.key] = alg
    return alg


# ---- Public key: broken by Shor -----------------------------------------

# Strengths from SP 800-57 Pt 1 Rev 5 Table 2 for 1024/2048/3072. 4096 is not
# in that table; 152 is the commonly used interpolation (between 3072 -> 128
# and 7680 -> 192) and is labelled as such in ALGORITHM_REGISTRY_SOURCES.md.
for _bits, _sec in ((1024, 80), (2048, 112), (3072, 128), (4096, 152)):
    _register(_a(
        key=f"rsa-{_bits}",
        name=f"RSA-{_bits}",
        family="RSA",
        primitive=PRIM_PKE,
        quantum_class=BROKEN,
        classical_bits=_sec,
        nist_level=0,
        oid="1.2.840.113549.1.1.1",
        standard="PKCS#1 / FIPS 186-5",
        public_key_bytes=_bits // 8,
        signature_bytes=_bits // 8,
        deprecated_after=2030 if _bits >= 2048 else None,
        # SP 800-131A Rev 2 Table 2: len(n) < 2048 is disallowed for signature
        # generation (verification is legacy use). NIST IR 8547 (final,
        # Oct 2026) Tables 2 and 4: all quantum-vulnerable public-key schemes
        # are deprecated after 2030 and disallowed after 2035.
        disallowed_after=2035 if _bits >= 2048 else 2014,
        # RSA signs *and* transports keys. Two purposes means the algorithm
        # name settles nothing, so a finding must resolve its own purpose from
        # the call site or stay unknown.
        purposes=(P.SIGNATURE, P.KEY_ESTABLISHMENT),
        note=(
            "Factoring an n-bit modulus is polynomial-time under Shor. "
            "RSA-1024 is already below acceptable classical strength: "
            "disallowed for signature generation by SP 800-131A."
            if _bits == 1024 else
            "Factoring is polynomial-time under Shor. Key size gives no protection."
        ),
    ))

_register(_a(key="rsa", name="RSA (unspecified size)", family="RSA",
             primitive=PRIM_PKE, quantum_class=BROKEN, nist_level=0,
             oid="1.2.840.113549.1.1.1", standard="PKCS#1",
             purposes=(P.SIGNATURE, P.KEY_ESTABLISHMENT),
             note="Key size not resolved from the call site; assume the weakest configured default."))

# Curve OIDs from RFC 5480 s2.1.1.1 (P-256/384/521) and SEC 2 (secp256k1).
# Earlier versions gave every curve 1.2.840.10045.4.3.2, which is the OID of
# ecdsa-with-SHA256 -- a signature algorithm, and the wrong one for P-384.
# Strength for P-521 is 256 bits (SP 800-57 Pt 1 Rev 5 Table 2), not 260.
_CURVE_OID = {"p-256": "1.2.840.10045.3.1.7", "p-384": "1.3.132.0.34",
              "p-521": "1.3.132.0.35", "secp256k1": "1.3.132.0.10"}
for _curve, _sec, _pk in (("p-256", 128, 64), ("p-384", 192, 96), ("p-521", 256, 132),
                          ("secp256k1", 128, 64)):
    _register(_a(
        key=f"ecdsa-{_curve}",
        name=f"ECDSA {_curve.upper()}",
        family="ECDSA",
        primitive=PRIM_SIGNATURE,
        quantum_class=BROKEN,
        classical_bits=_sec,
        nist_level=0,
        oid=_CURVE_OID[_curve],
        standard="FIPS 186-5" if _curve != "secp256k1" else "SEC 2 (not a NIST curve)",
        public_key_bytes=_pk,
        signature_bytes=_pk,
        deprecated_after=2030,
        disallowed_after=2035,
        purposes=(P.SIGNATURE,),
        note="Elliptic-curve discrete log is polynomial-time under Shor.",
    ))

# RFC 5639. Curve OIDs from its appendix A.2; used in German and other European
# public-sector profiles.
for _size, _oid in ((256, 7), (384, 11), (512, 13)):
    _register(_a(
        key=f"ecdsa-brainpool-p{_size}r1", name=f"ECDSA brainpoolP{_size}r1",
        family="ECDSA", primitive=PRIM_SIGNATURE, quantum_class=BROKEN,
        classical_bits=_size // 2, nist_level=0,
        oid=f"1.3.36.3.3.2.8.1.1.{_oid}", standard="RFC 5639 (not a NIST curve)",
        public_key_bytes=_size // 4, signature_bytes=_size // 4,
        purposes=(P.SIGNATURE,),
        note="Elliptic-curve discrete log is polynomial-time under Shor.",
    ))

_register(_a(key="ecdsa", name="ECDSA (unspecified curve)", family="ECDSA",
             primitive=PRIM_SIGNATURE, quantum_class=BROKEN, nist_level=0,
             oid="1.2.840.10045.2.1", standard="FIPS 186-5", purposes=(P.SIGNATURE,),
             note="Curve not resolved from the call site."))

_register(_a(key="ecdh", name="ECDH", family="ECDH", primitive=PRIM_KEY_AGREE,
             quantum_class=BROKEN, classical_bits=128, nist_level=0,
             oid="1.2.840.10045.2.1", standard="SP 800-56A",
             deprecated_after=2030, disallowed_after=2035, purposes=(P.KEY_ESTABLISHMENT,),
             note="Elliptic-curve Diffie-Hellman. Broken by Shor."))

_register(_a(key="dh", name="Diffie-Hellman", family="DH", primitive=PRIM_KEY_AGREE,
             quantum_class=BROKEN, classical_bits=112, nist_level=0,
             standard="SP 800-56A", deprecated_after=2030, disallowed_after=2035,
             purposes=(P.KEY_ESTABLISHMENT,),
             note="Finite-field discrete log. Broken by Shor."))

_register(_a(key="dsa", name="DSA", family="DSA", primitive=PRIM_SIGNATURE,
             quantum_class=BROKEN, classical_bits=112, nist_level=0,
             oid="1.2.840.10040.4.1", standard="FIPS 186-4",
             disallowed_after=2023, purposes=(P.SIGNATURE,),
             note="FIPS 186-5 (Feb 2023) s4 no longer approves DSA for signature "
                  "generation; verifying signatures made before then is still "
                  "permitted. Broken by Shor."))

_register(_a(key="ed25519", name="Ed25519", family="EdDSA", primitive=PRIM_SIGNATURE,
             quantum_class=BROKEN, classical_bits=128, nist_level=0,
             oid="1.3.101.112", standard="RFC 8032",
             public_key_bytes=32, signature_bytes=64,
             deprecated_after=2030, disallowed_after=2035, purposes=(P.SIGNATURE,),
             note="Excellent classical security, but an elliptic-curve scheme: broken by Shor."))

_register(_a(key="x25519", name="X25519", family="ECDH", primitive=PRIM_KEY_AGREE,
             quantum_class=BROKEN, classical_bits=128, nist_level=0,
             oid="1.3.101.110", standard="RFC 7748", public_key_bytes=32,
             deprecated_after=2030, disallowed_after=2035, purposes=(P.KEY_ESTABLISHMENT,),
             note="Montgomery-curve key agreement. Broken by Shor; pair with ML-KEM as a hybrid."))

_register(_a(key="elgamal", name="ElGamal", family="ElGamal", primitive=PRIM_PKE,
             quantum_class=BROKEN, nist_level=0, purposes=(P.KEY_ESTABLISHMENT,),
             note="Discrete-log based. Broken by Shor."))

# ---- Symmetric and hashes ------------------------------------------------

_register(_a(key="aes-128", name="AES-128", family="AES", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=128, nist_level=1,
             purposes=(P.ENCRYPTION,), oid="2.16.840.1.101.3.4.1", standard="FIPS 197",
             note="Grover reduces effective strength toward 64 bits. Move to AES-256."))

_register(_a(key="aes-192", name="AES-192", family="AES", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=192, nist_level=3,
             purposes=(P.ENCRYPTION,), standard="FIPS 197", note="Acceptable, but AES-256 is the clean target."))

_register(_a(key="aes-256", name="AES-256", family="AES", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=SAFE, classical_bits=256, nist_level=5,
             purposes=(P.ENCRYPTION,), oid="2.16.840.1.101.3.4.1.46", standard="FIPS 197",
             note="Quantum-safe at current understanding. The migration target for block ciphers."))

_register(_a(key="aes", name="AES (unspecified size)", family="AES",
             primitive=PRIM_BLOCK_CIPHER, quantum_class=WEAKENED,
             purposes=(P.ENCRYPTION,), standard="FIPS 197", note="Key size not resolved; many libraries default to 128-bit."))

_register(_a(key="3des", name="Triple DES", family="3DES", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=112, nist_level=0,
             purposes=(P.ENCRYPTION,), oid="1.2.840.113549.3.7", standard="SP 800-67",
             disallowed_after=2024,
             note="Disallowed by NIST since 2024 on classical grounds alone. Remove."))

_register(_a(key="des", name="DES", family="DES", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=56, nist_level=0,
             purposes=(P.ENCRYPTION,), disallowed_after=2005,
             note="Broken classically decades ago. Any occurrence is a defect."))

_register(_a(key="rc4", name="RC4", family="RC4", primitive=PRIM_STREAM_CIPHER,
             quantum_class=WEAKENED, classical_bits=0, nist_level=0,
             purposes=(P.ENCRYPTION,), disallowed_after=2015,
             note="Prohibited in TLS by RFC 7465. Any occurrence is a defect."))

_register(_a(key="chacha20", name="ChaCha20", family="ChaCha20",
             primitive=PRIM_STREAM_CIPHER, quantum_class=SAFE,
             purposes=(P.ENCRYPTION,), classical_bits=256, nist_level=5, standard="RFC 8439",
             note="256-bit key; quantum-safe as a symmetric primitive."))

_register(_a(key="md5", name="MD5", family="MD5", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=0, nist_level=0,
             purposes=(P.HASHING,), oid="1.2.840.113549.2.5", disallowed_after=2010,
             note="Collision-broken classically since 2004. Never acceptable for signatures."))

_register(_a(key="sha1", name="SHA-1", family="SHA-1", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=0, nist_level=0,
             preimage_bits=160, purposes=(P.HASHING,), oid="1.3.14.3.2.26", disallowed_after=2030,
             note="Practical collisions demonstrated (SHAttered, 2017). Deprecated by NIST "
                  "for all remaining applications and disallowed in FIPS-validated modules "
                  "after 2030 (IR 8547 Table 8 note 4). Collision resistance is gone; HMAC "
                  "and KDF uses depend on other properties and are not broken by it."))

_register(_a(key="sha224", name="SHA-224", family="SHA-2", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=112, nist_level=0,
             disallowed_after=2030, preimage_bits=224, purposes=(P.HASHING,), standard="FIPS 180-4", note="Below the 128-bit floor once Grover is considered."))

_register(_a(key="sha256", name="SHA-256", family="SHA-2", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2,
             preimage_bits=256, purposes=(P.HASHING,), oid="2.16.840.1.101.3.4.2.1", standard="FIPS 180-4",
             note="Adequate. SHA-384 preferred where a larger margin is wanted."))

_register(_a(key="sha384", name="SHA-384", family="SHA-2", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=192, nist_level=4,
             preimage_bits=384, purposes=(P.HASHING,), oid="2.16.840.1.101.3.4.2.2", standard="FIPS 180-4"))

# The truncated SHA-512 variants are their own algorithms with their own OIDs.
# Folding them onto SHA-224 and SHA-256 would record a different function from
# the one the code calls, even though the output lengths match.
_register(_a(key="sha512-224", name="SHA-512/224", family="SHA-2", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=112, nist_level=0,
             oid="2.16.840.1.101.3.4.2.5", standard="FIPS 180-4",
             disallowed_after=2030, preimage_bits=224, purposes=(P.HASHING,),
             note="SHA-512 truncated to 224 bits. Distinct from SHA-224, which uses "
                  "the 32-bit SHA-256 core."))

_register(_a(key="sha512-256", name="SHA-512/256", family="SHA-2", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2,
             oid="2.16.840.1.101.3.4.2.6", standard="FIPS 180-4",
             preimage_bits=256, purposes=(P.HASHING,),
             note="SHA-512 truncated to 256 bits. Faster than SHA-256 on 64-bit "
                  "hardware and resistant to length-extension."))

_register(_a(key="sha512", name="SHA-512", family="SHA-2", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=256, nist_level=5,
             preimage_bits=512, purposes=(P.HASHING,), oid="2.16.840.1.101.3.4.2.3", standard="FIPS 180-4"))

# ---- SHA-3 and the Keccak-derived functions -----------------------------
#
# Every member is registered at its real output length. An earlier version
# carried only SHA3-256 and mapped SHA3-512 onto it, which recorded a 512-bit
# digest as a 256-bit one -- a silent downgrade of the reported security
# margin in exactly the direction that flatters the estate.

_register(_a(key="sha3-224", name="SHA3-224", family="SHA-3", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=112, nist_level=0,
             oid="2.16.840.1.101.3.4.2.7", standard="FIPS 202",
             disallowed_after=2030, preimage_bits=224, purposes=(P.HASHING,),
             note="224-bit output leaves 112 bits of collision resistance, below "
                  "the floor once Grover is considered."))

_register(_a(key="sha3-256", name="SHA3-256", family="SHA-3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2,
             oid="2.16.840.1.101.3.4.2.8", standard="FIPS 202",
             preimage_bits=256, purposes=(P.HASHING,),
             note="Sponge construction, structurally unrelated to SHA-2. Adequate."))

_register(_a(key="sha3-384", name="SHA3-384", family="SHA-3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=192, nist_level=4,
             oid="2.16.840.1.101.3.4.2.9", standard="FIPS 202",
             preimage_bits=384, purposes=(P.HASHING,)))

_register(_a(key="sha3-512", name="SHA3-512", family="SHA-3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=256, nist_level=5,
             oid="2.16.840.1.101.3.4.2.10", standard="FIPS 202",
             preimage_bits=512, purposes=(P.HASHING,),
             note="Largest SHA-3 output. Distinct from SHA3-256 and from SHA-512; "
                  "all three are separate algorithms."))

_register(_a(key="shake128", name="SHAKE128", family="SHA-3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2,
             oid="2.16.840.1.101.3.4.2.11", standard="FIPS 202",
             preimage_bits=128, purposes=(P.HASHING,),
             note="Extendable-output function. Security is bounded by the 128-bit "
                  "capacity regardless of how many bytes are requested."))

_register(_a(key="shake256", name="SHAKE256", family="SHA-3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=256, nist_level=5,
             oid="2.16.840.1.101.3.4.2.12", standard="FIPS 202",
             preimage_bits=256, purposes=(P.HASHING,),
             note="Extendable-output function; the XOF used inside ML-DSA and SLH-DSA."))

# ---- BLAKE -------------------------------------------------------------
#
# BLAKE2b and BLAKE2s are different algorithms with different block sizes,
# different word sizes and different maximum outputs. They are not SHA-512 and
# SHA-256, which is what the source scanner previously recorded them as.

_register(_a(key="blake2b", name="BLAKE2b", family="BLAKE2", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=256, nist_level=5,
             oid="1.3.6.1.4.1.1722.12.2.1", standard="RFC 7693",
             preimage_bits=512, purposes=(P.HASHING,),
             note="64-bit word design optimised for 64-bit platforms, output up to "
                  "512 bits. Not NIST-standardised, but no known weakness."))

_register(_a(key="blake2s", name="BLAKE2s", family="BLAKE2", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2,
             oid="1.3.6.1.4.1.1722.12.2.2", standard="RFC 7693",
             preimage_bits=256, purposes=(P.HASHING,),
             note="32-bit word design for constrained and 32-bit platforms, output "
                  "up to 256 bits. A distinct algorithm from BLAKE2b."))

_register(_a(key="blake3", name="BLAKE3", family="BLAKE3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2,
             standard="no formal standard",
             preimage_bits=256, purposes=(P.HASHING,),
             note="Tree-structured successor to BLAKE2. Widely deployed but not "
                  "standardised by NIST; note that where FIPS validation matters."))

# ---- Legacy and regional block ciphers ----------------------------------
#
# These were previously collapsed to "unknown" by the source scanner, which
# reported a real, identifiable algorithm as unresolved. Registering them means
# a Blowfish call site is reported as Blowfish, with its actual weakness --
# a 64-bit block, not a quantum problem -- rather than as a mystery.

_register(_a(key="blowfish", name="Blowfish", family="Blowfish",
             primitive=PRIM_BLOCK_CIPHER, quantum_class=WEAKENED,
             classical_bits=64, nist_level=0, purposes=(P.ENCRYPTION,),
             disallowed_after=2016,
             note="64-bit block. Vulnerable to birthday-bound attacks (Sweet32) "
                  "after ~32 GB under one key, independent of key length or any "
                  "quantum consideration. Its author recommends against it."))

_register(_a(key="cast5", name="CAST5", family="CAST", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=64, nist_level=0,
             purposes=(P.ENCRYPTION,), disallowed_after=2016,
             note="64-bit block, same birthday-bound exposure as Blowfish and 3DES."))

_register(_a(key="idea", name="IDEA", family="IDEA", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=64, nist_level=0,
             purposes=(P.ENCRYPTION,),
             note="64-bit block. Removed from OpenSSL defaults and from TLS."))

_register(_a(key="rc2", name="RC2", family="RC2", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=40, nist_level=0,
             purposes=(P.ENCRYPTION,), disallowed_after=2010,
             note="Export-grade effective strength in common configurations. "
                  "Any occurrence is a defect."))

_register(_a(key="seed", name="SEED", family="SEED", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=128, nist_level=1,
             purposes=(P.ENCRYPTION,), standard="RFC 4269",
             note="Korean national standard, 128-bit block and key. No known "
                  "practical break; Grover halves the effective margin."))

_register(_a(key="camellia-128", name="Camellia-128", family="Camellia",
             primitive=PRIM_BLOCK_CIPHER, quantum_class=WEAKENED,
             classical_bits=128, nist_level=1, purposes=(P.ENCRYPTION,),
             standard="RFC 3713",
             note="Security comparable to AES at the same key length."))

_register(_a(key="camellia-256", name="Camellia-256", family="Camellia",
             primitive=PRIM_BLOCK_CIPHER, quantum_class=SAFE,
             classical_bits=256, nist_level=5, purposes=(P.ENCRYPTION,),
             standard="RFC 3713"))

_register(_a(key="camellia", name="Camellia (unspecified size)", family="Camellia",
             primitive=PRIM_BLOCK_CIPHER, quantum_class=WEAKENED,
             purposes=(P.ENCRYPTION,), standard="RFC 3713",
             note="Key size not resolved from the call site."))

# MD2 is not MD5. It was previously aliased onto it, which reported one broken
# hash as a different broken hash -- harmless for the verdict, wrong for the
# inventory, and the kind of error that invalidates a CBOM as a record.
_register(_a(key="md2", name="MD2", family="MD2", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=0, nist_level=0,
             oid="1.2.840.113549.2.2", purposes=(P.HASHING,),
             disallowed_after=2009,
             note="Collision and preimage attacks published. Obsolete since the "
                  "1990s; any occurrence is a defect."))

_register(_a(key="md4", name="MD4", family="MD4", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=0, nist_level=0,
             oid="1.2.840.113549.2.4", purposes=(P.HASHING,),
             disallowed_after=2009,
             note="Collisions computable by hand-scale effort. A defect wherever "
                  "it appears."))

_register(_a(key="ed448", name="Ed448", family="EdDSA", primitive=PRIM_SIGNATURE,
             quantum_class=BROKEN, classical_bits=224, nist_level=0,
             oid="1.3.101.113", standard="RFC 8032", purposes=(P.SIGNATURE,),
             public_key_bytes=57, signature_bytes=114,
             deprecated_after=2030, disallowed_after=2035,
             note="Higher classical margin than Ed25519, but still an "
                  "elliptic-curve scheme: broken by Shor."))

_register(_a(key="x448", name="X448", family="ECDH", primitive=PRIM_KEY_AGREE,
             quantum_class=BROKEN, classical_bits=224, nist_level=0,
             oid="1.3.101.111", standard="RFC 7748", purposes=(P.KEY_ESTABLISHMENT,),
             public_key_bytes=56, deprecated_after=2030, disallowed_after=2035,
             note="Montgomery-curve key agreement at a higher classical level. "
                  "Broken by Shor."))

_register(_a(key="hmac", name="HMAC", family="HMAC", primitive=PRIM_MAC,
             quantum_class=SAFE, purposes=(P.AUTHENTICATION,), standard="FIPS 198-1",
             note="Security follows the underlying hash and key length."))

_register(_a(key="cmac", name="CMAC", family="CMAC", primitive=PRIM_MAC,
             quantum_class=SAFE, purposes=(P.AUTHENTICATION,), standard="SP 800-38B",
             note="Security follows the underlying block cipher and its key length."))

_register(_a(key="poly1305", name="Poly1305", family="Poly1305", primitive=PRIM_MAC,
             quantum_class=SAFE, purposes=(P.AUTHENTICATION,), standard="RFC 8439",
             note="One-time authenticator. The key must never be used for two "
                  "messages, which is why it is normally derived per message by "
                  "ChaCha20 or AES."))

_register(_a(key="chacha20-poly1305", name="ChaCha20-Poly1305", family="ChaCha20",
             primitive=PRIM_AE, quantum_class=SAFE, classical_bits=256, nist_level=5,
             oid="1.2.840.113549.1.9.16.3.18", purposes=(P.ENCRYPTION,),
             standard="RFC 8439",
             note="Authenticated encryption with a 256-bit key. The OID is the CMS "
                  "one (RFC 8103)."))

_register(_a(key="ripemd160", name="RIPEMD-160", family="RIPEMD", primitive=PRIM_HASH,
             quantum_class=WEAKENED, classical_bits=80, nist_level=0,
             preimage_bits=160, oid="1.3.36.3.2.1", purposes=(P.HASHING,),
             standard="ISO/IEC 10118-3",
             note="A 160-bit output gives 80-bit collision strength at best. Not a "
                  "NIST-approved hash."))

_register(_a(key="twofish", name="Twofish", family="Twofish", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, purposes=(P.ENCRYPTION,),
             note="128-bit block, 128 to 256-bit key; size not resolved. AES finalist, "
                  "no practical break known, not a NIST-approved cipher."))

_register(_a(key="aria", name="ARIA (unspecified size)", family="ARIA",
             primitive=PRIM_BLOCK_CIPHER, quantum_class=WEAKENED,
             purposes=(P.ENCRYPTION,), standard="RFC 5794",
             note="Korean national standard with the AES block and key sizes. Key size "
                  "not resolved from the call site."))

# ---- Chinese national algorithms ------------------------------------------

_register(_a(key="sm2", name="SM2", family="SM2", primitive=PRIM_PKE,
             quantum_class=BROKEN, classical_bits=128, nist_level=0,
             oid="1.2.156.10197.1.301", standard="GB/T 32918 / RFC 8998",
             public_key_bytes=64, signature_bytes=64,
             # One name for a signature, a key exchange and an encryption scheme.
             purposes=(P.SIGNATURE, P.KEY_ESTABLISHMENT),
             note="Elliptic-curve suite over a 256-bit curve. Broken by Shor."))

_register(_a(key="sm3", name="SM3", family="SM3", primitive=PRIM_HASH,
             quantum_class=SAFE, classical_bits=128, nist_level=2, preimage_bits=256,
             oid="1.2.156.10197.1.401", purposes=(P.HASHING,),
             standard="GB/T 32905 / RFC 8998",
             note="256-bit output, the same generic margins as SHA-256. Not a "
                  "NIST-approved hash."))

_register(_a(key="sm4", name="SM4", family="SM4", primitive=PRIM_BLOCK_CIPHER,
             quantum_class=WEAKENED, classical_bits=128, nist_level=1,
             oid="1.2.156.10197.1.104", purposes=(P.ENCRYPTION,),
             standard="GB/T 32907 / RFC 8998",
             note="128-bit key only, so there is no larger parameter set to move to."))

# ---- Key derivation -------------------------------------------------------
#
# None of these rests on factoring or discrete logarithms, so none is broken by
# Shor. For the password-based ones the attack that matters is guessing the
# password, and what resists it is the cost per guess: parameters this registry
# does not see. The notes say so rather than calling them adequate.

_register(_a(key="pbkdf2", name="PBKDF2", family="PBKDF2", primitive=PRIM_KDF,
             quantum_class=SAFE, purposes=(P.KEY_DERIVATION,),
             oid="1.2.840.113549.1.5.12", standard="RFC 8018 / SP 800-132",
             note="Strength is that of the password and the iteration count. SP 800-132 "
                  "asks for a random salt of at least 128 bits and as many iterations as "
                  "users will tolerate, 1,000 being the floor. Not memory-hard."))

_register(_a(key="hkdf", name="HKDF", family="HKDF", primitive=PRIM_KDF,
             quantum_class=SAFE, purposes=(P.KEY_DERIVATION,),
             standard="RFC 5869 / SP 800-56C",
             note="Extract-and-expand over HMAC. Security follows the input key "
                  "material and the hash. Not for passwords: it has no work factor."))

_register(_a(key="kbkdf", name="KBKDF", family="KBKDF", primitive=PRIM_KDF,
             quantum_class=SAFE, purposes=(P.KEY_DERIVATION,), standard="SP 800-108",
             note="Counter, feedback and double-pipeline modes over HMAC, CMAC or KMAC. "
                  "Security follows the input key and the underlying function."))

_register(_a(key="concat-kdf", name="Concatenation KDF", family="Concat KDF",
             primitive=PRIM_KDF, quantum_class=SAFE, purposes=(P.KEY_DERIVATION,),
             standard="SP 800-56C",
             note="One-step derivation from a shared secret; the KDF of JOSE ECDH-ES "
                  "(RFC 7518 s4.6.2). Safe itself, but the shared secret it is fed "
                  "usually comes from a key agreement that is not."))

_register(_a(key="scrypt", name="scrypt", family="scrypt", primitive=PRIM_KDF,
             quantum_class=SAFE, purposes=(P.KEY_DERIVATION,),
             oid="1.3.6.1.4.1.11591.4.11", standard="RFC 7914",
             note="Memory-hard. Strength is that of the password and the N, r and p "
                  "parameters."))

_register(_a(key="bcrypt", name="bcrypt", family="bcrypt", primitive=PRIM_KDF,
             quantum_class=SAFE, purposes=(P.KEY_DERIVATION,),
             standard="Provos and Mazieres, USENIX 1999",
             note="Strength is that of the password and the cost factor. Uses at most "
                  "72 bytes of the password. Not a NIST-approved function."))

_register(_a(key="argon2", name="Argon2", family="Argon2", primitive=PRIM_KDF,
             quantum_class=SAFE, purposes=(P.KEY_DERIVATION,), standard="RFC 9106",
             note="Memory-hard. RFC 9106 recommends Argon2id with 2 GiB and one pass, or "
                  "64 MiB and three passes where memory is short. Not a NIST-approved "
                  "function."))

# ---- Post-quantum: the migration targets --------------------------------

_register(_a(key="ml-kem-512", name="ML-KEM-512", family="ML-KEM", primitive=PRIM_KEM,
             quantum_class=SAFE, nist_level=1, purposes=(P.KEY_ESTABLISHMENT,), standard="FIPS 203",
             public_key_bytes=800, ciphertext_bytes=768,
             note="Lattice KEM from CRYSTALS-Kyber. Category 1 parameter set."))

_register(_a(key="ml-kem-768", name="ML-KEM-768", family="ML-KEM", primitive=PRIM_KEM,
             quantum_class=SAFE, nist_level=3, purposes=(P.KEY_ESTABLISHMENT,), standard="FIPS 203",
             public_key_bytes=1184, ciphertext_bytes=1088,
             note="The default recommendation for general key establishment."))

_register(_a(key="ml-kem-1024", name="ML-KEM-1024", family="ML-KEM", primitive=PRIM_KEM,
             quantum_class=SAFE, nist_level=5, purposes=(P.KEY_ESTABLISHMENT,), standard="FIPS 203",
             public_key_bytes=1568, ciphertext_bytes=1568,
             note="Category 5. For long-lived or highly classified material."))

_register(_a(key="ml-kem", name="ML-KEM (unspecified size)", family="ML-KEM",
             primitive=PRIM_KEM, quantum_class=SAFE, purposes=(P.KEY_ESTABLISHMENT,),
             standard="FIPS 203",
             note="Parameter set not resolved from the call site."))

_register(_a(key="ml-dsa-44", name="ML-DSA-44", family="ML-DSA", primitive=PRIM_SIGNATURE,
             quantum_class=SAFE, nist_level=2, purposes=(P.SIGNATURE,), standard="FIPS 204",
             public_key_bytes=1312, signature_bytes=2420,
             note="Category 2; reduced to category 1 if the RBG provides less than "
                  "192 bits of security (NIST IR 8547 Table 3, note 2)."))

_register(_a(key="ml-dsa-65", name="ML-DSA-65", family="ML-DSA", primitive=PRIM_SIGNATURE,
             quantum_class=SAFE, nist_level=3, purposes=(P.SIGNATURE,), standard="FIPS 204",
             public_key_bytes=1952, signature_bytes=3309,
             note="The default recommendation for general-purpose signatures."))

_register(_a(key="ml-dsa-87", name="ML-DSA-87", family="ML-DSA", primitive=PRIM_SIGNATURE,
             quantum_class=SAFE, nist_level=5, purposes=(P.SIGNATURE,), standard="FIPS 204",
             public_key_bytes=2592, signature_bytes=4627))

_register(_a(key="slh-dsa-128s", name="SLH-DSA-SHA2-128s", family="SLH-DSA",
             primitive=PRIM_SIGNATURE, quantum_class=SAFE, nist_level=1,
             purposes=(P.SIGNATURE,), standard="FIPS 205", public_key_bytes=32, signature_bytes=7856,
             note="Hash-based. Security rests only on the hash function, making it the "
                  "conservative choice for firmware and root-of-trust signing."))

_register(_a(key="slh-dsa-128f", name="SLH-DSA-SHA2-128f", family="SLH-DSA",
             primitive=PRIM_SIGNATURE, quantum_class=SAFE, nist_level=1,
             purposes=(P.SIGNATURE,), standard="FIPS 205", public_key_bytes=32, signature_bytes=17088,
             note="Fast-signing variant; much larger signatures."))

_register(_a(key="fn-dsa-512", name="FN-DSA-512 (Falcon)", family="FN-DSA",
             primitive=PRIM_SIGNATURE, quantum_class=SAFE, nist_level=1,
             purposes=(P.SIGNATURE,), standard="FIPS 206 (pending; not yet published)",
             public_key_bytes=897, signature_bytes=666,
             note="Compact signatures (666 bytes is the Falcon-512 maximum), but "
                  "constant-time implementation is difficult and FIPS 206 had not "
                  "been published when this registry was last checked (Dec 2026). "
                  "Not an approved algorithm until it is."))

_register(_a(key="hqc-128", name="HQC-128", family="HQC", primitive=PRIM_KEM,
             quantum_class=SAFE, nist_level=1, purposes=(P.KEY_ESTABLISHMENT,),
             standard="NIST IR 8545 selection, Mar 2025 (standard pending)",
             public_key_bytes=2249, ciphertext_bytes=4497,
             note="Code-based KEM selected as a structural backup to ML-KEM. Not yet "
                  "an approved standard (IR 8547 s4.1.2). Sizes are from the HQC "
                  "submission and may change in the published standard."))

_register(_a(key="x25519-ml-kem-768", name="X25519MLKEM768", family="Hybrid",
             primitive=PRIM_KEM, quantum_class=HYBRID, nist_level=3,
             purposes=(P.KEY_ESTABLISHMENT,), standard="RFC 10024 (TLS group 0x11EC)",
             public_key_bytes=1216, ciphertext_bytes=1120,
             note="ML-KEM-768 and X25519 shares concatenated (ML-KEM first, despite the "
                  "name). Client share 1,216 bytes, server share 1,120 (RFC 10024). "
                  "Secure if either component holds. NIST IR 8547 does not apply the "
                  "2035 disallowance to hybrids with an approved PQC component."))

_register(_a(key="lms", name="LMS", family="LMS", primitive=PRIM_SIGNATURE,
             quantum_class=SAFE, nist_level=5, purposes=(P.SIGNATURE,), standard="RFC 8554 / SP 800-208",
             note="Stateful hash-based signature. Category 5 with SHA-256 or SHAKE256 "
                  "(n = 32), category 3 with the /192 variants (IR 8547 Table 3); the "
                  "registry records the n = 32 case. Approved only where signature "
                  "state can be guaranteed never to be reused."))

# ---- Protocols -----------------------------------------------------------

_register(_a(key="ssl3.0", name="SSL 3.0", family="TLS", primitive=PRIM_AE,
             quantum_class=WEAKENED, nist_level=0, purposes=(P.TRANSPORT,), disallowed_after=2015,
             note="Prohibited by RFC 7568 (POODLE, RC4). Remove."))

_register(_a(key="tls1.0", name="TLS 1.0", family="TLS", primitive=PRIM_AE,
             quantum_class=WEAKENED, nist_level=0, purposes=(P.TRANSPORT,), disallowed_after=2020,
             note="Deprecated by RFC 8996. Remove."))

_register(_a(key="tls1.1", name="TLS 1.1", family="TLS", primitive=PRIM_AE,
             quantum_class=WEAKENED, nist_level=0, purposes=(P.TRANSPORT,), disallowed_after=2020,
             note="Deprecated by RFC 8996. Remove."))

_register(_a(key="tls1.2", name="TLS 1.2", family="TLS", primitive=PRIM_AE,
             quantum_class=BROKEN, nist_level=0, purposes=(P.TRANSPORT,), risk_adjust=0.60,
             note="Key exchange is classical (ECDHE/DHE) and therefore Shor-broken. "
                  "No standardised hybrid PQC key exchange for TLS 1.2."))

_register(_a(key="tls1.3", name="TLS 1.3", family="TLS", primitive=PRIM_AE,
             quantum_class=UNKNOWN, nist_level=None, purposes=(P.TRANSPORT,), risk_adjust=0.45,
             note="The version does not determine quantum exposure: TLS 1.3 negotiates "
                  "its key-exchange group separately (RFC 8446 s4.2.7) and can use the "
                  "hybrid groups of RFC 10024. Classified unknown until the group is "
                  "observed; never treated as safe."))

_register(_a(key="ssh", name="SSH", family="SSH", primitive=PRIM_AE,
             quantum_class=UNKNOWN, nist_level=None, purposes=(P.TRANSPORT,), risk_adjust=0.75,
             note="Exposure depends on the negotiated key exchange. OpenSSH 9.0 made the "
                  "hybrid sntrup761x25519-sha512 the default and OpenSSH 10.0 made "
                  "mlkem768x25519-sha256 the default; older servers and other "
                  "implementations are typically classical. Classified unknown until "
                  "the KEX is known; never treated as safe."))

_register(_a(key="ikev2", name="IKEv2", family="IPsec", primitive=PRIM_AE,
             quantum_class=BROKEN, nist_level=0,
             purposes=(P.TRANSPORT,), note="Classical DH groups unless RFC 8784 post-quantum pre-shared keys or RFC 9370 additional key exchanges with a PQC KEM are used."))

# ---- Weak randomness -----------------------------------------------------

_register(_a(key="weak-rng", name="Non-cryptographic RNG", family="RNG",
             primitive=PRIM_DRBG, quantum_class=WEAKENED, nist_level=0,
             purposes=(P.RANDOMNESS,), note="A predictable generator defeats every algorithm above it, quantum or not."))

_register(_a(key="unknown", name="Unresolved cryptographic use", family="Unknown",
             primitive=PRIM_AE, quantum_class=UNKNOWN, purposes=(P.UNKNOWN,),
             note="Detected as cryptographic but not resolved to a specific algorithm."))


# --------------------------------------------------------------------------
# Lookup helpers
# --------------------------------------------------------------------------

# Keys whose family form must never be derived by splitting on "-", because
# the prefix is a different algorithm or not an algorithm at all. Without this,
# `sha3-512` degrades to the family `sha3`, and `ml-kem-768` to `ml`.
_NO_FAMILY_SPLIT = ("sha3-", "sha512-", "ml-", "slh-", "fn-", "x25519-", "hqc-")


def get(key: str) -> Algorithm:
    """Resolve an algorithm key, falling back to the family form then unknown.

    ``rsa-2048`` -> exact match. ``rsa-1234`` -> falls back to ``rsa``.

    Compound keys are never split: ``sha3-512`` is its own algorithm, not a
    parameterisation of a family called ``sha3``. Splitting it silently
    produced ``unknown`` for every SHA-3 variant except the one registered.
    """
    if not key:
        return ALGORITHMS["unknown"]
    if key in ALGORITHMS:
        return ALGORITHMS[key]
    if key.startswith(_NO_FAMILY_SPLIT):
        return ALGORITHMS["unknown"]
    family = key.split("-")[0]
    if family in ALGORITHMS:
        return ALGORITHMS[family]
    return ALGORITHMS["unknown"]


def default_purpose(key: str) -> str:
    """The purpose implied by the algorithm name alone, or ``unknown``.

    This is the guard against the mistake this whole model exists to prevent:
    an algorithm that serves more than one purpose returns ``unknown`` here,
    so nothing downstream can infer a purpose from the name. RSA returns
    ``unknown``; ECDH returns key establishment, because it does nothing else.
    """
    alg = get(key)
    return alg.purposes[0] if alg.purpose_is_implied else P.UNKNOWN


def purposes_for(key: str) -> tuple[str, ...]:
    """Every purpose this algorithm can serve."""
    return get(key).purposes


def classify(key: str) -> str:
    return get(key).quantum_class


def is_quantum_vulnerable(key: str) -> bool:
    return get(key).quantum_class in (BROKEN, WEAKENED)


def by_class(quantum_class: str) -> list[Algorithm]:
    return [a for a in ALGORITHMS.values() if a.quantum_class == quantum_class]


def summary() -> dict[str, int]:
    counts: dict[str, int] = {c: 0 for c in CLASS_ORDER}
    for a in ALGORITHMS.values():
        counts[a.quantum_class] = counts.get(a.quantum_class, 0) + 1
    return counts
