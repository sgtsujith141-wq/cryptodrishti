"""Registry and recommendation corrections (audit A-18 to A-22).

Every expected value below is taken from the primary source named beside it,
not from this tool's output. See docs/research/ALGORITHM_REGISTRY_SOURCES.md.
"""

from __future__ import annotations

import pytest

from app.engine.recommend import (
    PROFILE_CONSTRAINED, PROFILE_GENERAL, PROFILE_HIGH_ASSURANCE, enrich, recommend,
)
from app.knowledge import algorithms as K
from app.knowledge import purposes as P
from app.models import ASSURANCE_USED, Evidence, Finding


def F(alg, purpose=P.UNKNOWN, scanner="source", rule_id="t", **kw):
    return Finding(algorithm=alg, purpose=purpose, scanner=scanner, rule_id=rule_id,
                   evidence=[Evidence(location="src/a.py", line=1,
                                      assurance=ASSURANCE_USED)], **kw)


# ---- registry: primary-source values -------------------------------------

@pytest.mark.parametrize("key, pk, ct", [
    ("ml-kem-512", 800, 768), ("ml-kem-768", 1184, 1088),
    ("ml-kem-1024", 1568, 1568)])                               # FIPS 203 Table 3
def test_ml_kem_sizes(key, pk, ct):
    a = K.get(key)
    assert (a.public_key_bytes, a.ciphertext_bytes) == (pk, ct)


@pytest.mark.parametrize("key, pk, sig, level", [
    ("ml-dsa-44", 1312, 2420, 2), ("ml-dsa-65", 1952, 3309, 3),
    ("ml-dsa-87", 2592, 4627, 5)])                              # FIPS 204 Table 2
def test_ml_dsa_sizes_and_categories(key, pk, sig, level):
    a = K.get(key)
    assert (a.public_key_bytes, a.signature_bytes, a.nist_level) == (pk, sig, level)


def test_slh_dsa_128_sizes():                                   # FIPS 205 Table 2
    assert K.get("slh-dsa-128s").signature_bytes == 7856
    assert K.get("slh-dsa-128f").signature_bytes == 17088
    assert K.get("slh-dsa-128s").public_key_bytes == 32


def test_hybrid_group_matches_rfc_10024():
    a = K.get("x25519-ml-kem-768")
    assert a.public_key_bytes == 1216 and a.ciphertext_bytes == 1120
    assert "RFC 10024" in a.standard and "0x11EC" in a.standard
    assert a.quantum_class == K.HYBRID


@pytest.mark.parametrize("key, coll, pre, level", [             # IR 8547 Table 8
    ("sha1", 0, 160, 0), ("sha224", 112, 224, 0), ("sha256", 128, 256, 2),
    ("sha384", 192, 384, 4), ("sha512", 256, 512, 5), ("sha512-256", 128, 256, 2),
    ("sha3-224", 112, 224, 0), ("sha3-256", 128, 256, 2), ("sha3-512", 256, 512, 5),
    ("shake128", 128, 128, 2), ("shake256", 256, 256, 5)])
def test_hash_strengths_distinguish_collision_and_preimage(key, coll, pre, level):
    a = K.get(key)
    assert a.classical_bits == coll, "classical_bits is collision strength"
    assert a.preimage_bits == pre
    assert a.nist_level == level


@pytest.mark.parametrize("key", ["sha224", "sha512-224", "sha3-224"])
def test_112_bit_hashes_disallowed_after_2030(key):                # IR 8547 s4.1.3
    assert K.get(key).disallowed_after == 2030


@pytest.mark.parametrize("key", ["rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p-256",
                                 "ecdsa-p-384", "ed25519", "ecdh", "x25519"])
def test_quantum_vulnerable_public_key_transition(key):         # IR 8547 Tables 2, 4
    a = K.get(key)
    assert (a.deprecated_after, a.disallowed_after) == (2030, 2035)


def test_already_disallowed_schemes():
    assert K.get("rsa-1024").disallowed_after <= 2014           # SP 800-131A r2 T2
    assert K.get("dsa").disallowed_after == 2023                # FIPS 186-5 s4


def test_ecdsa_curves_carry_curve_oids_and_correct_strength():  # RFC 5480, SP 800-57
    assert K.get("ecdsa-p-256").oid == "1.2.840.10045.3.1.7"
    assert K.get("ecdsa-p-384").oid == "1.3.132.0.34"
    assert K.get("ecdsa-p-521").oid == "1.3.132.0.35"
    assert K.get("ecdsa-p-521").classical_bits == 256
    # Not the OID of ecdsa-with-SHA256, which every curve used to carry.
    assert len({K.get(f"ecdsa-{c}").oid for c in ("p-256", "p-384", "p-521")}) == 3


@pytest.mark.parametrize("key", ["tls1.3", "ssh"])
def test_protocol_version_alone_is_not_a_quantum_verdict(key):
    a = K.get(key)
    assert a.quantum_class == K.UNKNOWN
    assert not K.is_quantum_vulnerable(key) and a.quantum_class != K.SAFE


def test_tls12_stays_classical():
    assert K.get("tls1.2").quantum_class == K.BROKEN


def test_unpublished_standards_are_labelled():
    assert "not yet published" in K.get("fn-dsa-512").standard
    assert "pending" in K.get("hqc-128").standard


# ---- recommendations: positive cases -------------------------------------

def test_rsa_signing_gets_a_signature_scheme():
    rec = recommend(F("rsa-2048", P.SIGNATURE))
    assert rec.target.startswith("ml-dsa") and not rec.unresolved


def test_rsa_key_transport_in_application_code_gets_a_kem_dem_action():
    rec = recommend(F("rsa-2048", P.KEY_ESTABLISHMENT, scanner="source"))
    assert K.get(rec.target).primitive == K.PRIM_KEM
    assert "TLS configuration" not in rec.action
    assert "KDF" in rec.action and "AEAD" in rec.action
    assert rec.effort == "medium"


def test_tls_configuration_gets_the_group_action():
    rec = recommend(F("ecdh", P.KEY_ESTABLISHMENT, scanner="config", rule_id="cfg.cipher"))
    assert rec.hybrid and "TLS configuration" in rec.action


def test_ecdsa_gets_signature_and_ecdh_gets_kem():
    assert recommend(F("ecdsa-p-256")).target.startswith("ml-dsa")
    assert K.get(recommend(F("ecdh")).target).primitive == K.PRIM_KEM


def test_aes_128_gets_aes_256():
    rec = recommend(F("aes-128", P.ENCRYPTION))
    assert rec.target == "aes-256" and rec.size_delta_bytes == 0


def test_size_delta_uses_the_chosen_target():
    general = recommend(F("rsa-2048", P.KEY_ESTABLISHMENT), PROFILE_GENERAL)
    high = recommend(F("rsa-2048", P.KEY_ESTABLISHMENT), PROFILE_HIGH_ASSURANCE)
    small = recommend(F("rsa-2048", P.KEY_ESTABLISHMENT), PROFILE_CONSTRAINED)
    # RSA-2048 key transport: 256-byte modulus + 256-byte ciphertext = 512.
    assert general.size_delta_bytes == 1216 + 1120 - 512
    assert high.size_delta_bytes == 1568 + 1568 - 512
    assert small.size_delta_bytes == 800 + 768 - 512
    assert "public key + ciphertext" in general.size_note


# ---- recommendations: negative cases -------------------------------------

def test_hmac_sha1_is_not_called_collision_broken():
    rec = recommend(F("sha1", P.AUTHENTICATION))
    assert "collision" in rec.rationale.lower()
    assert "do not break this use" in rec.rationale
    assert "2030" in rec.rationale


def test_sha1_digest_is_called_collision_broken():
    rec = recommend(F("sha1", P.HASHING))
    assert "broken" in rec.rationale.lower()


def test_safe_algorithm_needs_no_migration():
    rec = recommend(F("ml-kem-768", P.KEY_ESTABLISHMENT))
    assert rec.target == "ml-kem-768" and "No migration" in rec.action


def test_ssh_is_not_told_to_change_tls_versions():
    rec = recommend(F("ssh", P.TRANSPORT, scanner="config"))
    assert "TLS" not in rec.action
    assert "KexAlgorithms" in rec.action


def test_ikev2_points_at_rfc_9370():
    assert "9370" in recommend(F("ikev2", P.TRANSPORT)).rationale


def test_recommendation_never_invents_latency_or_cost():
    f = F("rsa-2048", P.SIGNATURE)
    rec = enrich(f, recommend(f))
    assert rec.latency["value"] is None and rec.cost["value"] is None


# ---- recommendations: ambiguous cases ------------------------------------

def test_rsa_with_no_purpose_stays_unresolved():
    rec = recommend(F("rsa-2048"))
    assert rec.unresolved and rec.target == ""


def test_unknown_algorithm_is_manual_review():
    rec = recommend(F("unknown"))
    assert rec.unresolved and rec.target == ""


def test_draft_target_warns_under_fips_constraint():
    f = F("ecdsa-p-256")
    rec = enrich(f, recommend(f, PROFILE_CONSTRAINED), ["fips-required"])
    assert any("FIPS" in w for w in rec.constraint_warnings)


def test_tls_advice_says_hybrid_groups_need_tls13():
    """RFC 10024's groups are TLS 1.3 only; advice on an older version must say
    that 1.2 connections stay classical rather than imply they are protected."""
    from app.engine import recommend as R
    from app.knowledge import algorithms as K
    old = R._recommend_protocol(K.get("tls1.2")).action
    assert "TLS 1.3" in old and "classical" in old
    new = R._recommend_protocol(K.get("tls1.3")).action
    assert "X25519MLKEM768" in new and "classical" not in new
