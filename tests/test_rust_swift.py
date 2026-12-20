"""Rust and Swift source coverage (C1). Positive, negative and parameter cases."""

from __future__ import annotations

import pytest

from app.scanners import source


def _scan(name, text):
    problems = []
    out = source.analyse_text(text, name, name, problems)
    assert problems == []
    return out


def _algs(findings):
    return {(f.algorithm, f.purpose or "") for f in findings}


RUST_POSITIVE = [
    ("let k = RsaPrivateKey::new(&mut rng, 2048)?;", "rsa-2048", "unknown"),
    ("let k = RsaPrivateKey::new(&mut rng, bits)?;", "rsa", "unknown"),
    ("let s = SigningKey::<Sha256>::new(k); pkcs1v15::SigningKey", "rsa", "signature"),
    ("pub_key.encrypt(&mut rng, Pkcs1v15Encrypt, &data)", "rsa", "key-establishment"),
    ("let pad = Oaep::new::<Sha256>();", "rsa", "key-establishment"),
    ("signature::ECDSA_P256_SHA256_ASN1_SIGNING", "ecdsa-p-256", "signature"),
    ("signature::RSA_PSS_SHA256", "rsa", "signature"),
    ("agreement::X25519", "x25519", "key-establishment"),
    ("let sk = p384::ecdsa::SigningKey::random(&mut OsRng);", "ecdsa-p-384", "signature"),
    ("let s = p256::ecdh::EphemeralSecret::random(&mut OsRng);", "ecdh", "key-establishment"),
    ("let k = ed25519_dalek::SigningKey::generate(&mut csprng);", "ed25519", "signature"),
    ("let s = x25519_dalek::EphemeralSecret::random();", "x25519", "key-establishment"),
    ("let mut h = Md5::new();", "md5", "hashing"),
    ("let d = Sha1::digest(b\"x\");", "sha1", "hashing"),
    ("let d = Sha256::digest(b\"x\");", "sha256", "hashing"),
    ("let c = Aes256Gcm::new(&key);", "aes-256", "encryption"),
    ("let c = Aes128::new(&key);", "aes-128", "encryption"),
    ("let c = ChaCha20Poly1305::new(&key);", "chacha20", "encryption"),
    ("let c = des::TdesEde3::new(&key);", "3des", "encryption"),
    ("let r = Rsa::generate(1024)?;", "rsa-1024", "unknown"),
    ("let h = hash(MessageDigest::md5(), b\"x\")?;", "md5", "hashing"),
    ("let r = SmallRng::seed_from_u64(1);", "weak-rng", "randomness"),
    ("let (dk, ek) = MlKem768::generate(&mut rng);", "ml-kem-768", "key-establishment"),
]


@pytest.mark.parametrize("line,alg,purpose", RUST_POSITIVE)
def test_rust_positive(line, alg, purpose):
    got = _algs(_scan("src/lib.rs", line + "\n"))
    assert (alg, purpose) in got, got


def test_rust_aes_gcm_mode_recorded():
    f = [x for x in _scan("src/a.rs", "let c = Aes256Gcm::new(&key);\n") if x.algorithm == "aes-256"]
    assert f and f[0].mode == "gcm"


def test_rust_oaep_padding_recorded():
    f = _scan("src/a.rs", "let pad = Oaep::new::<Sha256>();\n")
    assert any(x.padding == "oaep" for x in f)


@pytest.mark.parametrize("line", [
    "// RSA is mentioned in a comment only",
    "let aes_key_len = 32;",                 # identifier, not an API
    "struct Aes256Config { rounds: u8 }",    # unrelated type name
    "use sha2::Digest;",                     # import without a construction
    "let rng = OsRng;",                      # a CSPRNG is not a finding
])
def test_rust_negative(line):
    got = _algs(_scan("src/lib.rs", line + "\n"))
    assert not got, got


SWIFT_POSITIVE = [
    ("let d = Insecure.MD5.hash(data: d)", "md5", "hashing"),
    ("let d = Insecure.SHA1.hash(data: d)", "sha1", "hashing"),
    ("let d = SHA256.hash(data: d)", "sha256", "hashing"),
    ("let m = HMAC<SHA256>.authenticationCode(for: d, using: k)", "sha256", "authentication"),
    ("let box = try AES.GCM.seal(d, using: k)", "aes", "encryption"),
    ("let box = try ChaChaPoly.seal(d, using: k)", "chacha20", "encryption"),
    ("let k = P256.Signing.PrivateKey()", "ecdsa-p-256", "signature"),
    ("let k = P384.KeyAgreement.PrivateKey()", "ecdh", "key-establishment"),
    ("let k = Curve25519.Signing.PrivateKey()", "ed25519", "signature"),
    ("let k = Curve25519.KeyAgreement.PrivateKey()", "x25519", "key-establishment"),
    ("let k = try MLKEM768.PrivateKey()", "ml-kem-768", "key-establishment"),
    ("CC_MD5(ptr, len, &digest)", "md5", "hashing"),
    ("CCCrypt(op, CCAlgorithm(kCCAlgorithm3DES), opts, k, kl, iv, i, il, o, ol, &n)", "3des", "encryption"),
    ("SecKeyCreateSignature(k, .rsaSignatureMessagePKCS1v15SHA256, d, &e); kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256", "rsa", "signature"),
    ("let a = kSecKeyAlgorithmRSAEncryptionOAEPSHA256", "rsa", "key-establishment"),
    ("let a = kSecKeyAlgorithmECDHKeyExchangeStandard", "ecdh", "key-establishment"),
]


@pytest.mark.parametrize("line,alg,purpose", SWIFT_POSITIVE)
def test_swift_positive(line, alg, purpose):
    got = _algs(_scan("Sources/App/Crypto.swift", line + "\n"))
    assert (alg, purpose) in got, got


def test_swift_hmac_is_not_reported_as_a_bare_hash():
    got = _algs(_scan("a.swift", "let m = HMAC<Insecure.SHA1>.authenticationCode(for: d, using: k)\n"))
    assert ("sha1", "authentication") in got
    assert ("sha1", "hashing") not in got


def test_swift_commoncrypto_aes128_is_not_a_key_size():
    f = [x for x in _scan("a.swift", "CCAlgorithm(kCCAlgorithmAES128)\n") if x.algorithm.startswith("aes")]
    assert f and f[0].algorithm == "aes" and not f[0].key_size


@pytest.mark.parametrize("line", [
    "// SHA1 mentioned in a comment",
    "let sha256Label = \"SHA256\"",
    "let k = SymmetricKey(size: .bits256)",
])
def test_swift_negative(line):
    got = _algs(_scan("a.swift", line + "\n"))
    assert not got, got
