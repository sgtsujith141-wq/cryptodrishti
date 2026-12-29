"""Rules that used to fire on a word rather than on a use.

Most inputs are lines from public projects, named in the comments, cut to the
part that matters.
"""

from __future__ import annotations

import re

import pytest

from app.engine import recommend
from app.knowledge import algorithms as K
from app.knowledge import purposes as P
from app.knowledge import rules_source as rs
from app.models import Finding
from app.scanners import source


def _found(text: str, name: str, rule: str = "") -> list[Finding]:
    return [f for f in source.analyse_text(text, name, name)
            if f.rule_id.startswith(rule)]


def _ecb(text: str, name: str):
    return [f.algorithm for f in _found(text, name) if f.mode == "ecb"]


# -- ECB ---------------------------------------------------------------------

@pytest.mark.parametrize("text, name", [
    # shiro DefaultBlockCipherService.java:394, OperationMode.java:98
    ("ok = !modeName.equalsIgnoreCase(OperationMode.ECB.name());", "A.java"),
    ("enum OperationMode {\n  CBC,\n  ECB,\n  NONE\n}", "A.java"),
    ("if (mode == CipherMode.ECB) { throw e; }", "A.cs"),
    ("switch (m) { case CipherMode.ECB: break; }", "A.cs"),
    # phpseclib SymmetricKey.php:114,176,530,574,666,1751,2087, PKCS1.php:60
    ("<?php\npublic const MODE_ECB = 1;", "a.php"),
    ("<?php\n$m = ['ctr' => self::MODE_CTR, 'ecb' => self::MODE_ECB];", "a.php"),
    ("<?php\nswitch ($m) { case self::MODE_ECB: return; }", "a.php"),
    ("<?php\nif ($this->mode === self::MODE_ECB) { }", "a.php"),
    ("<?php\nreturn $this->mode !== self::MODE_ECB;", "a.php"),
    ("<?php\n$a = [self::MODE_ECB => 'ecb'];", "a.php"),
    ("<?php\n!in_array($this->mode, [self::MODE_STREAM, self::MODE_ECB], true);", "a.php"),
    ("<?php\n$c = $mode === 'ecb' ? 'des-ede3' : 'des-ede3-' . $mode;", "a.php"),
    ("<?php\n$modes = '(CBC|ECB|CFB|OFB|CTR)';", "a.php"),
    # openssl quic_srtm.c:134, acvp-test.py:273,814
    ("EVP_CIPHER *ecb = NULL;\necb = NULL;\nEVP_CIPHER_free(ecb);", "a.c"),
    ('H = {"ACVP-AES-ECB": build_aes_ecb_cap}\nif "ECB" in name: pass\n', "a.py"),
    # A bank, and an asymmetric cipher with no mode at all.
    ("var r = rates('ECB');", "a.js"),
    ('Cipher.getInstance("RSA/ECB/PKCS1Padding");', "A.java"),
])
def test_ecb_that_is_not_used_is_not_reported(text, name):
    assert _ecb(text, name) == []


@pytest.mark.parametrize("text, name, algorithm", [
    ('c = Cipher.getInstance("AES/ECB/PKCS5Padding");', "A.java", "aes"),
    ('String T = "DESede/ECB/PKCS5Padding";', "A.java", "3des"),
    # identitymodel SymmetricKeyWrapProvider.cs:169
    ("symmetricAlgorithm.Mode = CipherMode.ECB; // approved", "A.cs", "unknown"),
    # phpseclib KeyDerivation.php:46, Rijndael.php:249, TripleDES
    ("<?php\n$aes = new AES('ecb');", "a.php", "aes"),
    ("<?php\n$n = 'aes-' . $bits . '-ecb';", "a.php", "unknown"),
    ("<?php\n$td = new TripleDES('ecb');", "a.php", "3des"),
    # net-ssh cipher_factory.rb:26,30
    ('M = { "blowfish-ctr" => "bf-ecb" }', "a.rb", "blowfish"),
    ('x = ok ? "aes-128-ctr" : "aes-128-ecb"', "a.rb", "aes-128"),
    # openssl quic_wire_pkt.c:25, quic_srtm.c:124
    ('name = "AES-256-ECB";', "a.c", "aes-256"),
    ('if ((e = EVP_CIPHER_fetch(ctx, "AES-128-ECB", q)) == NULL)', "a.c", "aes-128"),
    ("c = EVP_aes_128_ecb();", "a.c", "aes-128"),
    # libssh2 wincng.c:549
    ("BCryptSetProperty(h, CHAINING, (PBYTE)U(BCRYPT_CHAIN_MODE_ECB), n, 0);", "a.c",
     "unknown"),
    # CryptoSwift
    ("let aes = try AES(key: k, blockMode: ECB(), padding: .noPadding)", "a.swift", "aes"),
    ("CryptoJS.AES.encrypt(d, k, { mode: CryptoJS.mode.ECB });", "a.js", "unknown"),
])
def test_ecb_in_use_is_reported_with_its_cipher(text, name, algorithm):
    assert algorithm in _ecb(text, name)


def test_a_python_line_the_ast_pass_reported_still_gets_its_ecb_finding():
    text = "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_ECB)\n"
    assert _ecb(text, "a.py") == ["aes"]
    hazmat = "c = Cipher(algorithms.AES(k), modes.ECB())\n"
    assert _ecb(hazmat, "a.py") == ["aes"]          # once, not once per pass


# -- PEM ---------------------------------------------------------------------

# Not a key: the opening bytes of a PKCS#8 RSA structure, then filler.
_B64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ" + "A" * 14
_BEGIN, _END = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"


@pytest.mark.parametrize("text, name", [
    # jose src/key/import.ts:265, tap/pem.ts:112
    (f"if (pkcs8.indexOf('{_BEGIN}') !== 0) throw new TypeError('x')", "a.ts"),
    (f"case pem.startsWith('{_BEGIN}'): importFn = lib.importPKCS8", "a.ts"),
    # net-ssh key_factory.rb:212
    (f"elsif data.match(/{_BEGIN}/)\n  return OpenSSLRSAKeyType", "a.rb"),
    # phpseclib PKCS8.php:294
    (f'<?php\nreturn "{_BEGIN}\\r\\n" . chunk_split(base64_encode($key), 64) . "{_END}";',
     "a.php"),
    # libssh2 crypto.h:335
    (f'#define PKCS8_HEADER "{_BEGIN}"\n#define PKCS8_FOOTER "{_END}"', "a.h"),
    # pyjwt test_algorithms.py:71, curl usercertinmem.c:66
    (f'K = "{_BEGIN}\\nnotbase64\\n{_END}\\n"', "a.py"),
    (f'"{_BEGIN}\\n"\n"{"X" * 64}\\n"', "a.c"),
    (f'K = "{_BEGIN}\\nMIIEvQIBADANBg...\\n{_END}"', "a.py"),
])
def test_a_pem_header_without_a_key_is_not_a_key(text, name):
    assert _found(text, name, "any.private.key.inline") == []


@pytest.mark.parametrize("text, name", [
    (f"K = '''{_BEGIN}\n{_B64}\n{_END}'''\n", "a.py"),
    (f'K = """\n{_BEGIN}\n{_B64}\n{_END}\n"""\n', "a.py"),
    (f'K = "{_BEGIN}\\n{_B64}\\n{_END}"\n', "a.py"),
    (f'String k = "{_BEGIN}\\n" +\n    "{_B64}\\n" +\n    "{_END}";', "A.java"),
    (f'String k = "{_BEGIN}"\n  + "{_B64[:32]}"\n  + "{_B64[32:]}";', "A.java"),
    (f'static const char k[] = "{_BEGIN}\\n"\n    "{_B64}\\n";', "a.c"),
    (f'const char *k[] = {{ "{_BEGIN}\\n",\n    "{_B64}\\n" }};', "a.c"),
    (f"const k = ['{_BEGIN}', '{_B64}', '{_END}'].join('\\n')", "a.js"),
    (f"var k = `{_BEGIN}\n{_B64}\n{_END}`", "a.go"),
    (f'sb.append("{_BEGIN}\\n");\nsb.append("{_B64}\\n");', "A.java"),
    ("k = '''-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
     "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n" + "q" * 64 + "'''\n",
     "a.py"),
    ("k = '''-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUA"
     "AAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW'''\n", "a.py"),
])
def test_an_embedded_key_is_found_however_it_is_written(text, name):
    (f,) = _found(text, name, "any.private.key.inline")
    assert f.extra["material_type"] == "private-key"


# -- names -------------------------------------------------------------------

def test_a_jdk_import_is_not_attributed_to_bouncycastle():
    text = ("import java.security.MessageDigest;\n"
            "import org.bouncycastle.crypto.params.Argon2Parameters;\n")
    lines = {f.rule_id: f.evidence[0].line for f in _found(text, "A.java")}
    assert lines == {"java.import.crypto": 1, "java.bouncycastle": 2}


@pytest.mark.parametrize("text, name, algorithm", [
    ("x = EVP_PKEY_ML_KEM_1024;", "a.c", "ml-kem-1024"),
    ("x = mlkem_encaps(k);", "a.c", "ml-kem"),
    ("x = EVP_des_ede3_cbc();", "a.c", "3des"),
    ("x = EVP_des_cbc();", "a.c", "des"),
    ('MessageDigest.getInstance("SHA");', "A.java", "sha1"),
    ("ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv3)\n", "a.py", "ssl3.0"),
    ("d = hashes.SM3()\n", "a.py", "sm3"),
])
def test_the_algorithm_is_the_one_named(text, name, algorithm):
    assert {f.algorithm for f in _found(text, name)} == {algorithm}


@pytest.mark.parametrize("name, key", [
    ("PBKDF2WithHmacSHA256", "pbkdf2"), ("hkdf-sha256", "hkdf"), ("scrypt", "scrypt"),
    ("bcrypt", "bcrypt"), ("Argon2id", "argon2"), ("ChaCha20-Poly1305", "chacha20-poly1305"),
    ("sha-2", "unknown"), ("sha-3", "unknown"),
])
def test_names_resolve_to_their_registry_entry(name, key):
    assert rs._norm_alg(name) == key


@pytest.mark.parametrize("key", ["pbkdf2", "hkdf", "scrypt", "bcrypt", "argon2",
                                 "kbkdf", "concat-kdf"])
def test_key_derivation_is_neither_migrated_nor_vouched_for(key):
    f = Finding(algorithm=key, asset_type="algorithm", scanner="source", title="t")
    rec = recommend.recommend(f)
    assert rec.purpose == P.KEY_DERIVATION
    assert rec.target == key and not rec.unresolved
    assert "No quantum migration required" in rec.action
    assert "compliant" not in rec.action
    assert not K.is_quantum_vulnerable(key)


# -- the literal prefilter ----------------------------------------------------

@pytest.mark.parametrize("pattern, literals", [
    (r"\bfoo_(?:a|b)\s*\(", ("foo_a", "foo_b")),
    (r"(?:Cipher|Mac)\s*\.\s*getInstance", ("getInstance",)),
    (r"[Aa]bcd|xyz\d", ("Abcd", "abcd", "xyz")),
    (r"(?:optional)?\d+", ()),
    (r"(?i)secret", ()),
    (r"(?i:secret)|other", ()),
    (r"ab", ()),
])
def test_required_literals(pattern, literals):
    assert rs.required_literals(pattern) == literals


def test_every_rule_with_a_literal_set_matches_only_text_that_has_one():
    """The strings are derived from the pattern, so check the derivation on
    text the patterns do match: each other's sources, unescaped."""
    corpus = " ".join(re.sub(r"\\[sb]\*?|\(\?:|\(\?P<\w+>|[\\()?]", "", r.pattern)
                      .replace("|", " ") for r in rs.RULES)
    checked = 0
    for rule in rs.RULES:
        for m in rule.compiled().finditer(corpus):
            assert not rule._literals or any(w in m.group(0) for w in rule._literals)
            checked += 1
    assert checked > 50


# -- private keys in comments --------------------------------------------------

@pytest.mark.parametrize("name, lead", [
    ("a.c", "// "), ("a.go", "// "), ("a.py", "# "), ("a.rb", "# "), ("a.java", " * "),
])
def test_a_private_key_pasted_into_a_comment_is_still_reported(name, lead):
    """Code in a comment does not run. A key in a comment has leaked anyway."""
    body = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj",
            "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu"]
    lines = [lead + x for x in (_BEGIN, *body, _END)]
    if name.endswith(".java"):
        lines = ["/*", *lines, " */"]
    text = "\n".join(lines) + "\n"
    assert [f.evidence[0].line for f in _found(text, name, "any.private.key")] == [
        2 if name.endswith(".java") else 1]


def test_a_comment_that_only_mentions_the_key_header_is_not_a_key():
    text = f"// expects {_BEGIN} followed by base64 and {_END}\nint x;\n"
    assert not _found(text, "a.c", "any.private.key")


def test_a_key_with_its_middle_left_out_is_not_a_key():
    # jwt-kit Sources/JWTKit/RSA/RSA.swift:234
    text = (f"/// {_BEGIN}\n"
            "/// MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC0cOtPjzABybjzm3fCg1aCYwnx\n"
            f"/// ...\n/// aX4rbSL49Z3dAQn8vQIDAQAB\n/// {_END}\n")
    assert not _found(text, "a.swift", "any.private.key")
