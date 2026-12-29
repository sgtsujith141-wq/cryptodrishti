"""Which paths are test code. Every positive case is a path in a real project."""

from __future__ import annotations

import pytest

from app.engine.normalize import path_class


@pytest.mark.parametrize("path", [
    # apache/shiro
    "integration-tests/support/src/main/resources/test-keystore.pem",
    "crypto/hash/src/test/java/org/apache/shiro/crypto/hash/HashTest.java",
    # spring-projects/spring-security
    "config/src/integration-test/java/org/springframework/security/config/a.java",
    "saml2/saml2-service-provider/src/opensaml5Test/java/org/A.java",
    # rustls/rustls
    "test-ca/rsa-2048/ca.cert", "rustls-test/benches/data/cert.pem",
    "rustls/src/msgs/handshake_test.rs", "rustls/src/error/tests.rs",
    "bogo/keys/key.pem",
    # str4d/rage
    "age/benches/parser.rs", "fuzz/fuzz_targets/decrypt.rs",
    # certbot/certbot
    "certbot-ci/src/certbot_integration_tests/assets/key.pem",
    "certbot-compatibility-test/nginx/nginx-roundtrip-testdata/x/nginx.conf",
    # Azure identitymodel, vapor/jwt-kit, borg, ruby-jwt, jsonwebtoken
    "test/Microsoft.IdentityModel.Tokens.Tests/KeyTests.cs",
    "Tests/JWTKitTests/JWTKitTests.swift", "src/borg/testsuite/crypto/__init__.py",
    "spec/jwt/jwa/hmac_spec.rb", "src/jws/sign.spec.ts",
])
def test_test_code_is_recognised(path):
    assert path_class(path) == "test"


@pytest.mark.parametrize("path", [
    # The letters without the word.
    "attest/verify.go", "src/contest/keys.py", "latest/config.yml",
    "lib/protest/sign.rb", "src/Attest.java", "src/Contest.java",
    "attestation/quote.c", "src/specification/cipher.py", "src/inspect/x.go",
    # Real production files whose names mention testing.
    "providers/fips/self_test.c",
    "Sources/CryptoSwift/CS_BigInt/PrimeTest.swift",
    "django/contrib/admindocs/views.py",
    "core/src/main/java/org/springframework/security/authentication/"
    "TestingAuthenticationProvider.java",
    # Below src/main a directory is a Java package.
    "src/main/java/com/example/demo/KeyService.java",
    "bcprov/src/main/java/org/bouncycastle/jcajce/spec/KemParameterSpec.java",
])
def test_production_code_is_not_mistaken_for_tests(path):
    assert path_class(path) == "production"
