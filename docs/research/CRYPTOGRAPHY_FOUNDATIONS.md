# Cryptography foundations

The background a reader needs to follow what CryptoDrishti reports and why.
Standards are cited where a claim depends on them; ALGORITHM_REGISTRY_SOURCES.md
lists which sources were checked during this audit.

## 1. What cryptography is used for

The tool classifies every finding by **purpose**, because the replacement for an
algorithm depends on what it is doing, not only on what it is.

| Purpose | What it does | Classical examples | Post-quantum replacement |
|---|---|---|---|
| Key establishment | two parties agree a secret key, or one sends a key to another | ECDH, X25519, DH, RSA-OAEP key transport | ML-KEM (FIPS 203), or a hybrid such as X25519MLKEM768 |
| Signature | prove who produced data and that it has not changed | RSA-PSS, RSA PKCS#1 v1.5, ECDSA, Ed25519 | ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/XMSS for firmware |
| Encryption | keep bulk data confidential | AES, ChaCha20 | the same algorithms; use 256-bit keys for long-lived data |
| Hashing | fixed-size fingerprint of data | SHA-256, SHA-3 | the same families at adequate output length |
| Authentication (MAC) | prove a message came from a holder of a shared key | HMAC | HMAC is unaffected in practice |
| Key derivation | turn a secret into keys | HKDF, PBKDF2 | unaffected |
| Randomness | unpredictable numbers for keys and nonces | OS CSPRNG | unaffected; a non-cryptographic RNG is a defect today |

RSA is the hard case: the same key type can sign or transport keys, and the
two have different replacements. When the evidence does not say which, the
tool leaves the purpose `unknown` and names no target, rather than guess.

## 2. What a quantum computer changes

A cryptographically relevant quantum computer (CRQC) does not exist today.
Two quantum algorithms matter if one is built.

**Shor's algorithm** solves integer factorisation and discrete logarithms in
polynomial time. That breaks RSA, DSA, Diffie–Hellman and every elliptic-curve
scheme (ECDSA, EdDSA, ECDH, X25519) at any key size. Increasing the key size
does not help. The registry marks these `shor-broken`.

**Grover's algorithm** speeds up brute-force search quadratically. Against a
symmetric key or a hash preimage it is usually summarised as halving the
security level, but the speed-up is hard to realise in practice, because the
search parallelises badly. AES-256 and SHA-256 remain acceptable; AES-128 is
marked `grover-weakened` and is still permitted by NIST. The registry follows NIST's
security categories rather than "halve the bits".

**Security categories.** NIST rates post-quantum algorithms against the cost of
breaking a reference primitive (NIST IR 8547, Table 3):

| Category | At least as hard as | Example |
|---|---|---|
| 1 | key search on AES-128 | ML-KEM-512, SLH-DSA-128s |
| 2 | collision search on SHA-256 | ML-DSA-44 |
| 3 | key search on AES-192 | ML-KEM-768, ML-DSA-65 |
| 4 | collision search on SHA-384 | – |
| 5 | key search on AES-256 | ML-KEM-1024, ML-DSA-87 |

## 3. Hash strength: collision and preimage

A hash has two different strengths. **Collision resistance** (finding any two
inputs with the same output) costs about 2^(n/2) for an n-bit output.
**Preimage resistance** (finding an input for a given output) costs about 2^n.
SHA-256 therefore has 128-bit collision strength and 256-bit preimage
strength. NIST IR 8547 Table 8 lists both. The registry records collision
strength as `classical_bits` and preimage strength separately. Before this
audit it recorded the output length, which overstated collision strength by
a factor of two in bits (A-18).

This is why SHA-1's status depends on use. Collisions are practical, which is
fatal for signatures and certificates. HMAC does not rely on collision
resistance, and SP 800-131A Rev 2 (Table 9) still lists HMAC with SHA-1 as
acceptable. The tool distinguishes the two (A-20).

## 4. Harvest now, decrypt later, and Mosca's inequality

Encrypted traffic recorded today can be decrypted once a CRQC exists. For key
establishment, the deadline is therefore not when the quantum computer
arrives, but that date minus how long the data must stay secret.

Michele Mosca's inequality states the problem. Let:

* **X** — how long the data must stay confidential (shelf life),
* **Y** — how long migration will take,
* **Z** — how long until a CRQC exists.

If **X + Y > Z**, data protected today will be exposed. CryptoDrishti does not
claim to know Z. The operator chooses a scenario: earliest, most likely and
latest arrival years. The tool treats it as a triangular distribution and
computes the exact probability that X + Y exceeds Z under that scenario
(`risk.triangular_cdf`). Every such probability is conditional on the
scenario, and the tool says so wherever it shows one.

Signatures are different: a forged signature matters only once a CRQC
exists, so there is no retroactive exposure. For signatures, X is read as how
long a signature must remain trustworthy. For algorithms that are already
quantum-safe, the model does not apply at all, and no exposure is claimed
(A-10).

## 5. Hybrids

A **hybrid** key exchange combines a classical and a post-quantum algorithm, so
the result is secure if either holds. RFC 10024 standardises three such groups
for TLS 1.3, including X25519MLKEM768 (group 0x11EC), which pairs X25519 with
ML-KEM-768. Two consequences that the tool's wording respects:

* The groups are defined for TLS 1.3. A server that also accepts TLS 1.2
  still negotiates a classical key exchange with TLS 1.2 clients (A-35).
* Observing that a server accepted a hybrid group when offered shows the
  server supports it. It does not show that every client uses it, or that the
  certificate chain is post-quantum (A-19).

## 6. Transition dates

NIST IR 8547 (final) sets the timeline the registry uses for quantum-vulnerable
public-key algorithms: **deprecated after 2030, disallowed after 2035**, for
RSA, ECDSA, EdDSA, DH and ECDH at every key size (Tables 2 and 4). Some
algorithms are disallowed already on classical grounds: RSA below 2048 bits
(SP 800-131A Rev 2, Tables 2 and 5), DSA signature generation (FIPS 186-5,
§4), and 112-bit-security hashes and symmetric standards after 2030
(IR 8547 §4.1.3).

## 7. Assurance: how much a finding proves

The same algorithm can be found with very different strength of evidence.
CryptoDrishti records this separately from confidence:

| Assurance | Means | Example |
|---|---|---|
| capability | the code could use it | a dependency on a library that implements RSA |
| declared | configuration says it will be used | `ssl_ciphers` listing an RSA suite |
| used | a call site uses it | `rsa.generate_private_key(...)` |
| observed | it was seen in operation | a TLS handshake that negotiated it |

Confidence asks "is this identification correct?" Assurance asks "does a
correct identification mean the estate uses it?" A dependency can be a
certain identification of something that proves little.
