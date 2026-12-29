# Methodology

What the tool computes and how, in enough detail to reimplement it. Every
constant below is quoted from the code at this commit; the file is named so it
can be checked.

## 1. Detection

Seven sensors, each producing findings with evidence (location, symbol,
technique, confidence, assurance):

| Sensor | Technique | Typical assurance |
|---|---|---|
| source | Python AST, plus per-language pattern rules with resolvers (Java/JVM, Python, C/C++/Obj-C, Go, JS/TS, C#, Ruby, PHP, Rust, Swift) | used |
| dependency | lock and manifest files naming crypto libraries | capability |
| config | TLS, SSH and server configuration | declared |
| certificate | X.509 parsing: key type and size, signature algorithm, KeyUsage | observed |
| binary | ELF, Mach-O and PE symbol tables; constant tables (S-boxes); version banners | used / capability |
| container | the five analysers above over every layer of an OCI or Docker archive, with whiteouts resolved | as the inner analyser |
| network | TLS handshakes with operator-authorised endpoints: versions, cipher suite, key-exchange group, certificate | observed |

Detection is pattern- and structure-based. There is no data-flow or type
analysis: a key passed through a variable is not followed to its use
(LIMITATIONS.md).

## 2. Purpose

Resolved, most specific first (`source.py`, `recommend.resolve_purpose`):

1. what the resolver read at the call site (a JCE `Signature` call, an OAEP
   padding object, a certificate's KeyUsage);
2. what the matched API is used for (a rule's declared purpose);
3. what the algorithm can only be used for (ECDH only agrees keys);
4. otherwise `unknown`.

An explicit "unresolvable here" marker (a bare EC curve object) stops step 3.
An unknown purpose is never discounted in the score and never given a
migration target.

## 3. Identity and normalisation

Hits are sorted by a total order and merged into one asset when their
`group_key` agrees: algorithm, asset type, key size, mode, padding, purpose,
sensor, assurance, container state (effective or historical), the endpoint for
network conclusions, and `identity`. The identity is the SHA-256 of the whole
certificate for a certificate, the SHA-256 of the encoded block for a private
key, file and variable name for a hard-coded secret, name and version for a
library, and the rule id for an algorithm no detector resolved. It is empty for
a resolved algorithm, whose call sites are one asset. Finding ids are a digest
of the same key, so they do not depend on file or thread order.

The persistent identity used for operator overrides is `asset_key` v3: the
group key plus the primary location, except for certificates and private keys
identified by content. An override saved under v1 or v2 applies when the row it
was set on is exactly one asset today. Where that row is now several assets it
is kept, applied to none of them, and listed in `overrides_unresolved`.

## 4. Risk score

`risk.score_finding` (`app/engine/risk.py`). The score is a **heuristic
priority in [0, 100]**. It is not a probability and not a calibrated measure
of risk. Every finding carries the factor breakdown that produced it.

```
score = base × crit × exposure_mult × mosca_term × occ_term
              × conf_term × assurance_term × purpose_term × state_term
score = max(score, rule floor × crit × state_term), clipped to [0, 100]
```

| Term | Definition |
|---|---|
| base | by quantum class: shor-broken 50, grover-weakened 30, unknown 26, hybrid 12, quantum-safe 6; × the algorithm's `risk_adjust`. Raised to ≥ 50 if already disallowed; +12 if disallowed within 5 years, else +6 if deprecated within 5 years; +8 if classical strength < 112 bits |
| crit | criticality: derived from the evidence path (production, test, vendored) or set by the operator |
| exposure_mult | by sensor: network 1.15, certificate 1.08, config 1.05, binary 1.05, source 1.0, container 1.0, dependency 0.95 |
| mosca_term | 1 + ln(1 + exposure_years) / 6 |
| occ_term | 1 + min(0.15, 0.035 × log2(occurrences + 1)) |
| conf_term | 0.60 + 0.40 × confidence |
| assurance_term | capability 0.45, declared 0.80, used 1.00, observed 1.05 |
| purpose_term | key establishment 1.15; encryption, randomness, transport, unknown 1.00; signature 0.92; authentication, hashing, key derivation 0.90 |
| state_term | container files: effective 1.0, historical 0.55, undetermined 0.85; others 1.0 |
| rule floor | private key in source 88, hard-coded secret 78, ECB mode 62 |

Severity bands: critical ≥ 70, high ≥ 45, medium ≥ 25, otherwise low.

**Why multiplicative.** Each term is a judgement about how much a factor should
move priority, and a product keeps any one factor from dominating. The weights
were chosen by the authors, not fitted to data. Experiment 4 measures how much
the ordering depends on the scenario inputs; the weights themselves have not
been varied (EXPERIMENTS.md).

## 5. Exposure (Mosca)

`risk.mosca`. For an asset with shelf life X (years), migration time Y and a
Q-Day scenario given as a triangular distribution with minimum *a*, mode *c*
and maximum *b* (years):

```
years_to_qday  = c − now   (or the median, if the operator chose that basis)
exposure_years = max(0, X + Y − years_to_qday)
P(exposed)     = F(now + X + Y),  F the triangular CDF:
    F(t) = 0                                  t ≤ a
         = (t − a)² / ((b − a)(c − a))         a < t ≤ c
         = 1 − (b − t)² / ((b − a)(b − c))     c < t < b
         = 1                                   t ≥ b
```

This is exact. Earlier versions estimated it by Monte Carlo; the sampler is
kept as `mosca_sampled` and a test confirms the two agree within sampling
error. "now" is the assessment date (`CD_ASSESSMENT_DATE` pins it).

The exposure model depends on purpose:

| Model | Applies to | X means |
|---|---|---|
| harvest now, decrypt later | key establishment, encryption, unknown | how long the protected data must stay confidential |
| forgery after Q-Day | signatures | how long a signature must remain trustworthy |
| not applicable | quantum-safe and hybrid algorithms | – (probability 0, no exposure claimed) |

Defaults: X from the sensitivity tier (public 1, internal 5, confidential 10,
restricted 25 years); Y by sensor (config 0.5, certificate 1.0, dependency 1.5,
source 2.0, container 2.0, network 2.5, binary 4.0 years). Each input records
its provenance: observed, derived, operator or default.

The default scenario is 2030 / 2034 / 2044 (earliest / mode / latest). It is
one reading of expert surveys, not a forecast. The operator is expected to set
it; every probability is reported with the scenario it is conditional on.

## 6. Recommendation

`recommend.recommend`. By resolved purpose:

| Purpose | Target |
|---|---|
| unknown, multi-purpose algorithm or unresolvable evidence | none; explains how to resolve it |
| signature | by profile: general ML-DSA-65; high-assurance ML-DSA-87; firmware signing SLH-DSA-128s; constrained FN-DSA-512, with the warning that FIPS 206 is unpublished and FN-DSA is not yet approved |
| key establishment, TLS context | the hybrid group X25519MLKEM768, as a configuration change; says the groups are TLS 1.3 only |
| key establishment, application code | a KEM-based construction (KEM + KDF + AEAD; HPKE named, post-quantum suites flagged as drafts) |
| encryption | AES-256 (AES-256-GCM in the action); a classically broken cipher (DES, 3DES, RC4, …) is flagged as a defect fix, not a migration |
| hashing | by use: collision-broken digests replaced; keyed SHA-1 or MD5 (HMAC, KDF) distinguished from digests |
| SSH / IKEv2 | protocol-specific key-exchange settings (OpenSSH KexAlgorithms; RFC 8784 / RFC 9370) |
| already quantum-safe or hybrid | no change |

`enrich` then adds size deltas computed for the chosen target (public key plus
ciphertext for a KEM), library support and the operator's constraints.

## 7. Completeness

ARCHITECTURE.md §3. A scan's state is computed from what the sensors recorded,
never asserted by the caller.

## 8. Benchmark matching

`benchmark/run.py`. The unit is a distinct (file, line, algorithm). Algorithms
must match exactly as registry keys. Findings are deduplicated before matching,
so one artefact reported by two rules counts once.

* **Historical rules:** findings in unlabelled files are out of scope; purpose
  and assurance are correct if any finding at the key matches; ambiguous
  purposes are excluded.
* **Strict rules:** findings in unlabelled files are false positives; purpose
  and assurance must agree for every finding at the key; an ambiguous purpose
  must be left `unknown`; end-to-end accuracy requires detection, purpose and
  assurance together.

Both are reported. The historical numbers are kept so earlier results stay
comparable.
