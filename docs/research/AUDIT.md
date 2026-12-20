# CryptoDrishti engineering audit

| | |
|---|---|
| Audited snapshot | `09c7aa14787c3a16b68a9c5d2699972943e6755a` (`main`, clean tree) |
| Work branch | `research/hardening` |
| Interpreter | CPython 3.12.16 (x86_64 macOS); dependency set in `baseline/pip-freeze.txt` |
| Baseline tests | **664 passed**, 2 warnings, 0 failed — raw log `baseline/pytest.txt` |
| Baseline benchmark | 116 TP / 0 FP / 0 FN on manifest 1.2.0 — raw output `baseline/benchmark.txt`, `baseline/benchmark.json` |

The project's own `.venv` could not run: it points at a Python 3.14 framework
build that is no longer installed. The baseline was therefore run in a fresh
3.12 virtual environment built from `requirements-dev.txt`. The newest
`cryptography` (51.x) publishes no x86_64 macOS wheel, so 48.0.1 was taken from
binaries. Neither difference touches application code.

## How to read this document

Each finding has an ID, a location at the audited snapshot, what goes wrong,
how to reproduce it, a severity, its research impact, the correction, an
acceptance criterion and a final status. Line numbers refer to the audited
snapshot, not to later commits.

Severity:

* **Critical**: produces a misleading inventory or assessment that a reader
  would reasonably trust.
* **High**: wrong output under realistic conditions, or a correctness claim the
  code does not keep.
* **Medium**: wrong in an edge case, or an inaccurate explanation beside a
  correct number.
* **Low**: hygiene, stale metadata or documentation.

Status values: `fixed` (code changed and covered by a regression test),
`documented` (deliberately not changed; the limitation is recorded in
LIMITATIONS.md), `deferred` (not done in this release; listed in
FEATURE_STATUS.md).

The marker scan (`TODO`, `FIXME`, `NotImplementedError`, `XXX`, `HACK`) found
one hit in maintained code: `app/container.py:329`, an abstract `read()` on the
layer-reader base class. It is correct as written and is not a defect. The two
`TODO`s inside the vendored CycloneDX schemas belong upstream.

---

## 1. Execution paths

### A-01 — CLI bypasses the shared scan pipeline · High · fixed

`app/cli.py:17-83`. `cmd_scan` calls `source.scan` directly, then
`normalize`, then `risk.score_all` with no overrides. It never runs the
dependency, certificate, config or binary sensors, correlation, operator
overrides, recommendations, the filesystem policy, the scan deadline or
completeness reporting. A CBOM written from the CLI (CI's `smoke` job does
exactly this) therefore has every `recommendation` empty and every component
labelled complete, whatever happened.

*Reproduce:* `python -m app.cli scan app --cbom x.json`, then look for
`recommendation` on any component, or for a dependency-manifest finding.

*Research impact:* CLI results and console results for the same directory
differ, so any experiment driven from the CLI measures a different system from
the one described.

*Correction:* route `cmd_scan` through `orchestrator.scan_target` /
`scan_image`, the same functions the API's worker thread calls. Add
`--sensors`, `--endpoint`, `--profile`, `--image`, `--time-budget`. Print
completeness and exit non-zero on `FAILED`.

*Acceptance:* a parity test runs the same directory through the CLI and the
API and compares the inventory (asset identities, scores, recommendations,
completeness).

### A-02 — Unreachable endpoint reported as probed and complete · Critical · fixed

`app/scanners/network.py:475-485, 611-642`; `app/orchestrator.py:192-208`.
When no handshake completes, `scan_endpoint` returns a single
`net.unreachable` finding and `scan()` counts the endpoint in
`endpoints_probed`. The orchestrator never looks at `endpoint_errors`, nor
at unreachable endpoints. The scan comes out `complete: true`.

*Reproduce:* `CD_ALLOW_PRIVATE_TARGETS=1 CD_ALLOWED_PORTS=1` and scan any
directory with `endpoints=["127.0.0.1:1"]`. Result before the fix:
`complete True`, `endpoints_probed 1`.

*Research impact:* a TLS inventory over a set of hosts where half were down
reads as a complete inventory of all of them.

*Correction:* count unreachable endpoints and per-endpoint exceptions
separately (`endpoints_unreachable`, `endpoint_errors`) and treat each as
incomplete inspection of a requested target.

*Acceptance:* a loopback test with a closed port yields `PARTIAL` with the
endpoint named, never `COMPLETE`.

### A-03 — Invalid sensor names silently dropped · High · fixed

`app/orchestrator.py:110`. `chosen = [s for s in sensors if s in SENSORS]`
discards unknown names. `sensors=["sourse"]` runs nothing and reports a
complete, empty scan.

*Correction:* reject unknown sensor names before the scan starts (HTTP 400 at
the API, exit 2 at the CLI). If every name is invalid, nothing runs.

*Acceptance:* the API returns 400 naming the bad sensor; the CLI exits 2.

### A-04 — Silent truncation and skips inside sensors · High · fixed

| Path | Location | Behaviour before |
|---|---|---|
| Source file cap reached | `scanners/source.py:79-80` | walk stops, nothing recorded |
| Oversized source file | `scanners/source.py:72-76` | skipped, nothing recorded |
| Unreadable source file | `scanners/source.py:452-457` | `[]`, nothing recorded |
| Rule resolver exception | `scanners/source.py:382-385` | match dropped, nothing recorded |
| Binary file cap / oversize | `scanners/binary.py:89-101` | skipped, nothing recorded |
| Cert / config / manifest caps | `certs.py:99`, `configs.py:121`, `deps.py:101` | walk stops, nothing recorded |
| Unparseable certificate | `scanners/certs.py:243-250` | `[]`, nothing recorded |
| `cryptography` missing | `scanners/certs.py:437-440` | a `note` in stats, scan still complete |

Each is a requested, supported artefact that was not fully inspected.

*Correction:* every sensor reports a `coverage` block (`skipped` counts by
reason, `truncated` flag), and the orchestrator folds those into
`incomplete_reasons`. Out-of-scope exclusions (files with no supported
extension, `SKIP_DIRS`, credential stores the policy never reads) are counted
as *exclusions*, which do not make a scan partial.

*Acceptance:* tests for each row produce `PARTIAL` with a reason naming it.

### A-05 — No single definition of COMPLETE / PARTIAL / FAILED · High · fixed

`complete` is a boolean in `stats`. There is no `FAILED` state: a scan in which
every requested sensor raised still reports a (partial) result. The CLI never
printed completeness at all.

*Correction:* `app/completeness.py` defines the three states once.
`COMPLETE` means the declared scope (target, sensors, endpoints) was fully
inspected within the configured limits; it is not a claim that every piece of
cryptography in an organisation was found. `PARTIAL` means at least one
requested, supported artefact was skipped, truncated, refused or failed.
`FAILED` means no requested sensor produced a usable result. The state, the
reasons and the exclusions travel in `stats["completeness"]`; the old
`complete` boolean is kept for compatibility and is `true` only for
`COMPLETE`. API, dashboard, HTML report and CBOM all read the same field.

### A-06 — Interactive and export reads truncated at 5,000 findings · Critical · fixed

`app/store.py:157-163, 166-179`. `get_findings(scan_id, limit=5000)` is the
only read path, and `load_result` uses it. A persisted Q-Day rescore
(`api.py:426-427`) loads at most 5,000 findings and then calls `save_scan`,
which **deletes every finding of the scan** (`store.py:111`) and reinserts only
the 5,000 it has. Findings 5,001 onwards are destroyed. The CBOM, report and
`/api/qday` silently cover the first 5,000 by risk score.

*Reproduce:* save a scan with 5,001 findings, `POST /api/qday` with
`persist: true`, count rows.

*Correction:* `get_findings` returns everything by default; pagination is a
separate `get_findings_page(scan_id, offset, limit)` with a total count, and
`/api/scan/{id}` accepts `offset`/`limit` while reporting `total`. Exports,
assessments and persistence use the untruncated path.

*Acceptance:* a regression test with 5,050 findings checks SQLite rows, the
API total, the summary, the CBOM component count and the report after a
persisted rescore.

### A-07 — Scan deadline cannot stop queued work · High · fixed

`app/scanners/source.py:494-510`. `pool.map` submits every file at once. On
deadline the loop `break`s, but leaving the `with ThreadPoolExecutor` block
calls `shutdown(wait=True)`, which runs **every remaining queued file** before
returning. With 25,000 files the deadline is effectively ignored.

`scanners/binary.py` is sequential (no pool); its deadline is checked between
binaries, so one large binary can overrun by the time it takes to read it.

*Correction:* bounded submission (at most `2 × workers` futures in flight),
deadline checked before each submission and each collection, and
`shutdown(cancel_futures=True)` on exit. Python threads are not killed; a file
already being read finishes. That bound is documented in LIMITATIONS.md.

Bounded submission alone was not enough: the first version's test failed
intermittently, because futures already queued when the deadline passed still
started. Each task now checks the deadline when it starts and declines if it
has passed (cooperative cancellation, commit 94918e1).

*Acceptance:* a deterministic test with a stub `scan_file` that sleeps shows
that no file starts more than 5 ms after the deadline and that every started
file is counted (`tests/test_completeness.py`). The overrun is bounded by the
files already being read when the deadline passes.

## 2. Assessment and overrides

### A-08 — Console preload discards operator overrides · Critical · fixed

`app/api.py:322-332`. `scan_payload(rescore_default=True)` is used for the
inlined first paint. It resets every finding's sensitivity and calls
`risk.score_all(findings, QDayModel())` **without overrides**, so on every page
load each reviewed asset shows default-derived scores. The reviewed values come
back only after the operator touches the Q-Day control.

*Correction:* the preload rescore passes the stored overrides, and the same
code path is used by `/api/qday`, so both describe one scenario. An
override's sensitivity is honoured.

*Acceptance:* save an override, reload `/`, and the inlined finding shows
operator provenance and the overridden score.

### A-09 — Recommendations go stale after a Q-Day rescore · High · fixed

`app/api.py:380-456`; `app/engine/recommend.py:489-519`.
`recommendation.exposure_explanation` and `recommendation.unknowns` quote X,
Y, Z and which inputs are still defaults. `/api/qday`, the preload rescore and
`/api/assessment/preview` rescore without recomputing the recommendation, so
the drawer shows a risk score under one scenario and an exposure explanation
under another. A persisted rescore writes that contradiction to disk and into
the CBOM.

*Correction:* one function, `assessment.rescore()`, applies overrides, scores
and recommends. Every rescoring path calls it. The `/api/qday` delta carries
the recomputed recommendation, and the console applies it.

*Acceptance:* after changing Q-Day the explanation quotes the new Z, and the
CBOM agrees with the stored findings.

### A-10 — Mosca verdict claims exposure for quantum-safe algorithms · High · fixed

`app/engine/risk.py:306-372, 599-607`. The exposure model is chosen from
purpose alone. AES-256 used for encryption gets the harvest-now-decrypt-later
model, and SHA-256 the Grover model with years arithmetic. Under the default
scenario both get the verdict "Substantially exposed under this scenario", and
`exposure_years > 0` feeds the score. Hybrid groups are treated the same way.

*Reproduce:* scan a config with `ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384`; the
AES-256 and SHA-384 assets read "Substantially exposed".

*Correction:* for `quantum-safe` and `hybrid` algorithms the inequality is
still computed for transparency, but `exposure_years` is 0, the verdict says
no quantum exposure is attributed at the detected parameters, and the model is
labelled `not-applicable`. Unknown algorithms keep the most urgent model.

### A-11 — Monte Carlo where an exact answer exists · Medium · fixed

`app/engine/risk.py:325-331`. P(X + Y > Z) under a triangular Z is
`F(now + X + Y)`, the triangular CDF, which has a closed form. The code used
400 seeded samples (`score_finding`) or 2,000 (`mosca` default), so the
reported probability carries sampling error of up to ±0.05 and depends on the
trial count. The comparison `X + Y > sampled` also treats the open/closed
boundary inconsistently with the point estimate.

*Correction:* `triangular_cdf()` in closed form, with degenerate cases
(`a == b`, `a == c`, `c == b`). `mosca()` returns the exact probability. The
sampler is kept as `mosca_sampled()` for comparison, and a test checks
agreement within sampling error.

### A-12 — Preview and saved state · Low · documented

The preview endpoint scores a copy and writes nothing; `/api/qday` without
`persist` writes nothing. Both were correct. The preview now also recomputes
the recommendation (A-09) so its `after` block is internally consistent.

## 3. Identity and normalisation

### A-13 — Container effective and historical evidence merged · High · fixed

`app/engine/normalize.py:84-85`. `group_key` omits container provenance. An
RSA key present in the final filesystem and an RSA key deleted by a later layer
merge into one asset, which keeps the first one's `extra["container"]`.
Depending on order, a live key is damped as "historical" (×0.55) or a deleted
one is counted as effective.

*Correction:* the effective state (`True` / `False` / unknown) joins the group
key for container findings.

### A-14 — Endpoint-specific conclusions merged across endpoints · Medium · fixed

`net.pqgroup` findings from two endpoints share a group key whenever both
resolve to `unknown`. One endpoint "declined every hybrid group" and another
where support "could not be determined" become one asset with the first one's
title, detail and `pq_supported`. The same holds for `net.unreachable`.

*Correction:* for network findings whose conclusion is endpoint-specific
(`net.pqgroup`, `net.unreachable`, `net.ciphersuite`), the endpoint is part of
the group key, along with the rule id, so differing conclusions never share a
row.

### A-15 — `asset_key` collides across distinct parameters · Medium · fixed (with migration)

`app/assessment.py:143-168`. `asset_key` excludes key size, mode and padding.
Two inventory rows such as AES-128-CBC and AES-256-GCM at the same primary
location share one override, and `/api/assessment/preview` picks whichever
comes first.

*Correction:* `asset_key` v2 adds `key_size`, `mode`, `padding` and container
effective state. Existing overrides keep working: when a finding's v2 key has
no override, the legacy v1 key is tried, and it is used only if exactly one
asset in the scan maps to that v1 key, so an override never fans out across
assets it was not set for. Saving an override always writes the v2 key. A
schema migration records the key version (A-24).

### A-16 — `asset_key` changes when a new call site sorts earlier · Medium · documented

The docstring claimed that added call sites survive a rescan. They do not
always: `primary_location` is the first evidence item after sorting by path
class and then path, so a new production call site in an alphabetically
earlier file changes the primary location and orphans the override. A
location-independent key would merge unrelated assets, which is worse. The
docstring has been corrected, a test pins the behaviour, and LIMITATIONS.md
explains it.

### A-17 — `Finding.id` collision on persistence · Low · fixed

`app/models.py:197-205`. The fingerprint omits key size, mode, padding,
assurance and container state. Two group keys that differ only in those and
share algorithm, rule, purpose and first evidence location produce the same
`id`, and `findings` has `PRIMARY KEY (scan_id, id)`, so `save_scan` raises
`IntegrityError` and the scan fails. This was not reproduced with the shipped
detectors. It is reachable in principle and cheap to prevent.

*Correction:* after normalisation, duplicate ids are disambiguated
deterministically from the group key.

## 4. Cryptographic registry

Full source list and per-entry table: ALGORITHM_REGISTRY_SOURCES.md.

### A-18 — Registry corrections · High · fixed

| Entry | Before | After | Source |
|---|---|---|---|
| `ecdsa-p-521` classical bits | 260 | 256 | SP 800-57 Pt 1 Rev 5, Table 2 (cited from the standard's well-known strength table; not re-fetched during this audit) |
| RSA, ECDSA, EdDSA, (EC)DH at every size | deprecated 2030 / disallowed 2035 | **unchanged**: confirmed by the *final* IR 8547 (Oct 2026), Tables 2 and 4, which deprecates all sizes after 2030 (the 2024 draft only deprecated 112-bit) | NIST IR 8547 final |
| `rsa-1024` disallowed | 2030 | 2014 (already disallowed) | SP 800-131A Rev 2, Table 2 (signature generation, len(n) < 2048 disallowed) and Table 5 (RSA key transport, len(n) < 2048 disallowed). Rev 2 states the status, not a year; 2014 is the first year of disallowance under Rev 1, which was not re-fetched |
| `dsa` disallowed | 2030 | 2023 (signature generation removed) | FIPS 186-5 §4 |
| ECDSA curve OIDs | `1.2.840.10045.4.3.2` (ecdsa-with-SHA256) for every curve | the named-curve OID for each curve | RFC 5480 §2.1.1.1; SEC 2 |
| Hash `classical_bits` | output length (SHA-256 = 256) | collision strength (SHA-256 = 128), with preimage strength recorded separately | NIST IR 8547 final, Table 8 (collision and preimage strengths and categories; verified) |
| `ssh` | Shor-broken, "classical unless configured" | `unknown`: depends on the negotiated KEX; OpenSSH defaults noted | OpenSSH 9.0 / 10.0 release notes |
| `tls1.3` | Shor-broken | `unknown`: the version does not determine the key-exchange group | RFC 8446 §4.2.7; RFC 10024 |
| `x25519-ml-kem-768` standard | "IETF TLS hybrid design" | RFC 10024 (Standards Track, Aug 2026), group 4588 (0x11EC); client share 1216 bytes, server share 1120 bytes | RFC 10024 |
| `lms` NIST level | 5 | kept at 5 for n = 32; note added that /192 variants are category 3 | NIST IR 8547 final, Table 3 |
| `hqc-128` sizes | stated as fact | flagged as submission-version dependent | NIST IR 8545 |

Also corrected: 112-bit hashes (SHA-224, SHA-512/224, SHA3-224) disallowed
after 2030 (IR 8547 §4.1.3); hash NIST categories from IR 8547 Table 8;
SHAKE128 category 2; ML-DSA-44 noted as category 2 (IR 8547 Table 3); FN-DSA
marked "FIPS 206 (pending; not yet published)" -- the CSRC FIPS listing had no
FIPS 206 when checked; HQC marked selected but not standardised (IR 8545);
the IKEv2 entry notes RFC 9370.

Two corrections planned from the 2024 *draft* of IR 8547 were **not** made,
because the final text contradicts them: RSA/ECDSA/EdDSA at 128-bit strength
are deprecated after 2030 in the final (Tables 2 and 4), and LMS keeps
category 5 for n = 32 (Table 3).

### A-19 — Hybrid TLS observation over-claimed · High · fixed

`app/scanners/network.py:550-555`. "Traffic to this endpoint is already
protected against harvest-now-decrypt-later capture." One handshake in which
the server accepted a hybrid group when offered shows that the endpoint
supports it. It does not show that clients that do not offer it are protected,
that the certificate chain is post-quantum, or that anything behind the
endpoint is. Reworded to say exactly that.

### A-20 — HMAC and KDF uses of SHA-1 / MD5 described as collision failures · Medium · fixed

`app/engine/recommend.py:396-408`. Every hash recommendation says
"collision-broken; unacceptable for signatures or integrity". HMAC-SHA-1
remains acceptable under SP 800-131A Rev 2 because HMAC's security does not
rest on collision resistance. The recommendation now distinguishes hashing
used for signatures and digests from MAC and KDF use.

## 5. Recommendation engine

### A-21 — Size deltas computed against the wrong target · Medium · fixed

`app/engine/recommend.py:317`. `_sig_delta(alg.key, "ml-kem-768")` is used
whatever target was chosen (ML-KEM-512, ML-KEM-1024 or the hybrid), and it
compares public keys only, ignoring ciphertext. It now uses the chosen target,
and for KEMs reports public key plus ciphertext against the classical
counterpart's public key, with the basis stated.

### A-22 — Application-level key transport told to change TLS configuration · High · fixed

`app/engine/recommend.py:318-324`. For RSA-OAEP in application code, the
general profile recommends the hybrid TLS group with the action "Enable the
hybrid group in the TLS configuration … no application code change is
required". That is unimplementable for a call site that wraps a key to a
recipient. ML-KEM is not a drop-in public-key *encryption* scheme either; it
needs a KEM-DEM construction. The TLS action is now used only for
TLS-configuration and network findings. Application key transport gets a KEM
plus KDF plus AEAD action, with HPKE named and the post-quantum HPKE
ciphersuites marked as drafts.

## 6. Security

### A-23 — Check-then-read race on file reads · Medium · fixed (partially; tests in `tests/test_fs_race.py`)

`fspolicy.readable()` resolves and checks a path, and the sensor opens it
later. A file swapped for a symlink in between is read. `fspolicy.open_checked()`
now opens with `O_NOFOLLOW`, then compares `fstat` against the checked `lstat`
(device and inode) and re-checks the resolved path. A swap of a *parent
directory* between the check and the open is still possible on a hostile local
filesystem. That is recorded in LIMITATIONS.md; the threat model is a single
local operator.

### A-24 — No schema versioning · Medium · fixed

`app/store.py:19-75`. `CREATE TABLE IF NOT EXISTS` with no version, so any
schema change either silently does nothing on an existing database or needs
manual intervention. Added `PRAGMA user_version` with ordered, additive
migrations (v1 is the audited schema, v2 adds `asset_overrides.key_version`).
A test builds a v1 database from the audited DDL and migrates it without loss.

### A-25 — Deprecated `on_event("startup")` · Low · fixed

`app/api.py:891-894`. Replaced with a lifespan handler.

### A-26 — SQLite connections never closed · Low · fixed

`with sqlite3.connect() as conn` commits but does not close. Each request
leaked a connection until garbage collection. `store.connect()` is now a
context manager that commits and closes.

### A-27 — Token accepted in the query string on every API route · Low · documented

`auth.token_from_request` accepts `?token=` on all `/api` routes, so it can
end up in access logs and in browser history. It stays, because removing it
breaks existing links. It is documented, and the console only uses it once
on `/`, which exchanges it for an `HttpOnly`, `SameSite=Strict` cookie.

### A-28 — Shared entry budget across sensors · Low · documented

Each of the five filesystem sensors walks the tree under the same `FsPolicy`,
so the 400,000-entry budget and the skip counts are cumulative across walks: a
symlink refused once is counted once per sensor. Totals are therefore
"refusals across sensor walks". Merging the walks is a larger refactor and is
deferred.

## 7. Stale metadata and claims

### A-29 — CLI CI smoke test validated an incomplete pipeline · Low · fixed

Follows from A-01. The CI step now exercises the real pipeline.

### A-30 — Mach-O and PE detected only by magic number · Low · fixed (C2)

`scanners/binary.py:60-69`. PE and Mach-O were recognised, but only raw string
matching ran on them. The LC_SYMTAB string table (thin and universal Mach-O)
and the PE import and export name tables are now parsed, with bounded counts
and offsets; hits from a parsed table are symbol evidence. Delay-load imports
and Mach-O chained fixups are not read. Tests: `tests/test_binary_formats.py`,
including truncation and seeded mutation fuzzing.

## 8. Found during the evaluation work

### A-31 — ECB "defect" invented for RSA transforms · Medium · fixed

`rules_source.resolve_ecb`. `Cipher.getInstance("RSA/ECB/OAEPPadding")`
produced, beside the correct key-transport finding, an "ECB mode of
operation" finding with purpose `encryption`. In JCE, `ECB` in an RSA
transform is the placeholder for "no mode"; RSA has no ECB weakness. Found by
the strict benchmark metric (purpose must agree for every finding at a key).
The ECB rule now skips asymmetric transforms and the RSA finding records no
mode. The regression test that required the ECB finding was updated, with the
reason in a comment (`tests/test_benchmark_regressions.py`).

### A-32 — Bare EC curve objects given a signature purpose · Medium · fixed (identity caveat)

`ec.SECP256R1()` serves ECDSA or ECDH. The finding took `signature` from the
registry default, and its recommendation named ML-DSA. Found by the strict
metric (the corpus labels this purpose ambiguous). The purpose is now
explicitly unresolved and the recommendation says how to resolve it. This
exposed a detection gap: pyca's `ec.ECDSA(...)` and `ec.ECDH()` objects, which
do settle purpose, were not detected; both now are. The finding is still
recorded under the ECDSA registry entry for its curve, to keep benchmark
labels comparable; LIMITATIONS.md records that this names more than the
evidence shows.

### A-33 — Demo self-test contacted a third-party host · Low · fixed

`app/preflight.py`. `run.py --preflight` opened a TCP connection to
`www.google.com:443` to decide whether the machine was online. It now makes no
outbound connection and reports local probing capability only.

### A-34 — Saved override not reflected in exports until the next rescore · Medium · fixed

`PUT /api/assessment/override/{key}`. A save changed no stored scan, so a
CBOM or report exported straight after disagreed with the inputs just saved,
while a page reload already showed them. The console now passes the scan on
screen, which is re-scored under its own persisted scenario and saved.
Found by the Phase E verification script, whose first version expected this
behaviour and failed; the documented console text ("Re-run the Q-Day control
or rescan to see it applied") confirmed the old behaviour was intended, and
the gap it left is what was fixed. Tests in
`tests/test_assessment_consistency.py`.

### A-35 — TLS advice implied hybrid groups protect TLS 1.2 · Low · fixed

`recommend._recommend_protocol`. The action for any TLS version said "enable
hybrid PQC groups … disable TLS versions below 1.2". RFC 10024 defines the
hybrid groups for TLS 1.3, so connections still negotiated over 1.2 keep a
classical key exchange. The advice now says so.

---

## Verification status (final for this branch)

Every finding above marked `fixed` has a regression test. Test files:
`test_cli_parity.py` (A-01), `test_completeness.py` (A-02 to A-05, A-07),
`test_assessment_consistency.py` (A-06, A-08 to A-11, A-13 to A-15, A-17,
A-24 to A-26, A-34), `test_registry_recommend_corrections.py` (A-18 to A-22,
A-35), `test_fs_race.py` (A-23), `test_binary_formats.py` (A-30),
`test_benchmark_regressions.py` (A-31, A-32), `test_packaging.py` (A-33).

Reproduced against the audited commit 09c7aa1 in a throwaway worktree before
fixing: a persisted rescore of 5,050 findings left 5,000 rows (A-06); the
preload showed an overridden asset as `default` (A-08); `127.0.0.1:1` gave
`complete: true` with one endpoint "probed" (A-02); a misspelt sensor was
dropped and the scan reported complete (A-03); AES-256 and SHA-256 were
"Substantially exposed" (A-10).

| | Baseline (09c7aa1) | This branch |
|---|---|---|
| Test suite | 664 passed | 865 passed |
| Benchmark, historical | 116 TP / 0 FP / 0 FN | 116 TP / 0 FP / 0 FN |
| Benchmark, strict end-to-end | not defined | 116 / 116 (after A-31, A-32) |
| Phase E verification | not defined | 21 / 21 checks |

The strict benchmark result is not independent evidence: A-31 and A-32 were
found by it and fixed against the same corpus (RESULTS.md).

`documented` items (A-12, A-16, A-27, A-28) are unchanged by design and listed
in LIMITATIONS.md.
