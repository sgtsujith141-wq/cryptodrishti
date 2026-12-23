# Changelog — `research/hardening`

Branched from `main` at `09c7aa14787c3a16b68a9c5d2699972943e6755a`. Version
0.9.0 → 0.9.1. Not pushed; awaiting the repository owner's review. Audit
references (A-nn) are to AUDIT.md, where each has its reproduction and its
regression test.

## Correctness

| Commit | Change | Audit |
|---|---|---|
| ccb3e18 | One definition of COMPLETE / PARTIAL / FAILED. Sensors count what they could not inspect. Unknown sensors refused. Unreachable endpoints are not "probed". Also, despite its title: untruncated reads and pagination; one rescoring path with overrides (`assessment.rescore`); asset identity v2 and override matching; schema versioning; lifespan handler; connections closed; checked file reads. Baseline logs recorded before any change. This commit was larger than its message says. | A-02 – A-06, A-08, A-09, A-12, A-15, A-23 – A-26 |
| 94918e1 | Queued source files decline to start after the deadline. | A-07 |
| 61086a7 | Exact Mosca probability. No exposure claimed for quantum-safe algorithms. Container state and endpoint in the grouping key. Colliding finding ids disambiguated. Report and CBOM show the completeness state. Regression tests for A-06 and A-08 to A-17. | A-10, A-11, A-13, A-14, A-17 |
| 9fe4417 | Registry corrected against NIST IR 8547 (final), FIPS 186-5, SP 800-131A Rev 2 and RFC 10024. Recommendations made purpose- and context-correct. | A-18 – A-22 |
| dabba04 | CLI runs the shared orchestrator. CLI/API parity tests. | A-01, A-29 |
| d2ad5c2 | No invented ECB defect for RSA transforms. Bare curve objects keep an unresolved purpose. pyca `ec.ECDSA` / `ec.ECDH` detected. | A-31, A-32 |
| 12d9485 | TLS advice says hybrid groups protect TLS 1.3 connections only. | A-35 |
| 43897b7, 65c64ad | Demo self-test no longer contacts a third-party host. | A-33 |
| 35940ea | Saving an override applies it to the scan on screen at once. | A-34 |

## Security

| Commit | Change | Audit |
|---|---|---|
| ccb3e18, b045825 | File reads re-check the resolved path and file identity at open (`O_NOFOLLOW`, `fstat`) (ccb3e18); race tests (b045825). | A-23 |
| 9c71ca8 | zstd layers decoded with a bounded window and a decompressed-size cap. | C3 |
| e169a18 | Mach-O and PE parsers bound every count and offset; fuzzed. | A-30 |
| 59153c8 | Repository acquisition: github.com only, revision pinned to a commit SHA, allowlisted hosts over pinned and vetted HTTPS (private relaxation not honoured), redirects re-vetted, allowlist extraction (no links, no traversal, `O_EXCL`/`O_NOFOLLOW`, no exec bits), size, count, time and concurrency limits, temporary tree always deleted, no credentials. | — |
| 59153c8 | An empty local path is refused rather than resolving to the server's working directory (found by a new test after `path` became optional). | — |
| cce5d5c | An archive naming one path as both a file and a directory is skipped and counted instead of failing the scan; temporary paths scrubbed from finding text as well as stats. | — |

## Features

| Commit | Change | Brief item |
|---|---|---|
| b045825 | `pyproject.toml`; `cryptodrishti` command (`scan`, `scans`, `diff`, `serve`, `version`); package data; per-user data directory when installed; CI asserts completeness. | C5 |
| c2acb92 | Differential scans: `/api/diff`, `cryptodrishti diff`. Estate and assumption changes kept apart. Absences in partial scans are not "removed". | C4 |
| 9bb56ad | Rust and Swift source rules. | C1 |
| e169a18 | Mach-O (thin and universal) and PE symbol-table parsing. | C2 |
| 9c71ca8 | zstd container layers (optional `zstandard`). | C3 |
| 36f73ee | Network findings labelled `observed` / `inferred` / `undetermined`; per-endpoint summaries; certificate public-key fingerprints, and correlation on an identical key. | — |
| 59153c8, ac36f40 | GitHub repository and standalone live-endpoint target kinds through the unchanged pipeline; provenance (URL, commit, archive SHA-256) into history, report and CBOM; evidence domain on every finding; operator-asserted endpoint association. | — |
| 7d4eb00 | Console: four target kinds, per-kind fields, provenance in the verdict, evidence source in the asset drawer, kind and commit in history. | — |

## Research tooling and records

| Commit | Change |
|---|---|
| c54d23e | Strict benchmark metrics, beside the historical ones. |
| e91df9f | Experiments 1–4: reproduction driver, held-out freeze/evaluate, ablation, sensitivity. |
| 4d5cfd3 | Experiment results for e91df9f, with provenance and checksums. |
| af782f6 | Phase E release verification script. |
| 5cd4f64 | Phase E and fresh-install records. |
| (this commit) | docs/research: audit finalised; architecture, code walkthrough, cryptography foundations, registry sources, methodology, experiments, results, limitations, reproducibility, feature status, changelog. Generators in `tools/`. |

## Tests changed rather than added

Four existing assertions encoded behaviour that this work corrected. Each was
changed with the reason in a comment, and none was loosened:

- `test_standards_and_reporting.py`: the report's COMPLETE wording is now
  scoped ("Complete within the declared scope …").
- `test_detection_correctness.py`: SHA-3 `classical_bits` is collision
  strength; preimage strength is asserted separately.
- `test_recommend.py`: the FN-DSA rationale states FIPS 206 is unpublished.
- `test_benchmark_regressions.py`: an `RSA/ECB/...` transform no longer
  yields an ECB finding; the test now also checks the single RSA finding's
  purpose, mode and padding.

## Compatibility

- Database: migrated in place from schema 1 to 2. Nothing is dropped.
- Overrides saved before this branch still apply where their version-1 key is
  unambiguous.
- `run.py` is unchanged as an entry point.
- Console: no visual change. Two status messages after saving or resetting an
  override were reworded.
- API: new optional query parameters (`offset`, `limit`, `scan_id`); new route
  `/api/diff`; scan responses gain `completeness`, `total_findings` and `page`.
