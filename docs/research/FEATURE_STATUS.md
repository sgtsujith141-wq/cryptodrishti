# Feature status

**Implemented and tested:** built, with automated tests that exercise it.
**Partial:** works within stated limits; the limits are listed.
**Not implemented:** absent; do not rely on it.
**Pending:** tooling exists; the work that needs people has not been done.

## Scanning

| Capability | Status | Notes / tests |
|---|---|---|
| Source: Java/JVM, Python (AST + patterns), C/C++/Obj-C, Go, JS/TS, C#, Ruby, PHP | implemented and tested | benchmark corpus; `test_detection_correctness.py` and others |
| Source: Rust, Swift | implemented and tested (unit tests only) | `test_rust_swift.py`; no benchmark cases |
| Dependency manifests and lock files | implemented and tested | benchmark |
| Configuration (TLS, SSH, servers) | implemented and tested | benchmark |
| Certificates (X.509) | implemented and tested | benchmark; needs `cryptography` (scan is PARTIAL without it) |
| Binaries: ELF symbol tables | implemented and tested | benchmark |
| Binaries: Mach-O and PE symbol tables | implemented and tested (synthetic binaries) | `test_binary_formats.py`; delay-load imports and chained fixups not read |
| Container images: OCI layout, OCI archive, docker save | implemented and tested | `test_container_*.py` |
| Container layers: gzip, uncompressed | implemented and tested | |
| Container layers: zstd | implemented and tested; optional dependency | `test_container_zstd.py`; needs `zstandard` or Python 3.14 |
| Live TLS endpoints | implemented and tested on loopback | `test_completeness.py`, benchmark `--tls`; PQ-group detection needs OpenSSL 3.5+ |
| Live endpoints as a standalone target (HTTPS URL or host:port, several per scan) | implemented and tested with mocked probes; checked live against a local lab server | `test_endpoint_target.py`, `test_api_targets.py`; no third-party endpoint probed |
| Observed / inferred / undetermined label on every network fact | implemented and tested | `test_endpoint_target.py` |
| Public GitHub repository at a branch, tag or commit, resolved to a commit SHA | implemented and tested with a mocked transport; checked live once | `test_remote.py`, `test_api_targets.py`; REMOTE_AND_ENDPOINT_TARGETS.md §6 |
| Safe repository acquisition (allowlisted hosts, pinned HTTPS, redirect vetting, allowlist extraction, size/count/time/concurrency limits, cleanup) | implemented and tested | `test_remote.py` |
| Private repositories, other Git hosts, credentials, proxies | not implemented | by design; REMOTE_AND_ENDPOINT_TARGETS.md §7 |
| Repository and endpoint in one scan (operator-asserted association) | implemented and tested | linked only on an identical public key; `test_endpoint_target.py` |
| Evidence domain (repository / runtime / image) on every finding | implemented and tested | console, report, CBOM `evidence:domain` |
| Data flow / type resolution | not implemented | LIMITATIONS.md |

## Assessment

| Capability | Status | Notes / tests |
|---|---|---|
| COMPLETE / PARTIAL / FAILED with reasons | implemented and tested | `test_completeness.py` |
| Purpose resolution with explicit `unknown` | implemented and tested | `test_recommend.py`, `test_benchmark_regressions.py` |
| Assurance model | implemented and tested | `test_container_scan.py`; Experiment 3 |
| Exact Mosca probability (triangular) | implemented and tested | `test_assessment_consistency.py` |
| Operator overrides, persisted across rescans | implemented and tested | `test_assessment_consistency.py` |
| Override applied to the viewed scan on save | implemented and tested | A-34 |
| Asset identity v2 with v1 fallback | implemented and tested | |
| Recommendations by purpose and profile | implemented and tested | `test_recommend.py`, `test_registry_recommend_corrections.py` |
| Hybrid-TLS advice scoped to TLS 1.3 | implemented and tested | A-35 |

## Outputs and interfaces

| Capability | Status | Notes / tests |
|---|---|---|
| CycloneDX CBOM 1.6 and 1.7, schema-validated offline | implemented and tested | `test_standards_and_reporting.py`; Phase E |
| HTML report | implemented and tested | Phase E |
| Web console | implemented; tested through the API and by serving its assets | no automated browser-driven UI tests; the four target kinds were checked once by hand in a headless browser (REMOTE_AND_ENDPOINT_TARGETS.md §6) |
| CLI access to GitHub and endpoint targets | not implemented | console and API only |
| CLI through the shared pipeline | implemented and tested | `test_cli_parity.py` |
| Differential scans (API, CLI) | implemented and tested | `test_diff.py` |
| Pagination, no truncation | implemented and tested | 5,050-finding test |
| Installable package, `cryptodrishti` command | implemented and tested | `test_packaging.py`; fresh-install record |
| Schema versioning and migration | implemented and tested | v1 → v2 test |

## Research evaluation

| Capability | Status |
|---|---|
| Reproduction driver with provenance and checksums (Exp. 1) | implemented and run |
| Held-out evaluation with frozen, checksummed labels (Exp. 2) | tooling implemented and tested; **pending**: no independent corpus or labels |
| Purpose and assurance ablation (Exp. 3) | implemented and run |
| Risk-input sensitivity (Exp. 4) | implemented and run; weights not varied |
| Comparison with another tool (Exp. 5) | **pending**: not started |
| Strict benchmark metrics (Exp. 6) | implemented and run |

## Out of scope for this release

KMS and HSM inventory, Kubernetes, enterprise identity, runtime
instrumentation, a parser rewrite, AI or LLM features, and a dashboard redesign.
