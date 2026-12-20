# Results

Every number here comes from a recorded run. The source is named beside it.
Nothing here measures real-world accuracy: the benchmark corpus is synthetic,
and its labels were written by the project's authors.

Experiment runs: `experiments/results/e91df9f44e13/`, commit
`e91df9f44e13ecbd886f91581e27c1768446860d`, clean tree, assessment date
2026-12-20, Python 3.12.16, cryptography 48.0.1. Corpus SHA-256
`6d60fdd3…20f3`, manifest 1.2.0 SHA-256 `bc3bf93c…8ed0`.

## 1. Tests

| | Baseline 09c7aa1 | This branch |
|---|---|---|
| Test suite | 664 passed (`docs/research/baseline/pytest-summary.txt`) | 865 passed, 0 failed |

The baseline was run before any change, in a fresh Python 3.12 environment,
because the repository's own `.venv` pointed at a missing interpreter.

## 2. Benchmark (Experiment 1 and Experiment 6)

Historical rules, by scanner (`benchmark.json`):

| Scanner | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| binary | 5 | 0 | 0 | 1.000 | 1.000 |
| certificate | 10 | 0 | 0 | 1.000 | 1.000 |
| config | 14 | 0 | 0 | 1.000 | 1.000 |
| container | 14 | 0 | 0 | 1.000 | 1.000 |
| dependency | 15 | 0 | 0 | 1.000 | 1.000 |
| source | 58 | 0 | 0 | 1.000 | 1.000 |
| **overall** | **116** | **0** | **0** | **1.000** | **1.000** |

Purpose 114/114 (2 ambiguous excluded); assurance 116/116. Identical to the
baseline run at 09c7aa1 (`docs/research/baseline/benchmark.txt`).

Strict rules at the first run of strict mode (working tree at 9c71ca8 with the strict scorer added, before it was committed):
- purpose 113/116;
- ambiguous left unknown 0/2;
- end-to-end 113/116.

The three discrepancies were two detector defects: an invented ECB defect on
an RSA transform (A-31), and two bare curve objects given a signature purpose
(A-32). After fixing them:

| Strict metric | Result |
|---|---|
| precision / recall | 1.000 / 1.000 (116 / 0 / 0) |
| purpose, every finding agrees | 116/116 |
| ambiguous purpose left unknown | 2/2 |
| assurance, every finding agrees | 116/116 |
| end-to-end | 116/116 |

**These perfect scores are not evidence of accuracy.** The corpus was written
by the detector authors. A-31 and A-32 were found by strict mode and fixed
against this same corpus. The benchmark has no Rust or Swift cases, so the new
rules for those languages are tested only by unit tests written with them.
Independent evidence needs Experiment 2.

**Loopback TLS** (excluded from the metrics because negotiated parameters
depend on the local OpenSSL build): all four structural checks passed. The
local server negotiated TLS 1.3 and 1.2, the post-quantum group was reported
as not determined, and the certificate was rsa-2048.

## 3. Ablation (Experiment 3)

82 findings, all matched to labels; 80 with a non-ambiguous purpose label
(`ablation.json`).

| | consistent | correctly unresolved | no change | action only | unresolved | wrong type | tau-b vs A | top-10 vs A | severity changes |
|---|---|---|---|---|---|---|---|---|---|
| A full | 46 | 13 | 20 | 1 | 0 | 0 | 1.000 | 1.0 | 0 |
| B no call-site purpose | 39 | 13 | 20 | 1 | 7 | 0 | 0.936 | 0.6 | 5 |
| C assurance flattened | 46 | 13 | 20 | 1 | 0 | 0 | 0.866 | 0.8 | 16 |

Mean score by original assurance:

| | capability | declared | used | observed |
|---|---|---|---|---|
| A | 16.1 | 37.5 | 44.1 | 49.3 |
| C | 35.8 | 46.8 | 44.1 | 47.0 |

What this shows, on this corpus:

- **Purpose resolution.** Without call-site purpose, 7 of 80 labelled findings
  lose a correct, implementable target and fall back to "resolve the purpose
  first". None receive wrong-type advice. That is because the engine refuses
  to guess. It is a property of the design, not evidence that guessing would
  have been harmless.
- **The assurance model** changes ranking, not advice. Flattening it more than
  doubles the mean score of capability-only findings (16.1 → 35.8), moves 16
  of 82 findings across a severity band, and is the larger perturbation of the
  two by tau-b.
- **Condition A has no wrong-type recommendation.** The first run reported 6.
  Reading the advice showed they were a flaw in the measure (transport
  protocols compared against key-establishment targets). The measure was
  corrected and the correction disclosed. Reading the same advice also found a
  real precision problem (A-35), which was fixed.

## 4. Sensitivity (Experiment 4)

82 findings (`sensitivity.json`). Against the default scenario
(2030/2034/2044, confidential, migration × 1):

| Variant | tau-b | top-10 | severity changes | mean P(exposed) |
|---|---|---|---|---|
| Q-Day early 2028/2031/2038 | 0.997 | 1.0 | 5 | 0.999 |
| Q-Day late 2033/2040/2055 | 0.986 | 1.0 | 23 | 0.214 |
| mode 2031 | 0.997 | 1.0 | 5 | 0.841 |
| mode 2037 | 0.982 | 0.9 | 16 | 0.705 |
| mode 2040 | 0.986 | 1.0 | 23 | 0.542 |
| tier public | 0.987 | 1.0 | 24 | 0.005 |
| tier internal | 0.977 | 0.9 | 23 | 0.249 |
| tier restricted | 0.992 | 1.0 | 17 | 1.000 |
| migration × 0.5 | 0.997 | 1.0 | 1 | 0.727 |
| migration × 2 | 0.990 | 1.0 | 5 | 0.888 |
| migration × 4 | 0.987 | 1.0 | 8 | 0.962 |
| default | 1.000 | 1.0 | 0 | 0.793 |

What this shows: **the ordering is robust and the absolute numbers are not.**
- Across every variant, tau-b stays at or above 0.977 and top-10 overlap at or
  above 0.9.
- Up to 24 of 82 findings change severity band, and the mean exposure
  probability ranges from 0.005 to 1.000.
- The sensitivity tier and the Q-Day scenario move the absolute figures most.

An operator can rely on the ranking for prioritisation. A severity band or an
exposure probability means nothing without the inputs it was computed from,
which is why the tool reports them together.

## 5. Release verification (Phase E)

`docs/research/verification/phase-e.txt`, commit af782f6, clean tree:
**21/21 checks passed**:
- CLI directory scan with CBOM 1.6 and 1.7 valid against the vendored schemas;
- container image scan with layer provenance;
- no outbound connection during directory, container, console and API work;
- console page and assets served;
- pagination, completeness in the API, API CBOM validation and the HTML report;
- persisted Q-Day rescoring, override applied to the stored scan, and
  differential scan;
- an unreachable loopback endpoint giving PARTIAL.

The first version of the script failed one check. That led to A-34.

`docs/research/verification/fresh-install.txt`: `pip install '.[zstd]'` into a
new Python 3.12 virtual environment, then:
- `cryptodrishti version`, `scan --save --cbom --cbom-version 1.7` and `scans`
  all succeeded;
- schema checksums verified;
- the zstd backend was available.

## 6. What was not measured

- Accuracy on real-world code. Experiment 2 is built and not run.
- Comparison with any other tool (Experiment 5).
- Sensitivity to the score's internal weights.
- Performance and scale beyond the 5,050-finding regression test and the
  existing large-repository demo. No timing results are reported, because none
  were measured under controlled conditions on this branch.
