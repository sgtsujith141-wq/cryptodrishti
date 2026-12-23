# Reproducibility

How to rebuild the environment and regenerate every number in RESULTS.md.

## 1. Environment

Python 3.11 or later; results were produced with 3.12.16 on macOS (x86_64).
The repository's `.venv` is not used; create a fresh environment.

```bash
python3.12 -m venv .venv-research
. .venv-research/bin/activate
pip install -r requirements-dev.txt
# On platforms without a current cryptography wheel, pin a binary release:
#   pip install --only-binary cryptography -r requirements-dev.txt
```

The exact versions used are recorded in
`experiments/results/<commit>/provenance.json`, and the baseline environment
in `docs/research/baseline/pip-freeze.txt`.

## 2. Tests

```bash
python -m pytest -q
```

Expected at this commit: 1021 passed (865 before the remote-repository and
live-endpoint targets). The suite needs no network access except loopback:
GitHub is replaced by a fake transport (`tests/remotelab.py`) that fails on any
unregistered request, and TLS probes by fixed results.

The live checks of those targets (one GitHub repository fetch and a local lab
TLS server) are run by hand, separately, against a throwaway database. They
are described, with their recorded results, in
REMOTE_AND_ENDPOINT_TARGETS.md §6 and §8. They are not part of the suite and
none of the numbers in RESULTS.md depends on them.

## 3. Every reported number

```bash
python -m experiments.reproduce --tls
```

This writes `experiments/results/<short commit>/` with provenance, the
benchmark (historical and strict), Experiment 3, Experiment 4, a text summary,
and `SHA256SUMS`. Run from a clean tree: a dirty tree is recorded and flagged
as not citable. Results depend on the assessment date, which defaults to
2026-12-20; pass `--date` to change it, and expect exposure values to change
with it.

To check a committed result:

```bash
cd experiments/results/e91df9f44e13 && shasum -a 256 -c SHA256SUMS
git checkout e91df9f44e13 && python -m experiments.reproduce --tls --out /tmp/rerun
# benchmark.json is byte-identical; ablation.json and sensitivity.json are
# identical apart from their provenance block.
```

## 4. Release verification

```bash
python -m experiments.verify_release --out phase-e.txt
```

Runs against a temporary database it creates and deletes. It does not touch
`data/`.

## 5. Fresh install

```bash
python3.12 -m venv /tmp/cd && /tmp/cd/bin/pip install '.[zstd]'
CD_DATA_DIR=/tmp/cd-data /tmp/cd/bin/cryptodrishti scan PATH --save --cbom out.json
```

A record of this procedure at commit af782f6 is in
`docs/research/verification/fresh-install.txt`.

## 6. Generated documentation

```bash
python tools/code_index.py       # Part 2 of CODE_WALKTHROUGH.md
python tools/registry_table.py   # §3 of ALGORITHM_REGISTRY_SOURCES.md
```

## 7. Determinism notes

- Exposure depends on the assessment date; experiments pin it, and the
  console uses today unless `CD_ASSESSMENT_DATE` is set.
- The exact Mosca probability involves no sampling. The historical sampler
  (`mosca_sampled`) is seeded.
- Loopback TLS results depend on the local OpenSSL build, which is why they
  are reported but excluded from the metrics.
