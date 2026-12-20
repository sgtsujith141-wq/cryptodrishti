# Experiments

Six experiments. Each says what question it answers, what it measures, against
what, how to run it, and its limits. Results are in RESULTS.md; the raw
outputs are under `experiments/results/<commit>/`.

All experiments score against a pinned assessment date (`2026-12-20` by
default, `--date` to change it), because exposure depends on the current year.
Each records its commit, whether the tree was clean, interpreter and library
versions, and SHA-256 digests of the corpus, generator and labels.

## Experiment 1 — Benchmark reproduction

**Question:** can every reported number be regenerated from a commit?

```
python -m experiments.reproduce [--tls] [--out DIR] [--date YYYY-MM-DD]
```

Runs the benchmark (historical and strict), Experiment 3 and Experiment 4, and
writes `provenance.json`, `benchmark.json`, `ablation.json`,
`sensitivity.json`, `SUMMARY.txt` and `SHA256SUMS`. A dirty tree is recorded
and flagged at the top of `SUMMARY.txt` as not citable. `--tls` adds the
loopback TLS probe, which binds local ports only.

**Check performed:** two runs at the same code produced byte-identical
benchmark output, and ablation and sensitivity output identical apart from the
provenance block (which records the commit).

## Experiment 2 — Held-out evaluation (tooling ready; not run)

**Question:** how does the tool do on code it was not developed against,
labelled by someone else?

```
python -m experiments.heldout freeze CORPUS LABELS.json --out frozen.json
python -m experiments.heldout verify frozen.json
python -m experiments.heldout evaluate frozen.json --json results.json
```

`freeze` records a SHA-256 of every corpus file and of the label file, the
labeller's name and the commit, and refuses to overwrite an existing manifest.
`evaluate` refuses to run if any file was added, removed or changed, so labels
cannot be corrected after seeing results. Labels use the benchmark manifest's
format. Both historical and strict metrics are reported.

**Status: not run.** No held-out corpus exists, and none may be written by
the detector authors. Running it needs (1) a corpus the detectors were not
tuned on, such as pinned commits of open-source projects chosen before
looking at the tool's output on them, and (2) labels written by someone other
than the detector authors, from the code. No held-out result is claimed
anywhere in this repository.

## Experiment 3 — Purpose and assurance ablation

**Question:** what do purpose resolution and the assurance model contribute?

```
python -m experiments.ablation [--json out.json]
```

| Condition | Change |
|---|---|
| A | full pipeline |
| B | every purpose read from the call site discarded; registry-implied purposes kept |
| C | every finding treated as `used`, erasing capability, declared and observed |

Measured against the benchmark's hand-written purpose labels: whether each
recommendation's target serves the labelled purpose. Outcome classes are
defined in `experiments/ablation.py:rec_outcome`; one rule (transport compared
as key establishment) was added after the first run, which is disclosed in that
docstring. Measured against condition A: Kendall's tau-b of scores, top-10
overlap, and severity-band changes.

**Limit:** the labels were written by the project's authors, on a synthetic
corpus.

## Experiment 4 — Risk-model sensitivity

**Question:** how much does the ranking depend on the assumptions the operator
supplies?

```
python -m experiments.sensitivity [--json out.json]
```

One-at-a-time variation around the default:
- the Q-Day scenario (an early and a late bracket);
- the Q-Day mode alone;
- the estate-wide sensitivity tier;
- a 0.5–4× multiplier on default migration times.

Reports tau-b, top-10 overlap, severity-band changes and mean exposure
probability against the default.

**Limit:** the score's internal weights (METHODOLOGY.md §4) are not varied.
Only the inputs are. Interactions between inputs are not explored.

## Experiment 5 — Comparison with an independent baseline tool (pending)

**Question:** how does CryptoDrishti compare with an existing cryptographic
discovery tool on the same corpus?

**Status: not run.** It needs another tool installed and run offline on the
benchmark corpus and on a held-out corpus (Experiment 2), and a matching of its
output to registry keys that is written down before any results are seen.
Nothing in this repository compares the tool with another, and no comparative
claim should be made.

## Experiment 6 — Strict metrics

**Question:** how much do the historical benchmark rules flatter the tool?

```
python benchmark/run.py [--tls] [--json out.json]
```

Reported alongside the historical table, never instead of it
(METHODOLOGY.md §8).
