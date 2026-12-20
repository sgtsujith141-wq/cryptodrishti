#!/usr/bin/env python3
"""Experiment 1: reproduce every reported number from one command.

    python -m experiments.reproduce [--out DIR] [--date YYYY-MM-DD] [--tls]

Runs the benchmark (historical and strict metrics), the ablation (Exp 3) and
the sensitivity analysis (Exp 4) at the current commit, and writes:

    DIR/provenance.json    commit, clean/dirty tree, versions, digests, date
    DIR/benchmark.json     benchmark/run.py output
    DIR/ablation.json
    DIR/sensitivity.json
    DIR/SUMMARY.txt        the rendered tables
    DIR/SHA256SUMS         digests of the files above

DIR defaults to experiments/results/<short commit>. A dirty tree is
recorded, not refused, and SUMMARY.txt says so at the top: a result from
uncommitted code cannot be tied to a commit and must not be cited as one.
The loopback TLS probe is off by default because it binds local ports; pass
--tls to include it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from experiments import ablation, common as C, sensitivity


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Experiment 1: reproduce")
    ap.add_argument("--out", default="")
    ap.add_argument("--date", default=C.DEFAULT_ASSESSMENT_DATE)
    ap.add_argument("--tls", action="store_true")
    args = ap.parse_args(argv)

    prov = C.provenance(args.date)
    out = Path(args.out) if args.out else (
        C.REPO / "experiments" / "results" / prov["commit"][:12])
    out.mkdir(parents=True, exist_ok=True)

    with C.assessment_date(args.date):
        bench = C.bench.run(detail=True, tls=args.tls)
    abl = ablation.run(args.date)
    sens = sensitivity.run(args.date)

    files = {"provenance.json": prov, "benchmark.json": bench,
             "ablation.json": abl, "sensitivity.json": sens}
    for name, data in files.items():
        (out / name).write_text(json.dumps(data, indent=2, sort_keys=True, default=str))

    header = [f"commit {prov['commit']}",
              f"assessment date {args.date}   python {prov['python']}",
              f"corpus sha256 {prov['benchmark_corpus']['sha256']}",
              f"manifest sha256 {prov['benchmark_manifest_sha256']}"]
    if prov["tree_dirty"]:
        header.insert(0, "WARNING: produced from a DIRTY tree -- not citable as "
                         f"commit {prov['commit'][:12]}")
    summary = "\n".join(header) + "\n\n" + "\n\n".join([
        C.bench.render(bench), ablation.render(abl), sensitivity.render(sens)])
    (out / "SUMMARY.txt").write_text(summary + "\n")

    sums = "".join(f"{C.sha256_file(out / n)}  {n}\n"
                   for n in sorted(list(files) + ["SUMMARY.txt"]))
    (out / "SHA256SUMS").write_text(sums)
    print(summary)
    print(f"\nwritten to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
