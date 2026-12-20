#!/usr/bin/env python3
"""Experiment 2: evaluation on a held-out corpus with frozen labels.

The benchmark corpus was written by the people who wrote the detectors, and
detector fixes have been made in response to it. Numbers on it say little
about code nobody tuned against. A held-out evaluation needs:

1. a corpus the detectors were not developed against,
2. labels written by someone other than the detector authors, from the code
   and not from the tool's output, and
3. proof that neither changed after the tool was first run on them.

This tool provides (3) and the measurement. It cannot provide (1) or (2):
those require people. No held-out corpus ships with this repository, and no
held-out result is reported anywhere in it (docs/research/EXPERIMENTS.md).

Workflow::

    # once, before the tool ever sees the corpus
    python -m experiments.heldout freeze CORPUS_DIR LABELS.json --out frozen.json

    # any number of times afterwards
    python -m experiments.heldout verify frozen.json
    python -m experiments.heldout evaluate frozen.json --json results.json

``freeze`` records a SHA-256 of every corpus file and of the label file.
``evaluate`` refuses to run if any file was added, removed or changed since,
so a label cannot be quietly corrected after seeing the results. If labels
must change, freeze a new manifest; the old one remains the record.

LABELS.json uses the benchmark manifest's format: ``expected`` entries with
file, line (or null), algorithm, purpose, assurance and scanner, plus
``negative_files``, ``labelled_by`` and ``provenance_note``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

from experiments import common as C

FORMAT = "cryptodrishti-heldout/1"
_REQUIRED_LABEL_KEYS = ("file", "algorithm", "purpose", "assurance", "scanner")


class FrozenManifestError(Exception):
    """The corpus or labels no longer match what was frozen."""


def _validate_labels(labels: dict) -> None:
    for key in ("expected", "negative_files", "labelled_by", "provenance_note"):
        if key not in labels:
            raise ValueError(f"labels file is missing {key!r}")
    if not str(labels["labelled_by"]).strip():
        raise ValueError("labelled_by must name who wrote the labels")
    for i, e in enumerate(labels["expected"]):
        missing = [k for k in _REQUIRED_LABEL_KEYS if k not in e]
        if missing:
            raise ValueError(f"expected[{i}] is missing {missing}")
        if "line" not in e:
            raise ValueError(f"expected[{i}] needs a line (null for file-level)")


def freeze(corpus: Path, labels_path: Path) -> dict[str, Any]:
    labels = json.loads(labels_path.read_text())
    _validate_labels(labels)
    files = {}
    for p in sorted(corpus.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"symlink in corpus: {p.relative_to(corpus)}")
        if p.is_file():
            files[p.relative_to(corpus).as_posix()] = C.sha256_file(p)
    unknown = sorted({e["file"] for e in labels["expected"]}
                     | {n["file"] for n in labels["negative_files"]})
    unknown = [f for f in unknown if f not in files]
    if unknown:
        raise ValueError(f"labels name files not in the corpus: {unknown[:10]}")
    return {
        "format": FORMAT,
        "frozen_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "frozen_at_commit": C.provenance(C.DEFAULT_ASSESSMENT_DATE)["commit"],
        "corpus_dir": str(corpus.resolve()),
        "files": files,
        "labels_file": str(labels_path.resolve()),
        "labels_sha256": C.sha256_file(labels_path),
        "labelled_by": labels["labelled_by"],
        "label_count": len(labels["expected"]),
        "negative_file_count": len(labels["negative_files"]),
    }


def verify(frozen: dict, corpus: Optional[Path] = None,
           labels_path: Optional[Path] = None) -> None:
    if frozen.get("format") != FORMAT:
        raise FrozenManifestError(f"not a {FORMAT} manifest")
    corpus = corpus or Path(frozen["corpus_dir"])
    labels_path = labels_path or Path(frozen["labels_file"])
    if not labels_path.is_file() or C.sha256_file(labels_path) != frozen["labels_sha256"]:
        raise FrozenManifestError("labels file changed or missing since freezing")
    present = {p.relative_to(corpus).as_posix(): p for p in corpus.rglob("*")
               if p.is_file() or p.is_symlink()}
    added = sorted(set(present) - set(frozen["files"]))
    removed = sorted(set(frozen["files"]) - set(present))
    changed = sorted(r for r, d in frozen["files"].items()
                     if r in present and (present[r].is_symlink()
                                          or C.sha256_file(present[r]) != d))
    if added or removed or changed:
        raise FrozenManifestError(
            f"corpus differs from the frozen manifest: {len(added)} added, "
            f"{len(removed)} removed, {len(changed)} changed "
            f"(e.g. {(added + removed + changed)[:5]})")


def evaluate(frozen: dict, corpus: Optional[Path] = None,
             labels_path: Optional[Path] = None,
             date: str = C.DEFAULT_ASSESSMENT_DATE) -> dict[str, Any]:
    verify(frozen, corpus, labels_path)
    corpus = corpus or Path(frozen["corpus_dir"])
    labels = json.loads((labels_path or Path(frozen["labels_file"])).read_text())
    negative = {n["file"] for n in labels["negative_files"]}
    work = Path(tempfile.mkdtemp(prefix="cryptodrishti-heldout-"))
    try:
        shutil.copytree(corpus, work, dirs_exist_ok=True, symlinks=True)
        with C.assessment_date(date):
            actual = C.bench.collect(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    historical = C.bench.score(labels["expected"], actual, negative)
    totals = {"tp": 0, "fp": 0, "fn": 0}
    for counts in historical["per_scanner"].values():
        for k in totals:
            totals[k] += counts[k]
    prov = C.provenance(date)
    return {
        "experiment": "2 - held-out evaluation",
        "provenance": prov,
        "frozen": {k: frozen[k] for k in ("frozen_at", "frozen_at_commit",
                                         "labels_sha256", "labelled_by",
                                         "label_count")},
        "evaluated_at_later_commit": prov["commit"] != frozen["frozen_at_commit"],
        "historical": {
            "overall": C.bench.metrics(**totals),
            "per_scanner": {k: C.bench.metrics(**v)
                            for k, v in historical["per_scanner"].items()},
            "purpose_accuracy": C.bench._ratio(historical["purpose"]["correct"],
                                               historical["purpose"]["scored"]),
            "assurance_accuracy": C.bench._ratio(historical["assurance"]["correct"],
                                                 historical["assurance"]["scored"]),
        },
        "strict": C.bench.strict_score(labels["expected"], actual, negative),
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Experiment 2: held-out evaluation")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("freeze")
    f.add_argument("corpus")
    f.add_argument("labels")
    f.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("frozen")
    e = sub.add_parser("evaluate")
    e.add_argument("frozen")
    e.add_argument("--json", default="")
    e.add_argument("--date", default=C.DEFAULT_ASSESSMENT_DATE)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "freeze":
            out = Path(args.out)
            if out.exists():
                print(f"refused: {out} exists; a frozen manifest is never "
                      f"overwritten", file=sys.stderr)
                return 2
            m = freeze(Path(args.corpus), Path(args.labels))
            out.write_text(json.dumps(m, indent=2, sort_keys=True))
            print(f"frozen {len(m['files'])} files and {m['label_count']} labels -> {out}")
            return 0
        frozen = json.loads(Path(args.frozen).read_text())
        if args.cmd == "verify":
            verify(frozen)
            print("corpus and labels match the frozen manifest")
            return 0
        r = evaluate(frozen, date=args.date)
        o = r["historical"]["overall"]
        so = r["strict"]["overall"]
        print(f"historical  P {o['precision']}  R {o['recall']}  F1 {o['f1']}")
        print(f"strict      P {so['precision']}  R {so['recall']}  F1 {so['f1']}  "
              f"end-to-end {r['strict']['end_to_end_accuracy']}")
        if args.json:
            Path(args.json).write_text(json.dumps(r, indent=2, sort_keys=True))
        return 0
    except (ValueError, FrozenManifestError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
