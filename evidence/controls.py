#!/usr/bin/env python3
"""Show that the harness punishes detectors that should score badly.

    python evidence/controls.py --targets DIR --from RESULT.json [--json OUT]

Each control replaces the tool with a detector whose behaviour is known in
advance and measures it over the same labels and the same projects. If one of
them comes out looking good, the harness is wrong, not the detector. RESULT is
an ordinary measure.py result; two controls distort its findings.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import measure

FIELDS = ("file", "line", "algorithm", "purpose", "mode", "rule")


def row(file: str, line: int, algorithm: str, purpose: str, mode: str = "") -> dict:
    return {"file": file, "line": line, "algorithm": algorithm, "purpose": purpose,
            "mode": mode, "context": "production", "rule": "control"}


def lines_of(directory: Path, name: str):
    for file in sorted({x["file"] for x in measure.load(name, "labels")}):
        for n in range(1, (directory / file).read_bytes().count(b"\n") + 2):
            yield file, n


def nothing(tool, directory):
    return [], {}


def label_reader(tool, directory):
    """Reads the answers: the most any detector can score."""
    return [row(x["file"], x["line"], x["algorithm"], x["purpose"], x.get("mode", ""))
            for x in measure.load(directory.name, "labels")], {}


def rsa_everywhere(tool, directory):
    """One RSA signature on every line of every labelled file."""
    return [row(f, n, "rsa", "signature") for f, n in lines_of(directory, directory.name)], {}


def unknown_everywhere(tool, directory):
    return [row(f, n, "unknown", "unknown") for f, n in lines_of(directory, directory.name)], {}


def every_algorithm(tool, directory):
    """Every algorithm that occurs in the labels, on every labelled line."""
    names = sorted({x["algorithm"] for t in measure.fetch.load_lock()
                    for x in measure.load(t["name"], "labels")})
    at = sorted({(x["file"], x["line"]) for x in measure.load(directory.name, "labels")})
    return [row(f, n, a, "unknown") for f, n in at for a in names], {}


def every_purpose(tool, directory):
    """The right algorithm with a claim of every purpose at once."""
    return [row(x["file"], x["line"], x["algorithm"], p)
            for x in measure.load(directory.name, "labels")
            for p in ("signature", "encryption", "hashing", "key-establishment")], {}


def other_sensors(tool, directory):
    """The real tool without its source sensor. Its dependency, certificate,
    configuration and binary findings must earn nothing."""
    from app import orchestrator
    real = orchestrator.scan_target
    rest = [s for s in orchestrator.SENSORS if s != "source"]
    orchestrator.scan_target = lambda p: real(p, sensors=rest)
    try:
        return measure.scan(tool, directory)
    finally:
        orchestrator.scan_target = real


def shifted(result: dict, by: int):
    def detector(tool, directory):
        return [{**dict(zip(FIELDS, f)), "line": f[1] + by, "context": "production"}
                for f in result["projects"][directory.name]["findings"] if f[1]], {}
    return detector


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--targets", type=Path, required=True)
    ap.add_argument("--from", dest="base", type=Path, required=True)
    ap.add_argument("--tool", type=Path, default=measure.HERE.parent)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args(argv)
    base = json.loads(args.base.read_text(encoding="utf-8"))
    sys.path.insert(0, str(args.tool.resolve()))

    controls = {
        "reads the labels": label_reader,
        "reports nothing": nothing,
        "RSA on every line": rsa_everywhere,
        "unknown on every line": unknown_everywhere,
        "every algorithm": every_algorithm,
        "every purpose": every_purpose,
        "all sensors but source": other_sensors,
        "tool, unchanged": shifted(base, 0),
        "tool, one line down": shifted(base, 1),
        "tool, one line up": shifted(base, -1),
    }
    out = {}
    print(f"{'':24}{'found':>7}{'nearby':>8}{'purpose ok':>12}{'wrong alg':>11}{'missed':>8}"
          f"{'findings':>10}  precision between")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["CD_DB"] = str(Path(tmp) / "scans.sqlite3")
        for name, detector in controls.items():
            r = measure.run(args.targets.resolve(), args.tool.resolve(),
                            list(base["projects"]), detector)
            t, p = r["overall"]["all"], r["precision"]
            out[name] = {"recall": t, "precision": p}
            print(f"{name:24}{t['found']:>7}{t['nearby']:>8}{t['purpose']['correct']:>12}"
                  f"{t['wrong-algorithm']:>11}{t['missed']:>8}{p['findings']:>10}  "
                  f"{measure.pct(p['precision_low'])} and {measure.pct(p['precision_high'])}",
                  flush=True)
    if args.json:
        args.json.write_text(measure.dump({"from_tool": base["tool"], "controls": out}) + "\n",
                             encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
