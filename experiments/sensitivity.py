#!/usr/bin/env python3
"""Experiment 4: how much the ranking depends on the risk model's assumptions.

One-at-a-time variation around a baseline, over the benchmark corpus:

* Q-Day scenario (earliest / mode / latest). The alternatives are
  illustrative scenarios chosen to bracket the default, not forecasts.
* The Q-Day mode alone, with the earliest and latest years held fixed.
* The estate-wide data-sensitivity tier, which sets the shelf life X.
* A multiplier on the per-sensor migration-time defaults Y.

For each variant, against the baseline: Kendall's tau-b of the risk scores,
top-10 overlap, how many findings change severity band, and the mean Mosca
exposure probability of the findings to which that model applies.

The score is a heuristic priority (risk.py says so); stability of the
*ordering* is what an operator relies on, which is why rank statistics lead.

    python -m experiments.sensitivity [--json out.json] [--date YYYY-MM-DD]
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections import Counter
from typing import Any, Iterator, Optional

from experiments import common as C

QDAY_SCENARIOS = {
    "early (2028/2031/2038)": (2028, 2031, 2038),
    "default": None,
    "late (2033/2040/2055)": (2033, 2040, 2055),
}
QDAY_MODES = (2031, 2034, 2037, 2040)
SENSITIVITY_TIERS = ("public", "internal", "confidential", "restricted")
MIGRATION_SCALES = (0.5, 1.0, 2.0, 4.0)


@contextlib.contextmanager
def migration_scale(factor: float) -> Iterator[None]:
    from app.engine import risk
    saved = dict(risk.MIGRATION_EFFORT_YEARS)
    try:
        for k in risk.MIGRATION_EFFORT_YEARS:
            risk.MIGRATION_EFFORT_YEARS[k] = saved[k] * factor
        yield
    finally:
        risk.MIGRATION_EFFORT_YEARS.clear()
        risk.MIGRATION_EFFORT_YEARS.update(saved)


def _score(findings: list, qday=None, sensitivity: Optional[str] = None) -> list:
    from app import assessment as A
    from app.engine import risk
    fs = C.clone(findings)
    A.rescore(fs, qday or risk.QDayModel(), {}, sensitivity=sensitivity)
    return fs


def _compare(base: list, var: list) -> dict[str, Any]:
    from app.engine import risk
    b = {f.id: f for f in base}
    v = {f.id: f for f in var}
    ids = sorted(b)
    probs = [v[i].extra["mosca"]["probability_exposed"] for i in ids
             if (v[i].extra.get("mosca") or {}).get("model") != risk.MODEL_NOT_APPLICABLE
             and (v[i].extra.get("mosca") or {}).get("probability_exposed") is not None]
    return {
        "kendall_tau_b": C.kendall_tau_b([b[i].risk_score for i in ids],
                                         [v[i].risk_score for i in ids]),
        "top10_overlap": C.top_k_overlap(C.ranked_ids(base), C.ranked_ids(var), 10),
        "severity_band_changes": sum(1 for i in ids if risk.severity(b[i].risk_score)
                                     != risk.severity(v[i].risk_score)),
        "severity_distribution": dict(sorted(Counter(
            risk.severity(f.risk_score) for f in var).items())),
        "mean_probability_exposed": round(sum(probs) / len(probs), 4) if probs else None,
        "findings_with_exposure_model": len(probs),
    }


def analyse(findings: list) -> dict[str, Any]:
    from app import config
    from app.engine import risk
    base = _score(findings)
    out: dict[str, Any] = {"baseline": {
        "qday": [config.QDAY_EARLIEST, config.QDAY_LIKELY, config.QDAY_LATEST],
        "sensitivity": config.DEFAULT_SENSITIVITY,
        "migration_scale": 1.0,
        **_compare(base, base)}}

    out["qday_scenario"] = {
        name: _compare(base, _score(findings, risk.QDayModel(*years) if years else None))
        for name, years in QDAY_SCENARIOS.items()}
    out["qday_mode"] = {
        str(m): _compare(base, _score(findings, risk.QDayModel(
            earliest=config.QDAY_EARLIEST, likely=m, latest=config.QDAY_LATEST)))
        for m in QDAY_MODES}
    out["sensitivity_tier"] = {
        t: _compare(base, _score(findings, sensitivity=t)) for t in SENSITIVITY_TIERS}
    scales = {}
    for s in MIGRATION_SCALES:
        with migration_scale(s):
            scales[str(s)] = _compare(base, _score(findings))
    out["migration_scale"] = scales
    return out


def run(date: str = C.DEFAULT_ASSESSMENT_DATE) -> dict[str, Any]:
    with C.assessment_date(date), C.built_corpus() as root:
        findings = C.scan_corpus(root)
        return {
            "experiment": "4 - risk model sensitivity",
            "provenance": C.provenance(date),
            "findings": len(findings),
            "results": analyse(findings),
            "caveat": ("Scenarios are illustrative brackets around the default, "
                       "not forecasts. Synthetic corpus; measures this corpus only."),
        }


def render(r: dict[str, Any]) -> str:
    lines = ["EXPERIMENT 4 - SENSITIVITY", "=" * 78,
             f"commit {r['provenance']['commit'][:12]}  date "
             f"{r['provenance']['assessment_date']}  findings {r['findings']}", "",
             f"{'variant':<34}{'tau_b':>8}{'top10':>7}{'sev.chg':>8}{'mean P':>9}"]
    for group, rows in r["results"].items():
        if group == "baseline":
            continue
        lines.append(f"[{group}]")
        for name, m in rows.items():
            lines.append(f"  {name:<32}{str(m['kendall_tau_b']):>8}"
                         f"{str(m['top10_overlap']):>7}{m['severity_band_changes']:>8}"
                         f"{str(m['mean_probability_exposed']):>9}")
    lines += ["", r["caveat"]]
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Experiment 4: sensitivity")
    ap.add_argument("--json", default="")
    ap.add_argument("--date", default=C.DEFAULT_ASSESSMENT_DATE)
    args = ap.parse_args(argv)
    r = run(args.date)
    print(render(r))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(r, fh, indent=2, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
