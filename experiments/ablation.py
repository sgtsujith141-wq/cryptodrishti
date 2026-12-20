#!/usr/bin/env python3
"""Experiment 3: what purpose and assurance analysis contribute.

Three conditions over the same scanned corpus, each re-scored and
re-recommended in memory under one fixed scenario:

A  full pipeline.
B  call-site purpose removed. Every purpose the detectors read from the code
   is discarded. Purposes the registry implies for single-purpose algorithms
   (ECDH can only agree keys) are kept, because they need no analysis.
C  assurance flattened. Every finding is treated as an observed call site
   (``used``), so capability, declaration and use become indistinguishable.

What is measured, and against what:

* Recommendation type, against the benchmark's hand-written purpose labels.
  For each labelled finding (ambiguous labels excluded), the recommendation
  is ``consistent`` if its target serves the labelled purpose, ``unresolved``
  if it names no target and says why, ``no_change`` if the algorithm is
  already acceptable, and ``wrong_type`` otherwise -- advice that cannot be
  implemented at that site, such as a KEM for a signing key.
* Ranking, against condition A: Kendall's tau-b of the risk scores, top-10
  overlap, and how many findings change severity band.
* Mean risk score by assurance level, to show what flattening erases.

Nothing here is a measure of real-world accuracy. The corpus is synthetic
and its labels were written by the project's authors (benchmark/README.md).

    python -m experiments.ablation [--json out.json] [--date YYYY-MM-DD]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from typing import Any, Optional

from experiments import common as C

OUTCOMES = ("consistent", "correctly_unresolved", "no_change", "action_only",
            "unresolved", "wrong_type", "none")

CONDITIONS = {
    "A": "full pipeline",
    "B": "call-site purpose removed (registry-implied purposes kept)",
    "C": "assurance flattened (everything treated as 'used')",
}


def _strip_purpose(findings: list) -> None:
    from app.knowledge import purposes as P
    for f in findings:
        f.purpose = P.UNKNOWN
        f.purpose_evidence = ""
        if f.extra:
            f.extra.pop("purpose_unresolved", None)


def _flatten_assurance(findings: list) -> None:
    from app.models import ASSURANCE_USED
    for f in findings:
        f.assurance = ASSURANCE_USED
        for e in f.evidence:
            e.assurance = ASSURANCE_USED


def rec_outcome(f, label: dict) -> str:
    """Classify a recommendation against the labelled purpose.

    Rules, all fixed before the results were read except where noted:

    * label ``unknown``: the correct output names no target
      (``correctly_unresolved``); naming one is a guess (``wrong_type``).
    * the tool left purpose unresolved where the label knows it:
      ``unresolved`` -- safe, but a missed resolution.
    * target equals the finding's own algorithm: ``no_change``.
    * an action with no target algorithm (e.g. "use a CSPRNG"): ``action_only``.
    * label ``transport`` is compared as key establishment, because the
      quantum-relevant change to a transport protocol is its key exchange.
      (Added after the first run classified TLS advice as wrong-type; the
      advice text was read and the rule is about the measure, not the tool.)
    * public-key "encryption" is compared as key establishment, as
      recommend.py treats it.
    """
    from app.knowledge import algorithms as K
    rec = f.recommendation or {}
    want = label["purpose"]
    if not rec:
        return "none"
    target = rec.get("target") or ""
    if want == "unknown":
        return "correctly_unresolved" if (rec.get("unresolved") or not target) \
            else "wrong_type"
    if rec.get("unresolved"):
        return "unresolved"
    if target == f.algorithm:
        return "no_change"
    if not target:
        return "action_only"
    if want == "transport":
        want = "key-establishment"
    if want == "encryption" and K.get(f.algorithm).primitive in (
            K.PRIM_PKE, K.PRIM_KEM, K.PRIM_KEY_AGREE):
        want = "key-establishment"
    return "consistent" if want in set(K.get(target).purposes) else "wrong_type"


def run_conditions(findings: list, qday=None, profile: Optional[str] = None
                   ) -> dict[str, list]:
    from app import assessment as A
    from app.engine import risk
    qday = qday or risk.QDayModel()
    out = {}
    for name in CONDITIONS:
        fs = C.clone(findings)
        if name == "B":
            _strip_purpose(fs)
        elif name == "C":
            _flatten_assurance(fs)
        A.rescore(fs, qday, {}, profile=profile)
        out[name] = fs
    return out


def measure(conditions: dict[str, list], labels: dict[str, dict],
            original_assurance: dict[str, str]) -> dict[str, Any]:
    from app.engine import risk
    base = {f.id: f for f in conditions["A"]}
    base_ids = C.ranked_ids(conditions["A"])
    result: dict[str, Any] = {}
    for name, fs in conditions.items():
        by_id = {f.id: f for f in fs}
        ids = sorted(by_id)
        outcomes = Counter()
        wrong = []
        for fid, label in labels.items():
            if label.get("purpose_ambiguous") or fid not in by_id:
                continue
            o = rec_outcome(by_id[fid], label)
            outcomes[o] += 1
            if o == "wrong_type":
                wrong.append({"algorithm": by_id[fid].algorithm,
                              "label_purpose": label["purpose"],
                              "target": (by_id[fid].recommendation or {}).get("target"),
                              "location": by_id[fid].primary_location})
        scored = sum(outcomes.values())
        sev_changes = sum(1 for i in ids
                          if risk.severity(by_id[i].risk_score)
                          != risk.severity(base[i].risk_score))
        by_level = defaultdict(list)
        for f in fs:
            by_level[original_assurance[f.id]].append(f.risk_score)
        result[name] = {
            "condition": CONDITIONS[name],
            "findings": len(fs),
            "recommendation_vs_labels": {
                "scored": scored,
                **{k: outcomes.get(k, 0) for k in OUTCOMES},
                "wrong_type_rate": round(outcomes.get("wrong_type", 0) / scored, 4)
                if scored else None,
                "wrong_type_examples": wrong[:10],
            },
            "ranking_vs_A": {
                "kendall_tau_b": C.kendall_tau_b(
                    [base[i].risk_score for i in ids], [by_id[i].risk_score for i in ids]),
                "top10_overlap": C.top_k_overlap(base_ids, C.ranked_ids(fs), 10),
                "severity_band_changes": sev_changes,
            },
            "mean_score_by_original_assurance": {
                k: round(sum(v) / len(v), 2) for k, v in sorted(by_level.items())},
            "severity_distribution": dict(sorted(Counter(
                risk.severity(f.risk_score) for f in fs).items())),
        }
    return result


def run(date: str = C.DEFAULT_ASSESSMENT_DATE) -> dict[str, Any]:
    with C.assessment_date(date), C.built_corpus() as root:
        findings = C.scan_corpus(root)
        labels = C.labels_by_finding(findings, root)
        original = {f.id: f.assurance for f in findings}
        conds = run_conditions(findings)
        return {
            "experiment": "3 - purpose and assurance ablation",
            "provenance": C.provenance(date),
            "scenario": "default Q-Day model, default profile, no operator overrides",
            "labelled_findings": len(labels),
            "results": measure(conds, labels, original),
            "caveat": ("Synthetic corpus labelled by the project's authors; "
                       "measures this corpus only."),
        }


def render(r: dict[str, Any]) -> str:
    lines = ["EXPERIMENT 3 - ABLATION", "=" * 78,
             f"commit {r['provenance']['commit'][:12]}  date {r['provenance']['assessment_date']}"
             f"  labelled findings {r['labelled_findings']}", "",
             f"{'':3}{'consist':>8}{'corr.unres':>11}{'no_chg':>7}{'action':>7}"
             f"{'unres':>6}{'wrong':>6}{'tau_b':>8}{'top10':>7}{'sev.chg':>8}"]
    for name, res in r["results"].items():
        rv, rk = res["recommendation_vs_labels"], res["ranking_vs_A"]
        lines.append(f"{name:<3}{rv['consistent']:>8}{rv['correctly_unresolved']:>11}"
                     f"{rv['no_change']:>7}{rv['action_only']:>7}"
                     f"{rv['unresolved']:>6}{rv['wrong_type']:>6}"
                     f"{str(rk['kendall_tau_b']):>8}{str(rk['top10_overlap']):>7}"
                     f"{rk['severity_band_changes']:>8}")
    lines.append("")
    for name, res in r["results"].items():
        lines.append(f"{name}: {res['condition']}")
        lines.append(f"   mean score by assurance: {res['mean_score_by_original_assurance']}")
    lines.append("")
    lines.append(r["caveat"])
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Experiment 3: ablation")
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
