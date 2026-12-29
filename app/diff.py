"""Differential scans: what changed between two scans of the same target.

Two kinds of change are kept apart, because they answer different questions:

* **Estate changes** -- an asset appeared, disappeared, or its parameters,
  purpose or assurance changed. Something in the scanned target is different.
* **Assumption changes** -- the Q-Day scenario, the deployment profile or an
  operator's inputs changed. Nothing in the target moved; the assessment did.

A stored risk score mixes both. To separate them, both scans' findings are
re-scored, in memory, under one scenario (the head scan's) and the current
operator overrides. The difference under that common scenario is attributed
to the estate; the rest of the stored difference is attributed to the
assumptions. Nothing is written.

**Missing is not removed.** An asset absent from a head scan that was PARTIAL
or FAILED may simply not have been inspected. It is reported as
``not_observed``, never as ``removed``. Only a COMPLETE head scan can confirm
a removal, and even then only within the declared scope.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Optional

from . import assessment as A
from . import completeness as C
from .engine import risk
from .knowledge import algorithms as K
from .models import Finding, ScanResult

_LINE = re.compile(r":\d+$")


class IncomparableScans(ValueError):
    """The two scans do not share a declared target. Operator-facing."""


def _site(f: Finding) -> tuple:
    """Where an asset lives, ignoring what it is. Used to pair changed assets."""
    return (f.scanner, f.asset_type, _LINE.sub("", f.primary_location or ""))


def scenario_of(result: ScanResult) -> risk.QDayModel:
    """The Q-Day scenario a stored scan was last scored under."""
    return _scenario_of(result)


def _scenario_of(result: ScanResult) -> risk.QDayModel:
    for f in result.findings:
        q = ((f.extra or {}).get("assessment") or {}).get("qday")
        if q:
            try:
                return risk.QDayModel(earliest=int(q["earliest"]), likely=int(q["likely"]),
                                      latest=int(q["latest"]), basis=q.get("basis", "mode"))
            except (KeyError, TypeError, ValueError):
                break
    return risk.QDayModel()


def _describe(f: Finding) -> dict[str, Any]:
    rec = f.recommendation or {}
    return {
        "id": f.id, "asset_key": A.asset_key(f), "algorithm": f.algorithm,
        "asset_type": f.asset_type, "scanner": f.scanner,
        "location": f.primary_location, "key_size": f.key_size, "mode": f.mode,
        "padding": f.padding, "purpose": f.purpose, "assurance": f.assurance,
        "quantum_class": K.get(f.algorithm).quantum_class,
        "risk_score": f.risk_score,
        "recommendation_target": rec.get("target"),
        "recommendation_unresolved": rec.get("unresolved"),
    }


def _param_changes(a: Finding, b: Finding) -> dict[str, list]:
    out = {}
    for field in ("algorithm", "key_size", "mode", "padding"):
        if getattr(a, field) != getattr(b, field):
            out[field] = [getattr(a, field), getattr(b, field)]
    return out


def compare(base: ScanResult, head: ScanResult,
            overrides: Optional[dict] = None,
            allow_different_targets: bool = False) -> dict[str, Any]:
    """Compare two scans. ``base`` is the earlier one."""
    same_target = (base.target.kind, base.target.value) == (head.target.kind, head.target.value)
    if not same_target and not allow_different_targets:
        raise IncomparableScans(
            f"scans have different declared targets: {base.target.kind}:{base.target.value} "
            f"vs {head.target.kind}:{head.target.value}")

    # Scans saved before the field existed used the identity before it.
    versions = [r.stats.get("asset_key_version", 2) for r in (base, head)]
    if versions[0] != versions[1]:
        raise IncomparableScans(
            "these scans identify assets differently: one was made before "
            "certificates, keys and unresolved algorithms became assets of their "
            "own, so nearly every row would read as added or removed. Rescan the "
            "older revision to compare them.")

    base_state = C.state_of(base.stats)
    head_state = C.state_of(head.stats)
    removal_confirmable = head_state == C.COMPLETE

    # Re-score copies under one scenario so estate and assumption effects
    # can be separated. The stored results are not modified.
    scenario = _scenario_of(head)
    profile = head.stats.get("profile")
    overrides = overrides or {}
    b_common = copy.deepcopy(base.findings)
    h_common = copy.deepcopy(head.findings)
    A.rescore(b_common, scenario, overrides, profile=profile)
    A.rescore(h_common, scenario, overrides, profile=profile)
    b_common_by_id = {f.id: f for f in b_common}
    h_common_by_id = {f.id: f for f in h_common}

    # Keyed by (asset_key, n): two findings can share an asset key -- the
    # same location at two assurance levels -- and neither may be dropped.
    def index(findings):
        out, seen = {}, {}
        for f in sorted(findings, key=lambda x: (x.assurance, x.rule_id, x.id)):
            k = A.asset_key(f)
            n = seen.get(k, 0)
            seen[k] = n + 1
            out[(k, n)] = f
        return out

    b_by_key = index(base.findings)
    h_by_key = index(head.findings)

    unchanged, changed = [], []
    matched_b, matched_h = set(), set()
    bkey_of = {id(f): k for k, f in b_by_key.items()}

    def risk_parts(bf: Finding, hf: Finding) -> dict[str, float]:
        stored = round(hf.risk_score - bf.risk_score, 1)
        estate = round(h_common_by_id[hf.id].risk_score - b_common_by_id[bf.id].risk_score, 1)
        return {"stored_delta": stored, "estate_delta": estate,
                "assumption_delta": round(stored - estate, 1)}

    def rec_change(bf: Finding, hf: Finding) -> Optional[dict]:
        rb = b_common_by_id[bf.id].recommendation or {}
        rh = h_common_by_id[hf.id].recommendation or {}
        if (rb.get("target"), rb.get("unresolved")) != (rh.get("target"), rh.get("unresolved")):
            return {"from": rb.get("target_name"), "to": rh.get("target_name")}
        return None

    # 1. Same identity.
    for key, hf in h_by_key.items():
        bf = b_by_key.get(key)
        if bf is None:
            continue
        matched_b.add(key); matched_h.add(key)
        entry = {"asset": _describe(hf), "risk": risk_parts(bf, hf)}
        what = []
        if bf.assurance != hf.assurance:
            entry["assurance"] = [bf.assurance, hf.assurance]; what.append("assurance")
        rc = rec_change(bf, hf)
        if rc:
            entry["recommendation"] = rc; what.append("recommendation")
        if what:
            entry["changed"] = what
            changed.append(entry)
        else:
            unchanged.append(entry)

    # 2. Same site, different identity: parameters or purpose changed.
    b_rest = [f for k, f in b_by_key.items() if k not in matched_b]
    h_rest = [f for k, f in h_by_key.items() if k not in matched_h]
    by_site: dict[tuple, list[Finding]] = {}
    for f in b_rest:
        by_site.setdefault(_site(f), []).append(f)
    added = []
    for hf in h_rest:
        candidates = by_site.get(_site(hf)) or []
        same_family = [bf for bf in candidates
                       if K.get(bf.algorithm).family == K.get(hf.algorithm).family]
        if len(same_family) == 1:            # unambiguous pairing only
            bf = same_family[0]
            candidates.remove(bf)
            matched_b.add(bkey_of[id(bf)])
            what = []
            entry: dict[str, Any] = {"asset": _describe(hf), "previous": _describe(bf),
                                     "risk": risk_parts(bf, hf)}
            params = _param_changes(bf, hf)
            if params:
                entry["parameters"] = params; what.append("parameters")
            if bf.purpose != hf.purpose:
                entry["purpose"] = [bf.purpose, hf.purpose]; what.append("purpose")
            if bf.assurance != hf.assurance:
                entry["assurance"] = [bf.assurance, hf.assurance]; what.append("assurance")
            rc = rec_change(bf, hf)
            if rc:
                entry["recommendation"] = rc; what.append("recommendation")
            entry["changed"] = what or ["identity"]
            changed.append(entry)
        else:
            added.append({"asset": _describe(hf)})

    gone = [_describe(f) for k, f in b_by_key.items() if k not in matched_b]

    assumptions = {}
    bq, hq = _scenario_of(base).to_dict(), scenario.to_dict()
    if (bq["earliest"], bq["likely"], bq["latest"], bq["basis"]) != \
            (hq["earliest"], hq["likely"], hq["latest"], hq["basis"]):
        assumptions["qday"] = {"base": {k: bq[k] for k in ("earliest", "likely", "latest", "basis")},
                               "head": {k: hq[k] for k in ("earliest", "likely", "latest", "basis")}}
    if base.stats.get("profile") != profile:
        assumptions["profile"] = [base.stats.get("profile"), profile]
    req_b, req_h = base.stats.get("scan_request") or {}, head.stats.get("scan_request") or {}
    scope_changed = {k: [req_b.get(k), req_h.get(k)] for k in ("sensors", "endpoints", "max_files")
                     if req_b.get(k) != req_h.get(k)}

    return {
        "base": {"id": base.id, "completeness": base_state, "findings": len(base.findings)},
        "head": {"id": head.id, "completeness": head_state, "findings": len(head.findings)},
        "same_target": same_target,
        "scope_changed": scope_changed,
        "removal_confirmable": removal_confirmable,
        "common_scenario": hq,
        "added": added,
        # Only a COMPLETE head scan can confirm an asset is gone.
        "removed": gone if removal_confirmable else [],
        "not_observed": [] if removal_confirmable else gone,
        "changed": changed,
        "unchanged_count": len(unchanged),
        # Every matched asset whose stored score moved, whatever the reason,
        # with the movement split into estate and assumption parts.
        "risk_changes": sorted(
            ({"asset_key": e["asset"]["asset_key"], "algorithm": e["asset"]["algorithm"],
              "location": e["asset"]["location"], **e["risk"]}
             for e in unchanged + changed if e["risk"]["stored_delta"] != 0),
            key=lambda r: -abs(r["stored_delta"])),
        "assumption_changes": assumptions,
        "notes": [
            "Risk deltas: stored_delta = head - base as persisted; estate_delta = "
            "the same comparison with both scans re-scored under the head scan's "
            "scenario and the current operator overrides; assumption_delta = the "
            "remainder. Scores are heuristic priorities, not probabilities.",
        ] + ([] if removal_confirmable else [
            f"The head scan is {head_state}, so assets missing from it are listed "
            f"as not_observed rather than removed."]) + ([
            "The declared scope differs between the scans (scope_changed); "
            "added and missing assets may reflect the scope, not the estate."]
            if scope_changed else []),
        "summary": {
            "added": len(added),
            "removed": len(gone) if removal_confirmable else 0,
            "not_observed": 0 if removal_confirmable else len(gone),
            "changed": len(changed), "unchanged": len(unchanged),
            "risk_changed": sum(1 for e in unchanged + changed
                                if e["risk"]["stored_delta"] != 0),
        },
    }
