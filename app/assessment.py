"""Operator-supplied risk inputs, and where every input came from.

The risk engine has always taken X (confidentiality lifetime), Y (migration
time) and business criticality. Until now it derived all three: X from an
estate-wide sensitivity setting, Y from which sensor found the asset, and
criticality from whether the path looked like test code. Those are reasonable
defaults and they are wrong for any specific asset, because only the operator
knows that the payments key must stay secret for twenty-five years and the
build cache key does not.

This module lets them say so, and — more importantly — makes every number on
screen carry its own origin. A risk score built from four guesses and a score
built from four measured values look identical unless the tool says which is
which, and an operator who cannot tell will trust both equally. So each input
is a ``RiskInput`` with a ``provenance``:

* ``observed``  — read out of the artefact itself (a certificate's expiry).
* ``derived``   — computed by the tool from evidence (migration cost by sensor).
* ``operator``  — supplied by a human, who owns it.
* ``default``   — a configured fallback nobody has looked at yet.

**Override identity.** An override has to survive a rescan, and a rescan
renumbers lines. ``asset_key`` deliberately excludes line numbers. It includes
location, scanner and purpose, so that unrelated AES call sites in two
projects never share an override -- except for a certificate or a private key,
which is identified by its own content and is the same asset wherever the file
moves.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from . import config

# --------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------

OBSERVED = "observed"
DERIVED = "derived"
OPERATOR = "operator"
DEFAULT = "default"

PROVENANCE_ORDER = (OBSERVED, OPERATOR, DERIVED, DEFAULT)

PROVENANCE_LABEL = {
    OBSERVED: "Observed",
    DERIVED: "Derived",
    OPERATOR: "Operator-supplied",
    DEFAULT: "Assumed default",
}

PROVENANCE_DESCRIPTION = {
    OBSERVED: ("Read directly from the artefact — a certificate's own expiry "
               "date, a negotiated parameter. A fact about the estate."),
    DERIVED: ("Computed by this tool from evidence it collected, such as "
              "migration cost inferred from which sensor found the asset. A "
              "reasoned estimate, not a measurement."),
    OPERATOR: ("Supplied by a person who knows this system. The tool does not "
               "second-guess it and will not overwrite it on a rescore."),
    DEFAULT: ("A configured fallback that nobody has reviewed for this asset. "
              "Treat any score resting on several of these as provisional."),
}


@dataclass
class RiskInput:
    """One value, and an honest account of where it came from."""

    value: Any
    provenance: str = DEFAULT
    source: str = ""            # a sentence a reader can check

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "provenance": self.provenance,
                "provenance_label": PROVENANCE_LABEL.get(self.provenance,
                                                         self.provenance),
                "source": self.source}


class InvalidOverride(ValueError):
    """An operator-supplied value was out of range or malformed."""


# --------------------------------------------------------------------------
# Bounds
#
# Ranges are wide enough for any real estate and narrow enough that a typo
# cannot silently produce a nonsense score. A rejected value is better than a
# 900-year confidentiality lifetime nobody notices in a report.
# --------------------------------------------------------------------------

LIMITS: dict[str, tuple[float, float, str]] = {
    "shelf_life_years": (0.0, 100.0,
                         "how long this asset's material must stay secret, or "
                         "a signature stay unforgeable, in years"),
    "migration_years": (0.0, 30.0,
                        "how long replacing this asset will take, in years"),
    "criticality": (0.05, 2.0,
                    "business criticality multiplier; 1.0 is an ordinary "
                    "production asset"),
}

VALID_SENSITIVITIES = tuple(config.SHELF_LIFE_BY_SENSITIVITY)

# Deployment constraints an operator can record. These change what the
# recommender may propose, not the risk arithmetic.
VALID_CONSTRAINTS = {
    "constrained-link": "Fixed-size or low-MTU link; large signatures may not fit",
    "fips-required": "FIPS-validated implementation required",
    "hardware-backed": "Key lives in an HSM or secure element",
    "long-lived-signature": "Signature must verify for many years after issue",
    "no-code-change": "Configuration change only; the code cannot be rebuilt",
    "third-party": "Owned by a vendor; migration depends on their timeline",
}


def _check_number(name: str, value: Any) -> float:
    low, high, meaning = LIMITS[name]
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise InvalidOverride(f"{name} must be a number ({meaning}); got {value!r}")
    if number != number or number in (float("inf"), float("-inf")):
        raise InvalidOverride(f"{name} must be a finite number; got {value!r}")
    if not (low <= number <= high):
        raise InvalidOverride(
            f"{name} must be between {low} and {high} — {meaning}. Got {number}.")
    return number


# --------------------------------------------------------------------------
# Asset identity
# --------------------------------------------------------------------------

_LINE_SUFFIX = re.compile(r":\d+$")

# Version of the identity below. Stored with every override saved from now on
# (app/store.py, schema v2) so a future change can migrate rather than orphan.
ASSET_KEY_VERSION = 3


def _container_state(finding) -> str:
    prov = (getattr(finding, "extra", None) or {}).get("container")
    if not prov:
        return ""
    eff = prov.get("effective")
    return "effective" if eff is True else ("historical" if eff is False else "unknown")


# --------------------------------------------------------------------------
# Versions 1 and 2, kept only to find overrides saved under them
#
# Both described rows of an older grouping, in which every certificate with
# the same key type shared one row. To know what such an override was set on,
# the old grouping is replayed over today's findings: the rows it would have
# produced, and the key each would have had. Everything below is frozen --
# it reproduces the past and must not follow later changes to normalisation.
# --------------------------------------------------------------------------

_V2_TEST_PATH = re.compile(
    r"(^|/)(tests?|testing|testdata|test-data|fixtures?|spec|specs|examples?|"
    r"sample|samples|demo|demos|benchmarks?|docs?)(/|$)"
    r"|(^|/)test_[^/]*$"
    r"|_test\.(go|py|java|c|cc|cpp|js|ts)$"
    r"|\.(test|spec)\.(js|ts|jsx|tsx)$",
    re.IGNORECASE,
)
_V2_VENDORED_PATH = re.compile(
    r"(^|/)(vendor|third_party|thirdparty|external|node_modules|deps)(/|$)",
    re.IGNORECASE,
)
_V2_ENDPOINT_RULES = frozenset({"net.pqgroup", "net.unreachable", "net.ciphersuite"})


def _v2_location_order(location: str) -> tuple[int, str]:
    loc = location.replace("\\", "/")
    rank = 2 if _V2_TEST_PATH.search(loc) else 1 if _V2_VENDORED_PATH.search(loc) else 0
    return rank, location


def _v2_group(finding) -> tuple:
    scope = (f"{finding.rule_id}@{finding.primary_location}"
             if finding.rule_id in _V2_ENDPOINT_RULES else "")
    return (finding.algorithm or "", finding.asset_type or "", finding.mode or "",
            finding.padding or "", finding.key_size or 0, finding.scanner or "",
            finding.purpose or "", finding.assurance, _container_state(finding),
            scope)


def _legacy_keys(finding, location: str) -> tuple[str, str]:
    """The (version 1, version 2) keys of a row headed by ``location``."""
    base = (finding.algorithm or "", finding.asset_type or "",
            finding.purpose or "", finding.scanner or "",
            _LINE_SUFFIX.sub("", location))
    return tuple(hashlib.sha256("|".join(basis).encode()).hexdigest()[:20]
                 for basis in (base, ("v2", *base, str(finding.key_size or ""),
                                      finding.mode or "", finding.padding or "",
                                      _container_state(finding))))


def legacy_asset_key(finding) -> str:
    """The version 1 key: algorithm, asset type, purpose, scanner, location."""
    return _legacy_keys(finding, finding.primary_location or "")[0]


def _legacy_candidates(findings: list, overrides: dict) -> dict[str, list[int]]:
    """For each saved legacy key, the positions of every asset it covered."""
    rows: dict[tuple, list[int]] = {}
    for i, f in enumerate(findings):
        rows.setdefault(_v2_group(f), []).append(i)
    found: dict[str, list[int]] = {}
    for members in rows.values():
        headline = min((e.location for i in members for e in findings[i].evidence),
                       key=_v2_location_order, default="")
        for key in _legacy_keys(findings[members[0]], headline):
            if key in overrides:
                found.setdefault(key, []).extend(members)
    return found


def asset_key(finding) -> str:
    """A stable identity for an asset across rescans of the same estate.

    Included: everything that separates one inventory row from another
    (``normalize.group_key``), so two rows never share an override, and the
    primary location with any line number stripped. A certificate or private
    key identified by its content leaves the location out: it is the same
    asset after its file is moved or copied.

    Excluded: line numbers, evidence counts, risk scores, and the rule id
    unless the algorithm is unresolved and the rule is all there is.

    **What survives a rescan.** Edits that move the call site within its file,
    a changed Q-Day, a re-run with different sensors selected, and added or
    removed call sites *as long as the primary location stays the same*.

    **What does not.** Moving or renaming a file that holds anything but a
    readable certificate or key; changing the algorithm or its parameters at
    that site; resolving a previously unknown purpose; and a new call site in
    a file that sorts ahead of the current primary location (production before
    vendored before test, then by path), because that file becomes the primary
    location. The last is a known limitation, recorded in
    docs/research/LIMITATIONS.md: a location-free key would merge unrelated
    assets, which is worse than losing an override visibly.
    """
    from .engine.normalize import CONTENT_IDENTITY, group_key, identity

    location = ("" if identity(finding).startswith(CONTENT_IDENTITY)
                else _LINE_SUFFIX.sub("", finding.primary_location or ""))
    basis = "|".join(("v3", *map(str, group_key(finding)), location))
    return hashlib.sha256(basis.encode()).hexdigest()[:20]


def match_overrides(findings, overrides: dict) -> dict[int, tuple[str, "AssetOverride"]]:
    """Which saved override applies to each finding, by position.

    A current key matches directly. Failing that, an override saved under an
    older identity applies when the row it was set on is exactly one asset
    today. Where that row has since been told apart into several, it applies
    to none of them -- see ``unresolved_overrides``. Returns
    ``{index: (key, override)}``.
    """
    if not overrides:
        return {}
    findings = list(findings)
    out: dict[int, tuple[str, AssetOverride]] = {}
    for key, members in _legacy_candidates(findings, overrides).items():
        if len(members) == 1:
            out[members[0]] = (key, overrides[key])
    for i, f in enumerate(findings):
        key = asset_key(f)
        if key in overrides:
            out[i] = (key, overrides[key])
    return out


def unresolved_overrides(findings, overrides: dict) -> list[dict[str, Any]]:
    """Saved overrides whose asset is now several, awaiting a decision.

    An operator once gave one row a 25-year lifetime; that row is now 28
    certificates. Applying the number to all of them, or to the first, would
    be this tool guessing what the operator meant, and dropping it would lose
    the only data in the database a person typed. So it is kept, not applied,
    and listed with the assets it might belong to. An asset the operator has
    since given its own override is no longer a candidate, and an override
    with no candidates left is settled.
    """
    if not overrides:
        return []
    findings = list(findings)
    out = []
    for key, members in sorted(_legacy_candidates(findings, overrides).items()):
        if len(members) < 2:
            continue
        keys = [k for k in (asset_key(findings[i]) for i in members)
                if k not in overrides]
        if keys:
            out.append({
                "override_key": key,
                "override": overrides[key].to_dict(),
                "candidates": sorted(keys),
                "reason": (f"saved when {len(members)} of today's assets were one "
                           f"row; it is not applied to any of them until someone "
                           f"says which it was meant for"),
            })
    return out


def rescore(findings: list, qday, overrides: Optional[dict] = None,
            profile: Optional[str] = None,
            sensitivity: Optional[str] = None) -> int:
    """Score and recommend every finding under one scenario, in place.

    The single path every rescoring caller uses -- a scan, a Q-Day change, the
    console's first paint, a persisted assessment -- so the score, its factors,
    the Mosca record and the recommendation's exposure explanation always
    describe the same scenario. Before this existed, three of those callers
    rescored without recomputing the recommendation, and one of them without
    the operator's overrides.

    ``sensitivity``, if given, is the estate-wide default applied to every
    asset whose operator has not set one. Returns the number of findings an
    override was applied to, and sorts ``findings`` by descending risk.
    """
    from .engine import recommend as R
    from .engine import risk
    from .engine.normalize import criticality_for

    overrides = overrides or {}
    profile = profile or R.PROFILE_GENERAL
    matched = match_overrides(findings, overrides)
    undecided = {k: u["override_key"] for u in unresolved_overrides(findings, overrides)
                 for k in u["candidates"]}
    applied = 0
    for i, f in enumerate(findings):
        key, override = matched.get(i, ("", None))
        if sensitivity and not (override and override.sensitivity):
            f.sensitivity = sensitivity
        f.extra["asset_key"] = asset_key(f)
        if key:
            f.extra["override_key"] = key
            applied += 1
        else:
            f.extra.pop("override_key", None)
        if f.extra["asset_key"] in undecided:
            f.extra["override_unresolved"] = undecided[f.extra["asset_key"]]
        else:
            f.extra.pop("override_unresolved", None)
        risk.score_finding(f, qday, criticality=criticality_for(f),
                           override=override)
        rec = R.recommend(f, profile)
        if rec:
            rec = R.enrich(f, rec, getattr(override, "constraints", None))
        f.recommendation = rec.to_dict() if rec else None
    findings.sort(key=lambda f: (-f.risk_score, f.id))
    return applied


# --------------------------------------------------------------------------
# The override itself
# --------------------------------------------------------------------------

@dataclass
class AssetOverride:
    """Operator-supplied inputs for one asset. Any field may be unset."""

    asset_key: str
    shelf_life_years: Optional[float] = None
    migration_years: Optional[float] = None
    criticality: Optional[float] = None
    sensitivity: Optional[str] = None
    constraints: list[str] = field(default_factory=list)
    note: str = ""
    updated_at: float = 0.0

    @property
    def is_empty(self) -> bool:
        return not any((self.shelf_life_years is not None,
                        self.migration_years is not None,
                        self.criticality is not None,
                        self.sensitivity, self.constraints, self.note))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def parse(cls, key: str, payload: dict[str, Any]) -> "AssetOverride":
        """Build an override from untrusted input, refusing bad values.

        Rejecting is the point. A silently clamped value produces a score the
        operator did not ask for and cannot account for.
        """
        if not isinstance(payload, dict):
            raise InvalidOverride("override payload must be an object")

        unknown = set(payload) - {
            "shelf_life_years", "migration_years", "criticality",
            "sensitivity", "constraints", "note"}
        if unknown:
            raise InvalidOverride(
                f"unknown override field(s): {', '.join(sorted(unknown))}")

        out = cls(asset_key=key)

        for name in ("shelf_life_years", "migration_years", "criticality"):
            value = payload.get(name)
            if value is not None and value != "":
                setattr(out, name, _check_number(name, value))

        sensitivity = payload.get("sensitivity")
        if sensitivity:
            if sensitivity not in VALID_SENSITIVITIES:
                raise InvalidOverride(
                    f"sensitivity must be one of {', '.join(VALID_SENSITIVITIES)}; "
                    f"got {sensitivity!r}")
            out.sensitivity = sensitivity

        constraints = payload.get("constraints") or []
        if constraints:
            if not isinstance(constraints, list):
                raise InvalidOverride("constraints must be a list")
            bad = [c for c in constraints if c not in VALID_CONSTRAINTS]
            if bad:
                raise InvalidOverride(
                    f"unknown constraint(s): {', '.join(map(str, bad))}. "
                    f"Valid: {', '.join(sorted(VALID_CONSTRAINTS))}")
            out.constraints = list(dict.fromkeys(constraints))

        note = payload.get("note") or ""
        if len(str(note)) > 2000:
            raise InvalidOverride("note must be 2000 characters or fewer")
        out.note = str(note)

        return out


def describe_inputs() -> dict[str, Any]:
    """The editable inputs and their bounds, for the console to render."""
    return {
        "limits": {name: {"min": low, "max": high, "meaning": meaning}
                   for name, (low, high, meaning) in LIMITS.items()},
        "sensitivities": {name: config.SHELF_LIFE_BY_SENSITIVITY[name]
                          for name in VALID_SENSITIVITIES},
        "constraints": dict(VALID_CONSTRAINTS),
        "provenance": {name: {"label": PROVENANCE_LABEL[name],
                              "description": PROVENANCE_DESCRIPTION[name]}
                       for name in PROVENANCE_ORDER},
    }
