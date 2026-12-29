"""Normalisation: turn raw detector hits into cryptographic assets.

A scanner emits one hit per call site. That is the wrong unit for an
inventory. "RSA is used at 145 call sites across 89 files" is one asset with
145 occurrences, not 145 assets -- and a CBOM that lists it 145 times is not
an inventory, it is a log.

Grouping also makes the estate legible: an operator sees ~40 rows they can
reason about instead of 651 they cannot.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from typing import Iterable

from ..models import ASSET_LIBRARY, ASSET_MATERIAL, Evidence, Finding

# Paths that are not production code. A private key in a unit-test fixture is
# a real finding -- it should still appear in the inventory -- but it is not
# the same risk as one in a deployed service, and ranking it first makes the
# whole report look naive.
#
# Directory names are matched a word at a time -- `integration-tests`,
# `rustls-test`, `Acme.Tests` -- so that `attest`, `contest` and `latest`, which
# merely contain the letters, stay production code.
_TEST_DIR = re.compile(
    r"^(?:.*[-_. ])?(?:tests?|testing|testdata|testutils?|testsuites?|fixtures?|"
    r"examples?|samples?|demos?|bench(?:es|marks?)?|mocks?|e2e)(?:[-_. ].*)?$"
    r"|^(?:docs?|specs?)$"
    r"|^__(?:tests|mocks|fixtures|snapshots)__$"
    r"|^(?:.*-)?ci$|^fuzz(?:ing|ers?)?$|^bogo$",
    re.IGNORECASE)
# `UnitTests`, `CryptoSwiftTests`, `androidTest`, `testFixtures`, `TestUtils`.
# The capital is what marks the word, so this one is case-sensitive.
_TEST_DIR_CAMEL = re.compile(r"^.*[A-Za-z0-9]Tests?$|^[Tt]ests?[A-Z].*$")

_CODE = (r"(?:go|py|pyx|java|kt|kts|scala|groovy|c|cc|cpp|cxx|h|hpp|m|mm|js|mjs|cjs|jsx|"
         r"ts|mts|cts|tsx|rb|php|cs|rs|swift|dart|exs?|sh)")
_TEST_FILE = re.compile(
    r"^test[_-][^/]*$|^conftest\.py$|^tests?\." + _CODE + r"$"
    r"|(?<!self)[-_.](?:tests?|spec)\." + _CODE + r"$",
    re.IGNORECASE)
_TEST_FILE_CAMEL = re.compile(
    r"[A-Za-z0-9](?:Tests?|TestCase|TestBase|IT|ITCase)\.(?:java|kt|scala|groovy|cs|php)$"
    # Singular `Test` is left out for Swift: CryptoSwift's PrimeTest.swift is
    # the primality test its RSA key generation runs.
    r"|[A-Za-z0-9]Tests\.(?:swift|m|mm)$"
    r"|^Test[A-Z][^/]*\.(?:java|kt|scala|groovy|cs)$"
    r"|[A-Za-z0-9]Spec\.(?:groovy|scala|kt|swift|js|ts)$")

# Maven and Gradle put shipped code under src/main. Below it a directory is a
# Java package: `com/example`, `java/security/spec` and `org/acme/demo` are
# production names there, whatever they would mean elsewhere.
_JVM_PRODUCTION_ROOT = re.compile(r"(?:^|/)src/(?:\w+M|m)ain/", re.IGNORECASE)

_VENDORED_PATH = re.compile(
    r"(^|/)(vendor|third_party|thirdparty|external|node_modules|deps)(/|$)",
    re.IGNORECASE,
)


def _is_test_path(loc: str) -> bool:
    head, _, name = loc.rpartition("/")
    if _TEST_FILE.search(name) or _TEST_FILE_CAMEL.search(name):
        return True
    shipped = _JVM_PRODUCTION_ROOT.search(loc)
    if shipped:
        head = loc[:shipped.start()]
    return any(_TEST_DIR.match(d) or _TEST_DIR_CAMEL.match(d)
               for d in head.split("/") if d)


@lru_cache(maxsize=65536)
def path_class(location: str) -> str:
    """Classify a path as production, test or vendored code."""
    loc = location.replace("\\", "/")
    if _is_test_path(loc):
        return "test"
    if _VENDORED_PATH.search(loc):
        return "vendored"
    return "production"


# Business criticality multiplier applied to the risk score.
CRITICALITY = {
    "production": 1.0,
    "vendored": 0.75,   # real, but the fix is a dependency bump, not a rewrite
    "test": 0.40,       # inventory it, do not let it head the queue
}


def criticality_for(f: Finding) -> float:
    """Weight a finding by where its evidence actually lives.

    Uses the *best* (most production-like) location, so an algorithm used in
    both production and test code is scored as production.
    """
    if not f.evidence:
        return CRITICALITY["production"]
    classes = {path_class(e.location) for e in f.evidence}
    for kind in ("production", "vendored", "test"):
        if kind in classes:
            return CRITICALITY[kind]
    return CRITICALITY["production"]


# What kind of material a rule found. The three generic source rules and the
# key-file rule all resolve to algorithm "unknown", so the kind is the only
# thing that keeps a private key, a certificate and a password apart.
KIND_PRIVATE_KEY = "private-key"
KIND_CERTIFICATE = "certificate"
KIND_SECRET = "secret"

_MATERIAL_KIND = {
    "cert.x509": KIND_CERTIFICATE,
    "cert.privatekey": KIND_PRIVATE_KEY,
    "any.private.key.inline": KIND_PRIVATE_KEY,
    "any.certificate.inline": KIND_CERTIFICATE,
    "any.hardcoded.secret": KIND_SECRET,
}

# Identities that are a digest of the thing itself, and so do not depend on
# which file it was found in.
CONTENT_IDENTITY = ("cert-sha256:", "key-sha256:")

_ASSIGNED_NAME = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*[:=]")


def material_kind(f: Finding) -> str:
    """Private key, certificate, secret, or "" for anything else."""
    if f.rule_id in _MATERIAL_KIND:
        return _MATERIAL_KIND[f.rule_id]
    if f.asset_type == ASSET_MATERIAL:
        return str((f.extra or {}).get("material_type") or "material")
    return ""


def identity(f: Finding) -> str:
    """The distinct thing in the world this hit is about, or "".

    Empty means the resolved algorithm and its parameters *are* the identity:
    forty AES-256-GCM call sites are one migration item. For everything else
    something more specific is needed, taken in this order:

    * a certificate is itself, by the SHA-256 of the whole certificate, so one
      certificate at five paths is one asset and two certificates over one key
      are two;
    * a private key is itself, by the SHA-256 of its encoded block;
    * a secret is the name it is assigned to in the file that holds it. The
      value is deliberately not hashed: ids leave the tool in the CBOM, and a
      hash of a guessable secret can be tested offline;
    * material whose content was not available is one asset per file, the
      finest unit that is certainly stable when the file is edited;
    * a library is its name and version;
    * an algorithm nobody resolved is the rule that saw it. Two unknowns have
      nothing in common except that both are unknown.

    Stored on the finding by ``normalize`` and read back from there, so a
    saved asset keeps its identity when its evidence is reordered or trimmed.
    """
    extra = f.extra or {}
    if "identity" in extra:
        return extra["identity"]
    if f.rule_id in ("cert.x509", "net.cert") and extra.get("certificate_sha256"):
        return "cert-sha256:" + extra["certificate_sha256"]

    kind = material_kind(f)
    if kind:
        first = f.evidence[0] if f.evidence else None
        if first is None:
            return kind
        if kind == KIND_SECRET:
            named = _ASSIGNED_NAME.search(first.symbol or "")
            return f"secret:{first.location}:{named.group(1) if named else ''}"
        if first.artefact and f.rule_id != "cert.x509":
            return first.artefact
        return f"{kind}:{first.location}"

    if f.asset_type == ASSET_LIBRARY and f.rule_id != "dep.provides" and extra.get("library"):
        return f"library:{extra['library']}@{extra.get('version') or ''}"
    if f.algorithm == "unknown":
        return f"rule:{f.rule_id}"
    return ""


def group_key(f: Finding) -> tuple:
    """What makes two hits the same cryptographic asset.

    ``purpose`` is part of the identity, not a detail. RSA used for signing and
    RSA used for key transport are one algorithm and two migration items with
    two different replacements; merging them would reintroduce the exact defect
    the purpose model exists to prevent, and the merged row could only carry
    one recommendation, which would be wrong for half its evidence.

    ``assurance`` is part of it for the same reason in the other direction: a
    library that *can* do RSA and a call site that *does* must not collapse
    into one row whose evidence no longer says which is which.

    ``identity`` is what stops unlike things from merging because no detector
    could name an algorithm for either of them.
    """
    return (f.algorithm, f.asset_type, f.mode or "", f.padding or "",
            f.key_size or 0, f.scanner, f.purpose, f.assurance,
            _container_state(f), _endpoint_scope(f), identity(f))


def asset_id(f: Finding) -> str:
    """The published id of an asset: a digest of what it is, not of its hits."""
    basis = "|".join(str(x) for x in group_key(f))
    return hashlib.sha256(basis.encode()).hexdigest()[:16]


def _container_state(f: Finding) -> str:
    """Effective and historical image content are different assets.

    A key in the final filesystem and a key deleted by a later layer used to
    merge, and the merged row kept whichever provenance came first -- so a
    live key could be damped as historical, or a deleted one counted as live.
    """
    prov = (f.extra or {}).get("container")
    if not prov:
        return ""
    eff = prov.get("effective")
    return "effective" if eff is True else ("historical" if eff is False else "unknown")


# Network rules whose conclusion is about one endpoint. Two endpoints that
# both resolve to "unknown" key exchange may have reached that for different
# reasons ("declined every hybrid group" against "could not test"), and a
# merged row can only carry one title and one detail.
_ENDPOINT_SPECIFIC_RULES = frozenset({"net.pqgroup", "net.unreachable", "net.ciphersuite"})


def _endpoint_scope(f: Finding) -> str:
    if f.rule_id in _ENDPOINT_SPECIFIC_RULES and f.evidence:
        return f"{f.rule_id}@{f.evidence[0].location}"
    if f.rule_id == "net.cert":
        # One certificate served by two endpoints is one asset, unless it
        # verified on one and not on the other: a row can state one verdict.
        return f"trust:{(f.extra or {}).get('trust_verified')}"
    return ""


_CLASS_RANK = {"production": 0, "vendored": 1, "test": 2}


def _evidence_order(e: Evidence) -> tuple:
    """Production code first, then by position. Total over distinct evidence."""
    return (_CLASS_RANK[path_class(e.location)], e.location, e.line or 0,
            e.symbol or "", e.artefact, -e.confidence, e.technique,
            e.assurance, e.context, e.snippet)


def _hit_order(f: Finding) -> tuple:
    """A total order over raw hits, whatever order files or threads gave them.

    The first hit of a group supplies the asset's rule id, title and detail,
    so this order decides them: the production hit that sorts first by path
    and line. ``extra`` comes last to separate hits that differ in nothing
    else.
    """
    head = _evidence_order(f.evidence[0]) if f.evidence else (-1,)
    return (head, f.rule_id, f.algorithm, f.asset_type, f.scanner, f.purpose,
            f.mode or "", f.padding or "", f.key_size or 0, f.title, f.detail,
            json.dumps(f.extra, sort_keys=True, default=str))


def normalize(findings: Iterable[Finding]) -> list[Finding]:
    """Merge detector hits into distinct cryptographic assets.

    The result -- ids, titles, rule ids, evidence order and the order of the
    rows -- depends only on the set of hits, not on their arrival order.
    """
    grouped: dict[tuple, Finding] = {}
    sites: dict[tuple, set[tuple]] = {}
    rules: dict[tuple, set[str]] = {}

    for f in findings:
        f.evidence.sort(key=_evidence_order)

    for f in sorted(findings, key=_hit_order):
        key = group_key(f)
        rules.setdefault(key, set()).add(f.rule_id)
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = f
            sites[key] = {e.site for e in f.evidence}
            continue

        existing.absorb_evidence(f.evidence, sites[key])
        existing.confidence = max(existing.confidence, f.confidence)
        # The first hit that explains itself speaks for the asset.
        existing.detail = existing.detail or f.detail
        existing.purpose_evidence = existing.purpose_evidence or f.purpose_evidence

    out = [grouped[key] for key in sorted(grouped, key=lambda k: tuple(map(str, k)))]
    for key, f in grouped.items():
        f.id = asset_id(f)
        # Every rule that contributed, because the classical-defect floor is
        # taken over all of them rather than over whichever is shown.
        f.extra["rule_ids"] = sorted(r for r in rules[key] if r)
        f.extra["identity"] = identity(f)

    for f in out:
        # Evidence ordered so production code is what an operator sees first.
        f.evidence.sort(key=_evidence_order)
        counts: dict[str, int] = {}
        for e in f.evidence:
            k = path_class(e.location)
            counts[k] = counts.get(k, 0) + 1
        f.extra["path_breakdown"] = counts
        f.extra["files"] = len({e.location for e in f.evidence})
        f.extra["context"] = path_class(f.evidence[0].location) if f.evidence else "production"

        # Assurance is recomputed from the evidence that survived merging, and
        # the breakdown is kept so the UI and the report can say "used at 40
        # sites, and additionally reachable through two libraries" instead of
        # flattening both into one number.
        f.refresh_assurance()
        f.extra["assurance_breakdown"] = f.assurance_breakdown

        # Confidence is the strongest single piece of evidence, and nothing
        # more. An earlier version added 0.03 once a finding had five or more
        # sightings, which manufactured precision from repetition: forty copies
        # of the same regex firing is forty chances for the same rule to be
        # wrong in the same way, not independent corroboration. Blast radius
        # already enters the score through its own named term in the risk
        # engine, so the bump was also double-counting.
        f.confidence = max((e.confidence for e in f.evidence), default=f.confidence)

    return out
