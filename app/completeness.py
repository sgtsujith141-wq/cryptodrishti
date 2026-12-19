"""What a scan's completeness claim means, defined once.

Every surface that says whether an inventory is complete -- the CLI, the API,
the console, the HTML report and the CBOM -- reads the block this module
builds. Before it existed each of them re-derived "complete" from a boolean
in the stats, and the CLI did not report it at all.

The three states
----------------

``COMPLETE``
    Every requested, supported artefact inside the declared scope was
    inspected within the configured limits. It says nothing about
    cryptography outside that scope: a complete scan of one repository is not
    evidence about any other repository, host or process, and it is not proof
    that static analysis found every use inside the repository either.

``PARTIAL``
    At least one requested, supported artefact was skipped, truncated,
    refused or failed: a sensor raised, the deadline or a budget was reached,
    a file was too large or unreadable, an endpoint did not answer, an archive
    member was refused. Absence of a finding is not evidence of absence.

``FAILED``
    No requested sensor or endpoint produced a usable result. There is no
    inventory to read.

Exclusions are different from incompleteness. A file with no supported
extension, a directory in the skip list, or a credential store the policy
never opens is *out of scope by design*. Those are counted and reported as
exclusions so the reader can see them, but they do not make a scan partial,
because nothing the scan claimed to inspect was left uninspected.
"""

from __future__ import annotations

from typing import Any, Iterable

COMPLETE = "COMPLETE"
PARTIAL = "PARTIAL"
FAILED = "FAILED"

STATES = (COMPLETE, PARTIAL, FAILED)

MEANING = {
    COMPLETE: ("Every requested, supported artefact in the declared scope was "
               "inspected within the configured limits. This is a statement "
               "about the declared scope only; it is not proof that all "
               "cryptography in the organisation, or even in this target, was "
               "found."),
    PARTIAL: ("At least one requested, supported artefact was skipped, "
              "truncated, refused or failed. Findings are real, but absence of "
              "a finding is not evidence of absence."),
    FAILED: "No requested sensor or endpoint produced a usable result.",
}

# Filesystem-policy skip reasons that are exclusions by design rather than
# incomplete inspection. Anything not listed here is treated as incomplete,
# so a new skip reason fails safe.
EXCLUSION_REASONS = frozenset({
    "credential store, never read",
    "synthetic or system filesystem",
    # The scan boundary is the declared scope. A symlink that leaves it points
    # at something the operator did not ask to scan.
    "symlink escaping the scan root",
    "directory symlink escaping the scan root",
    "path resolves outside the scan root",
})


def new_coverage() -> dict[str, dict[str, int]]:
    """A per-sensor coverage record. Sensors count into it as they walk."""
    return {"not_inspected": {}, "excluded": {}}


def count(cov: dict[str, dict[str, int]] | None, kind: str, reason: str,
          n: int = 1) -> None:
    """Add to a coverage record; tolerate ``None`` so callers need no guard."""
    if cov is None:
        return
    bucket = cov.setdefault(kind, {})
    bucket[reason] = bucket.get(reason, 0) + n


def assess(stats: dict[str, Any], requested: Iterable[str]) -> dict[str, Any]:
    """Build the completeness block from a scan's stats.

    ``requested`` names the sensors (and ``network`` when endpoints were
    given) the scan was asked to run. Reads only keys sensors and the
    orchestrator already write, so it can also be applied to a stored scan.
    """
    requested = list(requested)
    reasons: list[str] = []
    exclusions: dict[str, int] = {}

    errors = stats.get("sensor_errors") or {}
    for name, message in errors.items():
        reasons.append(f"sensor '{name}' failed: {message}")

    skipped = stats.get("sensors_skipped") or []
    if skipped:
        reasons.append(f"{len(skipped)} sensor(s) not run: time budget reached "
                       f"({', '.join(skipped)})")

    for name, note in (stats.get("sensors_unavailable") or {}).items():
        reasons.append(f"sensor '{name}' could not run: {note}")

    # Per-sensor truncation messages written by the sensors themselves.
    for key in sorted(k for k in stats if k.endswith("_incomplete")):
        if stats[key]:
            reasons.append(str(stats[key]))

    # Per-sensor coverage: supported artefacts that were not inspected.
    for sensor, cov in sorted((stats.get("coverage") or {}).items()):
        for reason, count in sorted((cov.get("not_inspected") or {}).items()):
            if count:
                reasons.append(f"{sensor}: {count} artefact(s) not inspected — {reason}")
        for reason, count in (cov.get("excluded") or {}).items():
            if count:
                exclusions[f"{sensor}: {reason}"] = count

    fs = stats.get("filesystem_policy") or {}
    if fs.get("incomplete"):
        reasons.append(str(fs["incomplete"]))
    for reason, count in (fs.get("skipped") or {}).items():
        if reason in EXCLUSION_REASONS:
            exclusions[reason] = exclusions.get(reason, 0) + count
        elif reason != "entry budget exhausted":     # already in `incomplete`
            reasons.append(f"{count} path(s) skipped: {reason}")

    refused = stats.get("endpoints_refused") or []
    if refused:
        reasons.append(f"{len(refused)} endpoint(s) refused by network policy")
    unreachable = stats.get("endpoints_unreachable") or []
    if unreachable:
        reasons.append(f"{len(unreachable)} endpoint(s) did not complete a TLS "
                       f"handshake: {', '.join(unreachable[:8])}")
    endpoint_errors = stats.get("endpoint_errors") or []
    if endpoint_errors:
        reasons.append(f"{len(endpoint_errors)} endpoint probe(s) failed: "
                       + "; ".join(f"{e.get('destination')}: {e.get('error')}"
                                   for e in endpoint_errors[:5]))

    archive = stats.get("container_archive_stats") or {}
    if archive.get("refused"):
        total = sum(archive["refused"].values())
        reasons.append(f"{total} archive member(s) refused by the archive policy")
    if archive.get("truncated"):
        reasons.append(f"image archive truncated: {archive['truncated']}")

    ran = set(stats.get("sensors_run") or [])
    usable = [s for s in requested if s in ran]
    if requested and not usable:
        state = FAILED
    elif reasons:
        state = PARTIAL
    else:
        state = COMPLETE

    # De-duplicate while keeping order: the same message can arrive from a
    # sensor's own flag and from the policy report.
    seen: set[str] = set()
    unique = [r for r in reasons if not (r in seen or seen.add(r))]

    return {
        "state": state,
        "meaning": MEANING[state],
        "reasons": unique,
        "exclusions": exclusions,
        "requested": requested,
        "completed": usable,
    }


def apply(stats: dict[str, Any], requested: Iterable[str]) -> dict[str, Any]:
    """Write the block into ``stats``, keeping the legacy fields in step."""
    block = assess(stats, requested)
    stats["completeness"] = block
    stats["complete"] = block["state"] == COMPLETE
    if block["reasons"]:
        stats["incomplete_reasons"] = list(block["reasons"])
    else:
        stats.pop("incomplete_reasons", None)
    return block


def state_of(stats: dict[str, Any]) -> str:
    """The state of a stored scan, including scans saved before this module.

    An old scan carries only the boolean. ``complete: false`` maps to
    PARTIAL; there was no way to record FAILED then.
    """
    block = stats.get("completeness")
    if isinstance(block, dict) and block.get("state") in STATES:
        return block["state"]
    return COMPLETE if stats.get("complete", True) else PARTIAL
