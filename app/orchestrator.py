"""Scan orchestration: run every sensor over a target and assemble the result.

Sensors are deliberately independent. One failing must never take the scan
down -- a malformed binary or an unreachable host is a normal condition in a
real estate, not an error, and an inventory tool that stops on the first odd
file is useless.
"""

from __future__ import annotations

import logging
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from . import assessment as A
from . import completeness, config, fspolicy, netpolicy, remote
from .container import ArchiveLimits, ContainerError
from .engine import correlate, normalize, recommend, risk
from .fspolicy import FsPolicy, PathRefused
from .models import Finding, ScanResult, ScanTarget
from .netpolicy import NetPolicy
from .scanners import binary, certs, configs, container, deps, network, source

log = logging.getLogger(__name__)

# name -> (callable, weight for progress reporting, human label)
SENSORS: dict[str, tuple[Callable, int, str]] = {
    "source": (source.scan, 40, "Scanning source code"),
    "dependency": (deps.scan, 5, "Reading dependency manifests"),
    "certificate": (certs.scan, 10, "Parsing certificates and key material"),
    "config": (configs.scan, 5, "Reading cryptographic configuration"),
    "binary": (binary.scan, 20, "Analysing binaries"),
}

DEFAULT_SENSORS = list(SENSORS)

# Sensors that can report their own inner progress.
_SUB_PROGRESS = {"source", "binary"}


class InvalidSensor(ValueError):
    """A requested sensor name is not one this tool has. Operator-facing."""


def validate_sensors(sensors: Optional[Iterable[str]]) -> list[str]:
    """Return the requested sensors, or raise naming every unknown one.

    Unknown names used to be dropped silently, so a typo ran nothing and
    produced a complete-looking empty scan.
    """
    if sensors is None:
        return list(DEFAULT_SENSORS)
    chosen = [s.strip() for s in sensors if s and s.strip()]
    bad = [s for s in chosen if s not in SENSORS]
    if bad:
        raise InvalidSensor(
            f"unknown sensor(s): {', '.join(bad)}. "
            f"Valid: {', '.join(DEFAULT_SENSORS)}")
    if not chosen:
        raise InvalidSensor("no sensors selected")
    return list(dict.fromkeys(chosen))


def _merge_stats(stats: dict[str, Any], sstats: dict[str, Any]) -> None:
    """Fold one sensor's stats in without overwriting the shared blocks."""
    for key, value in sstats.items():
        if key in ("coverage", "sensors_unavailable") and isinstance(value, dict):
            stats.setdefault(key, {}).update(value)
        else:
            stats[key] = value


def _finish(raw: list[Finding], result: ScanResult, stats: dict[str, Any],
            profile: str, qday, progress) -> list[Finding]:
    """The half of a scan that is the same whatever produced the findings.

    Normalise, correlate, score, recommend. Shared by the directory and the
    image entry points so a container finding travels exactly the same path as
    one from a source tree -- there is no second pipeline to drift.
    """
    if progress:
        progress(80, "Normalising cryptographic assets", "")
    assets = normalize.normalize(raw)

    if progress:
        progress(84, "Correlating evidence across sensors", "")
    # Correlation runs before scoring and changes nothing it scores: it links
    # findings and records why, leaving every assurance and confidence value
    # exactly as the detector set it.
    links = correlate.correlate(assets)
    stats["correlation"] = correlate.summary(links)
    stats["logical_assets"] = [a.to_dict() for a in links]

    if progress:
        progress(88, "Scoring quantum risk", "")
    # Operator overrides outlive scans, so a rescan of an estate somebody has
    # already assessed keeps their numbers instead of reverting to defaults.
    try:
        from . import store
        overrides = store.list_overrides()
    except Exception as exc:                # a scan must not fail on this...
        overrides = {}
        # ...but it must not hide it either: reviewed inputs were not applied.
        stats["overrides_unavailable"] = f"{type(exc).__name__}: {exc}"
        log.exception("could not load operator overrides")

    # Scoring and recommending go through the one function every rescoring
    # path uses, so a scan, a Q-Day change and a page load cannot disagree.
    if progress:
        progress(90, "Scoring quantum risk and selecting migration targets", "")
    stats["overrides_applied"] = A.rescore(
        assets, qday or risk.QDayModel(), overrides, profile=profile)
    unresolved = A.unresolved_overrides(assets, overrides)
    if unresolved:
        stats["overrides_unresolved"] = unresolved
    stats["asset_key_version"] = A.ASSET_KEY_VERSION
    stats["profile"] = profile

    _tag_evidence_domain(assets)
    result.findings = assets
    result.stats = stats
    return assets


# --------------------------------------------------------------------------
# Evidence domains
#
# A finding from a repository and a finding from a live handshake are
# different kinds of claim. The first says what code or configuration
# *contains*; the second says what a running service *negotiated*. Every
# finding is labelled with which one it is, so neither the console, the
# report nor the CBOM can present one as the other.
# --------------------------------------------------------------------------

DOMAIN_REPOSITORY = "repository"
DOMAIN_RUNTIME = "runtime"
DOMAIN_IMAGE = "image"

DOMAIN_MEANING = {
    DOMAIN_REPOSITORY: ("static evidence read from files in the scanned tree: what "
                        "the code, configuration and artefacts contain, not what "
                        "any running system negotiates"),
    DOMAIN_RUNTIME: ("network evidence from a live TLS handshake with an endpoint "
                     "the operator named: what that endpoint negotiated with this "
                     "probe, not what any repository contains"),
    DOMAIN_IMAGE: "static evidence read from the layers of a container image archive",
}


def _tag_evidence_domain(assets: list[Finding]) -> None:
    for f in assets:
        if f.scanner == "network":
            domain = DOMAIN_RUNTIME
        elif f.scanner.split("/", 1)[0] == "container":
            domain = DOMAIN_IMAGE
        else:
            domain = DOMAIN_REPOSITORY
        f.extra["evidence_domain"] = domain


def _domain_counts(assets: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in assets:
        d = (f.extra or {}).get("evidence_domain", DOMAIN_REPOSITORY)
        out[d] = out.get(d, 0) + 1
    return out


def _association(endpoints: list[str], stats: dict[str, Any]) -> dict[str, Any]:
    """Record that the operator put repository and endpoint evidence together.

    The association is the operator's statement, not the tool's finding. It
    links nothing: the only repository-to-endpoint links are the ones
    correlation makes on an identical public key, counted here separately.
    """
    by_basis = (stats.get("correlation") or {}).get("by_basis") or {}
    return {
        "endpoints": list(endpoints),
        "basis": "operator-asserted",
        "verified_deployment": False,
        "key_matches": int(by_basis.get("key", 0)),
        "note": ("The operator associated these endpoints with this scan. The tool "
                 "has not verified that the scanned code is what these endpoints "
                 "run; repository and runtime findings are reported separately, "
                 "and are linked only where an identical public key was found in "
                 "both."),
    }


def scan_target(
    path: str | Path,
    label: str = "",
    endpoints: Optional[list[str]] = None,
    sensors: Optional[Iterable[str]] = None,
    profile: str = recommend.PROFILE_GENERAL,
    qday: Optional[risk.QDayModel] = None,
    max_files: int = 0,
    progress: Optional[Callable[[int, str], None]] = None,
    time_budget: Optional[float] = None,
    net_policy: Optional[NetPolicy] = None,
) -> ScanResult:
    """Run the selected sensors over one target and return a scored result.

    The scan root is vetted before any sensor runs -- a bad target fails loudly
    at the start rather than producing a thin result that reads like a clean
    estate. A wall-clock budget bounds the whole run; when it expires the scan
    ends cleanly and says so rather than being killed, because a partial
    inventory the operator knows is partial is useful and one they do not is
    dangerous.
    """
    root = fspolicy.resolve_root(path)
    base, only = fspolicy.scan_base(root)
    chosen = validate_sensors(sensors)

    budget = time_budget if time_budget is not None else config.SCAN_TIME_BUDGET
    fs = FsPolicy(
        root=base, only=only,
        deadline=(time.monotonic() + budget) if budget else None,
        max_entries=config.MAX_ENTRIES,
    )

    target = ScanTarget(kind="repository", value=str(root), label=label or root.name)
    result = ScanResult(target=target)

    raw: list[Finding] = []
    stats: dict[str, Any] = {
        "sensors_run": [], "sensor_errors": {},
        "scan_root": str(root),
        "time_budget_seconds": budget,
    }
    if only:
        stats["single_file"] = only

    total_weight = sum(SENSORS[s][1] for s in chosen) + (12 if endpoints else 0)
    done_weight = 0

    def report(label_text: str, detail: str = "") -> None:
        if progress:
            pct = 5 + int(70 * done_weight / max(total_weight, 1))
            progress(min(pct, 75), label_text, detail)

    def sub_reporter(phase: str, weight: int):
        """Advance within one sensor's slice of the bar, not just between them."""
        def cb(done: int, total: int, noun: str = "items") -> None:
            if not progress or not total:
                return
            frac = min(1.0, done / total)
            pct = 5 + int(70 * (done_weight + weight * frac) / max(total_weight, 1))
            progress(min(pct, 75),
                     phase, f"{done:,} of {total:,} {noun}")
        return cb

    for name in chosen:
        fn, weight, phase = SENSORS[name]
        if fs.expired():
            stats["sensors_skipped"] = stats.get("sensors_skipped", [])
            stats["sensors_skipped"].append(name)
            done_weight += weight
            continue
        report(phase)
        try:
            kwargs: dict[str, Any] = {"policy": fs}
            if max_files:
                kwargs["max_files"] = max_files
            if name in _SUB_PROGRESS:
                kwargs["on_progress"] = sub_reporter(phase, weight)
            found, sstats = fn(base, **kwargs)
            raw.extend(found)
            _merge_stats(stats, sstats)
            if name not in (stats.get("sensors_unavailable") or {}):
                stats["sensors_run"].append(name)
        except Exception as exc:
            # The message reaches the operator; the traceback goes to the log.
            # A sensor failing is a normal condition in a real estate, but a
            # silent one would mean reporting an incomplete estate as complete.
            stats["sensor_errors"][name] = f"{type(exc).__name__}: {exc}"
            log.exception("sensor %s failed on %s", name, root)
        done_weight += weight

    if endpoints:
        report("Probing live TLS endpoints")

        def net_progress(i: int, n: int, label_text: str) -> None:
            if progress and n:
                pct = 5 + int(70 * (done_weight + 12 * i / n) / max(total_weight, 1))
                progress(min(pct, 75), "Probing live TLS endpoints",
                         f"{i + 1} of {n} · {label_text}")
        try:
            found, sstats = network.scan(endpoints, policy=net_policy,
                                         on_progress=net_progress)
            raw.extend(found)
            _merge_stats(stats, sstats)
            if sstats.get("endpoints_probed"):
                stats["sensors_run"].append("network")
        except Exception as exc:
            stats["sensor_errors"]["network"] = f"{type(exc).__name__}: {exc}"
            log.exception("network sensor failed")
        done_weight += 12

    certs.identify_inline(raw, base)
    assets = _finish(raw, result, stats, profile, qday, progress)
    result.stats["raw_hits"] = len(raw)
    result.stats["filesystem_policy"] = fs.report()

    # One explicit block the CLI, the UI, the report and the CBOM all read,
    # defined in app/completeness.py, rather than each of them re-deriving
    # "was this scan complete?" differently.
    requested = list(chosen) + (["network"] if endpoints else [])
    result.stats["scan_request"] = {
        "target_kind": "directory", "sensors": list(chosen),
        "endpoints": list(endpoints or []), "profile": profile,
        "max_files": max_files or None, "time_budget_seconds": budget,
    }
    result.stats["evidence_domains"] = _domain_counts(assets)
    if endpoints:
        result.stats["endpoint_association"] = _association(list(endpoints),
                                                            result.stats)
    completeness.apply(result.stats, requested)

    result.finished_at = time.time()
    return result


# --------------------------------------------------------------------------
# Remote GitHub repositories
#
# Acquisition is app/remote.py's job; this only turns its snapshot into an
# ordinary scan root and gives the result its real provenance. The scan
# itself is scan_target, unchanged, so a remote repository travels the same
# sensors, normalisation, correlation, scoring and export as a local one.
# --------------------------------------------------------------------------

def _scrub(obj: Any, prefixes: list[str], replacement: str) -> Any:
    """Replace a temporary root in every string of a stats tree.

    The snapshot directory is deleted when the scan ends, so a path into it
    is both meaningless and a small information leak about the host.
    """
    if isinstance(obj, str):
        for p in prefixes:
            if p and p in obj:
                obj = obj.replace(p, replacement)
        return obj
    if isinstance(obj, list):
        return [_scrub(v, prefixes, replacement) for v in obj]
    if isinstance(obj, dict):
        return {k: _scrub(v, prefixes, replacement) for k, v in obj.items()}
    return obj


def scan_github(
    url: str,
    ref: str = "",
    label: str = "",
    endpoints: Optional[list[str]] = None,
    sensors: Optional[Iterable[str]] = None,
    profile: str = recommend.PROFILE_GENERAL,
    qday: Optional[risk.QDayModel] = None,
    max_files: int = 0,
    progress: Optional[Callable[[int, str], None]] = None,
    time_budget: Optional[float] = None,
    net_policy: Optional[NetPolicy] = None,
    transport: Optional[remote.Transport] = None,
    limits: Optional[remote.RemoteLimits] = None,
) -> ScanResult:
    """Scan one exact commit of a public GitHub repository.

    Raises :class:`remote.RemoteError` when the repository cannot be
    acquired; that is an operator-facing refusal, not an empty result.
    """
    repo_ref = remote.parse_repo_url(url, ref)
    chosen = validate_sensors(sensors)
    fetch_pct = {"Resolving repository revision": 3,
                 "Downloading repository snapshot": 8,
                 "Extracting snapshot": 15}

    def fetch_progress(phase: str, detail: str = "") -> None:
        if progress:
            progress(fetch_pct.get(phase, 5), phase, detail)

    def scan_progress(pct: int, phase: str, detail: str = "") -> None:
        if progress:
            progress(18 + int(pct * 0.8), phase, detail)

    # The scan's duration covers acquisition too; a remote scan that reports
    # only its sensor time understates what it cost to produce.
    started_at = time.time()
    with remote.checkout(repo_ref, transport=transport, limits=limits,
                         progress=fetch_progress) as snap:
        result = scan_target(
            snap.root, label=label or f"{snap.resolution.owner}/{snap.resolution.repo}",
            endpoints=endpoints, sensors=chosen, profile=profile, qday=qday,
            max_files=max_files, progress=scan_progress, time_budget=time_budget,
            net_policy=net_policy)
        temp_roots = sorted({str(snap.root), str(snap.root.resolve()),
                             str(snap.root.parent), str(snap.root.parent.resolve())},
                            key=len, reverse=True)
        provenance = snap.provenance()
        extraction = snap.extract

    commit = provenance["commit"]
    cite = f"{provenance['url']}@{commit}"
    result.target = ScanTarget(kind="github", value=provenance["url"],
                               label=result.target.label)
    result.started_at = started_at
    stats = _scrub(result.stats, temp_roots, cite)
    stats["scan_root"] = cite
    stats["target_kind"] = "github"
    stats["repository"] = provenance

    # The snapshot's own coverage: what the extraction policy excluded by
    # design, and what it could not write. Read by completeness like any
    # sensor's coverage record.
    cov = stats.setdefault("coverage", {}).setdefault(
        "repository", completeness.new_coverage())
    for reason, n in extraction.excluded.items():
        completeness.count(cov, "excluded", reason, n)
    for reason, n in extraction.not_inspected.items():
        completeness.count(cov, "not_inspected", reason, n)
    if extraction.submodules_declared:
        completeness.count(cov, "excluded", "git submodule, not followed by policy",
                           extraction.submodules_declared)
    if extraction.truncated:
        stats["repository_incomplete"] = (
            f"repository snapshot truncated: {extraction.truncated}")

    req = stats.get("scan_request") or {}
    req.update({"target_kind": "github", "repository_url": provenance["url"],
                "requested_ref": repo_ref.ref or None, "resolved_commit": commit})
    stats["scan_request"] = req
    for f in result.findings:
        f.extra["provenance"] = (
            {"repository": provenance["url"], "commit": commit}
            if f.extra.get("evidence_domain") == DOMAIN_REPOSITORY else
            {"endpoint": f.primary_location})
        # Locations are already repository-relative; the scrub is for any
        # sensor that put an absolute path into free text.
        f.title = _scrub(f.title, temp_roots, cite)
        f.detail = _scrub(f.detail, temp_roots, cite)
        f.extra = _scrub(f.extra, temp_roots, cite)
        for e in f.evidence:
            e.location = _scrub(e.location, temp_roots, "").lstrip("/")
            e.snippet = _scrub(e.snippet, temp_roots, cite)
            e.context = _scrub(e.context, temp_roots, cite)
    result.stats = stats
    completeness.apply(stats, (stats.get("completeness") or {}).get("requested")
                       or list(chosen))
    return result


# --------------------------------------------------------------------------
# Live endpoints as a target in their own right
# --------------------------------------------------------------------------

class EndpointTargetError(ValueError):
    """The endpoint list cannot be scanned as given. Operator-facing."""


def validate_endpoints(endpoints: Optional[Iterable[str]]) -> list[str]:
    """Check the syntax of an endpoint list without resolving anything.

    HTTPS URLs and ``host:port`` are accepted; a URL's path is ignored, since
    the probe is a TLS handshake and never fetches a page or follows a link.
    """
    cleaned = [e.strip() for e in (endpoints or []) if e and e.strip()]
    if not cleaned:
        raise EndpointTargetError("Name at least one endpoint, as https://host or "
                                  "host:port.")
    for e in cleaned:
        if "://" in e:
            scheme = e.split("://", 1)[0].lower()
            if scheme not in ("https", "tls"):
                raise EndpointTargetError(
                    f"{e}: only https:// URLs or host:port are accepted for a live "
                    f"endpoint; {scheme}:// is not a TLS service this tool probes.")
        try:
            netpolicy.parse_destination(e)
        except netpolicy.DestinationRefused as exc:
            raise EndpointTargetError(f"{e}: {exc}")
    return list(dict.fromkeys(cleaned))


def scan_endpoints(
    endpoints: list[str],
    label: str = "",
    profile: str = recommend.PROFILE_GENERAL,
    qday: Optional[risk.QDayModel] = None,
    progress: Optional[Callable[[int, str], None]] = None,
    net_policy: Optional[NetPolicy] = None,
) -> ScanResult:
    """Inspect explicitly named TLS endpoints, with no directory involved.

    Runs the network sensor alone under the same destination policy a
    directory scan's endpoint probe uses, then the shared pipeline. Nothing
    is crawled and no port other than the one named is touched.
    """
    cleaned = validate_endpoints(endpoints)
    canonical = []
    for e in cleaned:
        host, port = netpolicy.parse_destination(e)
        canonical.append(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
    canonical = sorted(dict.fromkeys(canonical))

    target = ScanTarget(kind="endpoint", value=", ".join(canonical),
                        label=label or (canonical[0] if len(canonical) == 1
                                        else f"{len(canonical)} endpoints"))
    result = ScanResult(target=target)
    stats: dict[str, Any] = {
        "sensors_run": [], "sensor_errors": {},
        "scan_root": None, "target_kind": "endpoint",
        "time_budget_seconds": None,
    }

    def net_progress(i: int, n: int, label_text: str) -> None:
        if progress and n:
            progress(5 + int(70 * i / n), "Probing live TLS endpoints",
                     f"{i + 1} of {n} · {label_text}")

    raw: list[Finding] = []
    if progress:
        progress(3, "Probing live TLS endpoints", "vetting destinations")
    try:
        found, sstats = network.scan(cleaned, policy=net_policy,
                                     on_progress=net_progress)
        raw.extend(found)
        _merge_stats(stats, sstats)
        if sstats.get("endpoints_probed"):
            stats["sensors_run"].append("network")
    except Exception as exc:
        stats["sensor_errors"]["network"] = f"{type(exc).__name__}: {exc}"
        log.exception("network sensor failed")

    assets = _finish(raw, result, stats, profile, qday, progress)
    for f in assets:
        f.extra["provenance"] = {"endpoint": f.primary_location}
    result.stats["raw_hits"] = len(raw)
    result.stats["evidence_domains"] = _domain_counts(assets)
    result.stats["scan_request"] = {
        "target_kind": "endpoint", "sensors": ["network"],
        "endpoints": cleaned, "profile": profile,
    }
    completeness.apply(result.stats, ["network"])
    result.finished_at = time.time()
    return result


# --------------------------------------------------------------------------
# Container images
#
# An image archive is not a directory and is deliberately not treated as one.
# A directory scan walks a filesystem the operator already has; an image scan
# reads an untrusted archive, resolves a manifest, replays layers and has to
# decide which of several images was meant. Disguising the second as the first
# would mean either lying about the target kind or quietly extracting the
# archive somewhere, and we do neither.
# --------------------------------------------------------------------------

def inspect_image(archive_path: str | Path) -> dict[str, Any]:
    """Describe an archive without scanning it, for the console's picker."""
    from . import container as container_mod
    return container_mod.inspect(archive_path)


def scan_image(
    archive_path: str | Path,
    image: str = "",
    label: str = "",
    profile: str = recommend.PROFILE_GENERAL,
    qday: Optional[risk.QDayModel] = None,
    progress: Optional[Callable[[int, str], None]] = None,
    time_budget: Optional[float] = None,
    limits: Optional[ArchiveLimits] = None,
) -> ScanResult:
    """Scan one image inside one local container archive.

    Runs the container sensor, then the same normalise -> correlate -> score ->
    recommend pipeline a directory scan runs, so a container finding reaches
    the CBOM by the identical route.
    """
    path = Path(archive_path).expanduser().resolve()
    if not path.exists():
        raise PathRefused(f"Image archive not found: {path}")

    budget = time_budget if time_budget is not None else config.SCAN_TIME_BUDGET
    limits = limits or ArchiveLimits()
    if budget:
        limits.deadline = time.monotonic() + budget

    target = ScanTarget(kind="image", value=str(path),
                        label=label or (image or path.name))
    result = ScanResult(target=target)

    stats: dict[str, Any] = {
        "sensors_run": [], "sensor_errors": {},
        "scan_root": str(path),
        "time_budget_seconds": budget,
        "target_kind": "image",
    }

    def report(phase: str, pct: int, detail: str = "") -> None:
        if progress:
            progress(pct, phase, detail)

    def layer_progress(done: int, total: int, noun: str) -> None:
        if progress and total:
            pct = 5 + int(70 * done / total)
            progress(min(pct, 75), "Reading image layers",
                     f"{done} of {total} {noun}")

    raw: list[Finding] = []
    report("Opening image archive", 5)
    try:
        found, sstats = container.scan(path, image=image, limits=limits,
                                       on_progress=layer_progress)
        raw.extend(found)
        _merge_stats(stats, sstats)
        stats["sensors_run"].append("container")
    except ContainerError as exc:
        # An unreadable or ambiguous archive is the operator's problem to fix
        # and the message names what to do, so it is raised rather than
        # flattened into an empty result that reads like a clean image.
        raise
    except Exception as exc:
        stats["sensor_errors"]["container"] = f"{type(exc).__name__}: {exc}"
        log.exception("container sensor failed on %s", path)

    assets = _finish(raw, result, stats, profile, qday, progress)

    # Recount after normalisation. The sensor counts raw detections; the
    # inventory counts assets, and publishing one number labelled as the other
    # makes the CBOM's own totals disagree with each other.
    effective = sum(1 for f in assets
                    if (f.extra.get("container") or {}).get("effective", True))
    result.stats["container_findings_effective"] = effective
    result.stats["container_findings_historical"] = len(assets) - effective

    result.stats["raw_hits"] = len(raw)
    result.stats["evidence_domains"] = _domain_counts(assets)
    result.stats["scan_request"] = {
        "target_kind": "image", "image": image, "profile": profile,
        "time_budget_seconds": budget,
    }
    completeness.apply(result.stats, ["container"])

    result.finished_at = time.time()
    return result
