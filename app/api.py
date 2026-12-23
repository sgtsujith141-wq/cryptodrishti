"""HTTP API and static console.

Scans run in a background thread so the console stays responsive and can show
progress; the alternative -- a synchronous request that blocks for thirty
seconds -- is unusable in a live demonstration.

Every route is local. The application makes no outbound network connections
except when a scan explicitly probes a host the operator named, or downloads
one commit of a public GitHub repository the operator named (app/remote.py).
"""

from __future__ import annotations

import json
import logging
import threading
import time
import traceback
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import (
    assessment, auth, cbom, completeness, config, container, fspolicy,
    netpolicy, orchestrator, remote, report, store,
)
from .assessment import AssetOverride, InvalidOverride
from .container import ContainerError
from . import schema_validation
from .engine import recommend, risk
from .fspolicy import PathRefused
from .knowledge import algorithms as K
from .models import ScanResult, ScanTarget

log = logging.getLogger(__name__)

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """Create directories and bring the database schema up to date.

    Replaces the deprecated ``on_event("startup")`` hook. Migrations are
    additive, so starting a new build against an old database keeps every scan
    and every operator override.
    """
    config.ensure_dirs()
    store.init()
    yield


app = FastAPI(title=config.PRODUCT_NAME, version=config.PRODUCT_VERSION,
              lifespan=_lifespan)

# In-flight scan progress, keyed by scan id.
_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()

# Scans that may run at once. Each is a thread pool over a filesystem walk;
# without this, N requests is N walks and the machine running the console is
# the thing that falls over.
_SCAN_SLOTS = threading.Semaphore(config.MAX_CONCURRENT_SCANS)


# --------------------------------------------------------------------------
# Access control
# --------------------------------------------------------------------------

@app.middleware("http")
async def _require_token(request: Request, call_next):
    """Gate every API route when an access token is configured.

    Silent when no token is set, which is the single-operator localhost case.
    ``run.py`` refuses to start on a non-loopback bind without one, so "no
    token" and "not reachable from the network" stay the same condition.
    """
    path = request.url.path
    if auth.configured_token() and path.startswith("/api") and not auth.path_is_open(path):
        supplied = auth.token_from_request(
            request.headers, request.cookies, request.query_params)
        if not auth.token_matches(supplied):
            return JSONResponse(
                {"detail": "Access token required. Open the console once as "
                           "/?token=YOUR_TOKEN, or send an Authorization: Bearer header."},
                status_code=401)
    return await call_next(request)


# --------------------------------------------------------------------------
# Request models
# --------------------------------------------------------------------------

class ScanRequest(BaseModel):
    # Required for a directory or an image; unused for a remote repository or
    # a standalone endpoint, which have no local path.
    path: str = Field("", max_length=4096)
    label: str = Field("", max_length=200)
    profile: str = recommend.PROFILE_GENERAL
    max_files: int = Field(0, ge=0, le=config.MAX_FILES)
    sensors: list[str] | None = None
    # Bounded at the schema so an oversized list is rejected before it reaches
    # the policy layer; the policy then vets each entry that survives.
    endpoints: list[str] = Field(default_factory=list, max_length=64)
    # A container archive is a different kind of target, not a directory with
    # an odd name, so it is selected explicitly rather than sniffed. `image`
    # names which manifest to read when the archive holds more than one.
    target_kind: Literal["directory", "image", "github", "endpoint"] = "directory"
    image: str = Field("", max_length=300)
    # A public GitHub repository and an optional branch, tag or commit. The
    # revision is resolved to an exact commit SHA before anything is fetched.
    repo_url: str = Field("", max_length=512)
    repo_ref: str = Field("", max_length=255)


class QDayRequest(BaseModel):
    scan_id: str
    earliest: int = config.QDAY_EARLIEST
    likely: int = config.QDAY_LIKELY      # the mode of the scenario, not its median
    latest: int = config.QDAY_LATEST
    basis: Literal["mode", "median"] = "mode"
    sensitivity: str = config.DEFAULT_SENSITIVITY
    # A slider drag fires many of these. Persisting each one writes the whole
    # scan back to disk for a value the operator is still moving, so the
    # default is to recompute without saving and persist only on release.
    persist: bool = False


# --------------------------------------------------------------------------
# Scan execution
# --------------------------------------------------------------------------

def _set_job(scan_id: str, **fields: Any) -> None:
    with _JOBS_LOCK:
        _JOBS.setdefault(scan_id, {}).update(fields)
        # Evict the oldest finished jobs. Without this the map is a slow leak
        # for a process that is expected to stay up across a whole working day.
        if len(_JOBS) > config.MAX_TRACKED_JOBS:
            finished = [k for k, v in _JOBS.items()
                        if v.get("state") in ("done", "error", "refused")]
            for k in finished[:len(_JOBS) - config.MAX_TRACKED_JOBS]:
                _JOBS.pop(k, None)


def _run_scan(scan_id: str, req: ScanRequest) -> None:
    acquired = _SCAN_SLOTS.acquire(timeout=1.0)
    if not acquired:
        _set_job(scan_id, state="refused", progress=0, phase="Refused",
                 error=(f"{config.MAX_CONCURRENT_SCANS} scans are already running. "
                        f"Wait for one to finish, or raise CD_MAX_CONCURRENT_SCANS."))
        return
    try:
        _set_job(scan_id, state="running", phase="Starting sensors", progress=3,
                 detail="", tick=0)

        # `tick` increments on every report. The console watches it to tell a
        # slow sensor apart from a stalled one, which a percentage alone cannot.
        counter = {"n": 0}

        def progress(pct: int, phase: str, detail: str = "") -> None:
            counter["n"] += 1
            _set_job(scan_id, progress=pct, phase=phase, detail=detail,
                     tick=counter["n"])

        if req.target_kind == "image":
            result = orchestrator.scan_image(
                req.path, image=req.image, label=req.label,
                profile=req.profile, progress=progress,
            )
        elif req.target_kind == "github":
            result = orchestrator.scan_github(
                req.repo_url, req.repo_ref, label=req.label,
                endpoints=req.endpoints, sensors=req.sensors,
                profile=req.profile, max_files=req.max_files, progress=progress,
            )
        elif req.target_kind == "endpoint":
            result = orchestrator.scan_endpoints(
                req.endpoints, label=req.label, profile=req.profile,
                progress=progress,
            )
        else:
            result = orchestrator.scan_target(
                req.path,
                label=req.label,
                endpoints=req.endpoints,
                sensors=req.sensors,
                profile=req.profile,
                max_files=req.max_files,
                progress=progress,
            )
        result.id = scan_id

        summary = risk.portfolio_summary(result.findings)
        store.save_scan(result, summary)

        _set_job(scan_id, state="done", progress=100, phase="Complete", detail="",
                 tick=counter["n"] + 1,
                 findings=len(result.findings), duration=round(result.duration, 2),
                 complete=result.stats.get("complete", True),
                 completeness=result.stats.get("completeness"),
                 warnings=_scan_warnings(result.stats))
    except (PathRefused, ContainerError, remote.RemoteError,
            orchestrator.EndpointTargetError) as exc:
        # A policy refusal or an unreadable archive is the operator's problem
        # to fix, and the message names what to do, so it is reported verbatim
        # rather than flattened into a generic error.
        _set_job(scan_id, state="error", error=str(exc), refused=True,
                 error_kind=getattr(exc, "kind", None))
    except Exception as exc:
        # The operator gets the error class, the message and a reference; the
        # traceback goes to the server log. Shipping internal paths and frames
        # to an HTTP client is an information leak with no operational value.
        ref = uuid.uuid4().hex[:8]
        log.exception("scan %s failed (ref %s)", scan_id, ref)
        _set_job(scan_id, state="error", error=f"{type(exc).__name__}: {exc}",
                 error_ref=ref,
                 hint="Full traceback is in the server log under this reference.")
    finally:
        _SCAN_SLOTS.release()


def _container_summary(stats: dict[str, Any]) -> dict[str, Any]:
    """Image provenance for the console, or {} for a directory scan."""
    if not stats.get("container_format"):
        return {}
    return {
        "format": stats.get("container_format"),
        "format_description": stats.get("container_format_description"),
        "image": stats.get("container_image"),
        "image_digest": stats.get("container_image_digest"),
        "platform": stats.get("container_platform"),
        "images_available": stats.get("container_images_available") or [],
        "layers": stats.get("container_layers"),
        "files_analysed": stats.get("container_files_analysed"),
        "findings_effective": stats.get("container_findings_effective"),
        "findings_historical": stats.get("container_findings_historical"),
        "archive": stats.get("container_archive_stats") or {},
    }


def _provenance_summary(stats: dict[str, Any]) -> dict[str, Any]:
    """Where the evidence came from: repository revision, endpoints, domains."""
    out: dict[str, Any] = {}
    repo = stats.get("repository")
    if repo:
        out["repository"] = {k: repo.get(k) for k in (
            "provider", "url", "owner", "repository", "requested_ref", "ref_type",
            "commit", "archive_sha256", "archive_bytes", "fetched_at")}
        out["repository"]["files_extracted"] = (repo.get("extraction") or {}).get(
            "files_extracted")
    if stats.get("endpoint_summaries") is not None:
        out["endpoints"] = stats.get("endpoint_summaries") or []
    if stats.get("endpoint_association"):
        out["association"] = stats["endpoint_association"]
    if stats.get("evidence_domains"):
        out["evidence_domains"] = stats["evidence_domains"]
        out["domain_meaning"] = {k: orchestrator.DOMAIN_MEANING[k]
                                 for k in stats["evidence_domains"]
                                 if k in orchestrator.DOMAIN_MEANING}
    return out


def _scan_warnings(stats: dict[str, Any]) -> list[str]:
    """Everything the operator must know before trusting this inventory.

    A scan that silently declined to read part of the tree, skipped a sensor or
    refused an endpoint has produced a partial estate. Reporting it as complete
    is the most damaging thing this tool could do, so the warnings travel with
    the result rather than being left in the stats for someone to find.
    """
    out: list[str] = list(stats.get("incomplete_reasons") or [])
    assoc = stats.get("endpoint_association")
    if assoc:
        out.append("endpoints were associated with this scan by the operator; the "
                   "tool has not verified that the scanned code is what they run")
    for name, message in (stats.get("sensor_errors") or {}).items():
        out.append(f"sensor '{name}' failed: {message}")
    for refusal in (stats.get("endpoints_refused") or []):
        out.append(f"endpoint refused: {refusal['destination']} — {refusal['reason']}")
    fs = stats.get("filesystem_policy") or {}
    for reason, count in (fs.get("skipped") or {}).items():
        out.append(f"{count} path(s) skipped: {reason}")
    archive = stats.get("container_archive_stats") or {}
    for reason, count in (archive.get("refused") or {}).items():
        out.append(f"{count} archive member(s) refused: {reason}")
    if archive.get("truncated"):
        out.append(f"image archive: {archive['truncated']}")
    for note in archive.get("notes") or []:
        out.append(f"image archive: {note}")
    return out


@app.post("/api/scan")
def start_scan(req: ScanRequest) -> dict[str, Any]:
    # Vet the target synchronously so a bad one is a 400 the operator sees
    # immediately, not a background job that fails a second later. For an
    # image this also settles the manifest question up front: an ambiguous
    # archive is rejected here, with the available images named. A remote
    # repository or endpoint is checked for syntax and policy here; nothing
    # is resolved or fetched until the background job runs.
    if req.profile not in recommend.PROFILES:
        raise HTTPException(status_code=400,
                            detail=f"unknown profile {req.profile!r}; valid: "
                                   f"{', '.join(recommend.PROFILES)}")
    if req.target_kind in ("directory", "github"):
        try:
            orchestrator.validate_sensors(req.sensors)
        except orchestrator.InvalidSensor as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if req.target_kind == "github":
        try:
            repo = remote.parse_repo_url(req.repo_url, req.repo_ref)
        except remote.RemoteError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if req.endpoints:
            try:
                orchestrator.validate_endpoints(req.endpoints)
            except orchestrator.EndpointTargetError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        result = ScanResult(target=ScanTarget(kind="github", value=repo.url))
        label = req.label or repo.full_name
    elif req.target_kind == "endpoint":
        try:
            cleaned = orchestrator.validate_endpoints(req.endpoints)
        except orchestrator.EndpointTargetError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        result = ScanResult(target=ScanTarget(kind="endpoint", value=", ".join(cleaned)))
        label = req.label or (cleaned[0] if len(cleaned) == 1
                              else f"{len(cleaned)} endpoints")
    else:
        if not req.path.strip():
            # An empty path would resolve to the server's working directory,
            # which is never what the operator meant to scan.
            raise HTTPException(status_code=400,
                                detail="A local path to scan is required.")
        try:
            root = fspolicy.resolve_root(req.path)
        except PathRefused as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if req.target_kind == "image":
            try:
                archive = container.open_archive(root)
                try:
                    container.select_image(archive, req.image)
                finally:
                    archive.close()
            except ContainerError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        elif req.endpoints:
            try:
                orchestrator.validate_endpoints(req.endpoints)
            except orchestrator.EndpointTargetError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        kind = "image" if req.target_kind == "image" else "repository"
        result = ScanResult(target=ScanTarget(kind=kind, value=str(root)))
        label = req.label or (req.image or root.name)

    scan_id = result.id
    _set_job(scan_id, state="queued", progress=0, phase="Queued",
             target_kind=req.target_kind, label=label)
    threading.Thread(target=_run_scan, args=(scan_id, req), daemon=True).start()
    return {"scan_id": scan_id}


@app.get("/api/container/inspect")
def inspect_container(path: str = Query("", max_length=4096)) -> dict[str, Any]:
    """Describe a local image archive without reading a single layer.

    Cheap enough to drive the console's image picker, and it is where an
    unsupported file fails with a reason instead of halfway through a scan.
    """
    if not path:
        raise HTTPException(400, "A path to a local image archive is required.")
    try:
        resolved = fspolicy.resolve_root(path)
    except PathRefused as exc:
        raise HTTPException(400, str(exc))
    try:
        return container.inspect(resolved)
    except ContainerError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/scan/{scan_id}/status")
def scan_status(scan_id: str) -> dict[str, Any]:
    with _JOBS_LOCK:
        job = dict(_JOBS.get(scan_id, {}))
    if not job:
        # Not in memory: it may be a scan from a previous run of the server.
        if store.get_scan(scan_id):
            return {"state": "done", "progress": 100, "phase": "Complete"}
        raise HTTPException(status_code=404, detail="Unknown scan")
    return job


# --------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------

@app.get("/api/scans")
def list_scans() -> dict[str, Any]:
    return {"scans": store.list_scans()}


def scan_payload(scan_id: str, min_score: float = 0.0, quantum_class: str = "",
                 scanner: str = "", context: str = "", q: str = "",
                 rescore_default: bool = False, offset: int = 0,
                 limit: Optional[int] = None) -> dict[str, Any]:
    """Build the console's view of a scan.

    A plain function rather than only a route, so the index page can inline the
    same payload -- calling a FastAPI route directly would hand it Query objects
    instead of values.
    """
    meta_row = store.get_scan(scan_id)
    if not meta_row:
        raise HTTPException(status_code=404, detail="Unknown scan")

    findings = store.get_findings(scan_id)

    if rescore_default:
        # A stored scan carries whatever Q-Day it was last scored under. The
        # console opens with the slider at the configured default, so score the
        # inlined copy to match -- otherwise the first paint contradicts the
        # control right beside it. This goes through the same function as
        # /api/qday, with the operator's overrides: an earlier version reset
        # every asset to defaults here, so each page load showed reviewed
        # assets with unreviewed numbers. Nothing is written.
        assessment.rescore(
            findings, risk.QDayModel(), store.list_overrides(),
            profile=(meta_row.get("stats") or {}).get("profile"),
            sensitivity=config.DEFAULT_SENSITIVITY)

    def keep(f) -> bool:
        if f.risk_score < min_score:
            return False
        if quantum_class and f.quantum_class != quantum_class:
            return False
        if scanner and f.scanner != scanner:
            return False
        if context and f.extra.get("context") != context:
            return False
        if q:
            hay = " ".join([f.algorithm, f.title, f.primary_location]).lower()
            if q.lower() not in hay:
                return False
        return True

    filtered = [f for f in findings if keep(f)]
    stats = meta_row.get("stats") or {}
    # Summaries always cover the whole scan. Only the findings list is paged,
    # and the page says how much of the total it is, so a page is never
    # mistaken for the inventory.
    total_filtered = len(filtered)
    if limit is not None:
        page = filtered[max(0, offset):max(0, offset) + max(1, limit)]
    else:
        page = filtered[max(0, offset):]
    return {
        "scan": meta_row,
        "summary": risk.portfolio_summary(findings),
        "filtered_summary": risk.portfolio_summary(filtered),
        "total_findings": len(findings),
        "page": {"offset": max(0, offset), "limit": limit,
                 "returned": len(page), "total_filtered": total_filtered},
        "findings": [f.to_dict() for f in page],
        "severity_of": {f.id: risk.severity(f.risk_score) for f in page},
        "completeness": stats.get("completeness") or {
            "state": completeness.state_of(stats)},
        # Completeness travels with every view of the scan. An inventory the
        # reader believes is complete when it is not is the worst output this
        # tool can produce, so it is never something you have to go looking for.
        "complete": stats.get("complete", True),
        "warnings": _scan_warnings(stats),
        # Correlation is a view over the findings, not a change to them, so it
        # travels beside them rather than being folded in.
        "correlation": stats.get("correlation") or {},
        "logical_assets": stats.get("logical_assets") or [],
        "container": _container_summary(stats),
        "provenance": _provenance_summary(stats),
    }


@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: str,
             min_score: float = Query(0.0),
             quantum_class: str = Query(""),
             scanner: str = Query(""),
             context: str = Query(""),
             q: str = Query(""),
             offset: int = Query(0, ge=0),
             limit: Optional[int] = Query(None, ge=1, le=10_000)) -> dict[str, Any]:
    return scan_payload(scan_id, min_score, quantum_class, scanner, context, q,
                        offset=offset, limit=limit)


@app.post("/api/qday")
def recompute_qday(req: QDayRequest) -> dict[str, Any]:
    """Re-score an existing scan under a different Q-Day assumption.

    This is the interaction that makes Mosca's inequality tangible: move the
    arrival estimate and watch the whole estate re-rank. It therefore has to
    feel instant, which is why the response carries only what changed --
    scores and their Mosca terms -- rather than every finding with its full
    evidence, which is roughly fifty times larger.
    """
    result = store.load_result(req.scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Unknown scan")

    if not (req.earliest <= req.likely <= req.latest):
        raise HTTPException(status_code=400,
                            detail="Require earliest <= likely <= latest")

    try:
        model = risk.QDayModel(earliest=req.earliest, likely=req.likely,
                               latest=req.latest, basis=req.basis)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # The estate-wide sensitivity is a default, not an instruction: an asset
    # whose lifetime an operator set by hand keeps theirs. Writing it onto
    # every finding first would silently destroy exactly the input the
    # operator took the trouble to supply.
    if req.sensitivity not in config.SHELF_LIFE_BY_SENSITIVITY:
        raise HTTPException(status_code=400,
                            detail=f"unknown sensitivity {req.sensitivity!r}")

    # The estate-wide sensitivity is a default, not an instruction: an asset
    # whose lifetime an operator set by hand keeps theirs. Scores, Mosca
    # records and recommendations are recomputed together by the one shared
    # function, so the exposure explanation quotes the scenario being shown.
    applied = assessment.rescore(
        result.findings, model, store.list_overrides(),
        profile=result.stats.get("profile"), sensitivity=req.sensitivity)
    # Recorded on the result, not just returned, or the CBOM's own summary
    # would disagree with the components underneath it.
    result.stats["overrides_applied"] = applied
    result.stats["assessed_on"] = risk.assessment_date().isoformat()

    summary = risk.portfolio_summary(result.findings)

    if req.persist:
        store.save_scan(result, summary)

    return {
        "summary": summary,
        "qday": model.to_dict(),
        "sensitivity": req.sensitivity,
        # The single most important field in this response. A preview that
        # looks like a saved assessment is how an operator ends up quoting a
        # number nobody kept.
        "persisted": bool(req.persist),
        "state": "saved" if req.persist else "preview",
        "assessment_date": risk.assessment_date().isoformat(),
        "overrides_applied": applied,
        "order": [f.id for f in result.findings],
        "deltas": [
            {
                "id": f.id,
                "asset_key": f.extra.get("asset_key"),
                "risk_score": f.risk_score,
                "quantum_class": f.quantum_class,
                "exposure_years": f.exposure_years,
                "mosca": f.extra.get("mosca"),
                "factors": f.extra.get("factors"),
                "risk_inputs": f.extra.get("risk_inputs"),
                "exposure_model": f.extra.get("exposure_model"),
                "assessment": f.extra.get("assessment"),
                "recommendation": f.recommendation,
            }
            for f in result.findings
        ],
    }


# --------------------------------------------------------------------------
# Per-asset assessment
#
# Overrides are the only data in this system a human typed. Everything else
# is a detection that can be reproduced by rescanning, so overrides are kept
# outside the scan lifecycle: saving one is explicit, previewing one changes
# nothing on disk, and a rescan picks them back up.
# --------------------------------------------------------------------------

class OverrideRequest(BaseModel):
    shelf_life_years: float | None = None
    migration_years: float | None = None
    criticality: float | None = None
    sensitivity: str | None = None
    constraints: list[str] = Field(default_factory=list, max_length=12)
    note: str = Field("", max_length=2000)


class PreviewRequest(BaseModel):
    """A what-if for one asset. Never touches disk."""

    scan_id: str
    asset_key: str = Field(..., min_length=4, max_length=64)
    earliest: int = config.QDAY_EARLIEST
    likely: int = config.QDAY_LIKELY
    latest: int = config.QDAY_LATEST
    basis: Literal["mode", "median"] = "mode"
    override: OverrideRequest = Field(default_factory=OverrideRequest)


@app.get("/api/assessment/inputs")
def assessment_inputs() -> dict[str, Any]:
    """The editable inputs, their bounds and what each provenance state means."""
    out = assessment.describe_inputs()
    out["assessment_date"] = risk.assessment_date().isoformat()
    out["exposure_models"] = {
        key: model.to_dict() for key, model in risk.EXPOSURE_MODELS.items()}
    return out


@app.get("/api/assessment/overrides")
def list_asset_overrides() -> dict[str, Any]:
    return {"overrides": {k: v.to_dict() for k, v in store.list_overrides().items()}}


def _apply_overrides_to_scan(scan_id: str) -> int:
    """Re-score one stored scan under its own persisted scenario and save it.

    Without this, saving an override left the scan the operator was looking
    at unchanged until its next rescore, so a CBOM or report exported in
    between disagreed with the inputs just saved (audit A-34). Each finding
    keeps its own sensitivity, and the scenario is the one the scan was last
    persisted under, so nothing but the override changes.
    """
    from . import diff
    result = store.load_result(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Unknown scan")
    applied = assessment.rescore(result.findings, diff.scenario_of(result),
                                 store.list_overrides(),
                                 profile=result.stats.get("profile"))
    result.stats["overrides_applied"] = applied
    result.stats["assessed_on"] = risk.assessment_date().isoformat()
    store.save_scan(result, risk.portfolio_summary(result.findings))
    return applied


@app.put("/api/assessment/override/{asset_key}")
def put_asset_override(asset_key: str, req: OverrideRequest,
                       scan_id: str = Query("", max_length=64)) -> dict[str, Any]:
    """Save one asset's inputs. This is the explicit write.

    With ``scan_id``, that scan's stored assessment is re-scored at once, so
    its API view, CBOM and report reflect the override immediately. Other
    scans pick it up on their next rescore.
    """
    if scan_id and not store.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Unknown scan")
    try:
        override = AssetOverride.parse(asset_key, req.model_dump(exclude_none=True))
    except InvalidOverride as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    store.save_override(override)
    applied_to = None
    if scan_id:
        _apply_overrides_to_scan(scan_id)
        applied_to = scan_id
    return {"asset_key": asset_key, "override": override.to_dict(),
            "state": "saved", "persisted": not override.is_empty,
            "applied_to_scan": applied_to}


@app.delete("/api/assessment/override/{asset_key}")
def clear_asset_override(asset_key: str,
                         scan_id: str = Query("", max_length=64)) -> dict[str, Any]:
    """Reset one asset to derived and default inputs."""
    if scan_id and not store.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Unknown scan")
    store.delete_override(asset_key)
    applied_to = None
    if scan_id:
        _apply_overrides_to_scan(scan_id)
        applied_to = scan_id
    return {"asset_key": asset_key, "override": None, "state": "reset",
            "applied_to_scan": applied_to}


@app.post("/api/assessment/preview")
def preview_assessment(req: PreviewRequest) -> dict[str, Any]:
    """Score one asset under proposed inputs without saving anything.

    Loads the finding fresh from the store, scores a copy, and discards it.
    Nothing here writes, which is what makes it safe to fire on every
    keystroke in the console.
    """
    result = store.load_result(req.scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Unknown scan")

    idx = next((i for i, f in enumerate(result.findings)
                if assessment.asset_key(f) == req.asset_key), None)
    target = result.findings[idx] if idx is not None else None
    if target is None:
        raise HTTPException(status_code=404,
                            detail=f"No asset {req.asset_key} in scan {req.scan_id}")

    try:
        model = risk.QDayModel(earliest=req.earliest, likely=req.likely,
                               latest=req.latest, basis=req.basis)
        proposed = AssetOverride.parse(
            req.asset_key, req.override.model_dump(exclude_none=True))
    except (ValueError, InvalidOverride) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # The override that a rescore would actually apply, including one saved
    # under the legacy identity.
    saved = assessment.match_overrides(
        result.findings, store.list_overrides()).get(idx, ("", None))[1]
    before = _asset_view(target)

    from .engine.normalize import criticality_for
    chosen = proposed if not proposed.is_empty else saved
    risk.score_finding(target, model, criticality=criticality_for(target),
                       override=chosen)
    rec = recommend.recommend(target, result.stats.get("profile")
                              or recommend.PROFILE_GENERAL)
    if rec:
        rec = recommend.enrich(target, rec, getattr(chosen, "constraints", None))
    target.recommendation = rec.to_dict() if rec else None
    after = _asset_view(target)

    return {
        "asset_key": req.asset_key,
        "state": "preview",
        "persisted": False,
        "note": ("Nothing has been saved. Use PUT /api/assessment/override/"
                 "{asset_key} to keep these inputs."),
        "saved_override": saved.to_dict() if saved else None,
        "before": before,
        "after": after,
    }


def _asset_view(f) -> dict[str, Any]:
    """The assessed state of one finding, for a preview comparison."""
    return {
        "risk_score": f.risk_score,
        "severity": risk.severity(f.risk_score),
        "exposure_years": f.exposure_years,
        "mosca": f.extra.get("mosca"),
        "factors": f.extra.get("factors"),
        "risk_inputs": f.extra.get("risk_inputs"),
        "exposure_model": f.extra.get("exposure_model"),
        "assessment": f.extra.get("assessment"),
        "recommendation": f.recommendation,
    }


# --------------------------------------------------------------------------
# Differential scans
# --------------------------------------------------------------------------

@app.get("/api/diff")
def diff_scans(base: str = Query(..., max_length=64),
               head: str = Query(..., max_length=64),
               allow_different_targets: bool = Query(False)) -> dict[str, Any]:
    """Compare two stored scans. Read-only; see app/diff.py for semantics."""
    from . import diff
    b, h = store.load_result(base), store.load_result(head)
    if not b or not h:
        raise HTTPException(status_code=404, detail="Unknown scan")
    try:
        return diff.compare(b, h, store.list_overrides(),
                            allow_different_targets=allow_different_targets)
    except diff.IncomparableScans as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# --------------------------------------------------------------------------
# CBOM export
# --------------------------------------------------------------------------

@app.get("/api/scan/{scan_id}/cbom")
def get_cbom(scan_id: str, download: bool = Query(False),
             spec_version: str = Query(cbom.SPEC_VERSION)) -> Response:
    result = store.load_result(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Unknown scan")
    try:
        doc = cbom.build(result, spec_version=spec_version)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    body = json.dumps(doc, indent=2)
    headers = {}
    if download:
        name = (result.target.label or "cbom").replace(" ", "-").lower()
        headers["Content-Disposition"] = (
            f'attachment; filename="{name}-cbom-{spec_version}.json"')
    return Response(content=body, media_type="application/json", headers=headers)


@app.get("/api/scan/{scan_id}/report")
def get_report(scan_id: str, download: bool = Query(False)) -> Response:
    """Executive report: the deliverable for a human decision maker."""
    result = store.load_result(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Unknown scan")
    meta = store.get_scan(scan_id) or {}
    body = report.build(result, meta.get("summary") or None)
    headers = {}
    if download:
        name = (result.target.label or "report").replace(" ", "-").lower()
        headers["Content-Disposition"] = f'attachment; filename="{name}-crypto-risk.html"'
    return HTMLResponse(content=body, headers=headers)


@app.get("/api/scan/{scan_id}/cbom/validate")
def validate_cbom(scan_id: str,
                  spec_version: str = Query(cbom.SPEC_VERSION)) -> dict[str, Any]:
    """Validate an exported CBOM, structurally and against the official schema.

    Both results are returned, separately labelled. The structural check is
    fast and dependency-free; the official one is conformance. Reporting the
    first as though it were the second is the overclaim this endpoint exists
    to avoid, so `official.checked` is a field in its own right and "we could
    not run it" can never read as "it passed".
    """
    result = store.load_result(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Unknown scan")
    try:
        doc = cbom.build(result, spec_version=spec_version)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ok, problems = cbom.validate(doc)
    official = schema_validation.report(doc, spec_version)

    return {
        "spec": f"CycloneDX {spec_version} (ECMA-424)",
        "spec_version": spec_version,
        "components": len(doc["components"]),
        # Kept for compatibility with the console's existing call.
        "valid": bool(ok and official.get("valid") is not False),
        "structural": {
            "valid": ok,
            "problems": problems,
            "note": ("Required fields, enum membership, bom-ref uniqueness and "
                     "reference integrity. Fast and dependency-free. This is "
                     "NOT full schema conformance."),
        },
        "official": official,
        "problems": problems + (official.get("problems") or []),
        "note": ("Two checks: a structural one written here, and validation "
                 "against the official CycloneDX JSON Schema vendored at a "
                 "pinned commit. They are reported separately."),
    }


# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

# ── directory browser ───────────────────────────────────────────────
# The tool is only useful if it can be pointed at anything on the machine, and
# typing an absolute path from memory is not something to do on stage. This
# walks the local filesystem server-side, which keeps the whole thing offline.

_REPO_MARKERS = (".git", "package.json", "setup.py", "pyproject.toml", "go.mod",
                 "Cargo.toml", "pom.xml", "build.gradle", "CMakeLists.txt", "Makefile")


_KIND_BY_MARKER = (
    (".git", "git repository"), ("pyproject.toml", "python"), ("setup.py", "python"),
    ("requirements.txt", "python"), ("package.json", "node"), ("go.mod", "go"),
    ("Cargo.toml", "rust"), ("pom.xml", "java / maven"), ("build.gradle", "java / gradle"),
    ("CMakeLists.txt", "c / cmake"), ("Makefile", "make"),
)


def _describe(d: Path) -> dict[str, Any]:
    """Label a directory by probing for a handful of marker files.

    This used to list every child directory in full, which meant browsing a
    home folder walked Library and Downloads end to end and appeared to hang.
    A dozen stat calls per entry is bounded work no matter how large the
    directory turns out to be.
    """
    kind = ""
    for marker, label in _KIND_BY_MARKER:
        try:
            if (d / marker).exists():
                kind = label
                break
        except OSError:
            kind = "unreadable"
            break
    return {"name": d.name, "path": str(d), "kind": kind}


@app.get("/api/browse")
def browse(path: str = Query("", max_length=4096)) -> dict[str, Any]:
    """List the directories inside `path`, for the console's folder picker.

    This walks the operator's own filesystem, which is exactly what a local
    tool should do and exactly what must not be reachable from the network.
    The access-control middleware is what makes that distinction; here we only
    decline to enumerate synthetic filesystems, which would be meaningless.
    """
    base = Path(path).expanduser() if path else Path.home()
    try:
        base = base.resolve()
    except OSError:
        raise HTTPException(400, "That path cannot be resolved.")
    if not base.exists():
        raise HTTPException(404, f"No such directory: {base}")
    if not base.is_dir():
        base = base.parent
    if not fspolicy.should_traverse(str(base)):
        raise HTTPException(
            400, f"{base} is a synthetic or system filesystem this tool will not walk.")

    try:
        kids = sorted(
            (e for e in base.iterdir()
             if e.is_dir() and not e.name.startswith(".")
             and fspolicy.should_traverse(str(e))),
            key=lambda e: e.name.lower(),
        )[:250]
    except PermissionError:
        raise HTTPException(403, f"Not readable: {base}")
    except OSError as exc:
        raise HTTPException(400, str(exc))

    return {
        "path": str(base),
        "parent": None if base.parent == base else str(base.parent),
        "entries": [_describe(d) for d in kids],
        "places": [p for p in (
            {"name": "Home", "path": str(Path.home())},
            {"name": "Demo targets", "path": str(config.TARGETS_DIR)},
            {"name": "Project", "path": str(config.ROOT)},
            {"name": "/usr/local/lib", "path": "/usr/local/lib"},
            {"name": "/", "path": "/"},
        ) if Path(p["path"]).is_dir()],
    }


@app.get("/api/knowledge/algorithms")
def knowledge_algorithms() -> dict[str, Any]:
    return {
        "algorithms": [
            {
                "key": a.key, "name": a.name, "family": a.family,
                "primitive": a.primitive, "quantum_class": a.quantum_class,
                "classical_bits": a.classical_bits, "nist_level": a.nist_level,
                "standard": a.standard, "oid": a.oid, "note": a.note,
                "public_key_bytes": a.public_key_bytes,
                "signature_bytes": a.signature_bytes,
                "deprecated_after": a.deprecated_after,
                "disallowed_after": a.disallowed_after,
            }
            for a in sorted(K.ALGORITHMS.values(), key=lambda x: (x.quantum_class, x.family))
        ],
        "classes": {c: {"label": K.CLASS_LABEL[c], "description": K.CLASS_DESCRIPTION[c]}
                    for c in K.CLASS_ORDER},
    }


@app.get("/api/meta")
def meta() -> dict[str, Any]:
    return {
        "product": config.PRODUCT_NAME,
        "tagline": config.PRODUCT_TAGLINE,
        "version": config.PRODUCT_VERSION,
        "ps_id": config.PS_ID,
        "ps_org": config.PS_ORG,
        "profiles": recommend.PROFILES,
        "qday_default": risk.QDayModel().to_dict(),
        "sensitivities": config.SHELF_LIFE_BY_SENSITIVITY,
        "suggested_targets": _suggested_targets(),
        "sensors": {name: label for name, (_, _, label) in orchestrator.SENSORS.items()},
        # The operator should be able to read the rules the tool is running
        # under without going to the source or the environment.
        "policy": {
            "network": netpolicy.NetPolicy.from_env().describe(),
            "scan_time_budget_seconds": config.SCAN_TIME_BUDGET,
            "max_concurrent_scans": config.MAX_CONCURRENT_SCANS,
            "max_files": config.MAX_FILES,
            "max_entries": config.MAX_ENTRIES,
            "access_control": "token" if auth.configured_token() else "none (localhost only)",
        },
        # Advertised so the console never offers a format the sensor cannot
        # actually read, and so the documented coverage has one source.
        "cbom_versions": list(cbom.SUPPORTED_SPEC_VERSIONS),
        "cbom_default_version": cbom.SPEC_VERSION,
        "schema_validation": {
            "available": schema_validation.available(),
            "reason_unavailable": schema_validation.unavailable_reason(),
            "schema": schema_validation.provenance(),
        },
        "remote": {
            "providers": ["github"],
            "scope": "public GitHub repositories over HTTPS",
            "limits": remote.RemoteLimits().describe(),
        },
        "target_kinds": ["directory", "github", "endpoint", "image"],
        "container_formats": container.SUPPORTED_FORMATS,
        "container_suffixes": list(container.SUPPORTED_SUFFIXES),
    }


def _suggested_targets() -> list[dict[str, str]]:
    """One-click scan targets: cloned repositories plus real system libraries.

    The system library paths matter for the binary sensor -- a freshly cloned
    source repository contains no compiled objects, so scanning one would show
    an empty result for a sensor that actually works.
    """
    out = []
    if config.TARGETS_DIR.exists():
        for p in sorted(config.TARGETS_DIR.iterdir()):
            if p.is_dir() and not p.name.startswith("."):
                out.append({"label": p.name, "path": str(p)})
    for label, path in (("system libraries (binary scan)", "/usr/local/lib"),
                        ("system binaries (binary scan)", "/usr/local/bin")):
        if Path(path).is_dir():
            out.append({"label": label, "path": path})
    return out


# --------------------------------------------------------------------------
# Static console
# --------------------------------------------------------------------------

@app.get("/healthz")
def healthz() -> dict[str, Any]:
    """Liveness only. Carries no estate data, so it stays open."""
    return {"status": "ok", "product": config.PRODUCT_NAME,
            "version": config.PRODUCT_VERSION}


@app.get("/", response_class=HTMLResponse)
def index(token: str = Query("")) -> HTMLResponse:
    """Serve the console with the latest scan already inlined.

    Without this the page paints an empty shell -- blank dropdowns, an empty
    treemap -- for as long as the first round of fetches takes, which is the
    first thing anyone watching sees. Inlining the data the first render needs
    means the console opens fully populated on the first frame.
    """
    # When a token is configured the console has no way to send one, so the
    # index exchanges ?token= for a strict same-site cookie. Deliberately
    # modest: this is an access control for a single-operator tool, not a
    # user system, and it is documented as such.
    expected = auth.configured_token()
    if expected and not auth.token_matches(token):
        return HTMLResponse(
            "<!doctype html><meta charset=utf-8>"
            "<title>Access token required</title>"
            "<body style='font:15px/1.6 system-ui;margin:4rem auto;max-width:34rem'>"
            "<h1>Access token required</h1>"
            "<p>This console is bound beyond localhost, so it is protected by "
            "the token in <code>CD_TOKEN</code>.</p>"
            "<p>Open it as <code>/?token=YOUR_TOKEN</code>.</p>",
            status_code=401)

    html = (config.WEB_DIR / "index.html").read_text(encoding="utf-8")

    preload: dict[str, Any] = {"meta": meta()}
    scan_id = store.latest_scan_id()
    if scan_id:
        try:
            preload["scan"] = scan_payload(scan_id, rescore_default=True)
        except HTTPException:
            pass

    blob = json.dumps(preload).replace("</", "<\\/")
    tag = f'<script>window.__PRELOAD__ = {blob};</script>'
    html = html.replace('<script src="/static/app.js"></script>',
                        tag + '\n<script src="/static/app.js"></script>')
    response = HTMLResponse(html)
    if expected:
        response.set_cookie(auth.COOKIE_NAME, expected, httponly=True,
                            samesite="strict", max_age=12 * 3600, path="/")
    return response


app.mount("/static", StaticFiles(directory=str(config.WEB_DIR)), name="static")



