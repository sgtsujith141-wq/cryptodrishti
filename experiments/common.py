"""Shared machinery for the research experiments.

Everything an experiment reports must be reproducible from what it records:
the code commit, whether the tree was clean, the interpreter and library
versions, the assessment date the scores were computed against, and digests
of the corpus and the labels. ``provenance()`` collects these.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.metadata as md
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterator, Optional

REPO = Path(__file__).resolve().parent.parent
BENCH = REPO / "benchmark"
for p in (str(REPO), str(BENCH)):
    if p not in sys.path:
        sys.path.insert(0, p)

import generate  # noqa: E402  (benchmark/generate.py)
import run as bench  # noqa: E402  (benchmark/run.py)

# The date every experiment scores against unless told otherwise. Pinned so
# that a rerun next year computes the same numbers; recorded with each result.
DEFAULT_ASSESSMENT_DATE = "2026-12-20"

_PACKAGES = ("cryptography", "fastapi", "pydantic", "jsonschema", "uvicorn",
             "zstandard")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path) -> dict[str, Any]:
    """A digest over every file's relative path and content, in sorted order."""
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            files[p.relative_to(root).as_posix()] = sha256_file(p)
    h = hashlib.sha256()
    for rel, digest in files.items():
        h.update(f"{rel}\0{digest}\n".encode())
    return {"sha256": h.hexdigest(), "files": len(files)}


def _git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=REPO, capture_output=True,
                              text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def provenance(assessment_date: str) -> dict[str, Any]:
    dirty = [line[3:] for line in _git("status", "--porcelain").splitlines() if line]
    versions = {}
    for name in _PACKAGES:
        try:
            versions[name] = md.version(name)
        except md.PackageNotFoundError:
            versions[name] = None
    return {
        "commit": _git("rev-parse", "HEAD") or "unknown",
        "tree_dirty": bool(dirty),
        "dirty_paths": dirty[:50],
        "python": platform.python_version(),
        "platform": platform.platform(),
        "packages": versions,
        "assessment_date": assessment_date,
        "benchmark_manifest_sha256": sha256_file(BENCH / "manifest.json"),
        "benchmark_corpus": tree_digest(BENCH / "corpus"),
        "benchmark_generator_sha256": sha256_file(BENCH / "generate.py"),
    }


@contextlib.contextmanager
def assessment_date(date: str) -> Iterator[None]:
    previous = os.environ.get("CD_ASSESSMENT_DATE")
    os.environ["CD_ASSESSMENT_DATE"] = date
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("CD_ASSESSMENT_DATE", None)
        else:
            os.environ["CD_ASSESSMENT_DATE"] = previous


@contextlib.contextmanager
def built_corpus() -> Iterator[Path]:
    """The benchmark corpus, copied and with its generated fixtures built."""
    work = Path(tempfile.mkdtemp(prefix="cryptodrishti-exp-"))
    try:
        shutil.copytree(BENCH / "corpus", work, dirs_exist_ok=True)
        generate.build(work)
        yield work
    finally:
        shutil.rmtree(work, ignore_errors=True)


def scan_corpus(root: Path) -> list:
    """Run the full pipeline (directory sensors, then the image) over a corpus."""
    from app import orchestrator
    findings = list(orchestrator.scan_target(root, label="corpus",
                                             time_budget=600).findings)
    image = root / "generated" / "images" / "benchmark-image.tar"
    if image.is_file():
        findings += orchestrator.scan_image(image, time_budget=600).findings
    return findings


def labels_by_finding(findings: list, root: Path,
                      manifest: Optional[dict] = None) -> dict[str, dict]:
    """Map finding id -> its benchmark label, using the benchmark's matching."""
    manifest = manifest or bench.load_manifest()
    expected = {(e["file"], e.get("line"), e["algorithm"]): e
                for e in manifest["expected"]}
    out = {}
    for f in findings:
        for e in f.evidence:
            rel = bench._rel(e.location, root)
            label = (expected.get((rel, e.line, f.algorithm))
                     or expected.get((rel, None, f.algorithm)))
            if label:
                out[f.id] = label
                break
    return out


def clone(findings: list) -> list:
    return copy.deepcopy(findings)


# --------------------------------------------------------------------------
# Rank statistics
# --------------------------------------------------------------------------

def kendall_tau_b(x: list[float], y: list[float]) -> Optional[float]:
    """Kendall's tau-b, exact, O(n^2). None if either side is constant."""
    n = len(x)
    if n != len(y) or n < 2:
        return None
    concordant = discordant = ties_x = ties_y = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx, dy = x[i] - x[j], y[i] - y[j]
            if dx == 0 and dy == 0:
                continue
            if dx == 0:
                ties_x += 1
            elif dy == 0:
                ties_y += 1
            elif (dx > 0) == (dy > 0):
                concordant += 1
            else:
                discordant += 1
    denom = ((concordant + discordant + ties_x) * (concordant + discordant + ties_y)) ** 0.5
    if denom == 0:
        return None
    return round((concordant - discordant) / denom, 4)


def top_k_overlap(a: list[str], b: list[str], k: int) -> Optional[float]:
    if not a or not b:
        return None
    k = min(k, len(a), len(b))
    return round(len(set(a[:k]) & set(b[:k])) / k, 4)


def ranked_ids(findings: list) -> list[str]:
    return [f.id for f in sorted(findings, key=lambda f: (-f.risk_score, f.id))]
