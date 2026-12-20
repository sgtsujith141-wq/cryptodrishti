#!/usr/bin/env python3
"""Phase E: end-to-end release verification against a throwaway database.

    python -m experiments.verify_release [--out report.txt]

Every check drives the real CLI or the real API (in-process, through
FastAPI's test client, so no port is opened) and records PASS or FAIL with
the observation it was judged on. The database and data directory are
created in a temporary directory before the application is imported, so no
existing scan data or operator override is read or written.

Not covered here, and recorded elsewhere:
  * fresh install into a new virtual environment -- a shell procedure,
    docs/research/REPRODUCIBILITY.md
  * loopback TLS -- benchmark --tls, recorded in experiments/results/
  * > 5,000 findings, migration from a v1 database -- tests/test_assessment_consistency.py
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Optional

_TMP = Path(tempfile.mkdtemp(prefix="cryptodrishti-verify-"))
os.environ["CD_DATA_DIR"] = str(_TMP / "data")
os.environ["CD_DB"] = str(_TMP / "data" / "verify.sqlite3")
os.environ.pop("CD_TOKEN", None)

from experiments import common as C  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, observed: Any) -> None:
    RESULTS.append((name, bool(ok), str(observed)[:300]))


@contextlib.contextmanager
def no_network() -> Any:
    """Make every outbound connection raise, and record any attempt."""
    attempts: list[Any] = []
    real_connect = socket.socket.connect
    real_create = socket.create_connection

    def refuse_connect(self, address):
        attempts.append(address)
        raise OSError("network disabled for offline verification")

    def refuse_create(address, *a, **k):
        attempts.append(address)
        raise OSError("network disabled for offline verification")

    socket.socket.connect = refuse_connect
    socket.create_connection = refuse_create
    try:
        yield attempts
    finally:
        socket.socket.connect = real_connect
        socket.create_connection = real_create


def _quiet(fn: Callable, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = fn(*a, **k)
    return rc, buf.getvalue()


def run_checks() -> None:
    from fastapi.testclient import TestClient

    from app import cli, completeness, schema_validation, store
    from app.api import app

    store.init()
    check("schema initialised at current version",
          store.schema_version() == store.SCHEMA_VERSION, store.schema_version())

    with C.built_corpus() as corpus, no_network() as attempts:
        # ---- directory scan, CBOM 1.6 and 1.7 --------------------------
        for version in ("1.6", "1.7"):
            out = _TMP / f"cbom-{version}.json"
            rc, text = _quiet(cli.main, ["scan", str(corpus), "--save",
                                         "--cbom", str(out), "--cbom-version", version])
            doc = json.loads(out.read_text())
            valid, problems = schema_validation.validate(doc, version)
            check(f"CLI directory scan, CBOM {version} schema-valid",
                  rc == 0 and valid and doc.get("specVersion") == version,
                  f"exit {rc}, specVersion {doc.get('specVersion')}, "
                  f"{len(doc.get('components', []))} components, problems {problems[:2]}")
        props = {p["name"]: p["value"] for p in doc["metadata"].get("properties", [])}
        check("directory scan reports a completeness state",
              props.get("scan:completeness") in ("COMPLETE", "PARTIAL"),
              props.get("scan:completeness"))

        # ---- container image scan ----------------------------------------
        image = corpus / "generated" / "images" / "benchmark-image.tar"
        out = _TMP / "cbom-image.json"
        rc, text = _quiet(cli.main, ["scan", str(image), "--image", "-", "--save",
                                     "--cbom", str(out)])
        doc = json.loads(out.read_text())
        layered = [c for c in doc.get("components", [])
                   if any(p["name"].startswith("cdx:container") or "layer" in p["name"]
                          for p in c.get("properties", []))]
        check("CLI container image scan", rc == 0 and len(layered) > 0,
              f"exit {rc}, {len(doc.get('components', []))} components, "
              f"{len(layered)} with layer provenance")

        check("directory and container scans made no outbound connection",
              attempts == [], attempts[:3])

    # ---- the console and API, in-process --------------------------------
    with TestClient(app) as client, no_network() as attempts:
        page = client.get("/")
        check("console page served",
              page.status_code == 200 and "/static/app.js" in page.text
              and "/static/style.css" in page.text,
              f"HTTP {page.status_code}, {len(page.text)} bytes")
        for asset in ("app.js", "style.css"):
            r = client.get(f"/static/{asset}")
            check(f"console asset {asset}", r.status_code == 200 and len(r.content) > 1000,
                  f"HTTP {r.status_code}, {len(r.content)} bytes")
        check("health endpoint", client.get("/healthz").status_code == 200, "")

        scans = client.get("/api/scans").json()
        rows = scans if isinstance(scans, list) else scans.get("scans", [])
        check("saved scans listed", len(rows) >= 3, f"{len(rows)} scans")
        dir_scans = [s for s in rows if s.get("target_kind") != "image"]
        sid = (dir_scans or rows)[-1]["id"]
        older = [s["id"] for s in dir_scans]

        full = client.get(f"/api/scan/{sid}").json()
        page1 = client.get(f"/api/scan/{sid}?offset=0&limit=10").json()
        check("scan pagination",
              len(page1["findings"]) == min(10, full["total_findings"])
              and page1["total_findings"] == full["total_findings"],
              f"total {full['total_findings']}, page {len(page1['findings'])}")
        check("API exposes completeness",
              full.get("completeness", {}).get("state") in ("COMPLETE", "PARTIAL"),
              full.get("completeness", {}).get("state"))

        for version in ("1.6", "1.7"):
            v = client.get(f"/api/scan/{sid}/cbom/validate?spec_version={version}").json()
            check(f"API CBOM {version} validates", v.get("valid") is True,
                  {k: v.get(k) for k in ("valid", "spec_version", "problems")})

        report = client.get(f"/api/scan/{sid}/report")
        check("HTML report renders with a scoped completeness statement",
              report.status_code == 200 and "<html" in report.text.lower()
              and ("Complete within the declared scope" in report.text
                   or "Partial" in report.text or "PARTIAL" in report.text),
              f"HTTP {report.status_code}, {len(report.text)} bytes")

        # ---- rescoring persists and matches exports ----------------------
        before = {f["id"]: f["risk_score"] for f in full["findings"]}
        r = client.post("/api/qday", json={"scan_id": sid, "earliest": 2028,
                                           "likely": 2030, "latest": 2036,
                                           "persist": True}).json()
        after = {f["id"]: f["risk_score"]
                 for f in client.get(f"/api/scan/{sid}").json()["findings"]}
        changed = sum(1 for k in before if before[k] != after.get(k))
        cbom_doc = client.get(f"/api/scan/{sid}/cbom").json()
        cbom_qday = next((p["value"] for p in cbom_doc["metadata"].get("properties", [])
                          if "qday" in p["name"].lower()), None)
        check("Q-Day rescoring persists", r.get("persisted") is True and changed > 0,
              f"{changed} scores changed; CBOM Q-Day property {cbom_qday}")

        # ---- operator override survives a reload --------------------------
        # Saved from the console, which names the scan on screen: applied to
        # that scan's stored assessment, and so to its exports, at once.
        key = full["findings"][0]["extra"]["asset_key"]
        put = client.put(f"/api/assessment/override/{key}?scan_id={sid}",
                         json={"migration_years": 7.5, "note": "verification"})
        reloaded = client.get(f"/api/scan/{sid}").json()
        f0 = next(f for f in reloaded["findings"] if f["extra"]["asset_key"] == key)
        prov = f0["extra"]["risk_inputs"]["migration_years"]
        from app import assessment as _A
        stored = next(f for f in store.load_result(sid).findings
                      if _A.asset_key(f) == key)
        check("operator override applied to the stored scan and on reload",
              put.status_code == 200 and prov["value"] == 7.5
              and prov["provenance"] == "operator"
              and stored.risk_score == f0["risk_score"], prov)
        client.delete(f"/api/assessment/override/{key}?scan_id={sid}")

        # ---- differential scan -------------------------------------------
        if len(older) >= 2:
            d = client.get(f"/api/diff?base={older[0]}&head={older[1]}").json()
            check("differential scan of two saved scans",
                  "summary" in d, d.get("summary"))

        check("console and API made no outbound connection", attempts == [], attempts[:3])

    # ---- partial reporting: an unreachable loopback endpoint ----------------
    with C.built_corpus() as corpus:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()                      # nothing listens here now
        from app import netpolicy, orchestrator
        policy = netpolicy.NetPolicy(allowed_ports={port}, allow_private=True)
        r = orchestrator.scan_target(corpus, label="partial", sensors=["source"],
                                     endpoints=[f"127.0.0.1:{port}"],
                                     net_policy=policy, time_budget=60)
        state = completeness.state_of(r.stats)
        check("unreachable endpoint makes the scan PARTIAL, not COMPLETE",
              state == completeness.PARTIAL, f"{state}: {r.stats.get('incomplete_reasons')}")


def render(prov: dict) -> str:
    lines = ["PHASE E - RELEASE VERIFICATION", "=" * 78,
             f"commit {prov['commit']}{'  (DIRTY TREE)' if prov['tree_dirty'] else ''}",
             f"python {prov['python']}  {prov['platform']}", ""]
    for name, ok, observed in RESULTS:
        lines.append(f"{'PASS' if ok else 'FAIL'}  {name}")
        if observed:
            lines.append(f"      {observed}")
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    lines += ["", f"{passed}/{len(RESULTS)} checks passed"]
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Phase E release verification")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    try:
        with C.assessment_date(C.DEFAULT_ASSESSMENT_DATE):
            run_checks()
    except Exception as exc:  # a crash is a failed check, reported as one
        check("verification completed without an exception", False,
              f"{type(exc).__name__}: {exc}")
    finally:
        shutil.rmtree(_TMP, ignore_errors=True)
    text = render(C.provenance(C.DEFAULT_ASSESSMENT_DATE))
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n")
    return 0 if all(ok for _, ok, _ in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
