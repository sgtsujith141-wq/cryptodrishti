"""Command line entry point. Used for development and for the demo dry-run."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import cbom, completeness, config, orchestrator, schema_validation, store
from .container import ContainerError
from .engine import recommend, risk
from .fspolicy import PathRefused


def cmd_scan(args: argparse.Namespace) -> int:
    """Run the same validated pipeline the API runs (audit A-01).

    The CLI used to call the source sensor alone, skipping every other sensor,
    correlation, operator overrides, recommendations and completeness.
    """
    store.init()
    try:
        if args.image:
            result = orchestrator.scan_image(
                args.path, image="" if args.image == "-" else args.image, label=args.label,
                profile=args.profile, time_budget=args.time_budget)
        else:
            result = orchestrator.scan_target(
                args.path, label=args.label or Path(args.path).name,
                endpoints=args.endpoint or None,
                sensors=args.sensors.split(",") if args.sensors else None,
                profile=args.profile, max_files=args.max_files,
                time_budget=args.time_budget)
    except (PathRefused, ContainerError, orchestrator.InvalidSensor) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    target = result.target
    stats = result.stats
    if args.save:
        store.save_scan(result, risk.portfolio_summary(result.findings))

    summary = risk.portfolio_summary(result.findings)

    print(f"\n{config.PRODUCT_NAME} {config.PRODUCT_VERSION} — {target.label}")
    print("=" * 68)
    print(f"  completeness       {completeness.state_of(stats)}")
    for reason in (stats.get("incomplete_reasons") or [])[:10]:
        print(f"     - {reason}")
    print(f"  sensors run        {', '.join(stats.get('sensors_run') or [])}")
    print(f"  files scanned      {stats.get('files_scanned', 0):,}")
    print(f"  languages          {', '.join(f'{k}:{v}' for k, v in list((stats.get('languages') or {}).items())[:6])}")
    print(f"  scan duration      {result.duration:.2f}s")
    print(f"  raw detector hits  {stats.get('raw_hits', 0):,}")
    print(f"  crypto assets      {summary['total']:,}")
    print(f"  quantum vulnerable {summary['quantum_vulnerable']:,}  ({summary['vulnerable_pct']}%)")
    print(f"  by class           {summary['by_class']}")
    print(f"  by severity        {summary['by_severity']}")
    print("=" * 68)

    for f in result.findings[:args.top]:
        ev = f.evidence[0] if f.evidence else None
        loc = f"{ev.location}:{ev.line}" if ev and ev.line else (ev.location if ev else "")
        ctx = f.extra.get("context", "")
        print(f"  {f.risk_score:5.1f}  {risk.severity(f.risk_score):8s}  "
              f"{f.algorithm:16s}  {f.occurrences:4d}x  {ctx:10s}  "
              f"{f.title[:30]:30s}  {loc[:40]}")

    if args.cbom:
        try:
            doc = cbom.build(result, spec_version=args.cbom_version)
        except ValueError as exc:
            print(f"\n  {exc}", file=sys.stderr)
            return 2
        ok, problems = cbom.validate(doc)
        Path(args.cbom).write_text(json.dumps(doc, indent=2))
        print(f"\n  CBOM written to {args.cbom}  ({len(doc['components'])} components)")
        print(f"  CycloneDX {args.cbom_version} structural validation: "
              f"{'PASS' if ok else 'FAIL'}")
        for problem in problems[:10]:
            print(f"     - {problem}")

        # The official schema check is reported separately and never conflated
        # with the structural one above.
        official = schema_validation.report(doc, args.cbom_version)
        if official["checked"]:
            print(f"  Official CycloneDX {args.cbom_version} JSON Schema: "
                  f"{'PASS' if official['valid'] else 'FAIL'}")
            for problem in official["problems"][:10]:
                print(f"     - {problem}")
            if not official["valid"]:
                return 1
        else:
            print(f"  Official schema validation not run: "
                  f"{official['reason_unavailable']}")
        if not ok:
            return 1
    # A FAILED scan has no inventory; say so in the exit status.
    return 3 if completeness.state_of(stats) == completeness.FAILED else 0


def cmd_serve(args: argparse.Namespace) -> int:
    """Serve the console. Refuses a non-loopback bind without CD_TOKEN."""
    from . import auth
    try:
        auth.check_binding(args.host)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    import uvicorn
    print(f"  {config.PRODUCT_NAME} console on http://{args.host}:{args.port}")
    uvicorn.run("app.api:app", host=args.host, port=args.port, log_level="warning")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cryptodrishti")
    sub = parser.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a directory or a local image archive")
    s.add_argument("path")
    s.add_argument("--image", default="", help="scan PATH as a container image archive; "
                   "value selects the image in a multi-image archive")
    s.add_argument("--sensors", default="",
                   help=f"comma-separated subset of: {', '.join(orchestrator.DEFAULT_SENSORS)}")
    s.add_argument("--endpoint", action="append", default=[],
                   help="authorised TLS endpoint host:port (repeatable)")
    s.add_argument("--profile", default=recommend.PROFILE_GENERAL,
                   choices=list(recommend.PROFILES))
    s.add_argument("--time-budget", type=float, default=None,
                   help="wall-clock budget in seconds (default CD_SCAN_SECONDS)")
    s.add_argument("--save", action="store_true",
                   help="persist the scan to the console database")
    s.add_argument("--label", default="")
    s.add_argument("--top", type=int, default=20)
    s.add_argument("--max-files", type=int, default=0,
                   help=f"source file limit (default {config.MAX_FILES})")
    s.add_argument("--cbom", default="", help="write a CycloneDX CBOM here")
    s.add_argument("--cbom-version", default=cbom.SPEC_VERSION,
                   choices=list(cbom.SUPPORTED_SPEC_VERSIONS),
                   help="CycloneDX specification version to emit")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("serve", help="start the web console (same as run.py)")
    v.add_argument("--host", default=config.HOST)
    v.add_argument("--port", type=int, default=config.PORT)
    v.set_defaults(func=cmd_serve)

    sub.add_parser("version", help="print the version").set_defaults(
        func=lambda a: print(f"{config.PRODUCT_NAME} {config.PRODUCT_VERSION}") or 0)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())


def _entry() -> None:
    """Console-script entry point installed as `cryptodrishti`."""
    sys.exit(main())
