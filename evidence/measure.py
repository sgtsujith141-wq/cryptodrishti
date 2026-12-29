#!/usr/bin/env python3
"""Measure source-code detection against labelled lines in real projects.

    python evidence/measure.py --targets DIR                    all projects
    python evidence/measure.py --targets DIR --project go-age   one project
    python evidence/measure.py --targets DIR --json out.json    save the result
    python evidence/measure.py --compare OLD.json NEW.json      what changed
    python evidence/measure.py --unjudged RESULT.json -n 25     findings to review

**What the numbers are.** Shares of the labels in ``evidence/labels``, which
are a purposive development sample (see README.md). They are not project-wide
recall and not an estimate for unseen code.

**What counts as found.** A finding of the *source* sensor on the labelled
line, naming the labelled algorithm. A dependency, certificate, configuration
or binary finding never counts. One finding can satisfy one label, so a single
row cannot be credited twice. How the names agree is recorded:

    exact          the same registry key, or an alternative the label accepts
    less-specific  the family without its parameter (``aes`` for ``aes-256``)
    more-specific  a parameter the label does not state

A finding inside the same multi-line call but on another of its lines is
counted as ``nearby``, in its own column, never as found. The range is the
label's ``call_lines``, fixed when the label was written; there is no plus or
minus N lines rule.

**What does not count as found.** ``unresolved`` (the tool pointed at the line
and said "unknown"), ``wrong-algorithm`` (it named one that is not on the
line) and ``missed`` (nothing on the line).

**Findings.** Every finding the tool places in production code is ``true``,
``false``, ``unresolved`` or ``unjudged``. The verdict comes from a label on
that line or from ``evidence/reviewed``. An unjudged finding is not assumed
right: precision is printed as a range whose lower end counts every unjudged
finding as wrong and whose upper end counts it as right.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fetch  # noqa: E402

SCHEMA = 1
STATUSES = ("found", "nearby", "unresolved", "wrong-algorithm", "missed")
PREFIX = "unregistered:"

# A finding: where, what, what for. The rule id is carried for the reader only.
Row = dict[str, Any]


# --------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------

def key(name: str) -> str:
    """An algorithm the registry gained after the labels were written has the
    same name without the prefix, so labels need no edit when it does."""
    return name[len(PREFIX):] if name.startswith(PREFIX) else name


def family(name: str) -> Optional[str]:
    """The registry's name for this algorithm with its parameter left out."""
    name = key(name)
    for stem in ("rsa", "ecdsa", "aes", "camellia", "ml-kem", "ml-dsa", "slh-dsa"):
        if name.startswith(stem + "-"):
            return stem
    if name in ("x25519", "x448"):
        return "ecdh"
    if name == "chacha20-poly1305":
        return "chacha20"
    if name.startswith("tls1."):
        return "tls"
    return None


def relation(label: dict, algorithm: str) -> Optional[str]:
    got = key(algorithm)
    want = [key(label["algorithm"]), *map(key, label.get("accept", ()))]
    if got in want:
        return "exact"
    # "unknown" is the right answer only where the label says so.
    if got == "unknown":
        return None
    if family(want[0]) == got:
        return "less-specific"
    if family(got) == want[0]:
        return "more-specific"
    return None


_STRENGTH = {"exact": 0, "less-specific": 1, "more-specific": 2}


# --------------------------------------------------------------------------
# Scoring one project
# --------------------------------------------------------------------------

def purpose_state(label: dict, claimed: Iterable[str]) -> str:
    """Judge every purpose claimed for the usage, not the kindest one: a row
    saying "signature" beside a row saying "encryption" settles nothing."""
    claimed = set(claimed)
    right = {label["purpose"], *label.get("purpose_accept", ())}
    if claimed - right - {"unknown"}:
        return "wrong"
    return "correct" if claimed & right else "unknown"


def match(labels: list[dict], rows: list[Row]) -> dict[str, dict]:
    """Give each label at most one finding and each finding at most one label."""
    at: dict[tuple, list[int]] = defaultdict(list)
    for i, r in enumerate(rows):
        at[(r["file"], r["line"])].append(i)

    used: set[int] = set()
    out: dict[str, dict] = {}

    def assign(status: str, lines: Callable[[dict], Iterable[int]]) -> None:
        pairs = []
        for li, lab in enumerate(labels):
            if lab["id"] in out:
                continue
            for line in lines(lab):
                for i in at.get((lab["file"], line), ()):
                    rel = relation(lab, rows[i]["algorithm"])
                    if rel and i not in used:
                        good = purpose_state(lab, [rows[i]["purpose"]])
                        pairs.append((_STRENGTH[rel], good != "correct", good == "wrong",
                                      abs(line - lab["line"]), li, i, rel))
        for *_, li, i, rel in sorted(pairs):
            lab = labels[li]
            if lab["id"] in out or i in used:
                continue
            used.add(i)
            out[lab["id"]] = {"status": status, "match": rel, "row": i}

    # Exact lines first, for all labels, so that a neighbour's call range can
    # never take a finding away from the line it is on.
    assign("found", lambda lab: (lab["line"],))
    assign("nearby", lambda lab: range(*_span(lab)))

    by_line: dict[tuple, list[dict]] = defaultdict(list)
    for lab in labels:
        by_line[(lab["file"], lab["line"])].append(lab)

    for lab in labels:
        here = [rows[i] for i in at.get((lab["file"], lab["line"]), ())]
        got = out.get(lab["id"])
        if got:
            row = rows[got["row"]]
            same = [rows[i]["purpose"] for i in at[(row["file"], row["line"])]
                    if key(rows[i]["algorithm"]) == key(row["algorithm"])]
            got["purpose"] = purpose_state(lab, same)
            got["mode"] = ("" if not lab.get("mode") else "missing" if not row["mode"]
                           else "right" if row["mode"].lower() == lab["mode"] else "wrong")
        elif any(r["algorithm"] == "unknown" for r in here):
            out[lab["id"]] = {"status": "unresolved"}
        else:
            # Another algorithm that really is on the line is a finding about
            # that algorithm, not a wrong answer about this one.
            others = by_line[(lab["file"], lab["line"])]
            also = {key(a) for a in lab.get("also_on_line", ())}
            odd = [r for r in here if key(r["algorithm"]) not in also
                   and family(r["algorithm"]) not in also
                   and not any(relation(o, r["algorithm"]) for o in others)]
            out[lab["id"]] = {"status": "wrong-algorithm" if odd else "missed"}
            if odd:
                out[lab["id"]]["reported"] = sorted({r["algorithm"] for r in odd})
    return out


def _span(lab: dict) -> tuple[int, int]:
    lo, hi = lab.get("call_lines", (lab["line"], lab["line"]))
    return lo, hi + 1


def judge(labels: list[dict], reviewed: list[dict], rows: list[Row],
          matched: dict[str, dict]) -> list[dict]:
    """A verdict for every finding: from a review of it, else from the label
    it matched, or that calls it wrong, on its own line; else none."""
    review = {(v["file"], v["line"], key(v["algorithm"]), v["purpose"]): v for v in reviewed}
    lab_of = {m["row"]: lab for lab in labels
              if (m := matched[lab["id"]])["status"] == "found"}
    denied = {(lab["file"], lab["line"], a) for lab in labels
              for a in matched[lab["id"]].get("reported", ())}
    out = []
    for i, r in enumerate(rows):
        v = review.get((r["file"], r["line"], key(r["algorithm"]), r["purpose"]))
        if v:
            verdict, why, by = v["verdict"], v.get("why", ""), "review"
        elif i in lab_of:
            lab, by, why = lab_of[i], "label", ""
            state = purpose_state(lab, [r["purpose"]])
            if key(r["algorithm"]) == "unknown":
                verdict = "unresolved"
            elif state == "wrong":
                verdict, why = "false", "wrong-purpose"
            else:
                verdict = "true"
        elif (r["file"], r["line"], r["algorithm"]) in denied:
            verdict, why, by = "false", "wrong-algorithm", "label"
        else:
            verdict, why, by = "unjudged", "", ""
        out.append({**r, "verdict": verdict, "why": why, "by": by})
    return out


# --------------------------------------------------------------------------
# Tallies
# --------------------------------------------------------------------------

def tally(labels: Iterable[dict], matched: dict[str, dict]) -> dict:
    c: Counter = Counter()
    n = 0
    for lab in labels:
        m = matched[lab["id"]]
        n += 1
        c[m["status"]] += 1
        if m["status"] == "found":
            c["purpose-" + m["purpose"]] += 1
            c["name-" + m["match"]] += 1
            if m.get("mode"):
                c["mode-" + m["mode"]] += 1
    out = {"labels": n, **{s: c[s] for s in STATUSES},
           "purpose": {s: c["purpose-" + s] for s in ("correct", "unknown", "wrong")},
           "name": {s: c["name-" + s] for s in _STRENGTH},
           "mode": {s: c["mode-" + s] for s in ("right", "missing", "wrong")}}
    out["found_share"] = round(out["found"] / n, 4) if n else None
    out["fully_correct_share"] = round(out["purpose"]["correct"] / n, 4) if n else None
    return out


def views(labels: list[dict], matched: dict[str, dict]) -> dict:
    qv = [x for x in labels if x["quantum_vulnerable"]]
    prod = [x for x in labels if x["context"] == "production"]
    return {"all": tally(labels, matched),
            "quantum_vulnerable": tally(qv, matched),
            "production": tally(prod, matched),
            "production_quantum_vulnerable":
                tally([x for x in prod if x["quantum_vulnerable"]], matched)}


def precision(judged: Iterable[dict]) -> dict:
    """Production findings only, as the tool itself classes the path."""
    c: Counter = Counter()
    why: Counter = Counter()
    for f in judged:
        if f["context"] == "test":
            continue
        c[f["verdict"]] += 1
        if f["why"]:
            why[f["why"]] += 1
    n = sum(c.values())
    out = {"findings": n, **{v: c[v] for v in ("true", "false", "unresolved", "unjudged")},
           # Remarks on any verdict: "test-code" is test material shown as
           # production, "not-security" a random number nothing depends on.
           "reasons": dict(sorted(why.items()))}
    # "unresolved" names no algorithm, so it is not a correct finding, but it
    # is not a false one either; it stays in the total.
    out["precision_low"] = round(c["true"] / n, 4) if n else None
    out["precision_high"] = round((c["true"] + c["unjudged"]) / n, 4) if n else None
    return out


# --------------------------------------------------------------------------
# Running the tool
# --------------------------------------------------------------------------

def scan(tool: Path, target: Path) -> tuple[list[Row], dict]:
    """Findings of the source sensor, one row per (file, line, algorithm, purpose, mode)."""
    if str(tool) not in sys.path:
        sys.path.insert(0, str(tool))
    from app import orchestrator, store
    from app.engine.normalize import path_class
    store.init()
    result = orchestrator.scan_target(target)
    rows: dict[tuple, Row] = {}
    for f in result.findings:
        if f.scanner != "source":
            continue
        for e in f.evidence:
            k = (e.location, e.line, f.algorithm, f.purpose, f.mode or "")
            rows.setdefault(k, {"file": e.location, "line": e.line, "algorithm": f.algorithm,
                                "purpose": f.purpose, "mode": f.mode or "",
                                "context": path_class(e.location), "rule": f.rule_id})
    comp = result.stats.get("completeness") or {}
    info = {"state": comp.get("state"), "reasons": comp.get("reasons"),
            "sensor_errors": result.stats.get("sensor_errors") or {},
            "languages": result.stats.get("languages"),
            "language_depth": result.stats.get("language_depth")}
    return sorted(rows.values(), key=lambda r: (r["file"], r["line"] or 0, r["algorithm"],
                                                r["purpose"], r["mode"])), info


def check_lines(target: Path, entries: list[dict]) -> list[str]:
    """Labels and reviews are only valid for the source line they were made from."""
    bad, cache = [], {}
    for x in entries:
        if x["file"] not in cache:
            try:
                cache[x["file"]] = (target / x["file"]).read_bytes().split(b"\n")
            except OSError:
                cache[x["file"]] = []
        lines = cache[x["file"]]
        line = lines[x["line"] - 1].strip() if x["line"] <= len(lines) else b""
        if hashlib.sha256(line).hexdigest() != x["line_sha256"]:
            bad.append(f"{x['file']}:{x['line']}")
    return bad


def load(name: str, where: str) -> list[dict]:
    p = HERE / where / f"{name}.json"
    if not p.exists():
        return []
    return json.loads(p.read_text(encoding="utf-8"))["labels" if where == "labels" else "findings"]


def measure_project(target: dict, targets: Path, tool: Path,
                    scanner: Callable = scan) -> dict:
    name = target["name"]
    directory = targets / name
    problem = fetch.verify(directory, target)
    if problem:
        raise SystemExit(f"{name}: {problem}. Run evidence/fetch.py first.")
    labels, reviewed = load(name, "labels"), load(name, "reviewed")
    stale = check_lines(directory, labels + reviewed)
    if stale:
        raise SystemExit(f"{name}: source differs from what was labelled at {', '.join(stale[:5])}")
    began = time.time()
    rows, info = scanner(tool, directory)
    matched = match(labels, rows)
    judged = judge(labels, reviewed, rows, matched)
    langs = sorted({x["language"] for x in labels})
    return {
        "commit": target["commit"], "seconds": round(time.time() - began, 1), "scan": info,
        "recall": views(labels, matched),
        "by_language": {g: views([x for x in labels if x["language"] == g], matched)
                        for g in langs},
        "precision": precision(judged),
        "test_findings": sum(f["context"] == "test" for f in judged),
        "labels": {x["id"]: _detail(x, matched[x["id"]]) for x in labels},
        "findings": [[f["file"], f["line"], f["algorithm"], f["purpose"], f["mode"],
                      f["rule"], f["verdict"], f["why"]]
                     for f in judged if f["context"] != "test"],
    }


def _detail(lab: dict, m: dict) -> dict:
    return {"at": f"{lab['file']}:{lab['line']}", "algorithm": lab["algorithm"],
            **{k: v for k, v in m.items() if k != "row" and v}}


def add(parts: list[dict]) -> dict:
    """Sum tallies field by field; shares are recomputed, never averaged."""
    out: dict = {}
    for p in parts:
        for k, v in p.items():
            if isinstance(v, dict):
                out[k] = add([x[k] for x in parts if k in x])
            elif isinstance(v, int):
                out[k] = out.get(k, 0) + v
    if "labels" in out and "purpose" in out:
        n = out["labels"]
        out["found_share"] = round(out["found"] / n, 4) if n else None
        out["fully_correct_share"] = round(out["purpose"]["correct"] / n, 4) if n else None
    if "unjudged" in out:
        n = out["findings"]
        out["precision_low"] = round(out["true"] / n, 4) if n else None
        out["precision_high"] = round((out["true"] + out["unjudged"]) / n, 4) if n else None
    return out


# --------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------

def tool_state(tool: Path) -> dict:
    def git(*a: str) -> str:
        done = subprocess.run(["git", "-C", str(tool), *a], capture_output=True, text=True)
        return done.stdout.strip() if done.returncode == 0 else ""
    # Untracked files count: a new rule file that is not committed still runs.
    changed = [ln for ln in git("status", "--porcelain", "--", "app").splitlines()
               if "__pycache__" not in ln]
    return {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
            "app_tree": git("rev-parse", "HEAD:app"),
            "state": "modified" if changed else "clean", "modified_files": changed}


def digest(where: str) -> str:
    h = hashlib.sha256()
    for p in sorted((HERE / where).glob("*.json")):
        h.update(p.name.encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def environment() -> dict:
    libs = {}
    for lib in ("cryptography", "pydantic", "fastapi", "jsonschema"):
        try:
            libs[lib] = metadata.version(lib)
        except metadata.PackageNotFoundError:
            libs[lib] = None
    return {"python": platform.python_version(), "platform": platform.platform(),
            "libraries": libs}


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def pct(x: Optional[float]) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


_HEAD = (f"{'':20}{'labels':>7}{'found':>7}{'share':>8} |{'purpose':>9}{'unknown':>8}{'wrong':>6}"
         f" |{'nearby':>7}{'unres.':>7}{'wrong alg':>10}{'missed':>7}")


def line(name: str, t: dict) -> str:
    p = t["purpose"]
    return (f"{name:20}{t['labels']:>7}{t['found']:>7}{pct(t['found_share']):>8} |"
            f"{p['correct']:>9}{p['unknown']:>8}{p['wrong']:>6} |"
            f"{t['nearby']:>7}{t['unresolved']:>7}{t['wrong-algorithm']:>10}{t['missed']:>7}")


def render(result: dict) -> str:
    out = []
    tool = result["tool"]
    out.append(f"tool {tool['commit'][:12]} tree {tool['tree'][:12]} ({tool['state']}), "
               f"python {result['environment']['python']}")
    out.append("Development sample chosen by AI labellers; not project-wide recall, not unseen code.")
    for view, title in (("all", "All labels"),
                        ("quantum_vulnerable", "Quantum-vulnerable labels"),
                        ("production", "Production-code labels")):
        out += ["", title, _HEAD]
        for name, p in result["projects"].items():
            if p["recall"][view]["labels"]:
                out.append(line(name, p["recall"][view]))
        out.append("-" * len(_HEAD))
        for lang, v in result["by_language"].items():
            if v[view]["labels"]:
                out.append(line(lang, v[view]))
        out.append("-" * len(_HEAD))
        out.append(line("TOTAL", result["overall"][view]))
    out += ["", "Findings the tool places in production code",
            f"{'':20}{'findings':>9}{'true':>6}{'false':>7}{'unresolved':>12}{'unjudged':>10}"
            f"{'precision between':>21}"]
    for name, p in [*((n, p["precision"]) for n, p in result["projects"].items()),
                    ("TOTAL", result["precision"])]:
        out.append(f"{name:20}{p['findings']:>9}{p['true']:>6}{p['false']:>7}{p['unresolved']:>12}"
                   f"{p['unjudged']:>10}{pct(p['precision_low']) + ' and ' + pct(p['precision_high']):>21}")
    out.append("  " + ", ".join(f"{k} {v}" for k, v in result["precision"]["reasons"].items()))
    p = result["precision"]
    if p["unjudged"] * 2 > p["findings"]:
        out.append(f"  {p['unjudged']} of {p['findings']} findings are unjudged. A detector that reports "
                   "everything finds every label too: do not quote the found share without this line.")
    name = result["overall"]["all"]["name"]
    out.append("Found labels by name given: " + ", ".join(f"{k} {v}" for k, v in name.items()))
    bad = [n for n, p in result["projects"].items() if p["scan"].get("sensor_errors")]
    if bad:
        out.append(f"\nSENSOR ERRORS in {', '.join(bad)}: these numbers are not comparable.")
    return "\n".join(out)


def compare(old: dict, new: dict) -> str:
    out = []
    if old["labels_sha256"] != new["labels_sha256"]:
        out.append("NOTE: the labels differ between these runs; a change may be a label edit.")
    if old["reviewed_sha256"] != new["reviewed_sha256"]:
        out.append("NOTE: the reviewed findings differ between these runs.")
    only = set(old["projects"]) ^ set(new["projects"])
    if only:
        out.append(f"NOTE: not in both runs, left out here: {', '.join(sorted(only))}")
    names = [n for n in new["projects"] if n in old["projects"]]

    def short(m: dict) -> str:
        return m["status"] + (f", purpose {m['purpose']}" if m.get("purpose") else "")

    gained, lost, other, fresh, regress = [], [], [], [], []
    for n in names:
        a, b = old["projects"][n], new["projects"][n]
        for i, m in b["labels"].items():
            was = a["labels"].get(i)
            if not was or short(was) == short(m):
                continue
            text = f"  {i:24}{m['algorithm']:24}{m['at']}  ({short(was)} -> {short(m)})"
            if m["status"] == "found" != was["status"]:
                gained.append(text)
            elif was["status"] == "found" != m["status"]:
                lost.append(text)
            else:
                other.append(text)
        seen = {tuple(f[:5]) for f in a["findings"]}
        for f in b["findings"]:
            if tuple(f[:5]) in seen or f[6] not in ("unjudged", "false"):
                continue
            text = f"  {n}/{f[0]}:{f[1]}  {f[2]}, {f[3]}{', ' + f[4] if f[4] else ''}  [{f[5]}]"
            (fresh if f[6] == "unjudged" else regress).append(text + (f"  {f[7]}" if f[7] else ""))
    ta, tb = (add([r["projects"][n]["recall"]["all"] for n in names]) for r in (old, new))
    out += [_HEAD, line("old", ta), line("new", tb)]
    for title, rows in (("Labels lost", lost), ("Labels gained", gained),
                        ("Labels changed otherwise", other),
                        ("New findings judged false", regress),
                        ("New unjudged findings", fresh)):
        out += ["", f"{title}: {len(rows)}", *rows]
    return "\n".join(out)


def unjudged(result: dict, n: int, seed: int) -> str:
    """A reproducible random sample, so that the reviewer does not pick."""
    out = []
    for name, p in result["projects"].items():
        todo = [f for f in p["findings"] if f[6] == "unjudged"]
        pick = random.Random(f"{seed}/{name}").sample(todo, min(n, len(todo)))
        out += [f"{name}: {len(todo)} unjudged, {len(pick)} drawn",
                *(f"  {f[0]}:{f[1]}\t{f[2]}\t{f[3]}\t{f[4]}\t{f[5]}" for f in sorted(pick))]
    return "\n".join(out)


# --------------------------------------------------------------------------

def run(targets: Path, tool: Path, projects: Optional[list[str]] = None,
        scanner: Callable = scan, log: Callable[[str], None] = lambda s: None) -> dict:
    lock = fetch.load_lock()
    if projects:
        unknown = set(projects) - {t["name"] for t in lock}
        if unknown:
            raise SystemExit(f"not in the lock file: {', '.join(sorted(unknown))}")
        lock = [t for t in lock if t["name"] in projects]
    done: dict[str, dict] = {}
    for t in lock:
        done[t["name"]] = p = measure_project(t, targets, tool, scanner)
        log(f"{t['name']:20}{p['seconds']:>7.1f}s  {p['recall']['all']['found']}"
            f" of {p['recall']['all']['labels']} found")
    langs = sorted({g for p in done.values() for g in p["by_language"]})
    return {
        "schema": SCHEMA, "tool": tool_state(tool), "environment": environment(),
        "labels_sha256": digest("labels"), "reviewed_sha256": digest("reviewed"),
        "overall": add([p["recall"] for p in done.values()]),
        "by_language": {g: add([p["by_language"][g] for p in done.values()
                                if g in p["by_language"]]) for g in langs},
        "precision": add([p["precision"] for p in done.values()]),
        "projects": done,
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--targets", type=Path, help="directory holding the checkouts")
    ap.add_argument("--project", action="append", help="only this project (repeatable)")
    ap.add_argument("--tool", type=Path, default=HERE.parent,
                    help="measure the code in this checkout instead of the one this file is in")
    ap.add_argument("--json", type=Path, help="write the full result here")
    ap.add_argument("--note", help="free text stored with the result")
    ap.add_argument("--compare", nargs=2, type=Path, metavar=("OLD", "NEW"))
    ap.add_argument("--unjudged", type=Path, metavar="RESULT",
                    help="draw findings that still need a verdict")
    ap.add_argument("-n", type=int, default=25, help="how many per project with --unjudged")
    ap.add_argument("--seed", type=int, default=1, help="seed for --unjudged")
    args = ap.parse_args(argv)

    def read(p: Path) -> dict:
        return json.loads(p.read_text(encoding="utf-8"))

    if args.compare:
        print(compare(read(args.compare[0]), read(args.compare[1])))
        return 0
    if args.unjudged:
        print(unjudged(read(args.unjudged), args.n, args.seed))
        return 0
    if not args.targets:
        ap.error("--targets is required")

    # The tool keeps a scan history; a measurement must not write to the user's.
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["CD_DB"] = str(Path(tmp) / "scans.sqlite3")
        result = run(args.targets.resolve(), args.tool.resolve(), args.project,
                     log=lambda s: print(s, file=sys.stderr))
    if args.note:
        result["note"] = args.note
    print(render(result))
    if args.json:
        args.json.write_text(dump(result) + "\n", encoding="utf-8")
    return 0


def dump(x: Any, pad: str = "") -> str:
    """JSON with one label or finding per line, so that two results diff well."""
    inner = list(x.values()) if isinstance(x, dict) else x if isinstance(x, list) else []
    if not any(isinstance(v, (dict, list)) and v for v in inner):
        return json.dumps(x)
    step = pad + " "
    if isinstance(x, dict):
        body = [f"{step}{json.dumps(k)}: {dump(v, step)}" for k, v in x.items()]
        return "{\n" + ",\n".join(body) + f"\n{pad}}}"
    return "[\n" + ",\n".join(step + dump(v, step) for v in x) + f"\n{pad}]"


if __name__ == "__main__":
    sys.exit(main())
