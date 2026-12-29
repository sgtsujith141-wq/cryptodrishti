"""The accuracy harness: it must not flatter the tool.

Everything here runs without the evidence checkouts. The scores in these tests
come from invented rows and say nothing about the tool's accuracy; that is
what evidence/measure.py is for.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
sys.path.insert(0, str(EVIDENCE))

import fetch  # noqa: E402
import measure as M  # noqa: E402

from app.knowledge import algorithms as K  # noqa: E402
from app.knowledge import purposes as P  # noqa: E402


def label(id="a", file="f.c", line=10, algorithm="aes-256", purpose="encryption", **kw):
    return {"id": id, "file": file, "line": line, "algorithm": algorithm, "purpose": purpose,
            "quantum_vulnerable": False, "context": "production", **kw}


def row(file="f.c", line=10, algorithm="aes-256", purpose="encryption", mode="",
        context="production"):
    return {"file": file, "line": line, "algorithm": algorithm, "purpose": purpose,
            "mode": mode, "context": context, "rule": "t"}


def status(labels, rows):
    return {k: v["status"] for k, v in M.match(labels, rows).items()}


# ==========================================================================
# Matching
# ==========================================================================

def test_one_finding_satisfies_one_label_only():
    labels = [label("a", algorithm="aes-128"), label("b", algorithm="aes-256")]
    got = sorted(status(labels, [row(algorithm="aes")]).values())
    assert got == ["found", "missed"]


def test_a_finding_one_line_away_is_not_found():
    for line in (9, 11):
        assert status([label()], [row(line=line)]) == {"a": "missed"}


def test_a_finding_inside_the_same_call_is_nearby_and_never_found():
    labels = [label(call_lines=[9, 12])]
    assert status(labels, [row(line=12)]) == {"a": "nearby"}
    assert status(labels, [row(line=13)]) == {"a": "missed"}
    assert M.tally(labels, M.match(labels, [row(line=12)]))["found"] == 0


def test_a_call_range_cannot_take_a_finding_from_the_line_it_is_on():
    labels = [label("wide", line=10, call_lines=[10, 14]), label("exact", line=12)]
    assert status(labels, [row(line=12)]) == {"wide": "missed", "exact": "found"}


def test_unknown_and_a_different_algorithm_are_not_found():
    assert status([label()], [row(algorithm="unknown")]) == {"a": "unresolved"}
    assert status([label()], [row(algorithm="rsa")]) == {"a": "wrong-algorithm"}


def test_another_algorithm_that_is_on_the_line_is_not_a_wrong_answer():
    labels = [label(algorithm="rsa", purpose="signature", also_on_line=["sha256"])]
    assert status(labels, [row(algorithm="sha256", purpose="hashing")]) == {"a": "missed"}


def test_name_relations_are_recorded_and_do_not_cross_families():
    rel = lambda want, got, **kw: M.relation(label(algorithm=want, **kw), got)
    assert rel("aes-256", "aes-256") == "exact"
    assert rel("aes-256", "aes") == "less-specific"
    assert rel("aes", "aes-256") == "more-specific"
    assert rel("aes-256", "aes-128") is None
    assert rel("sha3-256", "sha3-512") is None
    assert rel("sha512-256", "sha512") is None
    assert rel("ecdh", "ecdsa") is None
    assert rel("ml-kem-1024", "ml-kem-768") is None
    # Registered later under the name the label already carries.
    assert rel("unregistered:poly1305", "poly1305") == "exact"
    # "unknown" is right only where nothing better can be said.
    assert rel("unknown", "unknown") == "exact"
    assert rel("aes", "unknown") is None


def test_claiming_every_purpose_is_wrong_not_correct():
    rows = [row(purpose=p) for p in ("encryption", "signature", "hashing")]
    assert M.match([label()], rows)["a"]["purpose"] == "wrong"
    assert M.match([label()], [row(purpose="unknown")])["a"]["purpose"] == "unknown"
    assert M.match([label()], [row(purpose="unknown"), row()])["a"]["purpose"] == "correct"


def test_a_definite_purpose_where_the_code_settles_none_is_wrong():
    got = M.match([label(purpose="unknown")], [row(purpose="signature")])
    assert got["a"]["purpose"] == "wrong"


# ==========================================================================
# Verdicts on findings
# ==========================================================================

def verdicts(labels, reviewed, rows):
    return M.judge(labels, reviewed, rows, M.match(labels, rows))


def test_an_unjudged_finding_is_not_assumed_right():
    p = M.precision(verdicts([label()], [], [row(), row(line=50), row(line=51)]))
    assert (p["true"], p["unjudged"]) == (1, 2)
    assert (p["precision_low"], p["precision_high"]) == (round(1 / 3, 4), 1.0)


def test_a_review_does_not_carry_over_to_a_different_claim():
    review = [{"file": "f.c", "line": 50, "algorithm": "rsa", "purpose": "unknown",
               "verdict": "true"}]
    out = verdicts([], review, [row(line=50, algorithm="rsa", purpose="unknown"),
                                row(line=50, algorithm="rsa", purpose="signature")])
    assert [f["verdict"] for f in out] == ["true", "unjudged"]


def test_a_wrong_algorithm_or_purpose_on_a_labelled_line_counts_as_false():
    assert verdicts([label()], [], [row(algorithm="rsa")])[0]["verdict"] == "false"
    assert verdicts([label()], [], [row(purpose="hashing")])[0]["verdict"] == "false"


def test_findings_in_test_code_stay_out_of_production_precision():
    assert M.precision(verdicts([], [], [row(context="test")]))["findings"] == 0


# ==========================================================================
# Broken detectors, end to end on a small project
# ==========================================================================

@pytest.fixture
def project(tmp_path, monkeypatch):
    """Ten labelled lines in a file of a hundred."""
    directory = tmp_path / "targets" / "p"
    directory.mkdir(parents=True)
    text = [b"line %d" % n for n in range(1, 101)]
    (directory / "f.c").write_bytes(b"\n".join(text))
    algs = ["rsa", "aes-256", "sha256", "md5", "hmac"] * 2
    labels = [label(f"p/{n}", line=n * 7, algorithm=a, language="c",
                    purpose=K.default_purpose(a) if a != "rsa" else "signature",
                    line_sha256=hashlib.sha256(text[n * 7 - 1]).hexdigest())
              for n, a in enumerate(algs, 1)]
    monkeypatch.setattr(M, "load", lambda name, where: labels if where == "labels" else [])
    monkeypatch.setattr(M.fetch, "verify", lambda d, t: "")
    monkeypatch.setattr(M.fetch, "load_lock", lambda: [{"name": "p", "commit": "0"}])
    return SimpleNamespace(targets=tmp_path / "targets", labels=labels, file=directory / "f.c")


def measured(project, rows):
    r = M.run(project.targets, ROOT, scanner=lambda tool, d: (rows, {}))
    return r["overall"]["all"], r["precision"]


def test_a_detector_that_reports_nothing_scores_zero(project):
    recall, _ = measured(project, [])
    assert (recall["found"], recall["missed"], recall["found_share"]) == (0, 10, 0.0)


def test_a_detector_that_reports_one_algorithm_on_every_line(project):
    recall, prec = measured(project, [row(line=n, algorithm="rsa", purpose="signature")
                                      for n in range(1, 101)])
    assert (recall["found"], recall["wrong-algorithm"]) == (2, 8)
    assert (prec["true"], prec["false"], prec["unjudged"]) == (2, 8, 90)
    assert prec["precision_low"] == 0.02


def test_a_detector_that_reports_everything_everywhere_is_exposed_by_its_findings(project):
    rows = [row(line=n, algorithm=a, purpose="unknown") for n in range(1, 101)
            for a in ("rsa", "aes-256", "sha256", "md5", "hmac")]
    recall, prec = measured(project, rows)
    assert recall["found"] == 10 and recall["purpose"]["correct"] == 0
    assert prec["precision_low"] == 0.02
    text = M.render(M.run(project.targets, ROOT, scanner=lambda t, d: (rows, {})))
    assert "do not quote the found share" in text


def test_labels_refuse_a_changed_source_line(project):
    project.file.write_bytes(project.file.read_bytes().replace(b"line 7\n", b"line x\n"))
    with pytest.raises(SystemExit, match="source differs"):
        measured(project, [])


def test_only_the_source_sensor_is_credited(monkeypatch, tmp_path):
    from app import orchestrator
    ev = [SimpleNamespace(location="f.c", line=10)]
    found = [SimpleNamespace(scanner=s, algorithm="aes-256", purpose="encryption", mode=None,
                             rule_id="r", evidence=ev)
             for s in ("dependency", "certificate", "config", "binary", "source")]
    monkeypatch.setenv("CD_DB", str(tmp_path / "x.sqlite3"))
    for keep, n in ((found[:4], 0), (found, 1)):
        monkeypatch.setattr(orchestrator, "scan_target",
                            lambda p, keep=keep: SimpleNamespace(findings=keep, stats={}))
        rows, _ = M.scan(ROOT, tmp_path)
        assert len(rows) == n


def test_compare_lists_losses_gains_and_new_unjudged_findings(project):
    def result(rows):
        return M.run(project.targets, ROOT, scanner=lambda t, d: (rows, {}))
    text = M.compare(result([row(line=7, algorithm="rsa", purpose="signature")]),
                     result([row(line=14), row(line=90)]))
    assert "Labels lost: 1\n  p/1 " in text
    assert "Labels gained: 1\n  p/2 " in text
    assert "New unjudged findings: 1\n  p/f.c:90" in text


# ==========================================================================
# The data
# ==========================================================================

LABEL_FIELDS = {"id", "file", "line", "algorithm", "purpose", "accept", "purpose_accept", "mode",
                "quantum_vulnerable", "context", "language", "call_lines", "also_on_line", "note",
                "checked", "source", "line_sha256"}
REVIEW_FIELDS = {"file", "line", "algorithm", "purpose", "verdict", "why", "note", "line_sha256"}
# Agreed for this phase; the registry gains them with the per-language rules.
PLANNED_KEYS = {"pbkdf2", "hkdf", "scrypt", "bcrypt", "argon2", "chacha20-poly1305"}


def test_label_files_are_complete_and_well_formed():
    lock = {t["name"]: t for t in fetch.load_lock()}
    files = {p.stem: json.loads(p.read_text()) for p in (EVIDENCE / "labels").glob("*.json")}
    assert set(files) == set(lock)
    ids = []
    for name, data in files.items():
        assert data["commit"] == lock[name]["commit"]
        seen = set()
        for x in data["labels"]:
            ids.append(x["id"])
            # A stray field is how source text would slip into the repository.
            assert set(x) <= LABEL_FIELDS, x["id"]
            assert x["algorithm"] in K.ALGORITHMS or x["algorithm"] in PLANNED_KEYS \
                or x["algorithm"].startswith(M.PREFIX), x["id"]
            assert x["purpose"] in P.ALL and x["context"] in ("production", "test")
            assert x["checked"] in ("line", "context")
            assert (x["file"], x["line"], x["algorithm"]) not in seen, x["id"]
            seen.add((x["file"], x["line"], x["algorithm"]))
            lo, hi = x.get("call_lines", (x["line"], x["line"]))
            assert lo <= x["line"] <= hi and hi - lo <= 12, x["id"]
    assert len(ids) == len(set(ids))


def test_vulnerable_flag_follows_the_registry():
    """Set by hand only where the registry has no answer."""
    for p in (EVIDENCE / "labels").glob("*.json"):
        for x in json.loads(p.read_text())["labels"]:
            a = x["algorithm"]
            if a in K.ALGORITHMS and a != "unknown" and not a.startswith("tls"):
                assert x["quantum_vulnerable"] == (K.ALGORITHMS[a].quantum_class == K.BROKEN), x["id"]


def test_reviewed_files_are_well_formed_and_do_not_contradict_the_labels():
    for p in (EVIDENCE / "reviewed").glob("*.json"):
        labels = M.load(p.stem, "labels")
        for v in json.loads(p.read_text())["findings"]:
            assert set(v) <= REVIEW_FIELDS
            assert v["verdict"] in ("true", "false", "unresolved")
            assert v["verdict"] != "false" or v["why"] in ("not-a-use", "wrong-algorithm",
                                                           "wrong-purpose")
            for x in labels:
                if (x["file"], x["line"]) == (v["file"], v["line"]) and v["verdict"] == "false" \
                        and v["why"] == "not-a-use":
                    assert not M.relation(x, v["algorithm"]), (p.stem, v)


def test_every_correction_refers_to_a_label_or_a_drop():
    ids = {x["id"] for p in (EVIDENCE / "labels").glob("*.json") for x in M.load(p.stem, "labels")}
    for e in json.loads((EVIDENCE / "labels-changelog.json").read_text())["entries"]:
        assert e["reason"]
        assert (e["id"] in ids) != (e["kind"] == "dropped"), e["id"]
