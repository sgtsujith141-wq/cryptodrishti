"""Research experiment tooling (Phase D)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from experiments import ablation, common as C, heldout  # noqa: E402


# ---- rank statistics, against hand-computed values ----------------------

def test_kendall_tau_b_hand_values():
    assert C.kendall_tau_b([1, 2, 3, 4], [1, 2, 3, 4]) == 1.0
    assert C.kendall_tau_b([1, 2, 3, 4], [4, 3, 2, 1]) == -1.0
    # 1 discordant pair of 6: (5 - 1) / 6
    assert C.kendall_tau_b([1, 2, 3, 4], [1, 3, 2, 4]) == round(4 / 6, 4)
    # ties: x=[1,1,2], y=[1,2,3]: nc=2, nd=0, tx=1, ty=0 -> 2/sqrt(3*2)
    assert C.kendall_tau_b([1, 1, 2], [1, 2, 3]) == round(2 / (6 ** 0.5), 4)
    assert C.kendall_tau_b([1, 1], [2, 2]) is None


def test_top_k_overlap():
    assert C.top_k_overlap(list("abcdef"), list("abcxyz"), 4) == 0.75
    assert C.top_k_overlap(list("ab"), list("ba"), 10) == 1.0


# ---- held-out freeze / verify / evaluate --------------------------------

def _corpus(tmp_path):
    corpus = tmp_path / "corpus"
    (corpus / "src").mkdir(parents=True)
    (corpus / "src" / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (corpus / "src" / "clean.py").write_text("x = 1\n")
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({
        "labelled_by": "an independent reviewer (test fixture)",
        "provenance_note": "written from the code, not from tool output",
        "expected": [{"file": "src/a.py", "line": 2, "algorithm": "md5",
                      "purpose": "hashing", "assurance": "used", "scanner": "source"}],
        "negative_files": [{"file": "src/clean.py", "why": "no crypto"}],
    }))
    return corpus, labels


def test_freeze_then_evaluate(tmp_path):
    corpus, labels = _corpus(tmp_path)
    frozen = heldout.freeze(corpus, labels)
    assert set(frozen["files"]) == {"src/a.py", "src/clean.py"}
    r = heldout.evaluate(frozen)
    assert r["historical"]["overall"]["tp"] == 1
    assert r["historical"]["overall"]["fp"] == 0
    assert r["strict"]["end_to_end_accuracy"]["correct"] == 1


@pytest.mark.parametrize("tamper", ["edit_code", "add_file", "remove_file", "edit_labels"])
def test_any_change_after_freezing_is_refused(tmp_path, tamper):
    corpus, labels = _corpus(tmp_path)
    frozen = heldout.freeze(corpus, labels)
    if tamper == "edit_code":
        (corpus / "src" / "clean.py").write_text("x = 2\n")
    elif tamper == "add_file":
        (corpus / "src" / "new.py").write_text("")
    elif tamper == "remove_file":
        (corpus / "src" / "clean.py").unlink()
    else:
        d = json.loads(labels.read_text())
        d["expected"][0]["purpose"] = "authentication"
        labels.write_text(json.dumps(d))
    with pytest.raises(heldout.FrozenManifestError):
        heldout.evaluate(frozen)


def test_labels_must_name_the_labeller_and_real_files(tmp_path):
    corpus, labels = _corpus(tmp_path)
    d = json.loads(labels.read_text())
    d["labelled_by"] = " "
    labels.write_text(json.dumps(d))
    with pytest.raises(ValueError, match="labelled_by"):
        heldout.freeze(corpus, labels)
    d["labelled_by"] = "x"
    d["expected"][0]["file"] = "src/missing.py"
    labels.write_text(json.dumps(d))
    with pytest.raises(ValueError, match="not in the corpus"):
        heldout.freeze(corpus, labels)


def test_freeze_cli_never_overwrites(tmp_path):
    corpus, labels = _corpus(tmp_path)
    out = tmp_path / "frozen.json"
    assert heldout.main(["freeze", str(corpus), str(labels), "--out", str(out)]) == 0
    first = out.read_text()
    assert heldout.main(["freeze", str(corpus), str(labels), "--out", str(out)]) == 2
    assert out.read_text() == first


# ---- ablation outcome rules ---------------------------------------------

class _F:
    def __init__(self, alg, rec):
        self.algorithm, self.recommendation = alg, rec


@pytest.mark.parametrize("alg,rec,label,want", [
    ("rsa", {"target": "ml-dsa-65"}, "signature", "consistent"),
    ("rsa", {"target": "x25519-ml-kem-768"}, "signature", "wrong_type"),
    ("rsa", {"target": "", "unresolved": True}, "signature", "unresolved"),
    ("rsa", {"target": "", "unresolved": True}, "unknown", "correctly_unresolved"),
    ("rsa", {"target": "ml-dsa-65"}, "unknown", "wrong_type"),
    ("aes-256", {"target": "aes-256"}, "encryption", "no_change"),
    ("weak-rng", {"target": ""}, "randomness", "action_only"),
    ("tls1.2", {"target": "x25519-ml-kem-768"}, "transport", "consistent"),
    ("rsa", {"target": "x25519-ml-kem-768"}, "encryption", "consistent"),
    ("rsa", None, "signature", "none"),
])
def test_recommendation_outcomes(alg, rec, label, want):
    assert ablation.rec_outcome(_F(alg, rec), {"purpose": label}) == want
