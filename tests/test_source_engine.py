"""The source engine itself: time, coverage, comments and file types.

What each rule recognises is tested elsewhere. These tests are about the
machinery every rule runs on.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from app import completeness, fspolicy
from app.knowledge import rules_source as rs
from app.scanners import source
from app.scanners.sourcetext import SourceText


def _scan(text: str, name: str, problems: list | None = None):
    return source.analyse_text(text, name, name, problems)


def _hits(text: str, name: str):
    return [(f.rule_id, f.evidence[0].line) for f in _scan(text, name)]


# -- time ------------------------------------------------------------------

def test_a_file_at_the_size_limit_is_analysed_in_seconds():
    """1.96 MB of attribute expressions ran for minutes when the file was
    split into lines again for every one of them."""
    start = time.process_time()
    _scan("a.b\n" * 490_000, "x.py")
    assert time.process_time() - start < 30


@pytest.mark.parametrize("text, name", [
    ("random.random()\n" * 400_000, "x.py"),
    ("Math.random();" * 400_000, "x.js"),
])
def test_the_scan_deadline_stops_work_inside_a_file(text, name):
    problems: list[str] = []
    start = time.monotonic()
    found = source.analyse_text(text[:1_900_000], name, name, problems,
                                deadline=start + 0.05)
    assert time.monotonic() - start < 15
    assert problems == [f"{source.DEADLINE}: {name}"]
    assert len(found) < 100_000


def test_a_file_over_the_per_file_limit_is_counted_as_not_inspected(
        tmp_path: Path, monkeypatch):
    monkeypatch.setattr(source, "FILE_SECONDS", 0.0)
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    _, stats = source.scan(tmp_path)
    assert stats["coverage"]["source"]["not_inspected"] == {source.FILE_LIMIT: 1}
    assert stats["source_cut_short"] == ["a.py"]


@pytest.mark.parametrize("unit", ['"', "'", "`", '\\"', "/", "/[", "(/[", "/*",
                                  "<<<A\n", 'r#"', '"""', "=begin\n", "?>", "#"])
@pytest.mark.parametrize("lang", sorted(set(rs.EXT_LANG.values())))
def test_unterminated_delimiters_do_not_make_the_lexer_quadratic(lang, unit):
    start = time.process_time()
    SourceText((unit * 200_000)[:200_000], lang).in_comment(0)
    assert time.process_time() - start < 5


# -- coverage ----------------------------------------------------------------

PYTHON_2 = "import hashlib\nprint 'x'\nh = hashlib.md5(data)\n"


def test_python_that_does_not_parse_is_counted_and_still_pattern_matched(tmp_path):
    (tmp_path / "old.py").write_text(PYTHON_2)
    found, stats = source.scan(tmp_path)
    assert [f.rule_id for f in found] == ["py.hashlib.weak"]
    assert stats["coverage"]["source"]["not_inspected"] == {source.UNPARSED: 1}
    stats["sensors_run"] = ["source"]
    assert completeness.assess(stats, ["source"])["state"] == completeness.PARTIAL


def test_a_byte_order_mark_is_not_a_syntax_error():
    problems: list[str] = []
    found = _scan("\ufeffimport hashlib\nhashlib.md5(b'')\n", "x.py", problems)
    assert problems == [] and found[0].rule_id == "py.ast.hashlib.md5"


def test_a_rule_that_raises_is_counted(tmp_path, monkeypatch):
    def boom(m):
        raise KeyError("x")
    rule = rs.SourceRule("t.boom", ("go",), "boom", boom, "t")
    monkeypatch.setitem(rs._BY_LANG, "go", [rule])
    (tmp_path / "a.go").write_text("boom()\n")
    _, stats = source.scan(tmp_path)
    assert stats["coverage"]["source"]["not_inspected"] == {source.RULE_RAISED: 1}


def test_source_in_a_language_without_rules_is_reported_as_excluded(tmp_path):
    (tmp_path / "a.pl").write_text("use Digest::MD5;\n")
    (tmp_path / "notes.txt").write_text("md5\n")
    _, stats = source.scan(tmp_path)
    assert stats["coverage"]["source"]["excluded"] == {
        "no rules for this language (.pl)": 1}


# -- file types --------------------------------------------------------------

def test_cython_gets_python_and_c_rules_and_is_not_called_unparseable(tmp_path):
    (tmp_path / "low.pyx").write_text(
        "cdef extern from 'openssl/evp.h':\n"
        "    const EVP_CIPHER *EVP_aes_256_ctr()\n"
        "cdef f(data):\n"
        "    return hashlib.blake2b(data)\n")
    found, stats = source.scan(tmp_path)
    assert {f.algorithm for f in found} == {"aes-256", "blake2b"}
    assert stats["coverage"]["source"]["not_inspected"] == {}


@pytest.mark.parametrize("name, lang", [
    ("a.mts", "js"), ("a.cts", "js"), ("a.tsx", "js"), ("a.hh", "c"),
    ("a.CPP", "c"), ("build.gradle.kts", "java"), ("a.phtml", "php"),
    ("a.rake", "ruby"), ("a.gemspec", "ruby"), ("a.pxd", "cython"),
    ("a.txt", None), ("py", None),
])
def test_extension_map(name, lang):
    assert rs.language_for(name) == lang


def test_the_root_may_be_a_single_file(tmp_path):
    p = tmp_path / "one.py"
    p.write_text("import hashlib\nhashlib.md5(b'')\n")
    policy = fspolicy.FsPolicy(root=p)
    found, stats = source.scan(p, policy=policy)
    assert stats["files_scanned"] == 1
    assert found[0].evidence[0].location == "one.py"


def test_files_are_visited_in_name_order(tmp_path):
    for name in ("b/z.py", "b/a.py", "a/m.py", "c.py"):
        p = tmp_path / name
        p.parent.mkdir(exist_ok=True)
        p.write_text("x = 1\n")
    got = [str(p.relative_to(tmp_path)) for p in source.iter_source_files(tmp_path)]
    assert got == ["c.py", "a/m.py", "b/a.py", "b/z.py"]


# -- comments ----------------------------------------------------------------

@pytest.mark.parametrize("text, name", [
    ("x = 1  # hashlib.md5(b'')\n", "x.py"),
    ('def f():\n    """Calls hashlib.md5(x) once."""\n', "x.py"),
    ('def f():\n    """\n    hashlib.md5(x)\n    """\n  print 1\n', "x.py"),
    ("int x; // EVP_aes_128_cbc()\n", "x.c"),
    ("/*\n EVP_aes_128_cbc()\n*/\n", "x.c"),
    ("#undef EVP_aes_128_cbc\n", "x.c"),
    ("#if defined(EVP_aes_128_cbc) \\\n || defined(EVP_aes_256_cbc)\n", "x.c"),
    ("#define EVP_aes_128_cbc my_cbc\n", "x.c"),
    ("<?php\n$a = 1; # md5($x)\n", "x.php"),
    ("<?php\n/* md5($x) */\n", "x.php"),
    ("x = 1 # Digest::MD5\n", "x.rb"),
    ("=begin\nDigest::MD5\n=end\n", "x.rb"),
    ("let a = 1; // Md5::new()\n", "x.rs"),
    ("fn f<'a>(x: &'a str) {} // Md5::new()\n", "x.rs"),
])
def test_comments_and_docstrings_produce_nothing(text, name):
    assert _hits(text, name) == []


@pytest.mark.parametrize("text, name, line", [
    # `#` and `*` open no comment in C. Both forms are how libssh2 and
    # OpenSSL name most of what they use.
    ("#define CIPH EVP_aes_128_cbc()\n", "x.c", 1),
    ("void f(void) {\n  *c = EVP_aes_128_cbc();\n}\n", "x.c", 2),
    # `;` and `--` open none in JavaScript.
    (";(function(){createHash('md5')})()\n", "x.js", 1),
    # A comment marker inside a string, a character or a regular expression.
    ('<?php\n$u = "http://x"; $h = md5($u);\n', "x.php", 2),
    ("<p>don't</p>\n<?php $h = md5('//'); $h = md5($u);\n", "x.php", 2),
    ("var u = 'http://x', h = createHash('md5');\n", "x.js", 1),
    (r"var r = /^https?:\/\//, h = createHash('md5');" + "\n", "x.js", 1),
    ("var r = x.replace(/[/*]/g, ''); createHash('md5')\n", "x.js", 1),
    ("let c = '\"'; let h = Md5::new(); // \"\n", "x.rs", 1),
    ('x = "#{a}"; Digest::MD5\n', "x.rb", 1),
    ('x = f("""\n# not a comment\n"""); y = hashlib.md5(x)\nprint 1\n', "x.py", 3),
    ('c := "/*"; h := md5.New()\n', "x.go", 1),
])
def test_code_that_resembles_a_comment_is_read(text, name, line):
    assert line in [n for _, n in _hits(text, name)]


def test_carriage_returns_do_not_shift_line_numbers():
    for eol in ("\r\n", "\r"):
        assert _hits(f"import hashlib{eol}{eol}hashlib.md5(b''){eol}", "x.py") == [
            ("py.ast.hashlib.md5", 3)]


# -- depth and packaging ------------------------------------------------------

def test_every_language_states_how_deep_its_rules_go(tmp_path):
    assert set(rs.LANGUAGE_DEPTH) == set(rs.EXT_LANG.values())
    assert set(rs.LANGUAGE_DEPTH.values()) <= {"broad", "limited", "generic"}
    (tmp_path / "a.cs").write_text("class A {}\n")
    _, stats = source.scan(tmp_path)
    assert stats["languages"] == {"csharp": 1}
    assert stats["language_depth"] == {"csharp": rs.LANGUAGE_DEPTH["csharp"]}


def test_the_former_rules_module_is_the_same_rules():
    from app.knowledge import rules
    assert rs.RULES is rules.RULES
    ids = [r.id for r in rs.RULES]
    assert len(ids) == len(set(ids))


def test_every_package_directory_is_declared_for_the_wheel():
    import tomllib
    root = Path(__file__).resolve().parent.parent
    declared = set(tomllib.loads((root / "pyproject.toml").read_text())
                   ["tool"]["setuptools"]["packages"])
    present = {".".join(p.parent.relative_to(root).parts)
               for p in (root / "app").rglob("__init__.py")}
    assert present <= declared
