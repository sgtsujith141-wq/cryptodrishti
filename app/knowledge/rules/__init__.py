"""Source-code detection rules.

Each rule is a compiled pattern plus a resolver that turns the match into a
concrete algorithm key and any parameters it can determine (mode, padding,
key size). Resolvers are what separate this from grep: a match on
``Cipher.getInstance("AES/ECB/PKCS5Padding")`` must yield *aes*, *ecb* and
*pkcs5*, not merely "something crypto happened here".

Confidence is assigned per rule and reflects how specific the pattern is. A
rule that matches an unambiguous API call earns a high score; one that matches
a bare identifier earns a low one and is reported as such. We would rather
report `unknown` at 0.4 than claim RSA at 1.0 and be wrong in front of a
cryptographer.

One module per language, each with a ``RULES`` list, plus ``generic`` for the
rules that apply to all of them. Cython has no module: it is read with the
Python and C rules.
"""

from __future__ import annotations

import os
from typing import Optional

from . import c, csharp, generic, go, java, js, php, python, ruby, rust, swift
from .base import SourceRule

EXT_LANG = {
    # Kotlin, Scala and Groovy call the same JCE classes as Java.
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".groovy": "java",
    ".py": "python", ".pyi": "python",
    # Python's grammar does not cover Cython, so these get pattern rules only:
    # the Python ones and, because Cython exists to call C, the C ones.
    ".pyx": "cython", ".pxd": "cython", ".pxi": "cython",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c",
    ".hh": "c", ".hpp": "c", ".hxx": "c", ".m": "c", ".mm": "c",
    ".go": "go",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
    ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js",
    ".cs": "csharp",
    ".rb": "ruby", ".rake": "ruby", ".gemspec": "ruby",
    ".php": "php", ".phtml": "php",
    ".rs": "rust",
    ".swift": "swift",
}

# A language read with the rules of others, in addition to rules of its own.
_ALSO_READ_AS = {"cython": ("python", "c")}

# How much of a language's cryptography its rules find.
#   broad    at least about 85% of labelled uses in real projects
#   limited  rules of its own, but below that
#   generic  only the rules common to every language
# Set from an audit of 893 real uses in 24 public projects, of which the rules
# found and correctly named: Rust 19 of 61, Swift 14 of 48, Python 65 of 234,
# Java 11 of 55, PHP 12 of 63, C 19 of 109, Ruby 8 of 55, Go 10 of 90, C# 1 of
# 29, JavaScript 4 of 149. A language moves up when a measurement on real
# projects says so, not when rules are added.
LANGUAGE_DEPTH = {
    "java": "limited",
    "python": "limited",
    "cython": "limited",
    "c": "limited",
    "go": "limited",
    "js": "limited",
    "csharp": "limited",
    "ruby": "limited",
    "php": "limited",
    "rust": "limited",
    "swift": "limited",
}

# Source code this tool has no rules for. Named so that a scan can say it
# passed over them; anything in neither table is not taken for source code.
NO_RULES_EXT = frozenset({
    ".asm", ".s", ".pl", ".pm", ".sh", ".bash", ".ps1", ".lua", ".dart", ".vb",
    ".fs", ".ex", ".exs", ".erl", ".clj", ".hs", ".ml", ".jl", ".zig", ".nim",
    ".d", ".sol", ".pas", ".f90", ".cob", ".cbl", ".vue", ".svelte", ".jsp",
})

RULES: list[SourceRule] = [
    rule for module in (java, python, c, go, js, csharp, php, ruby, rust, swift, generic)
    for rule in module.RULES
]

# Rules indexed by language for fast dispatch.
_BY_LANG: dict[str, list[SourceRule]] = {}


def rules_for(lang: str) -> list[SourceRule]:
    if lang not in _BY_LANG:
        names = (lang, *_ALSO_READ_AS.get(lang, ()))
        _BY_LANG[lang] = [r for r in RULES if any(r.applies_to(n) for n in names)]
    return _BY_LANG[lang]


def language_for(path: str) -> Optional[str]:
    return EXT_LANG.get(os.path.splitext(path)[1].lower())
