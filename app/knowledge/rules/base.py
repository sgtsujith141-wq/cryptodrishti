"""What a source rule is, and how it is matched."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

try:
    from re import _parser          # not public; without it rules only run slower
except ImportError:                 # pragma: no cover
    _parser = None

from ...models import ASSET_ALGORITHM, ASSURANCE_USED


def _literal_sets(items, exact: set, found: list) -> set:
    """Follow a parsed pattern, extending the literal strings matched so far.

    ``exact`` holds the texts the pattern can have matched up to here since it
    last matched something that is not literal. When that happens the set is
    complete: it is added to ``found`` and a new one is begun.
    """
    for op, arg in items:
        name = str(op)
        if name == "LITERAL":
            exact = {e + chr(arg) for e in exact}
            continue
        if (name == "IN" and all(str(kind) == "LITERAL" for kind, _ in arg)
                and len(exact) * len(arg) <= 60):
            exact = {e + chr(c) for e in exact for _, c in arg}
            continue
        if name in ("AT", "ASSERT", "ASSERT_NOT"):
            continue                             # matches no text of its own
        if name == "SUBPATTERN" and not arg[1] & re.IGNORECASE:
            exact = _literal_sets(arg[-1], exact, found)
            continue
        if name == "BRANCH":
            alternatives = []
            for alternative in arg[1]:
                inner: list[set] = []
                inner.append(_literal_sets(alternative, {""}, inner))
                alternatives.append(inner)
            tails = set().union(*(inner[-1] for inner in alternatives))
            if (all(len(inner) == 1 for inner in alternatives)
                    and len(exact) * len(tails) <= 60):
                exact = {e + t for e in exact for t in tails}
                continue
            # Whichever alternative matched, one of its own strings is there.
            found += [exact, set().union(*map(_best, alternatives))]
        else:
            found.append(exact)
            if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and arg[0]:
                found.append(_literal_sets(arg[2], {""}, found))
        exact = {""}
    return exact


def _best(sets: list) -> set:
    """The most selective set: the one whose shortest string is longest, and
    of equals the last, because the end of a name says more than its start."""
    return max(reversed(sets), key=lambda s: min(map(len, s)))


def required_literals(pattern: str, flags: int = 0) -> tuple[str, ...]:
    """Strings of which every match contains at least one; empty if unknown."""
    if _parser is None:
        return ()
    parsed = _parser.parse(pattern, flags)
    if parsed.state.flags & re.IGNORECASE:
        return ()
    found: list[set] = []
    found.append(_literal_sets(parsed, {""}, found))
    best = _best(found)
    return tuple(sorted(best)) if min(map(len, best)) >= 3 else ()


@dataclass
class SourceRule:
    id: str
    languages: tuple[str, ...]
    pattern: str
    resolve: Callable[[re.Match], dict]
    title: str
    detail: str = ""
    confidence: float = 0.75
    asset_type: str = ASSET_ALGORITHM
    flags: int = 0
    # What the matched API is *for*, when the API itself settles it. An
    # `RSA_sign` call is a signature whatever the key is; a
    # `KeyPairGenerator.getInstance("RSA")` call settles nothing, so it leaves
    # this empty and the finding stays purpose-unknown.
    purpose: str = ""
    # What the match proves. Source rules match call sites, so the default is
    # USED; rules that match an import or a provider reference override it.
    assurance: str = ASSURANCE_USED
    _compiled: Optional[re.Pattern] = None
    _literals: tuple[str, ...] = ()

    def compiled(self) -> re.Pattern:
        if self._compiled is None:
            self._literals = required_literals(self.pattern, self.flags)
            self._compiled = re.compile(self.pattern, self.flags)
        return self._compiled

    def matches(self, text: str) -> Iterator[re.Match]:
        """Every match in ``text``.

        Asking whether a word is in a file is ten times cheaper than searching
        the file for a pattern, and for most rules in most files it is all
        that has to be asked.
        """
        pattern = self.compiled()
        if self._literals and not any(w in text for w in self._literals):
            return iter(())
        return pattern.finditer(text)

    def applies_to(self, lang: str) -> bool:
        return "*" in self.languages or lang in self.languages
