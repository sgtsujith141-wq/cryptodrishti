"""One source file held in memory, with the lookups the rules need.

Every lookup here is built at most once per file and then answered by
bisection. The scanner used to split the file into lines, or count its
newlines from the top, once per syntax node and once per match; a 400 KB file
took ten seconds and a 2 MB one did not finish at all.

Comments are located by a small lexer per language rather than by looking at
how a line starts. ``#`` opens a comment in Python and a preprocessor directive
in C; ``*`` continues a block comment or dereferences a pointer. The lexer
recognises strings as well, only so that ``"http://..."`` is not mistaken for a
comment. It is not a parser: it has to be right about where comments are, and
where a construct defeats it (a JavaScript regular expression it does not
recognise, say) it errs towards calling text code, because a false comment
hides a finding silently and a false hit is visible.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Callable, Iterable, Optional

# None of these can fail once its opening delimiter has matched: the closing
# delimiter is optional or may be the end of the file. A pattern that scans to
# the end of the file and then fails does so again from the next delimiter,
# which is quadratic on a file full of unterminated quotes.
_DQ = r'"(?:[^"\\\n]|\\.)*+"?'
_SQ = r"'(?:[^'\\\n]|\\.)*+'?"
_DQ_MULTI = r'"(?:[^"\\]|\\.)*+"?'
_SQ_MULTI = r"'(?:[^'\\]|\\.)*+'?"
_TRIPLE = r'"""(?:[^"\\]|\\.|"(?!""))*+(?:""")?'
_BLOCK = r"(?P<block>/\*.*?(?:\*/|\Z))"
_LINE = r"(?P<line>//[^\n]*)"

# A JavaScript regular expression can only start where an operand can, which
# is what separates it from a division. Bounded, so that a stray slash costs a
# fixed amount.
_JS_REGEX = (r"(?<=[(,=:\[!&|?{};>])[ \t]{0,40}/(?![/*])"
             r"(?:[^\n/\\\[]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n]){0,100}\]){1,2000}/"
             r"|(?<=\breturn)[ \t]{0,40}/(?![/*])(?:[^\n/\\]|\\[^\n]){1,2000}/")

_LEXERS = {
    "java": "|".join((_TRIPLE, r"'''(?:[^'\\]|\\.|'(?!''))*+(?:''')?",
                      _DQ, _SQ, _BLOCK, _LINE)),
    "c": "|".join((r'\bR"(?P<raw>[^()\\\s"]{0,16})\(.*?(?:\)(?P=raw)"|\Z)',
                   _DQ, _SQ, _BLOCK,
                   # A directive is not code, nor is the name a macro is given;
                   # what the macro expands to is.
                   r"(?P<line>//[^\n]*|^[ \t]*+\#[ \t]*(?:define[ \t]+\w+|"
                   r"(?:undef|if|ifdef|ifndef|elif|error|warning|include|pragma|line)"
                   r"\b(?:[^\n\\]|\\.)*+))")),
    "go": "|".join((r"`[^`]*+`?", _DQ, _SQ, _BLOCK, _LINE)),
    "js": "|".join((r"`(?:[^`\\]|\\.)*+`?", _DQ, _SQ, _BLOCK, _LINE, _JS_REGEX)),
    "csharp": "|".join((r'@\$?"(?:[^"]|"")*+"?', _TRIPLE, _DQ, _SQ, _BLOCK, _LINE)),
    "swift": "|".join((_TRIPLE, _DQ, _BLOCK, _LINE)),
    # 'a is a lifetime, 'a' a character.
    "rust": "|".join((r'\bb?r(?P<raw>#{0,8})".*?(?:"(?P=raw)|\Z)', _DQ_MULTI,
                      r"'(?:\\.[^'\n]{0,9}|[^'\\\n])'", _BLOCK, _LINE)),
    # Text outside <?php ... ?> is output. An apostrophe there opens nothing.
    "php": "|".join((r"\A(?!<\?).*?(?:<\?(?:php\b|=)|\Z)",
                     r"\?>.*?(?:<\?(?:php\b|=)|\Z)",
                     r"<<<[ \t]*(?P<q>[\"']?)(?P<raw>\w+)(?P=q)\n.*?(?:\n[ \t]*(?P=raw)\b|\Z)",
                     _DQ_MULTI, _SQ_MULTI, _BLOCK,
                     r"(?P<line>(?://|\#(?!\[))(?:(?!\?>)[^\n])*)")),
    "ruby": "|".join((r"^=begin\b(?P<block>.*?(?:^=end\b[^\n]*|\Z))", _DQ, _SQ,
                      r"(?:^|(?<=[\s;]))(?P<line>\#(?!\{)[^\n]*)")),
    "python": "|".join((r'(?P<text>(?P<raw>"""|\'\'\')(?:[^\\]|\\.)*?(?:(?P=raw)|\Z)|'
                        + _DQ + "|" + _SQ + ")",
                        r"(?P<line>\#[^\n]*)")),
}
_LEXERS["cython"] = _LEXERS["python"]

_COMPILED: dict[str, re.Pattern] = {}

# A one-line comment longer than this is minified code after a regular
# expression the lexer misread; blanking it would discard the rest of the file.
_LINE_COMMENT_MAX = 1000

_SNIPPET = 200


def _lexer(lang: str) -> Optional[re.Pattern]:
    if lang not in _COMPILED and lang in _LEXERS:
        _COMPILED[lang] = re.compile(_LEXERS[lang], re.DOTALL | re.MULTILINE)
    return _COMPILED.get(lang)


class SourceText:
    """The text of one file, addressed by offset or by 1-based line."""

    def __init__(self, text: str, lang: str = "") -> None:
        # ast.parse rejects a byte-order mark, and the line numbers of the two
        # passes only agree when there is one kind of line ending.
        text = text.removeprefix("\ufeff")
        if "\r" in text:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        self.text = text
        self.lang = lang
        self._starts = [0]
        self._starts.extend(m.end() for m in re.finditer("\n", text))
        # Returns the positions (line, column) of strings that are statements.
        # Set by whoever parsed the file; None means nobody could.
        self.docstrings: Optional[Callable[[], set[tuple[int, int]]]] = None
        self._comments: Optional[tuple[list[int], list[int]]] = None

    def line_of(self, offset: int) -> int:
        return bisect_right(self._starts, offset)

    def snippet(self, line: int) -> str:
        """The start of a line. Never touches more than the part it returns,
        because a minified bundle is one line with thousands of matches."""
        if not 0 < line <= len(self._starts):
            return ""
        start = self._starts[line - 1]
        end = self._starts[line] if line < len(self._starts) else len(self.text)
        return self.text[start:min(end, start + 5 * _SNIPPET)].strip()[:_SNIPPET]

    # -- comments ----------------------------------------------------------

    def in_comment(self, offset: int) -> bool:
        """Whether this offset lies in a comment or a docstring.

        The lexer runs on the first question, so a file with no matches --
        almost every file -- is never lexed.
        """
        if self._comments is None:
            spans = list(self._comment_spans())
            self._comments = [s for s, _ in spans], [e for _, e in spans]
        starts, ends = self._comments
        i = bisect_right(starts, offset) - 1
        return i >= 0 and offset < ends[i]

    def _comment_spans(self) -> Iterable[tuple[int, int]]:
        lexer = _lexer(self.lang)
        if lexer is None:
            return
        groups = lexer.groupindex
        docstrings = self.docstrings() if self.docstrings else None
        for m in lexer.finditer(self.text):
            block = m.group("block") if "block" in groups else None
            if block is not None:
                # One that never closes is a misread `/*`, not the rest of
                # the file.
                if m.end() < len(self.text) or block.endswith(("*/", "=end")):
                    yield m.span()
            elif m.group("line") is not None:
                start, end = m.span("line")
                if end - start <= _LINE_COMMENT_MAX:
                    yield start, end
            elif "text" in groups and self._is_docstring(m, docstrings):
                yield m.span()

    def _is_docstring(self, m: re.Match,
                      known: Optional[set[tuple[int, int]]]) -> bool:
        start = m.start()
        for _ in range(2):                       # r"", b"", rb"", ...
            if start and self.text[start - 1] in "rRbBuUfF":
                start -= 1
        if known is not None:
            line = self.line_of(start)
            return (line, start - self._starts[line - 1]) in known
        # Unparsed: a triple-quoted string that starts its line and does not
        # continue an expression.
        if not m.group("raw"):
            return False
        line_start = self._starts[self.line_of(start) - 1]
        if start - line_start > 200 or self.text[line_start:start].strip():
            return False
        before = self.text[max(0, line_start - 200):line_start].rstrip()
        return not before.endswith(("(", "[", "{", ",", "=", "+", "%", "\\"))
