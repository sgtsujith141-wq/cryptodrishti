#!/usr/bin/env python3
"""Generate the per-function reference in docs/research/CODE_WALKTHROUGH.md.

    python tools/code_index.py > /tmp/index.md

Reads the source with ``ast`` and prints, for every module under app/, each
top-level function, class and method with its line range, signature and the
first line of its docstring. Generated so the line numbers cannot drift from
the code they describe: regenerate after changing the code.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _sig(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    if fn.args.vararg:
        args.append("*" + fn.args.vararg.arg)
    args += [a.arg for a in fn.args.kwonlyargs]
    if fn.args.kwarg:
        args.append("**" + fn.args.kwarg.arg)
    ret = ast.unparse(fn.returns) if fn.returns else ""
    return f"{fn.name}({', '.join(args)})" + (f" -> {ret}" if ret else "")


def _doc(node) -> str:
    d = ast.get_docstring(node) or ""
    line = d.strip().splitlines()[0] if d.strip() else ""
    return line.replace("|", "\\|")[:140]


def main() -> int:
    files = sorted((ROOT / "app").rglob("*.py"))
    print("| Module | Lines | Symbol | Purpose (docstring) |")
    print("|---|---|---|---|")
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                print(f"| `{rel}` | {node.lineno}-{node.end_lineno} | `{_sig(node)}` | {_doc(node)} |")
            elif isinstance(node, ast.ClassDef):
                print(f"| `{rel}` | {node.lineno}-{node.end_lineno} | class `{node.name}` | {_doc(node)} |")
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                            and not sub.name.startswith("__"):
                        print(f"| `{rel}` | {sub.lineno}-{sub.end_lineno} | `{node.name}.{_sig(sub)}` | {_doc(sub)} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
