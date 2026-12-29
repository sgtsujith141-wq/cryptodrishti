#!/usr/bin/env python3
"""Check out the evidence projects at exactly the commits in targets.lock.json.

    python evidence/fetch.py --targets DIR            fetch what is missing, verify all
    python evidence/fetch.py --targets DIR --verify   verify only, no network

Nothing from a project is ever run: git hooks and external filters are
switched off, submodules are not followed, and no build or install step
exists here. The checkouts are data for the scanner to read.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK = HERE / "targets.lock.json"

# A checkout can carry .gitattributes, and the user's own git configuration
# can map those to commands (LFS, for one). Ignoring the user's configuration
# keeps a target from choosing what runs; it also keeps line endings the same
# on every machine, which the label hashes depend on. HTTPS settings such as
# a proxy still come from the environment.
_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
         "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never",
         "-c", "submodule.recurse=false", "-c", "advice.detachedHead=false"]


def git(directory: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_LFS_SKIP_SMUDGE": "1"}
    done = subprocess.run(["git", *_SAFE, "-C", str(directory), *args],
                          capture_output=True, text=True, env=env)
    if done.returncode:
        raise RuntimeError(f"git {args[0]} failed: {done.stderr.strip()[-400:]}")
    return done.stdout.strip()


def load_lock(path: Path = LOCK) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["targets"]


def verify(directory: Path, target: dict) -> str:
    """Return "" when the checkout is the locked commit, else what is wrong."""
    if not (directory / ".git").exists():
        return "not checked out"
    try:
        head = git(directory, "rev-parse", "HEAD")
        tree = git(directory, "rev-parse", "HEAD^{tree}")
    except RuntimeError as exc:
        return str(exc)
    if head != target["commit"]:
        return f"at {head}, lock says {target['commit']}"
    if tree != target["tree"]:
        return f"tree is {tree}, lock says {target['tree']}"
    return ""


def fetch(directory: Path, target: dict) -> None:
    if directory.exists() and any(directory.iterdir()) and not (directory / ".git").exists():
        raise RuntimeError(f"{directory} exists and is not a git checkout; not touching it")
    if not (directory / ".git").exists():
        directory.mkdir(parents=True, exist_ok=True)
        git(directory, "init", "-q")
        git(directory, "remote", "add", "origin", target["url"])
    git(directory, "fetch", "-q", "--depth", "1", "origin", target["commit"])
    git(directory, "checkout", "-q", "--detach", target["commit"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--targets", type=Path, required=True)
    ap.add_argument("--project", action="append", help="only this project (repeatable)")
    ap.add_argument("--verify", action="store_true", help="verify only, never use the network")
    args = ap.parse_args(argv)

    targets = load_lock()
    unknown = set(args.project or ()) - {t["name"] for t in targets}
    if unknown:
        ap.error(f"not in the lock file: {', '.join(sorted(unknown))}")

    bad = 0
    for target in targets:
        if args.project and target["name"] not in args.project:
            continue
        directory = args.targets / target["name"]
        problem = verify(directory, target)
        if problem and not args.verify:
            try:
                fetch(directory, target)
                problem = verify(directory, target)
            except RuntimeError as exc:
                problem = str(exc)
        bad += bool(problem)
        print(f"{'FAIL' if problem else 'ok':4} {target['name']:20} {problem or target['commit']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
