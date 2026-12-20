#!/usr/bin/env python3
"""Print the algorithm registry as a Markdown table, from the code itself.

    python tools/registry_table.py

Used for docs/research/ALGORITHM_REGISTRY_SOURCES.md so the table cannot
disagree with app/knowledge/algorithms.py. Regenerate after editing it.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.knowledge import algorithms as K  # noqa: E402


def cell(v) -> str:
    return "–" if v in (None, "", ()) else str(v).replace("|", "\\|")


def main() -> int:
    print("| Key | Class | Classical bits | Preimage bits | NIST cat. | "
          "Deprecated after | Disallowed after | Sizes (pk / sig / ct, bytes) | Standard |")
    print("|---|---|---|---|---|---|---|---|---|")
    for key in sorted(K.ALGORITHMS):
        a = K.ALGORITHMS[key]
        sizes = " / ".join(cell(x) for x in (a.public_key_bytes, a.signature_bytes,
                                              a.ciphertext_bytes))
        print(f"| `{key}` | {a.quantum_class} | {cell(a.classical_bits)} | "
              f"{cell(a.preimage_bits)} | {cell(a.nist_level)} | "
              f"{cell(a.deprecated_after)} | {cell(a.disallowed_after)} | "
              f"{sizes} | {cell(a.standard)} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
