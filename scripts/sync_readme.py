"""Copy README.md to meta/README.md (the `wirehawk` package's PyPI page).

``python scripts/sync_readme.py`` writes the copy; ``--check`` (CI) only fails
if the two differ. Edit README.md, never meta/README.md.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "README.md"
TARGET = ROOT / "meta" / "README.md"


def main(argv: list[str]) -> int:
    if argv not in ([], ["--check"]):
        print("usage: python scripts/sync_readme.py [--check]", file=sys.stderr)
        return 2
    want = SOURCE.read_bytes()
    have = TARGET.read_bytes() if TARGET.exists() else None
    if have == want:
        print("meta/README.md is up to date")
        return 0
    if argv:
        print("meta/README.md differs from README.md; run: python scripts/sync_readme.py", file=sys.stderr)
        return 1
    TARGET.write_bytes(want)
    print("meta/README.md updated from README.md")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
