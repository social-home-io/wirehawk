"""Set the version of every wirehawk distribution.

    python scripts/bump_version.py 2026.12.19       # or v2026.12.19, 2026.12.19.1, 2026.12.19b1, 0.0.0.dev0
    python scripts/bump_version.py --next           # next CalVer from today's date and git tags
    python scripts/bump_version.py --next --print   # only print it (release-drafter workflow)

Writes the root ``VERSION`` file and rewrites every derived location (see
``scripts/_versioning.py``), then runs the same consistency check as CI.
The release workflow runs this with the release tag before building; the
result is not committed (the committed version stays 0.0.0.dev0).
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys

from _versioning import (
    ALL_PYPROJECTS,
    DEV_PLACEHOLDER,
    PIN_RE,
    PROJECT_VERSION_RE,
    STATIC_PYPROJECTS,
    VERSION_FILE,
    VERSION_PY,
    VERSION_PY_RE,
    is_valid,
    next_calver,
    rel,
    release_tags,
)
from check_version import check


def apply(new: str) -> int:
    VERSION_FILE.write_text(new + "\n", encoding="utf-8")

    text = VERSION_PY.read_text(encoding="utf-8")
    text, n = VERSION_PY_RE.subn(f'__version__ = "{new}"', text)
    if n != 1:
        print(f"{rel(VERSION_PY)}: expected one __version__ line, found {n}", file=sys.stderr)
        return 1
    VERSION_PY.write_text(text, encoding="utf-8")

    for path in ALL_PYPROJECTS:
        text = path.read_text(encoding="utf-8")
        if path in STATIC_PYPROJECTS:
            text, n = PROJECT_VERSION_RE.subn(f'version = "{new}"', text)
            if n != 1:
                print(f"{rel(path)}: expected one top-level version line, found {n}", file=sys.stderr)
                return 1
        text = PIN_RE.sub(lambda m: f"{m.group(1)}=={new}", text)
        path.write_text(text, encoding="utf-8")

    errors = check()
    for e in errors:
        print(e, file=sys.stderr)
    return 1 if errors else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Set the version of every wirehawk distribution (CalVer YYYY.M.D[.PATCH][bN])."
    )
    parser.add_argument("version", nargs="?", help=f"e.g. 2026.12.19, v2026.12.19.1, 2026.12.19b1 or {DEV_PLACEHOLDER}")
    parser.add_argument("--next", action="store_true", help="use the next CalVer (today's date + latest git tag)")
    parser.add_argument("--print", action="store_true", help="with --next: only print the version")
    parser.add_argument("--date", type=dt.date.fromisoformat, help="with --next: pretend today is YYYY-MM-DD")
    args = parser.parse_args(argv)
    if bool(args.version) == args.next or ((args.print or args.date) and not args.next):
        parser.error("give either a version or --next [--print] [--date YYYY-MM-DD]")

    if args.next:
        new = next_calver(args.date or dt.datetime.now(dt.UTC).date(), release_tags())
        if args.print:
            print(new)
            return 0
    else:
        new = args.version.removeprefix("v")
        if not is_valid(new):
            print(
                f"{new!r} is not CalVer YYYY.M.D[.PATCH][bN] with a real date"
                " (e.g. 2026.12.19, 2026.12.19.1, 2026.12.19b1)",
                file=sys.stderr,
            )
            return 2

    if apply(new):
        return 1
    print(f"version set to {new}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
