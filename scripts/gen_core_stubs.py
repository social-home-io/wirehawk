"""Regenerate core/python/wirehawk/_core.pyi from the built extension (nanobind stubgen).

Run after changing the bindings: ``python scripts/gen_core_stubs.py``; CI checks
the committed stub is current with ``--check``.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

STUB = Path(__file__).resolve().parent.parent / "core" / "python" / "wirehawk" / "_core.pyi"


def generate() -> str:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "_core.pyi"
        subprocess.run(
            [sys.executable, "-m", "nanobind.stubgen", "-q", "-P", "-m", "wirehawk._core", "-o", str(out)], check=True
        )
        text = out.read_text()
    # Build-specific values must not end up in the committed stub.
    text = re.sub(r"^UNIX_PATH_MAX: int = .*$", "UNIX_PATH_MAX: int", text, flags=re.M)
    return re.sub(r"^((?:tls|http2|http3|quic)_library: str) = .*$", r"\1", text, flags=re.M)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed stub is out of date")
    args = parser.parse_args()
    text = generate()
    if args.check:
        if not STUB.exists() or STUB.read_text() != text:
            print(f"{STUB} is out of date: run python scripts/gen_core_stubs.py", file=sys.stderr)
            return 1
        return 0
    STUB.write_text(text)
    print(f"wrote {STUB}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
