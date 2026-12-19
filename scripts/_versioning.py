"""Where the wirehawk version lives and what it may look like.

Shared by bump_version.py and check_version.py.

Versions are CalVer, ``YYYY.M.PATCH`` (no zero padding, PEP 440 valid), e.g.
``2026.12.0``: PATCH restarts at 0 every month. Betas are ``YYYY.M.PATCHbN``.
The committed version is the placeholder ``0.0.0.dev0``; the real version is
set from the release tag by the release workflow (never committed back).

The root ``VERSION`` file is the single source of truth. Every other location
is derived from it by ``scripts/bump_version.py`` and verified in CI by
``scripts/check_version.py``:

* ``core/python/wirehawk/_version.py`` (``__version__``): read at build time by
  scikit-build-core's regex metadata provider, so wirehawk-core's version is
  dynamic and its sdist stays self-contained;
* ``version = "..."`` in the [project] table of the pure-Python distributions
  (client, server, pytest-plugin, meta). They are static because their exact
  ``==`` pins on each other cannot be dynamic with plain hatchling;
* every exact pin between the distributions (``wirehawk-core==X`` ...).
"""

from __future__ import annotations

import datetime as dt
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "VERSION"
VERSION_PY = ROOT / "core" / "python" / "wirehawk" / "_version.py"
CORE_PYPROJECT = ROOT / "core" / "pyproject.toml"
STATIC_PYPROJECTS = [ROOT / d / "pyproject.toml" for d in ("client", "server", "pytest-plugin", "meta")]
ALL_PYPROJECTS = [CORE_PYPROJECT, *STATIC_PYPROJECTS]

# Distributions released in lockstep; requirements on them must be exact pins.
INTERNAL_DISTS = ("wirehawk-core", "wirehawk-client", "wirehawk-server", "pytest-wirehawk", "wirehawk")

# The committed development placeholder: valid PEP 440, never a release.
DEV_PLACEHOLDER = "0.0.0.dev0"
# CalVer YYYY.M.PATCH, optional beta bN, optional .devN (local/dev builds only).
CALVER_RE = re.compile(r"^(20\d\d)\.([1-9]|1[0-2])\.(0|[1-9]\d*)(?:b(0|[1-9]\d*))?(?:\.dev(0|[1-9]\d*))?$")
VERSION_PY_RE = re.compile(r'^__version__ = "([^"]*)"$', re.MULTILINE)
PROJECT_VERSION_RE = re.compile(r'^version = "([^"]*)"', re.MULTILINE)
PIN_RE = re.compile(r"\b(" + "|".join(re.escape(d) for d in INTERNAL_DISTS) + r')==([^"\s;,\]]+)')


def is_valid(version: str) -> bool:
    return version == DEV_PLACEHOLDER or CALVER_RE.match(version) is not None


def is_release(version: str) -> bool:
    """A version that may be published: CalVer final or beta, no .devN."""
    m = CALVER_RE.match(version)
    return m is not None and m.group(5) is None


def calver_key(version: str) -> tuple[int, int, int, int, int]:
    """Sort key: year, month, patch, then betas before the final release."""
    m = CALVER_RE.match(version)
    if not m:
        raise ValueError(f"{version!r} is not CalVer YYYY.M.PATCH[bN]")
    year, month, patch, beta, dev = m.groups()
    return (int(year), int(month), int(patch), int(beta) if beta else 1 << 30, int(dev) if dev else 1 << 30)


def release_tags(cwd: Path = ROOT) -> list[str]:
    """CalVer versions of the git tags (``vYYYY.M.PATCH[bN]``), oldest first."""
    out = subprocess.run(["git", "tag", "--list"], cwd=cwd, capture_output=True, text=True, check=True).stdout
    versions = [t.removeprefix("v") for t in out.split()]
    return sorted((v for v in versions if is_release(v)), key=calver_key)


def next_calver(today: dt.date, tags: list[str]) -> str:
    """Next final release: PATCH+1 within the latest final release's month, else YYYY.M.0."""
    finals = [v for v in tags if is_release(v) and "b" not in v]
    candidate = (today.year, today.month, 0)
    if finals:
        y, m, p = calver_key(max(finals, key=calver_key))[:3]
        if (y, m) >= (today.year, today.month):
            candidate = (y, m, p + 1)
    return "{}.{}.{}".format(*candidate)


def read_version() -> str:
    version = VERSION_FILE.read_text(encoding="utf-8").strip()
    if not is_valid(version):
        raise SystemExit(f"{rel(VERSION_FILE)}: {version!r} is neither CalVer YYYY.M.PATCH[bN] nor {DEV_PLACEHOLDER}")
    return version


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()
