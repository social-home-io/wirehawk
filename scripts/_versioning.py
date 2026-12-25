"""Where the wirehawk version lives and what it may look like.

Shared by bump_version.py and check_version.py.

Versions are CalVer, ``YYYY.M.D`` (the UTC release date, no zero padding,
PEP 440 valid), e.g. ``2026.12.19``. A further release on the same day adds a
fourth number: ``2026.12.19.1``, ``2026.12.19.2``... Betas append ``bN``
(``2026.12.19b1``, ``2026.12.19.1b1``).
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
* the same line in the connector plugins (``plugin_connector/<name>``), which
  are released with the other distributions;
* every exact pin between the distributions (``wirehawk-core==X`` ...), in
  dependencies, extras and build requirements.

A connector plugin can block every release: see ``PLUGINS`` below and
``plugin_release_blockers()`` in ``check_version.py``.
"""

from __future__ import annotations

import datetime as dt
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "VERSION"
VERSION_PY = ROOT / "core" / "python" / "wirehawk" / "_version.py"
CORE_PYPROJECT = ROOT / "core" / "pyproject.toml"


@dataclass(frozen=True, slots=True)
class Plugin:
    """A connector plugin released from this repository (``plugin_connector/<name>``)."""

    name: str  # the folder, and the last part of wirehawk.plugins.<name>
    dist: str  # the distribution
    deps_cmake: str  # in the folder: its pinned native dependencies (check_native_deps.py)
    stub_marker: str  # in the folder: exists while the plugin is a packaging stub

    @property
    def folder(self) -> Path:
        return ROOT / "plugin_connector" / self.name

    @property
    def pyproject(self) -> Path:
        return self.folder / "pyproject.toml"


PLUGINS = (
    Plugin(
        name="snitun",
        dist="wirehawk-plugin-snitun",
        deps_cmake="cmake/SnitunDeps.cmake",
        stub_marker="wirehawk/plugins/snitun/STUB",
    ),
)

STATIC_PYPROJECTS = [
    *(ROOT / d / "pyproject.toml" for d in ("client", "server", "pytest-plugin", "meta")),
    *(p.pyproject for p in PLUGINS),
]
ALL_PYPROJECTS = [CORE_PYPROJECT, *STATIC_PYPROJECTS]

# Distributions released in lockstep; requirements on them must be exact pins.
INTERNAL_DISTS = (
    "wirehawk-core",
    "wirehawk-client",
    "wirehawk-server",
    "pytest-wirehawk",
    *(p.dist for p in PLUGINS),
    "wirehawk",
)

# The committed development placeholder: valid PEP 440, never a release.
DEV_PLACEHOLDER = "0.0.0.dev0"
# CalVer YYYY.M.D, optional .PATCH (>= 1, further releases that day), optional
# beta bN, optional .devN (local/dev builds only).
CALVER_RE = re.compile(
    r"^(20\d\d)\.([1-9]|1[0-2])\.([1-9]|[12]\d|3[01])(?:\.([1-9]\d*))?"
    r"(?:b(0|[1-9]\d*))?(?:\.dev(0|[1-9]\d*))?$"
)
CALVER_FORMAT = "YYYY.M.D[.PATCH][bN]"
VERSION_PY_RE = re.compile(r'^__version__ = "([^"]*)"$', re.MULTILINE)
PROJECT_VERSION_RE = re.compile(r'^version = "([^"]*)"', re.MULTILINE)
PIN_RE = re.compile(r"\b(" + "|".join(re.escape(d) for d in INTERNAL_DISTS) + r')==([^"\s;,\]]+)')


def _match(version: str) -> re.Match[str] | None:
    """The CalVer match, only if its date exists (no 2026.2.30)."""
    m = CALVER_RE.match(version)
    if m is None:
        return None
    try:
        dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    return m


def is_valid(version: str) -> bool:
    return version == DEV_PLACEHOLDER or _match(version) is not None


def is_release(version: str) -> bool:
    """A version that may be published: CalVer final or beta, no .devN."""
    m = _match(version)
    return m is not None and m.group(6) is None


def release_date(version: str) -> dt.date:
    """The date a CalVer version names."""
    m = _match(version)
    if not m:
        raise ValueError(f"{version!r} is not CalVer {CALVER_FORMAT}")
    return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def calver_key(version: str) -> tuple[int, int, int, int, int, int]:
    """Sort key: date, same-day patch, then betas before the final release."""
    m = _match(version)
    if not m:
        raise ValueError(f"{version!r} is not CalVer {CALVER_FORMAT}")
    year, month, day, patch, beta, dev = m.groups()
    last = 1 << 30
    return (
        int(year),
        int(month),
        int(day),
        int(patch) if patch else 0,
        int(beta) if beta else last,
        int(dev) if dev else last,
    )


def tag_version(tag: str) -> str:
    """The version a tag names: historical tags have a leading ``v``."""
    return tag.removeprefix("v")


def raw_release_tags(cwd: Path = ROOT) -> list[str]:
    """The git tags that name a release, as they are spelled, oldest version first."""
    out = subprocess.run(["git", "tag", "--list"], cwd=cwd, capture_output=True, text=True, check=True).stdout
    return sorted((t for t in out.split() if is_release(tag_version(t))), key=lambda t: calver_key(tag_version(t)))


def release_tags(cwd: Path = ROOT) -> list[str]:
    """CalVer versions of the git tags (including historical tags with a leading ``v``), oldest first."""
    return [tag_version(t) for t in raw_release_tags(cwd)]


def format_calver(day: dt.date, patch: int = 0) -> str:
    """``YYYY.M.D`` for the first release of a day, ``YYYY.M.D.PATCH`` after it."""
    base = f"{day.year}.{day.month}.{day.day}"
    return f"{base}.{patch}" if patch else base


def next_calver(today: dt.date, tags: list[str]) -> str:
    """Next final release: today's date, or the next same-day PATCH if today was released."""
    finals = [v for v in tags if is_release(v) and "b" not in v]
    if finals:
        latest = max(finals, key=calver_key)
        day = release_date(latest)
        if day >= today:
            return format_calver(day, calver_key(latest)[3] + 1)
    return format_calver(today)


def read_version() -> str:
    version = VERSION_FILE.read_text(encoding="utf-8").strip()
    if not is_valid(version):
        raise SystemExit(f"{rel(VERSION_FILE)}: {version!r} is neither CalVer {CALVER_FORMAT} nor {DEV_PLACEHOLDER}")
    return version


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()
