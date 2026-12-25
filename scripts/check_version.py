"""Fail if any version location disagrees with the root VERSION file.

    python scripts/check_version.py                              # CI lint job
    python scripts/check_version.py --tag 2026.12.19 --release   # release workflow

With ``--tag`` the tag must match VERSION. With ``--release`` the version must
also be publishable: CalVer (final or beta, no .devN, not the 0.0.0.dev0
placeholder), not a future date, and newer than every other release tag. Only
the exact ``--tag`` is the release's own: ``v2026.12.19`` next to
``2026.12.19`` is another release of the same version, which is refused.

``--release`` also refuses the release while a connector plugin cannot be
published: it is still the packaging stub, or one of its native dependencies
has no version or no SHA-256. The plugins are released with everything else,
and the ``wirehawk`` package has an extra for each, so there is no release
without them.
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
import tomllib
from typing import Any

from _versioning import (
    ALL_PYPROJECTS,
    CALVER_FORMAT,
    CORE_PYPROJECT,
    INTERNAL_DISTS,
    PIN_RE,
    PLUGINS,
    STATIC_PYPROJECTS,
    VERSION_PY,
    VERSION_PY_RE,
    calver_key,
    is_release,
    raw_release_tags,
    read_version,
    rel,
    release_date,
    tag_version,
)
from check_native_deps import parse_cmake

# Prefix of the errors that no version number can fix (plugin_release_blockers).
NO_RELEASE = "no release: "
_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _requirements(data: dict[str, Any]) -> list[str]:
    """Runtime requirements, extras and build requirements of a pyproject.toml."""
    project = data["project"]
    reqs = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        reqs.extend(extra)
    reqs.extend(data.get("build-system", {}).get("requires", []))
    return reqs


def plugin_release_blockers() -> list[str]:
    """Why the connector plugins, and so the whole release, cannot be published."""
    errors = []
    for plugin in PLUGINS:
        marker = plugin.folder / plugin.stub_marker
        if marker.exists():
            errors.append(f"{NO_RELEASE}{plugin.dist} is still the packaging stub ({rel(marker)} exists)")
        deps = plugin.folder / plugin.deps_cmake
        _deps, problems = parse_cmake(deps.read_text(encoding="utf-8"))
        errors.extend(f"{NO_RELEASE}{plugin.dist}: {rel(deps)}: {problem}" for problem in problems)
    return errors


def check_release(
    version: str, today: dt.date | None = None, tags: list[str] | None = None, tag: str | None = None
) -> list[str]:
    """Why ``version`` may not be released.

    ``tags``: every release tag as spelled in git, oldest first. ``tag``: the
    release's own one, which may exist already; by default ``version`` itself.
    """
    if not is_release(version):
        return [f"{version!r} is not a releasable CalVer version ({CALVER_FORMAT}, a real date)"]
    errors = []
    today = today or dt.datetime.now(dt.UTC).date()
    if release_date(version) > today:
        errors.append(f"{version} names a future date (today is {today.isoformat()} UTC)")
    if tags is None:
        tags = raw_release_tags()
    own = version if tag is None else tag
    errors += [f"{version} is already tagged as {t}" for t in tags if t != own and tag_version(t) == version]
    older = [v for v in map(tag_version, tags) if v != version]
    if older and calver_key(version) <= calver_key(older[-1]):
        errors.append(f"{version} is not newer than the latest release tag v{older[-1]}")
    return errors


def check(tag: str | None = None, release: bool = False) -> list[str]:
    version = read_version()
    errors: list[str] = []

    m = VERSION_PY_RE.search(VERSION_PY.read_text(encoding="utf-8"))
    if not m or m.group(1) != version:
        errors.append(f"{rel(VERSION_PY)}: __version__ is {m and m.group(1)!r}, expected {version!r}")

    for path in ALL_PYPROJECTS:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        project = data["project"]
        if path == CORE_PYPROJECT:
            # Version comes from _version.py through scikit-build-core.
            provider = data.get("tool", {}).get("scikit-build", {}).get("metadata", {}).get("version", {})
            if "version" in project or "version" not in project.get("dynamic", []):
                errors.append(f"{rel(path)}: [project] version must be dynamic (read from _version.py)")
            if (
                provider.get("provider") != "scikit_build_core.metadata.regex"
                or provider.get("input") != VERSION_PY.relative_to(path.parent).as_posix()
            ):
                errors.append(f"{rel(path)}: [tool.scikit-build.metadata.version] must read {rel(VERSION_PY)}")
        elif path in STATIC_PYPROJECTS and project.get("version") != version:
            errors.append(f"{rel(path)}: version is {project.get('version')!r}, expected {version!r}")

        for req in _requirements(data):
            name_m = _NAME_RE.match(req)
            name = name_m.group(1).lower().replace("_", "-") if name_m else ""
            if name not in INTERNAL_DISTS:
                continue
            pin = PIN_RE.search(req)
            if not pin or pin.group(1) != name:
                errors.append(f"{rel(path)}: {req!r} must be an exact pin ({name}=={version})")
            elif pin.group(2) != version:
                errors.append(f"{rel(path)}: {req!r} pins {pin.group(2)}, expected {version}")

    raw_tag = None if tag is None else tag.removeprefix("refs/tags/")
    if raw_tag is not None and tag_version(raw_tag) != version:
        errors.append(f"git tag {tag!r} does not match VERSION {version!r}")
    if release:
        errors.extend(check_release(version, tag=raw_tag))
        errors.extend(plugin_release_blockers())
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--tag", help="release tag that must match VERSION, e.g. 2026.12.19")
    parser.add_argument("--release", action="store_true", help="also require a publishable, newest CalVer")
    args = parser.parse_args()
    errors = check(args.tag, args.release)
    for e in errors:
        print(e, file=sys.stderr)
    if any(not e.startswith(NO_RELEASE) for e in errors):
        print("fix with: python scripts/bump_version.py <version>", file=sys.stderr)
    if errors:
        return 1
    print(f"all version locations agree: {read_version()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
