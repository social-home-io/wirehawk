"""Compare the C/C++ libraries pinned in core/cmake/WirehawkDeps.cmake with upstream releases.

The connector plugins pin theirs in the same form, in ``plugin_connector/<name>/cmake/``
(``PLUGINS`` in ``scripts/_versioning.py`` names the files), and are checked with the core's.

Dependabot cannot see these pins, so .github/workflows/native-deps.yml runs this
weekly and keeps one GitHub issue up to date.

    python scripts/check_native_deps.py [--markdown FILE] [--github-output]

Queries the GitHub REST API (releases, falling back to tags); set GITHUB_TOKEN
to avoid the unauthenticated rate limit (60 requests/hour). Exit status: 0 when
every pin is current, 1 when something is outdated, 2 on errors (network,
unparsable CMake, a download URL that does not match its version variable, a
dependency whose version or SHA-256 is still empty).
Use --offline to only parse and validate the CMake files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from _versioning import PLUGINS

ROOT = Path(__file__).resolve().parent.parent
DEPS_CMAKE = ROOT / "core" / "cmake" / "WirehawkDeps.cmake"
PLUGIN_DEPS_CMAKE = [plugin.folder / plugin.deps_cmake for plugin in PLUGINS]
ALL_DEPS_CMAKE = [DEPS_CMAKE, *PLUGIN_DEPS_CMAKE]
API = "https://api.github.com"
MAX_PAGES = 5

# Upstream tag naming, per repository. The single group (or all groups joined
# with ".") is the version. Default: "v1.2.3" or "1.2.3"; pre-releases never match.
DEFAULT_TAG_RE = r"v?(\d+(?:\.\d+)+)"
TAG_RES = {
    "axboe/liburing": r"liburing-(\d+(?:\.\d+)+)",
    "nodejs/llhttp": r"release/v(\d+(?:\.\d+)+)",
    "chriskohlhoff/asio": r"asio-(\d+)-(\d+)-(\d+)",
    # The date of the release, year.month.day without leading zeros and without a "v".
    "pvizeli/snitun_client": r"(\d{4}\.[1-9]\d?\.[1-9]\d?)",
}

_SET_RE = re.compile(r"^set\(WH_(\w+)_VERSION\s+(\S+)\)", re.MULTILINE)
_SHA_RE = re.compile(r"^set\(WH_(\w+)_SHA256\s+(\S+)\)", re.MULTILINE)
# Variables derived from a version, e.g. asio's tag spelling:
# string(REPLACE "." "-" _wh_asio_tag "${WH_ASIO_VERSION}")
_DERIVED_RE = re.compile(r'^string\(REPLACE\s+"([^"]*)"\s+"([^"]*)"\s+(\w+)\s+"\$\{WH_(\w+)_VERSION\}"\)', re.MULTILINE)
_DEP_URL_RE = re.compile(r"wh_dep_url\(\s*_u\s+(\S+)\s+(https://\S+)\s+\$\{WH_(\w+)_SHA256\}\)", re.DOTALL)
_GITHUB_URL_RE = re.compile(
    r"https://github\.com/([\w.-]+/[\w.-]+)/(?:archive/refs/tags/(.+)\.(?:tar\.gz|zip)|releases/download/([^/]+)/)"
)


@dataclass
class Dep:
    key: str  # CMake variable stem, e.g. NGHTTP2
    version: str
    repo: str
    tag_re: str
    latest: str | None = None
    latest_tag: str | None = None
    source: str = "core/cmake/WirehawkDeps.cmake"  # the file that pins it

    @property
    def outdated(self) -> bool:
        return self.latest is not None and _vkey(self.latest) > _vkey(self.version)


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


def _tag_version(tag_re: str, tag: str) -> str | None:
    m = re.fullmatch(tag_re, tag)
    return ".".join(m.groups()) if m else None


def parse_cmake(text: str) -> tuple[list[Dep], list[str]]:
    versions = {key: value.strip('"') for key, value in _SET_RE.findall(text)}
    hashes = {key: value.strip('"') for key, value in _SHA_RE.findall(text)}
    derived = {var: (key, old, new) for old, new, var, key in _DERIVED_RE.findall(text)}
    deps: list[Dep] = []
    errors: list[str] = []
    seen: set[str] = set()
    for _archive, url, key in _DEP_URL_RE.findall(text):
        if key not in versions:
            errors.append(f"{key}: no set(WH_{key}_VERSION ...)")
            continue
        version = versions[key]
        if not version or not hashes.get(key):
            # A pin that is still to be filled in: nothing to compare, and nothing to release.
            empty = ", ".join(f"WH_{key}_{n}" for n, v in (("VERSION", version), ("SHA256", hashes.get(key))) if not v)
            errors.append(f"{key}: not pinned yet (empty: {empty})")
            seen.add(key)
            continue
        expanded = re.sub(r"\$\{WH_(\w+)_VERSION\}", lambda m: versions.get(m.group(1), m.group(0)), url)
        uses_version = "${WH_" + key + "_VERSION}" in url
        for var, (dkey, old, new) in derived.items():
            if "${" + var + "}" in expanded and dkey in versions:
                expanded = expanded.replace("${" + var + "}", versions[dkey].replace(old, new))
                uses_version = uses_version or dkey == key
        m = _GITHUB_URL_RE.match(expanded)
        if not m:
            errors.append(f"{key}: cannot derive a GitHub repository and tag from {url}")
            continue
        repo, tag = m.group(1), m.group(2) or m.group(3)
        tag_re = TAG_RES.get(repo, DEFAULT_TAG_RE)
        if _tag_version(tag_re, tag) != version:
            # e.g. a hard-coded tag that was not updated with WH_<KEY>_VERSION
            errors.append(f"{key}: download URL tag {tag!r} does not match WH_{key}_VERSION {version}")
        if not uses_version:
            print(f"note: {key}: download URL does not use ${{WH_{key}_VERSION}}: {url}", file=sys.stderr)
        deps.append(Dep(key, version, repo, tag_re))
        seen.add(key)
    errors.extend(f"{key}: version pinned but no wh_dep_url() download found" for key in versions.keys() - seen)
    if not deps and not seen:
        errors.append("no dependencies found")
    return deps, errors


def parse_all() -> tuple[list[Dep], list[str]]:
    """The pins of the core and of every connector plugin."""
    deps: list[Dep] = []
    errors: list[str] = []
    for path in ALL_DEPS_CMAKE:
        source = path.relative_to(ROOT).as_posix()
        found, problems = parse_cmake(path.read_text(encoding="utf-8"))
        deps.extend(replace(dep, source=source) for dep in found)
        errors.extend(f"{source}: {problem}" for problem in problems)
    return deps, errors


def _get(path: str, token: str | None) -> list[dict[str, Any]]:
    req = urllib.request.Request(
        API + path,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "native-deps-check",
            **({"Authorization": f"Bearer {token}"} if token else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data: list[dict[str, Any]] = json.load(resp)
        return data


def latest_upstream(dep: Dep, token: str | None) -> tuple[str, str] | None:
    """Highest stable version among GitHub releases, else among tags."""
    for kind in ("releases", "tags"):
        best: tuple[str, str] | None = None
        for page in range(1, MAX_PAGES + 1):
            items = _get(f"/repos/{dep.repo}/{kind}?per_page=100&page={page}", token)
            for item in items:
                if item.get("draft") or item.get("prerelease"):
                    continue
                tag = item["tag_name"] if kind == "releases" else item["name"]
                v = _tag_version(dep.tag_re, tag)
                if v and (best is None or _vkey(v) > _vkey(best[0])):
                    best = (v, tag)
            # Releases are newest first: one page is plenty once something matched.
            if len(items) < 100 or (kind == "releases" and best):
                break
        if best:
            return best
    return None


def markdown(deps: list[Dep], errors: list[str]) -> str:
    lines = [
        "Pinned native dependencies with a newer upstream release.",
        "Update the version **and** SHA-256, rebuild, and run the native and Python test suites.",
        "",
        "| Dependency | Pinned | Latest | Upstream | Pinned in |",
        "|---|---|---|---|---|",
    ]
    for d in deps:
        if d.outdated:
            lines.append(
                f"| {d.key.lower()} | {d.version} | **{d.latest}** | "
                f"[{d.latest_tag}](https://github.com/{d.repo}/releases/tag/{d.latest_tag}) | `{d.source}` |"
            )
    if errors:
        lines += ["", "Errors while checking:", "", *(f"* {e}" for e in errors)]
    lines += ["", "_Generated by `scripts/check_native_deps.py` (workflow `native-deps.yml`)._"]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--markdown", type=Path, help="write an issue body listing outdated deps")
    parser.add_argument("--github-output", action="store_true", help="append outdated=<n> to $GITHUB_OUTPUT")
    parser.add_argument("--offline", action="store_true", help="only parse and validate the CMake pins")
    args = parser.parse_args()

    deps, errors = parse_all()
    token = os.environ.get("GITHUB_TOKEN") or None
    for d in deps:
        if args.offline:
            print(f"{d.key.lower():10} {d.version:10} github.com/{d.repo}")
            continue
        try:
            found = latest_upstream(d, token)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as e:
            errors.append(f"{d.key}: query to github.com/{d.repo} failed: {e}")
            continue
        if found is None:
            errors.append(f"{d.key}: no release or tag of github.com/{d.repo} matches {d.tag_re!r}")
            continue
        d.latest, d.latest_tag = found
        status = "OUTDATED" if d.outdated else "ok"
        print(f"{d.key.lower():10} {d.version:10} latest {d.latest:10} {status}")

    outdated = [d for d in deps if d.outdated]
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    if args.markdown:
        args.markdown.write_text(markdown(deps, errors), encoding="utf-8")
    if args.github_output:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"outdated={len(outdated)}\nerrors={len(errors)}\n")
    if errors:
        return 2
    return 1 if outdated else 0


if __name__ == "__main__":
    sys.exit(main())
