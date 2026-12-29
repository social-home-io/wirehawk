"""scripts/check_native_deps.py parses every pin in core/cmake/WirehawkDeps.cmake (offline part only)."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from check_native_deps import (
    _DEP_URL_RE,
    ALL_DEPS_CMAKE,
    DEPS_CMAKE,
    PLUGIN_DEPS_CMAKE,
    ROOT,
    _tag_version,
    parse_all,
    parse_cmake,
)


def test_every_pin_parses() -> None:
    deps, errors = parse_cmake(DEPS_CMAKE.read_text(encoding="utf-8"))
    assert errors == []
    by_key = {d.key: d for d in deps}
    assert by_key["CARES"].repo == "c-ares/c-ares"
    assert by_key["ASIO"].repo == "chriskohlhoff/asio"  # tag derived with string(REPLACE ...)


def test_derived_tag_variable() -> None:
    text = """
set(WH_FOO_VERSION 1.2.3)
set(WH_FOO_SHA256 00)
string(REPLACE "." "-" _wh_foo_tag "${WH_FOO_VERSION}")
wh_dep_url(_u foo.tar.gz
  https://github.com/o/foo/archive/refs/tags/v${_wh_foo_tag}.tar.gz ${WH_FOO_SHA256})
"""
    deps, errors = parse_cmake(text)
    assert errors == ["FOO: download URL tag 'v1-2-3' does not match WH_FOO_VERSION 1.2.3"]
    assert deps[0].version == "1.2.3"


def test_mismatched_tag_is_reported() -> None:
    text = """
set(WH_BAR_VERSION 2.0.0)
set(WH_BAR_SHA256 00)
wh_dep_url(_u bar.tar.gz
  https://github.com/o/bar/releases/download/v1.9.0/bar-1.9.0.tar.gz ${WH_BAR_SHA256})
"""
    _deps, errors = parse_cmake(text)
    assert errors == ["BAR: download URL tag 'v1.9.0' does not match WH_BAR_VERSION 2.0.0"]


def test_third_party_notices_match_native_pins() -> None:
    notices = (DEPS_CMAKE.parents[1] / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    deps, errors = parse_cmake(DEPS_CMAKE.read_text(encoding="utf-8"))
    assert not errors
    for dep in deps:
        url = "https://think-async.com/Asio/" if dep.key == "ASIO" else f"https://github.com/{dep.repo}"
        assert f"]({url}) | {dep.version} |" in notices


PINNED = """
set(WH_BAZ_VERSION "1.2.3")
set(WH_BAZ_SHA256 "00")
wh_dep_url(_u baz-${WH_BAZ_VERSION}.tar.gz
  https://github.com/o/baz/archive/refs/tags/v${WH_BAZ_VERSION}.tar.gz ${WH_BAZ_SHA256})
"""


def test_quoted_pin_parses() -> None:
    deps, errors = parse_cmake(PINNED)
    assert errors == []
    assert [(d.key, d.version, d.repo) for d in deps] == [("BAZ", "1.2.3", "o/baz")]


def test_empty_pin_is_an_error() -> None:
    """A pin that is still to be filled in is reported, whichever half is missing."""
    both = PINNED.replace('"1.2.3"', '""').replace('"00"', '""')
    assert parse_cmake(both) == ([], ["BAZ: not pinned yet (empty: WH_BAZ_VERSION, WH_BAZ_SHA256)"])
    assert parse_cmake(PINNED.replace('"1.2.3"', '""')) == ([], ["BAZ: not pinned yet (empty: WH_BAZ_VERSION)"])
    assert parse_cmake(PINNED.replace('"00"', '""')) == ([], ["BAZ: not pinned yet (empty: WH_BAZ_SHA256)"])


def test_a_date_as_version_and_tag() -> None:
    """snitun_client: the tag is the version, a date without leading zeros and without a ``v``."""
    text = """
set(WH_SNITUN_CLIENT_VERSION "2027.1.8")
set(WH_SNITUN_CLIENT_SHA256 "00")
wh_dep_url(_u snitun_client.tar.gz
  https://github.com/pvizeli/snitun_client/archive/refs/tags/${WH_SNITUN_CLIENT_VERSION}.tar.gz
  ${WH_SNITUN_CLIENT_SHA256})
"""
    deps, errors = parse_cmake(text)
    assert errors == []
    assert [(d.key, d.version, d.repo) for d in deps] == [("SNITUN_CLIENT", "2027.1.8", "pvizeli/snitun_client")]
    # Releases compare as dates, number by number: the 8th of January is after the 26th of December.
    older = replace(deps[0], latest="2026.12.26")
    newer = replace(deps[0], version="2026.12.26", latest="2027.1.8")
    assert (older.outdated, newer.outdated) == (False, True)
    for tag, version in (("2027.1.8", "2027.1.8"), ("v2027.1.8", None), ("2027.01.08", None), ("0.1.0", None)):
        assert _tag_version(deps[0].tag_re, tag) == version
    with_v = text.replace("tags/${WH_SNITUN_CLIENT_VERSION}", "tags/v${WH_SNITUN_CLIENT_VERSION}")
    assert parse_cmake(with_v)[1] == [
        "SNITUN_CLIENT: download URL tag 'v2027.1.8' does not match WH_SNITUN_CLIENT_VERSION 2027.1.8"
    ]


def test_the_snitun_plugin_is_pinned() -> None:
    (path,) = [p for p in PLUGIN_DEPS_CMAKE if p.parts[-3] == "snitun"]
    deps, errors = parse_cmake(path.read_text(encoding="utf-8"))
    assert errors == []
    assert [(d.key, d.repo) for d in deps] == [("SNITUN_CLIENT", "pvizeli/snitun_client")]
    assert _tag_version(deps[0].tag_re, deps[0].version) == deps[0].version
    notices = (path.parents[1] / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert f"](https://github.com/{deps[0].repo}) | {deps[0].version} |" in notices


def test_plugin_pins_are_read_with_the_core() -> None:
    assert [DEPS_CMAKE, *PLUGIN_DEPS_CMAKE] == ALL_DEPS_CMAKE
    deps, errors = parse_all()
    assert {d.source for d in deps} >= {"core/cmake/WirehawkDeps.cmake"}
    for path in PLUGIN_DEPS_CMAKE:
        source = path.relative_to(ROOT).as_posix()
        found, problems = parse_cmake(path.read_text(encoding="utf-8"))
        # Complete, or not filled in yet: nothing else may be wrong with a plugin's pins.
        assert all("not pinned yet" in p for p in problems), problems
        assert [d.key for d in deps if d.source == source] == [d.key for d in found]
        assert [e for e in errors if e.startswith(source)] == [f"{source}: {p}" for p in problems]


def test_archives_are_unpacked_with_the_current_time() -> None:
    # The times in an archive are older than the objects of an earlier build: after an update of a
    # pin, an incremental build would compile nothing and link the old library with the new headers.
    for path in ALL_DEPS_CMAKE:
        text = path.read_text(encoding="utf-8")
        downloads = len(_DEP_URL_RE.findall(text))
        assert downloads
        assert text.count("DOWNLOAD_EXTRACT_TIMESTAMP FALSE") == downloads, path
        assert "DOWNLOAD_EXTRACT_TIMESTAMP ON" not in text, path
