"""scripts/check_native_deps.py parses every pin in core/cmake/WirehawkDeps.cmake (offline part only)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from check_native_deps import DEPS_CMAKE, parse_cmake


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
