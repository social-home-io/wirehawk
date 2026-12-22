"""CalVer rules of the release scripts: YYYY.M.D, .PATCH for further same-day releases."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _versioning import calver_key, format_calver, is_release, is_valid, next_calver
from check_version import check_release

TODAY = dt.date(2026, 12, 19)


@pytest.mark.parametrize(
    "version",
    [
        "2026.12.19",
        "2026.12.19.1",
        "2026.12.19.12",
        "2026.1.1",
        "2026.2.28",
        "2028.2.29",
        "2026.12.19b1",
        "2026.12.19.1b2",
        "2026.12.19.dev3",
        "0.0.0.dev0",
    ],
)
def test_valid(version):
    assert is_valid(version)


@pytest.mark.parametrize(
    "version",
    [
        "2026.12.0",
        "2026.12.32",
        "2026.2.30",
        "2027.2.29",
        "2026.13.1",
        "2026.012.19",
        "2026.12.09",
        "2026.12.19.0",
        "2026.12.19.01",
        "26.12.19",
        "2026.12",
        "v2026.12.19",
        "2026.12.19.1.1",
        "1999.1.1",
    ],
)
def test_invalid(version):
    assert not is_valid(version)


def test_release_excludes_dev():
    assert is_release("2026.12.19") and is_release("2026.12.19.1b1")
    assert not is_release("2026.12.19.dev1") and not is_release("0.0.0.dev0")


def test_ordering():
    ordered = [
        "2026.12.18",
        "2026.12.19b1",
        "2026.12.19",
        "2026.12.19.1b1",
        "2026.12.19.1",
        "2026.12.19.2",
        "2026.12.20",
        "2027.1.1",
    ]
    assert sorted(reversed(ordered), key=calver_key) == ordered


def test_format():
    assert format_calver(TODAY) == "2026.12.19"
    assert format_calver(TODAY, 3) == "2026.12.19.3"


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        ([], "2026.12.19"),
        (["2026.12.18"], "2026.12.19"),
        (["2026.12.19"], "2026.12.19.1"),
        (["2026.12.19", "2026.12.19.1"], "2026.12.19.2"),
        (["2026.12.19b1"], "2026.12.19"),  # betas do not take the day's final
        (["2026.11.30.4"], "2026.12.19"),
    ],
)
def test_next_calver(tags, expected):
    assert next_calver(TODAY, tags) == expected


def test_check_release():
    assert check_release("2026.12.19", today=TODAY, tags=[]) == []
    assert check_release("2026.12.19.1", today=TODAY, tags=["2026.12.19"]) == []
    assert any("future" in e for e in check_release("2026.12.20", today=TODAY, tags=[]))
    assert any("not newer" in e for e in check_release("2026.12.19", today=TODAY, tags=["2026.12.19.1"]))
    assert check_release("2026.12.0", today=TODAY, tags=[])  # the old YYYY.M.PATCH form is refused


def test_release_draft_uses_plain_calver():
    github = Path(__file__).resolve().parents[1] / ".github"
    workflow = (github / "workflows/release-drafter.yml").read_text(encoding="utf-8")
    config = (github / "release-drafter.yml").read_text(encoding="utf-8")
    for key in ("name", "tag"):
        assert f"{key}: " + "${{ steps.next.outputs.version }}" in workflow
        assert f'{key}-template: "$RESOLVED_VERSION"' in config
    assert "/compare/${previous}...${VERSION}" in workflow


def test_release_drafter_config_matches_v8():
    # The action doesn't reject unknown inputs and variables: a note would show a literal "$TITLE",
    # and with an ignored "disable-releaser" the pull request job would run the drafter, not the autolabeler.
    github = Path(__file__).resolve().parents[1] / ".github"
    workflow = (github / "workflows/release-drafter.yml").read_text(encoding="utf-8")
    config = (github / "release-drafter.yml").read_text(encoding="utf-8")
    draft, autolabel = workflow.split("\n  autolabel:\n")
    assert "uses: release-drafter/release-drafter@" in draft
    assert "uses: release-drafter/release-drafter/autolabeler@" in autolabel
    assert "uses: release-drafter/release-drafter@" not in autolabel
    assert "disable-" not in workflow
    assert 'change-template: "- $CHANGE_TITLE ($CHANGE_REFERENCE) @$CHANGE_AUTHOR"' in config
    assert "- type: pre-exclude\n    when:\n      label: skip-changelog\n" in config
