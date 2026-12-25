"""CalVer rules of the release scripts: YYYY.M.D, .PATCH for further same-day releases."""

from __future__ import annotations

import datetime as dt
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import _versioning
import check_version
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


BOTH = ["2026.12.18", "2026.12.19", "v2026.12.19"]


@pytest.mark.parametrize(
    ("tag", "tags", "other"),
    [
        ("2026.12.19", ["2026.12.18", "2026.12.19"], None),  # its own tag only, also when run again
        ("v2026.12.19", ["v2026.12.18", "v2026.12.19"], None),
        ("2026.12.19", BOTH, "v2026.12.19"),
        ("v2026.12.19", BOTH, "2026.12.19"),
        ("2026.12.19", ["2026.12.18", "v2026.12.19"], "v2026.12.19"),  # its own is not there
        ("v2026.12.19", ["2026.12.18", "2026.12.19"], "2026.12.19"),
        ("2026.12.19", ["2026.12.18"], None),
        ("2026.12.19", ["v2026.12.18"], None),
        (None, ["2026.12.19"], None),  # without a tag, the version is taken for it
        (None, ["v2026.12.19"], "v2026.12.19"),
    ],
)
def test_check_release_other_spelling_of_the_tag(tag, tags, other):
    expected = [f"2026.12.19 is already tagged as {other}"] if other else []
    assert check_release("2026.12.19", today=TODAY, tags=tags, tag=tag) == expected


@pytest.mark.parametrize("latest", ["2026.12.19.1", "v2026.12.19.1"])
def test_check_release_not_newer_in_either_spelling(latest):
    errors = check_release("2026.12.19", today=TODAY, tags=["2026.12.18", "2026.12.19", latest], tag="2026.12.19")
    assert errors == ["2026.12.19 is not newer than the latest release tag v2026.12.19.1"]


@pytest.mark.parametrize("prefix", ["", "refs/tags/"])
@pytest.mark.parametrize(("tag", "other"), [("2026.12.19", "v2026.12.19"), ("v2026.12.19", "2026.12.19")])
def test_check_passes_the_exact_tag(monkeypatch, prefix, tag, other):
    def tagged(tags: list[str]) -> list[str]:
        monkeypatch.setattr(check_version, "raw_release_tags", lambda: tags)
        return [e for e in check_version.check(prefix + tag, release=True) if "tag" in e]

    monkeypatch.setattr(check_version, "read_version", lambda: "2026.12.19")
    assert tagged([tag]) == []
    assert tagged([other, tag]) == [f"2026.12.19 is already tagged as {other}"]


def test_release_tags(monkeypatch):
    def run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout="2026.12.2\n2026.2.30\nnightly\nv2026.12.19\nv2026.12.18\n")

    monkeypatch.setattr(_versioning.subprocess, "run", run)
    assert _versioning.raw_release_tags() == ["2026.12.2", "v2026.12.18", "v2026.12.19"]
    assert _versioning.release_tags() == ["2026.12.2", "2026.12.18", "2026.12.19"]  # for bump_version.py --next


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


ROOT = Path(__file__).resolve().parents[1]
SNITUN = "plugin_connector/snitun"


def test_plugins_are_versioned_with_the_other_distributions():
    assert ROOT / SNITUN / "pyproject.toml" in _versioning.STATIC_PYPROJECTS
    assert "wirehawk-plugin-snitun" in _versioning.INTERNAL_DISTS
    # The plugin's name starts with the meta package's: each pin is read with its full name.
    found = _versioning.PIN_RE.findall('"wirehawk-plugin-snitun==1", "wirehawk==2", "wirehawk-core==3"')
    assert found == [("wirehawk-plugin-snitun", "1"), ("wirehawk", "2"), ("wirehawk-core", "3")]


def _copy_of_the_versioned_files(tmp_path: Path) -> Path:
    for path in (_versioning.VERSION_FILE, _versioning.VERSION_PY, *_versioning.ALL_PYPROJECTS):
        target = tmp_path / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(path, target)
    shutil.copytree(ROOT / "scripts", tmp_path / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path


def _script(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, *args], check=False, cwd=root, capture_output=True, text=True, timeout=60)


def test_bump_sets_the_plugin_and_every_pin_on_it(tmp_path):
    root = _copy_of_the_versioned_files(tmp_path)
    done = _script(root, "scripts/bump_version.py", "2026.12.19")
    assert done.returncode == 0, done.stderr
    plugin = (root / SNITUN / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "2026.12.19"' in plugin
    assert 'dependencies = ["wirehawk-server==2026.12.19"]' in plugin
    assert '"wirehawk-core==2026.12.19"]\nbuild-backend' in plugin  # the build requirement
    meta = (root / "meta/pyproject.toml").read_text(encoding="utf-8")
    assert 'snitun = ["wirehawk-plugin-snitun==2026.12.19"]' in meta
    assert "0.0.0.dev0" not in plugin
    assert _script(root, "scripts/check_version.py").returncode == 0


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ('version = "0.0.0.dev0"', 'version = "0.0.1"', "version is '0.0.1', expected '0.0.0.dev0'"),
        ("wirehawk-server==0.0.0.dev0", "wirehawk-server==0.0.1", "'wirehawk-server==0.0.1' pins 0.0.1"),
        ("wirehawk-server==0.0.0.dev0", "wirehawk-server>=0.0.0.dev0", "must be an exact pin"),
        ("wirehawk-core==0.0.0.dev0", "wirehawk-core==0.0.1", "'wirehawk-core==0.0.1' pins 0.0.1"),  # build-system
        ("wirehawk-core==0.0.0.dev0", "wirehawk-core", "'wirehawk-core' must be an exact pin"),
    ],
)
def test_check_covers_the_plugin(tmp_path, old, new, error):
    root = _copy_of_the_versioned_files(tmp_path)
    pyproject = root / SNITUN / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    assert text.count(old) == 1
    pyproject.write_text(text.replace(old, new), encoding="utf-8")
    done = _script(root, "scripts/check_version.py")
    assert done.returncode == 1
    assert f"{SNITUN}/pyproject.toml: " in done.stderr and error in done.stderr


PINNED_DEP = """
set(WH_LIB_VERSION "{version}")
set(WH_LIB_SHA256 "{sha256}")
wh_dep_url(_u lib-${{WH_LIB_VERSION}}.tar.gz
  https://github.com/o/lib/archive/refs/tags/v${{WH_LIB_VERSION}}.tar.gz ${{WH_LIB_SHA256}})
"""
STUB = "no release: wirehawk-plugin-x is still the packaging stub (plugin_connector/x/wirehawk/plugins/x/STUB exists)"
UNPINNED = "no release: wirehawk-plugin-x: plugin_connector/x/cmake/Deps.cmake: LIB: not pinned yet (empty: {})"


@pytest.mark.parametrize(
    ("stub", "version", "sha256", "expected"),
    [
        (True, "", "", [STUB, UNPINNED.format("WH_LIB_VERSION, WH_LIB_SHA256")]),
        (True, "1.0.0", "00", [STUB]),
        (False, "", "", [UNPINNED.format("WH_LIB_VERSION, WH_LIB_SHA256")]),
        (False, "1.0.0", "", [UNPINNED.format("WH_LIB_SHA256")]),
        (False, "", "00", [UNPINNED.format("WH_LIB_VERSION")]),
        (False, "1.0.0", "00", []),
    ],
)
def test_plugin_release_blockers(monkeypatch, tmp_path, stub, version, sha256, expected):
    plugin = _versioning.Plugin(
        name="x", dist="wirehawk-plugin-x", deps_cmake="cmake/Deps.cmake", stub_marker="wirehawk/plugins/x/STUB"
    )
    monkeypatch.setattr(_versioning, "ROOT", tmp_path)
    monkeypatch.setattr(check_version, "PLUGINS", (plugin,))
    (plugin.folder / "cmake").mkdir(parents=True)
    (plugin.folder / "cmake/Deps.cmake").write_text(PINNED_DEP.format(version=version, sha256=sha256), encoding="utf-8")
    if stub:
        marker = plugin.folder / plugin.stub_marker
        marker.parent.mkdir(parents=True)
        marker.touch()
    assert check_version.plugin_release_blockers() == expected


def test_a_release_is_refused_while_a_plugin_blocks_it(monkeypatch):
    """Only ``--release`` asks; the ordinary check in CI passes with a stub in the tree."""
    monkeypatch.setattr(check_version, "read_version", lambda: "2026.12.19")
    monkeypatch.setattr(check_version, "raw_release_tags", lambda: [])
    monkeypatch.setattr(check_version, "plugin_release_blockers", lambda: ["no release: reason"])
    version_only = [e for e in check_version.check() if "expected '2026.12.19'" not in e and "pins 0.0.0.dev0" not in e]
    assert version_only == []
    assert "no release: reason" in check_version.check("2026.12.19", release=True)


def test_every_plugin_has_its_files():
    for plugin in _versioning.PLUGINS:
        assert plugin.pyproject.is_file()
        assert (plugin.folder / plugin.deps_cmake).is_file()
        # The marker is inside the package, so wheels and sdists of a stub carry it (wheels.yml looks for it).
        assert plugin.stub_marker == f"wirehawk/plugins/{plugin.name}/STUB"


def test_release_workflow_counts_every_distribution():
    workflow = (ROOT / ".github/workflows/wheels.yml").read_text(encoding="utf-8")
    checks, split = workflow.split("      - name: Split uploads\n")
    assert f"""[ "$(find dist -name '*.tar.gz' | wc -l)" -eq {len(_versioning.ALL_PYPROJECTS)} ]""" in checks
    assert "(^|/)STUB$" in checks
    for dist in _versioning.INTERNAL_DISTS:
        built = "wirehawk-" if dist == "wirehawk" else dist.replace("-", "_") + "-"  # file names use underscores
        assert f" dist/{built}* " in split, dist
