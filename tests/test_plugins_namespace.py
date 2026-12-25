"""``wirehawk.plugins`` joins plugin packages that are installed in separate directories."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import wirehawk
import wirehawk.plugins


def _plugin(root: Path, name: str) -> Path:
    """A directory as a plugin distribution installs it: only ``wirehawk/plugins/<name>/``."""
    package = root / "wirehawk" / "plugins" / name
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(f"NAME = {name!r}\n", encoding="utf-8")
    return root


def _run(code: str, *roots: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(map(str, roots))}
    return subprocess.run(
        [sys.executable, "-c", code], check=False, env=env, capture_output=True, text=True, timeout=60
    )


def test_the_namespace_file_belongs_to_the_core() -> None:
    core = Path(wirehawk.__file__).parent
    assert Path(wirehawk.plugins.__file__) == core / "plugins" / "__init__.py"
    assert str(core / "plugins") in list(wirehawk.plugins.__path__)
    assert not hasattr(wirehawk.plugins, "__all__")


def test_two_plugins_in_separate_directories_both_import(tmp_path: Path) -> None:
    first = _plugin(tmp_path / "a", "first")
    second = _plugin(tmp_path / "b", "second")
    code = "import wirehawk.plugins.first as a, wirehawk.plugins.second as b\n"
    code += "print(a.NAME, b.NAME, a.__file__, b.__file__)"
    done = _run(code, first, second)
    assert done.returncode == 0, done.stderr
    name_a, name_b, file_a, file_b = done.stdout.split()
    assert (name_a, name_b) == ("first", "second")
    assert Path(file_a).is_relative_to(first) and Path(file_b).is_relative_to(second)


def test_one_plugin_gone_leaves_the_other(tmp_path: Path) -> None:
    first = _plugin(tmp_path / "a", "first")
    _plugin(tmp_path / "b", "second")
    done = _run("import wirehawk.plugins.first as a; print(a.NAME)\nimport wirehawk.plugins.second", first)
    assert done.stdout == "first\n"
    assert done.returncode == 1
    assert "ModuleNotFoundError: No module named 'wirehawk.plugins.second'" in done.stderr


def test_a_plugin_directory_does_not_replace_the_core_package(tmp_path: Path) -> None:
    """The plugin's directory comes first on the path and has no ``wirehawk/__init__.py``."""
    first = _plugin(tmp_path / "a", "first")
    done = _run("import wirehawk.plugins.first, wirehawk; print(wirehawk.__version__)", first)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == wirehawk.__version__
