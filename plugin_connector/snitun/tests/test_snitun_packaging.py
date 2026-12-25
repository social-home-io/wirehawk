"""wirehawk-plugin-snitun as it is installed: versions, files, the stable ABI, exported symbols."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
from importlib import metadata
from pathlib import Path

import pytest
import wirehawk
import wirehawk.plugins

DIST = "wirehawk-plugin-snitun"

try:
    import wirehawk.plugins.snitun as plugin
    from wirehawk.plugins.snitun import _native
except ImportError:
    # CI and the wheel tests set this: there a missing plugin is a failure.
    if os.environ.get("WH_PLUGINS_REQUIRED") == "1":
        raise
    pytest.skip(f"{DIST} is not installed", allow_module_level=True)


def test_released_in_lockstep() -> None:
    version = metadata.version(DIST)
    assert version == wirehawk.__version__ == metadata.version("wirehawk-core")
    assert metadata.requires(DIST) == [f"wirehawk-server=={version}"]


def test_ships_only_its_own_folder() -> None:
    files = [f.as_posix() for f in metadata.files(DIST) or ()]
    assert files
    # Both files belong to wirehawk-core; a second copy would be overwritten or removed with this plugin.
    assert "wirehawk/__init__.py" not in files
    assert "wirehawk/plugins/__init__.py" not in files
    assert [f for f in files if f.startswith("wirehawk/") and not f.startswith("wirehawk/plugins/snitun/")] == []
    # Without the core's file, wirehawk.plugins would be a namespace package with no file at all.
    namespace_file = getattr(wirehawk.plugins, "__file__", None)
    assert namespace_file, "the installed wirehawk-core has no wirehawk/plugins/__init__.py"
    assert Path(namespace_file).parent == Path(wirehawk.__file__).parent / "plugins"
    assert (Path(plugin.__file__).parent / "py.typed").is_file()


def test_native_module_uses_the_stable_abi() -> None:
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        pytest.skip("free-threaded CPython has no stable ABI: the module is built for this interpreter")
    # Not ".cpython-312-...": one binary for CPython 3.12 and every later version.
    assert Path(_native.__file__).name == "_native.abi3.so"


@pytest.mark.skipif(shutil.which("nm") is None, reason="needs nm")
def test_native_module_exports_only_its_init_function() -> None:
    # --extern-only --defined-only, spelled so that GNU nm and Apple's nm both accept it.
    listing = (
        ["nm", "-gU", _native.__file__]
        if sys.platform == "darwin"
        else ["nm", "-D", "--defined-only", _native.__file__]
    )
    out = subprocess.run(listing, capture_output=True, text=True, check=True).stdout
    symbols = {line.split()[-1] for line in out.splitlines() if line.strip()}
    if sys.platform == "darwin":
        symbols = {s.removeprefix("_") for s in symbols}
    assert symbols == {"PyInit__native"}
