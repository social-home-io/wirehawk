"""The extension imports only what every platform can link."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from wirehawk import _core


@pytest.mark.skipif(not sys.platform.startswith("linux") or shutil.which("nm") is None, reason="needs nm for ELF")
def test_macos_can_link_the_extension() -> None:
    """There the linker accepts only the symbols of Python in nanobind's list. CI rarely gets to build for macOS."""
    nanobind = pytest.importorskip("nanobind")
    listed = (Path(nanobind.__file__).parent / "cmake" / "darwin-ld-cpython.sym").read_text()
    allowed = {name.removeprefix("_") for name in re.findall(r"\b_+Py\w+", listed)}
    out = subprocess.run(["nm", "-D", "--undefined-only", _core.__file__], capture_output=True, text=True, check=True)
    used = set(re.findall(r"\b_?Py\w+", out.stdout))
    assert "PyObject_Vectorcall" in used & allowed  # both lists were read
    assert sorted(used - allowed) == []
