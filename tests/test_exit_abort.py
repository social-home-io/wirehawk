"""The process ends while daemon threads come back from native calls."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = """
import os, sys, threading, time
from wirehawk import _core

root = os.fsencode(sys.argv[1])
started = threading.Barrier(17)

def read_file():
    _core.find_file(root, b"file", None, 1 << 30)  # releases the GIL while it reads

def end_engine():
    _core.new_engine(1)  # its last reference: the teardown waits for its threads without the GIL

def call():
    started.wait()
    try:
        while True:
            {call}()
    except Exception:  # new_engine() fails at exit, and 16 tracebacks at once can make Python abort by itself
        time.sleep(60)

for _ in range(16):
    threading.Thread(target=call, daemon=True).start()
started.wait()
time.sleep(0.05)
sys.exit(3)
"""


@pytest.mark.parametrize("call", ["read_file", "end_engine"])
def test_the_process_keeps_its_exit_code(call, tmp_path):
    """Python 3.12 and 3.13 end such a thread with ``pthread_exit()``: unwinding it aborted the process.

    Only glibc unwinds C++ frames there, and Python 3.14 stops the thread instead, so elsewhere this passes
    without the fix, too.
    """
    (tmp_path / "file").write_bytes(bytes(1 << 20))
    for _ in range(5):
        result = subprocess.run(
            [sys.executable, "-c", SCRIPT.replace("{call}", call), str(tmp_path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 3, result.stderr


def test_the_core_takes_the_gil_in_one_place():
    """Every other way to take it can bring the abort back."""
    sources = Path(__file__).parent.parent / "core" / "src"
    raw = re.compile(
        r"PyEval_(Restore|Acquire)Thread|Py_BEGIN_ALLOW_THREADS|PyGILState_Ensure|gil_scoped_(release|acquire)"
    )
    found = [
        f"{path.relative_to(sources)}:{number}"
        for path in sorted(sources.rglob("*.[ch]pp"))
        if path.name != "pyutil.hpp"  # defines GilRelease
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if raw.search(line.split("//")[0])
    ]
    assert not found, "use whpy::GilRelease or whpy::with_gil"
