"""The process ends while daemon threads come back from native calls."""

from __future__ import annotations

import subprocess
import sys

SCRIPT = """
import os, sys, threading, time
from wirehawk import _core

root = os.fsencode(sys.argv[1])
started = threading.Barrier(17)

def call():
    started.wait()
    while True:
        _core.find_file(root, b"file", None, 1 << 30)  # releases the GIL while it reads

for _ in range(16):
    threading.Thread(target=call, daemon=True).start()
started.wait()
time.sleep(0.05)
sys.exit(3)
"""


def test_the_process_keeps_its_exit_code(tmp_path):
    """Python 3.12 and 3.13 end such a thread with ``pthread_exit()``: unwinding it aborted the process."""
    (tmp_path / "file").write_bytes(bytes(1 << 20))
    for _ in range(5):
        result = subprocess.run(
            [sys.executable, "-c", SCRIPT, str(tmp_path)], check=False, capture_output=True, text=True, timeout=30
        )
        assert (result.returncode, result.stderr) == (3, "")
