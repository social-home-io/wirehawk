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
    run(SCRIPT.replace("{call}", call), str(tmp_path))


CALLBACKS = """
import asyncio, os, socket, sys, threading, time
from wirehawk import _core
from wirehawk.client import SyncClient, ClientConfig

root = os.fsencode(sys.argv[1])
inside = threading.Event()

def stay(*args, **kwargs):  # takes the GIL back all the time, at last while the interpreter shuts down
    inside.set()
    while True:
        time.sleep(0.001)

def fail(*args):
    raise ValueError("no")

class Future:
    def __init__(self, settle):
        self.set_result = self.set_exception = settle
    def done(self):
        return False

def settle(settle):
    bridge = _core.Bridge()
    workers = _core.FileWorkers(1)
    workers.find_file(root, b"file", None, 1 << 30, bridge, Future(settle))
    while True:
        bridge.drain()
        time.sleep(0.001)

def completion():
    settle(stay)

def unraisable():
    sys.unraisablehook = stay
    settle(fail)

def upload():
    with socket.create_server(("127.0.0.1", 0)) as server, SyncClient(ClientConfig(trust_env=False)) as client:
        client.post(f"http://127.0.0.1:{server.getsockname()[1]}/", content=iter(stay, None))

def handler():
    from wirehawk.testing import AsyncTestServer
    from wirehawk.web import Application, _dispatch

    async def main():
        async with AsyncTestServer(Application()) as server:
            with socket.create_connection(("127.0.0.1", server.port)) as client:
                client.sendall(b"GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n")
                await asyncio.sleep(60)

    _dispatch.AsyncDispatcher.__call__ = stay  # what the core calls for a request
    asyncio.run(main())

threading.Thread(target={call}, daemon=True).start()
assert inside.wait(20)
sys.exit(3)
"""

REQUESTS = """
import asyncio, os, sys, threading
from wirehawk.client import AsyncClient, ClientConfig
from wirehawk.testing import AsyncTestServer
from wirehawk.web import Application, Response

sys.unraisablehook = lambda error: os._exit(4)
threading.excepthook = lambda error: None  # the client's error; Python can abort by itself if this prints at exit
app = Application()
served = threading.Event()

@app.get("/")
def handler(request):
    return Response(text="x")

async def main():
    async with AsyncTestServer(app) as server, AsyncClient(ClientConfig(trust_env=False)) as client:
        async def ask():
            while True:
                response = await client.get(f"http://127.0.0.1:{server.port}/")
                await response.read()
                served.set()
        await asyncio.gather(*(ask() for _ in range(16)))

threading.Thread(target=asyncio.run, args=(main(),), daemon=True).start()
assert served.wait(20)
sys.exit(3)
"""


def run(script: str, *args: str) -> None:
    for _ in range(5):
        result = subprocess.run(
            [sys.executable, "-c", script, *args], check=False, capture_output=True, text=True, timeout=30
        )
        assert result.returncode == 3, result.stderr


@pytest.mark.parametrize("call", ["completion", "handler", "unraisable", "upload"])
def test_python_code_called_by_the_core(call, tmp_path):
    """The thread ends inside a callback, below C++ frames that can't be unwound."""
    (tmp_path / "file").write_bytes(b"x")
    run(CALLBACKS.replace("{call}", call), str(tmp_path))


def test_an_event_loop_that_still_serves():
    """Its worker pool is stopped: a request that comes now fails without a report for each."""
    run(REQUESTS)


def test_the_core_takes_the_gil_in_one_place():
    """Every other way to take it can bring the abort back."""
    sources = Path(__file__).parent.parent / "core" / "src"
    raw = re.compile(
        r"PyEval_(Restore|Acquire)Thread|Py_BEGIN_ALLOW_THREADS|PyGILState_Ensure|gil_scoped_(release|acquire)"
        r"|discard_as_unraisable|PyErr_WriteUnraisable"
    )
    found = [
        f"{path.relative_to(sources)}:{number}"
        for path in sorted(sources.rglob("*.[ch]pp"))
        if path.stem != "pyutil"  # defines what the message names
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if raw.search(line.split("//")[0])
    ]
    assert not found, "use whpy::GilRelease, whpy::with_gil or whpy::write_unraisable"
