"""``Listener.connector_host()``: the capsule a connector plugin attaches to, in both forms and modes.

The plugin here is written with ``ctypes`` against the layout of
``wirehawk/connector.h``, so the test needs no compiler. Its callbacks are
Python functions, which take the GIL on the server's I/O thread. A real plugin
must never do that (section 5 of the header): the test may, because it ends
every attachment before the interpreter exits and never waits for the I/O
thread while it holds the GIL. The native tests
(``core/tests/native/test_connector_host.cpp``) cover the interface itself;
this file covers the way from Python to an attachment.
"""

from __future__ import annotations

import asyncio
import ctypes
import gc
import inspect
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import weakref
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Listener,
    ListenerKind,
    Server,
    ServerConfig,
    SyncServer,
    UnixListenConfig,
)
from wirehawk.web.listener import IP_LISTENER

DEADLINE = 10.0
CAPSULE = b"wirehawk.connector.v1"
FORMS = [
    pytest.param((form, mode), id=f"{form.__name__}-{mode.name.lower()}")
    for form in (AsyncServer, SyncServer)
    for mode in (ExecutionMode.AUTO, ExecutionMode.THREADED)
]

# ---- wirehawk/connector.h, version 1.0, as much of it as the test uses
WH_OK, WH_E_INVALID, WH_E_THREAD, WH_E_STOPPED, WH_E_LISTENER_CLOSED = 0, 1, 4, 7, 9
WH_END_DETACHED, WH_END_LISTENER_CLOSED = 1, 2
WH_LISTENER_TLS = 1

ON_START = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)
ON_DRAIN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint64)
ON_END = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int)
TASK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int)


class Span(ctypes.Structure):
    _fields_ = [("data", ctypes.c_char_p), ("size", ctypes.c_size_t)]


class PluginTable(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("major", ctypes.c_uint16),
        ("minor", ctypes.c_uint16),
        ("zero", ctypes.c_uint32),
        ("zero2", ctypes.c_uint32),
        ("on_start", ON_START),
        ("on_drain", ON_DRAIN),
        ("on_end", ON_END),
        ("others", ctypes.c_void_p * 8),  # timers, TCP client, byte entry: unused
    ]


class Attach(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("min_host_minor", ctypes.c_uint16),
        ("zero", ctypes.c_uint16),
        ("plugin", ctypes.POINTER(PluginTable)),
        ("ctx", ctypes.c_void_p),
        ("name", Span),
    ]


class Info(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint32)
        for name in (
            "size",
            "listener_flags",
            "conn_input_high",
            "conn_input_low",
            "conn_output_max",
            "tcp_read_max",
            "iov_max",
            "write_timeout_ms",
        )
    ]


class HostTable(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("major", ctypes.c_uint16),
        ("minor", ctypes.c_uint16),
        ("zero", ctypes.c_uint32),
        ("zero2", ctypes.c_uint32),
        (
            "attach",
            ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(Attach), ctypes.POINTER(ctypes.c_void_p)),
        ),
        ("detach", ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)),
        ("release", ctypes.CFUNCTYPE(None, ctypes.c_void_p)),
        ("info", ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(Info))),
        ("post", ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, TASK, ctypes.c_void_p)),
        ("now_ns", ctypes.CFUNCTYPE(ctypes.c_uint64)),
        ("others", ctypes.c_void_p * 15),
    ]


class Ref(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("zero", ctypes.c_uint32),
        ("host", ctypes.POINTER(HostTable)),
        ("listener", ctypes.c_void_p),
    ]


assert (ctypes.sizeof(PluginTable), ctypes.sizeof(Attach), ctypes.sizeof(Info)) == (104, 40, 32)
assert (ctypes.sizeof(HostTable), ctypes.sizeof(Ref)) == (184, 24)

_capsule_pointer = ctypes.pythonapi.PyCapsule_GetPointer
_capsule_pointer.argtypes = [ctypes.py_object, ctypes.c_char_p]
_capsule_pointer.restype = ctypes.c_void_p
_capsule_name = ctypes.pythonapi.PyCapsule_GetName
_capsule_name.argtypes = [ctypes.py_object]
_capsule_name.restype = ctypes.c_char_p

#: The callbacks of every plugin of this module, for the life of the process: a call into one that was
#: freed would be a crash, and a failed test must not turn into one.
_KEPT: list[Any] = []


def ref_of(capsule: object) -> Ref:
    """What the capsule points to, checked as section 2 of the header tells a plugin to."""
    assert type(capsule).__name__ == "PyCapsule"
    assert _capsule_name(capsule) == CAPSULE
    ref = ctypes.cast(_capsule_pointer(capsule, CAPSULE), ctypes.POINTER(Ref)).contents
    assert ref.size >= 24 and ref.zero == 0 and ref.listener
    host = ref.host.contents
    assert host.size >= 184 and host.major == 1 and (host.zero, host.zero2) == (0, 0)
    return ref


class Plugin:
    """One attachment's plugin: it records what the host calls."""

    def __init__(self, capsule: object, name: bytes = b"test") -> None:
        self.capsule = capsule  # the ref is valid as long as the capsule lives
        self.ref = ref_of(capsule)
        self.host = self.ref.host.contents
        self.events: list[str] = []
        self.threads: set[int] = set()
        self.started = threading.Event()
        self.ended = threading.Event()
        self.reason = 0
        self.info: Info | None = None
        self.info_result = -1
        self.started_with: int | None = None
        self._name = name
        self._callbacks = (ON_START(self._on_start), ON_DRAIN(self._on_drain), ON_END(self._on_end), TASK(self._task))
        _KEPT.append(self._callbacks)
        self._tasks: dict[int, tuple[Callable[[], None] | None, threading.Event]] = {}
        self._next_task = 1
        self.att = ctypes.c_void_p()

    def attach(self) -> int:
        table = PluginTable(104, 1, 0, 0, 0, *self._callbacks[:3])
        args = Attach(40, 0, 0, ctypes.pointer(table), None, Span(self._name, len(self._name)))
        return int(self.host.attach(self.ref.listener, ctypes.byref(args), ctypes.byref(self.att)))

    def _on_start(self, _ctx: Any, att: int) -> None:
        self.threads.add(threading.get_ident())
        self.started_with = att
        self.events.append("start")
        self.started.set()

    def _on_drain(self, _ctx: Any, deadline_ns: int) -> None:
        self.threads.add(threading.get_ident())
        self.events.append("drain")
        self.drain_in_ns = deadline_ns - self.host.now_ns()

    def _on_end(self, _ctx: Any, reason: int) -> None:
        self.threads.add(threading.get_ident())
        self.reason = reason
        self.events.append("end")
        self.ended.set()

    def _task(self, arg: int, run: int) -> None:
        fn, done = self._tasks.pop(arg)
        self.events.append("run" if run else "drop")
        if run and fn is not None:
            self.threads.add(threading.get_ident())
            fn()
        done.set()

    def on_io(self, fn: Callable[[], None] | None = None) -> threading.Event:
        """Run ``fn`` on the I/O thread: post() from this, a Python thread."""
        done = threading.Event()
        key = self._next_task
        self._next_task += 1
        self._tasks[key] = (fn, done)
        assert self.host.post(self.att, self._callbacks[3], key) == WH_OK
        return done

    def read_info(self) -> None:
        self.info = Info(size=32)
        self.info_result = self.host.info(self.att, ctypes.byref(self.info))

    def detach(self) -> int:
        return int(self.host.detach(self.att))

    def release(self) -> None:
        self.host.release(self.att)


class Running:
    """A server of either form behind one blocking interface."""

    def __init__(self, form: type[Server], mode: ExecutionMode, **config: Any) -> None:
        config.setdefault("listen", (ListenConfig(host="127.0.0.1", port=0),))
        cfg = ServerConfig(execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=2), **config)
        self._loop: asyncio.AbstractEventLoop | None = None
        self.server: Any = form(Application(), cfg)
        if form is AsyncServer:
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
            self._thread.start()
        self.stopped = False

    def call(self, method: str, *args: Any, **kwargs: Any) -> Any:
        if self._loop is None:
            return getattr(self.server, method)(*args, **kwargs)

        async def run() -> Any:
            return await getattr(self.server, method)(*args, **kwargs)

        return asyncio.run_coroutine_threadsafe(run(), self._loop).result(DEADLINE)

    def start_adopted(self, name: str = "cloud", **kwargs: Any) -> Listener:
        listener = self.call("start_adopted_listener", AdoptedListenConfig(name=name, **kwargs))
        assert isinstance(listener, Listener)
        return listener

    def stop(self) -> None:
        if not self.stopped:
            self.stopped = True
            self.call("stop")

    def close(self) -> None:
        try:
            self.stop()
        finally:
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._loop.stop)
                self._thread.join(DEADLINE)
                self._loop.close()


@pytest.fixture(params=FORMS)
def running(request: pytest.FixtureRequest) -> Iterator[Callable[..., Running]]:
    made: list[Running] = []

    def make(**config: Any) -> Running:
        server = Running(*request.param, **config)
        made.append(server)
        server.call("start")
        return server

    yield make
    for server in made:
        server.close()


def test_capsule_of_an_adopted_listener(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    capsule = listener.connector_host()
    ref = ref_of(capsule)
    host = ref.host.contents
    assert (host.size, host.major, host.minor) == (184, 1, 0)
    assert host.now_ns() > 0
    # Every call makes a capsule of its own for the same listener; the host's table is the process's.
    again = listener.connector_host()
    assert again is not capsule
    other = ref_of(again)
    assert ctypes.addressof(other.host.contents) == ctypes.addressof(host)
    assert other.listener != ref.listener
    # It is no part of what a Listener is.
    assert listener == Listener(kind=ListenerKind.ADOPTED, name="cloud")
    assert "connector" not in repr(listener)
    assert hash(listener) == hash(Listener(kind=ListenerKind.ADOPTED, name="cloud"))
    # Nor an argument of the public class: only the server that runs a listener makes it one that has a host.
    assert list(inspect.signature(Listener).parameters) == ["kind", "path", "name"]
    with pytest.raises(TypeError, match="_connector_host"):
        Listener(kind=ListenerKind.ADOPTED, name="cloud", _connector_host=lambda _: capsule)  # type: ignore[call-arg]


def test_a_plugin_attaches_and_the_listener_stop_ends_it(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    plugin = Plugin(listener.connector_host())
    assert plugin.attach() == WH_OK
    assert plugin.started.wait(DEADLINE)
    assert plugin.started_with == plugin.att.value
    # The plugin's functions run on an I/O thread of the server, never on the caller's.
    assert plugin.on_io(plugin.read_info).wait(DEADLINE)
    assert plugin.info_result == WH_OK
    info = plugin.info
    assert info is not None
    assert (info.size, info.listener_flags) == (32, 0)
    assert (info.conn_input_high, info.conn_input_low, info.conn_output_max) == (256 * 1024, 64 * 1024, 64 * 1024)
    assert info.iov_max >= 64 and info.write_timeout_ms == 60_000
    assert threading.get_ident() not in plugin.threads and len(plugin.threads) == 1
    assert plugin.host.info(plugin.att, ctypes.byref(Info(size=32))) == WH_E_THREAD

    # stop_adopted_listener() returns when on_end() has returned.
    server.call("stop_adopted_listener", listener, grace=5.0)
    assert plugin.ended.is_set()
    assert plugin.events == ["start", "run", "drain", "end"]
    assert plugin.reason == WH_END_LISTENER_CLOSED
    assert 4.0e9 < plugin.drain_in_ns <= 5.0e9
    assert plugin.detach() == WH_E_STOPPED
    plugin.release()
    # Stopped: the capsule that is still around attaches nothing, and there is no new one.
    late = Plugin(plugin.capsule)
    assert late.attach() == WH_E_LISTENER_CLOSED
    assert not late.att.value and late.events == []
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        listener.connector_host()


def test_the_server_stop_ends_every_attachment(running: Callable[..., Running]) -> None:
    server = running()
    first, second = server.start_adopted("first"), server.start_adopted("second")
    plugins = [
        Plugin(first.connector_host()),
        Plugin(first.connector_host(), b"again"),
        Plugin(second.connector_host()),
    ]
    for plugin in plugins:
        assert plugin.attach() == WH_OK
    for plugin in plugins:
        assert plugin.started.wait(DEADLINE)
    assert len({plugin.att.value for plugin in plugins}) == 3
    server.stop()
    for plugin in plugins:
        assert plugin.ended.is_set()  # stop() waited for it
        assert plugin.events == ["start", "drain", "end"]
        assert plugin.reason == WH_END_LISTENER_CLOSED
        plugin.release()
    capsule = plugins[0].capsule
    assert Plugin(capsule).attach() == WH_E_LISTENER_CLOSED
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        first.connector_host()


def test_detach_and_release_from_python(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    plugin = Plugin(listener.connector_host())
    assert plugin.attach() == WH_OK
    assert plugin.started.wait(DEADLINE)
    assert plugin.detach() == WH_OK
    assert plugin.ended.wait(DEADLINE)
    assert plugin.reason == WH_END_DETACHED
    assert plugin.events == ["start", "end"]
    plugin.release()
    # The listener goes on, and takes the next one. release() alone detaches.
    other = Plugin(listener.connector_host())
    assert other.attach() == WH_OK
    assert other.started.wait(DEADLINE)
    other.release()
    assert other.ended.wait(DEADLINE)
    assert other.reason == WH_END_DETACHED
    server.call("stop_adopted_listener", listener)


def test_the_listener_flags_say_tls(running: Callable[..., Running], pki: Any) -> None:
    server = running()
    listener = server.start_adopted(tls=pki.server_tls())
    plugin = Plugin(listener.connector_host())
    assert plugin.attach() == WH_OK
    assert plugin.on_io(plugin.read_info).wait(DEADLINE)
    assert plugin.info is not None and plugin.info.listener_flags == WH_LISTENER_TLS
    plugin.release()
    assert plugin.ended.wait(DEADLINE)


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short directory: a socket path has room for about 100 bytes only."""
    path = Path(tempfile.mkdtemp(prefix="wh-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def test_what_is_refused(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    listener = server.start_adopted()
    # Only the object that start_adopted_listener() returned, on the server that runs it.
    for other in (
        Listener(kind=ListenerKind.ADOPTED, name="cloud"),
        IP_LISTENER,
        Listener(kind=ListenerKind.UNIX, path="/x"),
    ):
        with pytest.raises(RuntimeError, match="not a running adopted listener"):
            other.connector_host()
    unix = server.call("start_unix_listener", UnixListenConfig(path=sock_dir / "s.sock"))
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        unix.connector_host()
    # A plugin that the host refuses: nothing of it is called, and `out` is as it was.
    plugin = Plugin(listener.connector_host(), b"Not A Name")
    assert plugin.attach() == WH_E_INVALID
    assert not plugin.att.value and plugin.events == []
    server.stop()
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        listener.connector_host()


@pytest.mark.parametrize("form", [AsyncServer, SyncServer])
def test_the_listener_does_not_keep_the_server(form: type[Server]) -> None:
    server = Running(form, ExecutionMode.AUTO)
    server.call("start")
    try:
        listener = server.start_adopted()
        capsule = listener.connector_host()
        gone = weakref.ref(server.server)
    finally:
        server.close()
    server.server = None
    del server
    gc.collect()
    assert gone() is None
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        listener.connector_host()
    # The capsule outlives the server, and says that there is nothing to attach to.
    assert Plugin(capsule).attach() == WH_E_LISTENER_CLOSED


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")
@pytest.mark.parametrize("form", ["AsyncServer", "SyncServer"])
def test_a_fork_child_leaves_the_attachment_to_the_parent(form: str) -> None:
    """In a child of fork() the attachment is the parent's: nothing of it is called, waited for or freed."""
    script = textwrap.dedent(
        """
        import faulthandler, importlib.util, os, signal, sys, threading, time, warnings

        # If it hangs, say where: the stacks of all threads, before the limit of the test (see #551).
        faulthandler.dump_traceback_later(float(sys.argv[4]), exit=True)
        warnings.simplefilter("ignore", DeprecationWarning)  # fork() with threads
        spec = importlib.util.spec_from_file_location("connector_plugin", sys.argv[1])
        t = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = t
        spec.loader.exec_module(t)
        import wirehawk.web

        server = t.Running(getattr(wirehawk.web, sys.argv[2]), wirehawk.web.ExecutionMode.AUTO)
        server.call("start")
        listener = server.start_adopted()
        capsule = listener.connector_host()
        plugin = t.Plugin(capsule)
        assert plugin.attach() == t.WH_OK and plugin.started.wait(t.DEADLINE)
        # A thread of the parent posts all the time. If it is inside post() at the fork, the lock it
        # holds is held for ever in the child (rare from Python: test_connector_stress.cpp, fork_lock,
        # does it with native threads).
        over = threading.Event()

        def post():
            while not over.is_set():
                plugin.on_io()

        poster = threading.Thread(target=post)
        poster.start()
        for _ in range(20):
            pid = os.fork()
            if pid == 0:
                code = 1
                try:
                    assert plugin.detach() == t.WH_E_STOPPED
                    assert plugin.host.post(plugin.att, plugin._callbacks[3], 0) == t.WH_E_STOPPED
                    plugin.release()
                    late = t.Plugin(capsule)
                    assert late.attach() == t.WH_E_STOPPED and not late.att.value
                    if sys.argv[2] == "SyncServer":
                        server.server.stop()  # the parent's: returns at once, and ends nothing
                    assert not plugin.ended.is_set() and late.events == []
                    code = 0
                except BaseException as exc:
                    print("child failed:", repr(exc), flush=True)
                finally:
                    os._exit(code)
            deadline = time.monotonic() + float(sys.argv[3])
            while True:
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                if time.monotonic() > deadline:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    raise AssertionError("the child hangs")
                time.sleep(0.005)
            assert os.waitstatus_to_exitcode(status) == 0, status
        over.set()
        poster.join()
        # The parent's attachment is as it was, and ends as ever.
        assert not plugin.ended.is_set()
        server.call("stop_adopted_listener", listener, grace=5.0)
        assert plugin.ended.is_set() and plugin.reason == t.WH_END_LISTENER_CLOSED
        plugin.release()
        server.close()
        print("done")
        """
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    proc = subprocess.run(
        [sys.executable, "-c", script, __file__, form, "4", "8"],
        capture_output=True,
        text=True,
        timeout=9,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "done" in proc.stdout, proc.stdout + proc.stderr
