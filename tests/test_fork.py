"""fork() after using wirehawk: the child gets fresh I/O threads instead of hanging on the parent's."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest
from wirehawk.web import Application, AsyncRequest, AsyncServer, ListenConfig, Response, ServerConfig, SyncServer

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")

# How long a script waits for a child of its fork(), in seconds. Below the suite's timeout per test
# (pytest.ini): when a child hangs, the script kills it and reports that, before pytest gives up on the
# test and leaves the child behind.
CHILD_DEADLINE = 6


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    return app


def run_script(body: str, url: str) -> subprocess.CompletedProcess[str]:
    """Run ``body`` in a fresh interpreter (forking inside pytest's own process is unsafe)."""
    prelude = textwrap.dedent(
        """
        import os, signal, sys, time, warnings
        CHILD_DEADLINE = float(sys.argv[2])
        warnings.simplefilter("ignore", DeprecationWarning)  # fork() with threads
        URL = sys.argv[1]

        def in_child(fn):
            pid = os.fork()
            if pid == 0:
                try:
                    fn()
                except BaseException as exc:
                    print("child failed:", repr(exc), flush=True)
                    os._exit(1)
                # A normal interpreter exit: atexit hooks must not hang either.
                sys.exit(0)
            # Bounded wait: a hung child is killed (and reported), not orphaned.
            deadline = time.monotonic() + CHILD_DEADLINE
            while True:
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                if time.monotonic() > deadline:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    raise AssertionError(f"child did not exit within {CHILD_DEADLINE:g} s")
                time.sleep(0.01)
            assert os.waitstatus_to_exitcode(status) == 0, status
        """
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.run(
        [sys.executable, "-c", prelude + textwrap.dedent(body), url, str(CHILD_DEADLINE)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )


def check(proc: subprocess.CompletedProcess[str]) -> None:
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "done" in proc.stdout, proc.stdout + proc.stderr


def test_fork_after_module_level_request(serve):
    with serve(make_app()) as srv:
        proc = run_script(
            """
            import asyncio
            import wirehawk

            sync = wirehawk.SyncClient.default()
            asynchronous = wirehawk.AsyncClient.default()

            def request():
                assert wirehawk.SyncClient.default() is sync
                assert wirehawk.AsyncClient.default() is asynchronous
                assert wirehawk.get(URL, timeout=10).text == "ok"
                assert asyncio.run(wirehawk.aget(URL, timeout=10)).text == "ok"

            request()
            in_child(request)
            request()  # the parent is unaffected
            print("done")
            """,
            srv.url(),
        )
        check(proc)


def test_fork_with_open_clients(serve):
    with serve(make_app()) as srv:
        proc = run_script(
            """
            import asyncio
            from wirehawk.client import AsyncClient, SyncClient, ClientConfig
            cfg = ClientConfig(trust_env=False)
            sync = SyncClient(config=cfg)
            assert sync.get(URL).text == "ok"
            dedicated = SyncClient(config=ClientConfig(trust_env=False, io_threads=2))
            assert dedicated.get(URL).text == "ok"

            async def use_async():
                async with AsyncClient(config=cfg) as c:
                    return (await c.get(URL)).text
            assert asyncio.run(use_async()) == "ok"

            def child():
                # Clients opened in the parent keep working (rebuilt lazily).
                assert sync.get(URL, timeout=10).text == "ok"
                assert dedicated.get(URL, timeout=10).text == "ok"
                assert asyncio.run(use_async()) == "ok"
                sync.close()
            in_child(child)
            assert sync.get(URL).text == "ok"
            sync.close()
            dedicated.close()
            print("done")
            """,
            srv.url(),
        )
        check(proc)


def test_fork_with_native_lookups_in_flight(serve):
    """Native resolver (NativeResolver) lookups running at fork(): the child drops the parent's resolver
    without touching its I/O thread, and resolves on its own."""
    with serve(make_app()) as srv:
        proc = run_script(
            """
            import gc, socket, threading
            from wirehawk.client import NativeResolver, SyncClient, ClientConfig, Timeout
            hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # a nameserver that never answers
            hole.bind(("127.0.0.1", 0))
            resolver = NativeResolver(nameservers=[f"127.0.0.1:{hole.getsockname()[1]}"], timeout=0.1, tries=16)
            local = URL.replace("127.0.0.1", "localhost")  # from the hosts file, natively
            for filtered in (False, True):
                extra = {"address_filter": lambda host, address, port: True} if filtered else {}
                clients = [SyncClient(config=ClientConfig(trust_env=False, resolver=resolver,
                                                      timeout=Timeout(connect=1.5), **extra))]
                errors = []

                def get(i):
                    try:
                        clients[0].get(f"http://slow{i}.test:9/")
                    except Exception as exc:
                        errors.append(type(exc).__name__)

                threads = [threading.Thread(target=get, args=(i,)) for i in range(4)]
                for t in threads:
                    t.start()
                time.sleep(0.3)  # the lookups are in flight

                def child():
                    clients.clear()  # the parent's client, pools and resolvers go
                    gc.collect()
                    with SyncClient(config=ClientConfig(trust_env=False, resolver=resolver, **extra)) as c:
                        assert c.get(local, timeout=10).text == "ok"
                in_child(child)
                for t in threads:
                    t.join()
                assert errors == ["ConnectTimeout"] * 4, errors
                clients[0].close()
            print("done")
            """,
            srv.url(),
        )
        check(proc)


def test_fork_after_client_close(serve):
    with serve(make_app()) as srv:
        proc = run_script(
            """
            from wirehawk.client import SyncClient, ClientConfig
            cfg = ClientConfig(trust_env=False)
            with SyncClient(config=cfg) as c:
                assert c.get(URL).text == "ok"

            def child():
                with SyncClient(config=cfg) as c2:
                    assert c2.get(URL, timeout=10).text == "ok"
            in_child(child)
            print("done")
            """,
            srv.url(),
        )
        check(proc)


GUARD_PRELUDE = """
import ctypes, threading
import wirehawk._core  # installs the fork() repair

api = ctypes.pythonapi
api.PyInterpreterGuard_FromCurrent.restype = ctypes.c_void_p
api.PyInterpreterGuard_Close.argtypes = [ctypes.c_void_p]
api.PyInterpreterView_FromCurrent.restype = ctypes.c_void_p
api.PyThreadState_EnsureFromView.argtypes = [ctypes.c_void_p]
api.PyThreadState_EnsureFromView.restype = ctypes.c_void_p
api.PyThreadState_Release.argtypes = [ctypes.c_void_p]
held, release = threading.Event(), threading.Event()
PARENT = os.getpid()  # the child unwinds through the same finally blocks on sys.exit()

def other_thread_holds_a_guard():
    guard = api.PyInterpreterGuard_FromCurrent()
    assert guard
    held.set()
    release.wait()
    api.PyInterpreterGuard_Close(guard)

t = threading.Thread(target=other_thread_holds_a_guard)
t.start()
held.wait()
"""

py315_only = pytest.mark.skipif(sys.version_info[:2] != (3, 15), reason="CPython 3.15 finalization guards (PEP 788)")


@py315_only
@pytest.mark.parametrize(
    "body",
    [
        # Only the other thread's guard: stale in the child.
        "in_child(lambda: None)",
        # The forking thread is attached through PyThreadState_EnsureFromView()
        # (owned_guard): its guard is the child's and released there.
        """
token = api.PyThreadState_EnsureFromView(api.PyInterpreterView_FromCurrent())
assert token
try:
    in_child(lambda: api.PyThreadState_Release(token))
finally:
    if os.getpid() == PARENT:
        api.PyThreadState_Release(token)
""",
        # The forking thread holds a guard it does not record anywhere and
        # the child closes it: the repair must not close it a second time
        # (the count would wrap and every later attach would fail).
        """
mine = api.PyInterpreterGuard_FromCurrent()
assert mine

def child():
    api.PyInterpreterGuard_Close(mine)
    # A native thread entering Python (PyGILState_Ensure()) must still work.
    libc = ctypes.CDLL(None)
    cb_type = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)
    entered = []
    cb = cb_type(lambda arg: entered.append(1))
    libc.pthread_create.argtypes = [ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, cb_type, ctypes.c_void_p]
    libc.pthread_join.argtypes = [ctypes.c_ulong, ctypes.c_void_p]
    tid = ctypes.c_ulong()
    assert libc.pthread_create(ctypes.byref(tid), None, cb, None) == 0
    libc.pthread_join(tid.value, None)
    assert entered == [1]

try:
    in_child(child)
finally:
    if os.getpid() == PARENT:
        api.PyInterpreterGuard_Close(mine)
""",
    ],
    ids=["other-thread", "forking-thread-owned", "forking-thread-unrecorded"],
)
def test_fork_child_exits_despite_guards_held_at_fork(body: str):
    """python/cpython#164116: guards held at fork() by threads that do not exist in the child must not hang its exit.

    Without wirehawk's repair (lifecycle.cpp) the child's Py_Finalize() waits
    forever for the other thread's guard; guards that belong to the child
    must stay intact.
    """
    proc = run_script(
        GUARD_PRELUDE
        + "try:\n"
        + textwrap.indent(textwrap.dedent(body), "    ")
        + "\nfinally:  # also on failure: a guard still held would hang this process's exit\n"
        + "    release.set()\n    t.join()\nprint('done')\n",
        "unused",
    )
    check(proc)
    assert "done" in proc.stdout


def test_fork_with_explicit_shared_pool(serve):
    with serve(make_app()) as srv:
        check(
            run_script(
                """
            import asyncio
            from wirehawk import AsyncClient, ConnectionPool, SyncClient
            pool = ConnectionPool(trust_env=False)
            sync = SyncClient(pool=pool)
            async def use_async():
                async with AsyncClient(pool=pool) as client:
                    assert (await client.get(URL, timeout=5)).text == "ok"

            assert sync.get(URL, timeout=5).text == "ok"
            def child():
                assert not pool._groups
                asyncio.run(use_async())
                assert sync.get(URL, timeout=5).text == "ok"
                sync.close()
                pool.close()
            in_child(child)
            asyncio.run(use_async())
            sync.close()
            pool.close()
            print("done")
            """,
                srv.url(),
            )
        )


def test_tls_key_log_is_closed_per_process(serve, pki, tmp_path):
    """The child inherits the key log's descriptor. Closing its client releases that one, not the parent's."""
    path = tmp_path / "keys.log"
    with serve(make_app(), tls=pki.server_tls()) as srv:
        proc = run_script(
            f"PATH, CA = {str(path)!r}, {str(pki.ca)!r}"
            + textwrap.dedent(
                """
                from wirehawk.client import SyncClient
                from wirehawk.tls import TLSConfig

                def descriptors():
                    want, count = os.stat(PATH), 0
                    for fd in os.listdir("/dev/fd"):  # Linux and macOS
                        try:
                            count += os.path.samestat(os.fstat(int(fd)), want)
                        except OSError:
                            pass
                    return count

                def logs(client):
                    before = os.path.getsize(PATH) if os.path.exists(PATH) else 0
                    assert client.get(URL, timeout=10, fresh_connection=True).text == "ok"
                    return os.path.getsize(PATH) > before

                tls = TLSConfig(ca_file=CA, use_system_store=False, keylog_file=PATH)
                client = SyncClient(trust_env=False, tls=tls)
                assert logs(client)
                parents = descriptors()

                def unused():
                    assert descriptors() == parents
                    client.close()
                    assert descriptors() == 0

                def used():
                    assert logs(client)
                    client.close()
                    assert descriptors() == 0

                for child in (unused, used):
                    in_child(child)
                    assert descriptors() == parents
                    assert logs(client)
                client.close()
                assert descriptors() == 0
                print("done")
                """
            ),
            srv.url(host="localhost") + "/",
        )
        check(proc)


SERVER_PRELUDE = """
import asyncio, contextlib, ctypes, http.client, tempfile, threading
from wirehawk.web import (
    Application, AsyncServer, ExecutionConfig, ExecutionMode, ListenConfig, Response, ServerConfig, SyncServer,
    ServerState, UnixListenConfig,
)

MODE = ExecutionMode[URL]
PATH = os.path.join(tempfile.mkdtemp(), "a.sock")
hooks = []  # the processes whose shutdown hooks ran
app = Application()
app.on_shutdown.append(lambda _app: hooks.append(os.getpid()))
if MODE is ExecutionMode.THREADED:
    @app.get("/")
    def index(request):
        return Response(text="ok")
else:
    @app.get("/")
    async def index(request):
        return Response(text="ok")
config = ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=MODE))

def get(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", "/")
        return conn.getresponse().read()
    finally:
        conn.close()

# ASan's allocator has locks of its own, which it does not release in a fork() child: a thread that
# allocates during the fork can leave the child hanging in malloc(). No requests during the forks there.
ASAN = hasattr(ctypes.CDLL(None), "__asan_init")

class Load:
    # Requests all the time: the I/O threads are inside their locks at many a fork. Each thread
    # keeps one connection: a new one for every request would use up the machine's local ports.
    def __init__(self, port):
        self.port = port
        self.over = threading.Event()
        self.failed = []  # what ended a thread before stop()
        self.requests = self.connections = 0
        self.threads = [threading.Thread(target=self.run, daemon=True) for _ in range(0 if ASAN else 2)]
        for thread in self.threads:
            thread.start()

    def run(self):
        conn, requests, connections = None, 0, 0
        try:
            while not self.over.is_set():
                if conn is None:
                    connections += 1
                    # A server that closes now and then is fine; one that closes every time is not.
                    assert connections <= 20 + requests // 10, f"{connections} connections for {requests} requests"
                    conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
                try:
                    conn.request("GET", "/")
                    body = conn.getresponse().read()
                except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                    conn.close()  # the server closed the idle connection: once more on a new one
                    conn = None
                    continue
                assert body == b"ok", body
                requests += 1
        except BaseException as exc:
            self.failed.append(exc)
        finally:
            if conn is not None:
                conn.close()
            self.requests += requests
            self.connections += connections

    def stop(self):
        self.over.set()
        for thread in self.threads:
            thread.join(30)
        assert not any(thread.is_alive() for thread in self.threads), "a load thread hangs"
        assert not self.failed, self.failed
        assert ASAN or self.requests, "no request was answered"

class Stopping:
    def __init__(self, server):
        self.close = server.stop

def not_running(server, port):
    assert not server.running
    assert server.unix_listeners == () and server.connection_count == 0
    status = server.status()
    assert status.state is ServerState.STOPPED and (status.pid, status.listeners) == (os.getpid(), ())
    assert status.connections.open == status.handler_threads.busy == 0
    # Where the parent's server listens: the child can still send it requests.
    assert [address.port for address in server.addresses] == [port]
    assert get(port) == b"ok"
"""


@pytest.mark.timeout(90)  # 24 children under load: over 10 s on a busy machine. run_script() ends it after 60
@pytest.mark.parametrize("mode", ["AUTO", "THREADED"])
def test_fork_child_of_a_running_sync_server(mode: str) -> None:
    """In the child the parent's server is not running: stopping it returns at once, and nothing of it ends."""
    proc = run_script(
        SERVER_PRELUDE
        + textwrap.dedent(
            """
            server = SyncServer(app, config)
            server.start()
            unix = server.start_unix_listener(UnixListenConfig(path=PATH))
            port = server.addresses[0].port
            # Imports what a request needs: a fork() during an import blocks the import in the child.
            assert get(port) == b"ok"
            load = Load(port)

            def stops():
                not_running(server, port)
                server.stop_unix_listener(unix)
                server.stop()
                assert os.path.exists(PATH) and hooks == []

            def leaves():
                with contextlib.suppress(SystemExit), contextlib.closing(Stopping(server)):
                    sys.exit(0)  # out of a `with` block or a fixture that stops the server

            def serves_itself():
                own = SyncServer(app, config)
                own.start()
                try:
                    assert get(own.addresses[0].port) == b"ok"
                finally:
                    own.stop()
                assert hooks == [os.getpid()]

            for _ in range(8):
                for child in (stops, leaves, serves_itself):
                    in_child(child)
            load.stop()
            assert server.running and get(port) == b"ok" and server.unix_listeners == (unix,)
            server.stop()
            assert hooks == [os.getpid()] and not os.path.exists(PATH)
            print("done")
            """
        ),
        mode,
    )
    check(proc)


@pytest.mark.parametrize("mode", ["AUTO", "THREADED"])
def test_fork_child_of_a_running_async_server(mode: str) -> None:
    """The same for the async form. The child leaves the parent's event loop alone and runs its own."""
    proc = run_script(
        SERVER_PRELUDE
        + textwrap.dedent(
            """
            async def stops(server, unix, port):
                await asyncio.to_thread(not_running, server, port)
                await server.stop_unix_listener(unix)
                await server.stop()
                assert os.path.exists(PATH) and hooks == []

            async def serves_itself(server, unix, port):
                own = AsyncServer(app, config)
                await own.start()
                try:
                    assert await asyncio.to_thread(get, own.addresses[0].port) == b"ok"
                finally:
                    await own.stop()
                assert hooks == [os.getpid()]

            def fork(child, *args):
                pid = os.fork()
                if pid == 0:
                    code = 1
                    try:
                        asyncio.run(asyncio.wait_for(child(*args), CHILD_DEADLINE - 1))
                        code = 0
                    except BaseException as exc:
                        print("child failed:", repr(exc), flush=True)
                    finally:
                        # Not through the frames of the parent's event loop: asyncio would end that for both.
                        sys.stdout.flush()
                        os._exit(code)
                return pid

            def wait(pid):
                deadline = time.monotonic() + CHILD_DEADLINE
                while time.monotonic() < deadline:
                    done, status = os.waitpid(pid, os.WNOHANG)
                    if done:
                        return os.waitstatus_to_exitcode(status)
                    time.sleep(0.01)
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                return "hung"

            async def main():
                server = AsyncServer(app, config)
                await server.start()
                unix = await server.start_unix_listener(UnixListenConfig(path=PATH))
                port = server.addresses[0].port
                # Imports what a request needs: a fork() during an import blocks the import in the child.
                assert await asyncio.to_thread(get, port) == b"ok"
                load = Load(port)
                for _ in range(8):
                    for child in (stops, serves_itself):
                        pid = fork(child, server, unix, port)
                        assert await asyncio.to_thread(wait, pid) == 0
                await asyncio.to_thread(load.stop)
                assert server.running and await asyncio.to_thread(get, port) == b"ok"
                assert server.unix_listeners == (unix,)
                await server.stop()
                assert hooks == [os.getpid()] and not os.path.exists(PATH)

            asyncio.run(asyncio.wait_for(main(), 50))
            print("done")
            """
        ),
        mode,
    )
    check(proc)


def test_fork_child_requests_the_parents_test_server() -> None:
    """A test that forks: the child finds the parent's SyncTestServer or AsyncTestServer through its URL."""
    proc = run_script(
        """
        import asyncio
        import wirehawk
        from wirehawk.testing import AsyncTestServer, SyncTestServer
        from wirehawk.web import Application, Response

        app = Application()

        @app.get("/")
        def index(request):
            return Response(text="ok")

        def request(server, url):
            assert server.url("/") == url
            assert wirehawk.get(url, timeout=10).text == "ok"

        with SyncTestServer(app) as server:
            url = server.url("/")
            in_child(lambda: request(server, url))
            request(server, url)

        async def main():
            async with AsyncTestServer(app) as server:
                url = server.url("/")
                pid = os.fork()
                if pid == 0:
                    code = 1
                    try:
                        request(server, url)
                        code = 0
                    except BaseException as exc:
                        print("child failed:", repr(exc), flush=True)
                    finally:
                        os._exit(code)
                _, status = await asyncio.to_thread(os.waitpid, pid, 0)
                assert os.waitstatus_to_exitcode(status) == 0
                await asyncio.to_thread(request, server, url)

        asyncio.run(asyncio.wait_for(main(), 30))
        print("done")
        """,
        "unused",
    )
    check(proc)


def _local() -> ServerConfig:
    return ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)])


def test_what_a_fork_child_does_to_a_sync_server_leaves_it_usable() -> None:
    """In this process, on a server that does not run: the same reset, and a start after it."""
    server = SyncServer(make_app(), _local())
    server._after_fork()
    assert not server.running
    server.stop()
    server.start()
    try:
        assert server.running and server.addresses
    finally:
        server.stop()


async def test_what_a_fork_child_does_to_an_async_server_leaves_it_usable() -> None:
    server = AsyncServer(make_app(), _local())
    server._after_fork()
    assert not server.running
    await server.stop()
    await server.start()
    try:
        assert server.running and server.addresses
    finally:
        await server.stop()
