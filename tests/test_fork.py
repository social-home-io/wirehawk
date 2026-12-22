"""fork() after using wirehawk: the child gets fresh I/O threads instead of hanging on the parent's."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest
from wirehawk.web import Application, AsyncRequest, Response

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")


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
            deadline = time.monotonic() + 30
            while True:
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                if time.monotonic() > deadline:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    raise AssertionError("child did not exit within 30 s")
                time.sleep(0.01)
            assert os.waitstatus_to_exitcode(status) == 0, status
        """
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.run(
        [sys.executable, "-c", prelude + textwrap.dedent(body), url],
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


@pytest.mark.skipif(not os.path.exists("/proc/self/fd"), reason="needs /proc")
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
                    count = 0
                    for fd in os.listdir("/proc/self/fd"):
                        try:
                            count += os.readlink("/proc/self/fd/" + fd) == PATH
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
