"""fork() after using wirehawk: the child gets fresh I/O threads instead of hanging on the parent's."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest
from wirehawk.web import Application, Request, Response

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text="ok")

    return app


def run_script(body: str, url: str) -> subprocess.CompletedProcess[str]:
    """Run ``body`` in a fresh interpreter (forking inside pytest's own process is unsafe)."""
    prelude = textwrap.dedent(
        """
        import os, sys, warnings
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
            _, status = os.waitpid(pid, 0)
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
            import wirehawk
            assert wirehawk.get(URL).text == "ok"

            def child():
                assert wirehawk.get(URL, timeout=10).text == "ok"
            in_child(child)
            assert wirehawk.get(URL).text == "ok"  # the parent is unaffected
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
            from wirehawk.client import AsyncClient, Client, ClientConfig
            cfg = ClientConfig(trust_env=False)
            sync = Client(config=cfg)
            assert sync.get(URL).text == "ok"
            dedicated = Client(config=ClientConfig(trust_env=False, io_threads=2))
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


def test_fork_after_client_close(serve):
    with serve(make_app()) as srv:
        proc = run_script(
            """
            from wirehawk.client import Client, ClientConfig
            cfg = ClientConfig(trust_env=False)
            with Client(config=cfg) as c:
                assert c.get(URL).text == "ok"

            def child():
                with Client(config=cfg) as c2:
                    assert c2.get(URL, timeout=10).text == "ok"
            in_child(child)
            print("done")
            """,
            srv.url(),
        )
        check(proc)
