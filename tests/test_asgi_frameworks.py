"""FastAPI, Starlette, Django and Quart applications on ``wirehawk.asgi``.

What they use of ASGI differs: background tasks, listening for a disconnect
next to a stream, a middleware that passes a body on in parts, file responses,
threads for plain functions.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import importlib
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.asgi import mount_asgi
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import Application

with contextlib.suppress(ImportError):  # here, since FastAPI looks the annotations of its handlers up in the module
    from fastapi import BackgroundTasks, FastAPI, Form, Request, UploadFile

WAIT = 5.0
VERSIONS = ["h1", "h2", "h3"]


def framework(name: str) -> None:
    """Skip without it, but not in the CI jobs that install all of them."""
    if os.environ.get("WH_ASGI_FRAMEWORKS_REQUIRED") == "1":
        importlib.import_module(name)
    pytest.importorskip(name)


class Background:
    """Work that an application does after its response."""

    def __init__(self) -> None:
        self.go_on = threading.Event()
        self.done = threading.Event()
        self.stream_ended = threading.Event()

    def work(self) -> None:
        assert self.go_on.wait(WAIT)
        self.done.set()

    async def endless(self) -> AsyncIterator[bytes]:
        try:
            while True:
                yield b"tick\n"
                await asyncio.sleep(0.01)
        finally:
            self.stream_ended.set()


def starlette_app(background: Background, file: Path) -> Any:
    from starlette.applications import Starlette
    from starlette.background import BackgroundTask
    from starlette.middleware import Middleware
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
    from starlette.routing import Route

    @contextlib.asynccontextmanager
    async def lifespan(_app: Any) -> AsyncIterator[dict[str, str]]:
        yield {"db": "open"}

    async def echo(request: Request) -> JSONResponse:
        body = await request.body()
        return JSONResponse({"size": len(body), "db": request.state.db, "url": str(request.url)})

    async def form(request: Request) -> PlainTextResponse:
        async with request.form() as data:
            upload: Any = data["file"]
            return PlainTextResponse(f"{data['name']} {upload.filename} {len(await upload.read())}")

    async def work(request: Request) -> PlainTextResponse:
        return PlainTextResponse("accepted", background=BackgroundTask(background.work))

    async def stream(request: Request) -> StreamingResponse:
        return StreamingResponse(background.endless())

    async def download(request: Request) -> FileResponse:
        return FileResponse(file)

    async def bug(request: Request) -> None:
        raise LookupError("a bug")

    async def tag(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Tag"] = "passed"
        return response

    return Starlette(
        routes=[
            Route("/echo", echo, methods=["POST"]),
            Route("/form", form, methods=["POST"]),
            Route("/work", work),
            Route("/stream", stream),
            Route("/file", download),
            Route("/bug", bug),
        ],
        middleware=[Middleware(BaseHTTPMiddleware, dispatch=tag)],
        lifespan=lifespan,
    )


def fastapi_app(background: Background, file: Path) -> Any:
    from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse

    @contextlib.asynccontextmanager
    async def lifespan(_app: Any) -> AsyncIterator[dict[str, str]]:
        yield {"db": "open"}

    app = FastAPI(lifespan=lifespan)

    @app.middleware("http")
    async def tag(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Tag"] = "passed"
        return response

    @app.post("/echo")
    async def echo(request: Request) -> dict[str, Any]:
        return {"size": len(await request.body()), "db": request.state.db, "url": str(request.url)}

    @app.post("/form", response_class=PlainTextResponse)
    def form(name: str = Form(), file: UploadFile = None) -> str:  # type: ignore[assignment]
        return f"{name} {file.filename} {len(file.file.read())}"  # in a thread

    @app.get("/work", response_class=PlainTextResponse)
    async def work(tasks: BackgroundTasks) -> str:
        tasks.add_task(background.work)
        return "accepted"

    @app.get("/stream")
    async def stream() -> StreamingResponse:
        return StreamingResponse(background.endless())

    @app.get("/file")
    async def download() -> FileResponse:
        return FileResponse(file)

    @app.get("/bug")
    async def bug() -> None:
        raise LookupError("a bug")

    return app


def quart_app(background: Background, file: Path) -> Any:
    from quart import Quart, request, send_file

    app = Quart(__name__)
    state: dict[str, str] = {}

    @app.before_serving
    async def start() -> None:
        state["db"] = "open"

    @app.post("/echo")
    async def echo() -> Any:
        return {"size": len(await request.get_data()), "db": state["db"], "url": request.url}

    @app.post("/form")
    async def form() -> str:
        data, files = await request.form, await request.files
        return f"{data['name']} {files['file'].filename} {len(files['file'].read())}"

    @app.get("/work")
    async def work() -> str:
        app.add_background_task(background.work)
        return "accepted"

    @app.get("/stream")
    async def stream() -> Any:
        return background.endless()

    @app.get("/file")
    async def download() -> Any:
        return await send_file(file)

    @app.get("/bug")
    async def bug() -> None:
        raise LookupError("a bug")

    @app.after_request
    async def tag(response: Any) -> Any:
        response.headers["X-Tag"] = "passed"
        return response

    return app


MAKE = {"starlette": starlette_app, "fastapi": fastapi_app, "quart": quart_app}


@pytest.fixture
def background() -> Background:
    return Background()


@pytest.fixture(params=list(MAKE))
def served(request: pytest.FixtureRequest, background: Background, tmp_path: Path) -> Application:
    framework(request.param)
    (tmp_path / "file.txt").write_bytes(b"from a file " * 10_000)
    app = Application()
    mount_asgi(app, MAKE[request.param](background, tmp_path / "file.txt"))
    return app


def start(serve: Any, pki: Any, app: Application, version: str = "h1") -> Any:
    h3 = version == "h3"
    return serve(app, tls=pki.server_tls() if h3 else None, http3=h3)


def client(pki: Any, version: str = "h1") -> SyncClient:
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    return SyncClient(
        config=ClientConfig(
            trust_env=False, tls=pki.client_tls(), http3=version == "h3", http_version=versions[version]
        )
    )


@pytest.mark.parametrize("version", VERSIONS)
def test_requests(serve: Any, pki: Any, served: Application, version: str) -> None:
    with start(serve, pki, served, version) as srv, client(pki, version) as c:
        url = srv.url(host="localhost")
        for body in (b"", b"x" * 300_000):
            r = c.post(url + "/echo", content=body)
            assert r.json() == {"size": len(body), "db": "open", "url": url + "/echo"}
            assert r.headers["x-tag"] == "passed"
        r = c.post(url + "/form", data={"name": "ada"}, files={"file": ("a.txt", b"y" * 100_000)})
        assert r.text == "ada a.txt 100000"
        assert c.get(url + "/file").content == b"from a file " * 10_000
        assert c.get(url + "/nowhere").status_code == 404


def test_background_work(serve: Any, pki: Any, served: Application, background: Background) -> None:
    """The client has the response before the work begins."""
    with start(serve, pki, served) as srv, client(pki) as c:
        assert c.get(srv.url() + "/work").text == "accepted"
        assert not background.done.is_set()
        background.go_on.set()
        assert background.done.wait(WAIT)


@pytest.mark.parametrize("version", VERSIONS)
def test_a_stream_ends_with_its_client(
    serve: Any, pki: Any, served: Application, background: Background, version: str, caplog: pytest.LogCaptureFixture
) -> None:
    with start(serve, pki, served, version) as srv:
        with client(pki, version) as c, c.stream("GET", srv.url(host="localhost") + "/stream") as r:
            assert next(r.iter_bytes()).startswith(b"tick")
            assert not background.stream_ended.is_set()
        # Starlette cancels the stream. If that hits its send(), the generator is not closed but dropped, and
        # Python ends it when it is collected. While the request still runs, no collection would end it.
        deadline = time.monotonic() + WAIT
        while not background.stream_ended.wait(0.05) and time.monotonic() < deadline:
            gc.collect()
        assert background.stream_ended.is_set()
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []


def test_a_bug_is_a_500(serve: Any, pki: Any, served: Application, caplog: pytest.LogCaptureFixture) -> None:
    with start(serve, pki, served) as srv, client(pki) as c:
        r = c.get(srv.url() + "/bug")
        assert r.status_code == 500
        assert "a bug" not in r.text
    assert any(r.exc_info and "a bug" in str(r.exc_info[1]) for r in caplog.records)


DJANGO = """
import asyncio, threading
from django.conf import settings
settings.configure(ROOT_URLCONF=__name__, SECRET_KEY="test", ALLOWED_HOSTS=["*"], DEBUG=False,
                   MIDDLEWARE=["django.middleware.common.CommonMiddleware"])
import django
django.setup()
from django.core.asgi import get_asgi_application
from django.http import HttpResponse, JsonResponse, StreamingHttpResponse
from django.urls import path

async def echo(request):
    return JsonResponse({"size": len(request.body), "url": request.build_absolute_uri()})

def blocking(request):
    return HttpResponse(threading.current_thread().name)

async def parts():
    for i in range(3):
        yield f"{i}"
        await asyncio.sleep(0)

async def stream(request):
    return StreamingHttpResponse(parts())

urlpatterns = [path("echo", echo), path("blocking", blocking), path("stream", stream)]
application = get_asgi_application()

from wirehawk.asgi import mount_asgi
from wirehawk.client import SyncClient
from wirehawk.testing import SyncTestServer
from wirehawk.web import Application

app = Application()
mount_asgi(app, application)
with SyncTestServer(app) as server, SyncClient() as c:
    url = server.url("")
    for size in (0, 300_000):
        r = c.post(url + "/echo", content=b"x" * size)
        assert r.json() == {"size": size, "url": url + "/echo"}, r.text
    assert c.get(url + "/stream").text == "012"
    assert c.get(url + "/blocking").status_code == 200
    assert c.get(url + "/nowhere").status_code == 404
print("django fine")
"""


def test_django() -> None:
    """In a process of its own: its settings are global."""
    framework("django")
    done = subprocess.run([sys.executable, "-c", DJANGO], capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout == "django fine\n", done.stderr
