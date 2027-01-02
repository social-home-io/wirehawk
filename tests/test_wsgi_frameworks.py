"""Flask and Django applications on ``wirehawk.wsgi``."""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import AccessLogConfig, Application, ExecutionMode
from wirehawk.wsgi import mount_wsgi

MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]


def framework(name: str) -> None:
    """Skip without it, but not in the CI jobs that install all of them."""
    if os.environ.get("WH_WSGI_FRAMEWORKS_REQUIRED") == "1":
        importlib.import_module(name)
    pytest.importorskip(name)


def flask_app(file: Path) -> Any:
    from flask import Flask, jsonify, redirect, request, send_file, session, stream_with_context, url_for

    app = Flask(__name__)
    app.secret_key = "test"

    @app.route("/hello/<name>")
    def hello(name: str) -> Any:
        session["name"] = name
        return jsonify(name=name, q=request.args.getlist("q"), root=request.root_path, url=url_for("who"))

    @app.route("/who")
    def who() -> Any:
        return session["name"]

    @app.route("/form", methods=["POST"])
    def form() -> Any:
        return jsonify(text=request.form["text"], file=len(request.files["file"].read()))

    @app.route("/echo", methods=["POST"])
    def echo() -> Any:
        return request.get_data()

    @app.route("/stream")
    def stream() -> Any:
        return app.response_class(stream_with_context(f"{i} {request.path}\n" for i in range(3)))

    @app.route("/file")
    def download() -> Any:
        return send_file(file, conditional=True)

    @app.route("/old")
    def old() -> Any:
        return redirect(url_for("who"))

    @app.route("/fail")
    def fail() -> Any:
        raise KeyError("x")

    return app


@pytest.fixture(params=MODES, ids=str)
def flask(request: pytest.FixtureRequest, serve: Any, tmp_path: Path) -> Iterator[tuple[SyncClient, str]]:
    framework("flask")
    file = tmp_path / "file.bin"
    file.write_bytes(bytes(range(256)) * 400)
    app = Application()
    mount_wsgi(app, flask_app(file), "/shop")
    with (
        serve(app, mode=request.param, access_log=AccessLogConfig(enabled=False)) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as client,
    ):
        yield client, srv.url() + "/shop"


def test_flask(flask: tuple[SyncClient, str]) -> None:
    c, url = flask
    hello = c.get(url + "/hello/J%C3%B6rg?q=1&q=%26").json()
    assert hello == {"name": "J\xf6rg", "q": ["1", "&"], "root": "/shop", "url": "/shop/who"}
    assert c.get(url + "/who").text == "J\xf6rg"  # the session's cookie
    assert c.get(url + "/stream").text == "0 /stream\n1 /stream\n2 /stream\n"
    assert c.get(url + "/old", follow_redirects=False).headers["Location"] == "/shop/who"
    assert c.get(url + "/nowhere").status_code == 404
    assert c.post(url + "/who").status_code == 405
    assert c.get(url + "/fail").status_code == 500


def test_flask_takes_bodies(flask: tuple[SyncClient, str]) -> None:
    c, url = flask
    answer = c.post(url + "/form", data={"text": "a&b"}, files={"file": ("x", b"y" * 200_000)})
    assert answer.json() == {"text": "a&b", "file": 200_000}
    for body in (b"", b"abc", b"x" * 300_000):
        assert c.post(url + "/echo", content=body).content == body
    assert c.post(url + "/echo", content=iter([b"chunk", b"ed"])).content == b"chunked"


def test_flask_sends_files(flask: tuple[SyncClient, str]) -> None:
    c, url = flask
    whole = c.get(url + "/file")
    assert whole.content == bytes(range(256)) * 400
    assert c.head(url + "/file").headers["Content-Length"] == "102400"
    part = c.get(url + "/file", headers={"Range": "bytes=10-19"})
    assert (part.status_code, part.content) == (206, bytes(range(10, 20)))
    assert c.get(url + "/file", headers={"If-None-Match": whole.headers["ETag"]}).status_code == 304


DJANGO = """
import sys
from django.conf import settings
settings.configure(
    SECRET_KEY="test", ALLOWED_HOSTS=["*"], ROOT_URLCONF=__name__, DEBUG=False,
    MIDDLEWARE=["django.middleware.security.SecurityMiddleware", "django.middleware.common.CommonMiddleware"],
    FILE_UPLOAD_MAX_MEMORY_SIZE=1000,
)
import django
django.setup()
from django.core.wsgi import get_wsgi_application
from django.http import FileResponse, HttpResponse, JsonResponse, StreamingHttpResponse
from django.urls import path, reverse

def hello(request, name):
    return JsonResponse({"name": name, "q": request.GET.getlist("q"), "url": reverse("form"),
                         "uri": request.build_absolute_uri()})

def form(request):
    return JsonResponse({"text": request.POST["text"], "file": len(request.FILES["file"].read())})

def echo(request):
    return HttpResponse(request.body)

def stream(request):
    return StreamingHttpResponse(str(i) for i in range(3))

def file(request):
    return FileResponse(open(__file__, "rb"))

urlpatterns = [path("hello/<str:name>", hello), path("form", form, name="form"), path("echo", echo),
               path("stream", stream), path("file", file)]

from wirehawk.client import SyncClient
from wirehawk.testing import SyncTestServer
from wirehawk.web import Application
from wirehawk.wsgi import mount_wsgi

app = Application()
mount_wsgi(app, get_wsgi_application(), "/shop")
with SyncTestServer(app) as server, SyncClient() as c:
    url = str(server.base_url).rstrip("/") + "/shop"
    found = c.get(url + "/hello/J%C3%B6rg?q=1").json()
    assert found == {"name": "J\\xf6rg", "q": ["1"], "url": "/shop/form", "uri": url + "/hello/J%C3%B6rg?q=1"}, found
    found = c.post(url + "/form", data={"text": "a"}, files={"file": ("x", b"y" * 200_000)}).json()
    assert found == {"text": "a", "file": 200_000}, found
    for body in (b"", b"abc", b"x" * 300_000):
        assert c.post(url + "/echo", content=body).content == body
    assert c.get(url + "/stream").text == "012"
    answer = c.get(url + "/file")
    assert answer.content == open(__file__, "rb").read()
    assert int(answer.headers["Content-Length"]) == len(answer.content)
    assert c.get(url + "/nowhere").status_code == 404
print("fine")
"""


@pytest.mark.timeout(60)
def test_django(tmp_path: Path) -> None:
    """In a process of its own: Django has one configuration per process."""
    framework("django")
    (tmp_path / "site_of_django.py").write_text(DJANGO)
    done = subprocess.run(
        [sys.executable, "site_of_django.py"], cwd=tmp_path, capture_output=True, text=True, timeout=50, check=False
    )
    assert done.stdout == "fine\n", done.stderr
