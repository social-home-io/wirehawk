"""Hello-world servers for load testing: ``python servers.py <impl> <port>``.

impl: wirehawk-async | wirehawk-sync | wirehawk-threaded | aiohttp, and for the same ASGI
application: asgi-wirehawk | asgi-uvicorn | fastapi-wirehawk | fastapi-uvicorn (FastAPI with a
``BaseHTTPMiddleware``; uvicorn with httptools and uvloop), and for the same WSGI application:
wsgi-wirehawk | wsgi-granian | flask-wirehawk | flask-granian

``WORKERS`` and ``THREADS`` (default 1) are the processes and threads of the WSGI servers.

``/stream`` writes ten chunks of 100 bytes by hand (``write()``).

``WH_UNIX=/run/bench.sock`` makes a wirehawk server listen on that Unix domain
socket as well (one process), for ``client_bench.py --unix``.

``WH_DISCONNECT=cancel`` sets ``ServerConfig(client_disconnect=ClientDisconnect.CANCEL)``.
The ``/`` handler answers at once; ``/wait`` suspends once first (``wirehawk-async``) or
reads ``request.disconnected`` (the others), which is what makes the server watch its
client: ``PATHS="/ /wait" bash run_server_bench.sh`` measures both.
"""

from __future__ import annotations

import os
import sys


def wirehawk(port: int, mode: str) -> None:
    import asyncio

    from wirehawk.web import (
        AccessLogConfig,
        Application,
        AsyncStreamResponse,
        ExecutionConfig,
        ExecutionMode,
        ListenConfig,
        Response,
        ServerConfig,
        SyncStreamResponse,
        WorkersConfig,
        json_response,
    )

    exec_mode = ExecutionMode.THREADED if mode == "threaded" else ExecutionMode.AUTO
    loop_factory = None
    try:
        import uvloop

        loop_factory = uvloop.new_event_loop
    except ImportError:
        pass
    extra = {}
    if os.environ.get("WH_DISCONNECT") == "cancel":
        from wirehawk.web import ClientDisconnect

        extra["client_disconnect"] = ClientDisconnect.CANCEL
    app = Application(
        config=ServerConfig(
            **extra,
            listen=[ListenConfig(host="127.0.0.1", port=port)],
            execution=ExecutionConfig(
                mode=exec_mode,
                loop_factory=loop_factory,
                handler_threads=int(os.environ.get("WH_THREADS", "0")),
                io_threads=int(os.environ.get("WH_IO", "0")),
            ),
            access_log=AccessLogConfig(enabled=False),
            workers=WorkersConfig(processes=int(os.environ.get("WH_PROCS", "1"))),
        )
    )
    if mode == "async":

        @app.get("/")
        async def hello(request):
            return Response(text="Hello, World!")

        @app.get("/json")
        async def js(request):
            return json_response({"message": "Hello, World!"})

        @app.post("/echo")
        async def echo(request):
            return Response(body=await request.read())

        @app.get("/stream")
        async def stream(request):
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            for _ in range(10):
                await resp.write(b"x" * 100)
            return resp

        @app.get("/wait")
        async def wait(request):
            await asyncio.sleep(0)  # the task doesn't finish at once
            return Response(text="Hello, World!")
    else:

        @app.get("/")
        def hello(request):
            return Response(text="Hello, World!")

        @app.get("/json")
        def js(request):
            return json_response({"message": "Hello, World!"})

        @app.post("/echo")
        def echo(request):
            return Response(body=request.read())

        @app.get("/stream")
        def stream(request):
            resp = SyncStreamResponse()
            resp.prepare(request)
            for _ in range(10):
                resp.write(b"x" * 100)
            return resp

        @app.get("/wait")
        def wait(request):
            # A version without the property answers like "/".
            return Response(text="Gone" if getattr(request, "disconnected", False) else "Hello, World!")

    unix = os.environ.get("WH_UNIX")
    if not unix:
        app.run()
        return
    import threading

    from wirehawk.web import SyncServer, UnixListenConfig

    server = SyncServer(app)
    server.start()
    server.start_unix_listener(UnixListenConfig(path=unix))
    try:
        threading.Event().wait()
    finally:
        server.stop()


def aiohttp_server(port: int) -> None:
    import asyncio

    import uvloop
    from aiohttp import web

    async def hello(request):
        return web.Response(text="Hello, World!")

    async def js(request):
        return web.json_response({"message": "Hello, World!"})

    async def echo(request):
        return web.Response(body=await request.read())

    app = web.Application()
    app.router.add_get("/", hello)
    app.router.add_get("/json", js)
    app.router.add_post("/echo", echo)
    asyncio.set_event_loop_policy(uvloop.EventLoopPolicy()) if sys.version_info < (3, 14) else None
    web.run_app(
        app,
        host="127.0.0.1",
        port=port,
        access_log=None,
        print=None,
        **({"loop": uvloop.new_event_loop()} if sys.version_info >= (3, 14) else {}),
    )


async def asgi_app(scope, receive, send):
    """The routes of the other servers, without a framework."""
    if scope["type"] != "http":
        raise NotImplementedError(scope["type"])
    path, headers, body = scope["path"], [(b"content-type", b"text/plain")], b"Hello, World!"
    if path == "/stream":
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        for _ in range(10):
            await send({"type": "http.response.body", "body": b"x" * 100, "more_body": True})
        await send({"type": "http.response.body"})
        return
    if path == "/echo":
        body, more = b"", True
        while more:
            message = await receive()
            body += message.get("body", b"")
            more = message.get("more_body", False)
    headers.append((b"content-length", str(len(body)).encode()))
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def fastapi_app():
    from fastapi import FastAPI
    from starlette.middleware.base import BaseHTTPMiddleware

    app = FastAPI()

    @app.get("/")
    async def hello():
        return {"message": "Hello, World!"}

    async def passing(request, call_next):
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=passing)
    return app


def asgi_server(port: int, app: object, server: str) -> None:
    if server == "uvicorn":
        import uvicorn

        uvicorn.run(app, host="127.0.0.1", port=port, loop="uvloop", http="httptools", access_log=False)
        return
    import uvloop
    from wirehawk.asgi import mount_asgi
    from wirehawk.web import AccessLogConfig, Application, ExecutionConfig, ListenConfig, ServerConfig

    outer = Application(
        config=ServerConfig(
            listen=[ListenConfig(host="127.0.0.1", port=port)],
            execution=ExecutionConfig(loop_factory=uvloop.new_event_loop),
            access_log=AccessLogConfig(enabled=False),
        )
    )
    mount_asgi(outer, app)
    outer.run()


def wsgi_app(environ, start_response):
    """The routes of the other servers, without a framework."""
    path, headers, body = environ["PATH_INFO"], [("Content-Type", "text/plain")], b"Hello, World!"
    if path == "/stream":
        start_response("200 OK", headers)
        return (b"x" * 100 for _ in range(10))
    if path == "/echo":
        body = environ["wsgi.input"].read()
    headers.append(("Content-Length", str(len(body))))
    start_response("200 OK", headers)
    return [body]


def flask_app():
    from flask import Flask, jsonify

    app = Flask(__name__)

    @app.get("/")
    def hello():
        return jsonify(message="Hello, World!")

    return app


def wsgi_server(port: int, kind: str, server: str) -> None:
    workers, threads = int(os.environ.get("WORKERS", "1")), int(os.environ.get("THREADS", "1"))
    name = "servers:wsgi_app" if kind == "wsgi" else "servers:flask_app"
    if server == "granian":
        args = ["--interface", "wsgi", "--no-access-log", "--log-level", "error", "--host", "127.0.0.1"]
        args += ["--port", str(port), "--workers", str(workers), "--blocking-threads", str(threads), name]
        os.chdir(os.path.dirname(os.path.abspath(__file__)))
        os.execvp("granian", ["granian", *args, *(["--factory"] if kind == "flask" else [])])
    from wirehawk.wsgi.__main__ import main

    args = [name, "--port", str(port), "--workers", str(workers), "--threads", str(threads), "--log-level", "warning"]
    main(args + (["--factory"] if kind == "flask" else []))


if __name__ == "__main__":
    impl, port = sys.argv[1], int(sys.argv[2])
    if impl == "aiohttp":
        aiohttp_server(port)
    elif impl.startswith(("asgi-", "fastapi-")):
        kind, _, name = impl.partition("-")
        asgi_server(port, asgi_app if kind == "asgi" else fastapi_app(), name)
    elif impl.startswith(("wsgi-", "flask-")):
        kind, _, name = impl.partition("-")
        wsgi_server(port, kind, name)
    else:
        wirehawk(port, impl.removeprefix("wirehawk-"))
