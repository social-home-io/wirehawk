"""Static typing checks for ``current_request()`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import Application, AsyncRequest, Request, SyncRequest, current_request

app = Application(request_context=True)
assert_type(app.request_context, bool)
Application(request_context="yes")  # type: ignore[arg-type]


def policy() -> str:
    assert_type(current_request(), Request)
    return current_request().path


async def body_async() -> bytes:
    request = current_request()
    assert isinstance(request, AsyncRequest)
    return await request.read()


def body_sync() -> bytes:
    request = current_request()
    assert isinstance(request, SyncRequest)
    return request.read()
