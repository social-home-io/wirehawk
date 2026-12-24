"""Static typing checks for ``SignedLinks`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import Application, AsyncRequest, Request, Response, SignedLinks, SyncRequest

links = SignedLinks(bytes(32))
SignedLinks(bytes(32), clock=lambda: 1.0)
app = Application()
assert_type(links.sign("/a", 60), str)
links.sign("/a", expires_in=0.5)


@app.get("/async", public=True)
async def async_handler(request: AsyncRequest) -> Response:
    links.check(request)
    return Response()


@app.get("/sync", public=True)
def sync_handler(request: SyncRequest) -> Response:
    links.check(request)
    return Response()


def either(request: Request) -> bool:
    return assert_type(links.is_valid(request), bool)


SignedLinks("0" * 32)  # type: ignore[arg-type]
links.sign("/a")  # type: ignore[call-arg]
links.sign(b"/a", 60)  # type: ignore[arg-type]
