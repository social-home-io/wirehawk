"""Static typing checks for ``SignedRequests`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    Request,
    Response,
    RouteTableDef,
    SignatureEncoding,
    SignedRequests,
    SyncRequest,
    SyncView,
)


async def async_claim(delivery: str) -> bool:
    return True


def sync_claim(delivery: str) -> bool:
    return True


def message(request: Request, timestamp: str, body: bytes) -> bytes:
    return body


webhook = SignedRequests(bytes(32), signature_header="X-S", timestamp_header="X-T", claim=async_claim)
SignedRequests([bytes(32)], signature_header="X-S", timestamp_header=None, claim=sync_claim, message=message)
SignedRequests(
    {bytes(32)},
    signature_header="X-S",
    timestamp_header="X-T",
    tolerance=0.5,
    prefix="v0=",
    encoding=SignatureEncoding.BASE64,
    clock=lambda: 1.0,
)
app = Application()
routes = RouteTableDef()


@app.post("/async", signed=webhook)
async def async_hook(request: AsyncRequest) -> Response:
    assert_type(webhook.is_valid(request, await request.read()), bool)
    return Response()


@routes.post("/sync", signed=webhook)
def sync_hook(request: SyncRequest) -> Response:
    assert_type(webhook.is_valid(request, request.read()), bool)
    return Response()


class SView(SyncView):
    def post(self) -> Response:
        return Response()


app.add_view("/view", SView, signed=webhook)

SignedRequests(bytes(32), signature_header="X-S")  # type: ignore[call-arg]
SignedRequests("0" * 32, signature_header="X-S", timestamp_header=None)  # type: ignore[arg-type]
SignedRequests(bytes(32), signature_header="X-S", timestamp_header=None, encoding="hex")  # type: ignore[arg-type]
app.websocket("/ws", signed=webhook)  # type: ignore[call-arg]
