"""Received text messages must be UTF-8: short ones, and long ones that are checked many bytes at a time."""

from __future__ import annotations

import base64
import os
import socket
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from wirehawk.web import Application, AsyncRequest, SyncRequest, WebSocketConfig

FORMS = pytest.mark.parametrize("form", ["async", "sync"])
#: A lone continuation byte, a cut sequence, an overlong form, a surrogate, beyond U+10FFFF.
WRONG = [b"\x80", b"\xe2\x82", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"]
TEXTS = ["Привет мир ", "日本語", "a€😀é", "ascii"]


def app_for(form: str, got: list[Any]) -> Application:
    app = Application()
    config = WebSocketConfig(ping_interval=None, compression=False)
    if form == "async":

        @app.websocket("/ws")
        async def receive(request: AsyncRequest) -> None:
            ws = await request.websocket(config=config)
            got.extend([msg.data async for msg in ws])

    else:

        @app.websocket("/ws")
        def receive_sync(request: SyncRequest) -> None:
            got.extend(msg.data for msg in request.websocket(config=config))

    return app


@contextmanager
def connected(port: int) -> Iterator[socket.socket]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(
            f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        assert head.startswith(b"HTTP/1.1 101")
        yield s


def frame(opcode: int, data: bytes, *, last: bool = True) -> bytes:
    n = len(data)
    size = bytes([0x80 | n]) if n < 126 else struct.pack("!BH", 254, n) if n < 65536 else struct.pack("!BQ", 255, n)
    return bytes([opcode | (0x80 if last else 0)]) + size + bytes(4) + data  # a mask of zeros


def close_code(s: socket.socket) -> int:
    data = b""
    while len(data) < 4:
        chunk = s.recv(4 - len(data))
        assert chunk, data
        data += chunk
    assert data[0] == 0x88
    return int.from_bytes(data[2:4], "big")


@FORMS
@pytest.mark.parametrize("before", [0, 15, 63, 64, 100, 70_000])
@pytest.mark.parametrize("after", [0, 1, 100])
def test_a_text_that_is_not_utf8_ends_the_session(serve, form, before, after):
    got: list[Any] = []
    with serve(app_for(form, got)) as srv:
        for wrong in WRONG:
            with connected(srv.server.addresses[0].port) as s:
                s.sendall(frame(1, b"a" * before + wrong + b"z" * after))
                assert close_code(s) == 1007
    assert got == []


@FORMS
def test_texts_of_every_size_arrive(serve, form):
    got: list[Any] = []
    texts = [(t * 30_000)[:n] for t in TEXTS for n in (1, 21, 22, 64, 65, 1000, 30_000)]
    with serve(app_for(form, got)) as srv, connected(srv.server.addresses[0].port) as s:
        for text in texts:
            data = text.encode()
            s.sendall(frame(1, data))
            # In two fragments that share a character.
            s.sendall(frame(1, data[: len(data) // 2], last=False) + frame(0, data[len(data) // 2 :]))
        s.sendall(frame(8, struct.pack("!H", 1000)))
        assert close_code(s) == 1000
    assert got == [text for text in texts for _ in range(2)]
