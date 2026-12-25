"""Streaming multipart reader: ``await request.multipart()`` and its parser."""

from __future__ import annotations

import asyncio
import hashlib
import socket
from collections.abc import Callable, Iterable, Iterator
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncBodyPartReader,
    AsyncBodyReader,
    AsyncMultipartReader,
    AsyncRequest,
    FormData,
    HTTPBadRequest,
    MultipartError,
    Response,
    SyncBodyPartReader,
    SyncMultipartReader,
    SyncRequest,
    json_response,
    parse_content_disposition,
)
from wirehawk.web._channel import AsyncChannel
from wirehawk.web.multipart import END, _MultipartCore

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
B = "b0und-ary'()+_,./:=?"  # every special bchar


def build(parts: Iterable[bytes], boundary: str = B, *, preamble: bytes = b"", epilogue: bytes = b"") -> bytes:
    d = b"--" + boundary.encode()
    body = preamble + (b"\r\n" if preamble else b"")
    for p in parts:
        body += d + b"\r\n" + p + b"\r\n"
    return body + d + b"--" + epilogue


TRICKY = build(
    [
        b'Content-Disposition: form-data; name="text"\r\n\r\nhello',
        b'Content-Disposition: form-data; name="file"; filename="a.bin"\r\nContent-Type: application/x\r\n\r\n'
        # Delimiter look-alikes: no leading CRLF, a prefix of the delimiter, a longer boundary.
        b"\r\n--b0und\r\r\n--" + B.encode()[:-1] + b"X--" + B.encode() + b"\r\n\r\r\n\r\n",
        b"\r\n",  # no headers at all
        b'Content-Disposition: form-data; name="empty"\r\n\r\n',
    ],
    preamble=b"preamble with --" + B.encode() + b" inside",
    epilogue=b"\r\nepilogue\r\n--" + B.encode() + b"\r\n",
)
TRICKY_PARTS = [
    ([("Content-Disposition", 'form-data; name="text"')], b"hello"),
    (
        [("Content-Disposition", 'form-data; name="file"; filename="a.bin"'), ("Content-Type", "application/x")],
        b"\r\n--b0und\r\r\n--" + B.encode()[:-1] + b"X--" + B.encode() + b"\r\n\r\r\n\r\n",
    ),
    ([], b""),
    ([("Content-Disposition", 'form-data; name="empty"')], b""),
]


# ------------------------------------------------------------------ sans-I/O parser
def parse_chunks(chunks: Iterable[bytes], boundary: str = B, read_size: int = -1, **limits: int) -> list[Any]:
    core = _MultipartCore(boundary, **limits)
    it = iter(chunks)

    def pull() -> None:
        c = next(it, None)
        if c is None:
            core.feed_eof()
        else:
            core.feed(c)

    out = []
    while True:
        h = core.next_headers()
        if h is None:
            pull()
            continue
        if h is END:
            return out
        data = b""
        while True:
            d = core.read(read_size)
            if d is None:
                pull()
                continue
            if not d:
                break
            assert read_size < 0 or len(d) <= read_size
            data += d
        out.append((h, data))


def test_parse_whole_body() -> None:
    assert parse_chunks([TRICKY]) == TRICKY_PARTS


def test_split_at_every_offset() -> None:
    for i in range(len(TRICKY) + 1):
        assert parse_chunks([TRICKY[:i], TRICKY[i:]]) == TRICKY_PARTS, i


def test_split_twice_near_every_offset() -> None:
    window = len(B) + 6
    for i in range(len(TRICKY)):
        for j in range(i + 1, min(i + window, len(TRICKY)) + 1):
            assert parse_chunks([TRICKY[:i], TRICKY[i:j], TRICKY[j:]]) == TRICKY_PARTS, (i, j)


@pytest.mark.parametrize("read_size", [1, 2, 3, 7, 64])
def test_byte_by_byte_with_small_reads(read_size: int) -> None:
    chunks = [TRICKY[i : i + 1] for i in range(len(TRICKY))]
    assert parse_chunks(chunks, read_size=read_size) == TRICKY_PARTS


def test_skipping_unread_parts() -> None:
    core = _MultipartCore(B)
    core.feed(TRICKY)
    core.feed_eof()
    names = []
    while (h := core.next_headers()) is not END:
        names.append(h)  # never read: next_headers skips the data
    assert names == [p[0] for p in TRICKY_PARTS]
    assert core.leftover() == b"\r\nepilogue\r\n--" + B.encode() + b"\r\n"


def test_transport_padding_after_delimiter() -> None:
    body = b"--" + B.encode() + b" \t \r\nA: 1\r\n\r\nv\r\n--" + B.encode() + b"--"
    assert parse_chunks([body]) == [([("A", "1")], b"v")]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"", "boundary not found"),
        (b"no delimiter here", "boundary not found"),
        (b"x--" + B.encode() + b"\r\nA: 1\r\n\r\nv", "boundary not found"),  # no CRLF before it
        (b"--" + B.encode(), "malformed multipart delimiter"),  # truncated after the delimiter
        (b"--" + B.encode() + b"X\r\n", "malformed multipart delimiter"),
        (b"--" + B.encode() + b" " * 300 + b"\r\n", "malformed multipart delimiter"),  # too much padding
        (b"--" + B.encode() + b"\n\r\nv\n--" + B.encode() + b"--", "malformed multipart delimiter"),  # LF only
        (b"--" + B.encode() + b"\r\nA: 1\r\n\r\nv", "unterminated multipart part"),  # no final delimiter
        (b"--" + B.encode() + b"\r\nA: 1\r\n\r\nv\r\n--" + B.encode()[:-2], "unterminated multipart part"),
        (b"--" + B.encode() + b"\r\nA: 1\r\n", "without header terminator"),
        (build([b"A 1\r\n\r\nv"]), "malformed multipart part header"),  # no colon
        (build([b": 1\r\n\r\nv"]), "malformed multipart part header"),  # empty name
        (build([b"A\x01: 1\r\n\r\nv"]), "malformed multipart part header"),  # not a token
        (build([b"A: 1\r\n folded\r\n\r\nv"]), "malformed multipart part header"),
        (build([b"A: 1\nB: 2\r\n\r\nv"]), "malformed multipart part header"),  # bare LF
        (build([b"A: 1\rB: 2\r\n\r\nv"]), "malformed multipart part header"),  # bare CR
        (build([b"A: 1\x00\r\n\r\nv"]), "malformed multipart part header"),
        (build([b"A: " + b"x" * 9000 + b"\r\n\r\nv"]), "headers too large"),
        (build([b"A: 1\r\n" * 33 + b"\r\nv"]), "too many multipart part headers"),
        (build([b"A: 1\r\n\r\nv"] * 1001), "too many multipart parts"),
    ],
)
def test_malformed(body: bytes, message: str) -> None:
    for chunks in ([body], [body[i : i + 1] for i in range(len(body))]):
        with pytest.raises(MultipartError, match=message):
            parse_chunks(chunks)


def test_header_limits_are_configurable() -> None:
    body = build([b"A: 1\r\nB: 2\r\n\r\nv"] * 2)
    assert len(parse_chunks([body], max_headers=2, max_parts=2)) == 2
    with pytest.raises(MultipartError, match="too many multipart part headers"):
        parse_chunks([body], max_headers=1)
    with pytest.raises(MultipartError, match="too many multipart parts"):
        parse_chunks([body], max_parts=1)
    with pytest.raises(MultipartError, match="headers too large"):
        parse_chunks([body], max_header_size=8)


@pytest.mark.parametrize("header", [b"", b"X: 1", b"X: 1\r\nY: 2"])
def test_header_limit_does_not_depend_on_the_chunks(header):
    """The end of the headers doesn't count, also while only a part of it is there."""
    body = b"--b\r\n" + header + b"\r\n" * (2 if header else 1) + b"v\r\n--b--\r\n"
    for at in range(len(body) + 1):
        core = _MultipartCore("b", max_header_size=len(header))
        core.feed(body[:at])
        headers = core.next_headers()
        if headers is None:
            core.feed(body[at:])
            headers = core.next_headers()
        assert headers == [tuple(line.split(": ")) for line in header.decode().splitlines()]
        if header:
            small = _MultipartCore("b", max_header_size=len(header) - 1)
            small.feed(body[:at])
            with pytest.raises(MultipartError, match="headers too large"):
                if small.next_headers() is None:
                    small.feed(body[at:])
                    small.next_headers()


def test_header_values_are_utf8_and_trimmed() -> None:
    body = build(['Content-Disposition:  form-data; name="ü" \t\r\nX-Y:\r\n\r\nv'.encode()])
    assert parse_chunks([body]) == [([("Content-Disposition", 'form-data; name="ü"'), ("X-Y", "")], b"v")]


@pytest.mark.parametrize(
    "boundary",
    ["", "x" * 71, "trailing ", 'quo"te', "semi;colon", "at@", "nul\x00", "ünï", "a\r\nb"],
)
def test_invalid_boundaries(boundary: str) -> None:
    with pytest.raises(MultipartError, match="invalid multipart boundary"):
        _MultipartCore(boundary)


def test_longest_boundary() -> None:
    b = "x" * 69 + "-"
    assert parse_chunks([build([b"A: 1\r\n\r\nv"], b)], b) == [([("A", "1")], b"v")]


def test_core_buffer_is_bounded_for_a_huge_part() -> None:
    core = _MultipartCore(B)
    core.feed(b"--" + B.encode() + b"\r\nA: 1\r\n\r\n")
    assert core.next_headers() == [("A", "1")]
    chunk = b"\r" + b"y" * (64 * 1024 - 1)  # CRs make the parser hold back bytes
    biggest = total = 0
    for _ in range(256):  # 16 MiB
        core.feed(chunk)
        biggest = max(biggest, len(core._buf))
        while d := core.read(10_000):
            total += len(d)
    assert biggest <= len(chunk) + len(B) + 4
    core.feed(b"\r\n--" + B.encode() + b"--")
    core.feed_eof()
    while d := core.read(-1):
        total += len(d)
    assert total == 256 * len(chunk)
    assert core.next_headers() is END


# ------------------------------------------------------------------ Content-Disposition
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('form-data; name="a"', ("form-data", {"name": "a"})),
        ("Form-Data ; NAME = a ; filename=b.txt;", ("form-data", {"name": "a", "filename": "b.txt"})),
        ('form-data; name="a\\"b\\\\c"', ("form-data", {"name": 'a"b\\c'})),
        # A browser sends a Windows path as is: backslashes that escape nothing stay.
        (
            'form-data; name="f"; filename="C:\\Users\\x\\a.txt"',
            ("form-data", {"name": "f", "filename": "C:\\Users\\x\\a.txt"}),
        ),
        (
            'form-data; name="f"; filename="../../etc/passwd"',
            ("form-data", {"name": "f", "filename": "../../etc/passwd"}),
        ),
        ('form-data; name="f"; filename="%22q%22.txt"', ("form-data", {"name": "f", "filename": "%22q%22.txt"})),
        ('form-data; name="f"; filename="a;b=c.txt"', ("form-data", {"name": "f", "filename": "a;b=c.txt"})),
        (
            'form-data; name="f"; filename="euro.txt"; filename*=UTF-8\'\'%E2%82%AC%20rates.txt',
            ("form-data", {"name": "f", "filename": "€ rates.txt"}),
        ),
        (  # filename* wins wherever it is
            "form-data; filename*=iso-8859-1'en'%A3.txt; filename=\"pound.txt\"",
            ("form-data", {"filename": "£.txt"}),
        ),
        ("form-data; filename*=koi8-r''%E1; filename=x", ("form-data", {"filename": "x"})),  # charset ignored
        ("form-data; filename*=UTF-8''%FF", ("form-data", {})),  # invalid UTF-8: ignored
        ("form-data; filename*=nonsense", ("form-data", {})),
        ('form-data; name=""', ("form-data", {"name": ""})),
        ("attachment", ("attachment", {})),
        ('form-data; name="ü"', ("form-data", {"name": "ü"})),
        # Only filename takes the extended form (RFC 7578 4.2): name* is ignored.
        ("form-data; name=\"a\"; name*=UTF-8''b", ("form-data", {"name": "a"})),
        ("form-data; name*=UTF-8''b", ("form-data", {})),
        ("form-data; x*=UTF-8''b", ("form-data", {})),
        # A decoded filename* with control characters falls back to filename.
        ("form-data; filename=\"a.txt\"; filename*=UTF-8''evil%0D%0A.txt", ("form-data", {"filename": "a.txt"})),
        ("form-data; filename*=UTF-8''nul%00.txt", ("form-data", {})),
        ("form-data; filename*=UTF-8''del%7F.txt; filename=x", ("form-data", {"filename": "x"})),
        ("form-data; filename*=UTF-8''tab%09.txt", ("form-data", {})),
        # A browser's Windows directory path: the final \" closes the string.
        ('form-data; name="f"; filename="C:\\dir\\"', ("form-data", {"name": "f", "filename": "C:\\dir\\"})),
        ('form-data; filename="a\\"b\\"', ("form-data", {"filename": 'a"b\\'})),
        ('form-data; filename="\\"  ', ("form-data", {"filename": "\\"})),
    ],
)
def test_parse_content_disposition(value: str, expected: tuple[str, dict[str, str]]) -> None:
    assert parse_content_disposition(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "form data",
        '"form-data"',
        "form-data; name",
        'form-data; name="a',
        'form-data; name="a"x',
        'form-data; name="a"; name="b"',
        "form-data; NAME=a; name=b",
        "form-data; filename*=UTF-8''a; FILENAME*=UTF-8''b",
        "form-data; =a",
        "form-data; na me=a",
        "form-data; *=utf-8''x",  # an extended parameter without a name
        # The trailing-backslash fallback applies only at the very end: no parameters after it.
        'form-data; filename="a\\"; name=evil',
        "form-data; filename=\"a\\\"; filename*=utf-8''evil.php",
        'form-data; filename="a\\";',
        'form-data; filename="no closing quote',
        'form-data; filename="C:\\dir\\"x',  # after the final \" only ";" may follow
    ],
)
def test_parse_content_disposition_rejects(value: str) -> None:
    with pytest.raises(MultipartError):
        parse_content_disposition(value)


def test_multipart_error_is_a_value_error_and_a_400() -> None:
    exc = MultipartError("bad part")
    assert isinstance(exc, ValueError) and isinstance(exc, HTTPBadRequest)
    assert str(exc) == "bad part" and exc.status == 400 and exc.body == b"bad part"


def test_formdata_parse_shares_the_parser() -> None:
    body = build(
        [
            b"Content-Disposition: form-data; name=\"f\"; filename*=UTF-8''%E2%82%AC.txt\r\n\r\ndata",
            b'Content-Disposition: form-data; name="t"\r\n\r\ntext',
        ]
    )
    form = FormData.parse(body, f'multipart/form-data; boundary="{B}"')
    assert form["f"].filename == "€.txt" and form["f"].data == b"data"  # type: ignore[union-attr]
    assert form["t"] == "text"
    with pytest.raises(ValueError, match="repeated"):
        FormData.parse(
            build([b'Content-Disposition: form-data; name="a"; name="b"\r\n\r\nv']),
            f'multipart/form-data; boundary="{B}"',
        )


# ------------------------------------------------------------------ async reader
class ChunkStream:
    """Duck-typed AsyncBodyReader: hands out the given chunks, records what is given back."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self.chunks: Iterator[bytes] = iter(chunks)
        self.unread = b""
        self.pulls = 0

    async def readany(self) -> bytes:
        self.pulls += 1
        return next(self.chunks, b"")

    def readany_sync(self) -> bytes:
        return next(self.chunks, b"")

    def _unread(self, data: bytes) -> None:
        if data:
            self.unread = data + self.unread


def areader(chunks: Iterable[bytes], **kw: int) -> tuple[AsyncMultipartReader, ChunkStream]:
    stream = ChunkStream(chunks)
    return AsyncMultipartReader(stream, B, **kw), stream  # type: ignore[arg-type]


async def collect(reader: AsyncMultipartReader, size: int = 5) -> list[Any]:
    out = []
    async for part in reader:
        assert isinstance(part, AsyncBodyPartReader)
        data = b""
        while chunk := await part.read_chunk(size):
            assert len(chunk) <= size
            data += chunk
        assert part.at_eof() and await part.read_chunk() == b""
        out.append((part.name, part.filename, list(part.headers.items()), data))
    return out


async def test_reader_splits_at_every_offset() -> None:
    expected = await collect(areader([TRICKY])[0])
    assert [e[3] for e in expected] == [p[1] for p in TRICKY_PARTS]
    assert [e[:2] for e in expected] == [("text", None), ("file", "a.bin"), (None, None), ("empty", None)]
    for i in range(len(TRICKY) + 1):
        reader, stream = areader([c for c in (TRICKY[:i], TRICKY[i:]) if c])  # b"" is the end
        assert await collect(reader) == expected, i
        assert reader.at_eof() and await reader.next() is None and await reader.next() is None
        # What the parser pulled past the close delimiter went back to the stream.
        assert stream.unread + b"".join(stream.chunks) == b"\r\nepilogue\r\n--" + B.encode() + b"\r\n"


async def test_reader_part_api() -> None:
    body = build(
        [
            b'Content-Disposition: form-data; name="a"\r\nContent-Type: text/plain; charset=latin-1\r\n\r\n\xe9t\xe9',
            b'Content-Disposition: form-data; name="skipped"\r\n\r\n' + b"z" * 1000,
            b'Content-Disposition: form-data; name="b"\r\n\r\nrest',
            b'Content-Disposition: form-data; name="c"\r\nContent-Type: text/plain; charset=nope\r\n\r\nx',
            b'Content-Disposition: form-data; name="d"\r\n\r\nreleased',
        ]
    )
    reader, _ = areader([body[i : i + 7] for i in range(0, len(body), 7)])
    a = await reader.next()
    assert a is not None and repr(a) == "<AsyncBodyPartReader name='a' filename=None>"
    assert a.headers["content-type"] == "text/plain; charset=latin-1"
    assert await a.text() == "été"
    skipped = await reader.next()
    assert skipped is not None and await skipped.read_chunk(3) == b"zzz"
    b = await reader.next()  # the rest of "skipped" is skipped
    assert b is not None and b.name == "b"
    assert await skipped.read_chunk() == b"" and skipped.at_eof()  # a stale part reads nothing
    assert await b.read() == b"rest" and await b.read() == b""
    c = await reader.next()
    assert c is not None
    with pytest.raises(MultipartError, match="unsupported charset: 'nope'"):
        await c.text()
    assert await c.text("ascii") == "x"
    d = await reader.next()
    assert d is not None
    await d.release()
    assert d.at_eof()
    with pytest.raises(ValueError):
        await d.read_chunk(0)
    assert await reader.next() is None and reader.at_eof()


async def test_reader_release_and_bad_disposition() -> None:
    reader, _ = areader([build([b"A: 1\r\n\r\nv"] * 3)])
    await reader.release()
    assert reader.at_eof()
    reader, _ = areader([build([b'Content-Disposition: form-data; name="a\r\n\r\nv'])])
    with pytest.raises(MultipartError, match="unterminated quoted string"):
        await reader.next()


async def test_reader_truncated_body_raises_while_reading() -> None:
    reader, _ = areader([b"--" + B.encode() + b"\r\nA: 1\r\n\r\n" + b"x" * 100])
    part = await reader.next()
    assert part is not None
    assert await part.read_chunk(100) == b"x" * 100  # data is delivered as it arrives ...
    with pytest.raises(MultipartError, match="unterminated multipart part"):
        await part.read_chunk(100)  # ... the error comes at the end


async def test_reader_streams_a_large_part_in_bounded_memory() -> None:
    size = 32 * 1024 * 1024
    piece = b"\r\n-" + bytes(range(256)) * 255 + b"\r"  # delimiter-ish bytes at every chunk edge

    def chunks() -> Iterator[bytes]:
        yield b"--" + B.encode() + b'\r\nContent-Disposition: form-data; name="big"; filename="b"\r\n\r\n'
        sent = 0
        while sent < size:
            yield piece
            sent += len(piece)
        yield b"\r\n--" + B.encode() + b"--\r\n"

    reader, _ = areader(chunks())
    part = await reader.next()
    assert part is not None
    h = hashlib.sha256()
    biggest = total = 0
    while chunk := await part.read_chunk(64 * 1024):
        biggest = max(biggest, len(reader._core._buf))
        h.update(chunk)
        total += len(chunk)
    expected = hashlib.sha256()
    n = 0
    while n < size:
        expected.update(piece)
        n += len(piece)
    assert total == n and h.digest() == expected.digest()
    assert biggest <= len(piece) + len(B) + 4
    assert await reader.next() is None


class FakeExchange:
    def __init__(self) -> None:
        self.body_complete = False
        self.content_length = -1
        self.futs: list[asyncio.Future[bytes]] = []

    def take_body(self) -> bytes:
        return b""

    def read(self, bridge: object, fut: asyncio.Future[bytes]) -> None:
        self.futs.append(fut)


class FakeBridge:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.native = object()


async def test_cancelled_read_chunk_and_next_lose_nothing() -> None:
    ex = FakeExchange()
    stream = AsyncBodyReader(AsyncChannel(ex, FakeBridge(asyncio.get_running_loop())))  # type: ignore[arg-type]
    reader = AsyncMultipartReader(stream, B)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(reader.next(), 0.01)
    ex.futs[0].set_result(b"--" + B.encode() + b"\r\nA: 1\r\n\r\nhel")
    part = await asyncio.wait_for(reader.next(), 1)
    assert part is not None
    assert await part.read_chunk(10) == b"hel"
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(part.read_chunk(10), 0.01)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(part.read_chunk(10), 0.01)
    assert len(ex.futs) == 2  # one native read, kept across both cancellations
    ex.futs[1].set_result(b"lo\r\n--" + B.encode() + b"--")
    assert await asyncio.wait_for(part.read(), 1) == b"lo"
    assert await reader.next() is None


# ------------------------------------------------------------------ sync reader
def test_sync_reader() -> None:
    stream = ChunkStream([TRICKY[i : i + 3] for i in range(0, len(TRICKY), 3)])
    stream.readany = stream.readany_sync  # type: ignore[method-assign]
    reader = SyncMultipartReader(stream, B)  # type: ignore[arg-type]
    got = []
    for part in reader:
        assert isinstance(part, SyncBodyPartReader)
        got.append((list(part.headers.items()), part.read_chunk(4) + part.read()))
    assert got == TRICKY_PARTS
    assert reader.next() is None and reader.at_eof()


def test_sync_text_and_release() -> None:
    stream = ChunkStream([TRICKY])
    stream.readany = stream.readany_sync  # type: ignore[method-assign]
    reader = SyncMultipartReader(stream, B)  # type: ignore[arg-type]
    text = reader.next()
    assert text is not None and text.text() == "hello"
    upload = reader.next()
    assert upload is not None
    upload.release()
    assert upload.read() == b""
    reader.release()
    assert reader.at_eof() and reader.next() is None
    assert stream.unread == b"\r\nepilogue\r\n--" + B.encode() + b"\r\n"


# ------------------------------------------------------------------ server
def make_app() -> Application:
    app = Application()

    async def a_describe(reader: AsyncMultipartReader) -> list[dict[str, Any]]:
        out = []
        while (part := await reader.next()) is not None:
            assert isinstance(part, AsyncBodyPartReader)
            h = hashlib.sha256()
            size = 0
            while chunk := await part.read_chunk(64 * 1024):
                h.update(chunk)
                size += len(chunk)
            out.append(
                {
                    "name": part.name,
                    "filename": part.filename,
                    "type": part.headers.get("Content-Type"),
                    "size": size,
                    "sha": h.hexdigest(),
                }
            )
        return out

    def s_describe(reader: SyncMultipartReader) -> list[dict[str, Any]]:
        out = []
        for part in reader:
            h = hashlib.sha256()
            size = 0
            while chunk := part.read_chunk(64 * 1024):
                h.update(chunk)
                size += len(chunk)
            out.append(
                {
                    "name": part.name,
                    "filename": part.filename,
                    "type": part.headers.get("Content-Type"),
                    "size": size,
                    "sha": h.hexdigest(),
                }
            )
        return out

    @app.post("/a/upload")
    async def a_upload(request: AsyncRequest) -> Response:
        return json_response(await a_describe(await request.multipart()))

    @app.post("/s/upload")
    def s_upload(request: SyncRequest) -> Response:
        return json_response(s_describe(request.multipart()))

    @app.post("/a/read-then-multipart")
    async def a_read_then(request: AsyncRequest) -> Response:
        await request.read()
        return json_response(await a_describe(await request.multipart()))

    @app.post("/s/read-then-multipart")
    def s_read_then(request: SyncRequest) -> Response:
        request.read()
        return json_response(s_describe(request.multipart()))

    @app.post("/a/epilogue")
    async def a_epilogue(request: AsyncRequest) -> Response:
        reader = await request.multipart()
        await reader.release()
        return Response(body=await request.content.read())

    return app


def _describe(name: str, filename: str | None, ctype: str | None, data: bytes) -> dict[str, Any]:
    return {
        "name": name,
        "filename": filename,
        "type": ctype,
        "size": len(data),
        "sha": hashlib.sha256(data).hexdigest(),
    }


@pytest.mark.parametrize("side", ["a", "s"])
@pytest.mark.parametrize("route", ["upload", "read-then-multipart"])
@pytest.mark.parametrize("size", [0, 1000, 3 * 1024 * 1024])  # 3 MiB > inline_body_limit: streamed
def test_upload(serve: Callable[..., Any], side: str, route: str, size: int) -> None:
    blob = bytes(range(256)) * (size // 256) + b"\r\n--" * (size % 256 > 0)
    with serve(make_app()) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.post(f"/{side}/{route}", data={"caption": "hi"}, files={"file": ("ph oto.jpg", blob, "image/jpeg")})
        assert r.status_code == 200, r.text
        assert r.json() == [
            _describe("caption", None, None, b"hi"),
            _describe("file", "ph oto.jpg", "image/jpeg", blob),
        ]


def _raw(srv: Any, path: str, ctype: str, body: bytes) -> tuple[bytes, bytes]:
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
        s.sendall(
            f"POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    head, _, payload = out.partition(b"\r\n\r\n")
    return head, payload


@pytest.mark.parametrize("side", ["a", "s"])
@pytest.mark.parametrize(
    ("ctype", "body", "message"),
    [
        ("application/json", b"{}", "not a multipart content type: application/json"),
        ("multipart/form-data", b"", "multipart/form-data without boundary"),
        ('multipart/form-data; boundary="a b "', b"", "invalid multipart boundary"),
        (f'multipart/form-data; boundary="{B}"', b"--" + B.encode() + b"\r\nA: 1\r\n\r\nv", "unterminated"),
        (f'multipart/form-data; boundary="{B}"', build([b"A: 1\r\n folded\r\n\r\nv"]), "malformed multipart part"),
    ],
)
def test_malformed_upload_is_400(serve: Callable[..., Any], side: str, ctype: str, body: bytes, message: str) -> None:
    with serve(make_app()) as srv:
        head, payload = _raw(srv, f"/{side}/upload", ctype, body)
    assert head.startswith(b"HTTP/1.1 400"), head
    assert message in payload.decode()


def test_epilogue_stays_in_the_body_stream(serve: Callable[..., Any]) -> None:
    body = build([b"A: 1\r\n\r\nv"], epilogue=b"\r\nthe epilogue")
    with serve(make_app()) as srv:
        head, payload = _raw(srv, "/a/epilogue", f'multipart/mixed; boundary="{B}"', body)
    assert head.startswith(b"HTTP/1.1 200") and payload == b"\r\nthe epilogue"
