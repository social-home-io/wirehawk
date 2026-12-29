"""Streaming multipart body reader (RFC 2046, RFC 7578): ``await request.multipart()``.

The parser (:class:`_MultipartCore`) does no I/O: the readers feed it the
body chunk by chunk and it keeps at most one chunk plus a delimiter's worth
of bytes (or one part's header block), so memory stays bounded whatever the
size of a part. The buffered :meth:`FormData.parse` uses the same parser.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterator
from email.message import Message
from typing import Final
from urllib.parse import unquote_to_bytes

from wirehawk.http import Headers
from wirehawk.http.charset import text_codec

from ._save import Digest, StrPath, save_async, save_sync
from .exceptions import HTTPBadRequest
from .streams import AsyncBodyReader, BodyReader, SyncBodyReader

__all__ = [
    "AsyncBodyPartReader",
    "AsyncMultipartReader",
    "BodyPartReader",
    "MultipartError",
    "MultipartReader",
    "SyncBodyPartReader",
    "SyncMultipartReader",
    "parse_content_disposition",
]

#: Defaults for the per-request limits of :meth:`AsyncRequest.multipart`.
DEFAULT_MAX_PARTS: Final = 1000
DEFAULT_MAX_PART_HEADERS: Final = 32
DEFAULT_MAX_PART_HEADER_SIZE: Final = 8 * 1024
DEFAULT_CHUNK_SIZE: Final = 64 * 1024
_MAX_PADDING: Final = 256  # transport padding (spaces/tabs) allowed after a delimiter

# RFC 2046 5.1.1 bcharsnospace (a space is allowed except as the last character).
_BCHARS: Final = frozenset(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'()+_,-./:=? ")
# RFC 9110 5.6.2 tchar.
_TCHARS: Final = frozenset(b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


class MultipartError(HTTPBadRequest, ValueError):
    """A malformed multipart body: a :class:`ValueError` that answers 400 if not caught."""

    def __init__(self, message: str) -> None:
        super().__init__(text=message)
        self.args = (message,)  # str(exc) is the message, not "400 Bad Request"


#: The usual form: a media type and at most one parameter, without quotes, comments or RFC 2231 encoding.
#: Possessive (``++``): a long value that isn't one costs no more for the expression.
_PLAIN_CONTENT_TYPE: Final = re.compile(
    r"([A-Za-z0-9!#$&^_.+-]++/[A-Za-z0-9!#$&^_.+-]++)(?:; ?([A-Za-z0-9_-]++)=([A-Za-z0-9_.:+-]++))?"
)


def _parse_content_type(value: str) -> tuple[str, dict[str, str]]:
    if (plain := _PLAIN_CONTENT_TYPE.fullmatch(value)) is not None:  # as below, but about 8 times faster
        media, name, param = plain.groups()
        return media.lower(), {name.lower(): param} if name else {}
    msg = Message()
    msg["content-type"] = value
    # RFC 2231 (``charset*=utf-8''x``): a tuple of charset, language and value. No parameter of interest has other
    # characters than ASCII, so the value is used as it is.
    params = {k.lower(): v[2] if isinstance(v, tuple) else v for k, v in msg.get_params(failobj=[])[1:]}
    return msg.get_content_type(), params


def check_boundary(boundary: str) -> bytes:
    """The boundary as bytes, or :class:`MultipartError` unless it is valid per RFC 2046."""
    raw = boundary.encode("latin-1", errors="replace")
    if not 1 <= len(raw) <= 70 or raw.endswith(b" ") or not _BCHARS.issuperset(raw):
        raise MultipartError("invalid multipart boundary")
    return raw


def _is_token(s: str) -> bool:
    return bool(s) and s.isascii() and _TCHARS.issuperset(s.encode())


def parse_content_disposition(value: str) -> tuple[str, dict[str, str]]:
    """Parse a ``Content-Disposition`` value into ``(type, params)``.

    The type and parameter names are lower-cased. Values may be tokens or
    quoted strings; inside quotes only ``\\"`` and ``\\\\`` are escapes (a
    browser sends a Windows path's backslashes unescaped; a quoted value
    left unterminated after a final ``\\"`` at the very end, as in ``"C:\\dir\\"``, ends
    there with a literal backslash). ``filename*=UTF-8''%E2%82%AC.txt``
    (RFC 8187) is decoded (UTF-8 or ISO-8859-1) and replaces ``filename``;
    one in another charset, malformed, or decoding to control characters is
    ignored. Other extended parameters (``name*``, which RFC 7578 4.2
    forbids) are ignored. Percent escapes in plain values are kept as sent.
    :class:`MultipartError` for a malformed value or a repeated parameter.
    """
    s = value
    n = len(s)
    i = s.find(";")
    if i < 0:
        i = n
    dtype = s[:i].strip(" \t").lower()
    if not _is_token(dtype):
        raise MultipartError("invalid Content-Disposition")
    plain: dict[str, str] = {}
    extended: dict[str, str] = {}
    seen: set[str] = set()
    while i < n:
        i += 1  # the ";"
        while i < n and s[i] in " \t":
            i += 1
        if i == n:
            break  # a trailing ";"
        eq = s.find("=", i)
        if eq < 0:
            raise MultipartError("invalid Content-Disposition parameter")
        name = s[i:eq].strip(" \t").lower()
        if not _is_token(name):
            raise MultipartError("invalid Content-Disposition parameter")
        if name == "*":
            raise MultipartError("invalid Content-Disposition parameter")
        if name in seen:
            raise MultipartError(f"repeated Content-Disposition parameter: {name[:40]!r}")
        seen.add(name)
        i = eq + 1
        while i < n and s[i] in " \t":
            i += 1
        if i < n and s[i] == '"':
            i += 1
            out: list[str] = []
            last_escaped_quote = resume = -1  # where in out / after which in s the last \" was
            while True:
                if i >= n:
                    if last_escaped_quote < 0 or s[resume:].strip(" \t"):
                        # Only at the very end: resuming parameter parsing after
                        # it would let "a\"; name=evil" smuggle in parameters.
                        raise MultipartError("unterminated quoted string in Content-Disposition")
                    # filename="C:\dir\" from a browser: that \" was the closing
                    # quote after a literal backslash.
                    i = resume
                    del out[last_escaped_quote:]
                    out.append("\\")
                    break
                c = s[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\" and i + 1 < n and s[i + 1] in '"\\':
                    c = s[i + 1]
                    i += 1
                    if c == '"':
                        last_escaped_quote, resume = len(out), i + 1
                out.append(c)
                i += 1
            val = "".join(out)
            while i < n and s[i] in " \t":
                i += 1
            if i < n and s[i] != ";":
                raise MultipartError("invalid Content-Disposition parameter")
        else:
            end = s.find(";", i)
            if end < 0:
                end = n
            val = s[i:end].strip(" \t")
            i = end
        if name.endswith("*"):
            # RFC 7578 4.2: only filename may use the extended form; a name*
            # honoured here but not by a proxy or WAF would be a parser
            # differential, so it (and any other x*) is ignored.
            if name == "filename*":
                decoded = _decode_ext_value(val)
                if decoded is not None:
                    extended["filename"] = decoded
        else:
            plain[name] = val
    plain.update(extended)
    return dtype, plain


def _decode_ext_value(value: str) -> str | None:
    """RFC 8187 ``charset'lang'pct-encoded``; ``None`` if malformed or another charset."""
    charset, sep1, rest = value.partition("'")
    _lang, sep2, encoded = rest.partition("'")
    if not (sep1 and sep2):
        return None
    codec = {"utf-8": "utf-8", "iso-8859-1": "latin-1"}.get(charset.strip().lower())
    if codec is None:
        return None
    try:
        decoded = unquote_to_bytes(encoded).decode(codec)
    except UnicodeDecodeError:
        return None
    if any(c < " " or c == "\x7f" for c in decoded):
        return None  # C0 controls / DEL: fall back to the plain parameter
    return decoded


# Parser states.
_PREAMBLE: Final = 0
_DELIMITER: Final = 1  # just after a delimiter: "--" (the end) or padding + CRLF
_HEADERS: Final = 2
_BODY: Final = 3
_DONE: Final = 4

HeaderList = list[tuple[str, str]]


class _End:
    """Returned by :meth:`_MultipartCore.next_headers` after the close delimiter."""


END: Final = _End()


class _MultipartCore:
    """Sans-I/O multipart parser: :meth:`feed` bytes, pull headers and part data.

    :meth:`next_headers` and :meth:`read` return ``None`` when they need more
    input (never after :meth:`feed_eof`: then a truncated body raises
    :class:`MultipartError`). The buffer is only grown by :meth:`feed`,
    which the readers call only after ``None``, so it holds at most the last
    chunk plus a delimiter's length (or one part's header block, at most
    ``max_header_size``).
    """

    # After a 413 the parser may still return already buffered data (at most
    # one chunk received under the cap). The next pull raises the 413.
    __slots__ = (
        "_buf",
        "_dash_boundary",
        "_eof",
        "_fresh",
        "_hit",
        "_max_header_size",
        "_max_headers",
        "_max_parts",
        "_parts",
        "_pos",
        "_scan",
        "_sep",
        "_state",
    )

    def __init__(
        self,
        boundary: str,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_headers: int = DEFAULT_MAX_PART_HEADERS,
        max_header_size: int = DEFAULT_MAX_PART_HEADER_SIZE,
    ) -> None:
        raw = check_boundary(boundary)
        self._dash_boundary = b"--" + raw
        self._sep = b"\r\n" + self._dash_boundary
        self._buf = b""
        self._pos = 0
        self._eof = False
        self._fresh = True  # nothing of the body was looked at yet
        self._state = _PREAMBLE
        self._hit = -1  # cached index of the next delimiter in _buf
        self._scan = 0  # no delimiter starts in _buf before this index
        self._parts = 0
        self._max_parts = max_parts
        self._max_headers = max_headers
        self._max_header_size = max_header_size

    # ------------------------------------------------------------ input
    def feed(self, data: bytes) -> None:
        if not data:
            return
        pos = self._pos
        if pos >= len(self._buf):
            self._buf = data
            self._scan = 0
        else:
            self._buf = self._buf[pos:] + data
            self._scan = max(self._scan - pos, 0)
        self._pos = 0
        self._hit = -1  # only searched for when none was found: none is cached

    def feed_eof(self) -> None:
        self._eof = True

    @property
    def done(self) -> bool:
        return self._state == _DONE

    @property
    def in_body(self) -> bool:
        return self._state == _BODY

    def leftover(self) -> bytes:
        """The bytes after the close delimiter (the epilogue's start), handed back once."""
        rest = self._buf[self._pos :]
        self._buf, self._pos = b"", 0
        return rest

    # ------------------------------------------------------------ parsing
    def _find_delimiter(self) -> int:
        if self._hit < 0:
            buf = self._buf
            i = buf.find(self._sep, max(self._scan, self._pos))
            if i < 0:
                self._scan = max(len(buf) - len(self._sep) + 1, self._pos)
            self._hit = i
        return self._hit

    def _past_delimiter(self, i: int) -> None:
        self._pos = self._scan = i + len(self._sep)
        self._hit = -1
        self._state = _DELIMITER

    def read(self, n: int) -> bytes | None:
        """Up to ``n`` bytes (``n < 0``: all available) of the current part.

        ``b""`` at the end of the part (or outside a part), ``None`` for more input.
        """
        if self._state != _BODY:
            return b""
        buf, pos = self._buf, self._pos
        i = self._find_delimiter()
        if i >= 0:
            end = i
            if end == pos:
                self._past_delimiter(i)
                return b""
        else:
            # Bytes before the first CR that could start a delimiter are part data.
            end = len(buf)
            r = buf.find(b"\r", max(len(buf) - len(self._sep) + 1, pos))
            if r >= 0:
                end = r
            if end == pos:
                if self._eof:
                    raise MultipartError("unterminated multipart part")
                return None
        if 0 <= n < end - pos:
            end = pos + n
        self._pos = end
        return buf[pos:end]

    def next_headers(self) -> HeaderList | _End | None:
        """Skip to the next part and parse its headers; :data:`END` after the last part."""
        while True:
            state = self._state
            if state == _BODY:
                skipped = self.read(-1)
                if skipped is None:
                    return None
            elif state == _PREAMBLE:
                if not self._skip_preamble():
                    return None
            elif state == _DELIMITER:
                if not self._after_delimiter():
                    return None
            elif state == _HEADERS:
                return self._headers()
            else:
                return END

    def _skip_preamble(self) -> bool:
        if self._fresh:
            # The first delimiter may start the body (no CRLF before it).
            buf, dash = self._buf, self._dash_boundary
            if len(buf) < len(dash) and dash.startswith(buf) and not self._eof:
                return False
            self._fresh = False
            if buf.startswith(dash):
                self._pos = self._scan = len(dash)
                self._state = _DELIMITER
                return True
        i = self._find_delimiter()
        if i >= 0:
            self._past_delimiter(i)
            return True
        if self._eof:
            raise MultipartError("multipart boundary not found")
        self._pos = self._scan  # the preamble is discarded, but for a possible delimiter start
        return False

    def _after_delimiter(self) -> bool:
        buf, pos = self._buf, self._pos
        if buf.startswith(b"--", pos):
            self._pos += 2
            self._state = _DONE
            return True
        j = pos
        while j < len(buf) and buf[j] in b" \t":
            j += 1
        if j - pos > _MAX_PADDING:
            raise MultipartError("malformed multipart delimiter")
        if len(buf) - j < 2:
            if self._eof or buf[j:] not in (b"", b"\r", b"-"):
                raise MultipartError("malformed multipart delimiter")
            return False
        if buf[j : j + 2] != b"\r\n":
            raise MultipartError("malformed multipart delimiter")
        self._pos = self._scan = j + 2
        self._state = _HEADERS
        return True

    def _headers(self) -> HeaderList | None:
        buf, pos = self._buf, self._pos
        if buf.startswith(b"\r\n", pos):
            block, end = b"", pos + 2
        else:
            k = buf.find(b"\r\n\r\n", max(self._scan, pos))
            if k < 0 or k - pos > self._max_header_size:
                # The end of the headers doesn't count, also if only a part of it is there yet.
                end = next((n for n in (3, 2, 1) if buf.endswith(b"\r\n\r"[:n], pos)), 0) if k < 0 else 0
                if len(buf) - end - pos > self._max_header_size:
                    raise MultipartError("multipart part headers too large")
                if self._eof:
                    raise MultipartError("multipart part without header terminator")
                self._scan = max(len(buf) - 3, pos)
                return None
            block, end = buf[pos:k], k + 4
        self._parts += 1
        if self._parts > self._max_parts:
            raise MultipartError("too many multipart parts")
        headers = self._parse_header_block(block)
        self._pos = self._scan = end
        self._state = _BODY
        return headers

    def _parse_header_block(self, block: bytes) -> HeaderList:
        if not block:
            return []
        lines = block.split(b"\r\n")
        if len(lines) > self._max_headers:
            raise MultipartError("too many multipart part headers")
        out: HeaderList = []
        for line in lines:
            name, sep, value = line.partition(b":")
            if not sep or not name or not _TCHARS.issuperset(name):
                # Also folded lines (leading whitespace), which RFC 7578 has no use for.
                raise MultipartError("malformed multipart part header")
            value = value.strip(b" \t")
            if b"\r" in value or b"\n" in value or b"\0" in value:
                raise MultipartError("malformed multipart part header")
            out.append((name.decode("ascii"), value.decode("utf-8", errors="replace")))
        return out


# ---------------------------------------------------------------- readers
class BodyPartReader:
    """The common base of :class:`AsyncBodyPartReader` and :class:`SyncBodyPartReader`: one part.

    It holds the part's :attr:`headers`, :attr:`name`, :attr:`filename` and
    :meth:`at_eof`. Reading the part's data is awaited on
    ``AsyncBodyPartReader`` and blocks on ``SyncBodyPartReader``. Use
    ``BodyPartReader`` in annotations that accept either form; the multipart
    readers create the parts, and it cannot be instantiated itself.
    """

    __slots__ = ("_done", "filename", "headers", "name")

    def __init__(self, headers: HeaderList) -> None:
        if type(self) is BodyPartReader:
            raise TypeError(
                "BodyPartReader is the common base of the two part forms; AsyncMultipartReader.next() "
                "returns an AsyncBodyPartReader, SyncMultipartReader.next() a SyncBodyPartReader"
            )
        #: The part's headers (values decoded as UTF-8).
        self.headers = Headers._from_list(headers)
        disp = self.headers.get("content-disposition")
        params = parse_content_disposition(disp)[1] if disp is not None else {}
        #: The ``name`` parameter of ``Content-Disposition`` (``None`` if absent).
        self.name: str | None = params.get("name")
        #: The ``filename`` (or ``filename*``) parameter as the client sent it.
        #: Untrusted: it may hold directory parts (``../``, ``C:\\``), any
        #: characters and any length; derive a storage name from it yourself.
        self.filename: str | None = params.get("filename")
        self._done = False

    def _codec(self, encoding: str | None) -> str:
        label = encoding
        if label is None:
            ct = self.headers.get("content-type")
            label = (_parse_content_type(ct)[1].get("charset") if ct else None) or "utf-8"
        codec = text_codec(label)
        if codec is None:
            raise MultipartError(f"unsupported charset: {label[:40]!r}")
        return codec

    def _check_unread(self) -> None:
        if self._done:  # an empty file would look like an empty upload
            raise RuntimeError("the data of this part was read already, or skipped: there is nothing left to save")

    def at_eof(self) -> bool:
        """The part's data was read to the end (or skipped)."""
        return self._done

    def __repr__(self) -> str:
        return f"<{type(self).__name__} name={self.name!r} filename={self.filename!r}>"


class AsyncBodyPartReader(BodyPartReader):
    """One part of an :class:`AsyncMultipartReader`; its data streams from the request body."""

    __slots__ = ("_reader",)

    def __init__(self, reader: AsyncMultipartReader, headers: HeaderList) -> None:
        super().__init__(headers)
        self._reader = reader

    async def read_chunk(self, size: int = DEFAULT_CHUNK_SIZE) -> bytes:
        """Up to ``size`` bytes of the part's data; ``b""`` at its end.

        Cancel-safe: a cancelled call loses no data, the next one continues.
        """
        if size <= 0:
            raise ValueError("chunk size must be positive")
        return await self._reader._read(self, size)

    async def read(self) -> bytes:
        """The rest of the part's data (bounded only by ``request.max_body_size``).

        Not cancel-safe: if cancelled (``asyncio.wait_for``), the bytes read
        so far are lost. Under a timeout, loop over :meth:`read_chunk`, which is.
        """
        parts = []
        while chunk := await self._reader._read(self, -1):
            parts.append(chunk)
        return b"".join(parts)

    async def text(self, encoding: str | None = None) -> str:
        """The rest of the data decoded with ``encoding``, the part's charset, or UTF-8.

        Not cancel-safe, like :meth:`read`.
        """
        codec = self._codec(encoding)
        return (await self.read()).decode(codec, errors="replace")

    async def save(
        self,
        path: StrPath,
        *,
        max_size: int | None = None,
        replace: bool = False,
        digest: Digest | None = None,
    ) -> int:
        """Write the rest of the part's data to the new file ``path``; returns its size in bytes.

        The file appears under its name once it is complete: until then it is
        a hidden file (``.wirehawk-*.part``) in the same directory, removed if
        this fails or is cancelled. Never use :attr:`filename` as the path.

        More than ``max_size`` bytes raise :class:`HTTPRequestEntityTooLarge`,
        as does more than ``request.max_body_size`` for the whole body. If
        ``path`` exists, that is a ``FileExistsError``, or with ``replace``
        the new file takes its place and its permission bits; if this is
        cancelled during that last step, it can be done already. Other errors of the file system, such as
        a full disk, are an ``OSError``. A part whose data was read to its end
        already is a ``RuntimeError``.

        ``digest``: a hash object such as ``hashlib.sha256()``, updated with
        what is written, so the saved file need not be read again. Use a new one
        for each file: after an error it has a part of the data.
        """
        self._check_unread()
        return await save_async(lambda: self._reader._read(self, -1), path, max_size, replace, digest=digest)

    async def release(self) -> None:
        """Skip the rest of the part's data."""
        while await self._reader._read(self, -1):
            pass


class MultipartReader:
    """The common base of :class:`AsyncMultipartReader` and :class:`SyncMultipartReader`.

    It holds the parser state and :meth:`at_eof`. Moving to the next part and
    skipping parts are awaited on ``AsyncMultipartReader`` (``await
    request.multipart()``) and block on ``SyncMultipartReader``
    (``request.multipart()`` in ``def`` handlers). Use ``MultipartReader`` in
    annotations that accept either form; it cannot be instantiated.
    """

    __slots__ = ("_core", "_part", "_stream")

    _stream: BodyReader
    _part: BodyPartReader | None

    def __init__(
        self,
        stream: BodyReader,
        boundary: str,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_part_headers: int = DEFAULT_MAX_PART_HEADERS,
        max_part_header_size: int = DEFAULT_MAX_PART_HEADER_SIZE,
    ) -> None:
        if type(self) is MultipartReader:
            raise TypeError(
                "MultipartReader is the common base of the two multipart reader forms; use "
                "AsyncMultipartReader (await request.multipart()) or SyncMultipartReader (request.multipart() "
                "in def handlers)"
            )
        self._stream = stream
        self._core = _MultipartCore(
            boundary, max_parts=max_parts, max_headers=max_part_headers, max_header_size=max_part_header_size
        )
        self._part = None

    def at_eof(self) -> bool:
        """The close delimiter was read."""
        return self._core.done


class AsyncMultipartReader(MultipartReader):
    """Reads a multipart body part by part (``await request.multipart()``), like aiohttp's.

    ``await reader.next()`` returns the next :class:`AsyncBodyPartReader` (the
    unread rest of the previous part is skipped) or ``None`` after the last
    one; ``async for part in reader`` does the same. A malformed or truncated
    body raises :class:`MultipartError` (a ``ValueError`` and a 400
    :class:`HTTPBadRequest`). Nested multipart parts are returned as plain
    parts. Memory stays bounded whatever the part sizes: enforce your own
    caps while calling :meth:`AsyncBodyPartReader.read_chunk`.
    """

    __slots__ = ()

    _stream: AsyncBodyReader
    _part: AsyncBodyPartReader | None

    def __init__(
        self,
        stream: AsyncBodyReader,
        boundary: str,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_part_headers: int = DEFAULT_MAX_PART_HEADERS,
        max_part_header_size: int = DEFAULT_MAX_PART_HEADER_SIZE,
    ) -> None:
        super().__init__(
            stream,
            boundary,
            max_parts=max_parts,
            max_part_headers=max_part_headers,
            max_part_header_size=max_part_header_size,
        )

    async def _pull(self) -> None:
        chunk = await self._stream.readany()
        if chunk:
            self._core.feed(chunk)
        else:
            self._core.feed_eof()

    async def next(self) -> AsyncBodyPartReader | None:
        """The next part, or ``None`` after the last one."""
        if self._part is not None:
            self._part._done = True
            self._part = None
        core = self._core
        while (headers := core.next_headers()) is None:
            await self._pull()
        if isinstance(headers, _End):
            self._stream._unread(core.leftover())  # the epilogue stays in request.content
            return None
        self._part = AsyncBodyPartReader(self, headers)
        return self._part

    async def _read(self, part: AsyncBodyPartReader, n: int) -> bytes:
        if part is not self._part or part._done:
            return b""
        while (data := self._core.read(n)) is None:
            await self._pull()
        if not data:
            part._done = True
        return data

    async def release(self) -> None:
        """Skip all remaining parts."""
        while await self.next() is not None:
            pass

    def __aiter__(self) -> AsyncIterator[AsyncBodyPartReader]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[AsyncBodyPartReader]:
        while (part := await self.next()) is not None:
            yield part


class SyncBodyPartReader(BodyPartReader):
    """One part of a :class:`SyncMultipartReader` (blocking :class:`AsyncBodyPartReader`)."""

    __slots__ = ("_reader",)

    def __init__(self, reader: SyncMultipartReader, headers: HeaderList) -> None:
        super().__init__(headers)
        self._reader = reader

    def read_chunk(self, size: int = DEFAULT_CHUNK_SIZE) -> bytes:
        if size <= 0:
            raise ValueError("chunk size must be positive")
        return self._reader._read(self, size)

    def read(self) -> bytes:
        parts = []
        while chunk := self._reader._read(self, -1):
            parts.append(chunk)
        return b"".join(parts)

    def text(self, encoding: str | None = None) -> str:
        codec = self._codec(encoding)
        return self.read().decode(codec, errors="replace")

    def save(
        self,
        path: StrPath,
        *,
        max_size: int | None = None,
        replace: bool = False,
        digest: Digest | None = None,
    ) -> int:
        """Write the rest of the part's data to the new file ``path`` (see :meth:`AsyncBodyPartReader.save`)."""
        self._check_unread()
        return save_sync(lambda: self._reader._read(self, -1), path, max_size, replace, digest=digest)

    def release(self) -> None:
        while self._reader._read(self, -1):
            pass


class SyncMultipartReader(MultipartReader):
    """Blocking :class:`AsyncMultipartReader` (``request.multipart()`` in ``def`` handlers)."""

    __slots__ = ()

    _stream: SyncBodyReader
    _part: SyncBodyPartReader | None

    def __init__(
        self,
        stream: SyncBodyReader,
        boundary: str,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_part_headers: int = DEFAULT_MAX_PART_HEADERS,
        max_part_header_size: int = DEFAULT_MAX_PART_HEADER_SIZE,
    ) -> None:
        super().__init__(
            stream,
            boundary,
            max_parts=max_parts,
            max_part_headers=max_part_headers,
            max_part_header_size=max_part_header_size,
        )

    def _pull(self) -> None:
        chunk = self._stream.readany()
        if chunk:
            self._core.feed(chunk)
        else:
            self._core.feed_eof()

    def next(self) -> SyncBodyPartReader | None:
        if self._part is not None:
            self._part._done = True
            self._part = None
        core = self._core
        while (headers := core.next_headers()) is None:
            self._pull()
        if isinstance(headers, _End):
            self._stream._unread(core.leftover())
            return None
        self._part = SyncBodyPartReader(self, headers)
        return self._part

    def _read(self, part: SyncBodyPartReader, n: int) -> bytes:
        if part is not self._part or part._done:
            return b""
        while (data := self._core.read(n)) is None:
            self._pull()
        if not data:
            part._done = True
        return data

    def release(self) -> None:
        while self.next() is not None:
            pass

    def __iter__(self) -> Iterator[SyncBodyPartReader]:
        while (part := self.next()) is not None:
            yield part
