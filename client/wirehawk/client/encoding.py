"""Request body encoders: raw content, form data, JSON and multipart."""

from __future__ import annotations

import mimetypes
import os
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import IO, Any, TypeAlias

from wirehawk.http.url import _encode_pairs
from wirehawk.json import JSONCodec

from ._upload import Content, UploadBody

__all__ = ["EncodedBody", "FileField", "FilesInput", "RequestBodyEncoder"]

FileContent: TypeAlias = "bytes | str | IO[bytes]"
FileTuple: TypeAlias = "tuple[str | None, FileContent] | tuple[str | None, FileContent, str | None]"
FilesInput: TypeAlias = "Mapping[str, FileContent | FileTuple] | Iterable[tuple[str, FileContent | FileTuple]]"


@dataclass(frozen=True, slots=True)
class EncodedBody:
    content: bytes | UploadBody | None
    content_type: str | None


@dataclass(frozen=True, slots=True)
class FileField:
    name: str
    filename: str | None
    data: bytes | bytearray | memoryview  # bytes-like inputs are kept as given (no copy)
    content_type: str

    def __post_init__(self) -> None:
        # The content type is written into the part header verbatim: a line
        # break would inject headers or end the part header early.
        if any(c in self.content_type for c in "\r\n\0"):
            raise ValueError(f"invalid content type for file field {self.name!r}: {self.content_type!r}")

    @classmethod
    def from_input(cls, name: str, value: FileContent | FileTuple) -> FileField:
        filename: str | None
        ctype: str | None = None
        data: bytes | bytearray | memoryview
        if isinstance(value, tuple):
            filename, content = value[0], value[1]
            if len(value) > 2:
                ctype = value[2]
        else:
            content = value
            raw_name = getattr(value, "name", None)
            filename = os.path.basename(raw_name) if isinstance(raw_name, str) else name
        if isinstance(content, str):
            data = content.encode("utf-8")
        elif isinstance(content, (bytes, bytearray, memoryview)):
            data = content
        else:
            read = content.read()
            data = read.encode("utf-8") if isinstance(read, str) else read
        if ctype is None:
            ctype = (mimetypes.guess_type(filename)[0] if filename else None) or "application/octet-stream"
        return cls(name, filename, data, ctype)


def _quote(value: str) -> str:
    # RFC 7578 4.2: percent-encode quotes and line breaks in names.
    return value.replace("\\", "\\\\").replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


class RequestBodyEncoder:
    """Turns the ``content`` / ``data`` / ``json`` / ``files`` arguments into bytes."""

    __slots__ = ("_json",)

    def __init__(self, json_codec: JSONCodec) -> None:
        self._json = json_codec

    def encode(
        self,
        *,
        content: Content | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        files: FilesInput | None = None,
        json_given: bool = False,
    ) -> EncodedBody:
        if content is None and data is None and files is None and not json_given:
            return _NO_BODY
        given = sum(x is not None for x in (content, data if not files else None)) + int(json_given)
        if given > 1:
            raise ValueError("pass only one of content=, data=, json=")
        if files is not None:
            return self.multipart(data or {}, files)
        if content is not None:
            if not isinstance(content, (str, bytes, bytearray, memoryview)):
                return EncodedBody(UploadBody(content), None)
            return EncodedBody(content.encode("utf-8") if isinstance(content, str) else bytes(content), None)
        if json_given:
            return EncodedBody(self._json.dumps(json), "application/json")
        if data is not None:
            return EncodedBody(_encode_pairs(_form_pairs(data)).encode("ascii"), "application/x-www-form-urlencoded")
        return EncodedBody(None, None)

    @staticmethod
    def multipart(data: Mapping[str, Any], files: FilesInput) -> EncodedBody:
        """Encode a multipart/form-data body.

        The pieces are joined once at the end: file contents given as bytes
        are copied exactly once (into the body), never into intermediate buffers.
        """
        boundary = secrets.token_hex(16)
        parts: list[bytes | bytearray | memoryview] = []
        for name, value in _form_pairs(data):
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{_quote(name)}"\r\n\r\n'.encode())
            parts.append(value.encode("utf-8"))
            parts.append(b"\r\n")
        items = files.items() if isinstance(files, Mapping) else files
        for field_name, field_value in items:
            f = FileField.from_input(field_name, field_value)
            disp = f'form-data; name="{_quote(f.name)}"'
            if f.filename is not None:
                disp += f'; filename="{_quote(f.filename)}"'
            parts.append(
                f"--{boundary}\r\nContent-Disposition: {disp}\r\nContent-Type: {f.content_type}\r\n\r\n".encode()
            )
            parts.append(f.data)
            parts.append(b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        return EncodedBody(b"".join(parts), f"multipart/form-data; boundary={boundary}")


def _form_pairs(data: Mapping[str, Any]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for k, v in data.items():
        if isinstance(v, (list, tuple)):
            pairs.extend((str(k), str(x)) for x in v)
        elif v is not None:
            pairs.append((str(k), "true" if v is True else "false" if v is False else str(v)))
    return pairs


_NO_BODY = EncodedBody(None, None)
