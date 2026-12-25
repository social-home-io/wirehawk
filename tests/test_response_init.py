"""What the constructors of the responses make of their arguments."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest
from wirehawk.http import Headers
from wirehawk.web import (
    AsyncStreamResponse,
    EventSourceResponse,
    FileResponse,
    Response,
    StreamResponse,
    SyncStreamResponse,
    json_response,
)

UTF8_TEXT = ("Content-Type", "text/plain; charset=utf-8")


class Page(Response):
    """A subclass with arguments, a header and a field of its own."""

    __slots__ = ("title",)

    def __init__(self, title: str, **kwargs: Any) -> None:
        super().__init__(text=f"<h1>{title}</h1>", content_type="text/html", **kwargs)
        self.headers["X-Title"] = title
        self.title = title


def expected_fields(headers: Any, text: str | None, content_type: str | None, charset: str | None) -> Any:
    """The rules: an explicit header wins; a text has a type and a charset; an empty argument is none."""
    fields = Headers(headers).multi_items()
    if text is not None:
        content_type, charset = content_type or "text/plain", charset or "utf-8"
    if not content_type or any(name.lower() == "content-type" for name, _ in fields):
        return fields
    if charset and "charset=" not in content_type:
        content_type += f"; charset={charset}"
    return [*fields, ("Content-Type", content_type)]


def test_random_arguments() -> None:
    rng = random.Random(1)
    headers: list[Any] = [
        None,
        {},
        [],
        {"X-A": "1", "x-b": "2"},
        [("Set-Cookie", "a=1"), ("X-A", "1"), ("set-cookie", "b=2")],
        {"content-type": "text/csv"},
        [("CONTENT-TYPE", ""), ("X-A", "1")],
        Headers({"X-A": "1"}),
        Headers({"Content-Type": "a/b"}),
    ]
    for _ in range(3000):
        given = rng.choice(headers)
        text, body = rng.choice([("tëxt", None), ("", None), (None, None), (None, b""), (None, bytearray(b"b"))])
        content_type = rng.choice([None, "", "text/html", "text/html; charset=latin-1", "image/png"])
        charset = rng.choice([None, "", "utf-8", "latin-1", "utf-16"])
        reason, status = rng.choice([None, "", "Fine"]), rng.choice([200, 404])
        r = Response(
            text=text,
            body=body,
            headers=given,
            content_type=content_type,
            charset=charset,
            reason=reason,
            status=status,
        )
        assert r.headers.multi_items() == expected_fields(given, text, content_type, charset)
        assert r.body == ((body or b"") if text is None else text.encode(charset or "utf-8"))
        assert (r.status, r._reason, r.prepared, r.write_timeout) == (status, reason or None, False, None)
        assert dict(r.cookies) == {} or given == headers[4]
        assert r.headers is not given
        s = StreamResponse(headers=given, content_type=content_type, reason=reason, status=status)
        assert s.headers.multi_items() == expected_fields(given, None, content_type, None)
        assert (s.status, s._reason, s.prepared, s.write_timeout) == (status, reason or None, False, None)


@pytest.mark.parametrize("cls", [Response, StreamResponse, AsyncStreamResponse, SyncStreamResponse])
def test_every_field_is_set(cls: type[StreamResponse]) -> None:
    response = cls()
    for owner in cls.__mro__[:-1]:
        for name in owner.__dict__.get("__slots__", ()):
            assert hasattr(response, name), name
    assert response.headers.multi_items() == []


def test_body_and_text_exclude_each_other() -> None:
    with pytest.raises(ValueError, match="either body or text"):
        Response(body=b"", text="")


def test_an_unknown_charset_is_an_error() -> None:
    with pytest.raises(LookupError):
        Response(text="x", charset="no-such")


def test_responses_share_no_headers() -> None:
    first, second = Response(text="x"), Response(text="x")
    first.headers["Content-Type"] = "text/html"
    first.headers.add("X-A", "1")
    assert second.headers.multi_items() == Response(text="x").headers.multi_items() == [UTF8_TEXT]


def test_a_subclass_and_the_other_responses(tmp_path: Path) -> None:
    page = Page("Hi", headers={"X-A": "1"}, status=404)
    assert page.headers.multi_items() == [
        ("X-A", "1"),
        ("Content-Type", "text/html; charset=utf-8"),
        ("X-Title", "Hi"),
    ]
    assert (page.status, page.reason, page.body, page.title) == (404, "Not Found", b"<h1>Hi</h1>", "Hi")
    assert json_response({}).headers.multi_items() == [("Content-Type", "application/json")]
    assert json_response({}, headers={"content-type": "a/b"}).headers.multi_items() == [("content-type", "a/b")]
    events = EventSourceResponse([])
    assert events.headers.multi_items() == [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache")]
    assert FileResponse(tmp_path).headers.multi_items() == []
    assert FileResponse(tmp_path, content_type="a/b").headers.multi_items() == [("Content-Type", "a/b")]
