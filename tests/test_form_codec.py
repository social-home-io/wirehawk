"""The form and query codec agrees with urllib after Wirehawk's pair expansion."""

from __future__ import annotations

import contextlib
import random
import sys
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode

import pytest
from wirehawk import _core
from wirehawk.client.encoding import RequestBodyEncoder
from wirehawk.http import encode_query
from wirehawk.json import default_codec
from wirehawk.testing import AsyncTestClient, SyncTestClient, make_mocked_sync_request
from wirehawk.web import Application, AsyncRequest, FormData, Request, Response, SyncRequest

FORM = "application/x-www-form-urlencoded"
ENCODER = RequestBodyEncoder(default_codec)


def test_pair_expansion() -> None:
    data: dict[str, Any] = {"n": 23, "ok": True, "skip": None, "multi": [False, None, "a b"], "raw": b"\x00\xff"}
    common = [("n", "23"), ("ok", "true")]
    tail = [("multi", "a b"), ("raw", str(data["raw"]))]
    assert ENCODER.encode(data=data).content == urlencode(
        [*common, ("multi", "False"), ("multi", "None"), *tail]
    ).encode("ascii")
    assert encode_query(data) == urlencode([*common, ("multi", "false"), ("multi", ""), *tail])
    assert encode_query("?x=a b+%2f&y=") == "x=a%20b+%2f&y="


def test_string_subclass() -> None:
    class Custom(str):
        def __str__(self) -> str:
            return self

        def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
            return b"custom +"

    pairs: list[tuple[str, str]] = [(Custom("key"), "v"), ("k", Custom("value"))]
    assert _core._urlencode(pairs) is None
    assert encode_query(pairs) == urlencode(pairs)
    assert ENCODER.encode(data=dict(pairs)).content == urlencode(pairs).encode("ascii")


def test_only_plain_pairs_are_encoded_natively() -> None:
    class Pairs(list[Any]):
        pass

    class Pair(tuple[str, str]):
        __slots__ = ()

    for pairs in (Pairs([("a", "b")]), [("a", "b"), Pair(("c", "d"))], [("a", "b", "c")], [["a", "b"]], [("a", 1)]):
        assert _core._urlencode(pairs) is None  # type: ignore[arg-type]


def test_encoding_leaves_no_copy_in_the_strings() -> None:
    text = "\u00e9" * 100_000
    size = sys.getsizeof(text)
    assert encode_query({text: text}) == "=".join(["%C3%A9" * 100_000] * 2)
    assert sys.getsizeof(text) == size


@pytest.mark.parametrize("bad", ["\ud800", "a\udc80b", "💡\ud800\udfff!", "a \udfff\ud800\ud800"])
@pytest.mark.parametrize("key", [True, False])
def test_encoding_error(bad: str, key: bool) -> None:
    pairs = [("first", "ok"), (bad, "") if key else ("x", bad)]
    with pytest.raises(UnicodeEncodeError) as expected:
        urlencode(pairs)
    with pytest.raises(UnicodeEncodeError) as query:
        encode_query(pairs)
    with pytest.raises(UnicodeEncodeError) as form:
        ENCODER.encode(data=dict(pairs))
    assert query.value.args == form.value.args == expected.value.args


@pytest.mark.parametrize(
    "text",
    [
        "",
        "&a&&b=&=c&=&a=1=2&b;a=b;c&",
        "a+b=+%2B%20%26%3d%25&%00=\x00&%=%%41%2%gg%+1%",
        "%80=%c3%28&%ff=%e2%82&x=%ed%a0%80%f4%90%80%80&%c0%af=%f0%9f%92%A1",
        "".join(f"%{i:02x}" for i in range(256)),
        "x=" + "%41+" * 65536,
    ],
)
def test_parse_form(text: str) -> None:
    expected = parse_qsl(text, keep_blank_values=True)
    assert _core._parse_form(text, 1000) == expected
    assert FormData.parse(text.encode(), FORM).items == expected


@pytest.mark.parametrize("charset", ["utf8", "Latin1", "ascii", "shift_jis"])
def test_charsets_and_literal_non_ascii(charset: str) -> None:
    for body in (b"x=%c3%a9", b"\xff=%e2\xc3\xa9%82%ac&%f0\x80=%ff", b"\xc3\xa9=%0A"):
        text = body.decode(charset, "replace")
        expected = parse_qsl(text, keep_blank_values=True, encoding=charset)
        assert FormData.parse(body, FORM, charset=charset).items == expected


@pytest.mark.parametrize("text", ["", "&", "a", "a=b&&", "&&b&c=1&", "x=%26&y=+", "x&" * 1000])
def test_max_fields(text: str) -> None:
    count = text.count("&") + 1
    for limit in (-1, 0, count - 1, count, 2**100, False, True):
        try:
            expected = parse_qsl(text, keep_blank_values=True, max_num_fields=limit)
        except ValueError as exc:
            with pytest.raises(ValueError) as actual:
                FormData.parse(text.encode(), FORM, max_fields=limit)
            assert actual.value.args == exc.args
        else:
            assert FormData.parse(text.encode(), FORM, max_fields=limit).items == expected


def test_too_many_fields_are_refused_before_they_are_decoded() -> None:
    fields = ["x=" + "%41" * 100_000] * 20
    body = "&".join(fields).encode()
    assert len(FormData.parse(body, FORM, max_fields=20).items) == 20

    def cost(max_fields: int) -> float:
        best = 1.0
        for _ in range(5):
            start = time.thread_time()
            with contextlib.suppress(ValueError):
                _core._parse_form(body.decode(), max_fields)
            best = min(best, time.thread_time() - start)
        return best

    assert cost(19) < cost(20) / 3


def test_random_pairs_and_wire_text() -> None:
    rng = random.Random(177)
    alphabet = "".join(map(chr, range(128))) + "éß文字💡"

    def word() -> str:
        return "".join(rng.choices(alphabet, k=rng.randrange(20)))

    for _ in range(1000):
        pairs = [(word(), word()) for _ in range(rng.randrange(10))]
        encoded = urlencode(pairs)
        assert _core._urlencode(pairs) == encode_query(pairs) == encoded
        assert ENCODER.encode(data=dict(pairs)).content == urlencode(dict(pairs)).encode("ascii")
        assert _core._parse_form(encoded, 10) == pairs

        text = "".join(rng.choices("&+==%%%%1234567890abcdefABCDEF/j\x00 ;\n~!_@#.", k=rng.randrange(100)))
        assert _core._parse_form(text, 100) == parse_qsl(text, keep_blank_values=True)


def test_query_has_no_form_field_limit() -> None:
    text = "x=first&&" + "x=%ff&" * 1000 + "bare"
    request = make_mocked_sync_request("GET", "/?" + text)
    assert request.query == {"x": "first", "bare": ""}
    assert request.query_all("x") == ["first", *(["�"] * 1000)]


def test_native_parser_rejects_non_ascii() -> None:
    with pytest.raises(ValueError, match="expected ASCII form"):
        _core._parse_form("x=é", 1)


FIELDS: dict[str, list[str] | str] = {"x": ["💡 +&", "", "x=y"], "blank": ""}


def echo(request: Request, form: FormData) -> Response:
    assert request.query == {"x": "💡 +&", "blank": ""}
    assert request.query_all("x") == form.getall("x") == FIELDS["x"]
    assert form["blank"] == ""
    return Response(text="ok")


def test_sync_form_and_query() -> None:
    app = Application()

    @app.post("/")
    def handler(request: SyncRequest) -> Response:
        return echo(request, request.post())

    with SyncTestClient(app) as client:
        assert client.post("/", params=FIELDS, data=FIELDS).text == "ok"


async def test_async_form_and_query() -> None:
    app = Application()

    @app.post("/")
    async def handler(request: AsyncRequest) -> Response:
        return echo(request, await request.post())

    async with AsyncTestClient(app) as client:
        assert (await client.post("/", params=FIELDS, data=FIELDS)).text == "ok"
