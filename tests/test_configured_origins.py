"""The options that take an origin read the same text alike: CORS, WebSockets and the server's own."""

from __future__ import annotations

import pytest
from wirehawk.web import CORSConfig, ServerConfig, WebSocketConfig


def cors(origin: str) -> str:
    (value,) = CORSConfig(allowed_origins=[origin]).allowed_origins
    return value


def websocket(origin: str) -> str:
    (value,) = WebSocketConfig(allowed_origins=[origin]).allowed_origins or ()
    return value


def public(origin: str) -> str:
    return ServerConfig(public_origin=origin).public_origin or ""


@pytest.mark.parametrize("read", [cors, websocket, public])
@pytest.mark.parametrize(
    ("text", "origin"),
    [
        ("https://app.example", "https://app.example"),
        ("https://App.Example", "https://app.example"),
        ("HTTPS://app.example:443", "https://app.example"),
        ("https://app.example/", "https://app.example"),
        ("http://app.example:443", "http://app.example:443"),
        ("https://bücher.example", "https://xn--bcher-kva.example"),
        ("http://[2001:DB8:0::1]:8080", "http://[2001:db8::1]:8080"),
    ],
)
def test_one_spelling(read, text: str, origin: str) -> None:
    assert read(text) == origin


@pytest.mark.parametrize("read", [cors, websocket, public])
@pytest.mark.parametrize(
    "text",
    [
        "app.example",
        "https://",
        "https://app.example/x",
        "https://app.example?x",
        "https://app.example#x",
        "https://user:hunter2@app.example",
        "https://app.example:99999",
        "https://*.example",
        "https://a b.example",
        "",
    ],
)
def test_no_origin(read, text: str) -> None:
    with pytest.raises(ValueError, match="origin"):
        read(text)


@pytest.mark.parametrize("read", [cors, websocket])
def test_other_schemes_are_for_callers_only(read) -> None:
    extension = "chrome-extension://abcdefghijklmnop"
    assert read(extension) == read(extension.upper()) == extension
    for bad in ("chrome-extension://", "chrome-extension://abc/x", "chrome-extension://bü", "moz-extension://\u212a"):
        with pytest.raises(ValueError, match="origin"):
            read(bad)
    with pytest.raises(ValueError, match=r"public_origin: expected http\(s\)"):
        public(extension)


@pytest.mark.parametrize("read", [cors, websocket, public])
@pytest.mark.parametrize("text", ["https://user:hunter2@app.example", "https://user:hunter2@*.example"])
def test_errors_hide_credentials(read, text: str) -> None:
    with pytest.raises(ValueError, match="origin") as info:
        read(text)
    assert "hunter2" not in str(info.value)


@pytest.mark.parametrize("config", [CORSConfig, WebSocketConfig])
@pytest.mark.parametrize(
    "wrap",
    [str, str.encode, lambda text: [text.encode()], lambda text: [[text]]],
    ids=["str", "bytes", "bytes entry", "nested"],
)
def test_errors_about_the_type_hide_credentials(config, wrap) -> None:
    """One text instead of a list is an easy slip."""
    with pytest.raises(TypeError, match="allowed_origins") as info:
        config(allowed_origins=wrap("https://user:hunter2@app.example"))
    assert "hunter2" not in str(info.value)


def test_null_is_for_websockets_only() -> None:
    assert websocket("null") == "null"
    with pytest.raises(ValueError, match="origin"):
        cors("null")


def test_the_same_origin_twice_is_one() -> None:
    assert CORSConfig(allowed_origins=["https://a.example", "https://A.example:443"]).allowed_origins == (
        "https://a.example",
    )
