"""Unit tests for the shared (core) building blocks: URL, Headers, status, JSON, errors, TLS config."""

from __future__ import annotations

import pytest
import wirehawk.json as wjson
from wirehawk.exceptions import (
    ConnectError,
    ConnectionClosedError,
    ConnectTimeout,
    DecodingError,
    ErrorDetail,
    ErrorKind,
    InvalidRequestError,
    PayloadTooLargeError,
    PoolTimeout,
    ProtocolError,
    ProxyError,
    ReadTimeout,
    RequestCancelledError,
    TLSError,
    WirehawkError,
    WriteTimeout,
    error_from_native,
)
from wirehawk.http import URL, Headers, encode_query, reason_phrase
from wirehawk.tls import TLSConfig

# --------------------------------------------------------------------- URL


@pytest.mark.parametrize(
    "raw",
    [
        "http://exa mple.com/",  # space
        "http://example.com/a\r\nX: y",  # CRLF injection
        "http://example.com/\0",
        "http://example.com/\tx",
    ],
)
def test_url_rejects_whitespace_and_controls(raw):
    with pytest.raises(InvalidRequestError, match="whitespace or control"):
        URL.parse(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "http://exa$mple<.com/",  # delimiter not allowed in reg-name
        "http://" + "\u00fc" * 70 + ".com/",  # IDNA label longer than 63 octets
    ],
)
def test_url_rejects_invalid_hosts(raw):
    with pytest.raises(InvalidRequestError, match="invalid host name"):
        URL.parse(raw)


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        ("evil.com..", "empty label"),
        ("a..b.example", "empty label"),
        (".a.example", "empty label"),
        ("127.1", "dotted-quad"),  # browsers: 127.0.0.1
        ("1.2.3", "dotted-quad"),
        ("2130706433", "dotted-quad"),
        ("0x7f.0.0.1", "dotted-quad"),
        ("0177.0.0.1", "dotted-quad"),  # octal
        ("01.2.3.4", "dotted-quad"),
        ("127.0.0.1.", "dotted-quad"),
        ("example.123", "dotted-quad"),
        ("a.0x", "dotted-quad"),
    ],
)
def test_url_rejects_empty_labels_and_legacy_ipv4(host, reason):
    with pytest.raises(InvalidRequestError, match=f"invalid host name.*{reason}"):
        URL.parse(f"http://{host}/")


@pytest.mark.parametrize("host", ["127.0.0.1", "example.com.", "a.0xg", "1e3.example", "a.b-1", "localhost"])
def test_url_accepts_dotted_quad_and_names_ending_in_non_numbers(host):
    assert URL.parse(f"http://{host}/").host == host


@pytest.mark.parametrize(
    "raw",
    [
        "http://evil.example\\@good.example/",  # browsers: host evil.example
        "http://good.example\\evil.example/",
        "https://h.example/a\\b",
        "/\\evil.example/path",  # a browser resolves this protocol-relative
    ],
)
def test_url_rejects_backslash_in_authority_or_path(raw):
    with pytest.raises(InvalidRequestError, match="backslash"):
        URL.parse(raw)


def test_url_backslash_allowed_in_query_and_fragment():
    u = URL.parse("http://h.example/p?q=a\\b#f\\g")
    assert u.host == "h.example" and u.query == "q=a%5Cb" and u.fragment == "f\\g"


def test_redirect_location_with_backslash_is_refused():
    with pytest.raises(InvalidRequestError, match="backslash"):
        URL.parse("http://h.example/a").join("/\\evil.example/")


@pytest.mark.parametrize(
    ("host", "label"),
    [
        ("stra\u00dfe.example", "sharp s"),
        ("STRA\u1e9eE.example", "sharp s"),  # capital sharp s lower-cases to U+00DF
        ("\u03c3\u03bf\u03c6\u03bf\u03c2.example", "final sigma"),
        ("a\u200cb\u00fc.example", "ZWNJ"),
        ("a\u200db\u00fc.example", "ZWJ"),
    ],
)
def test_url_rejects_idna_deviation_characters(host, label):
    with pytest.raises(InvalidRequestError, match=f"contains {label}.*xn--"):
        URL.parse(f"http://{host}/")


def test_url_punycode_form_of_deviation_host_is_accepted():
    # The IDNA2008 form of "straße.example", as a browser sends it.
    assert URL.parse("http://xn--strae-oqa.example/").host == "xn--strae-oqa.example"


def test_url_rejects_bad_port():
    with pytest.raises(InvalidRequestError, match="invalid URL"):
        URL.parse("http://example.com:99999/")


def test_url_idna_and_percent_encoding():
    u = URL.parse("HTTP://B\u00fccher.DE/\u00e4?q=\u00fc#frag")
    assert u.scheme == "http"
    assert u.host == "xn--bcher-kva.de"
    assert u.path == "/%C3%A4"
    assert u.query == "q=%C3%BC"
    assert u.fragment == "frag"
    assert str(u) == "http://xn--bcher-kva.de/%C3%A4?q=%C3%BC#frag"
    assert str(u.without_fragment()) == "http://xn--bcher-kva.de/%C3%A4?q=%C3%BC"


def test_url_ip_hosts_and_netloc():
    v6 = URL.parse("http://[::1]:8080/x")
    assert v6.host == "::1"
    assert v6.netloc == "[::1]:8080"
    assert v6.origin == ("http", "::1", 8080)
    v4 = URL.parse("https://127.0.0.1:443/")
    assert v4.netloc == "127.0.0.1"  # default port omitted
    assert v4.effective_port == 443


def test_url_parse_returns_same_instance_for_url():
    u = URL.parse("http://example.com/")
    assert URL.parse(u) is u


@pytest.mark.parametrize(
    ("raw", "port"),
    [("http://h/", 80), ("https://h/", 443), ("ws://h/", 80), ("wss://h/", 443), ("http://h:81/", 81)],
)
def test_url_effective_port(raw, port):
    assert URL.parse(raw).effective_port == port


def test_url_effective_port_unknown_scheme():
    with pytest.raises(InvalidRequestError, match="unknown default port"):
        _ = URL.parse("ftp://example.com/").effective_port


def test_url_relative_and_target():
    rel = URL.parse("users/1")
    assert not rel.is_absolute
    assert rel.path == "users/1"
    assert URL.parse("http://h").path == "/"
    assert URL(scheme="http", host="h", path="").target == "/"
    assert URL.parse("http://h/p?a=1").target == "/p?a=1"


@pytest.mark.parametrize(
    ("base", "ref", "expected"),
    [
        ("http://h/a/b", "c", "http://h/a/c"),
        ("http://h/a/b", "/x?y=1", "http://h/x?y=1"),
        ("http://h/a/b", "../c", "http://h/c"),
        ("http://h/a/b", "https://other/z", "https://other/z"),
        ("http://h/a/b", "//cdn/z", "http://cdn/z"),
    ],
)
def test_url_join(base, ref, expected):
    assert str(URL.parse(base).join(ref)) == expected


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        (None, ""),
        ("?a=1&b=x y", "a=1&b=x%20y"),
        ({"a": 1, "b": True, "c": False, "d": None}, "a=1&b=true&c=false"),
        ({"k": ["x", 2, None]}, "k=x&k=2&k="),
        ([("a", "1"), ("a", "2")], "a=1&a=2"),
        ({"s": "a b&c"}, "s=a+b%26c"),
    ],
)
def test_encode_query(params, expected):
    assert encode_query(params) == expected


def test_with_query_merge_and_replace():
    u = URL.parse("http://h/p?x=1")
    assert URL.parse("http://h/p").with_query({"a": 1}).query == "a=1"
    assert u.with_query({"a": 1}).query == "x=1&a=1"
    assert u.with_query({"a": 1}, merge=False).query == "a=1"
    assert u.with_query({}) is u
    assert u.with_query(None) is u


def test_credentials_roundtrip_and_strip():
    u = URL.parse("http://user:pw@h:8080/p")
    assert (u.username, u.password) == ("user", "pw")
    assert str(u) == "http://user:pw@h:8080/p"
    bare = u.without_credentials()
    assert (bare.username, bare.password) == ("", "")
    assert str(bare) == "http://h:8080/p"
    assert bare.without_credentials() is bare
    assert str(URL.parse("http://onlyuser@h/")) == "http://onlyuser@h/"


def test_percent_encoded_credentials_are_decoded():
    u = URL.parse("http://user%40example.com:p%3Aw@h/")
    assert u.username == "user@example.com"
    assert u.password == "p:w"
    assert str(u) == "http://user%40example.com:p%3Aw@h/"


# ----------------------------------------------------------------- Headers


def test_headers_construction_variants():
    a = Headers({"A": "1", "B": 2})
    b = Headers([("a", "1"), ("b", "2")])
    c = Headers(a)
    assert a == b == c
    assert a == {"a": "1", "b": "2"}
    assert a != {"a": "1"}
    assert (a == 42) is False  # NotImplemented falls back to identity
    assert Headers() == {}
    c["A"] = "changed"
    assert a["a"] == "1"  # copy constructor did not alias


def test_headers_multi_value_semantics():
    h = Headers([("Set-Cookie", "a=1"), ("X", "y"), ("set-cookie", "b=2")])
    assert h["SET-COOKIE"] == "a=1"
    assert h.get_all("set-cookie") == ["a=1", "b=2"]
    assert len(h) == 2
    assert list(h) == ["Set-Cookie", "X"]
    h.add("X", "z")
    assert h.get_all("x") == ["y", "z"]
    assert h.multi_items()[-1] == ("X", "z")
    h["x"] = "only"
    assert h.get_all("X") == ["only"]
    assert repr(Headers([("A", "1")])) == "Headers([('A', '1')])"


def test_headers_delete_contains_get():
    h = Headers({"Content-Type": "text/plain"})
    assert "content-type" in h
    assert 1 not in h
    assert h.get("missing") is None
    assert h.get("missing", "d") == "d"
    del h["CONTENT-TYPE"]
    assert "content-type" not in h
    with pytest.raises(KeyError):
        del h["content-type"]
    with pytest.raises(KeyError):
        _ = h["content-type"]


def test_headers_setdefault_update_copy():
    h = Headers({"A": "1"})
    assert h.setdefault("a", "2") == "1"
    assert h.setdefault("B", "3") == "3"
    assert h["b"] == "3"
    h.update(Headers([("C", "4")]))
    h.update([("D", "5")])
    h.update({"a": "9"}, E="6")
    h.update()
    assert dict(h.items()) == {"B": "3", "C": "4", "D": "5", "a": "9", "E": "6"}
    cp = h.copy()
    cp["A"] = "x"
    assert h["a"] == "9"
    assert h.raw() is h._items
    with pytest.raises(TypeError):
        hash(h)


def test_headers_update_from_headers_keeps_repeated_fields():
    h = Headers([("Set-Cookie", "old=1"), ("X", "keep")])
    h.update(Headers([("set-cookie", "a=1"), ("Set-Cookie", "b=2")]))
    assert h.multi_items() == [("X", "keep"), ("set-cookie", "a=1"), ("Set-Cookie", "b=2")]
    h.update(h)  # updating from itself changes nothing
    assert h.get_all("set-cookie") == ["a=1", "b=2"] and h["x"] == "keep"


# --------------------------------------------------------- status and JSON


@pytest.mark.parametrize(("code", "phrase"), [(200, "OK"), (404, "Not Found"), (418, "I'm a Teapot"), (799, "")])
def test_reason_phrase(code, phrase):
    assert reason_phrase(code) == phrase


def test_json_module_helpers_and_codec_options():
    assert wjson.loads(wjson.dumps({"a": [1, 2]})) == {"a": [1, 2]}
    assert wjson.loads('{"x": null}') == {"x": None}
    assert wjson.default_codec.dumps({"b": 1}) == b'{"b":1}'
    sorted_codec = wjson.JSONCodec(option=wjson.nbjson.OPT_SORT_KEYS)
    assert sorted_codec.dumps({"b": 1, "a": 2}) == b'{"a":2,"b":1}'

    class Point:
        def __init__(self, x: int) -> None:
            self.x = x

    with_default = wjson.JSONCodec(default=lambda o: {"x": o.x})
    assert with_default.loads(with_default.dumps([Point(3)])) == [{"x": 3}]
    with pytest.raises(wjson.JSONEncodeError):
        wjson.dumps(Point(1))
    with pytest.raises(wjson.JSONDecodeError):
        wjson.loads(b"{nope")


# ---------------------------------------------------------- native errors


@pytest.mark.parametrize(
    ("kind", "detail", "message", "cls"),
    [
        (ErrorKind.TIMEOUT, ErrorDetail.CONNECT_TIMEOUT, "connect timeout", ConnectTimeout),
        # The sub-code decides, not the text ("connection" used to look like a connect timeout).
        (ErrorKind.TIMEOUT, ErrorDetail.POOL_TIMEOUT, "timed out waiting for a connection", PoolTimeout),
        (ErrorKind.TIMEOUT, ErrorDetail.WRITE_TIMEOUT, "write timeout", WriteTimeout),
        (ErrorKind.TIMEOUT, ErrorDetail.READ_TIMEOUT, "read timeout", ReadTimeout),
        (ErrorKind.TIMEOUT, ErrorDetail.NONE, "connect timed out", ReadTimeout),
        (ErrorKind.TIMEOUT, 999, "unknown detail", ReadTimeout),
        (ErrorKind.PROTOCOL, ErrorDetail.DECODING, "invalid zstd response body", DecodingError),
        (ErrorKind.PROTOCOL, ErrorDetail.NONE, "bad compressed data", ProtocolError),
        (ErrorKind.CONNECT, ErrorDetail.NONE, "refused", ConnectError),
        (ErrorKind.TLS, ErrorDetail.NONE, "handshake", TLSError),
        (ErrorKind.CLOSED, ErrorDetail.NONE, "eof", ConnectionClosedError),
        (ErrorKind.TOO_LARGE, ErrorDetail.NONE, "big", PayloadTooLargeError),
        (ErrorKind.CANCELLED, ErrorDetail.NONE, "cancelled", RequestCancelledError),
        (ErrorKind.INVALID, ErrorDetail.NONE, "bad", InvalidRequestError),
        (ErrorKind.PROXY, ErrorDetail.NONE, "proxy said no", ProxyError),
        (ErrorKind.INTERNAL, ErrorDetail.NONE, "oops", WirehawkError),
        (999, ErrorDetail.NONE, "unknown kind", WirehawkError),
    ],
)
def test_error_from_native(kind, detail, message, cls):
    err = error_from_native(int(kind), message, int(detail))
    assert type(err) is cls
    assert str(err) == message


def test_timeout_errors_are_builtin_timeouts():
    assert isinstance(error_from_native(ErrorKind.TIMEOUT, "x"), TimeoutError)


# -------------------------------------------------------------- TLSConfig


def test_tls_config_validation():
    with pytest.raises(ValueError, match="key_file given without cert_file"):
        TLSConfig(key_file="k.pem")
    with pytest.raises(ValueError, match="pkcs12_file or cert_file"):
        TLSConfig(pkcs12_file="id.p12", cert_file="c.pem")
    assert TLSConfig(key_file="k.pem", cert_data="PEM").has_identity
    assert not TLSConfig().has_identity


def test_tls_config_pkcs12_data_reaches_native():
    cfg = TLSConfig(pkcs12_data=b"\x30\x00", pkcs12_password="pw")
    assert cfg.has_identity
    native = cfg.to_native(server=False)
    assert native.pkcs12_password == "pw"
    assert native.server is False


def test_url_cache_skips_credentials_and_long_urls():
    from wirehawk.http import url as url_module

    url_module._parse_cached.cache_clear()
    URL.parse("http://user:secret@example.com/")
    URL.parse("http://example.com/" + "a" * url_module._CACHE_MAX_LENGTH)
    assert url_module._parse_cached.cache_info().currsize == 0
    first = URL.parse("http://example.com/short")
    assert URL.parse("http://example.com/short") is first
    assert url_module._parse_cached.cache_info().currsize == 1
    assert "encode_query" in url_module.__all__
