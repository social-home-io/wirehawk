"""Unit tests for the shared (core) building blocks: URL, Headers, status, JSON, errors, TLS config."""

from __future__ import annotations

import errno
import pickle

import pytest
import wirehawk.json as wjson
from wirehawk.exceptions import (
    BindError,
    ConnectError,
    ConnectionClosedError,
    ConnectTimeout,
    DecodingError,
    ErrorDetail,
    ErrorKind,
    InvalidRequestError,
    InvalidURL,
    PayloadTooLargeError,
    PoolTimeout,
    ProtocolError,
    ProxyError,
    ReadTimeout,
    RequestCancelledError,
    TLSError,
    TotalTimeout,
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
        " http://example.com/",  # WHATWG would trim; a client refuses
        "http://example.com/\n",
        "http://example.com/\x7f",
        "http://exa\x01mple.com/",
    ],
)
def test_url_rejects_controls_at_either_end_and_inside(raw):
    with pytest.raises(InvalidRequestError, match="whitespace or control"):
        URL.parse(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "http://exa$mple<.com/",  # forbidden host code point
        "http://[::1/",
        "http://1.2.3.4.5/",  # ends in a number: must be IPv4
        "http://256.0.0.1/",
        "http://0x100000000/",
        "http://example.123/",
        "http://a.0x/",
        "http://a%00b/",
        "http://\u0661.com/",  # IDNA: Arabic-Indic digit, bidi rule
        "http://a\u200cb\u00fc.example/",  # IDNA: ZWNJ outside its joining context
        "http://h:65536/",
        "http://",
        "http:///",
        "https://@/",
    ],
)
def test_url_rejects_what_browsers_reject(raw):
    with pytest.raises(InvalidRequestError, match="invalid URL"):
        URL.parse(raw)


def test_url_error_message_escapes_and_caps_the_input():
    with pytest.raises(InvalidRequestError) as exc:
        URL.parse("http://[" + "\u202e" * 1000)
    message = str(exc.value)
    assert "\\u202e" in message and "\u202e" not in message  # repr-escaped
    assert len(message) < 300 and message.endswith("...")


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("http://user:secret@host:99999/", "'http://***@host:99999/'"),
        ("http://user:secret@[::1/", "'http://***@[::1/'"),
        ("https:\\\\u:secret@h:0x/", "'https:\\\\\\\\***@h:0x/'"),
        ("ws:u:secret@h:99999/", "'ws:***@h:99999/'"),
        ("//u:secret@h:99999/", "'//***@h:99999/'"),
        ("http://a@b:secret@h:99999/", "'http://***@h:99999/'"),  # the last "@" ends the userinfo
        # an unencoded delimiter in the password broke the parse: still hidden
        ("https://admin:pa#secret@db.example:99999/", "'https://***@db.example:99999/'"),
        ("https://admin:pa/secret@db.example:99999/", "'https://***@db.example:99999/'"),
        ("https://admin:pa?secret@db.example:99999/", "'https://***@db.example:99999/'"),
        ("https://admin:pa\\secret@db.example:99999/", "'https://***@db.example:99999/'"),
    ],
)
def test_url_error_message_hides_the_userinfo(raw, shown):
    with pytest.raises(InvalidRequestError) as exc:
        URL.parse(raw)
    assert str(exc.value) == f"invalid URL: {shown}"
    assert "secret" not in str(exc.value)
    with pytest.raises(InvalidRequestError) as exc:
        URL.parse("http://h/").join(raw)
    assert "secret" not in str(exc.value)


def test_url_repr_hides_the_password_but_equality_uses_it():
    u = URL.parse("http://user:secret@h/")
    assert "secret" not in repr(u) and "user" not in repr(u)
    assert u.username == "user"
    assert u.password == "secret"
    assert u != u.without_credentials() and u != URL.parse("http://user:other@h/")
    assert u == URL.parse("http://user:secret@h/")


#: Host characters the native pool accepts (wh::valid_authority, RFC 3986 reg-name / IP literal).
_POOL_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~%:[]!$&'()*+,;=")


@pytest.mark.parametrize("ch", [chr(c) for c in range(0x21, 0x7F)] + ["%22", "%60", "%7B", "%7D"])
def test_url_parse_accepts_only_hosts_the_pool_accepts(ch):
    """URL.parse refuses the host characters WHATWG allows but the connection pool refuses (" ` { })."""
    for raw in (f"http://a{ch}b/", f"wss://a{ch}b/"):
        try:
            u = URL.parse(raw)
        except InvalidRequestError:
            continue
        assert set(u.netloc) <= _POOL_HOST_CHARS, (raw, u.host)


@pytest.mark.parametrize("host", ['a"b', "a`b", "a{b", "a}b", "a%7Bb"])
def test_url_refuses_hosts_the_pool_refuses(host):
    with pytest.raises(InvalidRequestError, match="invalid host name"):
        URL.parse(f"http://{host}/")
    with pytest.raises(InvalidRequestError, match="invalid host name"):
        URL.parse("http://h/").join(f"//{host}/x")  # a redirect to it fails as the request would


# WHATWG URL Standard expectations (web-platform-tests style): what a browser's
# URL object holds for the input. Columns: input, host, port, path, query, fragment.
WHATWG_CASES = [
    # IPv4: every legacy form is canonicalised to dotted-quad decimal
    ("http://127.1/", "127.0.0.1", None, "/", "", ""),
    ("http://1.2.3/", "1.2.0.3", None, "/", "", ""),
    ("http://2130706433/", "127.0.0.1", None, "/", "", ""),
    ("http://0x7f.0.0.1/", "127.0.0.1", None, "/", "", ""),
    ("http://0177.0.0.1/", "127.0.0.1", None, "/", "", ""),
    ("http://01.2.3.4/", "1.2.3.4", None, "/", "", ""),
    ("http://127.0.0.1./", "127.0.0.1", None, "/", "", ""),
    ("http://0.1/", "0.0.0.1", None, "/", "", ""),
    ("http://a.0xg/", "a.0xg", None, "/", "", ""),
    ("http://1e3.example/", "1e3.example", None, "/", "", ""),
    # IPv6: compressed, lower-case, stored without brackets
    ("http://[2001:DB8:0:0:0::1]/", "2001:db8::1", None, "/", "", ""),
    ("http://[::ffff:127.0.0.1]:8080/", "::ffff:7f00:1", 8080, "/", "", ""),
    ("http://[0:0::1]/", "::1", None, "/", "", ""),
    # Host names: lower case, percent-decoded, IDNA UTS 46 (nontransitional)
    ("HTTP://EXAMPLE.com./", "example.com.", None, "/", "", ""),
    ("http://%41.com/", "a.com", None, "/", "", ""),
    ("http://a%2eb/", "a.b", None, "/", "", ""),
    ("http://\uff21.example/", "a.example", None, "/", "", ""),  # full-width A
    ("http://a\u00ad.example/", "a.example", None, "/", "", ""),  # soft hyphen is ignored
    ("http://b\u00fccher.DE/", "xn--bcher-kva.de", None, "/", "", ""),
    ("http://stra\u00dfe.example/", "xn--strae-oqa.example", None, "/", "", ""),  # not "strasse"
    ("http://STRA\u1e9eE.example/", "xn--strae-oqa.example", None, "/", "", ""),
    ("http://\u03c3\u03bf\u03c6\u03bf\u03c2.example/", "xn--0xaajbq.example", None, "/", "", ""),  # final sigma kept
    ("http://\U0001f4a9.la/", "xn--ls8h.la", None, "/", "", ""),
    ("http://" + "\u00fc" * 70 + ".com/", "xn--tda" + "a" * 69 + ".com", None, "/", "", ""),  # no DNS length check
    ("http://a..b.example/", "a..b.example", None, "/", "", ""),  # empty labels are kept
    ("http://.a.example/", ".a.example", None, "/", "", ""),
    # Backslash is "/" in special URLs (authority and path), literal in query and fragment
    ("http://evil.example\\@good.example/", "evil.example", None, "/@good.example/", "", ""),
    ("http://good.example\\evil.example/", "good.example", None, "/evil.example/", "", ""),
    ("https:\\\\h\\a\\b", "h", None, "/a/b", "", ""),
    ("http://h.example/p?q=a\\b#f\\g", "h.example", None, "/p", "q=a\\b", "f\\g"),
    # Missing or extra slashes after a special scheme
    ("http:h/x", "h", None, "/x", "", ""),
    ("http:/h/x", "h", None, "/x", "", ""),
    ("http:////h/x", "h", None, "/x", "", ""),
    # Ports: the scheme's default is dropped, leading zeros are not significant
    ("http://h:80/", "h", None, "/", "", ""),
    ("https://h:0443/", "h", None, "/", "", ""),
    ("ws://h:80/", "h", None, "/", "", ""),
    ("wss://h:443/", "h", None, "/", "", ""),
    ("https://h:80/", "h", 80, "/", "", ""),
    ("http://h:/", "h", None, "/", "", ""),
    # Paths: dot segments (also percent-encoded ones) are resolved
    ("http://h/a/./b/../c", "h", None, "/a/c", "", ""),
    ("http://h/a/b/%2e%2E/c", "h", None, "/a/c", "", ""),
    ("http://h/../../x", "h", None, "/x", "", ""),
    ("http://h", "h", None, "/", "", ""),
    # Percent-encoding sets differ per component; existing escapes are kept
    ('http://h/"<>`{}|^', "h", None, "/%22%3C%3E%60%7B%7D|%5E", "", ""),
    ("http://h/?\"<>`'", "h", None, "/", "%22%3C%3E`%27", ""),
    ('http://h/#"<>`', "h", None, "/", "", "%22%3C%3E%60"),
    ("http://h/%zz?%zz", "h", None, "/%zz", "%zz", ""),
    ("http://h/\u00e4?\u00fc#\u00f6", "h", None, "/%C3%A4", "%C3%BC", "%C3%B6"),
    ("http://h/?", "h", None, "/", "", ""),
    ("http://h/#", "h", None, "/", "", ""),
]


@pytest.mark.parametrize(("raw", "host", "port", "path", "query", "fragment"), WHATWG_CASES)
def test_url_parses_like_a_browser(raw, host, port, path, query, fragment):
    u = URL.parse(raw)
    assert (u.host, u.port, u.path, u.query, u.fragment) == (host, port, path, query, fragment)
    assert u.is_absolute
    assert URL._parse(str(u)) == u  # the serialisation parses back to the same URL


@pytest.mark.parametrize(
    ("raw", "username", "password", "serialised"),
    [
        ("http://u:@h/", "u", "", "http://u@h/"),
        ("http://:p@h/", "", "p", "http://:p@h/"),
        ("http://u\u00fc:p%20w@h/", "u\u00fc", "p w", "http://u%C3%BC:p%20w@h/"),
        ("http://a@b@h/", "a@b", "", "http://a%40b@h/"),  # the last "@" ends the userinfo
    ],
)
def test_url_userinfo_is_decoded(raw, username, password, serialised):
    u = URL.parse(raw)
    assert (u.host, u.username, u.password, str(u)) == ("h", username, password, serialised)


@pytest.mark.parametrize(
    ("raw", "scheme", "host", "path"),
    [
        ("ftp://x:21/", "ftp", "x", "/"),
        ("file:///etc/hosts", "file", "", "/etc/hosts"),
        ("mailto:a@b", "mailto", "", "a@b"),
    ],
)
def test_url_other_schemes_parse_but_are_not_absolute_network_urls(raw, scheme, host, path):
    u = URL.parse(raw)
    assert (u.scheme, u.host, u.path, u.port) == (scheme, host, path, None)
    assert str(u) == raw.replace(":21", "")


STRICT_REFUSED = [
    ("http://ex.com\\@evil.com/", "invalid-reverse-solidus"),
    ("http:\\\\ex.com/", "invalid-reverse-solidus"),
    ("http://\\/user:pw@example.com:6379/", "invalid-reverse-solidus"),
    ("http://ex.com/a\\b", "invalid-reverse-solidus"),
    ("http:ex.com/a", "special-scheme-missing-following-solidus"),
    ("http:/ex.com/a", "special-scheme-missing-following-solidus"),
    ("http:///ex.com/a", "special-scheme-missing-following-solidus"),
    ("http:", "special-scheme-missing-following-solidus"),
    ("http://@ex.com/", "invalid-credentials"),
    ("http://:@ex.com/", "invalid-credentials"),
    ("http://user:secret@ex.com/", "invalid-credentials"),
    ("http://a@b:secret@ex.com?x", "invalid-credentials"),
    ("http://", "host-missing"),
    ("http://?q", "host-missing"),
    ("http://:80/", "host-missing"),
    ("http://ex.com:0443/", "port-not-canonical"),
    ("http://ex.com:00/", "port-not-canonical"),
    ("http://ex.com:/", "port-not-canonical"),
    ("http://ex.com:" + "0" * 10_000 + "80/", "port-not-canonical"),
    ("http://ex.com:65536/", "port-out-of-range"),
    ("http://ex.com:" + "9" * 10_000 + "/", "port-out-of-range"),
    ("http://ex.com:8x/", "port-invalid"),
    ("http://ex.com:-1/", "port-invalid"),
    ("http://ex.com:80:81/", "port-invalid"),
    ("http://ex.com:\u0668\u0660/", "port-invalid"),  # str.isdigit() digits
    ("/path", "missing-scheme-non-relative-URL"),
    ("//ex.com/", "missing-scheme-non-relative-URL"),
    ("ex.com", "missing-scheme-non-relative-URL"),
    ("", "missing-scheme-non-relative-URL"),
    ("ex.com:80/", "unsupported-scheme"),
    ("ftp://ex.com/", "unsupported-scheme"),
    ("file:///etc/passwd", "unsupported-scheme"),
    ("http://ex.com/%2e%2e/x", "percent-encoded-dot-segment"),
    ("http://ex.com/a/.%2E", "percent-encoded-dot-segment"),
    ("http://ex.com/a/%2e?q", "percent-encoded-dot-segment"),
    ("http://ex.com/%2e#f", "percent-encoded-dot-segment"),
    (" http://ex.com/", "invalid-URL-unit"),
    ("http://ex.com/\n", "invalid-URL-unit"),
    ("http://ex\t.com/", "invalid-URL-unit"),
    ("http://ex.com/a b", "invalid-URL-unit"),
    ("http://ex.com/?a\tb", "invalid-URL-unit"),
    ("http://ex.com/#a\x7f", "invalid-URL-unit"),
    ("http://ex.com/\ud800", "invalid-URL-unit"),
    ("http://ex.com/?\udfff", "invalid-URL-unit"),
    ("http://\ud800.com/", "invalid-URL-unit"),
    # What is accepted after the host hides nothing before or beside it.
    ("http://ex.com\\@evil.com/a|b", "invalid-reverse-solidus"),
    ("http://a|b@ex.com/", "invalid-credentials"),
    ("http://ex.com:080/a|b", "port-not-canonical"),
    ("http://256.0.0.1/a|b", "host-invalid"),
    ("http://0x7f.1/a|b?x[]=100%", "host-not-canonical"),
    ("http://0x7f.1/%2e%2e/x", "host-not-canonical"),
    ("http://ex.com/a|b/%2e%2e/%", "percent-encoded-dot-segment"),
    ("http://a|b/", "host-invalid"),
    ("http://ex%.com/", "host-invalid"),
    ("http://a[]b/", "host-invalid"),
    ("http://[::1/", "host-invalid"),
    ("http://[::1]x/", "host-invalid"),
    ("http://[fe80::1%25eth0]/", "host-invalid"),
    ("http://ex<.com/", "host-invalid"),
    ("http://e`x.com/", "host-invalid"),
    ("http://256.0.0.1/", "host-invalid"),
    ("http://%65x.com/", "host-not-canonical"),
    ("http://127.1/", "host-not-canonical"),
    ("http://127.0.0.1./", "host-not-canonical"),
    ("http://0x7f.0.0.1/", "host-not-canonical"),
    ("http://0177.0.0.1/", "host-not-canonical"),
    ("http://2130706433/", "host-not-canonical"),
    ("http://\uff45x.com/", "host-not-canonical"),  # full-width "e"
    ("http://\uff11\uff12\uff17.0.0.1/", "host-not-canonical"),
    ("http://ex\u3002com/", "host-not-canonical"),  # ideographic full stop
    ("http://e\u00adx.com/", "host-not-canonical"),  # soft hyphen
    ("http://b\u00fc\u00adcher.de/", "host-not-canonical"),
    ("http://\u212a.com/", "host-not-canonical"),  # Kelvin sign
]


@pytest.mark.parametrize(("raw", "error"), STRICT_REFUSED, ids=lambda v: ascii(v)[:40])
def test_url_strict_refuses_an_ambiguous_destination(raw, error):
    with pytest.raises(InvalidURL) as exc:
        URL.parse(raw, strict=True)
    assert exc.value.error == error
    assert f"({error})" in str(exc.value) and "secret" not in str(exc.value)


@pytest.mark.parametrize(
    ("raw", "text"),
    [
        ("http://ex.com", "http://ex.com/"),
        ("HTTPS://Ex.COM:443/A?q=1#f", "https://ex.com/A?q=1#f"),
        ("ws://ex.com:0/", "ws://ex.com:0/"),
        ("wss://ex.com.:8443?q", "wss://ex.com.:8443/?q"),
        ("http://ex.com:65535/", "http://ex.com:65535/"),
        ("http://127.0.0.1/", "http://127.0.0.1/"),
        ("http://[2001:DB8:0:0::1]:81/", "http://[2001:db8::1]:81/"),
        ("http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/"),
        ("http://B\u00dcCHER.example/\u00e4", "http://xn--bcher-kva.example/%C3%A4"),
        ("http://bu\u0308cher.example/", "http://xn--bcher-kva.example/"),  # NFD
        ("http://XN--BCHER-KVA.example/", "http://xn--bcher-kva.example/"),
        ("http://stra\u00dfe.example/", "http://xn--strae-oqa.example/"),
        ("http://\u0391\u03a3.example/", "http://xn--mxa0b.example/"),  # capital sigma at the end
        ("http://ex.com/?#", "http://ex.com/"),
        ("http://ex.com?a='x'#\u00e9", "http://ex.com/?a=%27x%27#%C3%A9"),
        ("http://ex.com/a/../b/./c", "http://ex.com/b/c"),  # plain dot segments are no repair
        ("http://ex.com/a?x[]=1&y=a|b", "http://ex.com/a?x[]=1&y=a|b"),
        ("http://ex.com/[a]|100%?u=100%&v=%zz#%", "http://ex.com/[a]|100%?u=100%&v=%zz#%"),
        ('http://ex.com/<{^`"}>?<`">', "http://ex.com/%3C%7B%5E%60%22%7D%3E?%3C`%22%3E"),
        ("http://ex.com/?a=\\b#c\\d#e", "http://ex.com/?a=\\b#c\\d#e"),
        ("http://ex.com?[@evil.com/\\..", "http://ex.com/?[@evil.com/\\.."),
        ("http://ex.com/%%2e/\x85\ufdd0\U0001ffff", "http://ex.com/%%2e/%C2%85%EF%B7%90%F0%9F%BF%BF"),
        ("http://ex.com/a%2e%2e/..%2f/...", "http://ex.com/a%2e%2e/..%2f/..."),
        ("http://ex.com/@x:y//z?u=http://h/%2e%2e/&e=@#%2e/?", "http://ex.com/@x:y//z?u=http://h/%2e%2e/&e=@#%2e/?"),
    ],
)
def test_url_strict_returns_the_url_the_client_requests(raw, text):
    u = URL.parse(raw, strict=True)
    assert u == URL.parse(raw) == URL.parse(raw, strict=False)
    assert str(u) == text
    assert URL.parse(text, strict=True) == u


def test_url_strict_needs_text():
    repaired = URL.parse("http://ex.com\\@evil.com/")
    assert URL.parse(repaired) is repaired
    with pytest.raises(TypeError, match="needs the URL's text"):
        URL.parse(repaired, strict=True)  # type: ignore[call-overload]


def test_url_strict_does_not_use_the_cache():
    raw = "http://cached.example/%2e%2e/x"
    assert URL.parse(raw) is URL.parse(raw)
    with pytest.raises(InvalidURL):
        URL.parse(raw, strict=True)
    peer = "http://peer.example/uncached"
    assert URL.parse(peer, strict=True) is not URL.parse(peer, strict=True)


@pytest.mark.parametrize("raw", ["http://h:99999/", "http://h/ x", "http://a{b/"])
def test_url_errors_are_invalid_url(raw):
    for parse in (URL.parse, URL.parse("http://base/").join):
        with pytest.raises(InvalidURL) as exc:
            parse(raw)
        assert exc.value.error is None
    copy = pickle.loads(pickle.dumps(InvalidURL("m", error="host-missing")))
    assert (str(copy), copy.error) == ("m", "host-missing")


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
    assert str(URL(scheme="http", host="h", path="x")) == "http://h/x"
    assert URL.parse("http://h/p?a=1").target == "/p?a=1"


@pytest.mark.parametrize(
    ("raw", "host", "path", "query", "fragment", "serialised"),
    [
        ("users/1", "", "users/1", "", "", "users/1"),
        ("a b/../c", None, None, None, None, None),  # whitespace: refused
        ("../c?x=\u00fc", "", "../c", "x=%C3%BC", "", "../c?x=%C3%BC"),  # resolved by join, against its base
        ("x/..//evil", "", "x/..//evil", "", "", "x/..//evil"),  # stays path-relative
        ("/x?y=1#f", "", "/x", "y=1", "f", "/x?y=1#f"),
        ("?q=1", "", "", "q=1", "", "?q=1"),
        ("#frag", "", "", "", "frag", "#frag"),
        ("", "", "", "", "", ""),
        ("//cdn.example/z", "cdn.example", "/z", "", "", "//cdn.example/z"),  # scheme-relative
        ("/\\cdn.example/z", "cdn.example", "/z", "", "", "//cdn.example/z"),
        ("\\\\cdn.example/z", "cdn.example", "/z", "", "", "//cdn.example/z"),
    ],
)
def test_url_relative_references(raw, host, path, query, fragment, serialised):
    if host is None:
        with pytest.raises(InvalidRequestError, match="whitespace"):
            URL.parse(raw)
        return
    u = URL.parse(raw)
    assert not u.is_absolute and u.scheme == ""
    assert (u.host, u.path, u.query, u.fragment, str(u)) == (host, path, query, fragment, serialised)


@pytest.mark.parametrize(
    ("base", "ref", "expected"),
    [
        ("http://h/a/b", "c", "http://h/a/c"),
        ("http://h/a/b", "/x?y=1", "http://h/x?y=1"),
        ("http://h/a/b", "../c", "http://h/c"),
        ("http://h/a/b", "../../../c", "http://h/c"),
        ("http://h/a/b", "https://other/z", "https://other/z"),
        ("http://h/a/b", "//cdn/z", "http://cdn/z"),
        ("https://h/a/b", "\\\\cdn\\z", "https://cdn/z"),  # browsers: scheme-relative
        ("http://h/a/b", "/\\evil.example/", "http://evil.example/"),
        ("http://h/a/b?q", "?r", "http://h/a/b?r"),
        ("http://h/a/b?q", "#f", "http://h/a/b?q#f"),
        ("http://h/a/b", "", "http://h/a/b"),
        ("http://h:8080/a", "b", "http://h:8080/b"),
        ("http://h/a", "http:x", "http://h/x"),  # same special scheme, no slashes: relative
        ("http://h/a", "https:x", "https://x/"),
        ("http://h/a", "HTTPS://\u00fc.example:443/", "https://xn--tda.example/"),
        ("http://u:p@h/a", "b", "http://u:p@h/b"),
    ],
)
def test_url_join(base, ref, expected):
    assert str(URL.parse(base).join(ref)) == expected


def test_url_join_refuses_controls_and_invalid_references():
    base = URL.parse("http://h/a")
    with pytest.raises(InvalidRequestError, match="whitespace or control"):
        base.join("/x\r\nInjected: 1")
    with pytest.raises(InvalidRequestError, match="invalid URL"):
        base.join("http://[::1/")
    with pytest.raises(InvalidRequestError, match="invalid URL"):
        URL.parse("users/1").join("x")  # a relative URL is no base


def test_url_join_is_not_cached():
    from wirehawk.http.url import _parse_cached

    base = URL._parse("http://h/a")
    before = _parse_cached.cache_info()
    assert str(base.join("/uncached-redirect-target")) == "http://h/uncached-redirect-target"
    assert _parse_cached.cache_info() == before  # a Location never reaches the cache


@pytest.mark.parametrize(
    ("authority", "target", "host", "port", "path", "query"),
    [
        ("h:8080", "//evil/x", "h", 8080, "//evil/x", ""),
        # path and query as sent (routing sees them so): no dot-segment or backslash normalisation
        ("h", "/\\evil/x", "h", None, "/\\evil/x", ""),
        ("h:80", "/a/./b/../c?d=%C3%BC", "h", None, "/a/./b/../c", "d=%C3%BC"),
        ("h", "/admin/%2e%2e/public", "h", None, "/admin/%2e%2e/public", ""),
        ("h", "/admin\\..\\public", "h", None, "/admin\\..\\public", ""),
        ("h", "/\u00c3\u00a9?\u00c3\u00a9", "h", None, "/%C3%A9", "%C3%A9"),  # UTF-8 bytes (as Latin-1): encoded once
        ("h", "/\u00e9", "h", None, "/%E9", ""),  # a byte that is no UTF-8
        ("h", "/a#b?c#d", "h", None, "/a%23b", "c%23d"),  # "#" is no fragment in a target
        ("h", "/?", "h", None, "/", ""),
        ("h", "*", "h", None, "*", ""),  # asterisk-form
        ("", "/x?y", "", None, "/x", "y"),  # HTTP/1.0 without Host
        ("XN--BCHER-KVA.de", "/", "xn--bcher-kva.de", None, "/", ""),
        ("[::1]:81", "/", "::1", 81, "/", ""),
        ("h:", "/", "h", None, "/", ""),  # empty port
        ("h:80", "/", "h", None, "/", ""),  # default port
        ("example.com.", "/", "example.com.", None, "/", ""),
        ("127.0.0.1:8080", "/", "127.0.0.1", 8080, "/", ""),
    ],
)
def test_url_for_request_takes_the_host_from_the_authority_only(authority, target, host, port, path, query):
    u = URL._for_request("http", authority, target)
    assert (u.scheme, u.host, u.port, u.path, u.query) == ("http", host, port, path, query)


@pytest.mark.parametrize(
    "ref",
    ["../x", "../../x?q#f", "./x", ".", "..", "x/..//evil", "x/../../y", "%2e%2e/x", "a\\..\\b", "1:x", "?q", "#f"],
)
@pytest.mark.parametrize("base", ["http://h/a/b/c", "http://h/", "https://h/a/", "foo://h/a/b"])
def test_url_relative_reference_joins_as_its_string(base, ref):
    """L1: a parsed relative URL keeps what its base resolves (leading dot segments)."""
    u = URL.parse(ref)
    assert not u.is_absolute and u.host == ""
    assert URL.parse(base).join(u) == URL.parse(base).join(ref)


@pytest.mark.parametrize("raw", ["http:", "http:?q", "https:#f", "HTTP:", "ws:"])
def test_url_scheme_without_host_is_not_a_relative_reference(raw):
    """L2: a special scheme that does not parse is refused, not read against the placeholder base."""
    with pytest.raises(InvalidRequestError, match="invalid URL"):
        URL.parse(raw)


# A URL without an authority must not serialise into one that has one.
@pytest.mark.parametrize(
    ("url", "serialised"),
    [
        (URL(path="//evil.example/x"), "/.//evil.example/x"),
        (URL(path="/\\evil.example/x"), "/./\\evil.example/x"),
        (URL(path="\\\\evil.example/x"), "/.\\\\evil.example/x"),
        (URL(path="//evil.example/x", query="q", fragment="f"), "/.//evil.example/x?q#f"),
        (URL(scheme="foo", path="//x"), "foo:/.//x"),
        (URL(scheme="foo", path="/x"), "foo:/x"),
        (URL(scheme="mailto", path="a@b"), "mailto:a@b"),
    ],
)
def test_url_without_authority_never_serialises_one(url, serialised):
    assert str(url) == serialised
    assert URL._parse(serialised).host == ""


@pytest.mark.parametrize(
    "raw",
    [
        "/a/..//evil.com/x",
        "/.//evil.com/x",
        "/x?y#z",
        "?q=1",
        "#f",
        "foo:/.//x",
        "foo:/a/..//x",
        "foo:/x",
        "mailto:a@b",
        "//cdn.example/z",
    ],
)
def test_url_relative_and_hostless_round_trip(raw):
    u = URL._parse(raw)
    assert URL._parse(str(u)) == u
    base = URL.parse("http://h/a/b")
    assert base.join(u) == base.join(raw)  # a URL object joins as its string does


@pytest.mark.parametrize("target", ["//evil.example/x", "/\\evil.example/x", "/evil.example/x", "/"])
def test_url_for_request_without_host_never_serialises_a_host_from_the_path(target):
    """Special URLs cannot be written without a host; the path must not become one."""
    u = URL._for_request("http", "", target)
    assert u.host == ""
    assert str(u).startswith("http:/./")
    assert URL._parse(str(u)).host == "."  # not evil.example


@pytest.mark.parametrize(
    ("authority", "target", "match"),
    [
        ("evil@h", "/", "authority"),
        ("h/x", "/", "authority"),
        ("h\\x", "/", "authority"),
        ("h", "\\\\evil/x", "request target"),
        ("h", "evil/x", "request target"),
        # the engine rewrites http(s) absolute-form and refuses any other form
        ("h", "http://evil/z?q", "request target"),
        ("h", "x://evil.example/admin/a/b", "request target"),
        ("h", "", "request target"),
        ("h", "/a b", "whitespace"),
        ("h", "/\u0100", "request target"),  # not a byte: the engine passes Latin-1
        ("h:99999", "/", "invalid URL"),
        ("a:b", "/", "invalid URL"),
        ("1.2.3.4.5", "/", "invalid URL"),
        # a Host the parser would rewrite names another host than the peer wrote
        ("%65vil.example", "/", "not canonical"),
        ("0x7f.1", "/", "not canonical"),
        ("1", "/", "not canonical"),
        ("127.1:8080", "/", "not canonical"),
        ("[0:0::1", "/", "invalid URL"),
        ("\u212a.com", "/", "not canonical"),  # Kelvin sign: str.lower() maps it to "k"
        ("h:81x", "/", "invalid URL"),
        ("b\u00fccher.de", "/", "not canonical"),
    ],
)
def test_url_for_request_refuses_bad_authorities_and_targets(authority, target, match):
    with pytest.raises(InvalidRequestError, match=match):
        URL._for_request("http", authority, target)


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
        (ErrorKind.TIMEOUT, ErrorDetail.TOTAL_TIMEOUT, "total timeout", TotalTimeout),
        (ErrorKind.TIMEOUT, ErrorDetail.NONE, "connect timed out", ReadTimeout),
        (ErrorKind.TIMEOUT, 999, "unknown detail", ReadTimeout),
        (ErrorKind.PROTOCOL, ErrorDetail.DECODING, "invalid zstd response body", DecodingError),
        (ErrorKind.PROTOCOL, ErrorDetail.NONE, "bad compressed data", ProtocolError),
        (ErrorKind.CONNECT, ErrorDetail.NONE, "refused", ConnectError),
        (ErrorKind.CONNECT, ErrorDetail.RESOLVE, "cannot resolve nowhere.invalid", ConnectError),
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


def test_native_os_error_keeps_errno():
    err = error_from_native(int(ErrorKind.BIND), "bind h:1: in use", 0, errno.EADDRINUSE)
    assert type(err) is BindError
    assert isinstance(err, OSError)
    assert (err.errno, err.strerror) == (errno.EADDRINUSE, "bind h:1: in use")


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


@pytest.mark.parametrize(
    ("authority", "host", "port"),
    [
        ("[0:0::1]", "::1", None),
        ("[::FFFF:1.2.3.4]:8080", "::ffff:102:304", 8080),
        ("[0:0:0:0:0:0:0:1]:", "::1", None),
        ("h:080", "h", None),
        ("H:8080", "h", 8080),
    ],
)
def test_url_for_request_accepts_equivalent_ipv6_and_port_spellings(authority, host, port):
    u = URL._for_request("http", authority, "/x")
    assert (u.host, u.port, u.path) == (host, port, "/x")


_JOIN_REFS = [
    *("//h2:80/x", "//h2:443/x", "//h2:0080/x", "//h2/x", "//h2:8080/x?q#f", "//[::1]:80/x", "//u:p@h2:80/x"),
    *("\\\\h2:80\\x", "/\\h2:80/x", "\\/h2:80/x", "//h2:80", "//h2:80?q"),
    *("https:x", "https:/x", "https:\\x", "https:x?q#f", "HTTPS:x", "http:x", "http:/x", "http:\\x", "Http:x"),
    *("https://x", "https:/\\x", "https:\\\\x", "http://x:80/y", "https://x:443/y", "ws:x", "wss:/x", "ftp:x"),
    *("file:x", "file:/x", "file:///x", "foo:x", "foo://x/y", "mailto:a@b"),
    *("x", "./x", "../x", "../../x?q#f", ".", "..", "", "?q", "#f", "/x", "/x/../y", "%2e%2e/x", "a\\..\\b", "1:x"),
]
_JOIN_BASES = [
    "https://h/api/v1/",
    "http://h/api/v1/",
    "https://h:8443/a/b?q#f",
    "http://h:8080/a/b",
    "http://h:443/a",
    "https://h:80/a",
    "http://u:p@[::1]/a/",
]


@pytest.mark.parametrize("ref", _JOIN_REFS)
def test_url_object_joins_as_its_text(ref):
    """URL.parse(s) joins as s does against every base, also where s depends on the base."""
    parsed = URL.parse(ref)
    for base in map(URL.parse, _JOIN_BASES):
        want = base.join(ref)
        got = base.join(parsed)
        assert (str(got), got) == (str(want), want), (str(base), ref)
        assert base.join(URL._parse(ref)) == want  # uncached parse too


@pytest.mark.parametrize(
    ("ref", "serialised", "port"),
    [
        ("//h2:80/x", "//h2:80/x", 80),
        ("//h2:0080/x", "//h2:80/x", 80),
        ("//h2:443/x", "//h2:443/x", 443),
        ("//h2/x", "//h2/x", None),
        ("\\\\h2:80\\x", "//h2:80/x", 80),
    ],
)
def test_url_scheme_relative_keeps_an_explicit_port(ref, serialised, port):
    """No scheme, so no default port: ":80" is not dropped (an https base keeps it)."""
    u = URL.parse(ref)
    assert (str(u), u.port) == (serialised, port)
    derived = u.with_query("a=1")  # a derived URL joins as its str(), which keeps the port
    for base in (URL.parse("https://h/"), URL.parse("http://h/")):
        assert str(base.join(derived)) == str(base.join(serialised + "?a=1"))
    assert str(URL.parse("https://h/").join(derived)).startswith("https://h2:80/" if port == 80 else "https://h2/")


def test_url_parsed_from_base_dependent_text_is_still_absolute():
    """On its own, "https:x" is https://x/ (WHATWG); only a join reads it against the base."""
    u = URL.parse("https:x")
    assert (u.is_absolute, str(u)) == (True, "https://x/")
    assert u == URL.parse("https://x/")
    assert str(URL.parse("https://h/api/").join(u)) == "https://h/api/x"
    assert str(URL.parse("http://h/api/").join(u)) == "https://x/"  # another scheme: absolute
    assert str(URL.parse("https://h/api/").join(u.with_query("a"))) == "https://x/?a"  # derived: as str()


@pytest.mark.parametrize(
    ("authority", "serialised"),
    [("h", "http://h"), ("h:81", "http://h:81"), ("[::1]", "http://[::1]"), ("", "http:/./")],
)
def test_url_for_asterisk_form_serialises_the_origin(authority, serialised):
    """OPTIONS *: path "*" (routing sees "*"), str() is the target URI, the origin with an empty path (RFC 9112 3.3)."""
    u = URL._for_request("http", authority, "*")
    assert (u.path, u.target, str(u)) == ("*", "*", serialised)


@pytest.mark.parametrize(
    ("url", "serialised"),
    [
        (URL(path="*"), "*"),
        (URL(scheme="foo", path="*"), "foo:*"),
        (URL(scheme="https", host="h", path="/*"), "https://h/*"),
    ],
)
def test_url_asterisk_path_is_only_special_for_special_schemes(url, serialised):
    assert str(url) == serialised


UPDATES: list[list[tuple[str, str]]] = [
    [],
    [("X-New", "1")],
    [("accept", "text/plain"), ("X-New", "1")],
    [("X-New", "1"), ("Y", "2"), ("x-new", "3")],  # the last one wins, in its place
    [("X-New", "1"), ("x-new", "2"), ("Y", "3"), ("ACCEPT", "a"), ("Accept", "b")],
    [("Set-Cookie", "c=3")],  # replaces both
]


@pytest.mark.parametrize("fields", UPDATES)
@pytest.mark.parametrize("form", [list, dict, iter])
def test_update_is_the_same_as_setting_each_field(fields, form):
    base = [("Accept", "*/*"), ("Set-Cookie", "a=1"), ("Host", "h"), ("set-cookie", "b=2")]
    expected, updated = Headers(base), Headers(base)
    for name, value in dict(fields).items() if form is dict else fields:
        expected[name] = value
    updated.update(form(fields))
    assert updated.raw() == expected.raw()


def test_update_converts_values_and_changes_nothing_if_it_fails():
    headers = Headers({"A": "1"})
    headers.update({"B": 2}, C="3")  # type: ignore[dict-item]
    assert headers.raw() == [("A", "1"), ("B", "2"), ("C", "3")]
    with pytest.raises(ValueError):
        headers.update([("A", "9"), ("too", "many", "values")])  # type: ignore[list-item]
    assert headers.raw() == [("A", "1"), ("B", "2"), ("C", "3")]
