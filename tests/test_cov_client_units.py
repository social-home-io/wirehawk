"""Sans-I/O client pieces: cookie jar, auth flows, body encoding, config and option resolution."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import io
import re
import threading
import time
from email.utils import formatdate
from pathlib import Path
from types import SimpleNamespace

import pytest
import wirehawk
import wirehawk.client
from wirehawk.client import (
    USE_CLIENT_DEFAULT,
    AsyncClient,
    BasicAuth,
    ClientConfig,
    Cookie,
    CookieJar,
    DigestAuth,
    FunctionAuth,
    ProxyConfig,
    RedirectConfig,
    RedirectZones,
    Request,
    RequestKwargs,
    SyncClient,
    Timeout,
)
from wirehawk.client._pool import PoolGroup
from wirehawk.client.auth import Auth, NoAuth
from wirehawk.client.config import resolve_config
from wirehawk.client.encoding import FileField, RequestBodyEncoder
from wirehawk.exceptions import InvalidRequestError
from wirehawk.http import URL, Address, Headers, http_version_label
from wirehawk.json import default_codec
from wirehawk.tls import TLSConfig

# ================================================================== cookies


def U(s: str) -> URL:
    return URL.parse(s)


def jar_with(url: str, *headers: str) -> CookieJar:
    jar = CookieJar()
    jar.extract(U(url), list(headers))
    return jar


@pytest.mark.parametrize(
    ("origin", "header", "stored"),
    [
        ("http://a.example.com/", "k=v", True),
        ("http://a.example.com/", "k=v; Domain=example.com", True),
        ("http://a.example.com/", "k=v; Domain=.EXAMPLE.com", True),
        ("http://a.example.com/", "k=v; Domain=other.com", False),  # foreign domain
        ("http://a.example.com/", "k=v; Domain=com", False),  # top-level
        ("http://a.example.co.uk/", "k=v; Domain=co.uk", False),  # registry suffix
        ("http://a.example.co.uk/", "k=v; Domain=example.co.uk", True),
        ("http://a.example.com/", "k=v; Secure", False),  # Secure from insecure origin
        ("https://a.example.com/", "k=v; Secure", True),
        ("https://a.example.com/", "__Secure-k=v", False),
        ("https://a.example.com/", "__Secure-k=v; Secure", True),
        ("https://a.example.com/", "__Host-k=v; Secure; Path=/", True),
        ("https://a.example.com/", "__Host-k=v; Secure; Path=/sub", False),
        ("https://a.example.com/", "__Host-k=v; Secure; Domain=example.com", False),
        # RFC 6265bis: the prefixes match case-insensitively.
        ("http://a.example.com/", "__secure-k=v", False),
        ("https://a.example.com/", "__SECURE-k=v", False),
        ("https://a.example.com/", "__host-k=v; Secure; Path=/sub", False),
        ("https://a.example.com/", "__HoSt-k=v; Secure; Domain=example.com", False),
        ("https://a.example.com/", "__host-k=v; Secure; Path=/", True),
        # One trailing dot is not a label: "com." is a top-level domain.
        ("http://a.example.com/", "k=v; Domain=com.", False),
        ("http://a.example.co.uk/", "k=v; Domain=co.uk.", False),
        ("http://a.example.com./", "k=v; Domain=com.", False),
        ("http://a.example.com/", "k=v; Domain=example.com.", True),
        ("http://a.example.com./", "k=v; Domain=example.com", True),
        ("http://a.example.com/", 'k="v\\073evil"', True),  # kept verbatim: no legacy unquoting
        ("http://a.example.com/", "k=v\x01x", False),  # control character
        ("http://localhost/", "k=v; Domain=localhost", True),  # public-suffix-like = host: host-only
        ("http://a.localhost/", "k=v; Domain=localhost", False),
        ("http://a.example.com/", "k=v; Max-Age=0", False),  # immediately expired
        ("http://a.example.com/", "this is not a cookie", False),  # no '=': ignored
    ],
)
def test_extract_policy(origin, header, stored):
    jar = jar_with(origin, header)
    assert (len(jar) == 1) is stored


def test_extract_attributes_and_expiry_forms():
    now = time.time()
    future = formatdate(now + 3600, usegmt=True)
    jar = jar_with(
        "https://h.example.com/a/b/page",
        "m=1; Max-Age=60; HttpOnly; SameSite=Lax",
        f"e=2; Expires={future}",
        "badage=3; Max-Age=soon",
        "baddate=4; Expires=notadate",
        "rel=5; Path=relative",
    )
    by_name = {c.name: c for c in jar}
    assert set(by_name) == {"m", "e", "badage", "baddate", "rel"}
    m = by_name["m"]
    assert m.http_only and m.same_site == "Lax" and m.host_only
    assert m.domain == "h.example.com"
    assert now + 50 < m.expires < now + 70
    assert abs(by_name["e"].expires - (now + 3600)) < 5
    assert by_name["badage"].expires is None  # unparsable Max-Age: session cookie
    assert by_name["baddate"].expires is None
    assert by_name["rel"].path == "/a/b"  # non-absolute Path -> default path


@pytest.mark.parametrize(
    ("url", "default"),
    [("http://h/", "/"), ("http://h/x", "/"), ("http://h/a/b", "/a"), ("http://h/a/b/", "/a/b")],
)
def test_default_path(url, default):
    (cookie,) = list(jar_with(url, "k=v"))
    assert cookie.path == default


def test_trailing_dot_host_and_domain_match_the_plain_name():
    jar = jar_with("http://a.example.com./", "k=v; Domain=example.com.", "h=1")
    assert {(c.name, c.domain) for c in jar} == {("k", "example.com"), ("h", "a.example.com")}
    assert jar.header_for(U("http://b.example.com/")) == "k=v"
    assert jar.header_for(U("http://b.example.com./")) == "k=v"
    assert jar.header_for(U("http://a.example.com/")) == "k=v; h=1"
    jar.set("s", "1", domain=".Example.COM.")
    assert jar.header_for(U("http://example.com/")) == "k=v; s=1"


def test_lookup_and_store_touch_only_the_hosts_domains(monkeypatch):
    jar = CookieJar()
    for i in range(500):
        jar.extract(U(f"http://h{i}.other{i}.test/"), ["a=1", f"b=2; Domain=other{i}.test"])
    jar.extract(U("http://www.example.com/"), ["mine=1", "dom=2; Domain=example.com"])
    jar.set("ip", "1", domain="10.0.0.1")
    assert len(jar) == 1003
    checked: list[str] = []
    matches = Cookie._matches

    def spy(self: Cookie, *args: object) -> bool:
        checked.append(self.name)
        return matches(self, *args)

    monkeypatch.setattr(Cookie, "_matches", spy)
    assert jar.header_for(U("http://www.example.com/")) == "mine=1; dom=2"
    assert sorted(checked) == ["dom", "mine"]  # not the 1000 other cookies
    checked.clear()
    assert jar.header_for(U("http://10.0.0.1/")) == "ip=1"
    assert checked == ["ip"]
    # IP-like suffixes are not parent domains (URL.parse reads "0.1" as 0.0.0.1, as browsers do).
    assert jar.header_for(URL(scheme="http", host="0.1")) is None
    assert U("http://0.1/").host == "0.0.0.1"


@pytest.mark.parametrize("legacy", ["127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1"])
def test_ip_cookies_follow_the_canonical_address_and_stay_host_only(legacy):
    # Every spelling of an IPv4 address is one host (as in browsers): a cookie
    # set through one is sent to the others, never to another address.
    jar = CookieJar()
    jar.extract(U(f"http://{legacy}/"), ["a=1", "b=2; Domain=127.0.0.1", "c=3; Domain=0.0.1"])
    assert jar.header_for(U("http://127.0.0.1/")) == "a=1; b=2"
    assert jar.header_for(U("http://127.0.0.2/")) is None
    assert jar.header_for(U("http://1.127.0.0.1.example/")) is None
    v6 = CookieJar()
    v6.extract(U("http://[0:0::1]/"), ["k=v"])
    assert v6.header_for(U("http://[::1]/")) == "k=v"


def test_empty_labels_do_not_hide_a_public_suffix():
    # WHATWG keeps empty labels ("evil.com.."); the jar still refuses "Domain=com..".
    jar = CookieJar()
    evil = U("http://evil.com../")
    assert evil.host == "evil.com.."
    jar.extract(evil, ["k=v; Domain=com..", "j=v; Domain=..com"])
    jar.extract(URL(scheme="http", host="a.co.uk"), ["u=1; Domain=co..uk"])
    assert len(jar) == 0
    assert jar.header_for(U("http://other.com./")) is None


def test_expired_cookies_elsewhere_are_evicted_first():
    jar = CookieJar(max_total=3)
    jar.extract(U("http://a.test/"), ["old=1; Max-Age=1"])
    jar.extract(U("http://b.test/"), ["b=1"])
    jar.extract(U("http://c.test/"), ["c=1"])
    (old,) = (c for c in jar if c.name == "old")
    old.expires = time.time() - 1
    jar.extract(U("http://d.test/"), ["d=1"])
    assert sorted(c.name for c in jar) == ["b", "c", "d"]


def test_expired_cookie_deletes_existing():
    jar = jar_with("http://h.example.com/", "k=v")
    assert jar.get("k") == "v"
    jar.extract(U("http://h.example.com/"), ["k=gone; Max-Age=0"])
    assert jar.get("k") is None and len(jar) == 0


def test_insecure_origin_cannot_shadow_secure_cookie():
    jar = jar_with("https://h.example.com/", "sid=secret; Secure")
    jar.extract(U("http://h.example.com/"), ["sid=evil"])
    assert jar.get("sid") == "secret"
    # unrelated names are fine
    jar.extract(U("http://h.example.com/"), ["other=1"])
    assert jar.get("other") == "1"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://h.example.com/app/x", "deep=2; root=1; dom=3; sec=4"),
        ("http://h.example.com/app/x", "deep=2; root=1; dom=3"),  # Secure needs https
        ("http://h.example.com/application", "root=1; dom=3"),  # /app is not a prefix of /application
        ("http://h.example.com/app", "deep=2; root=1; dom=3"),
        ("http://sub.h.example.com/", "dom=3"),  # only the domain cookie reaches subdomains
        ("http://example.com/", None),
    ],
)
def test_header_for_matching_and_order(url, expected):
    jar = CookieJar()
    origin = U("https://h.example.com/")
    jar.extract(origin, ["root=1; Path=/", "deep=2; Path=/app", "dom=3; Domain=h.example.com", "sec=4; Secure"])
    assert jar.header_for(U(url)) == expected


def test_domain_cookie_never_matches_ip_suffix():
    c = Cookie("k", "v", "0.0.1", host_only=False)
    assert not c.matches(U("http://10.0.0.1/"))
    assert Cookie("k", "v", "10.0.0.1").matches(U("http://10.0.0.1/"))


def test_header_for_drops_expired():
    jar = CookieJar()
    jar.set("k", "v", domain="h")
    (c,) = list(jar)
    c.expires = time.time() - 1
    assert c.expired()
    assert jar.header_for(U("http://h/")) is None
    assert len(jar) == 0


def test_whole_jar_accessors_skip_expired_cookies():
    jar = jar_with("http://a.example.com/", "old=1; Max-Age=60", "live=2")
    jar.extract(U("http://b.example.com/"), ["old=3; Max-Age=60"])
    for c in jar:
        if c.name == "old":
            c.expires = time.time() - 1  # expired since it was stored; no request purged it
    assert jar.get("old") is None
    assert len(jar) == 1
    assert [c.name for c in jar] == ["live"]
    assert jar._count == 1  # purged, not just hidden


def test_jar_set_get_clear_and_loose_cookies():
    jar = CookieJar({"loose": "1"})
    jar.set("dom", "2", domain=".example.com", path="/p")
    (c,) = list(jar)
    assert (c.domain, c.path, c.host_only) == ("example.com", "/p", False)
    jar.set("loose2", "3")
    assert len(jar) == 3
    assert jar.get("loose") == "1" and jar.get("dom") == "2" and jar.get("nope", "d") == "d"
    assert jar.header_for(U("http://www.example.com/p/q")) == "dom=2; loose=1; loose2=3"
    jar.clear()
    assert len(jar) == 0 and jar.header_for(U("http://www.example.com/")) is None


def test_loose_cookies_sent_without_domain_cookies():
    assert CookieJar({"a": "1"}).header_for(U("http://h/")) == "a=1"


def test_client_options_cover_every_config_field():
    from dataclasses import fields

    from wirehawk.client import ClientOptions

    names = set(ClientOptions.__annotations__)
    assert {f.name for f in fields(ClientConfig)} <= names
    assert names - {f.name for f in fields(ClientConfig)} == {"verify", "cert", "follow_redirects", "max_redirects"}


# ===================================================================== auth


def _req(url: str = "http://h/dir/index?x=1", method: str = "GET") -> Request:
    return Request(method, U(url))


def _challenge(value: str | None, status: int = 401) -> SimpleNamespace:
    headers = Headers([("WWW-Authenticate", value)] if value else [])
    return SimpleNamespace(status_code=status, headers=headers)


def _md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def _params(header: str) -> dict[str, str]:
    assert header.startswith("Digest ")
    return {k: (q if q else b) for k, q, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', header[7:])}


def test_simple_auth_flows():
    r = next(BasicAuth("u", "p").auth_flow(_req()))
    assert r.headers["authorization"] == "Basic dTpw"
    assert "p" not in repr(BasicAuth("u", "p"))
    assert next(NoAuth().auth_flow(_req())).headers.get("authorization") is None

    def sign(req: Request) -> Request:
        req.headers["X-Sig"] = req.method + req.url.path
        return req

    assert next(FunctionAuth(sign).auth_flow(_req())).headers["x-sig"] == "GET/dir/index"
    with pytest.raises(TypeError):
        Auth()  # type: ignore[abstract]


def run_digest(auth: DigestAuth, challenge: str, request: Request | None = None) -> dict[str, str]:
    request = request or _req()
    flow = auth.auth_flow(request)
    first = next(flow)
    assert "authorization" not in first.headers
    retry = flow.send(_challenge(challenge))
    with pytest.raises(StopIteration):
        flow.send(_challenge(None, 200))
    return _params(retry.headers["authorization"])


def test_digest_qop_auth_md5_and_nonce_count():
    auth = DigestAuth("alice", "pw")
    assert repr(auth) == "DigestAuth(username='alice')"
    ch = 'Digest realm="r", nonce="n1", qop="auth,auth-int", opaque="op"'
    p = run_digest(auth, ch)
    ha1, ha2 = _md5("alice:r:pw"), _md5("GET:/dir/index?x=1")
    assert p["uri"] == "/dir/index?x=1" and p["opaque"] == "op" and p["algorithm"] == "MD5"
    assert p["nc"] == "00000001"
    assert p["response"] == _md5(f"{ha1}:n1:{p['nc']}:{p['cnonce']}:auth:{ha2}")
    assert run_digest(auth, ch)["nc"] == "00000002"  # same nonce: count increments
    assert run_digest(auth, ch.replace("n1", "n2"))["nc"] == "00000001"


def test_digest_without_qop_and_sess_algorithm():
    p = run_digest(DigestAuth("u", "pw"), 'Digest realm="r", nonce="n"')
    assert "qop" not in p and "nc" not in p
    assert p["response"] == _md5(f"{_md5('u:r:pw')}:n:{_md5('GET:/dir/index?x=1')}")

    p = run_digest(DigestAuth("u", "pw"), 'Digest realm="r", nonce="n", qop="auth", algorithm=SHA-256-sess')
    sha = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731
    ha1 = sha(f"{sha('u:r:pw')}:n:{p['cnonce']}")
    expected = sha(f"{ha1}:n:{p['nc']}:{p['cnonce']}:auth:{sha('GET:/dir/index?x=1')}")
    assert p["algorithm"] == "SHA-256-SESS" and p["response"] == expected


@pytest.mark.parametrize(
    "challenge",
    [
        'Digest realm="r", nonce="n", algorithm=SHA-1',
        'Digest realm="r", nonce="n", algorithm=bogus-sess',
        'Digest realm="r", nonce="n", qop="auth-int"',
    ],
)
def test_digest_unsupported_challenge_returns_the_401(challenge):
    # Skipped like a missing challenge: the 401 reaches the caller, no ValueError.
    flow = DigestAuth("u", "p").auth_flow(_req())
    next(flow)
    with pytest.raises(StopIteration):
        flow.send(_challenge(challenge))


def _answer(*challenges: str) -> dict[str, str]:
    flow = DigestAuth("u", "pw").auth_flow(_req())
    next(flow)
    headers = Headers([("WWW-Authenticate", c) for c in challenges])
    retry = flow.send(SimpleNamespace(status_code=401, headers=headers))
    return _params(retry.headers["authorization"])


def test_digest_skips_unsupported_challenges():
    p = _answer(
        'Digest realm="r", nonce="a", algorithm=SHA-1',
        'Basic realm="b"',
        'Digest realm="r", nonce="b", algorithm=SHA-256, qop="auth"',
    )
    assert (p["nonce"], p["algorithm"]) == ("b", "SHA-256")


@pytest.mark.parametrize(
    ("field", "nonce", "algorithm"),
    [
        ('Basic realm="b", Digest realm="r", nonce="d", qop="auth"', "d", "MD5"),
        ('Digest realm="r", nonce="1", Digest realm="r", nonce="2", algorithm=SHA-256', "2", "SHA-256"),
        ('Digest realm="r", nonce="1", algorithm=SHA-256, Digest realm="r", nonce="2"', "1", "SHA-256"),
        ('Negotiate abc==, Digest realm="a,b", nonce="t"', "t", "MD5"),
        ('Newauth realm="apps", title="Login to \\"apps\\"", Digest realm="r", nonce="n"', "n", "MD5"),
        ('Digest realm="r", nonce="n", ', "n", "MD5"),  # trailing comma
        ('Digest realm="r", nonce="n", @bad, Digest nonce="x"', "n", "MD5"),  # parsing stops at "@"
    ],
)
def test_digest_challenges_sharing_one_field(field, nonce, algorithm):
    """RFC 9110 11.6.1: one WWW-Authenticate field may carry several challenges."""
    p = _answer(field)
    assert (p["nonce"], p["algorithm"]) == (nonce, algorithm)
    assert p["realm"] in ("r", "a,b")


@pytest.mark.parametrize(
    ("challenges", "nonce", "algorithm"),
    [
        (("MD5", "SHA-256", "SHA-512-256"), "2", "SHA-512-256"),
        (("SHA-512-256", "SHA-256", "MD5"), "0", "SHA-512-256"),
        (("MD5", "SHA-256-sess", "MD5-sess"), "1", "SHA-256-SESS"),
        (("MD5", "MD5-sess"), "0", "MD5"),  # equal strength: the first
        (("SHA-256", "SHA-1"), "0", "SHA-256"),
    ],
)
def test_digest_answers_the_strongest_challenge(challenges, nonce, algorithm):
    # RFC 7616 3.7: servers list several algorithms; clients use the strongest.
    p = _answer(*(f'Digest realm="r", nonce="{i}", qop="auth", algorithm={a}' for i, a in enumerate(challenges)))
    assert (p["nonce"], p["algorithm"]) == (nonce, algorithm)


def test_digest_quoted_strings_are_unescaped_and_escaped():
    flow = DigestAuth('a"b\\c', "pw").auth_flow(_req())
    next(flow)
    challenge = 'Digest realm="r\\"x", nonce="n\\\\1", opaque="o\\"p", qop="auth"'
    retry = flow.send(_challenge(challenge))
    header = retry.headers["authorization"]
    assert 'username="a\\"b\\\\c"' in header
    assert 'realm="r\\"x"' in header and 'nonce="n\\\\1"' in header and 'opaque="o\\"p"' in header
    # The hash uses the unescaped values.
    cnonce = re.search(r'cnonce="([^"]*)"', header)
    nc = re.search(r"nc=(\w+)", header)
    response = re.search(r'response="([^"]*)"', header)
    assert cnonce and nc and response
    ha1 = _md5('a"b\\c:r"x:pw')
    ha2 = _md5("GET:/dir/index?x=1")
    assert response.group(1) == _md5(f"{ha1}:n\\1:{nc.group(1)}:{cnonce.group(1)}:auth:{ha2}")


@pytest.mark.parametrize(
    "response", [_challenge(None, 200), _challenge('Basic realm="x"'), _challenge(None)], ids=["ok", "basic", "none"]
)
def test_digest_gives_up_without_digest_challenge(response):
    flow = DigestAuth("u", "p").auth_flow(_req())
    next(flow)
    with pytest.raises(StopIteration):
        flow.send(response)


# ================================================================= encoding


ENC = RequestBodyEncoder(default_codec)


def test_encode_variants():
    assert ENC.encode() == ENC.encode(content=None)
    assert ENC.encode().content is None
    assert ENC.encode(content="h\u00e9").content == "h\u00e9".encode()
    assert ENC.encode(content=bytearray(b"ab")).content == b"ab"
    j = ENC.encode(json=None, json_given=True)
    assert (j.content, j.content_type) == (b"null", "application/json")
    form = ENC.encode(data={"a": [1, 2], "b": True, "c": False, "d": None, "e": "x y"})
    assert form.content == b"a=1&a=2&b=true&c=false&e=x+y"
    assert form.content_type == "application/x-www-form-urlencoded"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"content": b"x", "data": {"a": 1}},
        {"content": b"x", "json": 1, "json_given": True},
        {"data": {"a": 1}, "json": 1, "json_given": True},
    ],
)
def test_encode_rejects_multiple_bodies(kwargs):
    with pytest.raises(ValueError, match="only one of"):
        ENC.encode(**kwargs)


@pytest.mark.parametrize(
    ("value", "filename", "data", "ctype"),
    [
        (b"raw", "f", b"raw", "application/octet-stream"),
        ("text", "f", b"text", "application/octet-stream"),
        (("a.txt", b"x"), "a.txt", b"x", "text/plain"),
        (("a.bin", "x", "application/x-custom"), "a.bin", b"x", "application/x-custom"),
        ((None, b"x"), None, b"x", "application/octet-stream"),
        (io.StringIO("str io"), "f", b"str io", "application/octet-stream"),
    ],
)
def test_file_field_inputs(value, filename, data, ctype):
    f = FileField.from_input("f", value)
    assert (f.filename, f.data, f.content_type) == (filename, data, ctype)


def test_file_field_uses_basename_of_file_objects(tmp_path):
    p = tmp_path / "report.json"
    p.write_bytes(b"{}")
    with p.open("rb") as fh:
        f = FileField.from_input("upload", fh)
    assert (f.filename, f.data, f.content_type) == ("report.json", b"{}", "application/json")


def test_multipart_layout_and_quoting():
    body = ENC.encode(data={"a": ["1", "2"]}, files=[('we"ird\r\nname', ("f\u00e9.txt", b"DATA"))])
    boundary = body.content_type.split("boundary=")[1]
    text = body.content.decode()
    assert body.content_type.startswith("multipart/form-data; ")
    assert text.count('name="a"') == 2
    assert 'name="we%22ird%0D%0Aname"; filename="f\u00e9.txt"' in text
    assert "Content-Type: text/plain\r\n\r\nDATA\r\n" in text
    assert text.endswith(f"--{boundary}--\r\n")


@pytest.mark.parametrize("ctype", ["text/plain\r\nX-Injected: 1", "text/plain\n", "text/\rplain", "text/plain\0"])
def test_multipart_rejects_line_breaks_and_nul_in_content_type(ctype):
    with pytest.raises(ValueError, match="invalid content type for file field 'f'"):
        ENC.encode(files={"f": ("a.txt", b"x", ctype)})


def test_multipart_keeps_bytes_like_inputs_without_copies():
    payload = bytearray(b"0123456789")
    view = memoryview(b"abcdef")[1:4]
    assert FileField.from_input("f", payload).data is payload
    assert FileField.from_input("f", view).data is view
    body = ENC.encode(files={"a": ("a.bin", payload), "b": ("b.bin", view)})
    assert isinstance(body.content, bytes)
    assert b"\r\n\r\n0123456789\r\n" in body.content and b"\r\n\r\nbcd\r\n" in body.content


def test_tls_contexts_are_built_once_per_client():
    from wirehawk.client.config import TLSContextCache
    from wirehawk.tls import TLSConfig

    cfg = ClientConfig(trust_env=False)
    cache = TLSContextCache(cfg.tls)
    first = cfg.pool_options(None, cache)
    second = cfg.pool_options(ProxyConfig("http://127.0.0.1:9"), cache)
    assert len(cache) == 2  # h2+http/1.1 and http/1.1-only
    assert cache.get(["h2", "http/1.1"]) is cache.get(("h2", "http/1.1"))
    h1_only = ClientConfig(http2=False)
    c2 = TLSContextCache(h1_only.tls)
    h1_only.pool_options(None, c2)
    assert len(c2) == 1  # tls and tls_h1 are the same context
    assert first is not second
    # a cache made for another TLSConfig object is ignored
    other = TLSContextCache(TLSConfig())
    cfg.pool_options(None, other)
    assert len(other) == 0
    with SyncClient(cfg) as client:
        client._pool_for(URL.parse("http://a.test/"))
        client._pool_for(URL.parse("http://b.test/"))  # same pool group
        assert len(client._pool._tls_contexts) == 2
        # Released at interpreter exit, the pool may still be used: it keeps its contexts.
        for group in client._pool._detach(at_exit=True):
            group.close_sync()
        assert len(client._pool._tls_contexts) == 2
        client._pool_for(URL.parse("http://a.test/"))
        assert len(client._pool._tls_contexts) == 2
    assert len(client._pool._tls_contexts) == 0  # closed for good


# =================================================================== config


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, Timeout(None, None, None, None)),
        (2, Timeout(2.0, 2.0, 2.0, 2.0)),
        (Timeout(connect=1.0), Timeout(connect=1.0)),
    ],
)
def test_timeout_of(value, expected):
    assert Timeout.of(value) == expected


@pytest.mark.parametrize(
    ("url", "scheme", "host", "port", "username", "password", "authorization"),
    [
        ("http://proxy:3128", "http", "proxy", 3128, "", "", ""),
        ("http://proxy", "http", "proxy", 80, "", "", ""),
        ("socks5://proxy", "socks5", "proxy", 1080, "", "", ""),
        ("socks5h://u%40x:p%3A@proxy:9050", "socks5h", "proxy", 9050, "u@x", "p:", ""),
        ("HTTP://u%40x:p%3A@proxy:8080", "http", "proxy", 8080, "", "", "Basic dUB4OnA6"),
    ],
)
def test_proxy_to_native(url, scheme, host, port, username, password, authorization):
    o = ProxyConfig(url).to_native()
    assert (o.scheme, o.host, o.port, o.username, o.password, o.authorization) == (
        scheme,
        host,
        port,
        username,
        password,
        authorization,
    )


def test_proxy_headers_override_authorization():
    cfg = ProxyConfig("http://u:p@proxy:1", headers={"Proxy-Authorization": "Bearer t"})
    assert cfg.to_native().authorization == "Bearer t"
    assert ProxyConfig("http://proxy:1", headers={"proxy-authorization": "Basic x"}).to_native().authorization == (
        "Basic x"
    )


def test_proxy_rejects_headers_it_cannot_send():
    with pytest.raises(ValueError, match="only supports Proxy-Authorization; unsupported: X-A, X-B"):
        ProxyConfig("http://proxy:1", headers={"X-B": "1", "Proxy-Authorization": "t", "X-A": "2"})


def test_proxy_rejects_unknown_scheme():
    with pytest.raises(ValueError, match="unsupported proxy scheme: ftp"):
        ProxyConfig("ftp://proxy").to_native()


def test_proxy_schemeless_url_defaults_to_http():
    o = ProxyConfig("proxy.local:3128").to_native()
    assert (o.scheme, o.host, o.port) == ("http", "proxy.local", 3128)
    o = ProxyConfig("127.0.0.1:3128").to_native()
    assert (o.scheme, o.host, o.port) == ("http", "127.0.0.1", 3128)
    o = ProxyConfig("u:p@[::1]:8080").to_native()
    assert (o.scheme, o.host, o.port, o.authorization) == ("http", "::1", 8080, "Basic dTpw")
    assert ProxyConfig("proxy.local:3128").normalized_url == "http://proxy.local:3128"


def test_proxy_rejects_https_scheme():
    with pytest.raises(ValueError, match="https:// proxies are not supported"):
        ProxyConfig("https://proxy").to_native()


PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "REQUEST_METHOD")


@pytest.fixture
def clean_env(monkeypatch):
    for name in PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    return monkeypatch


@pytest.mark.parametrize(
    ("env", "scheme", "host", "expected"),
    [
        ({}, "http", "h", None),
        ({"HTTP_PROXY": "http://p:1"}, "http", "h", "http://p:1"),
        ({"https_proxy": "http://s:1"}, "https", "h", "http://s:1"),
        ({"HTTPS_PROXY": "http://s:1"}, "http", "h", None),  # scheme-specific
        ({"ALL_PROXY": "socks5://a:1"}, "https", "h", "socks5://a:1"),
        ({"HTTP_PROXY": "http://p:1", "NO_PROXY": "*"}, "http", "h", None),
        ({"HTTP_PROXY": "http://p:1", "NO_PROXY": "x, .example.com"}, "http", "api.example.com", None),
        ({"HTTP_PROXY": "http://p:1", "NO_PROXY": "example.com"}, "http", "example.com", None),
        ({"HTTP_PROXY": "http://p:1", "NO_PROXY": "example.com"}, "http", "badexample.com", "http://p:1"),
        # httpoxy: under CGI only the lowercase variable is trusted
        ({"REQUEST_METHOD": "GET", "HTTP_PROXY": "http://evil:1"}, "http", "h", None),
        ({"REQUEST_METHOD": "GET", "http_proxy": "http://good:1"}, "http", "h", "http://good:1"),
    ],
)
def test_proxy_from_environment(clean_env, env, scheme, host, expected):
    for k, v in env.items():
        clean_env.setenv(k, v)
    got = ProxyConfig.from_environment(scheme, host)
    assert (got.url if got else None) == expected


@pytest.mark.parametrize(
    ("no_proxy", "host", "port", "bypass"),
    [
        ("example.com:8080", "example.com", 8080, True),
        ("example.com:8080", "api.example.com", 8080, True),
        ("example.com:8080", "example.com", 80, False),  # another port: proxied
        ("*.example.com", "api.example.com", 80, True),
        ("10.0.0.0/8", "10.1.2.3", 80, True),
        ("10.0.0.0/8", "11.0.0.1", 80, False),
        ("10.0.0.0/8", "ten.example", 80, False),  # names are not resolved
        ("192.168.1.5", "192.168.1.5", 443, True),
        ("192.168.1.5:443", "192.168.1.5", 443, True),
        ("192.168.1.5:443", "192.168.1.5", 80, False),
        ("::1", "::1", 80, True),
        ("[::1]", "::1", 80, True),
        ("[::1]:8443", "::1", 8443, True),
        ("[::1]:8443", "::1", 80, False),
        ("fd00::/8", "fd12::1", 80, True),
        ("fd00::/8", "fe80::1", 80, False),
        (" , ,", "h", 80, False),
        ("host:notaport", "host", 80, False),
        (".", "h", 80, False),
    ],
)
def test_no_proxy_ports_and_networks(clean_env, no_proxy, host, port, bypass):
    clean_env.setenv("HTTP_PROXY", "http://p:1")
    clean_env.setenv("NO_PROXY", no_proxy)
    got = ProxyConfig.from_environment("http", host, port)
    assert (got is None) is bypass


def test_client_resolves_env_proxy_once_per_origin(clean_env):
    clean_env.setenv("HTTP_PROXY", "http://p:1")
    clean_env.setenv("NO_PROXY", "direct.test")
    c = SyncClient(ClientConfig(trust_env=True))
    try:
        assert c._proxy_for(U("http://x.test/")).url == "http://p:1"
        assert c._proxy_for(U("http://direct.test/")) is None
        clean_env.setenv("HTTP_PROXY", "http://changed:1")
        assert c._proxy_for(U("http://x.test/")).url == "http://p:1"  # cached
        assert SyncClient(ClientConfig(trust_env=False))._proxy_for(U("http://x.test/")) is None
        explicit = SyncClient(ClientConfig(trust_env=True), proxy="http://explicit:2")
        assert explicit._proxy_for(U("http://x.test/")).url == "http://explicit:2"
    finally:
        c.close()


def test_the_environment_is_read_again_only_for_new_origins(clean_env):
    clean_env.setenv("HTTP_PROXY", "http://p:1")
    reads = []
    read = ProxyConfig.from_environment.__func__
    clean_env.setattr(
        ProxyConfig, "from_environment", classmethod(lambda cls, *args: reads.append(args) or read(cls, *args))
    )
    with SyncClient(ClientConfig(trust_env=True)) as c:
        urls = [U(f"http://h{i}.test/") for i in range(600)]
        for _ in range(3):
            assert all(c._proxy_for(url).url == "http://p:1" for url in urls)
        assert len(reads) == 600
        clean_env.setattr(SyncClient, "_MAX_ENV_PROXIES", 600)  # full: starts over instead of growing
        assert c._proxy_for(U("http://one-more.test/")).url == "http://p:1"
        assert len(c._env_proxies) == 1


# =========================================================== option merging


def test_resolve_config_shortcuts(tmp_path):
    base = ClientConfig(trust_env=False)
    assert resolve_config(base, {}) is base
    cfg = resolve_config(
        base,
        {
            "verify": False,
            "cert": ("c.pem", "k.pem", "pw"),
            "timeout": 3,
            "proxy": "http://p:1",
            "follow_redirects": False,
            "max_redirects": 4,
            "http2": False,
        },
    )
    assert cfg.tls.verify is False
    assert (cfg.tls.cert_file, cfg.tls.key_file, cfg.tls.key_password) == ("c.pem", "k.pem", "pw")
    assert cfg.timeout == Timeout(3.0, 3.0, 3.0, 3.0)
    assert cfg.proxy == ProxyConfig("http://p:1")
    assert (cfg.redirects.follow, cfg.redirects.max_redirects) == (False, 4)
    assert cfg.http2 is False and cfg.trust_env is False

    cfg = resolve_config(None, {"verify": str(tmp_path / "ca.pem"), "cert": "both.pem", "proxy": None})
    assert cfg.tls.ca_file == str(tmp_path / "ca.pem")
    assert (cfg.tls.cert_file, cfg.tls.key_file) == ("both.pem", None)
    assert cfg.proxy is None
    assert resolve_config(None, {"cert": ("c.pem",)}).tls.key_file is None

    with pytest.raises(TypeError, match="unexpected client option: 'bogus'"):
        resolve_config(None, {"bogus": 1})


@pytest.mark.parametrize("client", [SyncClient, AsyncClient])
def test_a_short_form_wins_wherever_it_is_given(client, tmp_path):
    """Not only after the section it belongs to; the other fields of that section stay."""
    options = {
        "follow_redirects": False,
        "max_redirects": 4,
        "redirects": RedirectConfig(zones=RedirectZones.NO_MORE_PRIVATE, max_redirects=9),
        "verify": str(tmp_path / "ca.pem"),
        "cert": "both.pem",
        "tls": TLSConfig(verify=False, check_hostname=False),
    }
    config = ClientConfig(trust_env=False, redirects=RedirectConfig(max_redirects=2))
    for given in (options, dict(reversed(options.items()))):
        cfg = resolve_config(config, given)
        assert cfg.redirects == RedirectConfig(follow=False, max_redirects=4, zones=RedirectZones.NO_MORE_PRIVATE)
        assert (cfg.tls.verify, cfg.tls.cert_file, cfg.tls.check_hostname) == (True, "both.pem", False)
    for name in ("follow_redirects", "max_redirects"):  # each on its own
        rest = {key: options[key] for key in ("redirects", name)}
        for given in (rest, dict(reversed(rest.items()))):
            redirects = client(config=config, **given).config.redirects
            assert redirects.zones is RedirectZones.NO_MORE_PRIVATE
            assert (redirects.follow, redirects.max_redirects) == ((False, 9) if name[0] == "f" else (True, 4))


def test_client_auth_coercion():
    calls = []

    def hook(req: Request) -> Request:
        calls.append(req)
        return req

    cfg = ClientConfig(trust_env=False)
    assert isinstance(SyncClient(cfg, auth=hook).auth, FunctionAuth)
    assert SyncClient(cfg, auth=("u", "p")).auth == BasicAuth("u", "p")
    assert isinstance(SyncClient(cfg).auth, NoAuth)
    with pytest.raises(TypeError, match="auth must be"):
        SyncClient(cfg, auth=42)  # type: ignore[arg-type]
    assert repr(USE_CLIENT_DEFAULT) == "USE_CLIENT_DEFAULT"


def test_build_request_merging():
    with SyncClient(ClientConfig(trust_env=False), base_url="http://h:8080/api/", headers={"X-A": "1"}) as c:
        r = c.build_request(
            "post",
            "users#frag",
            params={"q": "a b"},
            headers={"Cookie": "pre=0"},
            cookies={"a": "1", "b": "2"},
            json={"k": 1},
            timeout=5,
        )
        assert r.method == "POST"
        assert str(r.url) == "http://h:8080/api/users?q=a+b"
        assert r.headers["cookie"] == "pre=0; a=1; b=2"
        assert r.headers["content-type"] == "application/json" and r.content == b'{"k":1}'
        assert r.headers["x-a"] == "1" and r.timeout == Timeout(5.0, 5.0, 5.0, 5.0)

        r = c.build_request("GET", "http://u:p@other/x", cookies={"only": "1"}, data={"f": 1})
        assert r.headers["authorization"] == "Basic dTpw"
        assert (r.url.username, r.url.password) == ("", "")
        assert r.headers["cookie"] == "only=1"
        r = c.build_request("GET", "http://u%40x:p%3Aw@other/x")
        assert r.headers["authorization"] == "Basic dUB4OnA6dw=="  # decoded "u@x:p:w"
        r = c.build_request("GET", "http://u:p@other/x", headers={"Authorization": "Bearer keep"})
        assert r.headers["authorization"] == "Bearer keep"
        r = c.build_request("POST", "/x", content=b"raw", headers={"Content-Type": "text/custom"})
        assert r.headers["content-type"] == "text/custom" and r.timeout is None


def test_build_request_password_only_userinfo_becomes_basic_auth():
    with SyncClient(ClientConfig(trust_env=False)) as c:
        r = c.build_request("GET", "http://:pw@h/x")
    assert r.headers["authorization"] == "Basic OnB3"  # ":pw"
    assert (r.url.username, r.url.password, str(r.url)) == ("", "", "http://h/x")


@pytest.mark.parametrize(
    ("ref", "expected"), [("../x", "/api/x"), ("x/..//evil", "/api/v1//evil"), ("./a?b", "/api/v1/a?b")]
)
def test_build_request_relative_url_object_merges_as_its_string(ref, expected):
    """A parsed relative URL keeps its dot segments, so base_url resolves it as the string."""
    with SyncClient(ClientConfig(trust_env=False), base_url="http://h/api/v1/") as c:
        assert str(c.build_request("GET", URL.parse(ref)).url) == "http://h" + expected
        assert str(c.build_request("GET", ref).url) == "http://h" + expected


@pytest.mark.parametrize(
    ("kwargs", "url", "error"),
    [
        ({}, "/relative", "without base_url"),
        ({}, "ftp://h/x", "unsupported URL scheme"),
        ({"base_url": "ftp://h/"}, "x", "unsupported URL scheme"),
    ],
)
def test_build_request_rejects(kwargs, url, error):
    with SyncClient(ClientConfig(trust_env=False), **kwargs) as c, pytest.raises(InvalidRequestError, match=error):
        c.build_request("GET", url)


@pytest.mark.parametrize("url", ["//user:secret@h/x", URL.parse("//user:secret@h/x")])
def test_build_request_relative_url_error_hides_the_password(url):
    with SyncClient(ClientConfig(trust_env=False)) as c, pytest.raises(InvalidRequestError) as exc:
        c.build_request("GET", url)
    assert "secret" not in str(exc.value) and "***@h/x" in str(exc.value)


@pytest.mark.parametrize(
    ("base_url", "url", "expected"),
    [
        (None, "ws://h/s", "ws://h/s"),
        (None, "wss://h/s", "wss://h/s"),
        (None, "http://h/s", "ws://h/s"),
        (None, "https://h:8443/s", "wss://h:8443/s"),
        ("https://h/api", "s", "wss://h/api/s"),
    ],
)
def test_ws_target(base_url, url, expected):
    with SyncClient(ClientConfig(trust_env=False), base_url=base_url) as c:
        assert str(c._ws_target(url)) == expected


def test_ws_target_rejects_other_schemes():
    with SyncClient(ClientConfig(trust_env=False)) as c, pytest.raises(InvalidRequestError):
        c._ws_target("ftp://h/")


# ================================================================== lifecycle


class _SlowPool:
    """Stands in for a native pool shard whose close_sync() blocks."""

    def __init__(self, barrier: threading.Barrier, loop_ran: threading.Event) -> None:
        self.barrier = barrier
        self.loop_ran = loop_ran
        self.closed = False

    def close_sync(self) -> None:
        # Every shard must be closing at the same time, and the event loop must
        # keep running meanwhile (it sets loop_ran); otherwise this times out.
        self.barrier.wait(timeout=30)
        assert self.loop_ran.wait(30)
        self.closed = True


async def test_aclose_closes_shards_concurrently_off_the_loop():
    loop_ran = threading.Event()
    barrier = threading.Barrier(4)
    pools = [_SlowPool(barrier, loop_ran) for _ in range(4)]
    client = AsyncClient(trust_env=False)
    for key, shard in ((None, pools[:3]), ("http://proxy:1", pools[3:])):
        group = object.__new__(PoolGroup)
        group.pools = shard
        client._pool._groups[key] = group

    async def tick() -> None:
        await asyncio.sleep(0)
        loop_ran.set()

    ticker = asyncio.create_task(tick())
    await client.close()
    await ticker
    assert all(p.closed for p in pools) and client.is_closed and not client._pool._groups
    await client.close()  # idempotent


def test_closed_client_refuses_requests():
    c = SyncClient(trust_env=False)
    c.close()
    with pytest.raises(RuntimeError, match="client is closed"):
        c.get("http://127.0.0.1:9/")


def test_callable_auth_is_wrapped():
    def sign(request: Request) -> Request:
        request.headers["X-Sig"] = "1"
        return request

    c = SyncClient(trust_env=False, auth=sign)
    try:
        assert isinstance(c.auth, FunctionAuth) and c.auth.func is sign
    finally:
        c.close()


# ================================================================== exports


def test_type_checking_exports_match_lazy_client_exports():
    """``wirehawk/__init__.py``: the TYPE_CHECKING import lists exactly the lazily re-exported names."""
    import ast

    tree = ast.parse(Path(wirehawk.__file__).read_text())
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            for stmt in node.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.module == "client":
                    imported |= {alias.name for alias in stmt.names}
    assert imported == set(wirehawk._CLIENT_EXPORTS)
    own = {"HTTPMethod", "TLSConfig", "WebSocket", "WebSocketConfig"}  # defined by wirehawk itself (the same objects)
    assert set(wirehawk.client.__all__) == imported | own
    for name in own:
        assert getattr(wirehawk, name) is getattr(wirehawk.client, name)
    for name in sorted(imported):
        assert getattr(wirehawk, name) is getattr(wirehawk.client, name)


def test_toplevel_all_is_a_literal_listing_the_lazy_exports():
    """``wirehawk.__all__`` is a literal mypy can read (it then treats the
    TYPE_CHECKING imports as explicit re-exports under ``--strict``)."""
    import ast

    tree = ast.parse(Path(wirehawk.__file__).read_text())
    (value,) = [
        node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
    ]
    assert isinstance(value, ast.List)
    assert all(isinstance(elt, ast.Constant) and isinstance(elt.value, str) for elt in value.elts)
    assert set(wirehawk._CLIENT_EXPORTS) <= set(wirehawk.__all__)
    assert len(wirehawk.__all__) == len(set(wirehawk.__all__))
    for name in wirehawk.__all__:
        assert getattr(wirehawk, name) is not None
    with pytest.raises(AttributeError, match="no attribute 'nonexistent'"):
        wirehawk.nonexistent  # noqa: B018


def test_address_str_and_native_conversion():
    assert str(Address("127.0.0.1", 80)) == "127.0.0.1:80"
    assert str(Address("::1", 443)) == "[::1]:443"
    assert Address.from_native(("h", 1)) == Address("h", 1)
    assert http_version_label("1.1") == "HTTP/1.1" and http_version_label("2") == "HTTP/2"
    assert http_version_label("9") == "HTTP/9"


@pytest.mark.parametrize("cls", [SyncClient, AsyncClient])
def test_request_kwargs_mirror_request_parameters(cls):
    """The verb helpers' ``Unpack[RequestKwargs]`` stays in sync with ``request()``'s keyword arguments."""
    params = inspect.signature(cls.request).parameters.values()
    keyword_only = {p.name for p in params if p.kind is inspect.Parameter.KEYWORD_ONLY}
    assert keyword_only == set(RequestKwargs.__annotations__)
