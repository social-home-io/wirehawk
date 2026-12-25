"""``WebSocketConfig``: the ``"same-origin"`` entry of ``allowed_origins``, and ``require_origin``."""

from __future__ import annotations

import socket
from typing import Any

import pytest
from test_cov_web_websocket import _h2_frames, _h2_open, handshake, raw_request
from test_proxy_response import proxied
from wirehawk import WebSocketHandshakeError
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    ProxyResponse,
    SyncRequest,
    WebSocketConfig,
)

SAME = WebSocketConfig(allowed_origins={"same-origin"})
STRICT = WebSocketConfig(allowed_origins={"same-origin"}, require_origin=True)
PUBLIC = {"public_origin": "https://app.example"}
FORWARDED: dict[str, Any] = {"trusted_proxies": ["127.0.0.0/8"], "forwarded_origin": True}
APP = "Origin: https://app.example\r\n"
EVIL = "Origin: https://evil.example\r\n"


@pytest.fixture(params=["async", "sync", "sync-threaded"])
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def make_app(form: str, own: WebSocketConfig | None = None) -> Application:
    app = Application()
    if form == "async":

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            await (await request.websocket(config=own)).close()

    else:

        @app.websocket("/ws")
        def sync_ws(request: SyncRequest) -> None:
            request.websocket(config=own).close()

    return app


def mode_of(form: str) -> ExecutionMode:
    return ExecutionMode.THREADED if form == "sync-threaded" else ExecutionMode.AUTO


def statuses(serve: Any, form: str, extras: list[str], own: WebSocketConfig | None = None, **config: Any) -> list[int]:
    """The answers to handshakes with ``Host: x`` and these further header lines."""
    with serve(make_app(form, own), mode=mode_of(form), **config) as srv:
        port = srv.server.addresses[0].port
        return [int(raw_request(port, handshake("/ws", extra=extra)).split(b" ")[1]) for extra in extras]


# ---------------------------------------------------------------- same origin


def test_configured_public_origin_behind_tls_termination(serve, form):
    """The connection is ``http://x``; browsers name the address the proxy serves."""
    cases = {
        APP: 101,
        "Origin: HTTPS://App.Example:443\r\n": 101,
        "": 101,  # not a browser
        EVIL: 403,
        "Origin: http://x\r\n": 403,  # the inner address
        "Origin: http://app.example\r\n": 403,
        "Origin: https://app.example:8443\r\n": 403,
        "Origin: https://sub.app.example\r\n": 403,
        "Origin: https://app.example.evil.example\r\n": 403,
        "Origin: null\r\n": 403,
        "Origin: same-origin\r\n": 403,
        "Origin:\r\n": 403,
        APP + APP: 403,
        # Without forwarded_origin nobody's word counts.
        EVIL + "X-Forwarded-Proto: https\r\nX-Forwarded-Host: evil.example\r\n": 403,
    }
    assert statuses(serve, form, list(cases), websocket=SAME, **PUBLIC) == list(cases.values())


def test_forwarded_public_origin(serve, form):
    proxy = "X-Forwarded-Proto: https\r\nX-Forwarded-Host: app.example\r\n"
    cases = {
        proxy + APP: 101,
        proxy + EVIL: 403,
        proxy + "Origin: http://x\r\n": 403,
        proxy: 101,
        APP: 403,  # the proxy said nothing: http://x
        "X-Forwarded-Proto: wss\r\nX-Forwarded-Host: app.example\r\n" + APP: 101,
        proxy + "X-Forwarded-Host: app.example\r\n" + APP: 400,  # ambiguous
        "X-Forwarded-Proto: https, http\r\n" + APP: 400,
    }
    assert statuses(serve, form, list(cases), websocket=SAME, **FORWARDED) == list(cases.values())


def test_forwarded_headers_of_an_untrusted_peer(serve, form):
    forged = "X-Forwarded-Proto: https\r\nX-Forwarded-Host: evil.example\r\n" + EVIL
    config = FORWARDED | {"trusted_proxies": ["10.0.0.0/8"]}
    assert statuses(serve, form, [forged, "Origin: http://x\r\n"], websocket=SAME, **config) == [403, 101]


def test_a_request_that_went_around_the_edge(serve, form):
    forged = "X-Forwarded-Proto: https\r\nX-Forwarded-Host: evil.example\r\n" + EVIL
    assert statuses(serve, form, [forged], websocket=SAME, proxy_hops=2, **FORWARDED) == [400]


def test_without_a_proxy_it_is_the_connections_origin(serve, form, pki):
    assert statuses(serve, form, ["Origin: http://x\r\n", APP, "Origin: https://x\r\n"], websocket=SAME) == [
        101,
        403,
        403,
    ]
    with (
        serve(make_app(form), mode=mode_of(form), websocket=SAME, tls=pki.server_tls()) as srv,
        SyncClient(config=ClientConfig(trust_env=False, tls=pki.client_tls())) as client,
    ):
        url = srv.url(host="localhost")
        client.websocket(url + "/ws", headers={"Origin": url}).close()
        with pytest.raises(WebSocketHandshakeError) as info:
            client.websocket(url + "/ws", headers={"Origin": url.replace("https", "http")})
        assert info.value.status_code == 403


def test_other_origins_beside_the_same(serve, form):
    both = WebSocketConfig(allowed_origins={"same-origin", "https://admin.example"})
    admin = "Origin: https://admin.example\r\n"
    assert statuses(serve, form, [APP, admin, EVIL], websocket=both, **PUBLIC) == [101, 101, 403]
    # A listed origin doesn't depend on the proxy's headers.
    assert statuses(serve, form, ["X-Forwarded-Host: a, b\r\n" + admin], websocket=both, **FORWARDED) == [101]


@pytest.mark.parametrize(("origin", "status"), [("https://app.example", 200), ("https://evil.example", 403)])
def test_over_http2(serve, form, origin, status):
    with (
        serve(make_app(form), mode=mode_of(form), websocket=SAME, **PUBLIC) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s,
    ):
        s.sendall(_h2_open("websocket", "/ws", origin=origin))
        block = next(payload for kind, stream, payload in _h2_frames(s) if stream == 1 and kind == 1)
    # :status 200 is an entry of HPACK's static table, 403 is not.
    assert (b"\x88" in block, b"403" in block) == (status == 200, status == 403), block


# ---------------------------------------------------------------- missing Origin


@pytest.mark.parametrize("allowed", [{"same-origin"}, {"https://app.example"}, {"*"}, None])
def test_require_origin(serve, form, allowed):
    config = WebSocketConfig(allowed_origins=allowed, require_origin=True)
    everybody = 101 if allowed in ({"*"}, None) else 403
    cases = {"": 403, "Origin:\r\n": 403, "Cookie: sid=1\r\n": 403, APP + APP: 403, APP: 101, EVIL: everybody}
    assert statuses(serve, form, list(cases), websocket=config, **PUBLIC) == list(cases.values())


def test_a_missing_origin_is_accepted_by_default_even_with_a_cookie(serve, form):
    assert statuses(serve, form, ["Cookie: sid=1\r\n"], websocket=SAME, **PUBLIC) == [101]


# ---------------------------------------------------------------- application and endpoint


@pytest.mark.parametrize(
    ("own", "expected"),
    [
        (None, [101, 403, 403, 403]),
        (WebSocketConfig(max_message_size=64 << 20), [101, 403, 403, 403]),
        (WebSocketConfig(require_origin=False), [101, 403, 403, 101]),  # still the application's origins
        (WebSocketConfig(allowed_origins={"https://other.example"}), [403, 101, 403, 403]),  # still required
        (WebSocketConfig(allowed_origins={"*"}), [101, 101, 101, 403]),
        (WebSocketConfig(allowed_origins={"*"}, require_origin=False), [101, 101, 101, 101]),
        (WebSocketConfig(allowed_origins=[]), [403, 403, 403, 403]),
    ],
    ids=["default", "limits", "optional", "other", "every", "open", "nobody"],
)
def test_an_endpoint_overrides_each_setting_on_its_own(serve, form, own, expected):
    extras = [APP, "Origin: https://other.example\r\n", EVIL, ""]
    assert statuses(serve, form, extras, own, websocket=STRICT, **PUBLIC) == expected


def test_an_endpoint_opts_in(serve, form):
    extras = [APP, EVIL, ""]
    assert statuses(serve, form, extras, STRICT, **PUBLIC) == [101, 403, 403]
    assert statuses(serve, form, extras, WebSocketConfig(require_origin=True), websocket=SAME, **PUBLIC) == [
        101,
        403,
        403,
    ]


def test_a_public_origin_alone_checks_nothing(serve, form):
    assert statuses(serve, form, [APP, EVIL, ""], **PUBLIC) == [101, 101, 101]


@pytest.mark.parametrize("proxy_form", ["async", "sync"])
def test_a_proxy_response_refuses_before_the_upstream(serve, proxy_form):
    asked: list[str] = []
    upstream = Application()

    @upstream.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        asked.append(request.headers["Origin"])
        await (await request.websocket()).close()

    with serve(upstream) as up:

        def make(client: Any, request: Any) -> ProxyResponse:
            return ProxyResponse(client, up.url(), websocket=STRICT)

        with proxied(serve, proxy_form, up.url(), make, server=dict(PUBLIC)) as srv:
            port = srv.server.addresses[0].port
            answers = [raw_request(port, handshake("/ws", extra=extra)).split(b" ")[1] for extra in (EVIL, "", APP)]
    assert answers == [b"403", b"403", b"101"]
    assert asked == ["https://app.example"]


# ---------------------------------------------------------------- configuration


def test_origin_allowed():
    assert SAME.allowed_origins == frozenset({"same-origin"})
    assert WebSocketConfig(allowed_origins=[" Same-Origin "]) == SAME
    assert SAME.origin_allowed("https://app.example:443", public_origin="https://app.example")
    assert SAME.origin_allowed("https://app.example", public_origin="HTTPS://App.example:443")
    assert not SAME.origin_allowed("https://evil.example", public_origin="https://app.example")
    assert not SAME.origin_allowed("null", public_origin="https://app.example")
    # Unknown: nothing is the same.
    assert not SAME.origin_allowed("https://app.example")
    assert not SAME.origin_allowed("same-origin")
    assert not SAME.origin_allowed("same-origin", public_origin="https://app.example")
    # Only the entry opts in.
    listed = WebSocketConfig(allowed_origins={"https://a.example"})
    assert not listed.origin_allowed("https://app.example", public_origin="https://app.example")


def test_origin_allowed_without_an_origin():
    assert WebSocketConfig().require_origin is None
    assert WebSocketConfig().origin_allowed(None) and SAME.origin_allowed(None)
    for allowed in (None, {"*"}, {"same-origin"}):
        config = WebSocketConfig(allowed_origins=allowed, require_origin=True)
        assert not config.origin_allowed(None) and not config.origin_allowed(" ")


def test_invalid_settings():
    for bad in ("same_origin", "same-origin:443", "sameorigin", "self"):
        with pytest.raises(ValueError, match="invalid origin"):
            WebSocketConfig(allowed_origins=[bad])
    with pytest.raises(TypeError, match="must be a collection of strings, not str"):
        WebSocketConfig(allowed_origins="same-origin")
    for value in (1, "yes"):
        with pytest.raises(TypeError, match="require_origin must be a bool or None"):
            WebSocketConfig(require_origin=value)  # type: ignore[arg-type]
