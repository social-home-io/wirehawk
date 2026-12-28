"""``HardenedServerConfig``: stricter defaults, and how they work together with the application's policies."""

from __future__ import annotations

import re
import socket
from contextlib import ExitStack
from dataclasses import FrozenInstanceError, dataclass, fields, replace
from pathlib import Path
from typing import Any

import pytest
from wirehawk import WebSocketHandshakeError
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient, SyncResponse
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    AuthConfig,
    AuthPolicy,
    BanList,
    CORSConfig,
    ExecutionMode,
    HardenedServerConfig,
    Request,
    RequestKey,
    Response,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    SyncBanMiddleware,
    SyncRequest,
    WebSocketConfig,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
DOCS = Path(__file__).parents[1] / "docs" / "security-profile.md"
CHANGED = {"limits", "timeouts", "websocket", "security_headers", "strict_paths"}
MIB = 1024 * 1024
APP = "https://app.example"
CLIENT, OTHER = "198.51.100.7", "198.51.100.8"


# ------------------------------------------------------------------ the defaults
def test_the_defaults_of_server_config_stay():
    config = ServerConfig()
    assert config.limits == ServerLimits()
    assert (config.limits.max_body_size, config.limits.max_connections_per_client) == (64 * MIB, 0)
    assert config.timeouts == ServerTimeouts() and config.timeouts.body_total is None
    assert config.websocket.allowed_origins is None
    assert config.security_headers is None and config.strict_paths is False
    assert type(Application().config) is ServerConfig


def test_only_the_documented_defaults_differ():
    plain, hardened = ServerConfig(), HardenedServerConfig()
    assert [f.name for f in fields(hardened)] == [f.name for f in fields(plain)]
    assert {f.name for f in fields(plain) if getattr(plain, f.name) != getattr(hardened, f.name)} == CHANGED
    assert hardened.limits == ServerLimits(max_body_size=MIB, max_connections_per_client=100)
    assert hardened.timeouts == ServerTimeouts(body_total=300)
    assert hardened.websocket == WebSocketConfig(allowed_origins=())
    assert hardened.security_headers == SecurityHeadersConfig()
    assert hardened.strict_paths is True


def test_the_native_config_has_them():
    native = HardenedServerConfig(trusted_proxies=["192.0.2.1"]).to_native()
    assert (native.limits.max_body_size, native.limits.max_connections_per_client) == (MIB, 100)
    assert native.limits.exempt_clients == ["192.0.2.1/32"]
    assert ("X-Frame-Options", "DENY") in native.error_headers


@pytest.mark.parametrize("name", sorted(CHANGED - {"websocket"}))  # which has a test of its own
def test_an_explicit_setting_wins_also_if_it_is_the_usual_default(name):
    usual = getattr(ServerConfig(), name)
    config = HardenedServerConfig(**{name: usual})
    assert getattr(config, name) == usual
    for other in CHANGED - {name}:
        assert getattr(config, other) == getattr(HardenedServerConfig(), other)


def test_a_websocket_section_for_something_else_keeps_the_origin_check():
    """None is "not set": the most natural change of the profile must not open WebSockets to every site."""
    config = HardenedServerConfig(websocket=WebSocketConfig(ping_interval=30))
    assert config.websocket == WebSocketConfig(ping_interval=30, allowed_origins=())
    assert not config.websocket.origin_allowed(APP)
    for origins in ({"*"}, {APP}):
        chosen = WebSocketConfig(allowed_origins=origins)
        assert HardenedServerConfig(websocket=chosen).websocket is chosen
        assert chosen.origin_allowed(APP)
    assert ServerConfig(websocket=WebSocketConfig(ping_interval=30)).websocket.allowed_origins is None


@pytest.mark.parametrize("bad", [None, {"ping_interval": 30}])
def test_the_websocket_section_must_be_a_config(bad):
    with pytest.raises(TypeError, match="websocket must be a WebSocketConfig"):
        HardenedServerConfig(websocket=bad)


def test_replace_keeps_every_setting():
    config = HardenedServerConfig(strict_paths=False, debug=True)
    changed = replace(config, server_header="")
    assert type(changed) is HardenedServerConfig
    assert (changed.strict_paths, changed.debug, changed.server_header) == (False, True, "")
    assert changed.limits == HardenedServerConfig().limits


def test_it_is_checked_and_frozen_like_any_config():
    with pytest.raises(ValueError, match="forwarded_origin needs trusted_proxies"):
        HardenedServerConfig(forwarded_origin=True)
    with pytest.raises(TypeError, match="security_headers"):
        HardenedServerConfig(security_headers=True)  # type: ignore[arg-type]
    config = HardenedServerConfig()
    with pytest.raises(FrozenInstanceError):
        config.strict_paths = False  # type: ignore[misc]
    assert not hasattr(config, "__dict__")


def test_the_check_of_requests_from_other_sites_stays_the_choice_of_the_application():
    assert Application(config=HardenedServerConfig()).cross_site is None


# ------------------------------------------------------------------ with the application's policies
@dataclass(frozen=True)
class User:
    name: str
    permissions: frozenset[str] = frozenset()


USER = RequestKey("user", User)
USERS = {"ann": User("ann", frozenset({"write"})), "bob": User("bob")}
ANN, BOB = {"X-Test-User": "ann"}, {"X-Test-User": "bob"}


@dataclass
class Setup:
    app: Application
    bans: BanList
    #: What ran, in order.
    seen: list[str]


def build(mode: ExecutionMode, config: ServerConfig | None = None) -> Setup:
    """Every policy at once. Each one notes that it ran."""
    seen: list[str] = []
    bans = BanList(strikes=1)

    def find(request: Request) -> User | None:
        seen.append("verify")
        return USERS.get(request.headers.get("x-test-user", ""))

    def allow(user: User, permissions: frozenset[str]) -> bool:
        seen.append("authorize")
        return permissions <= user.permissions

    config = config or HardenedServerConfig(trusted_proxies=["127.0.0.1"])
    cors = CORSConfig(allowed_origins=[APP], allowed_headers=["X-Test-User"])
    challenges = ["Bearer"]
    if mode is AUTO:

        async def verify(request: AsyncRequest) -> User | None:
            return find(request)

        async def authorize(request: AsyncRequest, user: User, permissions: frozenset[str]) -> bool:
            return allow(user, permissions)

        async def note(request: AsyncRequest, handler: Any) -> Any:
            seen.append("middleware")
            return await handler(request)

        app = Application(
            config=config,
            cors=cors,
            auth=AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=challenges),
            middlewares=[AsyncBanMiddleware(bans), note],
        )

        @app.post("/write", permissions=["write"])
        async def write(request: AsyncRequest) -> Response:
            seen.append("handler")
            return Response(text=str(len(await request.read())))

        @app.post("/upload", max_body_size=2 * MIB)
        async def upload(request: AsyncRequest) -> Response:
            return Response(text=str(len(await request.read())))

        @app.get("/files/{name}", auth_policy=AuthPolicy.PUBLIC)
        async def file(request: AsyncRequest) -> Response:
            return Response(text=request.match_info["name"])

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            # A config of its own for the size: the origins are still the application's.
            sock = await request.websocket(config=WebSocketConfig(max_message_size=100))
            await sock.send_text(request[USER].name)

    else:

        def verify_sync(request: SyncRequest) -> User | None:
            return find(request)

        def authorize_sync(request: SyncRequest, user: User, permissions: frozenset[str]) -> bool:
            return allow(user, permissions)

        def note_sync(request: SyncRequest, handler: Any) -> Any:
            seen.append("middleware")
            return handler(request)

        app = Application(
            config=config,
            cors=cors,
            auth=AuthConfig(principal=USER, verify=verify_sync, authorize=authorize_sync, challenges=challenges),
            middlewares=[SyncBanMiddleware(bans), note_sync],
        )

        @app.post("/write", permissions=["write"])
        def write_sync(request: SyncRequest) -> Response:
            seen.append("handler")
            return Response(text=str(len(request.read())))

        @app.post("/upload", max_body_size=2 * MIB)
        def upload_sync(request: SyncRequest) -> Response:
            return Response(text=str(len(request.read())))

        @app.get("/files/{name}", auth_policy=AuthPolicy.PUBLIC)
        def file_sync(request: SyncRequest) -> Response:
            return Response(text=request.match_info["name"])

        @app.websocket("/ws")
        def ws_sync(request: SyncRequest) -> None:
            sock = request.websocket(config=WebSocketConfig(max_message_size=100))
            sock.send_text(request[USER].name)

    return Setup(app, bans, seen)


modes = pytest.mark.parametrize("mode", [AUTO, THREADED], ids=["auto", "threaded"])
versions = pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2], ids=["h1", "h2"])


def raw_request(port: int, head: str) -> tuple[int, dict[str, str]]:
    """Send ``head`` as it is: the client would normalize the path."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(head.replace("\n", "\r\n").encode() + b"Host: x\r\nConnection: close\r\n\r\n")
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    status, *lines = out.partition(b"\r\n\r\n")[0].decode().split("\r\n")
    return int(status.split()[1]), {k.lower(): v for k, _, v in (line.partition(": ") for line in lines)}


def port_of(srv: Any) -> int:
    return int(srv.server.addresses[0].port)


def assert_covered(headers: Any) -> None:
    """The preset and the CORS headers are there."""
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["access-control-allow-origin"] == APP


@modes
@versions
def test_the_policies_run_in_the_documented_order(serve, mode, version):
    setup = build(mode)
    seen = setup.seen

    with serve(setup.app, mode=mode) as srv, SyncClient(config=replace(CFG, http_version=version)) as c:

        def ask(method: str, path: str, status: int, *ran: str, **headers: str) -> SyncResponse:
            seen.clear()
            extra = {name.replace("_", "-"): value for name, value in headers.items()}
            response = c.request(method, srv.url() + path, headers={"Origin": APP, **extra})
            assert (response.status_code, seen) == (status, list(ran)), path
            assert_covered(response.headers)
            return response

        # A preflight has no credentials: neither middlewares nor the guard see it.
        preflight = {"Access_Control_Request_Method": "POST", "Access_Control_Request_Headers": "x-test-user"}
        ask("OPTIONS", "/write", 204, **preflight)
        # The guard goes by the route, after the middlewares.
        ask("GET", "/missing", 404, "middleware")
        ask("GET", "/write", 405, "middleware")
        assert ask("POST", "/write", 401, "middleware", "verify").headers["www-authenticate"] == "Bearer"
        ask("POST", "/write", 403, "middleware", "verify", "authorize", X_Test_User="bob")
        ask("POST", "/write", 200, "middleware", "verify", "authorize", "handler", X_Test_User="ann")
        ask("GET", "/files/a", 200, "middleware")


@modes
def test_an_ambiguous_path_ends_before_everything_else(serve, mode):
    setup = build(mode)
    with serve(setup.app, mode=mode) as srv:
        for path in ("/files/a%2Fb", "/files//a", "/x/../files/a", "/files/%2e%2e", "/files\\a"):
            preflight = f"OPTIONS {path} HTTP/1.1\nOrigin: {APP}\nAccess-Control-Request-Method: GET\n"
            for head in (f"GET {path} HTTP/1.1\nOrigin: {APP}\n", preflight):
                status, headers = raw_request(port_of(srv), head)
                assert (status, setup.seen) == (404, []), head
                assert_covered(headers)
        # Only the path counts: the query belongs to the handler.
        assert raw_request(port_of(srv), "GET /files/a?next=//b/../%2F HTTP/1.1\n")[0] == 200


@modes
def test_strict_paths_can_be_turned_off_alone(serve, mode):
    setup = build(mode, HardenedServerConfig(strict_paths=False))
    with serve(setup.app, mode=mode) as srv:
        status, headers = raw_request(port_of(srv), f"GET /files/a%2Fb HTTP/1.1\nOrigin: {APP}\n")
    assert status == 200
    assert_covered(headers)


@modes
def test_a_ban_counts_for_the_client_behind_the_proxy(serve, mode):
    setup = build(mode)
    setup.bans.strike(CLIENT)
    with serve(setup.app, mode=mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/files/a"
        banned = c.get(url, headers={"X-Forwarded-For": CLIENT, "Origin": APP})
        assert (banned.status_code, setup.seen) == (403, [])
        assert_covered(banned.headers)
        assert c.get(url, headers={"X-Forwarded-For": OTHER}).status_code == 200
        # What the client wrote itself stands left of its address.
        assert c.get(url, headers={"X-Forwarded-For": f"{OTHER}, {CLIENT}"}).status_code == 403


@modes
def test_without_trusted_proxies_nobody_can_name_another_client(serve, mode):
    setup = build(mode, HardenedServerConfig())
    setup.bans.strike(CLIENT)
    with serve(setup.app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/files/a", headers={"X-Forwarded-For": CLIENT}).status_code == 200


@modes
@versions
def test_the_body_limit_comes_after_the_guard(serve, mode, version):
    setup = build(mode)
    big = b"x" * (MIB + 1)
    with serve(setup.app, mode=mode) as srv, SyncClient(config=replace(CFG, http_version=version)) as c:

        def post(path: str, content: bytes, **options: Any) -> SyncResponse:
            return c.post(srv.url() + path, content=content, **options)

        assert post("/write", big, headers=BOB).status_code == 403
        assert "handler" not in setup.seen
        refused = post("/write", big, headers={**ANN, "Origin": APP})
        assert refused.status_code == 413
        assert_covered(refused.headers)
        assert post("/write", big[:MIB], headers=ANN).text == str(MIB)
        assert post("/upload", big, headers=ANN).text == str(MIB + 1)  # the route's own limit


@modes
def test_an_error_of_the_server_itself_has_the_preset_but_no_cors(serve, mode):
    setup = build(mode)
    many = "".join(f"X-H{i}: v\n" for i in range(200))
    with serve(setup.app, mode=mode) as srv:
        status, headers = raw_request(port_of(srv), f"GET /files/a HTTP/1.1\nOrigin: {APP}\n{many}")
    assert (status, setup.seen) == (431, [])
    assert headers["x-frame-options"] == "DENY"
    assert "access-control-allow-origin" not in headers


@modes
@versions
def test_websockets_need_credentials_and_a_listed_origin(serve, mode, version):
    config = replace(CFG, http_version=version)

    def handshake(c: SyncClient, url: str, **headers: str) -> int | str:
        try:
            with c.websocket(url, headers={k.replace("_", "-"): v for k, v in headers.items()}) as ws:
                return ws.receive_text(timeout=5)
        except WebSocketHandshakeError as exc:
            assert exc.headers is not None and exc.headers["x-frame-options"] == "DENY"
            assert exc.status_code is not None
            return exc.status_code

    setup = build(mode)
    with serve(setup.app, mode=mode) as srv, SyncClient(config=config) as c:
        url = srv.url() + "/ws"
        assert handshake(c, url, Origin=APP) == 401
        # The CORS config allows this origin. That says nothing about WebSockets.
        assert handshake(c, url, Origin=APP, X_Test_User="ann") == 403
        assert handshake(c, url, X_Test_User="ann") == "ann"  # no browser

    setup = build(mode, HardenedServerConfig(websocket=WebSocketConfig(allowed_origins=[APP])))
    with serve(setup.app, mode=mode) as srv, SyncClient(config=config) as c:
        url = srv.url() + "/ws"
        assert handshake(c, url, Origin=APP, X_Test_User="ann") == "ann"
        assert handshake(c, url, Origin="https://evil.example", X_Test_User="ann") == 403


@pytest.mark.parametrize("trusted", [True, False], ids=["trusted-proxy", "client"])
def test_connections_per_client(serve, trusted):
    config = HardenedServerConfig(trusted_proxies=["127.0.0.1"] if trusted else [])
    setup = build(AUTO, config)
    with serve(setup.app) as srv, ExitStack() as stack:
        for _ in range(100):
            stack.enter_context(socket.create_connection(("127.0.0.1", port_of(srv)), timeout=5))
        with socket.create_connection(("127.0.0.1", port_of(srv)), timeout=5) as s:
            try:
                s.sendall(b"GET /files/a HTTP/1.1\r\nHost: x\r\n\r\n")
                answer = s.recv(100)
            except ConnectionError:
                answer = b""
    assert answer.startswith(b"HTTP/1.1 200 ") if trusted else answer == b""


# ------------------------------------------------------------------ the examples of the documentation
def example(mode: ExecutionMode) -> dict[str, Any]:
    """Run the complete example for ``mode``, with a user store in place of the reader's."""
    if not DOCS.exists():
        pytest.skip("needs the docs directory of the repository")
    blocks = re.findall(r"^```python\n(.*?)^```", DOCS.read_text(encoding="utf-8"), re.M | re.S)
    (source,) = [b for b in blocks if "AuthConfig(" in b and ("ExecutionMode.THREADED" in b) is (mode is THREADED)]
    namespace: dict[str, Any] = {"__name__": "example"}
    exec(compile(source, str(DOCS), "exec", dont_inherit=True), namespace)
    users = {"t-ann": namespace["User"]("ann", frozenset({"avatars:write"})), "t-bob": namespace["User"]("bob")}
    if mode is AUTO:

        async def find_user(token: str) -> Any:
            return users.get(token)

        namespace["find_user"] = find_user
    else:
        namespace["find_user"] = users.get
    return namespace


@modes
def test_the_documented_example(serve, mode):
    ns = example(mode)
    app: Application = ns["app"]
    assert isinstance(app.config, HardenedServerConfig) and app.config.execution.mode is mode
    ann, bob = {"Authorization": "Bearer t-ann"}, {"Authorization": "Bearer t-bob"}
    with (
        serve(app, mode=mode, trusted_proxies=["127.0.0.1"]) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        assert c.get("/health").status_code == 200
        assert c.get("/items").status_code == 401

        # The query: one known parameter, once, within its bounds.
        assert c.get("/items", headers=bob).json() == {"user": "bob", "limit": 20}
        assert c.get("/items?limit=100", headers=bob).json()["limit"] == 100
        bad = ["limit=0", "limit=101", "limit=-1", "limit=", "limit=1&limit=2", "x=1", "limit=%C2%B2", "limit=%FF"]
        for query in [*bad, "limit=" + "9" * 5000]:
            assert c.get(f"/items?{query}", headers=bob).status_code == 400, query

        assert c.put("/avatar", content=b"x", headers=bob).status_code == 403
        assert c.put("/avatar", content=b"x" * 2 * MIB, headers=ann).status_code == 204
        assert c.put("/avatar", content=b"x" * (4 * MIB + 1), headers=ann).status_code == 413

        preflight = c.request(
            "OPTIONS",
            "/avatar",
            headers={
                "Origin": APP,
                "Access-Control-Request-Method": "PUT",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        assert preflight.status_code == 204

        # Guessing: only the network that does it is limited. A right token doesn't count.
        guess = {"Authorization": "Bearer wrong", "X-Forwarded-For": CLIENT}
        for _ in range(ns["protection"].networks.limit):
            assert c.get("/items", headers=guess).status_code == 401
        limited = c.get("/items", headers={**guess, "Origin": APP})
        assert limited.status_code == 429 and int(limited.headers["retry-after"]) > 0
        assert_covered(limited.headers)
        assert c.get("/items", headers={**ann, "X-Forwarded-For": OTHER}).status_code == 200

        # A ban covers the public routes as well.
        ns["protection"].bans.ban(CLIENT, 60)
        assert c.get("/health", headers={"X-Forwarded-For": CLIENT}).status_code == 403
        assert c.get("/health", headers={"X-Forwarded-For": OTHER}).status_code == 200


def test_the_documented_way_to_change_one_limit():
    if not DOCS.exists():
        pytest.skip("needs the docs directory of the repository")
    (source,) = re.findall(r"^```python\n(from dataclasses import replace\n.*?)^```", DOCS.read_text(), re.M | re.S)
    namespace: dict[str, Any] = {}
    exec(source, namespace)
    limits = namespace["config"].limits
    assert (limits.max_body_size, limits.max_connections_per_client) == (8 * MIB, 100)
