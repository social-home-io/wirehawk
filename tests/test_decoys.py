"""``Application.add_decoys()``: paths that only scanners ask for count towards a ban."""

from __future__ import annotations

import asyncio
import re
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    AsyncView,
    BanList,
    CrossSiteConfig,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    LoginProtection,
    RateLimiter,
    Response,
    Route,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerConfig,
    SyncBanMiddleware,
    SyncRequest,
)

Kind, Outcome, Reason = SecurityEventKind, SecurityEventOutcome, SecurityEventReason
ME = ip_network("127.0.0.1/32")
PATHS = ["/.env", "/wp-login.php"]
DENIED = (Kind.DECOY, Outcome.DENIED, Reason.PROBED, "/.env")
FROM_BROWSER = (Kind.DECOY, Outcome.DENIED, Reason.FROM_BROWSER, "/.env")


async def ahandler(request: AsyncRequest) -> Response:
    return Response(text="ok")


def shandler(request: SyncRequest) -> Response:
    return Response(text="ok")


FORMS = pytest.mark.parametrize(
    ("handler", "mode", "middleware"),
    [
        (ahandler, ExecutionMode.AUTO, AsyncBanMiddleware),
        (shandler, ExecutionMode.AUTO, AsyncBanMiddleware),
        (shandler, ExecutionMode.THREADED, SyncBanMiddleware),
    ],
    ids=["async", "sync", "threaded"],
)


def ban_list(**options: Any) -> BanList:
    return BanList(**{"strikes": 2, "exempt": (), **options})


def short(events: list[SecurityEvent]) -> list[tuple[Any, ...]]:
    return [(e.kind, e.outcome, e.reason, e.route) for e in events]


def client(srv: Any, **headers: str) -> SyncClient:
    return SyncClient(trust_env=False, base_url=srv.url(), headers=headers)


@FORMS
def test_a_scanner_gets_banned(serve, handler, mode, middleware) -> None:
    events: list[SecurityEvent] = []
    bans = ban_list()
    app = Application(middlewares=[middleware(bans)], on_security_event=events.append)
    app.get("/")(handler)
    app.add_decoys(PATHS, bans=bans)
    with serve(app, mode=mode) as srv, client(srv) as c:
        assert c.get("/").status_code == 200
        first, unknown = c.get("/.env"), c.get("/other")
        assert (first.status_code, first.text) == (unknown.status_code, unknown.text) == (404, "404: Not Found")
        assert set(first.headers) == set(unknown.headers)  # nothing tells a decoy from an unknown path
        assert short(events) == [DENIED] and not bans.active()
        # Any method and any of the decoys. The one that gets the client banned is answered like the others,
        # unless a middleware refuses it.
        c.post("/wp-login.php", data={"log": "admin"})
        assert list(bans.active()) == [ME]
        assert c.get("/").status_code == 403
    assert short(events)[1:3] == [
        (Kind.DECOY, Outcome.DENIED, Reason.PROBED, "/wp-login.php"),
        (Kind.BAN, Outcome.IMPOSED, Reason.TOO_MANY_FAILURES, None),
    ]
    assert events[0].method == "GET" and events[1].method == "POST" and events[0].client == ME


@FORMS
@pytest.mark.parametrize(
    "header",
    [
        {"Sec-Fetch-Site": "cross-site"},
        {"Origin": "https://evil.example"},
        {"Referer": "https://evil.example/"},
        {"Accept-Language": "de"},
        {"Accept-Language": ""},
    ],
    ids=["fetch-metadata", "origin", "referer", "language", "empty"],
)
def test_what_a_page_may_have_caused_does_not_count(serve, handler, mode, middleware, header) -> None:
    """Or ``<img src="https://app.example/.env">`` on any page would get its readers banned."""
    events: list[SecurityEvent] = []
    bans = ban_list(strikes=1)
    app = Application(on_security_event=events.append)
    app.get("/")(handler)
    app.add_decoys(PATHS, bans=bans)
    with serve(app, mode=mode) as srv, client(srv) as c:
        assert c.get("/.env", headers=header).status_code == 404
    assert not bans.active()
    assert short(events) == [FROM_BROWSER]


@FORMS
def test_the_probe_that_gets_banned_is_answered(serve, handler, mode, middleware) -> None:
    """Also with a list that ends the client's running requests."""
    bans = ban_list(strikes=1, end_requests=True)
    app = Application(
        login_protection=LoginProtection(networks=RateLimiter(9, 60), accounts=RateLimiter(9, 60), bans=bans)
    )
    app.get("/")(handler)
    app.add_decoys(PATHS, bans=bans)
    with serve(app, mode=mode) as srv, client(srv) as c:
        assert c.get("/.env").status_code == 404
        assert c.get("/").status_code == 403
    assert list(bans.active()) == [ME]


@FORMS
def test_a_ban_list_that_fails_changes_no_answer(serve, caplog, handler, mode, middleware) -> None:
    """Or its error would tell a decoy from an unknown path."""

    class Broken(BanList):
        def strike(self, client: Any, *, keep: Any = None) -> bool:
            raise RuntimeError("no database")

    events: list[SecurityEvent] = []
    app = Application(on_security_event=events.append)
    app.get("/")(handler)
    app.add_decoys(PATHS, bans=Broken())
    with serve(app, mode=mode) as srv, client(srv) as c:
        for path in ("/.env", "/.env", "/other"):
            response = c.get(path)
            assert (response.status_code, response.text) == (404, "404: Not Found")
    assert short(events) == [DENIED, DENIED]
    (record,) = [r for r in caplog.records if r.name == "wirehawk.web" and r.levelname == "ERROR"]  # not one each
    assert "BanList of a decoy" in record.getMessage() and record.exc_info is not None


def test_a_refusal_comes_first(serve) -> None:
    """Whatever refuses the request would do so for any path."""
    events: list[SecurityEvent] = []
    bans = ban_list(strikes=1)
    app = Application(cross_site=CrossSiteConfig(), on_security_event=events.append)
    app.add_decoys(PATHS, bans=bans)
    with serve(app) as srv, client(srv) as c:
        assert c.post("/.env", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert not bans.active() and [e.kind for e in events] == [Kind.CROSS_SITE]


def test_a_proxy_that_stands_for_unknown_clients_gets_no_strike(serve) -> None:
    events: list[SecurityEvent] = []
    bans = ban_list(strikes=1)
    app = Application(on_security_event=events.append)
    app.add_decoys(PATHS, bans=bans)
    with serve(app, trusted_proxies=["127.0.0.1"]) as srv, client(srv) as c:
        assert c.get("/.env").status_code == 404  # no X-Forwarded-For: the client is unknown
        assert not bans.active() and short(events) == [DENIED]
        assert c.get("/.env", headers={"X-Forwarded-For": "203.0.113.7"}).status_code == 404
    assert list(bans.active()) == [ip_network("203.0.113.7/32")]


def test_a_larger_network_is_reported_too(serve) -> None:
    events: list[SecurityEvent] = []
    bans = ban_list(strikes=1, widen=True)
    app = Application(on_security_event=events.append)
    app.add_decoys(PATHS, bans=bans)
    with serve(app, trusted_proxies=["127.0.0.1"]) as srv, client(srv) as c:
        for host in range(1, 9):
            c.get("/.env", headers={"X-Forwarded-For": f"203.0.113.{host}"})
    assert events[-1].reason is Reason.MANY_BANS and events[-1].client == ip_network("203.0.113.0/24")


def test_encoded_spellings_are_the_same_path(serve) -> None:
    bans = ban_list(strikes=2)
    app = Application()
    app.add_decoys(["/.env", "/a b"], bans=bans)
    with serve(app) as srv, client(srv) as c:
        assert c.get("/%2Eenv?x=1").status_code == 404
        assert not bans.active()
        assert c.get("/a%20b").status_code == 404
    assert bans.active()


class View(AsyncView):
    async def get(self) -> Response:
        return Response()


def test_a_decoy_that_a_route_answers_is_refused_at_the_start(tmp_path: Path) -> None:
    def add(kind: str) -> Application:
        app = Application()
        app.add_decoys(["/admin/x"], bans=ban_list())
        app.get("/admin/x/y")(ahandler)  # no path of a decoy
        if kind == "static":
            app.post("/admin/x")(ahandler)
        elif kind == "pattern":
            app.get("/admin/{name}")(ahandler)
        elif kind == "view":
            app.add_view("/admin/{name}", View)
        elif kind == "files":
            app.add_static("/admin", tmp_path)
        elif kind == "regex":
            app.router.add(Route("GET", "/other", ahandler, regex=re.compile("/admin/.*")))
        return app

    for kind in ("static", "pattern", "view", "files", "regex"):
        for make in (Application.make_async_server, Application.make_sync_server):
            app = add(kind)
            server = make(app, ServerConfig())
            with pytest.raises(ValueError, match=r"decoys that a route answers: /admin/x \("):
                started = server.start()
                if started is not None:
                    asyncio.run(started)


def test_a_route_with_its_own_match_on_a_static_path_is_compared(serve) -> None:
    """The router doesn't ask ``match()`` there."""

    class Everything(Route):
        def match(self, path: str) -> dict[str, str] | None:
            return {}

    app = Application()
    app.router.add(Everything("GET", "/a", ahandler))
    app.add_decoys(PATHS, bans=ban_list())
    with serve(app) as srv, client(srv) as c:
        assert c.get("/.env").status_code == 404


def test_a_route_added_later_must_not_answer_a_decoy(serve) -> None:
    app = Application(runtime_routes=True)
    app.add_decoys(PATHS, bans=ban_list())
    with serve(app):
        with pytest.raises(ValueError, match="decoys that a route answers"):
            app.get("/{name}")(ahandler)
        app.get("/a/{name}")(ahandler)
        with pytest.raises(RuntimeError, match="add_decoys"):
            app.add_decoys(["/x"], bans=ban_list())


@pytest.mark.parametrize(
    ("paths", "error", "match"),
    [
        ("/.env", TypeError, "a list of paths"),
        ([b"/.env"], TypeError, "bytes"),
        ([".env"], ValueError, "start with '/'"),
        (["/{name}"], ValueError, "no patterns"),
        (["/a%20b"], ValueError, "as request.path has it"),
        (["/a?b"], ValueError, "as request.path has it"),
        (["/a#b"], ValueError, "as request.path has it"),
    ],
)
def test_refused_paths(paths, error, match) -> None:
    app = Application()
    with pytest.raises(error, match=match):
        app.add_decoys(["/ok", *paths] if isinstance(paths, list) else paths, bans=ban_list())
    app.add_decoys(["/ok"], bans=ban_list())  # nothing of a refused call stays


def test_refused_lists_of_bans() -> None:
    app = Application()
    with pytest.raises(TypeError, match="bans must be a BanList, not NoneType"):
        app.add_decoys(PATHS, bans=None)  # type: ignore[arg-type]
    bans = ban_list()
    app.add_decoys(PATHS, bans=bans)
    app.add_decoys(["/.env", "/.git/config"], bans=bans)  # two modules may name the same
    with pytest.raises(ValueError, match=r"/\.env counts for another BanList"):
        app.add_decoys(["/.env"], bans=ban_list())


def test_off_by_default() -> None:
    """Which paths an application doesn't have is its own business, so the hardened profile names none."""
    for config in (ServerConfig(), HardenedServerConfig(execution=ExecutionConfig())):
        assert Application(config=config)._decoys is None
