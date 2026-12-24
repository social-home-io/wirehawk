"""The login by message in docs/websockets.md, run as it is written there, in both forms.

A deadline, one small message from a stranger, ``LoginProtection`` around the token, commands only for users
(some only for administrators), and events that one slow subscriber can't hold up.
"""

from __future__ import annotations

import contextlib
import re
import time
from pathlib import Path
from typing import Any

import pytest
from wirehawk import ConnectionClosedError, WebSocketHandshakeError
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import BanScope, ExecutionMode, WebSocketConfig, WSMsgType
from wirehawk.websocket import SyncWebSocket

CFG = ClientConfig(trust_env=False)
PLAIN = WebSocketConfig(compression=False)
DOC = Path(__file__).resolve().parent.parent / "docs" / "websockets.md"
ADA, BOB = "token-of-ada", "token-of-bob"  # an administrator, and a user

FORMS = [
    pytest.param("async", ExecutionMode.AUTO, id="async"),
    pytest.param("sync", ExecutionMode.AUTO, id="sync"),
    pytest.param("sync", ExecutionMode.THREADED, id="sync-threaded"),
]
pytestmark = pytest.mark.parametrize(("form", "mode"), FORMS)


def example(form: str, **replace: str) -> dict[str, Any]:
    """The module of the documented example; ``replace`` swaps one piece of its text for another."""
    section = DOC.read_text().split("### A login by message, with limits", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```python\n(.*?)```", section, re.S)
    assert len(blocks) == 2, "the section has the async and the sync example"
    source = blocks[0 if form == "async" else 1]
    assert ("async def api" in source) is (form == "async")
    for old, new in replace.items():
        assert source.count(old) == 1, old
        source = source.replace(old, new)
    namespace: dict[str, Any] = {"__name__": f"websocket_login_{form}", "BanScope": BanScope}
    exec(compile(source, f"{DOC}:{form}", "exec"), namespace)
    return namespace


def connect(client: SyncClient, srv: Any, config: WebSocketConfig = PLAIN) -> SyncWebSocket:
    ws = client.websocket(srv.url().replace("http", "ws") + "/api/websocket", config=config)
    assert ws.receive_json(timeout=5) == {"type": "auth_required"}
    return ws


def login(client: SyncClient, srv: Any, token: str, config: WebSocketConfig = PLAIN) -> SyncWebSocket:
    ws = connect(client, srv, config)
    ws.send_json({"type": "auth", "access_token": token})
    assert ws.receive_json(timeout=5) == {"type": "auth_ok"}
    return ws


def call(ws: SyncWebSocket, id_: int, type_: str, **fields: Any) -> dict[str, Any]:
    ws.send_json({"id": id_, "type": type_, **fields})
    answer: dict[str, Any] = ws.receive_json(timeout=5)
    return answer


def closed_with(ws: SyncWebSocket, code: int, reason: str | None = None) -> None:
    msg = ws.receive(timeout=5)
    assert msg.type is WSMsgType.CLOSE, msg
    assert msg.close_code == code, msg
    if reason is not None:
        assert msg.reason == reason


def test_login_then_commands_by_role(serve, form, mode):
    ns = example(form)
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        ada, bob = login(c, srv, ADA), login(c, srv, BOB)
        assert call(bob, 1, "ping") == {"id": 1, "type": "result", "success": True, "result": "pong"}
        assert call(bob, 2, "reboot") == {"id": 2, "type": "result", "success": False, "error": "unknown_command"}
        # A command for administrators: refused for bob, and nothing was published.
        assert call(bob, 3, "subscribe_events")["success"] is True
        assert call(bob, 4, "fire_event", data="mine") == {
            "id": 4,
            "type": "result",
            "success": False,
            "error": "unauthorized",
        }
        assert call(ada, 1, "fire_event", data={"n": 1})["success"] is True
        event = bob.receive(timeout=5)
        assert event.type is WSMsgType.TEXT  # encoded once as bytes, and still a text message
        assert event.json() == {"type": "event", "event": {"data": {"n": 1}, "by": "ada"}}
        # Messages that are no commands are answered, and the session goes on.
        bob.send_text("no json")
        assert bob.receive_json(timeout=5) == {"type": "result", "success": False, "error": "invalid_format"}
        bob.send_json({"id": 5, "type": ["ping"]})
        assert bob.receive_json(timeout=5)["error"] == "invalid_format"
        assert call(bob, 6, "ping")["result"] == "pong"
        bob.send_bytes(b"\x00")
        closed_with(bob, 1003)
        ada.close()
    for _ in range(200):
        if not ns["subscribers"]:
            break
        time.sleep(0.01)
    assert not ns["subscribers"]


def test_login_deadline(serve, form, mode):
    ns = example(form)
    ns["LOGIN_SECONDS"] = 0.3
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        ws = connect(c, srv)
        start = time.monotonic()
        closed_with(ws, 4408, "login timeout")
        assert 0.2 < time.monotonic() - start < 3
        # A login in time is not affected by the deadline afterwards.
        ada = login(c, srv, ADA)
        time.sleep(0.5)
        assert call(ada, 1, "ping")["result"] == "pong"


@pytest.mark.parametrize(
    "first",
    [
        '{"id": 1, "type": "fire_event", "data": "from a stranger"}',  # a command before the login
        '{"type": "auth"}',
        '{"type": "auth", "access_token": 7}',
        '["auth"]',
        "no json",
        b"\x00\x01",  # a binary message that is no JSON
        b'{"type":"auth","access_token":"token-of-ada"}',
    ],
    ids=["command", "no-token", "token-not-text", "list", "no-json", "binary", "binary-login"],
)
def test_first_message_must_be_the_login(serve, form, mode, first):
    ns = example(form, **{"networks=RateLimiter(20, 15 * 60)": "networks=RateLimiter(1, 15 * 60)"})
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        bob = login(c, srv, BOB)
        assert call(bob, 1, "subscribe_events")["success"] is True
        ws = connect(c, srv)
        if isinstance(first, bytes):
            ws.send_bytes(first)
        else:
            ws.send_text(first)
        closed_with(ws, 4400, "login expected")  # nothing else was sent: no answer, no event
        # It counted nowhere, and no command ran: the first event bob sees is ada's.
        ada = login(c, srv, ADA)
        assert call(ada, 1, "fire_event", data="real")["success"] is True
        assert bob.receive_json(timeout=5)["event"] == {"data": "real", "by": "ada"}
        # ... and the network still has its one attempt.
        ws = connect(c, srv)
        ws.send_json({"type": "auth", "access_token": "guess"})
        assert ws.receive_json(timeout=5) == {"type": "auth_invalid"}
        closed_with(ws, 4401, "unauthorized")


@pytest.mark.parametrize("compressed", [False, True], ids=["plain", "deflate"])
def test_message_size_before_and_after_the_login(serve, form, mode, compressed):
    ns = example(form)
    config = WebSocketConfig(compression=compressed)
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        # A stranger: LOGIN_BYTES and not one more, also when it is compressed to a few bytes.
        ws = connect(c, srv, config)
        assert bool(ws.extensions) is compressed
        ws.send_text('{"type": "auth", "access_token": "' + "a" * ns["LOGIN_BYTES"] + '"}')
        closed_with(ws, 1009)
        # A login of exactly LOGIN_BYTES is read (and its token is wrong).
        ws = connect(c, srv, config)
        frame = '{"type": "auth", "access_token": "%s"}'
        ws.send_text(frame % ("a" * (ns["LOGIN_BYTES"] - len(frame % ""))))
        assert ws.receive_json(timeout=5) == {"type": "auth_invalid"}
        closed_with(ws, 4401, "unauthorized")
        # A user: SESSION_BYTES, from the first message after the answer to the login.
        ada = login(c, srv, ADA, config)
        assert call(ada, 1, "ping", pad="p" * (ns["SESSION_BYTES"] - 64))["result"] == "pong"
        with contextlib.suppress(ConnectionClosedError):  # refused by its first bytes, while the rest is on its way
            ada.send_json({"id": 2, "type": "ping", "pad": "p" * ns["SESSION_BYTES"]})
        msg = ada.receive(timeout=5)
        assert msg.type is WSMsgType.CLOSE and msg.close_code in (1009, 1006)  # 1006: reset while it still sent


def test_wrong_tokens_use_up_the_attempts_of_the_network(serve, form, mode):
    ns = example(form, **{"networks=RateLimiter(20, 15 * 60)": "networks=RateLimiter(2, 15 * 60)"})
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        for _ in range(5):  # right ones are given back
            login(c, srv, ADA).close()
        for _ in range(2):
            ws = connect(c, srv)
            ws.send_json({"type": "auth", "access_token": "guess"})
            assert ws.receive_json(timeout=5) == {"type": "auth_invalid"}
            closed_with(ws, 4401, "unauthorized")
        for token in ("guess", ADA):  # now the right one has to wait, too
            ws = connect(c, srv)
            ws.send_json({"type": "auth", "access_token": token})
            closed_with(ws, 4429, "too many attempts")


@pytest.mark.parametrize("scope", [BanScope.LOGIN, BanScope.APPLICATION])
def test_wrong_tokens_get_the_network_banned(serve, form, mode, scope):
    bans = "bans=BanList(strikes=2, window=3600, exempt=()), ban_scope=BanScope." + scope.name
    ns = example(form, **{"bans=BanList(strikes=30, window=3600)": bans})
    assert ns["app"].login_protection.ban_scope is scope
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        for _ in range(2):
            ws = connect(c, srv)
            ws.send_json({"type": "auth", "access_token": "guess"})
            assert ws.receive_json(timeout=5) == {"type": "auth_invalid"}
            closed_with(ws, 4401)
        if scope is BanScope.LOGIN:  # the upgrade is served, the attempt is refused
            ws = connect(c, srv)
            ws.send_json({"type": "auth", "access_token": ADA})
            closed_with(ws, 4403, "banned")
        else:  # the application refuses the client before the upgrade
            with pytest.raises(WebSocketHandshakeError) as refused:
                connect(c, srv)
            assert refused.value.status_code == 403


@pytest.mark.timeout(60)
def test_a_subscriber_that_does_not_read_is_dropped(serve, form, mode):
    ns = example(form)
    ns["OUTBOX"] = 4
    stalled = WebSocketConfig(compression=False, max_queue=1, max_queue_bytes=1, ping_interval=None)
    data = "e" * (256 * 1024)
    with serve(ns["app"], mode=mode, handler_threads=8) as srv, SyncClient(config=CFG) as c:
        ada, bob, slow = login(c, srv, ADA), login(c, srv, BOB), login(c, srv, BOB, stalled)
        for ws in (bob, slow):
            assert call(ws, 1, "subscribe_events")["success"] is True
        assert len(ns["subscribers"]) == 2
        fired = 0
        while len(ns["subscribers"]) == 2:  # slow reads nothing: its connection fills, then its queue
            fired += 1
            assert fired < 2000, "the slow subscriber was never dropped"
            # Each answer comes at once, and bob gets every event, in order: nobody waits for slow.
            assert call(ada, fired, "fire_event", data=[fired, data]) == {
                "id": fired,
                "type": "result",
                "success": True,
                "result": None,
            }
            assert bob.receive_json(timeout=5)["event"]["data"][0] == fired
        assert fired > ns["OUTBOX"]
        # The others go on, and slow finds its connection dropped once it reads.
        assert call(ada, fired + 1, "fire_event", data="after")["success"] is True
        assert bob.receive_json(timeout=5)["event"]["data"] == "after"
        for _ in range(fired + 1):
            msg = slow.receive(timeout=5)
            if msg.type is WSMsgType.CLOSE:
                break
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1006
