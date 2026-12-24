"""The sync/async pairs of the public API (AGENTS.md): names, bases, identical method names."""

from __future__ import annotations

import inspect
from typing import Any

import pytest
import wirehawk
import wirehawk.testing
import wirehawk.web
from wirehawk.client import AsyncClient, Client, SyncClient
from wirehawk.testing import (
    AsyncTestClient,
    AsyncTestServer,
    SyncTestClient,
    SyncTestServer,
    TestClient,
    TestServer,
)
from wirehawk.web import (
    Application,
    AsyncBanPersistence,
    AsyncBanStore,
    AsyncBodyPartReader,
    AsyncBodyReader,
    AsyncMiddleware,
    AsyncMultipartReader,
    AsyncRequest,
    AsyncServer,
    AsyncStreamResponse,
    AsyncView,
    AsyncWebSocket,
    BanPersistence,
    BanStore,
    BodyPartReader,
    BodyReader,
    Middleware,
    MultipartReader,
    Request,
    Response,
    Server,
    StreamResponse,
    SyncBanPersistence,
    SyncBanStore,
    SyncBodyPartReader,
    SyncBodyReader,
    SyncMiddleware,
    SyncMultipartReader,
    SyncRequest,
    SyncServer,
    SyncStreamResponse,
    SyncView,
    SyncWebSocket,
    View,
    WebSocket,
)
from wirehawk.web.routing import MatchInfo

#: (base, async form, sync form)
PAIRS: list[tuple[type[Any], type[Any], type[Any]]] = [
    (Request, AsyncRequest, SyncRequest),
    (View, AsyncView, SyncView),
    (Middleware, AsyncMiddleware, SyncMiddleware),
    (StreamResponse, AsyncStreamResponse, SyncStreamResponse),
    (BanStore, AsyncBanStore, SyncBanStore),
    (BanPersistence, AsyncBanPersistence, SyncBanPersistence),
    (Server, AsyncServer, SyncServer),
    (WebSocket, AsyncWebSocket, SyncWebSocket),
    (BodyReader, AsyncBodyReader, SyncBodyReader),
    (MultipartReader, AsyncMultipartReader, SyncMultipartReader),
    (BodyPartReader, AsyncBodyPartReader, SyncBodyPartReader),
    (TestServer, AsyncTestServer, SyncTestServer),
    (TestClient, AsyncTestClient, SyncTestClient),
    (Client, AsyncClient, SyncClient),
]
IDS = [base.__name__ for base, _, _ in PAIRS]

#: Protocol methods that differ by design between the forms (``async with`` / ``with``, ...).
_FORM_PROTOCOLS = {
    "__aenter__": "__enter__",
    "__aexit__": "__exit__",
    "__aiter__": "__iter__",
    "__await__": None,
}


def public_names(cls: type[Any]) -> set[str]:
    return {name for name in dir(cls) if not name.startswith("_")}


def _is_awaitable_method(cls: type[Any], name: str) -> bool:
    attr = inspect.getattr_static(cls, name)
    func = getattr(attr, "__func__", attr)
    return inspect.iscoroutinefunction(func) or inspect.isasyncgenfunction(func)


@pytest.mark.parametrize(("base", "async_cls", "sync_cls"), PAIRS, ids=IDS)
def test_pair_names_and_bases(base: type[Any], async_cls: type[Any], sync_cls: type[Any]) -> None:
    assert async_cls.__name__ == "Async" + base.__name__
    assert sync_cls.__name__ == "Sync" + base.__name__
    assert issubclass(async_cls, base) and issubclass(sync_cls, base)
    # Never one form a subclass of the other.
    assert not issubclass(async_cls, sync_cls) and not issubclass(sync_cls, async_cls)


@pytest.mark.parametrize(("base", "async_cls", "sync_cls"), PAIRS, ids=IDS)
def test_pair_has_identical_public_method_names(base: type[Any], async_cls: type[Any], sync_cls: type[Any]) -> None:
    assert public_names(async_cls) == public_names(sync_cls)


@pytest.mark.parametrize(("base", "async_cls", "sync_cls"), PAIRS, ids=IDS)
def test_form_specific_methods_live_only_in_the_forms(
    base: type[Any], async_cls: type[Any], sync_cls: type[Any]
) -> None:
    """The async form awaits what the sync form blocks on; the base declares neither."""
    base_names = public_names(base)
    awaited = {n for n in public_names(async_cls) if _is_awaitable_method(async_cls, n)}
    for name in awaited:
        assert name not in base_names, f"{base.__name__}.{name} is form-specific"
        assert not _is_awaitable_method(sync_cls, name), f"{sync_cls.__name__}.{name} must block"
    for name in base_names:
        assert not _is_awaitable_method(base, name), f"{base.__name__}.{name} is awaitable"
    for async_name, sync_name in _FORM_PROTOCOLS.items():
        assert not _has(base, async_name), f"{base.__name__}.{async_name} is form-specific"
        if sync_name is not None:
            assert not _has(base, sync_name), f"{base.__name__}.{sync_name} is form-specific"
            assert _has(async_cls, async_name) == _has(sync_cls, sync_name), (async_name, sync_name)


def _has(cls: type[Any], name: str) -> bool:
    """``cls`` implements ``name`` (``__iter__ = None`` opts out of iteration)."""
    return getattr(cls, name, None) is not None


# ---------------------------------------------------------------- bases cannot be instantiated
def _instantiate(base: type[Any]) -> object:
    app = Application()
    if base is Request:
        return Request(None, app, MatchInfo())  # type: ignore[arg-type]
    if base is View:
        return View(None)  # type: ignore[arg-type]
    if base is Server:
        return Server(app)
    if base is WebSocket:
        return WebSocket(None)  # type: ignore[arg-type]
    if base is BodyReader:
        return BodyReader()
    if base is MultipartReader:
        return MultipartReader(None, "b")  # type: ignore[arg-type]
    if base is BodyPartReader:
        return BodyPartReader([])
    if base in (TestServer, TestClient):
        return base(app)
    return base()


@pytest.mark.parametrize(
    "base",
    [
        Request,
        View,
        Middleware,
        Server,
        WebSocket,
        BodyReader,
        MultipartReader,
        BodyPartReader,
        TestServer,
        TestClient,
        Client,
    ],
    ids=lambda b: b.__name__,
)
def test_base_cannot_be_instantiated(base: type[Any]) -> None:
    with pytest.raises(TypeError) as info:
        _instantiate(base)
    message = str(info.value)
    assert f"{base.__name__} is the common base" in message or "common base" in message
    assert "Async" + base.__name__ in message
    assert "Sync" + base.__name__ in message


def test_stream_response_base_stays_a_complete_response() -> None:
    assert StreamResponse(content=[b"x"]).status == 200
    assert isinstance(Response(), StreamResponse)
    assert not isinstance(Response(), (AsyncStreamResponse, SyncStreamResponse))


def test_views_and_middlewares_subclass_a_form_not_the_base() -> None:
    with pytest.raises(TypeError, match=r"subclass AsyncView .* or SyncView"):

        class Plain(View):  # pragma: no cover - the class statement raises
            pass

    class Both(Middleware):
        def __call__(self, request: Request, handler: Any) -> Any:  # pragma: no cover - never called
            return handler(request)

    assert isinstance(Both(), Middleware)  # a direct subclass is allowed: it is not the base itself

    class AMw(AsyncMiddleware):
        async def __call__(self, request: AsyncRequest, handler: Any) -> Any:  # pragma: no cover
            return await handler(request)

    class SMw(SyncMiddleware):
        def __call__(self, request: SyncRequest, handler: Any) -> Any:  # pragma: no cover
            return handler(request)

    assert isinstance(AMw(), Middleware) and isinstance(SMw(), Middleware)
    with pytest.raises(TypeError, match="abstract"):
        AsyncMiddleware()  # type: ignore[abstract]


# ---------------------------------------------------------------- exports
OLD_WEB_NAMES = {"BaseRequest"}
NEW_WEB_NAMES = {
    "AsyncRequest",
    "Request",
    "SyncRequest",
    "AsyncView",
    "View",
    "SyncView",
    "AsyncMiddleware",
    "Middleware",
    "SyncMiddleware",
    "AsyncServer",
    "Server",
    "SyncServer",
    "AsyncBodyReader",
    "BodyReader",
    "SyncBodyReader",
    "AsyncMultipartReader",
    "MultipartReader",
    "SyncMultipartReader",
    "AsyncBodyPartReader",
    "BodyPartReader",
    "SyncBodyPartReader",
    "AsyncWebSocket",
    "WebSocket",
    "SyncWebSocket",
}
OLD_TESTING_NAMES = {"make_mocked_request", "WirehawkClientFactory", "WirehawkServerFactory"}
NEW_TESTING_NAMES = {
    "AsyncTestServer",
    "TestServer",
    "SyncTestServer",
    "AsyncTestClient",
    "TestClient",
    "SyncTestClient",
    "make_mocked_async_request",
    "make_mocked_sync_request",
    "WirehawkAsyncServerFactory",
    "WirehawkSyncServerFactory",
    "WirehawkAsyncClientFactory",
    "WirehawkSyncClientFactory",
}


def test_web_exports() -> None:
    exported = set(wirehawk.web.__all__)
    assert exported >= NEW_WEB_NAMES
    assert not OLD_WEB_NAMES & exported
    for name in OLD_WEB_NAMES:
        assert not hasattr(wirehawk.web, name)
    for name in NEW_WEB_NAMES:
        assert getattr(wirehawk.web, name).__name__ == name


def test_testing_exports() -> None:
    exported = set(wirehawk.testing.__all__)
    assert exported >= NEW_TESTING_NAMES
    assert not OLD_TESTING_NAMES & exported
    for name in OLD_TESTING_NAMES:
        with pytest.raises(AttributeError):
            getattr(wirehawk.testing, name)
    for name in NEW_TESTING_NAMES:
        assert getattr(wirehawk.testing, name).__name__ == name


def test_websocket_base_is_exported_everywhere() -> None:
    import wirehawk.client
    import wirehawk.websocket

    for module in (wirehawk, wirehawk.client, wirehawk.web, wirehawk.websocket):
        assert "WebSocket" in module.__all__
        assert module.WebSocket is WebSocket
