"""Mechanical checks for the public pairs in AGENTS.md."""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, AbstractContextManager
from types import ModuleType
from typing import Any, get_origin

import pytest
import wirehawk

# pytest has no public API to read a fixture marker and its registered name before collection.
from _pytest.fixtures import getfixturemarker
from wirehawk import client, testing, web, websocket
from wirehawk.client import api, async_api
from wirehawk.testing import plugin

# Pin the table too, so removing both forms cannot hide a regression.
_REQUIRED = {
    wirehawk: {"Client", "Response", "WebSocket"},
    client: {"Client", "Response", "WebSocket"},
    web: {
        "Request",
        "View",
        "Middleware",
        "BanMiddleware",
        "StreamResponse",
        "Server",
        "WebSocket",
        "BodyReader",
        "MultipartReader",
        "BodyPartReader",
        "AdoptedStream",
    },
    websocket: {"WebSocket"},
    testing: {"TestClient", "TestServer"},
}
_PROTOCOLS = {"__aenter__": "__enter__", "__aexit__": "__exit__", "__aiter__": "__iter__", "__anext__": "__next__"}

# These are created by the transport or request parser, not by callers.
_INTERNAL_CONSTRUCTORS = {
    client.Response,
    websocket.WebSocket,  # Async transports supply a loop bridge.
    web.Request,
    web.BodyReader,
    web.BodyPartReader,
    web.MultipartReader,  # Bound to the incoming request.
    web.AdoptedStream,  # Server.adopt_stream() of each form returns it.
}

# Pairs whose async form is an asyncio.Protocol: the event loop's transport
# drives it with the callbacks that asyncio defines, so its method names are
# the standard library's and none of them is awaited, while the sync form
# blocks in calls of its own (docs/server.md, "Why the two forms differ").
# Both sets are pinned: a method that is added to either form needs a review.
_CALLBACK_FORMS: dict[type, tuple[set[str], set[str]]] = {
    web.AdoptedStream: (
        {"connection_made", "data_received", "eof_received", "pause_writing", "resume_writing", "connection_lost"},
        {"read", "write", "write_eof", "close", "__enter__", "__exit__"},
    ),
}

# Application is shared across execution modes. The server drives these lifecycle hooks.
_UNPAIRED_ASYNC: dict[type, set[str]] = {web.Application: {"startup", "shutdown", "cleanup"}}

# Immediate operations in both forms. Keep this explicit so moving a blocking
# method onto the base cannot silently turn it into a shared helper.
_IMMEDIATE = {
    "Client": {"build_request", "clear_dns_cache", "default"},  # The shared client lookup performs no I/O.
    "Response": {"raise_for_status", "json"},  # Inspect status or decode already buffered bytes.
    "Request": {
        "get",
        "cgi_variables",
        "query_all",
        "set_max_body_size",
        "set_body_read_timeout",
        "set_body_total_timeout",
        "abort",
        "login_attempt",
    },  # Local state and cancellation; a login attempt is a plain ``with`` in both forms.
    "StreamResponse": {"set_cookie", "del_cookie"},  # Edit headers before sending.
    "Server": {"request_stop", "status"},  # Signal only, without waiting for shutdown; reads what is there.
    # Inspect failure, drop immediately without a handshake, or change a limit without waiting for it.
    "WebSocket": {"exception", "abort", "set_max_message_size"},
    "BodyReader": {"at_eof"},  # All three readers expose their current state.
    "BodyPartReader": {"at_eof"},
    "MultipartReader": {"at_eof"},
    "TestServer": {"url"},  # Both testing helpers build URLs locally.
    "TestClient": {"url", "build_request", "clear_dns_cache", "default"},  # Also inherits the Client helpers.
}


# Private implementation shared by both forms, outside the caller-facing API
# per AGENTS.md. Pin individual names so new base coroutines require review.
_BASE_COROUTINES = {
    # Both servers start and stop on an event loop in AUTO mode.
    web.Server: {"_start_on_loop", "_stop_on_loop"},
    # The dispatcher prepares, sends and closes complete StreamResponse(content=...)
    # objects on either channel, even when a sync handler ran behind async middleware.
    web.StreamResponse: {"_arun_hooks", "_start_async", "_send_async", "_aclose_content"},
}


def _suffixes(names: set[str], prefixes: tuple[str, str]) -> set[str]:
    return {name.removeprefix(prefix) for prefix in prefixes for name in names if name.startswith(prefix)}


def _parameters(method: Any, *, fixture: str = "", constructor: bool = False) -> inspect.Signature:
    signature = inspect.signature(method)
    parameters = []
    for param in signature.parameters.values():
        # SyncServer has an internal _start_timeout for the test server.
        if constructor and param.name.startswith("_"):
            continue
        name = param.name.replace(f"_{fixture}_", "_form_") if fixture else param.name
        annotation = param.annotation
        if annotation is not inspect.Parameter.empty:
            text = annotation if isinstance(annotation, str) else inspect.formatannotation(annotation)
            annotation = re.sub(r"\b(?:Async|Sync)(?=[A-Z])", "", text)
        parameters.append(param.replace(name=name, annotation=annotation))
    return signature.replace(parameters=parameters, return_annotation=inspect.Signature.empty)


def _check_signature(left: Any, right: Any, pair: str, *, fixtures: bool = False, constructor: bool = False) -> None:
    a = _parameters(left, fixture="async" if fixtures else "", constructor=constructor)
    b = _parameters(right, fixture="sync" if fixtures else "", constructor=constructor)
    assert a == b, f"{pair}: parameters differ, {a} vs {b}"


def _is_async(method: Any) -> bool:
    # Client.stream is wrapped by contextlib.asynccontextmanager / contextmanager.
    method = inspect.unwrap(method)
    return inspect.iscoroutinefunction(method) or inspect.isasyncgenfunction(method)


def _public_names(cls: type) -> set[str]:
    # Ignore private helpers and lazily populated Python annotation metadata.
    return {
        name
        for name in set(dir(cls)) - set(dir(object))
        if not name.startswith("_")
        or (
            name.startswith("__")
            and name.endswith("__")
            and name not in {"__annotations__", "__annotations_cache__", "__annotate__", "__annotate_func__"}
        )
    }


@pytest.mark.parametrize("module", _REQUIRED)
def test_unpaired_exports(module: ModuleType) -> None:
    for name in module.__all__:
        value = getattr(module, name)
        if inspect.isclass(value):
            if name.startswith(("Async", "Sync")):
                continue
            for key in _public_names(value):
                # Fixture factory protocols have their own paired __call__ check below.
                if key == "__call__" and module is testing and name.startswith(("WirehawkAsync", "WirehawkSync")):
                    continue
                if key in {*_PROTOCOLS, "__await__"} or _is_async(getattr(value, key)):
                    assert key in _UNPAIRED_ASYNC.get(value, set()), f"{module.__name__}.{name}.{key} needs a sync form"
        elif _is_async(value):
            assert name in async_api.__all__ and value is getattr(async_api, name), (
                f"{module.__name__}.{name} is an unpaired async function"
            )


def test_unpaired_async_exemptions() -> None:
    for cls, methods in _UNPAIRED_ASYNC.items():
        name = cls.__name__
        exports = [module for module in _REQUIRED if name in module.__all__ and getattr(module, name) is cls]
        assert exports and not name.startswith(("Async", "Sync")), f"{name} is no longer a shared export"
        for module in exports:
            assert f"Sync{name}" not in module.__all__, f"{name} now has a sync form"
        for key in methods:
            assert key in _public_names(cls) and _is_async(getattr(cls, key)), f"{name}.{key} is no longer async"


def test_exemption_classes() -> None:
    bases = {getattr(module, name) for module, names in _REQUIRED.items() for name in names}
    assert bases >= _INTERNAL_CONSTRUCTORS
    for name in _IMMEDIATE:
        assert name in {base.__name__ for base in bases}, f"unknown immediate helper class {name}"
    for base in _BASE_COROUTINES:
        assert base in bases, f"unknown base coroutine class {base.__name__}"
    assert bases >= set(_CALLBACK_FORMS)


def test_async_fixture_names() -> None:
    for key, value in vars(plugin).items():
        marker = getfixturemarker(value)
        if marker is not None and _is_async(value):
            name = marker.name or key
            assert name.startswith("wirehawk_async_"), f"async fixture {name} must use wirehawk_async_"
            twin = name.replace("_async_", "_sync_", 1)
            assert getfixturemarker(getattr(plugin, twin, None)) is not None, f"async fixture {name} missing {twin}"


@pytest.mark.parametrize(
    "module,name",
    [
        pytest.param(module, name, id=f"{module.__name__}.{name}")
        for module, required in _REQUIRED.items()
        for name in sorted(required | _suffixes(set(module.__all__), ("Async", "Sync")))
    ],
)
def test_public_pair(module: ModuleType, name: str) -> None:
    for prefix in ("", "Async", "Sync"):
        export = prefix + name
        assert export in module.__all__, f"{module.__name__}.__all__ missing {export}"
        assert inspect.isclass(getattr(module, export, None)), f"{module.__name__}.{export} must be a class"

    base, ac, sc = (getattr(module, prefix + name) for prefix in ("", "Async", "Sync"))
    for cls, other in ((ac, sc), (sc, ac)):
        assert base in cls.__mro__[1:], f"{cls.__name__} must inherit {base.__name__}"
        assert other not in cls.__mro__, f"{cls.__name__} must not inherit {other.__name__}"

    if base not in _INTERNAL_CONSTRUCTORS:
        _check_signature(ac.__init__, sc.__init__, f"{ac.__name__}.__init__ / {sc.__name__}.__init__", constructor=True)

    for member in _BASE_COROUTINES.get(base, set()):
        assert inspect.iscoroutinefunction(vars(base).get(member)), f"{name}.{member} is no longer a base coroutine"
    for member in vars(base).keys() - _BASE_COROUTINES.get(base, set()):
        assert not _is_async(getattr(base, member)), f"{name}.{member} declares async work on the shared base"

    base_names = set(dir(base))
    am, sm = _public_names(ac), _public_names(sc)
    if base in _CALLBACK_FORMS:
        protocols = set(_PROTOCOLS) | set(_PROTOCOLS.values())
        for cls, names, expected in zip((ac, sc), (am, sm), _CALLBACK_FORMS[base], strict=True):
            own = {key for key in names - _public_names(base) if not key.startswith("__") or key in protocols}
            assert own == expected, f"{cls.__name__}: {sorted(own ^ expected)} differ from the pinned methods"
            for key in own:
                assert key not in base_names, f"{name}.{key} is form-specific and must not be on the base"
                assert not _is_async(getattr(cls, key)), f"{cls.__name__}.{key} is a callback or blocks: no coroutine"
        assert issubclass(ac, asyncio.Protocol) and not issubclass(sc, asyncio.Protocol)
        return
    if base is web.Request:
        # Request disables sequence iteration despite supporting __getitem__.
        for cls, names in ((ac, am), (sc, sm)):
            assert "__iter__" in names and cls.__iter__ is None, f"{cls.__name__} must disable __iter__"
            names.remove("__iter__")
    if ac is web.AsyncView:
        # Awaiting a view is shorthand for dispatch(), which both forms expose.
        assert "__await__" in am, "AsyncView.__await__ exemption is stale"
        am.remove("__await__")
    for key in _IMMEDIATE.get(name, set()):
        for cls in (ac, sc):
            assert inspect.isroutine(getattr(cls, key, None)), f"{cls.__name__}.{key} immediate helper missing"
    for async_name, sync_name in _PROTOCOLS.items():
        assert sync_name not in am, f"{ac.__name__}.{sync_name} should be {async_name}"
        assert async_name not in sm, f"{sc.__name__}.{async_name} should be {sync_name}"
    counterparts = {value: key for key, value in _PROTOCOLS.items()}
    for key in sm:
        async_key = counterparts.get(key, key)
        assert async_key in am, f"{ac.__name__}.{async_key} missing for {sc.__name__}.{key}"
    for key in am:
        sync_key = _PROTOCOLS.get(key, key)
        assert sync_key in sm, f"{sc.__name__}.{sync_key} missing for {ac.__name__}.{key}"
        left, right = getattr(ac, key), getattr(sc, sync_key)
        pair = f"{ac.__name__}.{key} / {sc.__name__}.{sync_key}"
        assert isinstance(left, property) == isinstance(right, property), f"{pair}: property vs method"
        if isinstance(left, property):
            assert bool(left.fset) == bool(right.fset), f"{pair}: only one property has a setter"
            assert not _is_async(left.fget) and not _is_async(right.fget), f"{pair}: async property getter"
            continue
        assert inspect.isroutine(left) == inspect.isroutine(right), f"{pair}: method vs attribute"
        if not inspect.isroutine(left):
            continue
        _check_signature(left, right, pair)
        assert not _is_async(right), f"{pair}: sync method is async"
        if key in _IMMEDIATE.get(name, set()) or (key.startswith("__") and key not in _PROTOCOLS and key != "__call__"):
            assert not _is_async(left), f"{pair}: shared immediate helper became async"
            continue
        for method in {key, sync_key}:
            assert method not in base_names, f"{name}.{method} is form-specific ({pair}) and must not be on the base"
        if key == "__aiter__":
            # A plain iterator factory is valid, but a coroutine is not.
            result = inspect.signature(left).return_annotation
            assert inspect.isasyncgenfunction(left) or (
                not _is_async(left)
                and (
                    get_origin(result) is AsyncIterator
                    or result is AsyncIterator
                    or str(result).startswith("AsyncIterator[")
                )
            ), f"{pair}: expected async iterator, got {result!r}"
        else:
            assert _is_async(left), f"{pair}: expected coroutine or async generator"


@pytest.mark.parametrize(
    "base,args",
    [
        (client.Client, ()),
        (web.Server, (web.Application(),)),
        (testing.TestServer, (web.Application(),)),
        (testing.TestClient, (web.Application(),)),
        (websocket.WebSocket, (None,)),  # Guard runs before accessing the native socket.
        (web.AdoptedStream, (None, "203.0.113.7")),  # Guard runs before the listener is used.
    ],
)
def test_base_requires_form(base: type, args: tuple[Any, ...]) -> None:
    try:
        base(*args)
    except TypeError as error:
        for prefix in ("Async", "Sync"):
            form = prefix + base.__name__
            assert form in str(error), f"{base.__name__} constructor error missing {form}: {error}"
    else:
        pytest.fail(f"{base.__name__} constructor must raise TypeError naming both forms")


@pytest.mark.parametrize(
    "module,prefix,required",
    [
        (testing, "make_mocked_", {"request"}),
        (plugin, "wirehawk_", {"client", "server"}),
    ],
)
def test_factories(module: ModuleType, prefix: str, required: set[str]) -> None:
    prefixes = (prefix + "async_", prefix + "sync_")
    for suffix in required | _suffixes(set(dir(module)) | set(module.__all__), prefixes):
        names = [p + suffix for p in prefixes]
        for name in names:
            assert name in module.__all__, f"{module.__name__}.__all__ missing {name}"
            assert callable(getattr(module, name, None)), f"{module.__name__}.{name} missing or not callable"
            if module is plugin:
                marker = getfixturemarker(getattr(module, name))
                assert marker is not None, f"{module.__name__}.{name} is missing its fixture decorator"
                assert marker.name in (None, name), f"{module.__name__}.{name} registered as {marker.name}"
        left, right = (inspect.unwrap(getattr(module, name)) for name in names)
        _check_signature(left, right, " / ".join(names), fixtures=module is plugin)
        if module is plugin:
            assert _is_async(left), f"{names[0]} must be an async fixture"
        else:
            assert not _is_async(left), f"{names[0]} constructs a mocked object immediately"
        assert not _is_async(right), f"{names[1]} must be synchronous"


@pytest.mark.parametrize(
    "suffix",
    sorted({"ClientFactory", "ServerFactory"} | _suffixes(set(testing.__all__), ("WirehawkAsync", "WirehawkSync"))),
)
def test_fixture_protocols(suffix: str) -> None:
    names = [prefix + suffix for prefix in ("WirehawkAsync", "WirehawkSync")]
    for name in names:
        assert name in testing.__all__, f"wirehawk.testing.__all__ missing {name}"
        assert "__call__" in vars(getattr(testing, name)), f"{name} missing __call__"
    left, right = (getattr(testing, name).__call__ for name in names)
    _check_signature(left, right, f"{names[0]}.__call__ / {names[1]}.__call__")
    assert _is_async(left), f"{names[0]}.__call__ must be async"
    assert not _is_async(right), f"{names[1]}.__call__ must be synchronous"


@pytest.mark.parametrize(
    "name",
    sorted(set(api.__all__) | {key.removeprefix("a") for key in async_api.__all__}),
)
def test_convenience_helpers(name: str) -> None:
    async_name = "a" + name
    for source, key in ((api, name), (async_api, async_name)):
        assert key in source.__all__, f"{source.__name__}.__all__ missing {key}"
        helper = getattr(source, key, None)
        assert inspect.isfunction(helper), f"{source.__name__}.{key} must be a function"
        for public in (client, wirehawk):
            assert key in public.__all__, f"{public.__name__}.__all__ missing {key}"
            assert getattr(public, key, None) is helper, f"{public.__name__}.{key} must export {source.__name__}.{key}"

    left, right = getattr(async_api, async_name), getattr(api, name)
    _check_signature(left, right, f"wirehawk.{async_name} / wirehawk.{name}")
    assert not _is_async(right), f"wirehawk.{name} must be synchronous"
    if name == "stream":
        # Construct the managers without entering them or issuing a request.
        assert inspect.isasyncgenfunction(inspect.unwrap(left)), "wirehawk.astream must wrap an async generator"
        assert inspect.isgeneratorfunction(inspect.unwrap(right)), "wirehawk.stream must wrap a generator"
        assert isinstance(left("GET", "/"), AbstractAsyncContextManager), "wirehawk.astream must support async with"
        assert isinstance(right("GET", "/"), AbstractContextManager), "wirehawk.stream must support with"
    else:
        assert inspect.iscoroutinefunction(left), f"wirehawk.{async_name} must be a coroutine function"


def test_inherited_default_is_the_process_client(_reset_defaults):
    assert testing.SyncTestClient.default() is wirehawk.SyncClient.default()
    assert testing.AsyncTestClient.default() is wirehawk.AsyncClient.default()


@pytest.mark.parametrize("module", [wirehawk, client, api, async_api])
def test_no_shared_close_helpers(module):
    for name in ("close", "aclose"):
        assert name not in module.__all__
        assert not hasattr(module, name)
