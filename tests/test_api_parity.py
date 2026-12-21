"""Mechanical checks for the public pairs in AGENTS.md."""

from __future__ import annotations

import inspect
from contextlib import AbstractAsyncContextManager, AbstractContextManager
from types import ModuleType
from typing import Any

import pytest
import wirehawk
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
        "StreamResponse",
        "Server",
        "WebSocket",
        "BodyReader",
        "MultipartReader",
        "BodyPartReader",
    },
    websocket: {"WebSocket"},
    testing: {"TestClient", "TestServer"},
}
_PROTOCOLS = {"__aenter__": "__enter__", "__aexit__": "__exit__", "__aiter__": "__iter__", "__anext__": "__next__"}

# Immediate operations in both forms. Keep this explicit so moving a blocking
# method onto the base cannot silently turn it into a shared helper.
_IMMEDIATE = {
    "Client": {"build_request", "clear_dns_cache"},  # Construct a request or invalidate local cache entries.
    "Response": {"raise_for_status", "json"},  # Inspect status or decode already buffered bytes.
    "Request": {"get", "query_all", "set_max_body_size", "abort"},  # Local state and cancellation.
    "StreamResponse": {"set_cookie", "del_cookie"},  # Edit headers before sending.
    "Server": {"request_stop"},  # Signal only, without waiting for shutdown.
    "WebSocket": {"exception", "abort"},  # Inspect failure or drop immediately without a handshake.
    "BodyReader": {"at_eof"},  # All three readers expose their current state.
    "BodyPartReader": {"at_eof"},
    "MultipartReader": {"at_eof"},
    "TestServer": {"url"},  # Both testing helpers build URLs locally.
    "TestClient": {"url", "build_request", "clear_dns_cache"},  # Also inherits the Client helpers.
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


def _parameters(method: Any) -> inspect.Signature:
    signature = inspect.signature(method)
    return signature.replace(
        parameters=[p.replace(annotation=inspect.Parameter.empty) for p in signature.parameters.values()],
        return_annotation=inspect.Signature.empty,
    )


def _check_signature(left: Any, right: Any, pair: str) -> None:
    a, b = _parameters(left), _parameters(right)
    assert a == b, f"{pair}: parameters differ, {a} vs {b}"


def _is_async(method: Any) -> bool:
    # Client.stream is wrapped by contextlib.asynccontextmanager / contextmanager.
    method = inspect.unwrap(method)
    return inspect.iscoroutinefunction(method) or inspect.isasyncgenfunction(method)


def _members(cls: type) -> dict[str, Any]:
    # Include inherited methods and properties, but not type.__call__.
    return {
        name: getattr(cls, name)
        for name in dir(cls)
        if (not name.startswith("_") or name == "__call__" or name in _PROTOCOLS or name in _PROTOCOLS.values())
        and (inspect.isroutine(getattr(cls, name)) or isinstance(getattr(cls, name), property))
    }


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

    for member in vars(base).keys() - _BASE_COROUTINES.get(base, set()):
        assert not _is_async(getattr(base, member)), f"{name}.{member} declares async work on the shared base"

    base_names = set(dir(base))
    am, sm = _members(ac), _members(sc)
    for async_name, sync_name in _PROTOCOLS.items():
        assert sync_name not in am, f"{ac.__name__}.{sync_name} should be {async_name}"
        assert async_name not in sm, f"{sc.__name__}.{async_name} should be {sync_name}"
    counterparts = {value: key for key, value in _PROTOCOLS.items()}
    for key in sm:
        async_key = counterparts.get(key, key)
        assert async_key in am, f"{ac.__name__}.{async_key} missing for {sc.__name__}.{key}"
    for key, left in am.items():
        sync_key = _PROTOCOLS.get(key, key)
        assert sync_key in sm, f"{sc.__name__}.{sync_key} missing for {ac.__name__}.{key}"
        right = sm[sync_key]
        pair = f"{ac.__name__}.{key} / {sc.__name__}.{sync_key}"
        assert isinstance(left, property) == isinstance(right, property), f"{pair}: property vs method"
        if isinstance(left, property):
            assert bool(left.fset) == bool(right.fset), f"{pair}: only one property has a setter"
            assert not _is_async(left.fget) and not _is_async(right.fget), f"{pair}: async property getter"
            continue
        _check_signature(left, right, pair)
        assert not _is_async(right), f"{pair}: sync method is async"
        if key in _IMMEDIATE.get(name, set()):
            assert not _is_async(left), f"{pair}: shared immediate helper became async"
            continue
        for method in {key, sync_key}:
            assert method not in base_names, f"{name}.{method} is form-specific ({pair}) and must not be on the base"
        if key == "__aiter__":
            # A plain iterator factory is valid, but a coroutine is not.
            result = inspect.signature(left).return_annotation
            assert inspect.isasyncgenfunction(left) or (
                not _is_async(left) and str(result).startswith("AsyncIterator[")
            ), f"{pair}: expected async iterator, got {result!r}"
        else:
            assert _is_async(left), f"{pair}: expected coroutine or async generator"


@pytest.mark.parametrize(
    "base,args",
    [
        (client.Client, ()),
        (web.Server, (web.Application(),)),
        (testing.TestClient, (web.Application(),)),
        (websocket.WebSocket, (None,)),  # Guard runs before accessing the native socket.
    ],
)
def test_base_requires_form(base: type, args: tuple[Any, ...]) -> None:
    with pytest.raises(TypeError) as error:
        base(*args)
    for prefix in ("Async", "Sync"):
        form = prefix + base.__name__
        assert form in str(error.value), f"{base.__name__} constructor error missing {form}: {error.value}"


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
        _check_signature(left, right, " / ".join(names))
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
    sorted((set(api.__all__) - {"DefaultClient"}) | {key.removeprefix("a") for key in async_api.__all__}),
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
