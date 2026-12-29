"""Mocking outgoing requests of :mod:`wirehawk.client` (no network).

A :class:`MockRouter` is installed through the client's official
interception hook (:mod:`wirehawk.client.interceptor`). While it is active,
every request from every :class:`~wirehawk.client.SyncClient` and
:class:`~wirehawk.client.AsyncClient` in the process is matched against the
registered routes and answered with a real response of the client's form
(:class:`wirehawk.client.SyncResponse` or :class:`wirehawk.client.AsyncResponse`).
Redirects, the auth flow, cookies, connect retries and ``raise_for_status``
still run through the normal client code.

>>> with MockRouter() as mock:
...     mock.get("https://api.test/users", json=[{"id": 1}])
...     assert wirehawk.get("https://api.test/users").json() == [{"id": 1}]
"""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json as _stdjson
import re
import threading
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import InitVar, dataclass, field
from types import TracebackType
from typing import Any, Final, Self, TypedDict, Unpack
from urllib.parse import parse_qsl

from wirehawk.client import Request
from wirehawk.client._base import is_async_callable
from wirehawk.client.interceptor import install_interceptor
from wirehawk.http import URL, QueryParams
from wirehawk.json import dumps as _json_dumps

__all__ = [
    "Call",
    "MockResponse",
    "MockRouter",
    "MockRoute",
    "RouteKwargs",
    "UnmatchedRequestError",
]


class _Unset:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNSET"


UNSET: Final = _Unset()

HeadersArg = Mapping[str, str] | Sequence[tuple[str, str]]
Callback = Callable[[Request], "MockResponse | Awaitable[MockResponse]"]
UrlPattern = str | re.Pattern[str] | None

_HTTP_VERSIONS: Final = frozenset({"HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/3"})


class UnmatchedRequestError(AssertionError):
    """A request reached an active :class:`MockRouter` and no route matched it."""

    def __init__(self, request: Request, routes: Sequence[MockRoute]) -> None:
        listed = "\n".join(f"  - {r.describe()}" for r in routes) or "  (no routes registered)"
        super().__init__(f"no wirehawk mock route matches {request.method} {request.url}\nregistered routes:\n{listed}")
        self.request = request


# ---------------------------------------------------------------- responses
@dataclass(slots=True)
class MockResponse:
    """A canned response. Pass at most one of ``content``, ``text``, ``json`` (or ``chunks``).

    ``text`` and ``json`` set a ``Content-Type`` unless ``headers`` has one.
    ``chunks`` is what a streamed request (``client.stream(...)``) receives
    chunk by chunk; non-streamed requests get the chunks joined.
    ``http_version`` is ``"HTTP/1.1"``, ``"HTTP/2"`` or ``"HTTP/3"`` (the
    format of :attr:`wirehawk.client.Response.http_version`).

    >>> MockResponse(201, json={"id": 7}, headers={"Location": "/items/7"})
    """

    status: int = 200
    content: bytes = b""
    headers: HeadersArg = ()
    http_version: str = "HTTP/1.1"
    chunks: Sequence[bytes] | None = None
    text: InitVar[str | None] = None
    json: InitVar[Any] = UNSET

    def __post_init__(self, text: str | None, json: Any) -> None:
        given = [n for n, v in (("text", text), ("json", json)) if v is not None and v is not UNSET]
        if (self.content and given) or len(given) > 1 or (self.chunks is not None and (self.content or given)):
            raise ValueError("pass only one of content, text, json and chunks")
        if not 100 <= self.status <= 999:
            raise ValueError(f"invalid HTTP status {self.status}")
        if self.http_version not in _HTTP_VERSIONS:
            raise ValueError(f"http_version must be 'HTTP/1.1', 'HTTP/2' or 'HTTP/3', got {self.http_version!r}")
        pairs = list(self.headers.items() if isinstance(self.headers, Mapping) else self.headers)
        names = {name.lower() for name, _ in pairs}
        if json is not UNSET:
            self.content = _json_dumps(json)
            if "content-type" not in names:
                pairs.append(("Content-Type", "application/json"))
        elif text is not None:
            self.content = text.encode()
            if "content-type" not in names:
                pairs.append(("Content-Type", "text/plain; charset=utf-8"))
        if self.chunks is not None:
            self.chunks = tuple(bytes(c) for c in self.chunks)
            self.content = b"".join(self.chunks)
        if isinstance(self.content, str):
            self.content = self.content.encode()
        self.headers = tuple(pairs)

    @property
    def status_code(self) -> int:
        return self.status

    @property
    def header_list(self) -> list[tuple[str, str]]:
        """Headers as sent: ``content-length`` is added unless given (or streamed in chunks)."""
        headers = self.headers  # normalized to pairs in __post_init__; Mapping only for the type checker
        pairs = list(headers.items() if isinstance(headers, Mapping) else headers)
        if self.chunks is None and not any(n.lower() in ("content-length", "transfer-encoding") for n, _ in pairs):
            pairs.append(("Content-Length", str(len(self.content))))
        return pairs

    @property
    def text_body(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json_body(self) -> Any:
        return _stdjson.loads(self.content)


class _MockStream:
    """Implements the native body-stream interface over in-memory chunks."""

    __slots__ = ("_chunks",)

    def __init__(self, chunks: Sequence[bytes]) -> None:
        self._chunks = [c for c in chunks if c]
        self._chunks.reverse()

    def _next(self) -> bytes:
        return self._chunks.pop() if self._chunks else b""

    def read_sync(self) -> bytes:
        return self._next()

    def read(self, _bridge: object, future: asyncio.Future[bytes]) -> None:
        future.set_result(self._next())

    def cancel(self) -> None:
        self._chunks.clear()


class _MockNative:
    """Implements :class:`wirehawk.client.interceptor.NativeResponseLike`."""

    __slots__ = ("_body", "headers", "remote", "status", "stream", "tls", "version")

    def __init__(self, spec: MockResponse, request: Request, stream: bool) -> None:
        self.status = spec.status
        self.version = spec.http_version.removeprefix("HTTP/")  # native format: "1.1", "2", "3"
        self.headers = spec.header_list
        self.tls: object = None
        url = request.url
        self.remote = (url.host, url.effective_port)
        body = b"" if request.method == "HEAD" else spec.content
        if stream:
            chunks = spec.chunks if spec.chunks is not None and request.method != "HEAD" else (body,)
            self.stream: _MockStream | None = _MockStream(chunks)
            self._body = b""
        else:
            self.stream = None
            self._body = body

    def has_header(self, name: str) -> bool:
        lname = name.lower()
        return any(n.lower() == lname for n, _ in self.headers)

    def take_body(self) -> bytes:
        body, self._body = self._body, b""
        return body


# ---------------------------------------------------------------- calls and routes
@dataclass(frozen=True, slots=True)
class Call:
    """One request that reached the router, and what it was answered with."""

    request: Request
    response: MockResponse | None
    exception: BaseException | None = None
    route: MockRoute | None = field(default=None, repr=False)

    @property
    def method(self) -> str:
        return self.request.method

    @property
    def url(self) -> str:
        return str(self.request.url)


def _query_pairs(query: str) -> list[tuple[str, str]]:
    return sorted(parse_qsl(query, keep_blank_values=True))


@dataclass(eq=False)
class MockRoute:
    """A request pattern and the responses it serves (create with :meth:`MockRouter.add`).

    Response ``i`` is ``responses[min(i, len(responses) - 1)]``. The route
    matches at most ``times`` requests; by default unlimited for a single
    response and ``len(responses)`` for a sequence.
    """

    method: str | None
    url: UrlPattern
    responses: list[Any]
    match_params: QueryParams = None
    match_headers: Mapping[str, str] | None = None
    match_json: Any = UNSET
    match_content: bytes | str | None = None
    match: Callable[[Request], bool] | None = None
    times: int | None = None
    name: str | None = None
    calls: list[Call] = field(default_factory=list, repr=False)
    _served: int = field(default=0, init=False, repr=False)
    _url: URL | None = field(default=None, init=False, repr=False)
    _query: list[tuple[str, str]] | None = field(default=None, init=False, repr=False)
    _params: list[tuple[str, str]] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.responses:
            raise ValueError("a route needs at least one response")
        if self.method is not None:
            self.method = self.method.upper()
            if self.method == "*":
                self.method = None
        if self.times is None and len(self.responses) > 1:
            self.times = len(self.responses)
        if self.times is not None and self.times < 1:
            raise ValueError("times must be >= 1")
        if self.match is not None and is_async_callable(self.match):  # its coroutine is true: every request would match
            raise TypeError("match must be a plain def: it only looks at the request, and nothing awaits it")
        if isinstance(self.url, str):
            parsed = URL.parse(self.url)
            if not parsed.is_absolute:
                raise ValueError(f"mock URLs must be absolute (scheme://host/...), got {self.url!r}")
            self._url = parsed
            self._query = _query_pairs(parsed.query) if "?" in self.url else None
        if self.match_params is not None:
            self._params = _query_pairs(URL.parse("http://x/").with_query(self.match_params).query)
        if isinstance(self.match_content, str):
            self.match_content = self.match_content.encode()

    # ------------------------------------------------------------ state
    @property
    def call_count(self) -> int:
        return len(self.calls)

    @property
    def called(self) -> bool:
        return bool(self.calls)

    @property
    def exhausted(self) -> bool:
        return self.times is not None and self._served >= self.times

    def reset(self) -> None:
        """Forget the calls (the route becomes available again)."""
        self.calls.clear()
        self._served = 0

    def describe(self) -> str:
        url = self.url.pattern if isinstance(self.url, re.Pattern) else (self.url or "*")
        parts = [f"{self.method or '*'} {url}"]
        if self.name:
            parts.insert(0, f"[{self.name}]")
        extra = [
            f"{label}={value!r}"
            for label, value in (
                ("params", self.match_params),
                ("headers", self.match_headers),
                ("json", self.match_json),
                ("content", self.match_content),
            )
            if value is not None and value is not UNSET
        ]
        if self.match is not None:
            extra.append("match=<callable>")
        if extra:
            parts.append("(" + ", ".join(extra) + ")")
        parts.append(f"called {self.call_count}x" + (f" of {self.times}" if self.times is not None else ""))
        return " ".join(parts)

    # ------------------------------------------------------------ matching
    def _url_matches(self, url: URL) -> bool:
        pattern = self.url
        if pattern is None:
            return True
        if isinstance(pattern, re.Pattern):
            return pattern.match(str(url)) is not None
        want = self._url
        assert want is not None
        return (
            want.scheme == url.scheme
            and want.host == url.host.lower()
            and want.effective_port == url.effective_port
            and (want.path or "/") == (url.path or "/")
            and (self._query is None or self._query == _query_pairs(url.query))
        )

    def matches(self, request: Request) -> bool:
        if self.method is not None and request.method != self.method:
            return False
        if not self._url_matches(request.url):
            return False
        if self._params is not None and self._params != _query_pairs(request.url.query):
            return False
        if self.match_headers is not None:
            for name, value in self.match_headers.items():
                if request.headers.get(name) != value:
                    return False
        if self.match_content is not None and (request.content or b"") != self.match_content:
            return False
        if self.match_json is not UNSET:
            if request.content is not None and not isinstance(request.content, bytes):
                return False
            try:
                body = _stdjson.loads(request.content or b"")
            except ValueError:
                return False
            if body != self.match_json:
                return False
        if self.match is None:
            return True
        result: object = self.match(request)
        if inspect.isawaitable(result):  # true, whatever it would answer
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError(f"match of {self.describe()} returned an awaitable, and nothing awaits it")
        return bool(result)

    def _take_response(self) -> Any:
        spec = self.responses[min(self._served, len(self.responses) - 1)]
        self._served += 1
        return spec


# ---------------------------------------------------------------- router
_LOOPBACK_NAMES: Final = frozenset({"localhost", "localhost.localdomain"})


def _is_loopback(host: str) -> bool:
    host = host.strip("[]").lower()
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class _PassthroughPrefix:
    """A ``passthrough`` URL prefix: same origin, path prefix on a segment boundary."""

    origin: tuple[str, str, int]
    path: str

    @classmethod
    def parse(cls, prefix: str) -> _PassthroughPrefix:
        url = URL.parse(prefix)
        if not url.is_absolute or url.query or url.fragment:
            raise ValueError(f"passthrough prefix {prefix!r}: expected scheme://host[:port][/path]")
        return cls(url.origin, url.path or "/")

    def matches(self, url: URL) -> bool:
        if (url.scheme, url.host.lower(), url.effective_port) != self.origin:
            return False
        path, prefix = url.path or "/", self.path
        return path.startswith(prefix) and (
            len(path) == len(prefix) or prefix.endswith("/") or path[len(prefix)] == "/"
        )


def _passthrough_rules(entries: Iterable[str | re.Pattern[str]]) -> list[_PassthroughPrefix | re.Pattern[str]]:
    return [p if isinstance(p, re.Pattern) else _PassthroughPrefix.parse(p) for p in entries]


class RouteKwargs(TypedDict, total=False):
    """Keyword arguments of :meth:`MockRouter.add` accepted by the verb helpers (``get()``, ...)."""

    status: int
    headers: HeadersArg | None
    content: bytes | str | None
    text: str | None
    json: Any
    chunks: Sequence[bytes] | None
    http_version: str
    callback: Callback | None
    exc: BaseException | type[BaseException] | None
    responses: Sequence[Any] | None
    times: int | None
    match_params: QueryParams
    match_headers: Mapping[str, str] | None
    match_json: Any
    match_content: bytes | str | None
    match: Callable[[Request], bool] | None
    name: str | None


class MockRouter:
    """Routes for mocked requests; install it with ``with router:`` (or the ``wirehawk_mock`` fixture).

    :param assert_all_called: checked by the pytest fixture at teardown (and by
        ``__exit__`` when no exception is pending): every route was used.
    :param assert_all_matched: checked the same way: no request went
        unmatched. An :class:`UnmatchedRequestError` is raised in the code
        under test, which may swallow it (``except Exception``); this check
        still fails the test then.
    :param passthrough: URL prefixes (``str``: same scheme, host and port,
        and a path prefix ending at a ``/`` segment boundary, so
        ``https://api.example/v1`` covers ``/v1/x`` but not ``/v10`` or
        ``api.example.other``) or ``re.Pattern`` s (matched against the full
        URL) whose *unmatched* requests go to the real network.
    :param passthrough_loopback: let unmatched requests to ``localhost`` /
        loopback addresses through (e.g. to a :class:`~wirehawk.testing.TestServer`).

    Clients of :class:`~wirehawk.testing.TestClient` / ``SyncTestClient``
    always bypass the router.
    """

    def __init__(
        self,
        *,
        assert_all_called: bool = True,
        assert_all_matched: bool = True,
        passthrough: Iterable[str | re.Pattern[str]] = (),
        passthrough_loopback: bool = True,
    ) -> None:
        self.assert_all_called_on_exit = assert_all_called
        self.assert_all_matched_on_exit = assert_all_matched
        self.passthrough_loopback = passthrough_loopback
        self._passthrough: list[_PassthroughPrefix | re.Pattern[str]] = _passthrough_rules(passthrough)
        self.routes: list[MockRoute] = []
        self.calls: list[Call] = []
        #: Requests that matched no route (an :class:`UnmatchedRequestError` was raised for each).
        self.unmatched: list[Request] = []
        self._lock = threading.RLock()
        self._installed: Any = None

    # ------------------------------------------------------------ registration
    def add(
        self,
        method: str | None,
        url: UrlPattern = None,
        *,
        status: int = 200,
        headers: HeadersArg | None = None,
        content: bytes | str | None = None,
        text: str | None = None,
        json: Any = UNSET,
        chunks: Sequence[bytes] | None = None,
        http_version: str = "HTTP/1.1",
        callback: Callback | None = None,
        exc: BaseException | type[BaseException] | None = None,
        responses: Sequence[Any] | None = None,
        times: int | None = None,
        match_params: QueryParams = None,
        match_headers: Mapping[str, str] | None = None,
        match_json: Any = UNSET,
        match_content: bytes | str | None = None,
        match: Callable[[Request], bool] | None = None,
        name: str | None = None,
    ) -> MockRoute:
        """Register a route; returns it (for ``route.called`` / ``route.call_count`` / ``route.calls``).

        ``method`` ``None`` or ``"*"`` and ``url`` ``None`` match anything.
        ``url`` is an exact URL (a query in it must match exactly, in any
        order; without one any query matches) or a compiled regex matched
        with ``re.match`` against the full URL. The response is one of:
        ``status``/``headers`` plus ``content``/``text``/``json``/``chunks``;
        ``callback(request) -> MockResponse`` (sync or async); ``exc`` (an
        exception to raise, e.g. ``ConnectTimeout("timed out")``); or
        ``responses``, a sequence of any of these served in order.
        """
        if sum(x is not None for x in (callback, exc, responses)) > 1:
            raise ValueError("pass only one of callback, exc and responses")
        body_given = content is not None or text is not None or json is not UNSET or chunks is not None
        if (callback is not None or exc is not None or responses is not None) and (
            body_given or status != 200 or headers
        ):
            raise ValueError("status/headers/body cannot be combined with callback, exc or responses")
        specs: list[Any]
        if responses is not None:
            specs = list(responses)
        elif callback is not None:
            specs = [callback]
        elif exc is not None:
            specs = [exc]
        else:
            if isinstance(content, str):
                content = content.encode()
            specs = [
                MockResponse(
                    status,
                    content=content or b"",
                    headers=headers or (),
                    http_version=http_version,
                    chunks=chunks,
                    text=text,
                    json=json,
                )
            ]
        route = MockRoute(
            method,
            url,
            specs,
            match_params=match_params,
            match_headers=match_headers,
            match_json=match_json,
            match_content=match_content,
            match=match,
            times=times,
            name=name,
        )
        with self._lock:
            self.routes.append(route)
        return route

    def get(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("GET", url, **kwargs)

    def post(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("POST", url, **kwargs)

    def put(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("PUT", url, **kwargs)

    def patch(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("PATCH", url, **kwargs)

    def delete(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("DELETE", url, **kwargs)

    def head(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("HEAD", url, **kwargs)

    def options(self, url: UrlPattern = None, **kwargs: Unpack[RouteKwargs]) -> MockRoute:
        return self.add("OPTIONS", url, **kwargs)

    def add_passthrough(self, *urls: str | re.Pattern[str]) -> None:
        """Let unmatched requests to these URL prefixes / patterns reach the network."""
        rules = _passthrough_rules(urls)
        with self._lock:
            self._passthrough.extend(rules)

    # ------------------------------------------------------------ inspection
    @property
    def call_count(self) -> int:
        return len(self.calls)

    @property
    def called(self) -> bool:
        return bool(self.calls)

    def uncalled_routes(self) -> list[MockRoute]:
        return [r for r in self.routes if not r.called]

    def assert_all_called(self) -> None:
        """Fail if a registered route never matched a request."""
        missing = self.uncalled_routes()
        if missing:
            listed = "\n".join(f"  - {r.describe()}" for r in missing)
            raise AssertionError(f"wirehawk mock routes were never called:\n{listed}")

    def assert_all_matched(self) -> None:
        """Fail if a request matched no route (even if the code under test swallowed the error)."""
        with self._lock:
            unmatched = list(self.unmatched)
        if unmatched:
            listed = "\n".join(f"  - {r.method} {r.url}" for r in unmatched)
            raise AssertionError(f"requests matched no wirehawk mock route:\n{listed}")

    def verify(self) -> None:
        """The end-of-test checks this router is configured for (``assert_all_called`` / ``assert_all_matched``)."""
        if self.assert_all_matched_on_exit:
            self.assert_all_matched()
        if self.assert_all_called_on_exit:
            self.assert_all_called()

    def reset(self) -> None:
        """Forget calls (routes stay registered and become available again)."""
        with self._lock:
            self.calls.clear()
            self.unmatched.clear()
            for r in self.routes:
                r.reset()

    def clear(self) -> None:
        """Remove all routes and calls."""
        with self._lock:
            self.routes.clear()
            self.calls.clear()
            self.unmatched.clear()

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        """Install the router for all clients (prefer ``with router:``)."""
        if self._installed is not None:
            raise RuntimeError("router already started")
        cm = install_interceptor(self)
        cm.__enter__()
        self._installed = cm

    def stop(self) -> None:
        cm, self._installed = self._installed, None
        if cm is not None:
            cm.__exit__(None, None, None)

    @property
    def active(self) -> bool:
        return self._installed is not None

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.stop()
        if exc_type is None:
            self.verify()

    # ------------------------------------------------------------ interceptor protocol
    def _passes_through(self, request: Request) -> bool:
        url = request.url
        if self.passthrough_loopback and _is_loopback(url.host):
            return True
        if not self._passthrough:
            return False
        text = str(url)
        return any(p.match(text) if isinstance(p, re.Pattern) else p.matches(url) for p in self._passthrough)

    def _find(self, request: Request) -> MockRoute | None:
        for route in self.routes:
            if not route.exhausted and route.matches(request):
                return route
        return None

    def _intercepts(self, client: object, request: Request) -> bool:
        if getattr(client, "_wirehawk_mock_bypass", False):
            return False
        with self._lock:
            if self._find(request) is not None:
                return True
        return not self._passes_through(request)

    def _select(self, request: Request) -> tuple[MockRoute, Any]:
        with self._lock:
            route = self._find(request)
            if route is None:
                self.unmatched.append(request)
                raise UnmatchedRequestError(request, list(self.routes))
            # Taken under the lock: concurrent requests consume a sequence in order.
            return route, route._take_response()

    def _record(
        self, route: MockRoute, request: Request, response: MockResponse | None, exc: BaseException | None
    ) -> None:
        call = Call(request, response, exc, route)
        with self._lock:
            route.calls.append(call)
            self.calls.append(call)

    @staticmethod
    def _as_exception(spec: Any) -> BaseException | None:
        if isinstance(spec, BaseException):
            return spec
        if isinstance(spec, type) and issubclass(spec, BaseException):
            return spec("mocked exception")
        return None

    @staticmethod
    def _check(result: Any, route: MockRoute) -> MockResponse:
        if not isinstance(result, MockResponse):
            raise TypeError(f"mock callback for {route.describe()} returned {result!r}; expected a MockResponse")
        return result

    def _send_sync(self, client: object, request: Request, stream: bool) -> _MockNative:
        route, spec = self._select(request)
        try:
            exc = self._as_exception(spec)
            if exc is not None:
                raise exc
            if isinstance(spec, MockResponse):
                response = spec
            else:
                result = spec(request)
                if inspect.isawaitable(result):
                    if inspect.iscoroutine(result):
                        result.close()
                    raise TypeError(
                        f"async mock callback for {route.describe()} used by a blocking SyncClient; "
                        "use a plain function"
                    )
                response = self._check(result, route)
        except BaseException as err:
            self._record(route, request, None, err)
            raise
        self._record(route, request, response, None)
        return _MockNative(response, request, stream)

    async def _send_async(self, client: object, request: Request, stream: bool) -> _MockNative:
        route, spec = self._select(request)
        try:
            exc = self._as_exception(spec)
            if exc is not None:
                raise exc
            if isinstance(spec, MockResponse):
                response = spec
            else:
                result = spec(request)
                if inspect.isawaitable(result):
                    result = await result
                response = self._check(result, route)
        except BaseException as err:
            self._record(route, request, None, err)
            raise
        self._record(route, request, response, None)
        return _MockNative(response, request, stream)

    def __repr__(self) -> str:
        return f"<MockRouter routes={len(self.routes)} calls={len(self.calls)}>"
