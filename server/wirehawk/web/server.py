"""Running an :class:`Application`: native listeners, lifecycle, signals and worker processes."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import itertools
import logging
import math
import os
import select
import signal
import socket
import sys
import threading
import time
import weakref
from collections.abc import AsyncIterator, Callable, Collection, Coroutine, Iterable, Iterator
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import TYPE_CHECKING, Any

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk._runtime.engine import EngineProvider, abandon_after_fork, on_fork_child
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.http import Address

from ._accept import accept_failure_logger
from ._dispatch import AsyncDispatcher, ThreadedDispatcher, _handler_thread
from ._reports import Reports
from ._sockets import WorkerSockets, listen_addresses
from ._stall import LoopPulse, StallWatch, Vital
from .auth import AuthPolicy
from .config import ExecutionMode, IoThreadScaling, SecurityPolicy, ServerConfig
from .listener import (
    AdoptedListenConfig,
    AsyncAdoptedStream,
    Listener,
    ListenerKind,
    SyncAdoptedStream,
    UnixListenConfig,
)
from .login import BanScope
from .middleware import _is_async_middleware
from .plain_http import PlainHTTP, ToHTTPS
from .rate_limit import Limits
from .routing import BodyDelivery, DefaultLimit
from .status import (
    CORE,
    ConnectionStatus,
    HandlerExecutor,
    HandlerThreadStatus,
    IoThreadStatus,
    ListenerStatus,
    ServerState,
    ServerStatus,
    WebSocketStatus,
)
from .throttle import BanMiddleware

if TYPE_CHECKING:
    from types import FrameType

    from wirehawk.tls import TLSConfig

    from .app import Application
    from .routing import Route
    from .status import PoolLoad

__all__ = ["AsyncServer", "BoundAddress", "Server", "SyncServer", "run_app"]

log = logging.getLogger("wirehawk.web")

_ASYNC_AUTH = "threaded mode needs an AuthConfig with plain def functions; async def needs ExecutionMode.AUTO"
_ASYNC_REFUSAL = "threaded mode needs a RateLimit with a plain def refusal; async def needs ExecutionMode.AUTO"


#: Live servers, reset in a fork() child (see Server._after_fork).
_servers: weakref.WeakSet[Server] = weakref.WeakSet()


@on_fork_child
def _reset_servers_after_fork() -> None:
    for server in list(_servers):
        server._after_fork()


@dataclass(frozen=True, slots=True, kw_only=True)
class BoundAddress(Address):
    """A listening address of a running server (the actual port when 0 was configured)."""

    scheme: str
    http3: bool = False

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self}"


@dataclass(frozen=True, slots=True)
class _RunningListener:
    """A Unix or adopted listener of a running server."""

    listener: Listener
    #: Names it to the native server that runs now.
    native_id: int
    #: Of an adopted listener that ends TLS, for reload_tls().
    tls: TLSConfig | None = None


@dataclass(slots=True, eq=False)
class _LoopRun:
    """What serves an application on an event loop (AUTO mode), from the start to the end of the stop."""

    bridge: LoopBridge
    #: That of ``bridge`` while the loop is open.
    queue: _core.Bridge
    native: _core.Server
    executor: HandlerExecutor
    workers: _core.WorkerPool
    dispatcher: AsyncDispatcher


@dataclass(frozen=True, slots=True, kw_only=True)
class _ThreadCounts:
    handlers: int
    io: int
    #: The fewest and the most I/O threads that serve connections; ``None``: all, always.
    serving: tuple[int, int] | None


class Server:
    """The common base of :class:`AsyncServer` and :class:`SyncServer`: serves one application.

    It holds what doesn't depend on the form: :attr:`app`, :attr:`config`,
    :attr:`addresses`, :attr:`unix_listeners`, :attr:`adopted_listeners`, :attr:`mode`, :attr:`running`,
    :attr:`connection_count`, :meth:`status` and :meth:`request_stop`. Starting, stopping and
    serving are awaited in ``AsyncServer`` and block in ``SyncServer``, so
    they live only there. Both forms serve every :class:`ExecutionMode`. Use
    ``Server`` in annotations that accept either form; it cannot be
    instantiated itself.
    """

    def __init__(self, app: Application, config: ServerConfig | None = None) -> None:
        if type(self) is Server:
            raise TypeError(
                "Server is the common base of the two server forms; use AsyncServer (asyncio: await "
                "server.start()) or SyncServer (blocking: server.start())"
            )
        self.app = app
        self.config = config or app.config
        if config is not None:
            app.config = config
        self.addresses: list[BoundAddress] = []
        self._native: _core.Server | None = None
        #: The native server of a stop() in progress, for what still runs in it. Set before ``_native`` is
        #: cleared, so whoever reads ``_native`` first and then this misses neither.
        self._draining: _core.Server | None = None
        #: When it began to run (``time.monotonic()``); set before ``_native``.
        self._since = 0.0
        self._bridge: LoopBridge | None = None
        self._loop_run: _LoopRun | None = None
        self._executor: HandlerExecutor | None = None
        self._workers: _core.WorkerPool | None = None
        self._dispatcher: AsyncDispatcher | ThreadedDispatcher | None = None
        self._stop_event: asyncio.Event | threading.Event | None = None
        #: The loop of an asyncio ``_stop_event`` (request_stop() sets it from any thread).
        self._stop_loop: asyncio.AbstractEventLoop | None = None
        #: The server's own event loop thread: the lifecycle hooks of a THREADED server, and
        #: everything of an AUTO server driven by SyncServer.
        self._loop_thread: _LoopThread | None = None
        # Set by request_stop() even before serve_forever()/run() has created
        # its stop event (e.g. SIGTERM while startup hooks run).
        self._stop_requested = False
        #: A start() is in progress (it awaits or blocks before the server runs).
        self._starting = False
        #: The loop of an AUTO start() in progress: once that is closed, the start never goes on.
        self._start_loop: asyncio.AbstractEventLoop | None = None
        #: A stop() (or the undo of a failed start) is in progress: its hooks run.
        self._stopping = False
        #: The thread running a SyncServer start()/stop() (it holds the lifecycle lock).
        self._lifecycle_thread: int | None = None
        #: The task running an AsyncServer start()/stop() (it holds the lifecycle lock).
        self._lifecycle_task: asyncio.Task[Any] | None = None
        #: One TLS reload at a time: a slow one must not put back files older than the last one read.
        self._tls_lock = threading.Lock()
        #: A SIGHUP reload asked for before the server runs (its start may have read the old files).
        self._tls_reload_pending = False
        #: A SIGHUP reload waits for its turn: it will read the files, so further signals need none.
        self._tls_reload_queued = False
        #: The Unix and adopted listeners that run now, in the order they were started, by the identity of
        #: the object: an equal Listener of another server is not this one. They start and stop on any thread.
        self._listeners: dict[int, _RunningListener] = {}
        self._listeners_lock = threading.Lock()
        #: The event loops whose threads serve adopted streams, each with the native server it serves them for
        #: and what makes it one of that server's I/O threads. Under _listeners_lock.
        self._stream_loops: dict[asyncio.AbstractEventLoop, tuple[_core.Server, _core.StreamLoop]] = {}
        #: Ends what a closed event loop left of the server (see _loop_closed(), which sets it under _listeners_lock).
        self._ending: threading.Thread | None = None
        #: For ``Application(refusals=..., on_security_event=...)`` while the server runs.
        self._reports: Reports | None = None
        #: What _count_threads() said when the server started.
        self._thread_counts: _ThreadCounts | None = None
        #: AUTO mode, while the server runs: how late its event loop is.
        self._pulse: LoopPulse | None = None
        #: Makes it. In a worker process with WorkersConfig(stall_timeout=...), one that the supervisor sees, too.
        self._new_pulse: Callable[[asyncio.AbstractEventLoop], LoopPulse] = LoopPulse
        #: In such a worker: shows the supervisor that `def` handlers get their threads.
        self._handler_turns: _HandlerTurns | None = None
        _servers.add(self)

    def _after_fork(self) -> None:
        """In a ``fork()`` child: the server runs in the parent, not here.

        Its I/O threads, its loop thread and its workers do not exist in the
        child, and their locks may have been held at the moment of the fork.
        So nothing of it is stopped, closed or destroyed here: it is not
        running (``stop()`` returns at once and runs no hook), and the
        listeners, their sockets and their files stay the parent's.
        ``addresses`` stays, as after a ``stop()``: where the parent listens.
        """
        abandon_after_fork(
            self._native,
            self._draining,
            self._bridge,
            self._executor,
            self._workers,
            self._dispatcher,
            self._loop_thread,
            self._stop_event,
            self._listeners,
            self._stream_loops,
            self._loop_run,
            self._ending,
            self._reports,
        )
        self._reports = self._pulse = None
        self._native = self._draining = None
        self._bridge = self._executor = self._workers = self._dispatcher = None
        self._loop_thread = self._stop_event = self._stop_loop = None
        self._stop_requested = self._starting = self._stopping = False
        self._start_loop = None
        self._lifecycle_thread = self._lifecycle_task = self._loop_run = self._ending = None
        self._tls_lock = threading.Lock()
        self._tls_reload_pending = self._tls_reload_queued = False
        self._listeners, self._listeners_lock, self._stream_loops = {}, threading.Lock(), {}
        router = self.app.router
        router._lock = threading.Lock()  # a thread of the parent may have held it
        if router._check == self._check_routes:
            router._check = None

    def _running(self, kind: ListenerKind) -> tuple[Listener, ...]:
        with self._listeners_lock:
            return tuple(entry.listener for entry in self._listeners.values() if entry.listener.kind is kind)

    @property
    def unix_listeners(self) -> tuple[Listener, ...]:
        """The Unix domain socket listeners that run now, in the order they were started."""
        return self._running(ListenerKind.UNIX)

    @property
    def adopted_listeners(self) -> tuple[Listener, ...]:
        """The adopted listeners that run now, in the order they were started."""
        return self._running(ListenerKind.ADOPTED)

    @property
    def mode(self) -> ExecutionMode:
        return self.config.execution.mode

    @property
    def running(self) -> bool:
        return self._native is not None

    @property
    def connection_count(self) -> int:
        """The connections the server is serving now, also those that a ``stop()`` waits for; 0 once it is stopped.

        TCP connections that wait for a busy I/O thread, are still in their
        TLS handshake or have not shown yet whether they speak HTTP/2 or
        HTTP/1.1 (``HTTP2Config.cleartext``) are left out, although they count
        against ``ServerLimits.max_connections``.
        """
        native = self._native or self._draining
        return native.connection_count if native is not None else 0

    @property
    def websocket_count(self) -> int:
        """The WebSockets that are open now, over all versions of HTTP; 0 once the server is stopped.

        Also without ``ServerLimits.max_websockets``. Those still in their
        handshake are left out, although they count against that limit.
        """
        native = self._native or self._draining
        return native.websockets.sessions if native is not None else 0

    def status(self) -> ServerStatus:
        """What the server and its native core are doing now: listeners, connections, threads, versions.

        For a status page, metrics or a look at a server that is slow. In a
        handler, :attr:`Request.server` is the server. It neither blocks nor
        waits, works in every state (see :attr:`ServerStatus.state`) and from
        any thread, so it is the same in both forms. With
        ``WorkersConfig(processes=...)`` each worker process tells its own.
        """
        # Read once each, and _native before _draining: the server may stop meanwhile.
        running, pulse, since = self._native, self._pulse, self._since
        native = running or self._draining
        config = self.config
        execution, limits = config.execution, config.limits
        # As they were at the start: the defaults follow the CPUs, which can change, also from thread to thread.
        counts = (self._thread_counts if native is not None else None) or self._count_threads()
        connections = admitted = websockets = active = grown = shrunk = failed = 0
        handlers = awaited = _idle(counts.handlers)
        if native is not None:
            state = ServerState.STOPPING if running is None else ServerState.RUNNING
            connections, admitted, websockets, active, grown, shrunk, failed = native.load()
            handlers, awaited = self._pool_loads(native, handlers)
        elif self._stopping:
            state = ServerState.STOPPING
        else:
            state = ServerState.STARTING if self._starting else ServerState.STOPPED
        return ServerStatus(
            state=state,
            mode=execution.mode,
            pid=os.getpid(),
            uptime=None if running is None else time.monotonic() - since,
            listeners=() if running is None else self._listener_status(),
            connections=ConnectionStatus(
                open=connections,
                admitted=admitted if limits.max_connections else None,
                limit=limits.max_connections or None,
                accept_failures=failed,
            ),
            websockets=WebSocketStatus(open=websockets, limit=limits.max_websockets or None),
            io_threads=IoThreadStatus(
                configured=counts.io,
                active=active,
                grown=grown,
                shrunk=shrunk,
                scaling=IoThreadScaling.FIXED if counts.serving is None else IoThreadScaling.ADAPTIVE,
            ),
            handler_threads=_handler_threads(handlers),
            awaited_handler_threads=None if execution.mode is ExecutionMode.THREADED else _handler_threads(awaited),
            loop_delay=None if execution.mode is ExecutionMode.THREADED else 0.0 if pulse is None else pulse.delay,
            core=CORE,
        )

    def _pool_loads(self, native: _core.Server, idle: PoolLoad) -> tuple[PoolLoad, PoolLoad]:
        """Of the pools behind ``handler_threads`` and ``awaited_handler_threads`` of :class:`ServerStatus`."""
        pool, executor = self._workers or native.workers, self._executor
        return idle if pool is None else pool.load(), idle if executor is None else executor.load()

    def _listener_status(self) -> tuple[ListenerStatus, ...]:
        with self._listeners_lock:
            others = [entry.listener for entry in self._listeners.values()]
        return (
            *(ListenerStatus(kind=ListenerKind.IP, address=a.url, http3=a.http3) for a in list(self.addresses)),
            *(ListenerStatus(kind=listener.kind, address=str(listener)) for listener in others),
        )

    def request_stop(self) -> None:
        """Ask a running ``serve_forever()`` / ``run()`` to stop (thread- and signal-safe, never blocks).

        A request made while the server is still starting (or before
        ``serve_forever()`` is called) is remembered and honoured as soon as
        it starts serving; ``stop()`` and ``run()`` reset it.
        """
        self._stop_requested = True
        self._wake()

    def _signal_callbacks(self) -> dict[signal.Signals, Callable[[], None]]:
        """What ``run()`` does on signals: stop on SIGINT/SIGTERM, reload the certificates on SIGHUP."""
        callbacks: dict[signal.Signals, Callable[[], None]] = {
            signal.SIGINT: self.request_stop,
            signal.SIGTERM: self.request_stop,
        }
        if _SIGHUP is not None:
            callbacks[_SIGHUP] = self._request_tls_reload
        return callbacks

    def _wake(self) -> None:
        """Wake a waiting ``serve_forever()`` (a stop request, or the server was stopped)."""
        # serve_forever() sets the loop before the event and clears it after: read both once.
        event, loop = self._stop_event, self._stop_loop
        if isinstance(event, asyncio.Event) and loop is not None:
            with contextlib.suppress(RuntimeError):  # loop closed or gone: nothing left to stop
                loop.call_soon_threadsafe(event.set)
        elif isinstance(event, threading.Event):
            event.set()

    # ------------------------------------------------------------ TLS reload
    @property
    def _has_tls(self) -> bool:
        return any(spec.tls is not None for spec in self.config.listen) or bool(self._adopted_tls())

    def _adopted_tls(self) -> list[tuple[int, TLSConfig]]:
        """The running adopted listeners that end TLS: their native ids and settings."""
        with self._listeners_lock:
            return [(entry.native_id, entry.tls) for entry in self._listeners.values() if entry.tls is not None]

    def _build_tls(self) -> list[tuple[_core.TlsContext | None, _core.TlsContext | None]]:
        """The TLS contexts of every listener of ``ServerConfig.listen``, from the files as they are now."""
        if not self._has_tls:
            raise RuntimeError("the server has no TLS listener")
        built = [self.config.build_tls(spec) for spec in self.config.listen]
        return [(tls.tcp, tls.quic) for tls in built]

    def _reload_tls(self) -> None:
        """Blocking ``reload_tls()`` of the server in this process."""
        with self._tls_lock:
            self._tls_reload_queued = False  # the files are read from here on
            native = self._native
            if native is None:
                raise RuntimeError("server is not running")
            # Every file is read before the first listener changes. An adopted listener that stops
            # meanwhile is skipped by the native server; one that starts has read its files just now.
            adopted = self._adopted_tls()
            contexts = self._build_tls()
            alpn = self.config.alpn()
            native.set_tls(contexts, [(native_id, tls.build(server=True, alpn=alpn)) for native_id, tls in adopted])
        log.info("reloaded the TLS certificates")

    def _request_tls_reload(self) -> None:
        """Reload on SIGHUP: on a thread of its own, never blocking; errors are logged."""
        # Set before looking at _native, which a starting server sets before it looks at this.
        self._tls_reload_pending = True
        if self._native is not None:
            self._run_pending_tls_reload()

    def _run_pending_tls_reload(self) -> None:
        if not self._tls_reload_pending:
            return
        self._tls_reload_pending = False
        if self._tls_reload_queued:
            return
        self._tls_reload_queued = True
        try:
            threading.Thread(target=self._reload_tls_logged, name="wirehawk-tls-reload", daemon=True).start()
        except RuntimeError as exc:  # no more threads: must not end the server from a signal handler
            self._tls_reload_queued = False
            log.error("TLS reload failed, keeping the current certificates: %s", exc)

    def _reload_tls_logged(self) -> None:
        if not self._has_tls:
            self._tls_reload_queued = False
            log.info("nothing to reload: the server has no TLS listener")
            return
        try:
            self._reload_tls()
        except Exception as exc:
            if self._native is not None:  # not when it was stopped meanwhile
                log.error("TLS reload failed, keeping the current certificates: %s", exc)

    # ------------------------------------------------------------ calls from the server's own code
    def _own_caller(self) -> bool:
        """Is the caller this server's own code (a lifecycle hook or a handler)?

        A ``start()`` or ``stop()`` from there would wait for itself: for the
        lifecycle lock its caller holds, for the loop it blocks, or for the
        handler that is calling it.
        """
        if self._lifecycle_thread == threading.get_ident():
            return True
        task = _current_task()
        if task is not None and task is self._lifecycle_task:
            return True
        dispatcher = self._dispatcher
        if task is not None and isinstance(dispatcher, AsyncDispatcher) and dispatcher.runs_handler(task):
            return True
        if task is not None and dispatcher is not None:
            reports = dispatcher.reports  # calls of on_refusals and on_security_event, which the stop waits for
            if reports is not None and reports.runs(task):
                return True
        loop_thread = self._loop_thread
        if loop_thread is not None and loop_thread.is_current():
            return True
        return dispatcher is not None and getattr(_handler_thread, "dispatcher", None) is dispatcher

    def _guard(self, method: str) -> bool:
        """Check a ``start()``/``stop()`` call before it waits for anything.

        Returns ``True`` for a ``stop()`` made by the server's own code while
        it stops already (a shutdown or cleanup hook): that call does nothing.
        Raises ``RuntimeError`` for other calls from the server's own code.
        """
        if not self._own_caller():
            return False
        if method == "stop" and self._stopping:
            return True
        name = type(self).__name__
        if method == "stop":
            raise RuntimeError(
                f"{name}.stop() cannot be called from the server's own handlers or startup hooks: it would "
                "wait for itself; call server.request_stop() instead (serve_forever() and run() then stop "
                "the server), or raise from a startup hook to fail the start"
            )
        raise RuntimeError(f"{name}.start() cannot be called from the server's own handlers or lifecycle hooks")

    # ------------------------------------------------------------ validation
    def _check_app(self) -> None:
        if not len(self.app.router):
            log.warning("starting a server without routes")
        auth = self.app.auth
        protection = self.app.login_protection
        if (
            protection is not None
            and protection.ban_scope is BanScope.APPLICATION
            and any(isinstance(mw, BanMiddleware) and mw.bans is protection.bans for mw in self.app.middlewares)
        ):
            raise ValueError(
                "a ban middleware in Application(middlewares=...) checks the bans of login_protection a second "
                "time: the application refuses banned clients itself (BanScope.APPLICATION). Remove the "
                "middleware, or pass LoginProtection(ban_scope=BanScope.LOGIN) to enforce the bans with it"
            )
        self._check_report_only()
        if self.mode is ExecutionMode.THREADED:
            if any(_is_async_middleware(mw) for mw in self.app.middlewares):
                raise TypeError(
                    "threaded mode needs blocking middlewares (SyncMiddleware or def mw(request, handler)); "
                    "AsyncMiddleware needs ExecutionMode.AUTO"
                )
            if auth is not None and auth._is_async:
                raise TypeError(_ASYNC_AUTH)
            if self.app._limits is not None and self.app._limits.awaits:
                raise TypeError(_ASYNC_REFUSAL)
        elif any(not _is_async_middleware(mw) for mw in self.app.middlewares):
            raise TypeError(
                "async mode needs async middlewares (AsyncMiddleware or async def mw(request, handler)); "
                "SyncMiddleware needs ExecutionMode.THREADED"
            )

    def _check_report_only(self) -> None:
        policies = self.config.report_only
        if not policies:
            return
        if SecurityPolicy.CROSS_SITE in policies and self.app.cross_site is None:
            raise ValueError(
                "report_only lists CROSS_SITE, but the application has no such policy: "
                "set Application(cross_site=...), or remove it"
            )
        if (
            SecurityPolicy.RATE_LIMIT in policies
            and not self.app.rate_limit
            and not self.app.runtime_routes  # one with a limit may still come
            and not any(isinstance(route._limits, Limits) for route in self.app.router)
        ):
            raise ValueError(
                "report_only lists RATE_LIMIT, but neither the application nor a route has a rate_limit: "
                "set one, or remove the policy"
            )
        if self.app._security_events is None:
            raise ValueError("report_only needs Application(on_security_event=...): nobody would hear of the reports")
        log.warning("not enforced, only reported (ServerConfig.report_only): %s", ", ".join(sorted(policies)))

    def _check_route_auth(self, routes: Collection[Route]) -> None:
        """Each route against the config that is asked for it: its own, or else the application's."""
        default = self.app.auth
        unchecked, undecided, uncounted, awaited, nobody = [], [], [], [], []
        for route in routes:
            auth, name = default if route.auth is None else route.auth, f"{route.method} {route.path}"
            if route.permissions and (auth is None or auth.authorize is None):  # nobody would check them
                unchecked.append(name)
            if route.auth_policy is AuthPolicy.OPTIONAL and (auth is None or not auth._managed):
                undecided.append(name)  # nothing would tell absent credentials from wrong ones
            if route.auth is not None and route.auth._managed and self.app.login_protection is None:
                uncounted.append(name)
            if route.auth is not None and route.auth._is_async:
                awaited.append(name)
            limits = self.app._limits if route._limits is DefaultLimit.APPLICATION else route._limits
            if (
                auth is None
                and limits is not None
                and limits.authenticated
                and route.auth_policy is not AuthPolicy.PUBLIC
            ):
                nobody.append(name)
        if unchecked:
            raise ValueError(
                f"routes with permissions: {', '.join(unchecked)}; "
                "they need Application(auth=AuthConfig(..., authorize=...)), or such a config of their own"
            )
        if undecided:
            raise ValueError(
                f"routes with AuthPolicy.OPTIONAL: {', '.join(undecided)}; they need "
                "Application(auth=AuthConfig(..., identify=...), login_protection=...), or such a config of their "
                "own: identify tells a request without credentials from one with wrong ones"
            )
        if uncounted:
            raise ValueError(
                f"routes with an AuthConfig that has identify: {', '.join(uncounted)}; they need "
                "Application(login_protection=LoginProtection(...)): it counts the attempts"
            )
        if nobody:
            raise ValueError(
                f"routes with a rate limit tier for authenticated callers: {', '.join(nobody)}; they need "
                "Application(auth=...), or an auth config of their own: without one nobody is ever authenticated"
            )
        if awaited and self.mode is ExecutionMode.THREADED:
            raise TypeError(f"{_ASYNC_AUTH}. Routes: {', '.join(awaited)}")

    def _check_routes(self, routes: Iterable[Route]) -> None:
        """Refuse routes this server cannot serve: at the start, and for each update while it runs."""
        if self.app._decoys is not None:
            self.app._decoys.check(routes)
        routes = tuple(routes)
        if self.config._https_unclear and self._sends_to_https(routes):
            raise ValueError(
                "plain_http redirects to HTTPS, but the listeners with TLS have different ports: name the one that "
                "clients use with ServerConfig(https_port=...), or set public_origin to an https origin"
            )
        self._check_route_auth(routes)
        if self.config.limits.max_body_size == 0:
            unbounded = [
                f"{r.method} {r.path}" for r in routes if r.body is BodyDelivery.COMPLETE and r.max_body_size is None
            ]
            if unbounded:
                raise ValueError(
                    f"routes with BodyDelivery.COMPLETE: {', '.join(unbounded)}; they keep the body in memory, and the "
                    "server has no limit (ServerLimits(max_body_size=0)): set max_body_size on the route"
                )
        if self.mode is ExecutionMode.THREADED:
            bad = [f"{r.method} {r.path}" for r in routes if r.is_async]
            if bad:
                raise TypeError(
                    f"threaded mode needs plain (non-async) handlers; async: {', '.join(bad)} "
                    "(use ExecutionMode.AUTO for async def handlers)"
                )
            bad = [f"{r.method} {r.path}" for r in routes if r._signature is not None and r._signature._claim_async]
            if bad:
                raise TypeError(
                    f"threaded mode needs SignedRequests with a plain def claim; async def: {', '.join(bad)} "
                    "(use ExecutionMode.AUTO for async def)"
                )
            bad = [f"{r.method} {r.path}" for r in routes if isinstance(r._limits, Limits) and r._limits.awaits]
            if bad:
                raise TypeError(f"{_ASYNC_REFUSAL}. Routes: {', '.join(bad)}")
            bad = [f"{r.method} {r.path}" for r in routes if r._awaited_links is not None]
            if bad:
                raise TypeError(
                    f"threaded mode needs SignedLinks with a plain def check_subject; async def: {', '.join(bad)} "
                    "(use ExecutionMode.AUTO for async def)"
                )

    def _sends_to_https(self, routes: Iterable[Route]) -> bool:
        """Whether the application or one of ``routes`` refuses plain HTTP to anybody."""
        return any(
            option is not None and option is not PlainHTTP.ALLOW
            for option in (self.app.plain_http, *(route.plain_http for route in routes))
        )

    def _claim_routes(self) -> None:
        """Check the routes, fix them and check every later update (``Application(runtime_routes=True)``)."""
        self._check_app()
        router = self.app.router
        # No registration can slip between the initial validation and the checks on live updates.
        with router._lock:
            if router.runtime_routes and router._check is not None:
                raise RuntimeError("another server is already serving this application with runtime routes")
            self._check_routes(router)
            self.app.freeze()
            router._check = self._check_routes

    def _release_routes(self) -> None:
        router = self.app.router
        with router._lock:
            if router._check == self._check_routes:
                router._check = None

    def _begin_start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Claim the start (one at a time, never twice); :meth:`_end_start` releases the claim."""
        if self._native is not None or self._starting:
            raise RuntimeError("server already started")
        workers = self.config.workers
        if workers.stall_timeout is not None and workers.processes == 1:
            log.warning(
                "WorkersConfig.stall_timeout does nothing with one process: only the main process of several "
                "workers (WorkersConfig.processes > 1) can replace one that is stuck"
            )
        self._stopping = False  # a stop() that a closed event loop cut short leaves it set
        self._starting, self._start_loop = True, loop

    def _end_start(self) -> None:
        self._starting, self._start_loop = False, None

    def _listen(self, native: _core.Server) -> None:
        self.addresses.clear()
        self._tls_reload_pending = False  # the files are read from here on
        for index, spec in enumerate(self.config.listen):
            tls = self.config.build_tls(spec)
            addresses, udp_sockets = self._worker_sockets(index)
            port, skipped = native.listen(
                addresses or listen_addresses(spec.host, ipv6_only=spec.ipv6_only),
                spec.port,
                tls.tcp,
                reuse_port=spec.reuse_port,
                backlog=spec.backlog,
                http3=spec.http3,
                quic_tls=tls.quic,
                ipv6_only=spec.ipv6_only,
                udp_sockets=udp_sockets,
            )
            host = spec.host or ("0.0.0.0" if "::" in skipped else "::")
            if spec.host:  # without a host, a machine without IPv6 is fine
                for address in skipped:
                    log.warning("not listening on %s (%s): this machine does not have the address", address, host)
            self.addresses.append(BoundAddress(host, port, scheme=spec.scheme, http3=spec.http3))
        self._close_worker_sockets()

    def _worker_sockets(self, index: int) -> tuple[list[str], list[int]]:
        """What the supervisor opened for this listener: see :meth:`WorkerSockets.of`."""
        return [], []

    def _close_worker_sockets(self) -> None:
        """The native server has duplicates, and closes them when it stops."""

    def _set_https_port(self, to_https: ToHTTPS) -> None:
        """Once the listeners are bound and before they accept: where clients of plain HTTP are sent."""
        if self.config.https_port is None:
            to_https.port = next((a.port for a in self.addresses if a.scheme == "https"), to_https.port)
        if self._sends_to_https(self.app.router):
            log.info("plain HTTP is redirected to %s where plain_http doesn't allow it", to_https.target)

    # ------------------------------------------------------------ Unix domain socket listeners
    def _start_unix(self, config: UnixListenConfig) -> Listener:
        """Bind the socket and resolve its group, which may involve a directory service."""
        if not isinstance(config, UnixListenConfig):
            raise TypeError(f"start_unix_listener() takes a UnixListenConfig, not {type(config).__name__}")
        if not hasattr(socket, "AF_UNIX"):
            raise NotImplementedError("Unix domain socket listeners are not available on this platform")
        if getattr(self, "_supervisor", None) is not None:
            raise RuntimeError(
                "a Unix domain socket has one listener, and every worker process (WorkersConfig.processes > 1) "
                "would need its own: serve it from a server with one process"
            )
        native = self._native
        if native is None:
            raise RuntimeError(
                "server is not running: start_unix_listener() adds a listener to a started server "
                "(not from a startup hook, which runs before the server listens)"
            )
        path = str(config.path)
        # The native listener gets the object before it accepts (the call releases the GIL, and a client may
        # be served before it returns) and hands it to its requests: Request.listener. `native_id` only
        # names the listener to this native server, for _stop_listener(); the next server counts from 1 again.
        listener = Listener(kind=ListenerKind.UNIX, path=path)
        try:
            native_id = native.listen_unix(path, config.mode, config._group_id(), config.backlog, listener)
        except ConnectionClosedError:  # stopped meanwhile
            raise RuntimeError("server is not running") from None
        with self._listeners_lock:
            # A stop() that began meanwhile closed the socket already. Its listeners are not this server's any
            # more, and `native_id` may be the one of a listener that a server started since has.
            stopped = self._native is not native
            if not stopped:
                self._listeners[id(listener)] = _RunningListener(listener, native_id)
        if stopped:
            raise RuntimeError("server is not running")
        log.info("listening on %s", listener)
        return listener

    def _stop_listener(self, listener: Listener, kind: ListenerKind, grace: float | None) -> None:
        """Blocking ``stop_unix_listener()`` and ``stop_adopted_listener()``."""
        if grace is None:
            grace = self.config.timeouts.shutdown_grace
        elif isinstance(grace, bool) or not isinstance(grace, (int, float)) or not 0 <= grace < math.inf:
            raise ValueError(f"grace must be a finite number of seconds >= 0, got {grace!r}")
        with self._listeners_lock:
            # Together: the ids are those of this native server only.
            native = self._native
            entry = self._running_listener(listener, kind)
            if entry is not None:
                del self._listeners[id(listener)]
        if native is None or entry is None:
            return
        close = native.close_unix_sync if kind is ListenerKind.UNIX else native.close_adopted_sync
        if close(entry.native_id, grace):
            log.info("stopped listening on %s", listener)

    def _running_listener(self, listener: Listener, kind: ListenerKind) -> _RunningListener | None:
        """What is known of ``listener`` if it runs here and is of this ``kind``. Under the lock."""
        entry = self._listeners.get(id(listener))
        return entry if entry is not None and entry.listener is listener and listener.kind is kind else None

    def _forget_listeners(self) -> None:
        """The server stops, and all its listeners with it."""
        with self._listeners_lock:
            self._listeners.clear()

    # ------------------------------------------------------------ adopted listeners
    def _start_adopted(self, config: AdoptedListenConfig) -> Listener:
        """Blocking ``start_adopted_listener()``: reads the certificate files."""
        if not isinstance(config, AdoptedListenConfig):
            raise TypeError(f"start_adopted_listener() takes an AdoptedListenConfig, not {type(config).__name__}")
        if getattr(self, "_supervisor", None) is not None:
            raise RuntimeError(
                "an adopted listener belongs to the process that is handed its sockets, and the worker processes "
                "(WorkersConfig.processes > 1) are several: serve it from a server with one process"
            )
        native = self._native
        if native is None:
            raise RuntimeError(
                "server is not running: start_adopted_listener() adds a listener to a started server "
                "(not from a startup hook, which runs before the server listens)"
            )
        cfg = self.config
        if not cfg.http1.enabled:
            if config.tls is None and not (cfg.http2.enabled and cfg.http2.cleartext):
                raise ValueError(
                    f"adopted listener {config.name!r}: no HTTP version for a plaintext listener: enable http1, or "
                    "http2 with http2.cleartext, or give the listener a TLSConfig"
                )
            if not cfg.http2.enabled:
                raise ValueError(
                    f"adopted listener {config.name!r}: no HTTP version for a TLS listener: enable http1 or http2 "
                    "(HTTP/3 needs a UDP socket, not an adopted one)"
                )
        context = config.tls.build(server=True, alpn=cfg.alpn()) if config.tls is not None else None
        # As for a Unix listener: the native one gets the object that its requests report.
        listener = Listener(kind=ListenerKind.ADOPTED, name=config.name)
        # Not an argument of the public class: what its connector_host() asks is the server's to set.
        object.__setattr__(listener, "_connector_host", _connector_host_of(self))
        # Opening it takes no time, so the lock is held over it: the name is checked and taken at once,
        # and a stop() of the server, which forgets the listeners under this lock, comes before or after.
        with self._listeners_lock:
            if self._native is not native:
                raise RuntimeError("server is not running")
            if any(entry.listener.name == config.name for entry in self._listeners.values()):
                raise ValueError(f"an adopted listener named {config.name!r} runs already on this server")
            try:
                native_id = native.open_adopted(context, listener)
            except ConnectionClosedError:  # stopped meanwhile
                raise RuntimeError("server is not running") from None
            self._listeners[id(listener)] = _RunningListener(listener, native_id, config.tls)
        log.info("listening on %s%s", listener, " (TLS)" if config.tls is not None else "")
        return listener

    def _connector_host(self, listener: Listener) -> object:
        """``Listener.connector_host()``: the capsule of the native listener, while it runs."""
        with self._listeners_lock:
            native = self._native
            entry = self._running_listener(listener, ListenerKind.ADOPTED)
        if native is None or entry is None:
            raise RuntimeError(_NOT_ADOPTED.format(listener))
        return native.connector_host(entry.native_id)

    def _adopt(self, listener: Listener, sock: socket.socket, remote_address: str | IPv4Address | IPv6Address) -> None:
        """``adopt_connection()`` of both forms: it never blocks.

        Everything is checked before the native server is given the socket,
        and that one either takes it or leaves it alone: whenever this
        raises, ``sock`` is as it was.
        """
        if not isinstance(listener, Listener):
            raise TypeError(f"adopt_connection() takes a Listener, not {type(listener).__name__}")
        if not isinstance(sock, socket.socket):
            raise TypeError(f"adopt_connection() takes a socket.socket, not {type(sock).__name__}")
        peer = _peer_address(remote_address)
        if listener.kind is not ListenerKind.ADOPTED:
            raise RuntimeError(
                f"{listener} is not an adopted listener: adopt_connection() takes the Listener that "
                "start_adopted_listener() returned"
            )
        _check_connected_stream(sock)
        with self._listeners_lock:
            native = self._native
            entry = self._running_listener(listener, ListenerKind.ADOPTED)
        if native is None:
            raise RuntimeError("server is not running")
        # The native server refuses as well if the listener was stopped since the lock was released.
        if entry is None or not native.adopt(entry.native_id, sock, peer):
            raise RuntimeError(_NOT_ADOPTED.format(listener))

    # ------------------------------------------------------------ adopted streams (no socket)
    def _stream_target(
        self, listener: Listener, remote_address: str | IPv4Address | IPv6Address
    ) -> tuple[_core.Server, int, str]:
        """What ``adopt_stream()`` of both forms checks: the native server, the listener's id and the peer."""
        if not isinstance(listener, Listener):
            raise TypeError(f"adopt_stream() takes a Listener, not {type(listener).__name__}")
        peer = _peer_address(remote_address)
        if listener.kind is not ListenerKind.ADOPTED:
            raise RuntimeError(
                f"{listener} is not an adopted listener: adopt_stream() takes the Listener that "
                "start_adopted_listener() returned"
            )
        with self._listeners_lock:
            native = self._native
            entry = self._running_listener(listener, ListenerKind.ADOPTED)
        if native is None:
            raise RuntimeError("server is not running")
        if entry is None:
            raise RuntimeError(_NOT_ADOPTED.format(listener))
        return native, entry.native_id, peer

    def _open_stream(self, stream: AsyncAdoptedStream, transport: asyncio.Transport) -> _core.LoopStream | None:
        """``connection_made()`` of ``stream``, on its event loop: the native connection, or None if there is none."""
        with self._listeners_lock:
            native = self._native
            entry = self._running_listener(stream.listener, ListenerKind.ADOPTED)
        if native is None or entry is None:
            return None
        loop = self._stream_loop(native, stream._loop)
        if loop is None:  # pragma: no cover - the server stopped just now: a race no test can time
            return None
        made = native.adopt_loop_stream(
            entry.native_id,
            stream.remote_address,
            loop,
            transport.write,
            transport.pause_reading,
            transport.resume_reading,
            transport.close,
            transport.abort,
        )
        return None if made is None or isinstance(made, bool) else made

    def _stream_loop(self, native: _core.Server, loop: asyncio.AbstractEventLoop) -> _core.StreamLoop | None:
        """The running ``loop`` as an I/O thread of ``native``; None if that server stops."""
        stale: list[_core.StreamLoop] = []
        try:
            with self._listeners_lock:
                # A loop that was closed with connections open never told them: nothing serves them any more.
                for known in [known for known in self._stream_loops if known.is_closed()]:
                    stale.append(self._stream_loops.pop(known)[1])
                entry = self._stream_loops.get(loop)
                if entry is not None:
                    if entry[0] is native:
                        return entry[1]
                    # Of an earlier run of this server; its stop retires them all, so this is a safeguard.
                    stale.append(self._stream_loops.pop(loop)[1])  # pragma: no cover
            made = native.stream_loop(
                LoopBridge.for_loop(loop).native, loop.call_soon, loop.call_later, loop.call_soon_threadsafe
            )
            with self._listeners_lock:
                if self._native is native:  # under the lock: _retire_stream_loops() of its stop comes later
                    self._stream_loops[loop] = (native, made)
                    return made
            stale.append(made)  # pragma: no cover - the server stopped while the loop was made
            return None  # pragma: no cover
        finally:
            for old in stale:
                old.retire()

    def _retire_stream_loops(self) -> None:
        """The server has stopped: the event loops that served adopted streams are no I/O threads of it any more.

        Connections that are left are lost here: those that a stop without
        grace period did not wait for, and those of an event loop that does
        not run. May wait for a call of such a loop's thread that serves a
        connection right now, never for the loop itself.
        """
        with self._listeners_lock:
            loops = [entry[1] for entry in self._stream_loops.values()]
            self._stream_loops.clear()
        for loop in loops:
            loop.retire()

    @staticmethod
    def _engine(counts: _ThreadCounts) -> _core.Engine:
        return EngineProvider.dedicated(counts.io, counts.serving)

    @property
    def _processes(self) -> int:
        """How many processes serve, with this one: a worker's own configuration is that of one."""
        supervisor: WorkerSupervisor | None = getattr(self, "_supervisor", None)
        return (self if supervisor is None else supervisor.server).config.workers.processes

    def _count_threads(self) -> _ThreadCounts:
        """What a start on this thread uses now."""
        execution = self.config.execution
        return _ThreadCounts(
            handlers=execution.resolved_handler_threads,
            io=execution.resolved_io_threads,
            serving=execution._io_scale(self._processes, self.app._least_io_threads),
        )

    def _native_config(self) -> _core.ServerConfig:
        """The native configuration, for a server that starts now."""
        native = self.config.to_native()
        if self.config.kernel_tls is not None and not _core.kernel_tls_available():
            native.kernel_tls_min_file = 0  # off: no connection has to find out by itself
            log.warning(
                "kernel_tls: this system has no kernel TLS, files are sent with the server's own (%s)",
                "is the kernel module `tls` loaded?" if sys.platform == "linux" else "it needs Linux",
            )
        if self._reports is not None and self._reports.refusals is not None:
            native.refusals = self._reports.refusals.counter
        return native

    def _new_reports(self, loop: asyncio.AbstractEventLoop) -> Reports | None:
        self._reports = Reports.of(self.app, self.config, loop)
        return self._reports

    def _mark_handler_thread(self) -> None:
        """Executor thread initializer: the thread runs this server's plain handlers (see :meth:`_own_caller`)."""
        _handler_thread.dispatcher = self._dispatcher

    # ------------------------------------------------------------ AUTO mode (on an event loop)
    async def _start_on_loop(self) -> None:
        """Run startup hooks, bind the listeners and start accepting (AUTO mode, on the running loop)."""
        self._claim_routes()
        loop = asyncio.get_running_loop()
        executor: HandlerExecutor | None = None
        workers: _core.WorkerPool | None = None
        try:
            await self.app.startup()
            self._bridge = LoopBridge.for_loop(loop)
            counts = self._thread_counts = self._count_threads()
            executor = self._executor = HandlerExecutor(counts.handlers, self._mark_handler_thread)
            workers = self._workers = _core.WorkerPool(counts.handlers)
            dispatcher = self._dispatcher = AsyncDispatcher(self.app, self._bridge, executor, workers, self.config)
            dispatcher.server = weakref.ref(self)
            reports = dispatcher.reports = self._new_reports(loop)
            engine = self._engine(counts)
            engine.count_python(workers, this_thread=True)
            native = _core.Server(
                engine,
                self._native_config(),
                self._dispatcher,
                self._bridge.native,
                on_disconnect=self._dispatcher.gone,
                on_accept_failure=accept_failure_logger(self.config.limits),
            )
            dispatcher.set_websockets(native.websockets)
            self._listen(native)
            self._set_https_port(dispatcher.to_https)
            native.start()
            if reports is not None:
                reports.start(loop)
        except BaseException:
            if loop.is_closed():  # in a startup hook, and this is collected; see _end_if_lost()
                raise
            self._reports = None
            if executor is not None:
                executor.shutdown(wait=False)
            if workers is not None:
                workers.stop()
            # Startup hooks ran (maybe only some): give the app its shutdown/cleanup hooks too.
            self._stopping = True
            try:
                await _undo_startup(self.app.shutdown, self.app.cleanup)
            finally:
                if not loop.is_closed():
                    self._stopping = False
                    self._release_routes()
            raise
        self._since = time.monotonic()
        self._pulse = self._new_pulse(loop)
        self._native = native
        self._loop_run = _LoopRun(self._bridge, self._bridge.native, native, executor, workers, dispatcher)
        if self._handler_turns is not None:
            self._handler_turns.show()
        self._bridge.users.add(self)
        for addr in self.addresses:
            log.info("listening on %s%s", addr.url, " (+HTTP/3)" if addr.http3 else "")
        self._run_pending_tls_reload()

    async def _stop_on_loop(self) -> None:
        """Graceful stop of an AUTO server, on its loop (see :meth:`AsyncServer.stop`).

        The loop may be closed before this is done. Then ``_loop_closed()`` ends the server, which
        may run again when the rest of this is called, by the garbage collector and on any thread:
        it does nothing any more.
        """
        run = self._loop_run
        self._draining, self._native = self._native, None
        if run is None:  # pragma: no cover - both callers check first (no await in between, or a lock)
            return
        pulse, self._pulse = self._pulse, None
        if pulse is not None:
            pulse.stop()
        reports, self._reports = self._reports, None
        self._forget_listeners()
        bridge = run.bridge
        loop = bridge.loop
        grace = self.config.timeouts.shutdown_grace
        deadline = loop.time() + grace
        fut = loop.create_future()
        run.dispatcher.stopping()
        run.native.stop(grace, bridge.native, fut)  # closes the listeners now
        try:
            try:
                await self.app.shutdown()
            finally:
                if not bridge.closed:
                    await fut  # connections done, or force-closed after the grace period
                    await run.dispatcher.drain(max(0.0, deadline - loop.time()))
                    await run.dispatcher.cancel_all(_CANCEL_WAIT)
                    run.executor.shutdown(wait=False, cancel_futures=True)
                    # Let queued/in-flight sync handlers finish (they hold exchanges).
                    await asyncio.to_thread(run.workers.stop)
                    run.dispatcher.close()
        finally:
            if not bridge.closed:
                self._stop_requested = False
                self._retire_stream_loops()
                try:
                    try:
                        if reports is not None:
                            await reports.stop(grace, _CANCEL_WAIT)
                    finally:
                        if not bridge.closed:
                            await self.app.cleanup()
                finally:
                    if not bridge.closed:
                        bridge.users.discard(self)
                        self._loop_run = self._draining = None
                        self._release_routes()
                        self._wake()  # a serve_forever() waiting for a stop request: the server is stopped

    def _lost(self) -> bool:
        """Was the event loop that this server runs on closed without (or during) a ``stop()``?"""
        run = self._loop_run
        return run is not None and run.bridge.closed

    def _loop_closed(self, bridge: LoopBridge) -> None:
        """End a server whose event loop was closed: nothing can serve its requests or run its hooks.

        On any thread, maybe that of another event loop. So it only begins here;
        ``_ending`` waits for the connections and for ``def`` handlers that still run.
        """
        with self._listeners_lock:
            run = self._loop_run
            if run is None or run.bridge is not bridge:  # another thread was first
                return
            # Before anything is taken apart: there may be no more threads.
            ending = threading.Thread(target=self._end_lost, args=(run,), name="wirehawk-server-end", daemon=True)
            ending.start()
            self._ending = ending
            bridge.users.discard(self)
            self._loop_run = self._native = self._draining = self._bridge = None
            self._executor = self._workers = self._dispatcher = self._reports = self._pulse = None
            self._listeners.clear()
            self._stop_requested = False
            if self._stop_loop is not None and self._stop_loop.is_closed():
                self._stop_event = self._stop_loop = None
            self._release_routes()
        log.warning(
            "the event loop of the server on %s was closed without `await server.stop()`: the server ends, and its "
            "shutdown and cleanup hooks don't run",
            ", ".join(str(addr.url) for addr in self.addresses) or "no address",
        )

    def _end_lost(self, run: _LoopRun) -> None:
        with contextlib.suppress(ConnectionClosedError):  # the process exits: that has stopped the native server
            run.native.stop_sync(0)
        run.executor.shutdown(wait=False, cancel_futures=True)
        run.workers.stop()
        run.dispatcher.abandon()
        run.dispatcher.close()
        self._retire_stream_loops()
        # What ended with the connections (a WebSocket's receive()) went to the closed queue. It holds
        # the handlers, which hold the queue: Python's garbage collector can't see that.
        run.queue.close()

    # ------------------------------------------------------------ THREADED mode (blocking)
    def _start_threaded(self, timeout: float | None = None) -> None:
        """Run startup hooks, bind and start (THREADED mode; blocks).

        All lifecycle hooks of a threaded server run on one event loop (on a
        helper thread) that lives until :meth:`_stop_threaded` finished, so
        resources created by startup hooks (connection pools, tasks) are
        still usable from the shutdown and cleanup hooks. Startup hooks
        still running after ``timeout`` seconds are cancelled (``TimeoutError``).
        """
        self._claim_routes()
        try:
            hooks = self._loop_thread = _LoopThread(self.config.execution.loop_factory)
        except BaseException:
            self._release_routes()
            raise
        bridge: _core.Bridge | None = None

        async def startup() -> None:
            nonlocal bridge
            await self.app.startup()
            # Register the completion bridge on the lifecycle loop itself.
            bridge = LoopBridge.current().native

        try:
            hooks.run(startup, timeout)
            # Async on_response_prepare hooks run on the lifecycle hook loop.
            self._dispatcher = ThreadedDispatcher(self.app, hooks.loop, self.config)
            self._dispatcher.log_bridge = bridge if self.config.access_log.enabled else None
            self._dispatcher.server = weakref.ref(self)
            reports = self._dispatcher.reports = self._new_reports(hooks.loop)
            counts = self._thread_counts = self._count_threads()
            engine = self._engine(counts)
            native = _core.Server(
                engine,
                self._native_config(),
                self._dispatcher,
                None,
                counts.handlers,
                on_accept_failure=accept_failure_logger(self.config.limits),
                failure_bridge=bridge,
            )
            self._dispatcher.workers = native.workers
            engine.count_python(native.workers, this_thread=False)
            self._dispatcher.set_websockets(native.websockets)
            self._listen(native)
            self._set_https_port(self._dispatcher.to_https)
            native.start()
            if reports is not None:
                hooks.loop.call_soon_threadsafe(reports.start, hooks.loop)
        except BaseException:
            self._reports = None
            # Startup hooks ran (maybe only some): give the app its shutdown/cleanup hooks too.
            self._stopping = True
            try:
                hooks.run(lambda: _undo_startup(self.app.shutdown, self.app.cleanup))
            finally:
                self._stopping = False
                self._release_routes()
                self._close_loop_thread()
            raise
        self._since = time.monotonic()
        self._native = native
        if self._handler_turns is not None:
            self._handler_turns.show()
        for addr in self.addresses:
            log.info("listening on %s (threaded)", addr.url)
        self._run_pending_tls_reload()

    def _stop_threaded(self) -> None:
        """Graceful stop of a THREADED server, in the order of :meth:`AsyncServer.stop` (blocks)."""
        native = self._draining = self._native
        self._native = None
        if native is None:  # pragma: no cover - every caller checks first, holding the lifecycle lock
            return
        reports, self._reports = self._reports, None
        self._forget_listeners()
        hooks = self._loop_thread
        assert hooks is not None
        grace = self.config.timeouts.shutdown_grace
        deadline = time.monotonic() + grace

        async def shutdown() -> None:
            loop = hooks.loop
            fut = loop.create_future()
            native.stop(grace, LoopBridge.for_loop(loop).native, fut)  # closes the listeners now
            try:
                await self.app.shutdown()
            finally:
                await fut  # connections done, or force-closed after the grace period

        try:
            try:
                if self._dispatcher is not None:
                    # Async on_response_prepare hooks (run on the hook loop for the
                    # worker threads) get the grace period, then are cancelled.
                    hooks.call_later(grace, self._dispatcher.cancel_hook_tasks)
                hooks.run(shutdown)
            finally:
                # Joins that stop, which still runs if this thread was interrupted, and ends the worker threads.
                native.stop_sync(max(0.0, deadline - time.monotonic()))
                if self._dispatcher is not None:
                    self._dispatcher.close()
        finally:
            self._stop_requested = False
            self._retire_stream_loops()
            try:
                hooks.run(lambda: _clean_up(self.app, reports, grace))
            finally:
                self._draining = None
                self._release_routes()
                self._close_loop_thread()
                self._wake()  # a serve_forever() waiting for a stop request: the server is stopped

    def _close_loop_thread(self) -> None:
        loop_thread, self._loop_thread = self._loop_thread, None
        if loop_thread is not None:
            loop_thread.close()


def _idle(threads: int) -> PoolLoad:
    return threads, 0, 0, 0.0, 0


def _handler_threads(load: PoolLoad) -> HandlerThreadStatus:
    threads, busy, queued, waited, _ = load
    return HandlerThreadStatus(threads=threads, busy=busy, queued=queued, oldest_wait=waited)


class AsyncServer(Server):
    """Serves one application from asyncio code: ``start()``, ``stop()``, ``serve_forever()`` and ``run()`` are awaited.

    ::

        server = AsyncServer(app)
        await server.start()
        ...
        await server.stop()

    In the ``AUTO`` execution mode the server runs on the calling event
    loop: lifecycle hooks and ``async def`` handlers run there, plain ``def``
    handlers on worker threads. In ``THREADED`` mode the handlers run on
    native worker threads and the lifecycle hooks on the server's own hook
    loop thread (as with :class:`SyncServer`); the blocking start and stop
    steps run in a worker thread, so the calling loop is never blocked.

    ``start()`` and ``stop()`` run one at a time: a ``start()`` made while a
    ``stop()`` runs waits for it, and so does a second ``stop()``. The
    server's own handlers and startup hooks cannot ``stop()`` it (it would
    wait for itself; they call :meth:`request_stop`); a ``stop()`` from a
    shutdown or cleanup hook does nothing.

    :class:`SyncServer` is the same with blocking methods.
    """

    def __init__(self, app: Application, config: ServerConfig | None = None) -> None:
        super().__init__(app, config)
        #: Serializes start() and stop() (one lock per event loop the server is driven from).
        self._lock: asyncio.Lock | None = None
        self._lock_loop: asyncio.AbstractEventLoop | None = None

    def _after_fork(self) -> None:
        super()._after_fork()
        self._lock = self._lock_loop = None

    @contextlib.asynccontextmanager
    async def _lifecycle(self) -> AsyncIterator[None]:
        loop = asyncio.get_running_loop()
        lock = self._lock
        if lock is None or self._lock_loop is not loop:
            lock = asyncio.Lock()
            self._lock, self._lock_loop = lock, loop
        async with lock:
            task = self._lifecycle_task = asyncio.current_task()
            try:
                yield
            finally:
                if self._lifecycle_task is task:  # not one that a closed loop left, after a new start()
                    self._lifecycle_task = None

    def _loop_closed(self, bridge: LoopBridge) -> None:
        super()._loop_closed(bridge)
        if self._lock_loop is not None and self._lock_loop.is_closed():  # the closed loop is not kept
            self._lock = self._lock_loop = self._lifecycle_task = None

    async def _end_if_lost(self) -> None:
        """If the server's event loop was closed, wait until the server has ended.

        The same for a ``start()`` that never got further than the hooks: it gives up its claims.
        """
        with self._listeners_lock:
            left = self._start_loop is not None and self._start_loop.is_closed()
            if left:
                self._end_start()
                self._release_routes()
        if left:
            log.warning(
                "an event loop was closed before `await server.start()` was done: that start is given up, and the "
                "shutdown and cleanup hooks for it don't run"
            )
        run = self._loop_run
        if run is not None and self._lost():
            self._loop_closed(run.bridge)
        with self._listeners_lock:  # another thread may be at it: then it is done
            ending = self._ending
        if ending is not None:
            await asyncio.to_thread(ending.join)
            if self._ending is ending:
                self._ending = None

    async def start(self) -> None:
        """Run startup hooks, bind the listeners and start accepting."""
        self._guard("start")
        async with self._lifecycle():
            await self._end_if_lost()
            if self.mode is ExecutionMode.THREADED:
                self._begin_start()

                def start() -> None:
                    try:
                        self._start_threaded()
                    finally:  # here: the loop may be closed meanwhile
                        self._end_start()

                await _in_thread(start, undo=self._stop_threaded)
                return
            loop = asyncio.get_running_loop()
            self._begin_start(loop)
            try:
                await self._start_on_loop()
            finally:
                if not loop.is_closed():  # else that is left to the next start() or stop(), with the routes
                    self._end_start()

    async def stop(self) -> None:
        """Shut down gracefully.

        1. stop accepting: the listeners are closed;
        2. run the ``on_shutdown`` hooks;
        3. wait up to ``shutdown_grace`` seconds (counted from step 1) for
           in-flight requests and handlers; connections still open then are
           closed;
        4. cancel the handler tasks still running and wait for them to finish
           (sync handlers already running in worker threads cannot be
           cancelled and are waited for);
        5. run the ``on_cleanup`` hooks.

        The native server is always stopped and the cleanup hooks always run,
        even if a shutdown hook raises. Does nothing if the server is not
        running. A concurrent second call waits until the server is stopped.

        Call it on the event loop that the server runs on, before that is
        closed. Otherwise the server just ends, without grace period and
        hooks, once another loop uses wirehawk or this is called there.
        """
        if self._guard("stop"):
            return
        async with self._lifecycle():
            await self._end_if_lost()
            if self._native is None:
                return
            self._stopping = True
            loop = asyncio.get_running_loop()
            try:
                if self.mode is ExecutionMode.THREADED:
                    await _in_thread(self._stop_threaded)
                else:
                    await self._stop_on_loop()
            finally:
                if not loop.is_closed():  # else a new run may be at it
                    self._stopping = False

    async def start_unix_listener(self, config: UnixListenConfig) -> Listener:
        """Listen on a Unix domain socket as well, on the running server.

        The application, its middlewares and its limits are those of the
        other listeners; only the socket is new. It takes plaintext HTTP/1.1
        and HTTP/2 with prior knowledge (``HTTP2Config.cleartext``), no TLS.
        The returned :class:`Listener` is ``request.listener`` of every
        request that comes in on it, whatever headers the request has: check
        it to tell these requests from those of the network. Whether a
        request is allowed stays the application's decision.

        The listener runs until :meth:`stop_unix_listener` or :meth:`stop`,
        which both remove the socket file. The TCP listeners are not touched
        by either start or stop of a Unix listener.

        Raises :class:`~wirehawk.BindError` (an ``OSError`` with ``errno``)
        if the socket cannot be created: ``EADDRINUSE`` if something listens
        on the path, ``EEXIST`` if another kind of file is there, ``ENOENT``
        without the directory, ``EACCES`` or ``EPERM`` without the permission
        for the directory or the group. Raises ``RuntimeError`` if the server
        is not running or serves with worker processes, ``ValueError`` for a
        path that is too long or an unknown group, and
        ``NotImplementedError`` where the platform has no Unix domain sockets.
        """
        listener: Listener

        def start() -> None:
            nonlocal listener
            listener = self._start_unix(config)

        await _in_thread(start, undo=lambda: self._stop_listener(listener, ListenerKind.UNIX, 0))
        return listener

    async def stop_unix_listener(self, listener: Listener, *, grace: float | None = None) -> None:
        """Stop one Unix domain socket listener; the server and its other listeners go on.

        1. stop accepting and remove the socket file (only the file this
           listener created: a file that somebody put there since stays);
        2. wait up to ``grace`` seconds (default:
           ``ServerTimeouts.shutdown_grace``) for the requests on its
           connections; idle connections are closed at once, the others
           then. A connection that has sent nothing yet, or not enough to
           tell HTTP/2 from HTTP/1.1, is idle as well.

        Returns when the connections are gone. Does nothing for a listener
        that is stopped already, also by :meth:`stop`. A handler that came
        in on the listener itself may call it, but then waits for its own
        request: it gets the whole ``grace`` and loses its connection.
        """
        await _in_thread(functools.partial(self._stop_listener, listener, ListenerKind.UNIX, grace))

    async def start_adopted_listener(self, config: AdoptedListenConfig) -> Listener:
        """Add a listener that is handed its connections, on the running server.

        It has no socket to accept on: :meth:`adopt_connection` gives it
        connected stream sockets, each with the address that stands for its
        peer. The application, its middlewares and its limits are those of
        the other listeners. With ``config.tls`` the server ends TLS on the
        adopted sockets, as on a TLS listener of ``ServerConfig.listen``:
        HTTP/2 or HTTP/1.1 by ALPN, client certificates, SNI,
        ``ServerTimeouts.tls_handshake``, and :meth:`reload_tls` for a renewed
        certificate. Without it the sockets carry plaintext HTTP/1.1, or
        HTTP/2 with prior knowledge (``HTTP2Config.cleartext``). No HTTP/3.

        The returned :class:`Listener` is ``request.listener`` of every
        request that comes in on it, whatever headers the request has. The
        listener runs until :meth:`stop_adopted_listener` or :meth:`stop`;
        the other listeners are not touched by its start or stop.

        Raises ``RuntimeError`` if the server is not running or serves with
        worker processes, ``ValueError`` if a running adopted listener of
        this server has the name already, or if the server has no HTTP
        version that the listener could serve, and :class:`~wirehawk.TLSError`
        if the certificate files cannot be used. The files are read in a
        worker thread.
        """
        listener: Listener

        def start() -> None:
            nonlocal listener
            listener = self._start_adopted(config)

        await _in_thread(start, undo=lambda: self._stop_listener(listener, ListenerKind.ADOPTED, 0))
        return listener

    async def stop_adopted_listener(self, listener: Listener, *, grace: float | None = None) -> None:
        """Stop one adopted listener; the server and its other listeners go on.

        1. :meth:`adopt_connection` refuses further sockets for it;
        2. wait up to ``grace`` seconds (default:
           ``ServerTimeouts.shutdown_grace``) for the requests on its
           connections; idle connections are closed at once, the others
           then. A connection that is still in the TLS handshake, or has
           not sent enough to tell HTTP/2 from HTTP/1.1, is idle as well.

        Returns when the connections are gone: the other end of each adopted
        socket has seen the end of the stream by then. Does nothing for a
        listener that is stopped already, also by :meth:`stop`. A handler
        that came in on the listener itself may call it, but then waits for
        its own request: it gets the whole ``grace`` and loses its
        connection.
        """
        await _in_thread(functools.partial(self._stop_listener, listener, ListenerKind.ADOPTED, grace))

    async def adopt_connection(
        self, listener: Listener, sock: socket.socket, *, remote_address: str | IPv4Address | IPv6Address
    ) -> None:
        """Hand the connected stream socket ``sock`` to the server as a new connection of ``listener``.

        ``listener`` is what :meth:`start_adopted_listener` returned.
        ``sock`` is an ``AF_UNIX`` (such as one end of a
        ``socket.socketpair()``), ``AF_INET`` or ``AF_INET6`` socket of the
        type ``SOCK_STREAM`` that is connected. Whether it is blocking does
        not matter.

        ``remote_address`` is the peer of the connection, as an IP address
        (a ``str`` or an :mod:`ipaddress` object; not the unspecified
        address). The server takes it for the address of the connected peer
        in every respect: :attr:`Request.remote_address
        <wirehawk.web.Request.remote_address>` (with port 0),
        ``trusted_proxies`` and :attr:`Request.client_ip
        <wirehawk.web.Request.client_ip>`, route networks,
        ``max_connections_per_client``, rate limits and bans. It is as
        trustworthy as the code that calls this method: the socket itself
        says nothing about it. As for a TCP peer, an IPv4-mapped IPv6 address
        stays as it is in ``remote_address`` and is the IPv4 address in
        ``client_ip`` and for the limits, and a zone (``%eth0``) is not part
        of ``client_ip``.

        **Ownership.** If this raises, the socket is untouched and still the
        caller's. Once it returns, the server owns the descriptor: ``sock`` is
        detached (``sock.fileno()`` is ``-1``) and the server closes it, when
        the connection ends, when the listener or the server stops, or at
        once if ``max_connections`` or ``max_connections_per_client`` has no
        room for it. That refusal is no error, as it is none for an accepted
        connection: the other end of the socket sees the end of the stream.

        It never blocks and may be called from any task or thread, also from
        a handler. Raises ``TypeError`` for an argument of the wrong type,
        ``ValueError`` for an address that is no IP address or the
        unspecified one, and for a socket that is closed, not a stream
        socket, not connected, or listening; ``RuntimeError`` if the server
        is not running, or ``listener`` is not a running adopted listener of
        this server.
        """
        self._adopt(listener, sock, remote_address)

    async def adopt_stream(
        self, listener: Listener, *, remote_address: str | IPv4Address | IPv6Address
    ) -> AsyncAdoptedStream:
        """A new connection of the adopted ``listener`` whose bytes pass through memory, not through a socket.

        For a peer whose bytes arrive inside another connection (a tunnel's
        channel) and are in the process already. Returns an
        :class:`AsyncAdoptedStream`, an :class:`asyncio.Protocol`: connect it
        to the :class:`asyncio.Transport` that carries the peer's bytes
        (``stream.connection_made(transport)``), as for any protocol.
        ``listener`` and ``remote_address`` are as for
        :meth:`adopt_connection`, and so is everything else: the limits, the
        TLS settings of the listener, the handlers, ``request.listener``.

        The connection is served on the thread of the event loop that awaits
        this call: TLS, HTTP parsing and WebSocket framing run there, inside
        ``data_received()``, and a small request or message costs no thread
        switch and no system call. Use :meth:`adopt_connection` with a socket
        pair where that work should leave the event loop (see "Streams or
        sockets" in the server guide). Works in every execution mode; in
        ``THREADED`` mode the handlers still run on their worker threads.

        The connection counts for the limits from ``connection_made()`` on.
        Refused there (a limit, or the listener stopped meanwhile), the
        server closes the transport at once. Raises like
        :meth:`adopt_connection`: ``TypeError``, ``ValueError`` for the
        address, ``RuntimeError`` if the server is not running or
        ``listener`` is not a running adopted listener of it.
        """
        self._stream_target(listener, remote_address)
        return AsyncAdoptedStream(
            listener, _peer_address(remote_address), asyncio.get_running_loop(), self._open_stream
        )

    async def reload_tls(self) -> None:
        """Read the certificate files again and use them for new connections, without a restart.

        Every TLS listener gets the certificate, key and client CAs that its
        :class:`~wirehawk.TLSConfig` names, for HTTP/3 and for adopted
        listeners as well (files are read
        again, ``*_data`` stays what it was). Open connections and WebSockets
        carry on untouched. It is all or nothing: if a file is missing,
        unreadable or doesn't match its key, :class:`~wirehawk.TLSError` is
        raised and all listeners keep what they use now. Raises
        ``RuntimeError`` if the server is not running or has no TLS listener.

        Handlers and other tasks may call it at any time; the files are read
        in a worker thread. :meth:`run` also reloads on SIGHUP.
        """
        await asyncio.to_thread(self._reload_tls)

    async def serve_forever(self) -> None:
        """Start (if needed) and serve until :meth:`request_stop`, :meth:`stop` or cancellation, then stop."""
        with self._listeners_lock:  # another thread may be ending a server whose loop was closed
            runs = self._native is not None and not self._lost()
        if not runs:
            await self.start()
        loop = asyncio.get_running_loop()
        event = asyncio.Event()
        self._stop_loop = loop
        self._stop_event = event
        if self._stop_requested:  # requested before the event existed
            event.set()
        try:
            await event.wait()
        finally:
            if not loop.is_closed():  # else the server has ended, and may run again in another loop
                self._stop_event = None
                self._stop_loop = None
                await self.stop()

    async def run(self) -> None:
        """Serve until SIGINT/SIGTERM (or :meth:`request_stop`): :meth:`serve_forever` with signal handlers.

        SIGHUP reloads the TLS certificates (:meth:`reload_tls`).
        The handlers are installed on the running loop where it supports them
        (the main thread, not on Windows); the previous signal handlers (also
        ``SIG_IGN`` and the loop's own) are restored afterwards. Worker
        processes (``WorkersConfig.processes > 1``) need the blocking entry
        point (:meth:`SyncServer.run` or :meth:`Application.run`): a process
        with a running event loop cannot fork safely, so they raise
        ``TypeError`` here.
        """
        if self.config.workers.processes > 1:
            raise TypeError(
                "worker processes (WorkersConfig.processes > 1) cannot be forked from a running event loop; "
                "use SyncServer(app).run() or app.run()"
            )
        self._stop_requested = False  # a fresh run: forget requests made before it
        with _LoopSignalHandlers(self._signal_callbacks()):
            await self.serve_forever()


class SyncServer(Server):
    """Serves one application from blocking code: ``start()``, ``stop()``, ``serve_forever()`` and ``run()`` block.

    ::

        server = SyncServer(app)
        server.start()  # returns once the server accepts connections
        ...
        server.stop()

    ``SyncServer(app).run()`` (what :meth:`Application.run` does) serves
    until SIGINT/SIGTERM and forks worker processes when
    ``WorkersConfig.processes > 1``.

    In ``THREADED`` mode the handlers run on native worker threads and the
    lifecycle hooks on the server's own hook loop thread. In the ``AUTO``
    mode lifecycle hooks and ``async def`` handlers run on an event loop
    (``ExecutionConfig.loop_factory`` makes it), plain ``def`` handlers on
    worker threads: ``run()`` runs that loop on the calling thread,
    ``start()`` and ``serve_forever()`` on a background thread.

    ``start()`` and ``stop()`` from several threads run one at a time. The
    server's own handlers and startup hooks cannot ``stop()`` it (it would
    wait for itself; they call :meth:`request_stop`); a ``stop()`` from a
    shutdown or cleanup hook does nothing.

    :class:`AsyncServer` is the same with awaitable methods.
    """

    def __init__(
        self, app: Application, config: ServerConfig | None = None, *, _start_timeout: float | None = None
    ) -> None:
        super().__init__(app, config)
        #: Serializes start() and stop() calls from several threads.
        self._lock = threading.Lock()
        #: Startup hooks still running after this many seconds are cancelled (for SyncTestServer).
        self._start_timeout = _start_timeout
        #: Set while an AUTO run() serves on its own loop; set() once that run() stopped the server.
        self._run_stopped: threading.Event | None = None
        #: Wakes that run() (sets its own stop event): a foreign stop() hands the stop to it.
        self._run_wake: Callable[[], None] | None = None
        #: While run() forks workers: their supervisor (set in the supervisor process and in the workers).
        self._supervisor: WorkerSupervisor | None = None
        #: In a worker: its slot.
        self._slot: int | None = None

    def _worker_sockets(self, index: int) -> tuple[list[str], list[int]]:
        if self._slot is None:
            return [], []
        assert self._supervisor is not None and self._supervisor.sockets is not None
        return self._supervisor.sockets.of(self._slot, index)

    def _close_worker_sockets(self) -> None:
        if self._slot is not None and self._supervisor is not None and self._supervisor.sockets is not None:
            self._supervisor.sockets.close()

    def _after_fork(self) -> None:
        super()._after_fork()
        self._lock = threading.Lock()  # another thread may have held it
        if self._supervisor is not None:
            self._supervisor.let_go()
        abandon_after_fork(self._run_stopped, self._run_wake)
        self._run_stopped = self._run_wake = None

    @contextlib.contextmanager
    def _lifecycle(self) -> Iterator[None]:
        with self._lock:
            self._lifecycle_thread = threading.get_ident()
            try:
                yield
            finally:
                self._lifecycle_thread = None

    def _own_caller(self) -> bool:
        # A blocking call from the AUTO server's event loop (under run(): no loop thread) blocks that loop.
        bridge = self._bridge
        return super()._own_caller() or (bridge is not None and _running_loop() is bridge.loop)

    def start(self) -> None:
        """Run startup hooks, bind the listeners and start accepting (returns once it accepts)."""
        self._guard("start")
        with self._lifecycle():
            self._begin_start()
            try:
                if self.mode is ExecutionMode.THREADED:
                    self._start_threaded(self._start_timeout)
                    return
                loop_thread = self._loop_thread = _LoopThread(self.config.execution.loop_factory)
                try:
                    loop_thread.run(self._start_on_loop, self._start_timeout)
                except BaseException:
                    self._close_loop_thread()
                    raise
            finally:
                self._end_start()

    def stop(self) -> None:
        """Shut down gracefully (the steps of :meth:`AsyncServer.stop`); does nothing if not running.

        Concurrent calls from several threads stop the server once; the others
        wait for that stop to finish. A server that an ``AUTO`` :meth:`run`
        serves is stopped by that ``run()`` (as by :meth:`request_stop`);
        ``stop()`` waits until it did.
        """
        if self._guard("stop"):
            return
        with self._lifecycle():
            if self._native is None:
                return
            run_stopped, run_wake = self._run_stopped, self._run_wake
            if run_stopped is None:
                self._stopping = True
                try:
                    if self.mode is ExecutionMode.THREADED:
                        self._stop_threaded()
                    else:
                        loop_thread = self._loop_thread
                        assert loop_thread is not None
                        try:
                            loop_thread.run(self._stop_on_loop)
                        finally:
                            self._close_loop_thread()
                finally:
                    self._stopping = False
                return
        # An AUTO run() serves on its own loop, which must never wait for this thread (it may need the lifecycle
        # lock meanwhile, for a stop request of its own): let run() stop the server, and wait outside the lock.
        # Wake that run() only, not through request_stop(): run() may have stopped for another reason since the
        # lock was released, and a stop request made now would outlive it and stop the next serve_forever().
        assert run_wake is not None  # set together with run_stopped
        run_wake()
        run_stopped.wait()

    def start_unix_listener(self, config: UnixListenConfig) -> Listener:
        """Listen on a Unix domain socket as well, on the running server.

        The blocking :meth:`AsyncServer.start_unix_listener`: the same
        arguments, result and errors.
        """
        return self._start_unix(config)

    def stop_unix_listener(self, listener: Listener, *, grace: float | None = None) -> None:
        """Stop one Unix domain socket listener; the server and its other listeners go on.

        The blocking :meth:`AsyncServer.stop_unix_listener`: it returns when
        the listener's connections are gone, after at most ``grace`` seconds.
        """
        self._stop_listener(listener, ListenerKind.UNIX, grace)

    def start_adopted_listener(self, config: AdoptedListenConfig) -> Listener:
        """Add a listener that is handed its connections, on the running server.

        The blocking :meth:`AsyncServer.start_adopted_listener`: the same
        arguments, result and errors.
        """
        return self._start_adopted(config)

    def stop_adopted_listener(self, listener: Listener, *, grace: float | None = None) -> None:
        """Stop one adopted listener; the server and its other listeners go on.

        The blocking :meth:`AsyncServer.stop_adopted_listener`: it returns
        when the listener's connections are gone, after at most ``grace``
        seconds.
        """
        self._stop_listener(listener, ListenerKind.ADOPTED, grace)

    def adopt_connection(
        self, listener: Listener, sock: socket.socket, *, remote_address: str | IPv4Address | IPv6Address
    ) -> None:
        """Hand the connected stream socket ``sock`` to the server as a new connection of ``listener``.

        The same as :meth:`AsyncServer.adopt_connection`, called without
        ``await``: the same arguments, ownership rules and errors. It never
        blocks either.
        """
        self._adopt(listener, sock, remote_address)

    def adopt_stream(self, listener: Listener, *, remote_address: str | IPv4Address | IPv6Address) -> SyncAdoptedStream:
        """A new connection of the adopted ``listener`` whose bytes pass through memory, not through a socket.

        The blocking :meth:`AsyncServer.adopt_stream`: the same arguments,
        limits, TLS settings and errors. Returns a
        :class:`SyncAdoptedStream`, connected: ``write()`` hands the server
        what the peer sent and ``read()`` returns what the peer shall get,
        each from a thread of the caller. The connection is served on an I/O
        thread of the server, in every execution mode, and counts for the
        limits from this call on. A connection that a limit refuses has
        ended already: its ``read()`` returns ``b""``.

        It never blocks; ``read()`` and ``write()`` do.
        """
        native, native_id, peer = self._stream_target(listener, remote_address)
        made = native.adopt_blocking_stream(native_id, peer)
        if made is False:  # stopped since the check
            raise RuntimeError(_NOT_ADOPTED.format(listener))
        return SyncAdoptedStream(listener, peer, None if isinstance(made, bool) else made)

    def reload_tls(self) -> None:
        """Read the certificate files again and use them for new connections, without a restart.

        Every TLS listener gets the certificate, key and client CAs that its
        :class:`~wirehawk.TLSConfig` names, for HTTP/3 and for adopted
        listeners as well (files are read
        again, ``*_data`` stays what it was). Open connections and WebSockets
        carry on untouched. It is all or nothing: if a file is missing,
        unreadable or doesn't match its key, :class:`~wirehawk.TLSError` is
        raised and all listeners keep what they use now. Raises
        ``RuntimeError`` if the server is not running or has no TLS listener.

        Handlers and other threads may call it at any time (it blocks while
        it reads the files). :meth:`run` also reloads on SIGHUP.

        With ``WorkersConfig.processes > 1`` it reloads every worker, called
        in the supervisor or in a worker: it checks the files, then tells
        the workers and returns without waiting for them.
        """
        supervisor = self._supervisor
        if supervisor is None:
            self._reload_tls()
            return
        self._build_tls()  # raises if the files are bad: the workers could only log it
        with supervisor.pipes_lock:
            if not supervisor.pipes:
                raise RuntimeError("server is not running")
            supervisor.reload_workers()

    def serve_forever(self) -> None:
        """Start (if needed) and serve until :meth:`request_stop` or :meth:`stop`, then stop."""
        event = threading.Event()
        self._stop_event = event
        if self._stop_requested:  # requested before the event existed
            event.set()
        try:
            if self._native is None:
                self.start()  # a stop() from now on wakes the event
            while not event.wait(_STOP_POLL):  # short waits keep the main thread responsive to signals
                pass
        finally:
            self._stop_event = None
            self.stop()

    def run(self) -> None:
        """Serve until SIGINT/SIGTERM (or :meth:`request_stop`): :meth:`serve_forever` with signal handlers.

        SIGHUP reloads the TLS certificates (:meth:`reload_tls`).
        The signal handlers are installed when called from the main thread
        and restored afterwards. Forks worker processes when
        ``WorkersConfig.processes > 1``. In ``AUTO`` mode the event loop runs
        on the calling thread, so startup hooks can install their own loop
        signal handlers.
        """
        if self.config.workers.processes > 1:
            WorkerSupervisor(self).run()
            return
        self._run_single()

    def _run_single(self) -> None:
        """One process: :meth:`serve_forever` with signal handlers (a worker process runs this)."""
        self._stop_requested = False  # a fresh blocking run: forget requests made before it
        if self.mode is ExecutionMode.THREADED:
            with _SignalHandlers(self._signal_callbacks()):
                self.serve_forever()
            return
        with asyncio.Runner(loop_factory=self.config.execution.loop_factory) as runner:
            runner.run(self._serve_on_this_loop())

    async def _serve_on_this_loop(self) -> None:
        """AUTO ``run()``: start, serve and stop on the running loop.

        It takes the lifecycle lock on the loop, blocking it only briefly:
        while ``run()`` serves, other threads' ``stop()`` calls hand the stop
        to it and never hold the lock while they wait for this loop.
        """
        with _LoopSignalHandlers(self._signal_callbacks()):
            event = asyncio.Event()
            self._stop_loop = asyncio.get_running_loop()
            self._stop_event = event
            if self._stop_requested:  # requested before the event existed (while the loop was made)
                event.set()
            try:
                with self._lifecycle():
                    self._begin_start()
                    try:
                        await self._start_on_loop()
                    finally:
                        self._end_start()
                    run_stopped = self._run_stopped = threading.Event()
                    self._run_wake = functools.partial(_wake_loop_event, asyncio.get_running_loop(), event)
                try:
                    await event.wait()
                finally:
                    with self._lifecycle():
                        try:
                            if self._native is not None:
                                self._stopping = True
                                try:
                                    await self._stop_on_loop()
                                finally:
                                    self._stopping = False
                        finally:
                            self._run_stopped = self._run_wake = None
                            run_stopped.set()
            finally:
                self._stop_event = None
                self._stop_loop = None


#: How long stop() waits for cancelled handler tasks to unwind.
_CANCEL_WAIT = 5.0
#: Wake-up interval of the blocking serve_forever() loop (keeps it responsive to signals).
_STOP_POLL = 0.5


def _wake_loop_event(loop: asyncio.AbstractEventLoop, event: asyncio.Event) -> None:
    """Set an asyncio ``event`` from another thread (a closed loop has nothing left to wake)."""
    with contextlib.suppress(RuntimeError):
        loop.call_soon_threadsafe(event.set)


#: Not on Windows.
_SIGHUP: signal.Signals | None = getattr(signal, "SIGHUP", None)


def _running_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def _current_task() -> asyncio.Task[Any] | None:
    return asyncio.current_task() if _running_loop() is not None else None


def _connector_host_of(server: Server) -> Callable[[Listener], object]:
    """What a ``Listener`` keeps of the server that runs it: no reference that keeps the server alive."""
    ref = weakref.ref(server)

    def connector_host(listener: Listener) -> object:
        running = ref()
        if running is None:
            raise RuntimeError(_NOT_ADOPTED.format(listener))
        return running._connector_host(listener)

    return connector_host


_NOT_ADOPTED = "{} is not a running adopted listener of this server: it was stopped, or belongs to another server"


def _peer_address(remote_address: str | IPv4Address | IPv6Address) -> str:
    """The declared peer of an adopted connection, as the native server takes it."""
    if isinstance(remote_address, str):
        try:
            ip = ip_address(remote_address)
        except ValueError:
            raise ValueError(
                f"remote_address must be an IP address (a peer has no name, and no port here): {remote_address!r}"
            ) from None
    elif isinstance(remote_address, (IPv4Address, IPv6Address)):
        ip = remote_address
    else:
        raise TypeError(
            f"remote_address must be a str, an IPv4Address or an IPv6Address, not {type(remote_address).__name__}"
        )
    mapped = ip.ipv4_mapped if isinstance(ip, IPv6Address) else None
    if ip.is_unspecified or (mapped is not None and mapped.is_unspecified):
        raise ValueError(f"remote_address must be the address of the peer, not the unspecified address {str(ip)!r}")
    return str(ip)


_ADOPTED_FAMILIES = tuple(
    family for family in (getattr(socket, "AF_UNIX", None), socket.AF_INET, socket.AF_INET6) if family is not None
)


def _check_connected_stream(sock: socket.socket) -> None:
    """Refuse what the server could not serve as a connection: ``ValueError``."""
    if sock.fileno() < 0:
        raise ValueError("adopt_connection(): the socket is closed")
    if sock.type != socket.SOCK_STREAM or sock.family not in _ADOPTED_FAMILIES:
        raise ValueError(
            "adopt_connection() takes a connected stream socket (SOCK_STREAM of AF_UNIX, AF_INET or AF_INET6), "
            f"not {sock.family!r} {sock.type!r}"
        )
    try:
        # Fails for a listening socket as well. SO_ACCEPTCONN would tell the two apart, but macOS has no
        # getsockopt() for it.
        sock.getpeername()
    except OSError as exc:
        raise ValueError(
            f"adopt_connection() takes a connected socket: this one is not connected, or is listening "
            f"({exc.strerror or exc})"
        ) from None


async def _in_thread(step: Callable[[], None], *, undo: Callable[[], None] | None = None) -> None:
    """Run a blocking lifecycle ``step`` in a thread without leaving it half done on cancellation.

    A cancelled caller still waits for ``step`` to finish (it cannot be
    interrupted); ``undo`` then reverses a step that succeeded, so a cancelled
    ``start()`` leaves no server running. Further cancellations meanwhile
    don't cut these waits short; the caller is cancelled once they are done.
    """
    task = asyncio.ensure_future(asyncio.to_thread(step))
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await _finish(task)
        if undo is not None and task.exception() is None:
            undone = asyncio.ensure_future(asyncio.to_thread(undo))
            await _finish(undone)
            if undone.exception() is not None:
                log.error("error undoing a cancelled server start", exc_info=undone.exception())
        raise


async def _finish(fut: asyncio.Future[None]) -> None:
    """Wait until ``fut`` is done, whatever cancels the caller meanwhile (a thread cannot be interrupted)."""
    while not fut.done():
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait({fut})


async def _clean_up(app: Application, reports: Reports | None, grace: float) -> None:
    """The last reports, then the ``on_cleanup`` hooks, which run whatever becomes of them."""
    try:
        if reports is not None:
            await reports.stop(grace, _CANCEL_WAIT)
    finally:
        await app.cleanup()


async def _undo_startup(*steps: Callable[[], Coroutine[Any, Any, None]]) -> None:
    """Run shutdown/cleanup hooks after a failed start; errors are logged, not raised."""
    for step in steps:
        try:
            await step()
        except Exception:
            log.exception("error in lifecycle hooks after a failed server start")


class _LoopThread:
    """An event loop on its own thread: the lifecycle hooks of a threaded server, or a whole AUTO SyncServer.

    Async ``on_response_prepare`` hooks run there too (the worker thread
    sending the response waits for them).

    Blocking code (even a thread that runs another loop) submits hook
    coroutines with :meth:`run`; :meth:`close` cancels what the hooks left
    running, finalizes async generators and closes the loop.
    """

    __slots__ = ("_loop", "_thread")

    def __init__(self, loop_factory: Callable[[], asyncio.AbstractEventLoop] | None = None) -> None:
        self._loop = (loop_factory or asyncio.new_event_loop)()
        self._thread = threading.Thread(target=self._main, name="wirehawk-loop", daemon=True)
        self._thread.start()

    def _main(self) -> None:
        loop = self._loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_forever()
            tasks = asyncio.all_tasks(loop)
            for task in tasks:
                task.cancel()
            loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.run_until_complete(loop.shutdown_default_executor())
        finally:
            asyncio.set_event_loop(None)
            loop.close()

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        return self._loop

    def is_current(self) -> bool:
        """Is the caller running on this loop's thread?"""
        return threading.current_thread() is self._thread

    def call_later(self, delay: float, callback: Callable[[], None]) -> None:
        """Call ``callback`` on the hook loop after ``delay`` seconds (thread-safe)."""
        self._loop.call_soon_threadsafe(self._loop.call_later, delay, callback)

    def run(self, hooks: Callable[[], Coroutine[Any, Any, None]], timeout: float | None = None) -> None:
        """Run ``hooks()`` on the hook loop and wait for it (its exception is raised here).

        After ``timeout`` seconds ``hooks()`` is cancelled; once it unwound
        (waiting up to ``timeout`` seconds more) ``TimeoutError`` is raised.
        """
        finished = threading.Event()

        async def main() -> None:
            try:
                await hooks()
            finally:
                finished.set()

        future = asyncio.run_coroutine_threadsafe(main(), self._loop)
        try:
            future.result(timeout)
        except TimeoutError:
            if future.done():  # raised by the hooks themselves
                raise
            future.cancel()
            finished.wait(timeout)
            raise TimeoutError(f"lifecycle hooks did not finish within {timeout} s; they were cancelled") from None

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()


def _handler(
    callback: Callable[[], None], previous: signal._HANDLER | None = None
) -> Callable[[int, FrameType | None], None]:
    """A signal handler that runs ``callback``, then a ``previous`` handler written in Python."""

    def handle(signum: int, frame: FrameType | None) -> None:
        callback()
        if callable(previous):
            previous(signum, frame)

    return handle


class _SignalHandlers:
    """Installs signal handlers in the main thread for blocking servers.

    SIGHUP also runs the handler that the application had installed before:
    a reload doesn't replace what the application does on that signal.
    """

    def __init__(self, callbacks: dict[signal.Signals, Callable[[], None]]) -> None:
        self._callbacks = callbacks
        self._previous: dict[int, signal._HANDLER] = {}

    def __enter__(self) -> _SignalHandlers:
        if threading.current_thread() is threading.main_thread():
            for sig, callback in self._callbacks.items():
                chained = signal.getsignal(sig) if sig == _SIGHUP else None
                self._previous[sig] = signal.signal(sig, _handler(callback, chained))
        return self

    def __exit__(self, *exc: object) -> None:
        for sig, handler in self._previous.items():
            if handler is not None:  # None: a handler not installed from Python (nothing to restore)
                signal.signal(sig, handler)


def _loop_callback(handle: asyncio.Handle) -> Callable[[], None]:
    """The callback of a loop's signal handler."""
    # Handle has no public accessors; the Unix loops keep these attributes.
    return functools.partial(getattr(handle, "_callback"), *handle._args)  # noqa: B009


class _LoopSignalHandlers:
    """Installs signal handlers on the running loop where it supports them; restores the previous ones.

    Restored are the process-wide handlers (also ``SIG_IGN``) and handlers
    the loop had itself (when the loop shows them, as asyncio's Unix loops do).
    SIGHUP also runs the handler that was there before, as in :class:`_SignalHandlers`.
    A loop that hides its handlers (uvloop) keeps its own one for SIGHUP: it
    could be neither called nor put back.
    """

    def __init__(self, callbacks: dict[signal.Signals, Callable[[], None]]) -> None:
        self._callbacks = callbacks
        self._loop: asyncio.AbstractEventLoop | None = None
        self._installed: list[tuple[signal.Signals, signal._HANDLER, asyncio.Handle | None]] = []

    def __enter__(self) -> _LoopSignalHandlers:
        loop = self._loop = asyncio.get_running_loop()
        loop_handlers = getattr(loop, "_signal_handlers", None)
        for sig, callback in self._callbacks.items():
            previous = signal.getsignal(sig)
            handle = loop_handlers.get(sig) if isinstance(loop_handlers, dict) else None
            if not isinstance(handle, asyncio.Handle) or handle.cancelled():
                handle = None
            chained: signal._HANDLER = None
            if sig == _SIGHUP:
                if handle is None and getattr(previous, "__self__", None) is loop:
                    log.warning("the event loop has a SIGHUP handler: call reload_tls() there to renew certificates")
                    continue
                chained = previous if handle is None else _handler(_loop_callback(handle))
            try:
                loop.add_signal_handler(sig, _handler(callback, chained), sig, None)
            except (NotImplementedError, RuntimeError, ValueError):
                continue  # not the main thread, or Windows: KeyboardInterrupt cancels the caller instead
            self._installed.append((sig, previous, handle))
        return self

    def __exit__(self, *exc: object) -> None:
        loop = self._loop
        assert loop is not None
        if loop.is_closed():  # which removed its handlers; those that are installed now are not ours
            return
        for sig, previous, handle in reversed(self._installed):
            if handle is not None:
                loop.add_signal_handler(sig, _loop_callback(handle))  # replaces ours
                continue
            loop.remove_signal_handler(sig)
            if previous is not None:
                signal.signal(sig, previous)


@dataclass(slots=True)
class _SlotState:
    """Restart bookkeeping for one worker slot."""

    started: float = 0.0  # monotonic time the current worker was forked
    failures: int = 0  # consecutive exits of short-lived workers
    stuck: bool = False  # the current worker made no progress and was told to stop
    told: float | None = None  # when that was; None once it began to stop
    kill_at: float | None = None  # when it gets SIGKILL for that


class _HandlerTurns:
    """In a worker: shows that its ``def`` handlers get threads, for each of the two pools on its own.

    First when the server runs: a handler that keeps the GIL from then on would let nobody show anything.
    """

    __slots__ = ("_shown", "_slot", "_taken", "_vitals", "_worker")

    def __init__(self, worker: SyncServer, watch: StallWatch, slot: int) -> None:
        self._worker, self._vitals, self._slot = worker, watch.vitals, slot
        self._taken = [-1, -1]
        self._shown = False

    def show(self) -> None:
        native = self._worker._native
        if native is None:
            if self._shown:  # it stops
                for vital in (Vital.HANDLERS, Vital.AWAITED_HANDLERS):
                    self._vitals.beat(self._slot, vital, alive=False)
            return
        self._shown = True
        for i, (_, _, queued, _, taken) in enumerate(self._worker._pool_loads(native, _idle(0))):
            if not queued or taken != self._taken[i]:
                self._taken[i] = taken
                self._vitals.beat(self._slot, (Vital.HANDLERS, Vital.AWAITED_HANDLERS)[i], alive=True)


def _kill_delay(grace: float, kill_after: float) -> float:
    """Seconds until the workers left get SIGKILL: at most what a lock can wait (both may be huge)."""
    return min(grace + kill_after, threading.TIMEOUT_MAX)


#: The longest single wait of the supervisor in seconds. A signal ends it at once: this is for a SIGCHLD that
#: never comes, because code of the application blocked it.
_MAX_PAUSE = 5.0


@dataclass(slots=True)
class WorkerSupervisor:
    """Forks ``processes`` workers that share the listening ports via SO_REUSEPORT (see :class:`WorkerSockets`).

    :meth:`run` raises :class:`~wirehawk.BindError` before the first fork if a port can't be used.

    Exited workers are restarted with exponential backoff (see
    :class:`~wirehawk.web.WorkersConfig`), each slot in its own time; a slot
    whose workers keep failing quickly is given up after
    ``max_rapid_restarts`` attempts. A ``fork()`` that fails counts as such a
    failure. Once no worker is left, :meth:`run` raises ``RuntimeError`` if
    the last one failed.

    On SIGINT/SIGTERM the workers get SIGTERM; those still running
    ``shutdown_grace + WorkersConfig.kill_after`` seconds later get SIGKILL.
    The same happens before :meth:`run` raises anything else. Workers whose
    supervisor is gone without that (it was killed) stop by themselves.

    On SIGHUP all workers reload their TLS certificates. They are told
    through one pipe per slot, which every process of the server can write to
    and which outlives a worker: a reload asked for while a slot's worker is
    being replaced reaches the new one.

    One thread does it all: it waits for signals (SIGCHLD tells of a worker
    that ended), and the handlers only leave a note. It waits for its own
    workers alone: other child processes are the application's.
    """

    server: SyncServer
    config: ServerConfig = field(init=False)
    children: dict[int, int] = field(init=False, default_factory=dict)  # pid -> slot
    #: When to fork the worker of a slot that has none (slot -> time of :attr:`clock`).
    due: dict[int, float] = field(init=False, default_factory=dict)
    stopping: bool = field(init=False, default=False)
    slots: dict[int, _SlotState] = field(init=False, default_factory=dict)
    #: Injectable for tests.
    clock: Callable[[], float] = field(init=False, default=time.monotonic)
    #: Waits for a signal, at most so many seconds (``None``: as long as it takes). Injectable, too.
    pause: Callable[[float | None], None] = field(init=False)
    #: A stop signal came that the workers were not told of yet.
    terminate: bool = field(init=False, default=False)
    #: When the workers left get SIGKILL; ``None`` before the shutdown and once they got it.
    kill_at: float | None = field(init=False, default=None)
    #: Whether the worker that ended last did so by failing.
    failed: bool = field(init=False, default=False)
    #: Per slot, the read and write end of the pipe that asks its worker to reload.
    pipes: list[tuple[int, int]] = field(init=False, default_factory=list)
    #: Keeps the pipes open while a ``reload_tls()`` call writes to them.
    pipes_lock: threading.Lock = field(init=False, default_factory=threading.Lock)
    #: The two ends of a pipe that nobody writes to. Only the supervisor keeps the write end open
    #: (:meth:`let_go`): the workers see its end, however it came.
    lifeline: int | None = field(init=False, default=None)
    lifeline_write: int | None = field(init=False, default=None)
    #: Python writes to it when a signal arrives (:func:`signal.set_wakeup_fd`): none is missed by :attr:`pause`.
    wakeup: tuple[int, int] | None = field(init=False, default=None)
    #: What the workers use of sockets that this process opened.
    sockets: WorkerSockets | None = field(init=False, default=None)
    #: Finds workers that are stuck, with ``WorkersConfig(stall_timeout=...)``.
    stalls: StallWatch | None = field(init=False, default=None)
    #: The application's handlers of SIGHUP and SIGCHLD, which :meth:`run` replaced.
    hangup: signal._HANDLER = field(init=False, default=None)
    child_ended: signal._HANDLER = field(init=False, default=None)
    #: The signals that were blocked before :meth:`run`: the workers start with them.
    mask: set[int] = field(init=False, default_factory=set)

    def __post_init__(self) -> None:
        if not hasattr(os, "fork"):
            raise RuntimeError("worker processes need os.fork()")
        self.pause = self._wait_for_signal
        cfg = self.server.config
        listen = tuple(replace(spec, reuse_port=True) for spec in cfg.listen)
        self.config = replace(cfg, listen=listen, workers=replace(cfg.workers, processes=1, stall_timeout=None))

    # ------------------------------------------------------------ workers
    def _spawn(self, slot: int) -> None:
        state = self.slots.setdefault(slot, _SlotState())
        state.started, state.stuck, state.told, state.kill_at = self.clock(), False, None, None
        if self.stalls is not None:
            self.stalls.forget(slot)
        # A signal between fork() and the child's own handlers would run the supervisor's in the child.
        blocked = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD}
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
        try:
            try:
                pid = os.fork()
            except OSError as exc:  # no memory, or too many processes: maybe not for long
                log.error("cannot fork a worker process: %s", exc)
                self._schedule(slot)
                return
            if pid == 0:
                self._work(slot)  # does not return
            self.children[pid] = slot
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def _work(self, slot: int) -> None:
        """The worker process, from ``fork()`` to its exit."""
        code = 0
        try:
            signal.set_wakeup_fd(-1)
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            signal.signal(signal.SIGCHLD, signal.SIG_DFL if self.child_ended is None else self.child_ended)
            # The application's own handler or, until the worker's is in place, none: it must not end here.
            signal.signal(signal.SIGHUP, self.hangup if callable(self.hangup) else signal.SIG_IGN)
            signal.pthread_sigmask(signal.SIG_SETMASK, self.mask)
            self.let_go()
            assert self.wakeup is not None
            for fd in self.wakeup:
                os.close(fd)
            self.pipes_lock = threading.Lock()  # a thread of the supervisor may have held it
            worker = SyncServer(self.server.app, self.config)
            worker._supervisor, worker._slot = self, slot
            if (watch := self.stalls) is not None:
                beat = functools.partial(watch.vitals.beat, slot, Vital.LOOP)
                worker._handler_turns = _HandlerTurns(worker, watch, slot)
                worker._new_pulse = functools.partial(LoopPulse, interval=watch.pulse, beat=beat)
            if self.sockets is not None:
                self.sockets.keep_only(slot)
            threading.Thread(
                target=self._watch_pipes, args=(slot, worker), name="wirehawk-supervisor-watch", daemon=True
            ).start()
            worker._run_single()
        except BaseException:
            log.exception("worker %d crashed", os.getpid())
            code = 1
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(code)

    def _watch_pipes(self, slot: int, worker: SyncServer) -> None:
        """In a worker: reload when asked to, and stop once the supervisor is gone.

        With a stall timeout it also shows that ``def`` handlers get their threads. That needs the GIL,
        so a worker in which nobody gives it back shows nothing either.
        """
        assert self.lifeline is not None
        lifeline, reload = self.lifeline, self.pipes[slot][0]
        poll = select.poll()
        poll.register(lifeline, select.POLLIN)
        poll.register(reload, select.POLLIN)
        turns = worker._handler_turns
        every = None if self.stalls is None else math.ceil(self.stalls.pulse * 1000)
        while True:
            ready = {fd for fd, _ in poll.poll(every)}
            if turns is not None:
                turns.show()
            if lifeline in ready:  # nobody writes to it: its other end was closed
                self._orphaned()
                return
            if reload in ready and os.read(reload, 65536):
                worker._request_tls_reload()

    def _orphaned(self) -> None:
        """In a worker whose supervisor is gone: stop as on its SIGTERM, and in the same time."""
        log.error("the supervisor process is gone: worker %d stops", os.getpid())
        os.kill(os.getpid(), signal.SIGTERM)
        threading.Event().wait(self._kill_delay())  # takes longer times than sleep()
        log.error("worker %d did not stop in time; ending it", os.getpid())
        os._exit(1)

    def let_go(self) -> None:
        """In any ``fork()`` child of the supervisor: it must not keep the workers from seeing its end."""
        fd, self.lifeline_write = self.lifeline_write, None
        if fd is not None:
            os.close(fd)

    def reload_workers(self) -> None:
        """Ask every worker to reload its certificates (never blocks; for signal handlers, too)."""
        for _, write_end in self.pipes:
            with contextlib.suppress(BlockingIOError):  # full: its worker has not read earlier requests yet
                os.write(write_end, b"r")

    # ------------------------------------------------------------ pipes and signals
    def _open_pipes(self) -> None:
        for _ in range(self.server.config.workers.processes):
            self.pipes.append(os.pipe())
            os.set_blocking(self.pipes[-1][1], False)
        self.lifeline, self.lifeline_write = os.pipe()
        self.wakeup = os.pipe()
        for fd in self.wakeup:
            os.set_blocking(fd, False)

    def _close_pipes(self) -> None:
        with self.pipes_lock:
            pipes, self.pipes = self.pipes, []
            for fd in itertools.chain(*pipes, self.wakeup or ()):
                os.close(fd)
            if self.lifeline is not None:
                os.close(self.lifeline)
            self.lifeline = self.wakeup = None
            self.let_go()

    def _wait_for_signal(self, timeout: float | None) -> None:
        """Wait until a signal arrived since the last call, or for ``timeout`` seconds."""
        assert self.wakeup is not None
        fd = self.wakeup[0]
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        seconds = _MAX_PAUSE if timeout is None else max(0.0, min(timeout, _MAX_PAUSE))
        poll.poll(math.ceil(seconds * 1000))
        with contextlib.suppress(BlockingIOError):
            os.read(fd, 65536)  # what is left of more signals than that wakes the next call

    @contextlib.contextmanager
    def _signal_handlers(self) -> Iterator[None]:
        def on_stop(_signum: int, _frame: FrameType | None) -> None:
            self.stopping = self.terminate = True

        self.hangup = signal.getsignal(signal.SIGHUP)
        self.child_ended = signal.getsignal(signal.SIGCHLD)
        handlers: dict[signal.Signals, Callable[[int, FrameType | None], None]] = {
            signal.SIGINT: on_stop,
            signal.SIGTERM: on_stop,
            signal.SIGHUP: _handler(self.reload_workers, self.hangup),
            # Without a handler, a worker that ends would wake nobody.
            signal.SIGCHLD: _handler(lambda: None, self.child_ended),
        }
        assert self.wakeup is not None
        previous = {sig: signal.signal(sig, handler) for sig, handler in handlers.items()}
        wakeup = signal.set_wakeup_fd(self.wakeup[1], warn_on_full_buffer=False)
        # It may be blocked from before, also by the process that started this one.
        self.mask = signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})
        try:
            yield
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, self.mask)
            signal.set_wakeup_fd(wakeup)
            for sig, handler in previous.items():
                if handler is not None:  # None: a handler not installed from Python (nothing to restore)
                    signal.signal(sig, handler)

    def _signal_children(self, sig: int) -> None:
        for pid in self.children:
            self._signal_child(pid, sig)

    @staticmethod
    def _signal_child(pid: int, sig: int) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, sig)

    # ------------------------------------------------------------ the loop
    def _restart_delay(self, slot: int) -> float | None:
        """Backoff before restarting ``slot``'s worker, or ``None`` to give the slot up."""
        policy = self.server.config.workers
        state = self.slots.setdefault(slot, _SlotState())
        if self.clock() - state.started > policy.restart_reset_after:
            state.failures = 0  # it ran long enough: not a crash loop
        state.failures += 1
        if state.failures >= policy.max_rapid_restarts:
            return None
        try:  # restart_backoff * 2 ** (failures - 1), without the power: it can be beyond every float, or huge
            delay = math.ldexp(policy.restart_backoff, state.failures - 1)
        except OverflowError:
            return policy.restart_backoff_max
        return min(delay, policy.restart_backoff_max)

    def _schedule(self, slot: int) -> None:
        """Have the worker of ``slot`` restarted after its backoff, or give the slot up."""
        self.failed = True
        delay = self._restart_delay(slot)
        if delay is None:
            log.error("worker slot %d failed %d times in a row; not restarting it", slot, self.slots[slot].failures)
            self._leave_empty(slot)
        else:
            self.due[slot] = self.clock() + delay

    def _leave_empty(self, slot: int) -> None:
        """No worker follows: the kernel must not give the sockets of ``slot`` any more datagrams."""
        if self.sockets is not None:
            self.sockets.close_slot(slot)

    def _reap(self) -> None:
        """Take note of the workers that ended."""
        for pid, slot in list(self.children.items()):
            try:
                done, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:  # code of the application waited for all child processes
                code = None
            else:
                if not done:
                    continue
                code = os.waitstatus_to_exitcode(status)
            del self.children[pid]
            if self.stopping:
                continue
            log.warning("worker %d exited with %s", pid, "an unknown status" if code is None else code)
            stuck = slot in self.slots and self.slots[slot].stuck
            if self.server.config.workers.restart_on_crash:
                self._schedule(slot)
            else:
                self.failed = code != 0 or stuck
                self._leave_empty(slot)

    def _start_due(self) -> None:
        for slot, due in list(self.due.items()):
            if self.stopping:  # since the last fork()
                return
            if due <= self.clock():
                del self.due[slot]
                self._spawn(slot)

    def _kill_delay(self) -> float:
        cfg = self.server.config
        return _kill_delay(cfg.timeouts.shutdown_grace, cfg.workers.kill_after)

    def _stop_children(self) -> None:
        self.due.clear()
        if self.terminate:
            if self.kill_at is None:
                self.kill_at = self.clock() + self._kill_delay()
            self.terminate = False
            self._signal_children(signal.SIGTERM)
        if self.children and self.kill_at is not None and self.clock() >= self.kill_at:
            log.warning("%d worker(s) did not stop in time; killing them", len(self.children))
            self.kill_at = None
            self._signal_children(signal.SIGKILL)

    def _end_stuck(self) -> float | None:
        """End the workers that are stuck. Returns when to look again."""
        if self.stalls is None:
            return None
        now = self.clock()
        for stall in self.stalls.look(
            now, {p: slot for p, slot in self.children.items() if not self.slots[slot].stuck}
        ):
            log.error("worker %d is stuck, ending it (WorkersConfig.stall_timeout): %s", stall.pid, stall)
            state = self.slots[stall.slot]
            # It takes connections until it stops, so it gets the whole time only if it begins to (see below).
            state.stuck, state.told = True, now
            state.kill_at = now + max(self.server.config.workers.kill_after, self.stalls.interval)
            self._signal_child(stall.pid, signal.SIGTERM)
        until = self.stalls.due
        for pid, slot in self.children.items():
            state = self.slots[slot]
            if state.kill_at is None:
                continue
            if state.told is not None and not any(self.stalls.vitals.read(slot)):  # it stops, as on shutdown
                state.kill_at, state.told = max(state.kill_at, state.told + self._kill_delay()), None
            if now >= state.kill_at:
                log.warning("worker %d did not stop in time; killing it", pid)
                state.kill_at = None
                self._signal_child(pid, signal.SIGKILL)
            else:
                until = min(until, state.kill_at)
        return until

    def _supervise(self) -> None:
        """Until no worker runs and none is to be restarted."""
        while True:
            self._reap()
            look: float | None = None
            if self.stopping:
                self._stop_children()
            else:
                self._start_due()
                look = self._end_stuck()
            if not self.children and not self.due:
                return
            if self.stopping:
                until = self.kill_at
            else:
                until = min((*self.due.values(), *(() if look is None else (look,))), default=None)
            self.pause(None if until is None else until - self.clock())

    def run(self) -> None:
        self.server._check_report_only()  # here: a worker that fails is started again and again
        self._warn_about_counters()
        self.sockets = WorkerSockets(self.server.config)
        workers = self.server.config.workers
        try:
            if workers.stall_timeout is not None:
                self.stalls = StallWatch(workers.stall_timeout, workers.processes)
            self._open_pipes()
            with self._signal_handlers():
                self.server._supervisor = self
                self.due = dict.fromkeys(range(self.server.config.workers.processes), self.clock())
                try:
                    self._supervise()
                except BaseException:
                    self.stopping = self.terminate = True
                    self._supervise()
                    raise
                finally:
                    self._signal_children(signal.SIGKILL)  # none is left, unless stopping them failed, too
                    self.server._supervisor = None
        finally:
            self.sockets.close()
            if self.stalls is not None:
                self.stalls.close()
                self.stalls = None
            self._close_pipes()  # after the SIGHUP handler, which writes to them, is gone
        if self.failed and not self.stopping:
            raise RuntimeError("no worker process is left: each one failed, see the log for the reasons")

    def _warn_about_counters(self) -> None:
        # Once, by the process that forks: each worker gets a copy of the counters.
        processes = self.server.config.workers.processes
        if (protection := self.server.app.login_protection) is not None:
            log.warning(
                "Application(login_protection=...) counts in the memory of each of the %d worker processes "
                "(WorkersConfig.processes). A client can get up to %d times each limit.%s "
                "Nothing was adjusted. Size the limits accordingly or use one process for logins.",
                processes,
                processes,
                " Workers count strikes and enforce bans independently." if protection.bans is not None else "",
            )
        if self.server.app.rate_limit or any(isinstance(r._limits, Limits) for r in self.server.app.router):
            log.warning(
                "rate_limit counts in the memory of each of the %d worker processes (WorkersConfig.processes). A "
                "client can get up to %d times each limit. Nothing was adjusted. Size the limits accordingly.",
                processes,
                processes,
            )


def run_app(
    app: Application, *, host: str | None = None, port: int | None = None, config: ServerConfig | None = None
) -> None:
    """Serve ``app`` until SIGINT/SIGTERM (blocking: :meth:`SyncServer.run`).

    Without further arguments it is ``app.run()``: the application's own
    configuration counts. ``host`` and ``port`` change only the address of its
    listener; TLS and the other settings stay. ``config`` replaces the whole
    configuration. Either becomes ``app.config``. :class:`TypeError` for
    ``host`` or ``port`` together with ``config``, or with several listeners.

    From asyncio code, ``await AsyncServer(app, config).run()`` does the same.
    """
    if host is not None or port is not None:
        if config is not None:
            raise TypeError("run_app() takes either host and port or config: set the address in config.listen")
        listen = app.config.listen
        if len(listen) != 1:
            raise TypeError(
                f"run_app() cannot tell which of the {len(listen)} listeners in app.config host and port are for: "
                "set them in ServerConfig.listen"
            )
        spec = listen[0]
        spec = replace(spec, host=spec.host if host is None else host, port=spec.port if port is None else port)
        config = replace(app.config, listen=(spec,))
    SyncServer(app, config).run()
