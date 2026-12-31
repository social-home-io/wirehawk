"""What a running server is doing now: :meth:`Server.status() <wirehawk.web.Server.status>`."""

from __future__ import annotations

import dataclasses
import itertools
import json
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from enum import StrEnum
from threading import get_ident
from typing import TYPE_CHECKING

from wirehawk import __version__, _core

if TYPE_CHECKING:
    from collections.abc import Callable

    from .config import ExecutionMode, IoThreadScaling
    from .listener import ListenerKind

__all__ = [
    "ConnectionStatus",
    "CoreInfo",
    "HandlerThreadStatus",
    "IoThreadStatus",
    "ListenerStatus",
    "ServerState",
    "ServerStatus",
    "WebSocketStatus",
]


#: Threads, busy ones, what waits, the seconds that the oldest of it has waited for, and how much got a thread
#: since the start.
type PoolLoad = tuple[int, int, int, float, int]


class ServerState(StrEnum):
    """Where a server is between its start and its stop."""

    STOPPED = "stopped"
    #: Its startup hooks run, or it opens its listeners.
    STARTING = "starting"
    RUNNING = "running"
    #: It closes its listeners, finishes what runs, and its shutdown and cleanup hooks run.
    #: The figures are what is left. In ``ExecutionMode.THREADED`` the shutdown hooks come before all that.
    STOPPING = "stopping"


@dataclass(frozen=True, slots=True, kw_only=True)
class ListenerStatus:
    """A listener that takes connections."""

    kind: ListenerKind
    #: ``https://127.0.0.1:8443``, ``unix:/run/app.sock`` or ``adopted:name``.
    address: str
    #: Whether it serves HTTP/3 on the UDP port of the same number.
    http3: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ConnectionStatus:
    """The connections of all listeners."""

    #: Those that are served: :attr:`Server.connection_count`.
    open: int
    #: Those that count against :attr:`limit`: also the ones that wait, are in their TLS handshake or have
    #: sent nothing yet.
    #: ``None`` without a limit: then nobody counts them.
    admitted: int | None
    #: ``ServerLimits.max_connections``; ``None``: no limit.
    limit: int | None
    #: How often taking a waiting connection failed since the start, mostly for lack of file descriptors. The
    #: server tries again 20 times a second, so this is no number of connections.
    accept_failures: int


@dataclass(frozen=True, slots=True, kw_only=True)
class WebSocketStatus:
    """The WebSockets of all listeners and HTTP versions."""

    #: Without those in their handshake: :attr:`Server.websocket_count`.
    open: int
    #: ``ServerLimits.max_websockets``; ``None``: no limit.
    limit: int | None


@dataclass(frozen=True, slots=True, kw_only=True)
class IoThreadStatus:
    """The native threads that do the network work."""

    #: ``ExecutionConfig.io_threads``, or what its 0 stands for.
    configured: int
    #: Those that serve connections now. The others sleep.
    active: int
    #: How often one more was put to work since the start, and how often one was sent to sleep.
    grown: int
    shrunk: int
    #: What applies: ``FIXED`` as well where there is nothing to adapt (other systems than Linux, few threads).
    scaling: IoThreadScaling


@dataclass(frozen=True, slots=True, kw_only=True)
class HandlerThreadStatus:
    """A pool of threads that run ``def`` code."""

    #: The most that run at a time: ``ExecutionConfig.handler_threads``, or what its 0 stands for.
    threads: int
    #: Those that are at something now, also if it only waits. All of them: further requests wait.
    busy: int
    #: What waits for a thread. A call that was cancelled meanwhile counts until a thread gets to it.
    queued: int
    #: For how many seconds the oldest of :attr:`queued` that was not cancelled has waited; 0 if there is none.
    oldest_wait: float


@dataclass(frozen=True, slots=True, kw_only=True)
class CoreInfo:
    """The versions of wirehawk and of the native libraries in it."""

    wirehawk: str
    tls: str
    http2: str
    http3: str
    quic: str


CORE = CoreInfo(
    wirehawk=__version__,
    tls=_core.tls_library,
    http2=_core.http2_library,
    http3=_core.http3_library,
    quic=_core.quic_library,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ServerStatus:
    """What a server is doing at one moment: the result of :meth:`Server.status() <wirehawk.web.Server.status>`.

    It does not change afterwards. The figures are those of one process, and
    are read one after the other while the server goes on, so they need not
    match exactly. While it is ``STOPPING``, they tell what it still waits for.
    Before it is ``RUNNING`` and once it is ``STOPPED``, those of what is going
    on are 0.
    """

    state: ServerState
    mode: ExecutionMode
    #: The process that answers: with ``WorkersConfig(processes=...)`` one of the workers.
    pid: int
    #: Seconds since it runs; ``None`` unless it is ``RUNNING``.
    uptime: float | None
    #: Those of ``ServerConfig.listen``, then the Unix and adopted ones in the order they were started.
    #: Empty unless it is ``RUNNING``.
    listeners: tuple[ListenerStatus, ...]
    connections: ConnectionStatus
    websockets: WebSocketStatus
    io_threads: IoThreadStatus
    #: The threads for ``def`` handlers. In ``ExecutionMode.AUTO`` without the calls in
    #: :attr:`awaited_handler_threads`, and without static files, which have threads of their own.
    handler_threads: HandlerThreadStatus
    #: ``ExecutionMode.AUTO`` only, otherwise ``None``: a second pool of the same size for ``def`` code whose
    #: end the event loop waits for: handlers behind a middleware, a login or some rate limits, and that login.
    awaited_handler_threads: HandlerThreadStatus | None
    #: ``ExecutionMode.AUTO`` only, otherwise ``None``: by how many seconds the event loop is late. It is
    #: measured at least once a second. If the loop is blocked now, for how long that has been so.
    loop_delay: float | None
    core: CoreInfo

    def to_json(self) -> str:
        """The status as indented JSON with a final newline. The keys are the names of the attributes."""
        return json.dumps(dataclasses.asdict(self), indent=2) + "\n"


class HandlerExecutor(ThreadPoolExecutor):
    """The threads of :attr:`ServerStatus.awaited_handler_threads`: knows how many of them are busy."""

    def __init__(self, threads: int, initializer: Callable[[], None]) -> None:
        self._threads_at_most = threads
        super().__init__(threads, thread_name_prefix="wirehawk-handler", initializer=initializer)
        self._threads_at_work: set[int] = set()  # each one adds and removes itself: needs no lock
        self._tickets = itertools.count()
        self._waiting: dict[int, float] = {}  # ticket -> since when: no thread has taken it yet
        self._takes = itertools.count(1)
        self._taken = 0

    def submit[**P, R](self, fn: Callable[P, R], /, *args: P.args, **kwargs: P.kwargs) -> Future[R]:
        ticket = next(self._tickets)
        self._waiting[ticket] = time.monotonic()
        try:
            future = super().submit(self._work, ticket, fn, *args, **kwargs)
        except BaseException:
            del self._waiting[ticket]
            raise
        # Cancelled before a thread took it: then _work() never runs.
        future.add_done_callback(lambda _: self._waiting.pop(ticket, None))
        return future

    def _work[**P, R](self, ticket: int, fn: Callable[P, R], /, *args: P.args, **kwargs: P.kwargs) -> R:
        self._waiting.pop(ticket, None)
        self._taken = next(self._takes)
        me = get_ident()
        self._threads_at_work.add(me)
        try:
            return fn(*args, **kwargs)
        finally:
            self._threads_at_work.discard(me)

    def load(self) -> PoolLoad:
        """As ``_core.WorkerPool.load()``."""
        since = min(list(self._waiting.values()), default=None)
        waited = 0.0 if since is None else time.monotonic() - since
        return self._threads_at_most, len(self._threads_at_work), self._work_queue.qsize(), waited, self._taken
