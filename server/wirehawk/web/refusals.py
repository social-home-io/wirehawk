"""Reports of what the server refuses before a handler runs, grouped: a flood of requests is no flood of calls."""

from __future__ import annotations

import asyncio
import enum
import inspect
import logging
import math
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING

from wirehawk import _core

from ._error_log import ERROR_INTERVAL, _ErrorRateLimit

if TYPE_CHECKING:
    from .config import ServerConfig

__all__ = ["RefusalConfig", "RefusalReason", "Refusals"]

log = logging.getLogger("wirehawk.web")


class RefusalReason(enum.StrEnum):
    """Why the server refused requests or connections (:class:`Refusals`)."""

    #: Not valid HTTP, or a part of it that the server doesn't implement.
    MALFORMED = "malformed"
    #: The request line or the header fields exceed ``ServerLimits``.
    HEAD_TOO_LARGE = "head_too_large"
    #: The request head took longer than ``ServerTimeouts.request_header``.
    SLOW_HEAD = "slow_head"
    #: The host is not in ``ServerConfig.allowed_hosts``. The client can be a
    #: visitor whose browser another site made send the request.
    UNKNOWN_HOST = "unknown_host"
    #: More cancelled requests in a second than ``HTTP2Config.max_rst_per_second``: the connection was closed.
    TOO_MANY_RESETS = "too_many_resets"
    #: The client had ``ServerLimits.max_connections_per_client`` connections already.
    CLIENT_CONNECTIONS = "client_connections"
    #: The server had ``ServerLimits.max_connections`` connections already, whoever opened them.
    CONNECTIONS = "connections"
    #: ``ServerConfig.strict_paths`` refused the path.
    AMBIGUOUS_PATH = "ambiguous_path"
    #: ``ServerConfig.strict_forwarded`` refused the forwarding headers.
    FORWARDING_HEADERS = "forwarding_headers"
    #: ``WebSocketConfig.allowed_origins`` or ``require_origin`` refused the
    #: handshake. The client can be a visitor, as for ``UNKNOWN_HOST``.
    WEBSOCKET_ORIGIN = "websocket_origin"
    #: ``plain_http`` of the route or the application needs HTTPS, and the
    #: request was no ``GET`` or ``HEAD`` to redirect.
    PLAIN_HTTP = "plain_http"
    #: The server had ``ServerLimits.max_websockets`` WebSockets already, whoever opened them.
    WEBSOCKETS = "websockets"


@dataclass(frozen=True, slots=True, kw_only=True)
class Refusals:
    """How often the server refused a client for one reason since the last report."""

    reason: RefusalReason
    #: As :attr:`Request.client_network`. ``None``: a trusted proxy or a Unix
    #: domain socket, an address that may be forged, or one of more clients
    #: than :attr:`RefusalConfig.max_clients`.
    client: IPv4Network | IPv6Network | None
    count: int


@dataclass(frozen=True, slots=True, kw_only=True)
class RefusalConfig:
    """Reports what the server refuses before a handler runs (``Application(refusals=...)``)."""

    #: Called with what was refused since the last call, one entry for each
    #: reason and client. Not called if nothing was, nor while an earlier call
    #: still runs. ``async def`` or a plain ``def`` that must not block: it
    #: runs on the server's event loop, or on that of the lifecycle hooks in
    #: ``THREADED`` mode. Give what it waits for a timeout: the server's stop
    #: waits for the call.
    on_refusals: Callable[[tuple[Refusals, ...]], Awaitable[None] | None]
    #: Seconds between two calls. The last one comes when the server stops, before ``on_cleanup``.
    interval: float = 10.0
    #: Entries with a client in one call, at most 10,000: they are made on the
    #: event loop. What comes on top is counted without the client.
    max_clients: int = 1000

    def __post_init__(self) -> None:
        if not callable(self.on_refusals):
            raise TypeError(f"on_refusals must be callable, got {type(self.on_refusals).__name__}")
        if isinstance(self.interval, bool) or not isinstance(self.interval, int | float):
            raise TypeError(f"interval must be a number of seconds, got {type(self.interval).__name__}")
        if not (math.isfinite(self.interval) and self.interval > 0):
            raise ValueError(f"interval must be a positive number of seconds, got {self.interval}")
        if isinstance(self.max_clients, bool) or not isinstance(self.max_clients, int):
            raise TypeError(f"max_clients must be an int, got {type(self.max_clients).__name__}")
        if not 1 <= self.max_clients <= 10_000:
            raise ValueError(f"max_clients must be in [1, 10000], got {self.max_clients}")


def check_refusals(config: object) -> None:
    """Validate the application's ``refusals`` option (``None``: not set)."""
    if config is not None and not isinstance(config, RefusalConfig):
        raise TypeError(f"refusals must be a RefusalConfig or None, not {type(config).__name__}")


class RefusalReporter:
    """Counts the refusals of one running server and reports them on its event loop."""

    __slots__ = ("__weakref__", "config", "counter", "errors", "prefix", "task", "timer", "waiting")

    def __init__(self, config: RefusalConfig, server: ServerConfig) -> None:
        self.config = config
        self.prefix = server.limits.client_ipv6_prefix
        self.counter = _core.RefusalCounter(config.max_clients, self.prefix, [str(n) for n in server.trusted_proxies])
        self.errors = _ErrorRateLimit(ERROR_INTERVAL, source="on_refusals, report dropped")
        self.waiting = _ErrorRateLimit(ERROR_INTERVAL)
        self.timer: asyncio.TimerHandle | None = None
        #: The call of an ``async def`` callback that still runs.
        self.task: asyncio.Task[None] | None = None

    def count(self, reason: RefusalReason, client: str) -> None:
        self.counter.count(reason.value, client)

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        """On the thread of the loop that reports."""
        # Weak: a server that is dropped without a stop leaves no timer that runs for ever.
        self.timer = loop.call_later(self.config.interval, _tick, weakref.ref(self), loop)

    async def stop(self) -> None:
        """On that loop: report the rest, and wait for the callback."""
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        await self._settle()
        self.report()
        await self._settle()

    async def _settle(self) -> None:
        if self.task is not None:
            await asyncio.wait({self.task})

    def report(self) -> None:
        if self.task is not None and not self.task.done():
            if (missed := self.waiting.due()) is not None:  # the counts wait for the next time
                more = f" ({missed} more suppressed)" if missed else ""
                log.warning("on_refusals still runs after the interval, so the next report waits%s", more)
            return
        groups = tuple(
            Refusals(reason=RefusalReason(reason), client=self._network(client), count=count)
            for reason, client, count in self.counter.take()
        )
        if not groups:
            return
        try:
            result = self.config.on_refusals(groups)
        except Exception as exc:
            self.errors.report(exc)
            return
        if inspect.isawaitable(result):
            self.task = asyncio.get_running_loop().create_task(self._finish(result))

    async def _finish(self, result: Awaitable[None]) -> None:
        try:
            await result
        except Exception as exc:
            self.errors.report(exc)

    def _network(self, client: bytes | None) -> IPv4Network | IPv6Network | None:
        if client is None:
            return None
        return IPv4Network(client) if len(client) == 4 else IPv6Network((client, self.prefix))


def _tick(ref: weakref.ref[RefusalReporter], loop: asyncio.AbstractEventLoop) -> None:
    reporter = ref()
    if reporter is not None:
        reporter.start(loop)  # first: the callback may raise SystemExit
        reporter.report()
