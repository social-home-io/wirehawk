"""Sharded connection pools: one native pool per I/O thread."""

from __future__ import annotations

import asyncio
import enum
import threading
import warnings
import weakref
from typing import TypedDict, Unpack

from wirehawk import _core
from wirehawk._runtime import EngineProvider, abandon_after_fork, on_fork_child
from wirehawk.http import URL
from wirehawk.tls import StrPath, TLSConfig

from .addresses import AddressFilter, Resolver
from .config import ClientConfig, HTTPVersion, Limits, ProxyConfig, TLSContextCache, resolve_config
from .resolver import NativeResolver

__all__ = ["ConnectionPool", "ConnectionPoolOptions", "PoolGroup"]


def _share(limit: int, shards: int, index: int) -> int:
    """Shard ``index``'s part of ``limit``; the parts add up to ``limit`` exactly."""
    q, r = divmod(limit, shards)
    return q + (1 if index < r else 0)


class _Shortage(enum.IntEnum):
    """What a request has to put up with in a pool (``wh::Shortage``)."""

    NONE = 0  # there is a connection to the host
    OPENS = 1  # there is room for one
    EVICTS = 2  # an idle connection is closed to make room
    WAITS = 3
    STREAMS = 4  # and all connections belong to streamed responses


class PoolGroup:
    """Spreads requests over ``shards`` native pools.

    A native pool and its connections live on one I/O thread. Sharding lets
    a busy client use every engine thread without cross-thread hand-offs.
    Connection limits are split exactly between the shards (their sum is the
    configured limit), so a limit below the shard count uses fewer shards.
    """

    __slots__ = ("_shards", "limited", "pools")

    def __init__(self, engine: _core.Engine, options: _core.PoolOptions, shards: int) -> None:
        total, per_host = options.max_connections, options.max_connections_per_host
        self.limited = bool(total or per_host)
        # Never more shards than connections allowed: every shard needs at least one.
        shards = max(1, min([shards, *(n for n in (total, per_host) if n)]))
        # Pool.create copies the options and picks the engine's next I/O thread,
        # so shards land on different threads.
        self.pools: list[_core.Pool] = []
        for i in range(shards):
            if total:
                options.max_connections = _share(total, shards, i)
            if per_host:
                options.max_connections_per_host = _share(per_host, shards, i)
            self.pools.append(_core.Pool.create(engine, options))
        self._shards = _core.PoolShards(self.pools)

    SPILL = 8  # load of the first shard before spreading to the others: 8 waiting requests or one large body

    def pick(self, url: URL, stream: bool = False, alone: bool = False) -> _core.Pool:
        """Light use stays on the first shard (fewer connections); concurrency and large bodies spread out.

        So do streamed responses that start together: they may be large, which only shows later.

        Once a shard has reached a limit, also with idle connections, it matters where ``url`` has
        a connection: the limits count for all shards together. A shard with one to spare is the best
        choice, then one with room, then one that has to close an idle connection of another host. A
        better one may be busier, by as much as the first shard before others are used. Those without
        a connection to spare come after all of them, and last of all those whose connections all
        belong to streamed responses, which may last. ``alone``: the request doesn't share a
        connection, not even one with room (``fresh_connection``).

        The caller submits the request at once: only then does it count for the next choice. Two
        threads that choose at the same moment may still take the same place. The limits hold
        anyway: the core gives the second request to another shard with room, or lets it wait for the
        first connection that becomes free on any of them.
        """
        pools = self.pools
        if len(pools) == 1:
            return pools[0]
        spill = 1 if stream else self.SPILL
        if (index := self._shards.pick(spill, self.limited)) >= 0:
            return pools[index]
        first = pools[0]
        scheme, host, port = url.scheme, url.host, url.effective_port
        best, least = first, (_Shortage.STREAMS + 1, 0)
        for pool in pools:
            shortage, load = pool.shortage(scheme, host, port, alone), pool.load
            if pool is first and load < spill and shortage < _Shortage.EVICTS:
                if shortage == _Shortage.NONE:
                    return first  # nothing can be better
                load = 0  # light use stays there
            cost = (max(shortage, _Shortage.EVICTS), shortage * spill + load)
            if cost < least:
                best, least = pool, cost
        return best

    def close_nowait(self) -> None:
        """Ask every shard to close its connections without waiting (finalizers, any thread)."""
        for p in self.pools:
            p.close()

    def close_sync(self) -> None:
        """Close every shard, blocking (each waits up to 5 s for its connections)."""
        for p in self.pools:
            p.close_sync()

    async def close_async(self) -> None:
        """Close the shards concurrently in worker threads, keeping the event loop free."""
        await asyncio.gather(*(asyncio.to_thread(p.close_sync) for p in self.pools))


class ConnectionPoolOptions(TypedDict, total=False):
    """Options that must agree across all clients sharing connections."""

    limits: Limits
    tls: TLSConfig
    http_version: HTTPVersion
    http1: bool
    http2: bool
    http3: bool
    proxy: ProxyConfig | str | None
    trust_env: bool
    local_address: str | None
    unix_path: StrPath | None
    happy_eyeballs_delay: float
    io_threads: int | None
    address_filter: AddressFilter | None
    resolver: Resolver | NativeResolver | None
    verify: bool | StrPath
    cert: str | tuple[str, str] | tuple[str, str, str]


_TRANSPORT_FIELDS = frozenset(ConnectionPoolOptions.__annotations__) - {"verify", "cert"}


class ConnectionPool:
    """Native connections shared by compatible sync and async clients.

    Only transport options are inherited from a ClientConfig. Call close()
    when all borrowers are finished. It schedules shutdown without blocking.
    """

    def __init__(self, config: ClientConfig | None = None, **options: Unpack[ConnectionPoolOptions]) -> None:
        if options and options.keys() - ConnectionPoolOptions.__annotations__.keys():
            raise TypeError("expected connection pool options only")
        if config is not None:
            # Do not propagate request defaults such as cookies or authorization headers.
            config = ClientConfig(**{key: getattr(config, key) for key in _TRANSPORT_FIELDS})
        self._config = cfg = resolve_config(config, options)
        self._engine: _core.Engine | None = (
            EngineProvider.dedicated(cfg.io_threads) if cfg.io_threads else EngineProvider.shared()
        )
        self._groups: dict[str | None, PoolGroup] = {}
        self._websocket_limit = self._new_websocket_limit()
        self._tls_contexts = TLSContextCache(cfg.tls)  # shared by every pool group
        self._pool_lock = threading.RLock()  # the garbage collector may run a finalizer that closes the pool
        self._closed = False
        self._released_at_exit = False
        _pools.add(self)

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _validate(self, config: ClientConfig) -> None:
        if self._closed:
            raise RuntimeError("connection pool is closed")
        for key in _TRANSPORT_FIELDS:
            expected, actual = getattr(self._config, key), getattr(config, key)
            if expected is actual or expected == actual:
                continue
            raise ValueError(f"{key} does not match the shared connection pool")

    def _new_websocket_limit(self) -> _core.WebSocketLimit | None:
        """Counts for all pool groups and their shards together."""
        n = self._config.limits.max_websockets
        return _core.WebSocketLimit(n) if n else None

    def _after_fork(self) -> None:
        abandon_after_fork(self._groups, self._engine)
        self._engine = None
        self._groups = {}
        self._websocket_limit = self._new_websocket_limit()  # those that are open are the parent's
        self._pool_lock = threading.RLock()  # the garbage collector may run a finalizer that closes the pool

    def _pick(self, proxy: ProxyConfig | None, url: URL, stream: bool, alone: bool) -> _core.Pool:
        key = proxy.url if proxy else None
        group = self._groups.get(key)
        if group is None:
            with self._pool_lock:
                if self._closed:
                    raise RuntimeError("connection pool is closed")
                group = self._groups.get(key)
                if group is None:
                    engine = self._engine
                    if engine is None:  # first use in a fork() child
                        io = self._config.io_threads
                        engine = self._engine = EngineProvider.dedicated(io) if io else EngineProvider.shared()
                    shards = self._config.limits.pool_shards or engine.threads
                    # A finalizer may use or close this pool meanwhile, in this thread.
                    try:
                        options = self._config.pool_options(proxy, self._tls_contexts)
                        options.websocket_limit = self._websocket_limit
                        group = PoolGroup(engine, options, shards)
                    except BaseException:
                        self._drop_late_contexts()
                        raise
                    group = self._keep(key, group)
        return group.pick(url, stream, alone)

    def _keep(self, key: str | None, group: PoolGroup) -> PoolGroup:
        kept = group if self._closed else self._groups.setdefault(key, group)
        if kept is not group or self._closed:
            group.close_nowait()
        if self._closed:
            self._drop_late_contexts()
            raise RuntimeError("connection pool is closed")
        return kept

    def _drop_late_contexts(self) -> None:
        if self._closed:
            self._tls_contexts.clear()  # those built since

    def _detach(self, *, at_exit: bool = False) -> list[PoolGroup]:
        with self._pool_lock:
            if at_exit:
                self._released_at_exit = True  # may still be used: keeps its TLS contexts
            else:
                self._closed = True
                # Permanent: ends the key logs and closes their files now, whatever still refers to a
                # context (connections shutting down, a kept WebSocket or traceback), and drops the key
                # material of the unused ones. Not for borrowers, nor at exit: the pool goes on there.
                self._tls_contexts.clear()
            empty: dict[str | None, PoolGroup] = {}
            groups, self._groups = self._groups, empty
            return list(groups.values())

    def close(self) -> None:
        """Reject new work and schedule native shutdown. Safe on the event loop."""
        for group in self._detach():
            group.close_nowait()

    def __del__(self) -> None:
        if getattr(self, "_closed", True) or self._released_at_exit:
            return
        try:
            self.close()
            warnings.warn(f"unclosed ConnectionPool {self!r}", ResourceWarning, source=self, stacklevel=1)
        except Exception:  # interpreter shutdown
            pass


_pools: weakref.WeakSet[ConnectionPool] = weakref.WeakSet()


@on_fork_child
def _reset_pools_after_fork() -> None:
    for pool in list(_pools):
        pool._after_fork()
