"""Sharded connection pools: one native pool per I/O thread."""

from __future__ import annotations

import asyncio

from wirehawk import _core

__all__ = ["PoolGroup"]


def _share(limit: int, shards: int, index: int) -> int:
    """Shard ``index``'s part of ``limit``; the parts add up to ``limit`` exactly."""
    q, r = divmod(limit, shards)
    return q + (1 if index < r else 0)


def _inflight(pool: _core.Pool) -> int:
    inflight: int = pool.inflight
    return inflight


class PoolGroup:
    """Spreads requests over ``shards`` native pools.

    A native pool and its connections live on one I/O thread. Sharding lets
    a busy client use every engine thread without cross-thread hand-offs.
    Connection limits are split exactly between the shards (their sum is the
    configured limit), so a limit below the shard count uses fewer shards.
    """

    __slots__ = ("pools",)

    def __init__(self, engine: _core.Engine, options: _core.PoolOptions, shards: int) -> None:
        total, per_host = options.max_connections, options.max_connections_per_host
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

    SPILL = 8  # in-flight requests on a shard before spreading to the others

    def pick(self) -> _core.Pool:
        """Light use stays on the first shard (fewer connections); concurrency spreads out."""
        pools = self.pools
        first = pools[0]
        if len(pools) == 1 or first.inflight < self.SPILL:
            return first
        return min(pools, key=_inflight)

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
