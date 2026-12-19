"""Sharded connection pools: one native pool per I/O thread."""

from __future__ import annotations

from wirehawk import _core

__all__ = ["PoolGroup"]


def _share(limit: int, shards: int, index: int) -> int:
    """Shard ``index``'s part of ``limit``; the parts add up to ``limit`` exactly."""
    q, r = divmod(limit, shards)
    return q + (1 if index < r else 0)


def _inflight(pool: _core.Pool) -> int:
    return pool.inflight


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
        self.pools = []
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

    @property
    def connection_count(self) -> int:
        return sum(p.connection_count for p in self.pools)

    def close_sync(self) -> None:
        for p in self.pools:
            p.close_sync()
