"""Sharded connection pools: one native pool per I/O thread."""

from __future__ import annotations

from wirehawk import _core

__all__ = ["PoolGroup"]


def _inflight(pool: _core.Pool) -> int:
    return pool.inflight


class PoolGroup:
    """Spreads requests over ``shards`` native pools.

    A native pool and its connections live on one I/O thread. Sharding lets
    a busy client use every engine thread without cross-thread hand-offs.
    Connection limits are divided between the shards.
    """

    __slots__ = ("pools",)

    def __init__(self, engine: _core.Engine, options: _core.PoolOptions, shards: int) -> None:
        shards = max(1, shards)
        if options.max_connections:
            options.max_connections = max(1, -(-options.max_connections // shards))
        if options.max_connections_per_host:
            options.max_connections_per_host = max(1, -(-options.max_connections_per_host // shards))
        # Pool.create picks the engine's next I/O thread, so shards land on different threads.
        self.pools = [_core.Pool.create(engine, options) for _ in range(shards)]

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
