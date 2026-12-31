"""Whether a server still gets on with its work: the delay of its event loop, and workers that are stuck."""

from __future__ import annotations

import mmap
import subprocess
import time
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import asyncio
    from collections.abc import Callable, Mapping

#: How often the event loop of a server shows that it turns, in seconds, unless a stall timeout needs it sooner.
PULSE = 1.0


class Vital(IntEnum):
    """What a worker shows on its own: one part can be stuck while the others go on."""

    LOOP = 0
    HANDLERS = 1
    AWAITED_HANDLERS = 2


_STUCK = {
    Vital.LOOP: "its event loop did not turn",
    Vital.HANDLERS: "`def` handlers waited and none got a thread, or something kept the GIL",
    Vital.AWAITED_HANDLERS: "`def` handlers that the event loop waits for did not get a thread",
}


class LoopPulse:
    """A timer that shows how late an event loop is. Made and stopped on that loop, read from any thread."""

    __slots__ = ("_beat", "_due", "_handle", "_interval", "_late", "_loop")

    def __init__(
        self, loop: asyncio.AbstractEventLoop, interval: float = PULSE, beat: Callable[[bool], None] | None = None
    ) -> None:
        self._loop, self._interval, self._beat = loop, interval, beat
        self._late = 0.0  # the last time
        self._next()

    def _next(self) -> None:
        if self._beat is not None:
            self._beat(True)
        self._due = time.monotonic() + self._interval
        self._handle = self._loop.call_later(self._interval, self._tick)

    def _tick(self) -> None:
        self._late = max(0.0, time.monotonic() - self._due)
        self._next()

    @property
    def delay(self) -> float:
        """Seconds by which the timer was late, or is by now if that is more."""
        return max(self._late, time.monotonic() - self._due)

    def stop(self) -> None:
        self._handle.cancel()
        if self._beat is not None:
            self._beat(False)


class Vitals:
    """Memory that the supervisor shares with its workers: per slot and :class:`Vital`, a number that changes.

    0 stands for a part that shows nothing now (its server starts or stops), so nobody can say that it is stuck.
    It takes no system call, and a worker that is stuck leaves nothing behind that could block the supervisor.
    """

    def __init__(self, slots: int) -> None:
        self._memory = mmap.mmap(-1, slots * len(Vital) * 8)
        self._numbers = memoryview(self._memory).cast("Q")

    def beat(self, slot: int, vital: Vital, alive: bool) -> None:
        """In the worker: the part got on, or it shows nothing from now on."""
        at = slot * len(Vital) + vital
        self._numbers[at] = self._numbers[at] + 1 if alive else 0

    def read(self, slot: int) -> tuple[int, ...]:
        at = slot * len(Vital)
        return tuple(self._numbers[at : at + len(Vital)])

    def clear(self, slot: int) -> None:
        """No worker runs in ``slot``."""
        for vital in Vital:
            self.beat(slot, vital, alive=False)

    def close(self) -> None:
        self._numbers.release()
        self._memory.close()


@dataclass(frozen=True, slots=True, kw_only=True)
class Stall:
    """A worker that is stuck."""

    pid: int
    slot: int
    vital: Vital
    seconds: float

    def __str__(self) -> str:
        return f"for {self.seconds:.1f} s, {_STUCK[self.vital]}"


class StallWatch:
    """In the supervisor: finds the workers that got nowhere for ``timeout`` seconds.

    It adds up the time between its own looks instead of comparing times. So
    what passes while the machine sleeps, or the supervisor itself is
    stopped, counts as no more than two looks. A worker that is stopped or
    has a debugger starts again from 0.
    """

    def __init__(self, timeout: float, slots: int) -> None:
        self.timeout = timeout
        self.interval = min(2 * PULSE, timeout / 4)
        #: How often a worker shows its parts: at least once between two looks.
        self.pulse = self.interval / 2
        self.vitals = Vitals(slots)
        #: When to look again (time of the supervisor's clock).
        self.due = 0.0
        self._last: float | None = None
        #: Per slot: the numbers seen last, and for how long each stayed the same.
        self._seen: dict[int, tuple[tuple[int, ...], list[float]]] = {}

    def forget(self, slot: int) -> None:
        """A new worker begins in ``slot``."""
        self.vitals.clear(slot)
        self._seen.pop(slot, None)

    def look(self, now: float, workers: Mapping[int, int]) -> list[Stall]:
        """Those of ``workers`` (pid -> slot) that are stuck. Does nothing before :attr:`due`."""
        if now < self.due:
            return []
        passed = 0.0 if self._last is None else min(now - self._last, 2 * self.interval)
        self._last, self.due = now, now + self.interval
        stalls = []
        for pid, slot in workers.items():
            numbers = self.vitals.read(slot)
            before, still = self._seen.get(slot, ((0,) * len(Vital), [0.0] * len(Vital)))
            still = [
                seconds + passed if number and number == old else 0.0
                for number, old, seconds in zip(numbers, before, still, strict=True)
            ]
            if any(still) and stands_still(pid):
                still = [0.0] * len(Vital)
            self._seen[slot] = numbers, still
            longest = max(still)
            # One look more: the last sign can be from right after the look before.
            if longest >= self.timeout + self.interval:
                stalls.append(Stall(pid=pid, slot=slot, vital=Vital(still.index(longest)), seconds=longest))
        return stalls

    def close(self) -> None:
        self.vitals.close()


def stands_still(pid: int, proc: Path = Path("/proc")) -> bool:
    """Whether a process was stopped (SIGSTOP, Ctrl-Z) or a debugger is attached to it."""
    try:
        if (proc / "self").exists():
            status = dict(
                line.split(":", 1) for line in (proc / str(pid) / "status").read_text("utf-8", "replace").splitlines()
            )
            return status["State"].strip()[0] in "Tt" or int(status["TracerPid"]) != 0
        # macOS and the BSDs: T is stopped, X is traced.
        state = subprocess.run(
            ["/bin/ps", "-o", "state=", "-p", str(pid)], capture_output=True, text=True, timeout=5, check=False
        ).stdout
    except (OSError, LookupError, ValueError, subprocess.TimeoutExpired):  # it just ended, or nobody can tell
        return False
    return state.startswith("T") or "X" in state
