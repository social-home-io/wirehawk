"""How many CPUs this process may use."""

from __future__ import annotations

import os

__all__ = ["usable_cpus"]


def usable_cpus() -> int:
    """The CPUs that the threads made here may run on: not all of the machine's if the process is pinned.

    ``taskset``, ``docker --cpuset-cpus`` and ``CPUAffinity=`` of systemd do
    that. A quota (``docker --cpus``) is not seen. ``PYTHON_CPU_COUNT`` and
    ``-X cpu_count`` win from Python 3.13 on.
    """
    if hasattr(os, "process_cpu_count"):
        return os.process_cpu_count() or 1
    if hasattr(os, "sched_getaffinity"):  # Python 3.12
        return len(os.sched_getaffinity(0))
    return os.cpu_count() or 1
