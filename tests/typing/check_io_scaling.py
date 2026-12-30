"""Static typing checks for ``ExecutionConfig(io_scaling=)`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import ExecutionConfig, IoThreadScaling

assert_type(ExecutionConfig(io_scaling=IoThreadScaling.FIXED).io_scaling, IoThreadScaling)
ExecutionConfig(io_scaling="fixed")  # type: ignore[arg-type]
