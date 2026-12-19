"""JSON codec (nbjson: C++/nanobind, orjson-compatible)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import nbjson

__all__ = ["JSONCodec", "JSONDecodeError", "JSONEncodeError", "default_codec", "dumps", "loads"]

JSONDecodeError = nbjson.JSONDecodeError
JSONEncodeError = nbjson.JSONEncodeError


@dataclass(frozen=True, slots=True)
class JSONCodec:
    """Serialise/deserialise JSON. Swap in your own codec via configuration."""

    default: Callable[[Any], Any] | None = None
    option: int = 0

    def dumps(self, obj: Any) -> bytes:
        if self.default is None and not self.option:
            return nbjson.dumps(obj)
        return nbjson.dumps(obj, default=self.default, option=self.option or None)

    def loads(self, data: bytes | bytearray | memoryview | str) -> Any:
        return nbjson.loads(data)


default_codec = JSONCodec()


def dumps(obj: Any) -> bytes:
    """Serialise ``obj`` to UTF-8 JSON bytes."""
    return nbjson.dumps(obj)


def loads(data: bytes | bytearray | memoryview | str) -> Any:
    """Parse JSON from bytes or str."""
    return nbjson.loads(data)
