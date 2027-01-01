"""Case-insensitive, order-preserving HTTP header multi-map."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, MutableMapping
from typing import TypeAlias, overload

from .. import _core

__all__ = ["Headers", "HeadersInput"]

HeadersInput: TypeAlias = "Headers | Mapping[str, str] | Iterable[tuple[str, str]] | None"

#: Fields whose values ``repr()`` never shows (lower case).
_SECRET_FIELDS = frozenset({"authorization", "cookie", "proxy-authorization", "set-cookie"})


class Headers(MutableMapping[str, str]):
    """An ordered multi-map of header fields with case-insensitive names.

    ``headers["Name"]`` returns the first value (all values joined with
    ``", "`` would change semantics for ``Set-Cookie``; use :meth:`get_all`).
    Original name casing is preserved for HTTP/1.1 output.

    ``repr()`` shows ``***`` for the values of ``Authorization``,
    ``Proxy-Authorization``, ``Cookie`` and ``Set-Cookie``. Any other field is
    shown as it is, also one that holds a secret (``X-Api-Key``).
    """

    __slots__ = ("_items",)
    __hash__ = None  # type: ignore[assignment]  # mutable mapping

    def __init__(self, headers: HeadersInput = None) -> None:
        self._items: list[tuple[str, str]] = []
        if headers is None:
            return
        if isinstance(headers, Headers):
            self._items = list(headers._items)
        elif isinstance(headers, Mapping):
            self._items = [(str(k), str(v)) for k, v in headers.items()]
        else:
            self._items = [(str(k), str(v)) for k, v in headers]

    @classmethod
    def _from_list(cls, items: list[tuple[str, str]]) -> Headers:
        """Adopt a list of pairs without copying (native fast path)."""
        h = cls.__new__(cls)
        h._items = items
        return h

    # ------------------------------------------------------------ mapping API
    # The lookups are native: in Python, lowercasing the name of every field takes most of the time.
    def __getitem__(self, key: str) -> str:
        value = _core._header_first(self._items, key, None)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key: str, value: str) -> None:
        self._items = _core._header_without(self._items, key)
        self._items.append((key, str(value)))

    def __delitem__(self, key: str) -> None:
        items = _core._header_without(self._items, key)
        if len(items) == len(self._items):
            raise KeyError(key)
        self._items = items

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and _core._header_first(self._items, key, None) is not None

    def __iter__(self) -> Iterator[str]:
        seen: set[str] = set()
        for name, _ in self._items:
            low = name.lower()
            if low not in seen:
                seen.add(low)
                yield name

    def __len__(self) -> int:
        return len({n.lower() for n, _ in self._items})

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Headers):
            return sorted((n.lower(), v) for n, v in self._items) == sorted((n.lower(), v) for n, v in other._items)
        if isinstance(other, Mapping):
            return self == Headers(other)
        return NotImplemented

    def __repr__(self) -> str:
        return f"Headers({[(n, '***' if n.lower() in _SECRET_FIELDS else v) for n, v in self._items]!r})"

    @overload  # type: ignore[override]  # narrower than MutableMapping.get: values are always str
    def get(self, key: str) -> str | None: ...
    @overload
    def get(self, key: str, default: str) -> str: ...
    def get(self, key: str, default: str | None = None) -> str | None:
        return _core._header_first(self._items, key, default)

    # ------------------------------------------------------- multi-value API
    def get_all(self, key: str) -> list[str]:
        """Every value for ``key`` in order of appearance."""
        return _core._header_all(self._items, key)

    def add(self, key: str, value: str) -> None:
        """Append a field without removing existing ones."""
        self._items.append((key, str(value)))

    def setdefault(self, key: str, default: str = "") -> str:
        existing = self.get(key)
        if existing is not None:
            return existing
        self._items.append((key, default))
        return default

    def update(self, other: HeadersInput = None, /, **kwargs: str) -> None:  # type: ignore[override]  # also accepts Headers / pairs
        """Replace fields by those of ``other`` (and ``kwargs``).

        From a :class:`Headers` source every value is kept: its fields
        replace those of the same name here, repeated ones (``Set-Cookie``)
        included. Mappings and pairs set one value per name, like ``h[k] = v``.
        """
        if other is not None:
            if isinstance(other, Headers):
                incoming = list(other._items)  # a copy: other may be self
                replaced = {n.lower() for n, _ in incoming}
            else:
                pairs = other.items() if isinstance(other, Mapping) else other
                incoming = [(k, str(v)) for k, v in pairs]
                replaced = {n.lower() for n, _ in incoming}
                if len(replaced) != len(incoming):  # the last value of a name wins, in its place
                    last = {n.lower(): i for i, (n, _) in enumerate(incoming)}
                    incoming = [incoming[i] for i in sorted(last.values())]
            self._items = [(n, v) for n, v in self._items if n.lower() not in replaced]
            self._items.extend(incoming)
        for k, v in kwargs.items():
            self[k] = v

    def multi_items(self) -> list[tuple[str, str]]:
        """All (name, value) pairs, duplicates included."""
        return list(self._items)

    def raw(self) -> list[tuple[str, str]]:
        """The underlying pair list (no copy; for the native layer)."""
        return self._items

    def copy(self) -> Headers:
        return Headers._from_list(list(self._items))
