"""Typed keys for application and request state: :class:`AppKey` and :class:`RequestKey`.

A key is a named constant that carries the type of the value stored under it,
so ``app[DB]`` is typed as the database without a cast::

    DB = AppKey("db", Database)
    USER = RequestKey("user", User)

    app[DB] = Database(...)        # mypy: value must be a Database
    db = request.app[DB]           # mypy: Database
    request[USER] = user
    user = request.get(USER)       # mypy: User | None

Keys compare and hash by identity: two keys with the same name are different
keys, so libraries cannot clash by picking the same name. Plain ``str`` keys
keep working next to typed ones (typed as ``Any``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Generic, NoReturn, Self, TypeVar, final, overload

__all__ = ["AppKey", "AppState", "RequestKey", "RequestState"]

T = TypeVar("T")  # invariant: see _StateKey
D = TypeVar("D")


# Generic[] with an explicit TypeVar, not PEP 695 syntax: inferred variance
# would make keys covariant (T only appears in return types), so an
# ``AppKey[int]`` would accept ``app[key] = "str"`` as ``AppKey[object]``.
# Keys must be invariant.
class _StateKey(Generic[T]):  # noqa: UP046
    """Shared implementation of :class:`AppKey` and :class:`RequestKey`."""

    __slots__ = ("_name", "_type")

    def __init__(self, name: str, t: type[T] | None = None) -> None:
        if not isinstance(name, str):
            raise TypeError(f"{type(self).__name__} name must be a str, not {type(name).__name__}")
        self._name = name
        self._type = t

    @property
    def name(self) -> str:
        """The name given at creation (for ``repr`` and debugging only; lookups use identity)."""
        return self._name

    @property
    def type(self) -> type[T] | None:
        """The value type given at creation, if any (documentation only: values are not checked)."""
        return self._type

    def __repr__(self) -> str:
        t = self._type
        if t is None:
            return f"<{type(self).__name__} {self._name!r}>"
        label = t.__qualname__ if isinstance(t, type) else repr(t)
        return f"<{type(self).__name__} {self._name!r} type={label}>"

    # A key is a constant: copies are the key itself, and pickling is refused
    # because an unpickled key would be a new key that never matches.
    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, memo: object) -> Self:
        return self

    def __reduce__(self) -> NoReturn:
        raise TypeError(f"{type(self).__name__} objects cannot be pickled (keys compare by identity)")


@final
class AppKey(_StateKey[T]):
    """A typed key for :class:`~wirehawk.web.Application` state: ``app[key]``, ``app.state.get(key)``.

    >>> DB = AppKey("db", Database)   # or: DB: AppKey[Database] = AppKey("db")
    """

    __slots__ = ()

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("AppKey cannot be subclassed")


@final
class RequestKey(_StateKey[T]):
    """A typed key for per-request state: ``request[key]``, ``request.get(key)``.

    >>> USER = RequestKey("user", User)   # or: USER: RequestKey[User] = RequestKey("user")
    """

    __slots__ = ()

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("RequestKey cannot be subclassed")


class AppState(dict[str | AppKey[Any], Any]):
    """:attr:`Application.state <wirehawk.web.Application.state>`: a plain ``dict`` with typed access.

    At runtime this is ``dict`` (no overridden methods, so no overhead); the
    overloads below only teach type checkers that an :class:`AppKey` ``[T]``
    maps to ``T`` and a ``str`` key to ``Any``. Bulk writes (``update()``,
    ``|=``, the constructor) are not checked per key: use item assignment
    for typed values.

    Typing note: the key type is ``str | AppKey[Any]``, so ``app.state`` no
    longer matches a parameter annotated ``dict[str, Any]`` (it was
    ``dict[str, Any]`` before typed keys); annotate such parameters
    ``Mapping[Any, Any]`` / ``dict[Any, Any]`` or pass ``dict(app.state)``.
    """

    __slots__ = ()

    if TYPE_CHECKING:

        @overload
        def __getitem__(self, key: AppKey[T], /) -> T: ...
        @overload
        def __getitem__(self, key: str, /) -> Any: ...
        def __getitem__(self, key: str | AppKey[Any], /) -> Any: ...

        @overload
        def __setitem__(self, key: AppKey[T], value: T, /) -> None: ...
        @overload
        def __setitem__(self, key: str, value: Any, /) -> None: ...
        def __setitem__(self, key: str | AppKey[Any], value: Any, /) -> None: ...

        @overload  # type: ignore[override]
        def get(self, key: AppKey[T], default: None = None, /) -> T | None: ...
        @overload
        def get(self, key: AppKey[T], default: T, /) -> T: ...
        @overload
        def get(self, key: AppKey[T], default: D, /) -> T | D: ...
        @overload
        def get(self, key: str, default: Any = None, /) -> Any: ...
        def get(self, key: str | AppKey[Any], default: Any = None, /) -> Any: ...

        @overload  # type: ignore[override]
        def setdefault(self, key: AppKey[T], default: T, /) -> T: ...
        @overload
        def setdefault(self, key: str, default: Any = None, /) -> Any: ...
        def setdefault(self, key: str | AppKey[Any], default: Any = None, /) -> Any: ...

        @overload  # type: ignore[override]
        def pop(self, key: AppKey[T], /) -> T: ...
        @overload
        def pop(self, key: AppKey[T], default: T, /) -> T: ...
        @overload
        def pop(self, key: AppKey[T], default: D, /) -> T | D: ...
        @overload
        def pop(self, key: str, /, *args: Any) -> Any: ...
        def pop(self, key: str | AppKey[Any], /, *args: Any) -> Any: ...


class RequestState(dict[str | RequestKey[Any], Any]):
    """``request.state``: a plain ``dict`` with typed access for :class:`RequestKey`.

    The same rules as :class:`AppState` apply: bulk writes are not checked
    per key, and the key type is ``str | RequestKey[Any]`` (no longer
    ``dict[str, Any]``).
    """

    __slots__ = ()

    if TYPE_CHECKING:

        @overload
        def __getitem__(self, key: RequestKey[T], /) -> T: ...
        @overload
        def __getitem__(self, key: str, /) -> Any: ...
        def __getitem__(self, key: str | RequestKey[Any], /) -> Any: ...

        @overload
        def __setitem__(self, key: RequestKey[T], value: T, /) -> None: ...
        @overload
        def __setitem__(self, key: str, value: Any, /) -> None: ...
        def __setitem__(self, key: str | RequestKey[Any], value: Any, /) -> None: ...

        @overload  # type: ignore[override]
        def get(self, key: RequestKey[T], default: None = None, /) -> T | None: ...
        @overload
        def get(self, key: RequestKey[T], default: T, /) -> T: ...
        @overload
        def get(self, key: RequestKey[T], default: D, /) -> T | D: ...
        @overload
        def get(self, key: str, default: Any = None, /) -> Any: ...
        def get(self, key: str | RequestKey[Any], default: Any = None, /) -> Any: ...

        @overload  # type: ignore[override]
        def setdefault(self, key: RequestKey[T], default: T, /) -> T: ...
        @overload
        def setdefault(self, key: str, default: Any = None, /) -> Any: ...
        def setdefault(self, key: str | RequestKey[Any], default: Any = None, /) -> Any: ...

        @overload  # type: ignore[override]
        def pop(self, key: RequestKey[T], /) -> T: ...
        @overload
        def pop(self, key: RequestKey[T], default: T, /) -> T: ...
        @overload
        def pop(self, key: RequestKey[T], default: D, /) -> T | D: ...
        @overload
        def pop(self, key: str, /, *args: Any) -> Any: ...
        def pop(self, key: str | RequestKey[Any], /, *args: Any) -> Any: ...
