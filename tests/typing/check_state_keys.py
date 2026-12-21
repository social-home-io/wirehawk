"""Static typing checks for typed state keys (mypy, not pytest).

The ``type: ignore[...]`` lines are expected errors: with
``warn_unused_ignores`` (strict), mypy fails if one of them stops being an error.
"""

from __future__ import annotations

from typing import Any, assert_type

from wirehawk.web import AppKey, Application, AsyncRequest, RequestKey, Response, SyncRequest
from wirehawk.web.keys import AppState, RequestState


class Database:
    def close(self) -> None: ...


DB = AppKey("db", Database)
COUNT: AppKey[int] = AppKey("count")
USER = RequestKey("user", str)
IDS: RequestKey[list[int]] = RequestKey("ids")
CACHE: AppKey[dict[str, bytes]] = AppKey("cache")

assert_type(DB, AppKey[Database])
assert_type(USER, RequestKey[str])
assert_type(DB.name, str)
assert_type(DB.type, type[Database] | None)

app = Application()

# ------------------------------------------------------------------ application
app[DB] = Database()
app[COUNT] = 1
app["legacy"] = object()
assert_type(app[DB], Database)
assert_type(app[COUNT], int)
assert_type(app["legacy"], Any)
assert_type(DB in app, bool)
del app[DB]

assert_type(app.state, AppState)
assert_type(app.state[DB], Database)
assert_type(app.state.get(DB), Database | None)
assert_type(app.state.get(COUNT, 0), int)
assert_type(app.state.get(COUNT, "none"), int | str)
assert_type(app.state.get(CACHE, {}), dict[str, bytes])
assert_type(app.state.get("legacy"), Any)
assert_type(app.state.setdefault(COUNT, 0), int)
assert_type(app.state.pop(DB), Database)
assert_type(app.state.pop(DB, None), Database | None)
app.state[COUNT] = 2
app.state["legacy"] = "anything"
app.state = {"replaced": True}

app[COUNT] = "one"  # type: ignore[misc]
app.state[COUNT] = "one"  # type: ignore[misc]
app[USER]  # type: ignore[call-overload]  # a RequestKey is not an AppKey
app[1]  # type: ignore[call-overload]
app.state.get(USER)  # type: ignore[call-overload]

# app.get stays the route decorator.
app.get(DB)  # type: ignore[arg-type]


# ------------------------------------------------------------------ requests
@app.get("/")
async def handler(request: AsyncRequest) -> Response:
    request[USER] = "alice"
    request[IDS] = [1, 2]
    request["plain"] = 1
    assert_type(request[USER], str)
    assert_type(request["plain"], Any)
    assert_type(request.get(USER), str | None)
    assert_type(request.get(USER, "anon"), str)
    assert_type(request.get(IDS, None), list[int] | None)
    assert_type(request.get("plain"), Any)
    assert_type(USER in request, bool)
    del request[USER]
    assert_type(request.state, RequestState)
    assert_type(request.state.get(USER), str | None)
    assert_type(request.app[DB], Database)

    request[USER] = 1  # type: ignore[misc]
    request[IDS] = ["x"]  # type: ignore[misc]
    request[DB]  # type: ignore[call-overload]  # an AppKey is not a RequestKey
    request.state[USER] = 1  # type: ignore[misc]
    return Response(text=request[USER])


@app.post("/s")
def sync_handler(request: SyncRequest) -> Response:
    assert_type(request[USER], str)
    assert_type(request.get(USER), str | None)
    return Response()
