(server-testing-migration)=
# Migrating to the sync and async classes

wirehawk gives every class whose methods block in one form and are awaited in
the other its own sync and async class: the async class has the `Async`
prefix, the sync class the `Sync` prefix, and their common base the plain
name. The base holds the form-neutral parts, is the type to use in
annotations that accept either form, and (where it is unusable on its own)
raises `TypeError` naming both forms when instantiated, so old code fails at
once. wirehawk is pre-1.0: these renames have no aliases and no deprecation
period. The client moved to this scheme earlier (see the
{ref}`client migration note <client-migration>`); this page covers the server
and the testing helpers.

## Server (`wirehawk.web`)

| Before | Now |
| --- | --- |
| `Request` (`async def` handlers) | `AsyncRequest` |
| `BaseRequest` (either form, in annotations) | `Request` (the common base; no longer the async request) |
| `View` (`async def` handlers) | `AsyncView` |
| `_ViewBase` | `View` (the common base; subclass `AsyncView` or `SyncView`) |
| `Middleware` (async middleware class) | `AsyncMiddleware` |
| (none) | `Middleware`, the common base of `AsyncMiddleware` and `SyncMiddleware` |
| `BodyReader` (`request.content` in `async def` handlers) | `AsyncBodyReader` (`BodyReader` is now the common base) |
| `MultipartReader` (`await request.multipart()`) | `AsyncMultipartReader` (`MultipartReader` is now the common base) |
| `BodyPartReader` (its parts) | `AsyncBodyPartReader` (`BodyPartReader` is now the common base) |
| (none) | `WebSocket`, the common base of `AsyncWebSocket` and `SyncWebSocket` (also in `wirehawk`, `wirehawk.client` and `wirehawk.websocket`) |
| `Server(app)` driven with `await start()` / `await stop()` / `await serve_forever()` | `AsyncServer(app)`, same methods |
| `Server(app).start_threaded()` / `.stop_threaded()` | `SyncServer(app).start()` / `.stop()` |
| `Server(app).run()` | `SyncServer(app).run()` (`app.run()` and `run_app()` do this) |
| `Server.run_single()` | private (`SyncServer._run_single()`, the worker process entry point) |
| `Application.make_server(config)` | `app.make_async_server(config)` or `app.make_sync_server(config)` |
| `Server(app)` | `TypeError`: `Server` is now the common base of `AsyncServer` and `SyncServer` |
| `MatchInfo.raise_unmatched()`, `StreamResponse.wire_headers()` | private (`_raise_unmatched()`, `_wire_headers()`); they only served the dispatcher |
| `wirehawk.web.middleware.is_async_middleware()` | private (`_is_async_middleware()`) |

The plain names now mean the common base. Code that used them as the async
class fails loudly: `Request`, `BodyReader`, `MultipartReader`,
`BodyPartReader` and `Server` raise `TypeError` when instantiated,
and subclassing `View` raises `TypeError` when the class is defined. A
middleware class that subclasses `Middleware` directly still works (the
server tells its form from its `__call__`), but subclass `AsyncMiddleware`
or `SyncMiddleware` so that type checkers see the form. Annotations such as
`request: Request` keep working and now accept both forms.

Behaviour changes:

- Both server classes serve both execution modes. `AsyncServer.start()` used
  to refuse `THREADED` mode (it pointed at `start_threaded()`), and
  `start_threaded()` always served in threaded mode whatever the configured
  mode was. Now the configured `ExecutionConfig.mode` decides how handlers
  run, and the class decides only how you drive the server. A
  `SyncServer` in `AUTO` mode runs its event loop on a background thread
  for `start()` and `serve_forever()`; `run()` (and so `app.run()` and
  `run_app()`) still runs it on the calling thread.
- `AsyncServer` in `THREADED` mode runs the lifecycle hooks on the server's
  own hook loop thread, as the blocking server always did.
- `AsyncServer.run()` is new: `serve_forever()` with SIGINT/SIGTERM handlers
  on the running loop, restored when it returns. It refuses worker processes
  with `TypeError`; fork them with `SyncServer.run()` or `app.run()`.
- `start()` and `stop()` run one at a time: a `start()` during a `stop()`
  waits for it, and a second `stop()` returns once the server is stopped.
  A `stop()` from the server's own handlers or startup hooks raises
  `RuntimeError` (call `request_stop()`); one from a shutdown or cleanup
  hook does nothing, as `stop_threaded()` from a shutdown hook did.
- Mode mismatches name the alternative: an `async def` handler or an async
  middleware in `THREADED` mode, or a blocking middleware in `AUTO` mode,
  raise `TypeError` at start that names the mode (and class) they need.

## Testing (`wirehawk.testing`)

| Before | Now |
| --- | --- |
| `TestServer(app)` with `await start()` / `await close()` / `async with` | `AsyncTestServer(app)`, same methods |
| `TestServer(app)` with `start_sync()` / `close_sync()` / `with` | `SyncTestServer(app)` with `start()` / `close()` / `with` |
| `TestServer(app)` | `TypeError`: `TestServer` is now the common base |
| `TestClient` (an `AsyncClient`) | `AsyncTestClient` |
| (none) | `TestClient`, the common base of `AsyncTestClient` and `SyncTestClient` |
| `make_mocked_request()` | `make_mocked_async_request()` (returns an `AsyncRequest`) |
| `WirehawkServerFactory` | `WirehawkAsyncServerFactory` |
| `WirehawkClientFactory` | `WirehawkAsyncClientFactory` |
| (none) | `WirehawkSyncServerFactory` |
| `wirehawk_server` fixture | `wirehawk_async_server` |
| `wirehawk_client` fixture | `wirehawk_async_client` |
| (none) | `wirehawk_sync_server` fixture: `server = wirehawk_sync_server(app, **options)` |

`SyncTestClient`, `make_mocked_sync_request()`, `WirehawkSyncClientFactory`
and `wirehawk_sync_client` keep their names.

A test client and a client fixture take an application or a test server of
their own form. Before, one `TestServer` served both clients (a
`SyncTestClient` started it on a background thread, `TestClient` on the
test's loop); now `AsyncTestClient(SyncTestServer(app))`,
`SyncTestClient(AsyncTestServer(app))` and the same mix through the fixtures
raise `TypeError` naming the other class or fixture. A server started with
`start()` closes with `close()` of the same class: the old cross-form
`await server.close()` after `server.start_sync()` has no counterpart.
`SyncTestServer.start()` keeps the 30-second limit of `start_sync()`: it
cancels startup hooks still running then and raises `TimeoutError`.

To migrate a test suite, rename in this order so the new base names do not
catch the old async names: `wirehawk_client` → `wirehawk_async_client`,
`wirehawk_server` → `wirehawk_async_server`, `TestClient` →
`AsyncTestClient`, `make_mocked_request` → `make_mocked_async_request`, then
`TestServer` → `AsyncTestServer` in async tests and `SyncTestServer` (with
`start()` / `close()`) in sync tests. In application code, rename `Request`
→ `AsyncRequest`, `View` → `AsyncView` and `Middleware` →
`AsyncMiddleware` before `BaseRequest` → `Request`.
