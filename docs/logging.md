# Logging

## Access log

Access log: `AccessLogConfig(enabled=True)` logs one line per exchange on
the `wirehawk.access` logger, e.g. `127.0.0.1 "GET /items HTTP/1.1" 200
0.153ms`. The query string is omitted. WebSocket sessions show 101 and
aborted requests show `aborted` in place of the status.
`formatter=` replaces the line: a callable `(request, response, duration)`
returning the text, or `None` to skip it. `response` is `None` for a WebSocket
session or an aborted request. Check `request.aborted` to distinguish them.
Otherwise it is the response the client got: a stream the handler completed
with `write_eof()`, not a response returned or raised after it (that one
could not be sent any more).

`duration` measures elapsed seconds from the start of dispatch in the
handler task or worker through response handling, including time spent in
middleware, the handler and response hooks. For streaming responses it
includes the time spent producing the stream. For WebSockets it includes
the session. The built-in formatter displays milliseconds.

`format_access_log` is the built-in line,
so it can be wrapped (e.g. to redact tokens carried in the path):

```python
from wirehawk.web import AccessLogConfig, Request, ServerConfig, StreamResponse, format_access_log, log_safe


def with_agent(request: Request, response: StreamResponse | None, duration: float) -> str | None:
    if request.path == "/health":
        return None  # not logged
    agent = log_safe(request.headers.get("user-agent", "-"))  # client-controlled: escape it
    return f'{format_access_log(request, response, duration)} "{agent}"'


config = ServerConfig(access_log=AccessLogConfig(enabled=True, formatter=with_agent))
```

For a plain HTTP/2 `Response`, the server logs the outcome of the header
write. If the write is still pending when dispatch finishes, `duration`
includes the wait until the completion callback runs. A failed write or
a client cancellation before the write shows `aborted`. The server does
not wait for the client to consume the body before logging.

The formatter runs on the event loop or a handler thread. Keep it fast,
thread-safe and non-blocking. It is responsible for
escaping what the client controls (path, headers, query): pass such values
through `log_safe()`, which escapes quotes, backslashes, CR/LF and other control
characters so a request cannot forge log lines (`format_access_log` already
does it for the path). To redact secrets, decide from the decoded request, not
the raw path: `request.raw_path` is the path as the client sent it, so
`GET /%6Aoin/SECRET` routes to `/join/{token}` but slips past a regex for
`/join/` on the raw path. Use `request.match_info` (route and decoded
parameters, e.g. log `match_info.route.path` with `{token}` replaced) or
`request.path` (decoded). `match_info.route` is `None` for 404/405, so
redact or omit the path there too if near-miss URLs can carry secrets. If the formatter raises or returns something other than
`str` / `None`, that line is dropped and the error is logged on `wirehawk.web`
with its traceback, at most once a minute (with a count of the suppressed
failures); the response is never affected. With the access log disabled (the
default) the formatter is never called, nor while the logger filters the
configured `level` out.

(error-log)=
## Error log

Unhandled exceptions of handlers are logged on `wirehawk.web` with their
traceback. The message names the matched route, not the path, which can hold a
token or a name: `Error handling GET /join/{token}` (or `GET (no route)`, if
a middleware fails on a 404 or 405). The access log has the path. The
exception itself may still contain request data.

A client that disconnects while the handler reads the body or writes a stream
is no error. If the handler lets that `ConnectionClosedError` pass, the
request counts as aborted: `aborted` in the access log and one DEBUG line,
without a traceback. The same goes for an exception group, as
`asyncio.TaskGroup` raises, that holds nothing else. A `ConnectionClosedError` from another connection, such
as an outgoing request of the handler, is logged as an error and answered with
500 as usual.
