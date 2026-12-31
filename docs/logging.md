# Logging

## Access log

Access log: `AccessLogConfig(enabled=True)` logs one line per exchange on
the `wirehawk.access` logger, e.g. `127.0.0.1 "GET /items HTTP/1.1" 200
0.153ms`. The query string is omitted. WebSocket sessions show 101 and
aborted requests show `aborted` in place of the status. The address is the peer's, or
the client's if the server has [`trusted_proxies`](behind-a-reverse-proxy).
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

The formatter is always a plain `def`, and an `async def` is refused. It runs on the event loop or a handler thread. Keep it fast,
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

For logins, permissions, limits and bans, see [security events](security-events.md).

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

With [`ClientDisconnect.CANCEL`](client-disconnects), a handler that is cancelled
(or, if it is a `def` handler, not started) because its client left is one DEBUG line, `Cancelled GET /join/{token}: client
disconnected`, and `aborted` in the access log. The line names the cause: if
the server ended the connection or the stream itself, it reads `response write
timeout` or `listener stopped` instead, and `connection closed` if nothing says
that the client ended it. A handler that shutdown cancels has no such line.

What the server ends itself shows the same with and without `CANCEL` where the
handler awaited the read or write that failed. A write timeout is
`Aborted GET /videos/{name}: response write timeout`, at DEBUG level, and
`aborted` in the access log.

Neither is a client that stops sending in the middle of the body: a
`ReadTimeout` of the handler's own body read is
[answered with 408](timeouts), which only the access log shows. If the
response had already started, it is cut off and logged as `aborted` there. The
`ReadTimeout` of an outgoing request is logged and answered with 500.

A refused [signed link](signed-links-logging) or [signed request](signed-requests.md) is one DEBUG
line with the reason, without the path or the query.

With [`strict_forwarded`](diagnosing-forwarded), requests refused for their
forwarding headers are warnings on the same logger. They name the peer and the reason, but
nothing of the request, at most once a minute per reason. Without it, a request with
forwarding headers that passes a [`networks`](route-networks) check, but comes from a peer
that isn't in `trusted_proxies`, is such a warning, too.

(secrets-in-output)=
## Secrets in messages and representations

Objects end up in logs through `repr()`, f-strings and tracebacks. The following
rules apply to both the sync and async forms.

| Output | Shown | Hidden |
|---|---|---|
| Message of `raise_for_status()` | Status and URL | Credentials, query and fragment of the URL |
| `repr()` of a client `Request` | Method, URL, headers and options | The same parts of the URL, the values of the header fields below, `content` |
| `repr()` of a server `Request` | Method and escaped raw path | Query string |
| `repr()` of `Headers` (client and server) | All names, other values | Values of `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie`, as `***` |
| `repr()` of `Cookie` and `SetCookie` | Name and attributes | `value` |
| `repr()` of `ClientConfig` | `base_url` and other options | Credentials, query and fragment of `base_url`, all `headers` |
| `repr()` of `ProxyConfig` | `url` | Credentials, query and fragment of `url`, all `headers` |
| `repr()` of `TLSConfig` | File names and options | Passwords, `key_data`, `pkcs12_data` and `cert_data`, which can hold a private key |

If a configured URL is malformed, more of it may be hidden. These display
rules leave attributes, `dataclasses.asdict()`, comparisons and wire data
unchanged. The full request URL is available as `error.request.url`.

Check for sensitive data before logging any of the following.

- The path of a URL, which can hold a token
- Header fields with other names, such as `X-Api-Key`
- The query in the `repr()` of a `URL` and everything in `str(url)`
- Raw values such as `dict(headers)` or `headers.multi_items()`
