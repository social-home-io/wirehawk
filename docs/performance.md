# Performance

Server numbers from

```bash
bash benchmarks/run_server_bench.sh 10s 1000   # 10 s per run, 1000 connections
```

on a quiet 16-core Linux machine: CPython 3.14 with uvloop, one server
process, hello-world handlers on the `/` route, `wrk -t4` over HTTP/1.1 keep-alive. Note that
the script defaults to 128 connections when run without arguments.

| Server (1 process, wrk, 1000 connections) | req/s | peak RSS |
|---|---|---|
| aiohttp | 45k | 54 MiB |
| wirehawk, `async def` handler | 198k | 39 MiB |
| wirehawk, `def` handler (default `AUTO` execution mode) | 158k | 43 MiB |
| wirehawk, `def` handler (threaded mode) | 192k | 40 MiB |

The client numbers below were not re-measured with the server numbers
above; reproduce them with `benchmarks/client_bench.py <url> [requests]
[concurrency]` against a `benchmarks/servers.py` server.

| Client (64 concurrent / sequential) | async req/s | sync req/s | peak RSS |
|---|---|---|---|
| aiohttp | 25–29k | | 44 MiB |
| requests | | 3.9–4.3k | 32 MiB |
| httpx | | 5.2k | 33 MiB |
| wirehawk | 60k | 20–21k | 31–38 MiB |

HTTP/2 (native engine, h2load, 4 I/O threads): ~1.2M req/s.

## Unix domain sockets

Use `request.listener` to tell whether a request arrived over IP or a
[Unix domain socket](unix-listeners).
`benchmarks/unix_listener_bench.py` measures the same server over TCP, over a
Unix socket and over TCP while the Unix listener runs:

```bash
python benchmarks/unix_listener_bench.py 5 8   # 5 s per run, 8 pipelining connections
```

(route-lookups)=
## Route lookups

A static path is one dictionary lookup. Patterns (`/api/users/{id}`) and file
trees are found by the text up to the last `/` before their first parameter
(`/api/users/`): only those whose text begins the path are tried, in the order of
their registration, until one matches. So the number of patterns doesn't matter,
but the number that begin alike does: patterns such as `/{name}/a` and
`/{name}/b` are all tried for every path that has no static route.

```bash
python benchmarks/route_updates_bench.py
```

times the lookup that the server makes per request, in a table of 100 static
paths and 300 patterns. `fixed` are routes registered before the start,
`updated` is the same table after every route arrived in an
[update while the server ran](runtime-routes) and as many others came and went:

| Lookup, µs | fixed | updated |
|---|---|---|
| static path | 1.0 | 1.0 |
| first pattern | 1.8 | 1.9 |
| pattern 100 | 1.9 | 1.9 |
| last pattern | 1.9 | 1.9 |
| 405 on a pattern | 2.2 | 2.1 |
| 404 | 1.6 | 1.6 |

`Application(runtime_routes=True)` adds nothing to a lookup: an update
publishes a new table and requests read the current one without a lock.
Publishing takes 0.1 to 0.2 ms for a table of 100 routes, about 0.5 ms for 400,
3 to 4 ms for 2,000 and about 30 ms for 10,000, on the thread that makes the
update. The size of the update adds little: 50 routes at once cost 0.9 ms
with 400 routes registered.

## Proxying

To measure passing requests on to another server on your own machine (Linux), run

```bash
python benchmarks/proxy_bench.py
```

It needs `h2load` (from nghttp2), uvloop and aiohttp. It compares five cases:

- `direct`: the upstream without a proxy
- `aiohttp`: a proxy made of aiohttp's server and client
- `wirehawk-python`: a handler that passes the body on in Python
- `ProxyResponse-async` and `ProxyResponse-def`: [`ProxyResponse`](proxying.md) from an
  `async def` and a `def` handler

Every server is one process on loopback, HTTP/1.1 on both sides. Each case answers requests
with a 13-byte body over 64 connections, then 64 MiB downloads over 4 connections. The script
prints the better of two runs for throughput and for the CPU time of the proxy process (of the
upstream for `direct`).

This is about wirehawk as the proxy. Running wirehawk [behind a reverse
proxy](behind-a-reverse-proxy), where it reads the client's address from `X-Forwarded-For`, is
something else, and this benchmark doesn't measure it.

(websocket-fanout)=
## WebSocket fan-out

To measure sending JSON events to many WebSockets on your own machine, run

```bash
python benchmarks/websocket_fanout_bench.py                # async def handlers
python benchmarks/websocket_fanout_bench.py --form sync    # def handlers
python benchmarks/websocket_fanout_bench.py --slow         # one more socket that never reads
```

A second process opens the sockets over loopback and reads them empty, so the times are the
server's. Every case sends each event to 30 sockets and waits for each write. On a 16-core
Linux machine with CPython 3.13 and the default event loop, per message and socket:

| Event | Sent with | Async: wall, caller CPU | Sync: wall, caller CPU |
| --- | --- | --- | --- |
| 450 bytes | `send_json(event)` for each socket | 25 µs, 12 µs | 17 µs, 6 µs |
| | encoded once, `send_text(bytes)` | 27 µs, 13 µs | 18 µs, 6 µs |
| 64 KiB | `send_json(event)` for each socket | 100 µs, 56 µs | 110 µs, 54 µs |
| | encoded once, `send_text(str)` | 51 µs, 19 µs | 46 µs, 15 µs |
| | encoded once, `send_text(bytes)` | 45 µs, 16 µs | 44 µs, 12 µs |

- [Encoding once](websocket-broadcast) pays for large events: encoding 64 KiB takes about
  28 µs, and `send_json()` spends it for every socket. For small events the difference is
  within the noise of the runs. Encoding 450 bytes takes 0.3 µs, and handing a message to the
  connection's I/O thread and waiting for its write costs far more.
- Bytes instead of a `str` save a copy of the message, about a tenth of the time at 64 KiB.
  Checking that they are UTF-8 costs 0.1 µs for 450 bytes and 2.5 µs for 64 KiB, as much as
  decoding them did.
- With `permessage-deflate` (`--deflate`) each socket compresses the message itself, which
  adds about 35 µs per socket at 64 KiB to every case.
- `--slow` shows what one client that doesn't read does to a broadcast of 64 KiB events. A
  loop that awaits every socket in turn reached the 30 others with 40 events and then waited:
  for ever without a `write_timeout`, and until it ended the slow socket with one. With a
  queue of 64 messages and a writer per socket, every event reached the 30 others, and the
  slow socket was dropped when its queue was full, with 4 MiB queued for it at most.

