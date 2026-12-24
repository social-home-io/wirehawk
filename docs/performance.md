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

A static path is one dictionary lookup. Patterns (`/api/{id}`) are tried in the
order of their registration until one matches, so a request for a late pattern,
and a 404, cost more the more patterns the application has. Register the
patterns that serve most requests first, and prefer static paths where the
path has no parameter.

```bash
python benchmarks/route_updates_bench.py
```

times the lookup that the server makes per request, in a table of 100 static
paths and 300 patterns. `fixed` are routes registered before the start,
`updated` is the same table after every route arrived in an
[update while the server ran](runtime-routes) and as many others came and went:

| Lookup, µs | fixed | updated |
|---|---|---|
| static path | 0.45 | 0.46 |
| first pattern | 0.71 | 0.71 |
| pattern 100 | 10.4 | 10.3 |
| last pattern | 30.0 | 30.9 |
| 405 on a pattern | 32.7 | 31.6 |
| 404 | 32.4 | 30.9 |

`Application(runtime_routes=True)` adds nothing to a lookup: an update
publishes a new table and requests read the current one without a lock.
Publishing takes 0.04 ms for a table of 100 routes, 0.15 ms for 400, about
1 ms for 2,000 and 7 to 11 ms for 10,000, on the thread that makes the update.
The size of the update adds little: 50 routes at once cost 0.3 ms with 400
routes registered.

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
