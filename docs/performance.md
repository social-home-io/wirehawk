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

A [Unix domain socket listener](unix-listeners) costs requests on TCP nothing:
which listener a connection came in on is recorded once when it is accepted,
and `request.listener` looks it up only when a handler asks.
`benchmarks/unix_listener_bench.py` measures the same server over TCP, over a
Unix socket and over TCP while the Unix listener runs:

```bash
python benchmarks/unix_listener_bench.py 5 8   # 5 s per run, 8 pipelining connections
```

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
