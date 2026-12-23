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

## Proxying

[`ProxyResponse`](proxying.md) against the same proxy written by hand, reproduced with
`python benchmarks/proxy_bench.py`. Every server is one process on loopback, HTTP/1.1 on both
sides, with uvloop. Requests carry a 13-byte answer over 64 connections; downloads are 64 MiB
each over 4 connections. CPU time is that of the proxy process.

| Proxy | req/s | CPU per request | download | CPU per GiB |
|---|---|---|---|---|
| none (direct) | 138k | 19 µs | 8.2 GB/s | 0.28 s |
| aiohttp server and client | 12.6k | 80 µs | 2.1 GB/s | 0.51 s |
| wirehawk, body passed on in Python | 14.2k | 127 µs | 1.6 GB/s | 1.78 s |
| wirehawk, `ProxyResponse`, `async def` handler | 16.6k | 116 µs | 5.5 GB/s | 0.86 s |
| wirehawk, `ProxyResponse`, `def` handler | 9.2k | 177 µs | 5.2 GB/s | 0.90 s |

wirehawk's I/O threads work beside the event loop. That raises throughput and costs more CPU
time per request and per GiB than aiohttp's single thread. With `io_threads=1` for the server
and the client, the `async def` handler reached 18.7k req/s at 79 µs per request, and
3.1 GB/s at 0.60 s per GiB.
