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
[Unix domain socket](unix-listeners). Each request retains its listener so
you can still identify it after the server restarts.
An [adopted connection](adopted-listeners) is served by the same code as a
TCP one once it is handed over; the hand-over itself is a few system calls
per connection and nothing per request.
`benchmarks/unix_listener_bench.py` measures the same server over TCP, over a
Unix socket, over adopted socket pairs and over TCP while the other listeners
run:

```bash
python benchmarks/unix_listener_bench.py 5 8   # 5 s per run, 8 pipelining connections
```

The client connects to such a socket with [`unix_path=`](client-unix-socket).
Compare it with TCP against one server that listens on both:

```bash
WH_UNIX=/run/bench.sock python benchmarks/servers.py wirehawk-async 8080 &
python benchmarks/client_bench.py http://127.0.0.1:8080/ 40000 64
python benchmarks/client_bench.py http://127.0.0.1:8080/ 40000 64 --unix /run/bench.sock
```

Small requests are about as fast over either: the async client makes as many
per second, the sync client some 5–10% more over the socket. A client without
`unix_path` does nothing for the feature per request.

(client-overhead)=
## Client overhead

`benchmarks/client_overhead.py` measures the CPU time a request costs the thread
that calls the client. Give it several interpreters to compare installations:

```bash
python benchmarks/servers.py wirehawk-async 8080 &
python benchmarks/client_overhead.py http://127.0.0.1:8080/ --headers 8 before/bin/python after/bin/python
```

Both client benchmarks take `--max-connections` and `--shards` for the `Limits` of the
client: with fewer connections than requests at a time, they show what
[waiting for a connection](client-connection-limit) costs.

(disconnect-performance)=
## Client disconnects

[`ClientDisconnect.CANCEL` and `request.disconnected`](client-disconnects) are
measured with `run_server_bench.sh`. `/wait` is a handler that makes the server watch
its client: the `async def` one waits once before it answers, the `def` ones read
`request.disconnected`.

```bash
PATHS="/ /wait" bash benchmarks/run_server_bench.sh 8s 128                       # the default
WH_DISCONNECT=cancel PATHS="/ /wait" bash benchmarks/run_server_bench.sh 8s 128  # ClientDisconnect.CANCEL
```

With the default, and with `CANCEL` for a handler that answers at once, the
throughput is the same as without the feature, within what two runs differ by
(a few percent). So it is with `CANCEL` for an `async def` handler that waits:
the engine watches without a message between threads, and Python only notes the
task. The same goes for `def` handlers in both modes: a thread asks once before
it starts the handler. A `def` handler that reads `request.disconnected` or calls
`request.wait_disconnected()` without `CANCEL` sends
one message to its I/O thread, which cost about 7% of the requests per second
of a hello-world handler in threaded mode.

(adopted-stream-performance)=
## Adopted streams

An [adopted stream](adopted-streams) takes a connection's bytes from the
application instead of from a socket. `benchmarks/adopted_stream_bench.py`
serves the same requests over a stream, over an adopted socket pair that a
relay fills, and over TCP:

```bash
python benchmarks/adopted_stream_bench.py 2 8              # 2 s per run, 8 connections
python benchmarks/adopted_stream_bench.py 2 8 --only sync  # one form
```

The peer of each connection is a loop that sends requests and discards the
replies, so the numbers show the cost of the path, not of a client. On the
development machine (Linux, 16 cores, three rounds, range given):

| Server | Workload | Stream | Socket pair | TCP | Stream / pair |
|---|---|---|---|---|---|
| `AsyncServer` | small requests | 143–145k req/s | 34–44k | 29–34k | 3.2–4.2× |
| `AsyncServer` | 16 pipelined | 157–159k req/s | 117–123k | 119–124k | 1.3–1.4× |
| `AsyncServer` | 4 MiB replies | 45–47k MiB/s | 14–15k | 8.7–10k | 3.0–3.3× |
| `AsyncServer` | 4 MiB bodies | 3.3–3.4k MiB/s | 2.7–3.0k | 2.8k | 1.1–1.2× |
| `SyncServer` | small requests | 26–27k req/s | 17–18k | 16k | 1.4–1.6× |
| `SyncServer` | 16 pipelined | 35–36k req/s | 22–23k | 21–22k | 1.6× |
| `SyncServer` | 4 MiB replies | 4.8–5.2k MiB/s | 10k | 7.5–7.9k | 0.5× |
| `SyncServer` | 4 MiB bodies | 3.0k MiB/s | 5.9–6.1k | 4.2–4.5k | 0.5× |
| `SyncServer`, threaded | small requests | 31–32k req/s | 30k | 29k | 1.05–1.09× |
| `SyncServer`, threaded | 16 pipelined | 90k req/s | 75–79k | 64–69k | 1.1–1.2× |
| `SyncServer`, threaded | 4 MiB replies | 6.9–7.1k MiB/s | 11–12k | 7.3–8.3k | 0.6× |
| `SyncServer`, threaded | 4 MiB bodies | 3.1k MiB/s | 6.3k | 4.0–4.4k | 0.5× |

- An `AsyncAdoptedStream` is served on the event loop without a system call
  or a thread switch per request, which is where the gain for small requests
  comes from. Big replies skip the kernel's socket buffers; with a peer
  that forwards them to a real socket the difference is smaller.
- A `SyncAdoptedStream` hands every chunk from the calling thread to an I/O
  thread and back. For small requests that costs about what a socket pair
  costs (the figures for the default mode vary between runs from equal to 1.6×);
  for big bodies it is about half as fast as a socket pair, which the kernel
  copies in larger pieces. Choose the sync form to save the descriptors and
  the relay threads, not for throughput.
- All of the work of an async stream happens on one event loop thread. A
  socket pair spreads TLS and parsing over the I/O threads, which matters
  more than the shorter path once that one thread is busy.

Connections on sockets don't pay for streams: a server that adopts streams
serves TCP, Unix and adopted socket connections at the same rate as one that
doesn't (`benchmarks/unix_listener_bench.py`).

(snitun-performance)=
## SniTun tunnel

`benchmarks/snitun_connector_bench.py` reaches the same application through a
SniTun tunnel in three ways and, for scale, with no tunnel: with the
[connector plugin](snitun.md), with `snitun_forward` of snitun_client (a
process of its own that forwards every caller to the server's TLS port over
loopback TCP), and with the `snitun` Python client on the application's event
loop, which forwards the same way. wirehawk ends TLS in all of them.

```bash
python benchmarks/snitun_connector_bench.py piece plugin 2 --out results.jsonl   # one variant, protocol version 2
python benchmarks/snitun_connector_bench.py report results.jsonl
```

The SniTun server of the benchmark is the Python reference server, and with a
native client it is what limits the rate: it runs at a full core in every
loaded cell. So the table gives the CPU time the application's side uses per
operation, which is what a tunnel costs the machine that serves, and not
requests per second. On the development machine (Linux, 16 cores, CPython
3.13, three rounds, median; protocol versions 0 and 2 where they differ):

| Workload | Plugin, v0 | Plugin, v2 | `snitun_forward` (server + helper) | Python client | No tunnel |
|---|---|---|---|---|---|
| small GETs, 100 kept connections | 14 µs | 14 µs | 17 + 10 µs | 53–55 µs | 15 µs |
| small GETs, 1000 kept connections | 16 µs | 16 µs | 24 + 12 µs | 76–77 µs | 20 µs |
| new TLS connection per GET, 100 callers | 178 µs | 177 µs | 220 + 102 µs | 526 µs | 192 µs |
| WebSocket echo, 100 callers | 14 µs | 13 µs | 17 + 10 µs | 52–54 µs | 14 µs |
| 8 MiB responses, per MiB | 0.4 ms | 0.4 ms | 0.5 + 0.5 ms | 5.1 ms | 0.6 ms |
| 8 MiB request bodies, per MiB | 1.8 ms | 1.7 ms | 1.7 + 1.0 ms | 4.4 ms | 1.1 ms |
| memory per idle caller | 20 KiB | 20 KiB | 62 + 67 KiB | 79 KiB | 62 KiB |

- With the plugin a caller of the tunnel costs the server about what a caller
  on its own port costs. It has no socket, which is also why an idle caller
  takes a third of the memory.
- A client that forwards over loopback pays for a second connection per
  caller: the helper's time comes on top of the server's. For requests the
  server's own share is also higher than with no tunnel; for big responses
  it is lower.
- Request bodies are the exception: through a tunnel the server's side uses
  more CPU per MiB than for a caller on its own port, with the plugin as with
  a client that forwards.
- The two protocol versions cost the same here.
- Rates: with 100 or 1000 callers sending GETs or WebSocket messages, the
  plugin and `snitun_forward` reached the same rate, about half of the rate
  with no tunnel (three quarters with a new connection per request). That is
  the reference server's limit on one core, not the client's. With a single
  caller, where the reference server is not the limit, and for 8 MiB
  responses the plugin was about 10 to 27 % faster than `snitun_forward`.

### With a busy event loop

The Python client forwards on the application's event loop, the plugin and
`snitun_forward` do not. `--busy 5/10` gives that loop a task that computes for
5 ms of every 10 ms, in Python, as an application does that leaves its loop
idle half of the time. The `paced` cells then send at a fixed, moderate rate
(200 requests or WebSocket messages a second on 20 connections, two 8 MiB
bodies a second on 4), and the latency counts from the time a request was due:

```bash
python benchmarks/snitun_connector_bench.py piece plugin 2 --cell paced --busy 5/10 --out results.jsonl
```

Median and 99th percentile of the latency in milliseconds (same machine, three
rounds, median of the rounds; the body cells have about 30 transfers a round,
so their second number is close to the slowest one):

| Workload | Loop | Plugin, v0 | Plugin, v2 | `snitun_forward` | Python client | No tunnel |
|---|---|---|---|---|---|---|
| GET, `async def` handler | idle | 1.4 / 3.6 | 1.2 / 3.0 | 1.3 / 2.9 | 1.7 / 3.4 | 0.9 / 2.3 |
| | busy | 1.8 / 6.7 | 1.8 / 7.1 | 2.0 / 6.8 | 2.3 / 7.5 | 1.6 / 6.3 |
| GET, `def` handler (worker thread) | idle | 1.5 / 3.0 | 1.2 / 2.6 | 1.3 / 2.9 | 1.8 / 3.2 | 1.1 / 2.4 |
| | busy | 2.1 / 6.8 | 2.0 / 6.7 | 2.2 / 7.0 | 2.5 / 7.8 | 1.8 / 6.5 |
| WebSocket echo | idle | 1.3 / 2.8 | 1.1 / 2.4 | 1.2 / 2.6 | 1.6 / 3.1 | 1.0 / 2.3 |
| | busy | 1.9 / 6.5 | 1.7 / 6.5 | 2.0 / 6.6 | 2.2 / 7.0 | 1.6 / 6.3 |
| 8 MiB response | idle | 17 / 26 | 15 / 22 | 17 / 25 | 46 / 82 | 16 / 22 |
| | busy | 16 / 31 | 15 / 25 | 16 / 28 | 81 / 192 | 13 / 20 |
| 8 MiB request body | idle | 36 / 82 | 34 / 76 | 34 / 74 | 50 / 107 | 26 / 73 |
| | busy | 35 / 71 | 41 / 71 | 35 / 76 | 88 / 183 | 29 / 65 |

In the first three workloads about 0.7 ms of the median, and with an idle loop
up to 2 ms of the 99th percentile, is the timer of the load generator, which waits in whole
milliseconds. It is the same in every column, so only the differences count.

- Small requests and WebSocket messages wait for the application, not for the
  tunnel: with the busy loop the median grew by 0.4 to 0.9 ms and the 99th
  percentile to 6 to 8 ms in every column, with no tunnel as well. A `def`
  handler waited as long, for the interpreter lock that the loop holds while
  it computes. The Python client was up to about half a millisecond behind the
  plugin, with an idle and with a busy loop. The rounds differ by 0.3 ms, so
  no more can be read from it.
- Large bodies are where the client matters. With the plugin and with
  `snitun_forward` an 8 MiB transfer took about as long as with an idle loop
  (the one exception: request bodies with the plugin on v2, 41 instead of
  34 ms). With the Python client, which moves every byte on the loop, it took
  nearly twice as long as with an idle loop, and five times as long as with
  the plugin for a response.
- Between the plugin and `snitun_forward`, and between the two protocol
  versions, there was no other clear difference.
- Every variant carried the rate that was sent. The reference server is not
  the limit in these cells: a response took as long with no tunnel as with the
  plugin.
- One pattern of a busy loop was measured. A loop that blocks for longer delays
  everything that needs it by that much.

(route-lookups)=
## Route lookups

A static path is one dictionary lookup. Patterns (`/api/users/{id}`) and file
trees are found by the text up to the last `/` before their first parameter
(`/api/users/`): only those whose text begins the path are tried, in the order of
their registration, until one matches. So the number of patterns doesn't matter,
but the number that begin alike does: patterns such as `/{name}/a` and
`/{name}/b` are all tried for every path that has no static route. They also take
memory: each text that other patterns begin with keeps a list of the patterns to
try below it, 8 bytes for each, once a request came for it.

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
server's. Every case sends each event to 30 sockets, one after the other. On a virtual machine
with 16 cores, Linux, CPython 3.14 and the default event loop, per message and socket:

| Event | Sent with | Async: wall, caller CPU | Sync: wall, caller CPU |
| --- | --- | --- | --- |
| 450 bytes | `send_json(event)` for each socket | 0.9 µs, 0.9 µs | 0.7 µs, 0.7 µs |
| | encoded once, `send_text(str)` | 0.6 µs, 0.6 µs | 0.5 µs, 0.4 µs |
| | encoded once, `send_text(bytes)` | 0.7 µs, 0.6 µs | 0.5 µs, 0.5 µs |
| 16 KiB | `send_json(event)` for each socket | 14 µs, 10 µs | 13 µs, 9 µs |
| | encoded once, `send_text(str)` | 2.6 µs, 0.9 µs | 2.5 µs, 0.7 µs |
| | encoded once, `send_text(bytes)` | 3.3 µs, 1.9 µs | 3.3 µs, 1.7 µs |
| 66 KiB | `send_json(event)` for each socket | 37 µs, 37 µs | 37 µs, 37 µs |
| | encoded once, `send_text(str)` | 8 µs, 3 µs | 8 µs, 3 µs |
| | encoded once, `send_text(bytes)` | 8 µs, 6 µs | 8 µs, 6 µs |
| 198 KiB | `send_json(event)` for each socket | 170 µs, 170 µs | 100 µs, 100 µs |
| | encoded once, `send_text(str)` | 22 µs, 10 µs | 21 µs, 8 µs |
| | encoded once, `send_text(bytes)` | 22 µs, 20 µs | 21 µs, 19 µs |
| 304 KiB | `send_json(event)` for each socket | 400 µs, 300 µs | 380 µs, 280 µs |
| | encoded once, `send_text(str)` | 130 µs, 51 µs | 120 µs, 45 µs |
| | encoded once, `send_text(bytes)` | 110 µs, 36 µs | 100 µs, 31 µs |

- A message is [queued](websocket-concurrent-senders), and the sender goes on. One of more than
  256 KiB is more than the queue takes, so its sender waits for the connection's I/O thread to
  write it. So does one of more than 64 KiB if the socket still has something to write.
- [Encoding once](websocket-broadcast) pays for events of every size. `send_json()` encodes the
  event for every socket, while sockets that get the same object one after the other share one
  copy of it.
- From about 128 KiB, the time of `send_json()` varies: each encoded event may need fresh memory
  from the system.
- `send_text()` takes the encoded bytes as they are, or a `str`. A `str` is slightly faster, as
  bytes are checked to be UTF-8 for every socket.
- With `permessage-deflate` (`--deflate`) each socket compresses the message itself, which
  adds 30 to 50 µs per socket at 66 KiB to every case.
- `--slow` shows what one client that doesn't read does to a broadcast of 66 KiB events. A
  loop that awaits every socket in turn reached the 30 others with 41 events and then waited:
  for ever without a `write_timeout`, and until it ended the slow socket with one. With a
  queue of 64 messages and a writer per socket, every event reached the 30 others, and the
  slow socket was dropped when its queue was full, with 4 MiB queued for it at most.

## WebSocket echo

For the round trip of a small message, which is what a request and its answer over a WebSocket
cost, run

```bash
python benchmarks/websocket_echo_bench.py                    # async def and def handlers, 1 and 8 sockets
python benchmarks/websocket_echo_bench.py --mode auto --sockets 1,8,64 --messages 100000
```

The server is a child process, and the script reports messages per second, the latency of a
round trip and the CPU time of the server process per message (user and system, all threads).
Each socket sends a 400-byte text message, waits for the echo and sends the next one, so one
socket shows the latency and more sockets the throughput. Compare runs on the same machine only.

## Received WebSocket messages

Every text message is checked for valid UTF-8, 16 bytes at a time on ARM and on x86-64 with SSSE3, which
all but the oldest of these processors have. To measure what a server spends on the messages it receives, run

```bash
python benchmarks/websocket_receive_bench.py                # async def handler
python benchmarks/websocket_receive_bench.py --form sync    # def handler
```

It prints the time and the CPU time of the server process per message, for texts in several languages
and sizes. Large texts that aren't ASCII still cost more: decoding them takes longer.
