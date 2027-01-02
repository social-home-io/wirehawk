# Development

Test and tool dependencies are defined once, in `requirements-test.txt`
(pytest, pytest-asyncio, pytest-timeout, pytest-xdist, pytest-cov, cryptography, aioquic, h2) and
`requirements-dev.txt` (adds ruff, mypy, build tools, h2/hypercorn interop
peers); CI and the wheel builds install the same files.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt -r tests/requirements-asgi.txt -r tests/requirements-wsgi.txt
pip install -e ./core -e ./client -e ./server -e ./asgi -e ./wsgi -e ./pytest-plugin
pip install --no-build-isolation ./connectors/snitun
python -m pytest -n 4
```

The last install is the connector plugin `wirehawk-plugin-snitun`.
`--no-build-isolation` makes its build use the `wirehawk-core` of the
environment: the build requirement `wirehawk-core==0.0.0.dev0` is on no index.
The plugin is installed as a copy, so run the command again after changing it;
its build refuses `-e` (`connectors/README.md` says why).
Without the plugin its tests (`connectors/snitun/tests`) are skipped. CI
sets `WH_PLUGINS_REQUIRED=1`, which turns the skip into a failure.

Most of the plugin's tests run the connector against the reference SniTun
server, started as a separate process. Install it in two steps, first what it
imports and then the server by itself:

```bash
pip install -r connectors/snitun/tests/requirements.txt
pip install --no-deps --ignore-requires-python -r connectors/snitun/tests/requirements-snitun.txt
```

The server declares Python 3.13 or later and runs on 3.12 too, the oldest
version wirehawk supports; the second command installs it there, and its file
holds nothing else, so that the option applies to nothing else. Without the
server those tests are skipped, and CI sets `WH_SNITUN_REFERENCE_REQUIRED=1`
so that they fail instead. The connector's native tests need neither Python nor a
server and are built on their own for the sanitizers:

```bash
cmake -S connectors/snitun/tests/native -B build/snitun-asan -G Ninja -DWH_SNITUN_SANITIZE=address
cmake --build build/snitun-asan && build/snitun-asan/test_tunnel
```

`-DWH_SNITUN_SANITIZE=thread` builds them with ThreadSanitizer. Use GCC for that build, as CI
does: the tests replace `operator new` to let allocations fail, which clang's ThreadSanitizer
runtime does not share, so with clang the test of failing allocations does not run and says so.

The full suite runs on four workers in the command above and in the regular CI jobs.
Omit `-n 4` for a serial run when debugging or running a few tests. Each test
has a 10-second timeout including fixture setup and teardown. The sanitizer
and wheel jobs run serially with the same timeout.

Run `python -m pytest tests/test_api_parity.py` when changing the public API.
It discovers pairs from both the `Async` and `Sync` exports and checks their
bases, public names, call forms and parameter signatures, including annotations
and defaults. It compares public constructor parameters for classes users
construct. It also checks fixtures, factory protocols and module-level helpers
such as `get` and `aget`, including the `stream` and `astream` context managers.

The test also looks for async APIs outside the naming scheme. Document any
exception in the test and cover both forms in `tests/typing/`.
Keep behaviour tests for each form too, since matching signatures cannot
guarantee the same results or errors.

## C++ code

The C++ code is C++23 and has to build with the compilers of the wheels: GCC 14 in the
manylinux and musllinux images and Apple's Clang with libc++, for macOS 11.

`clang-format` and `clang-tidy` check it in CI. Both are pinned in `requirements-dev.txt`.
Format all of it with:

```bash
git ls-files '*.c' '*.cpp' '*.h' '*.hpp' | xargs clang-format -i
```

`clang-tidy` needs the headers of the libraries the core builds, and a compilation database:

```bash
cmake -S core -B core/build/tidy -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
    -DPython_EXECUTABLE="$(which python)"
cmake --build core/build/tidy --target ep_awslc ep_nghttp2 ep_nghttp3 ep_ngtcp2 \
    ep_zlibng ep_brotli ep_zstd ep_cares ep_uring
git ls-files 'core/src/*.cpp' | xargs -P4 -n1 clang-tidy -p core/build/tidy --quiet
```

On macOS leave out `ep_uring`. CI runs it only when the C++ code, `.clang-tidy` or the
version of clang-tidy changes.

## File streaming benchmarks

Building the extension on Linux requires GNU Make for the pinned liburing
archive. CMake downloads and verifies the archive along with the other
native dependencies. The extension links it statically.

Run `python benchmarks/file_bench.py` on Linux with io_uring permitted to
compare async executor reads with io_uring and measure direct sync uploads.
It measures a 32 MiB file in the page
cache and HTTP/1.1 loopback transfers. Each pair alternates the order of
the two readers. The report shows median MiB/s over 11 measured runs per
reader after warm-up, with the fallback first. Pass `--evict` to request
page-cache eviction before each transfer. This is advisory. The benchmark
uses the default file chunk size of 1 MiB unless overridden. Use
`--chunk-kib 64 128 256 512 1024 2048 4096` to compare file reads,
uploads and downloads with the same chunk size on the client and server.
Larger chunks use more memory per active transfer. Results depend on
the kernel, storage and transport. For example, TLS encryption still needs
its own buffers even when the transport borrows the original file chunk.

Run `python benchmarks/file_paths.py` to compare the asyncio executor and
a dedicated eight-thread native worker pool with one and eight concurrent
readers. Linux also compares private and shared queues when io_uring is
available. Each case reports the median of seven runs after warm-up using
32 MiB cached files and 1 MiB reads.

The last two cases isolate plaintext HTTP/1.1 writes over the same asyncio
loopback transport, using chunked reads or native `sendfile()` with fallback
disabled. They measure throughput and combined client and server process
CPU time. This isolates the system call from Wirehawk's HTTP stack.

Run `python benchmarks/file_send.py` to measure `FileResponse` over plaintext
HTTP/1.1 with the server in its own process: sent with `sendfile()` on the
file threads, and streamed through Python. It reports throughput and server
CPU time for a cached 32 MiB file with one and eight clients.

Run `python benchmarks/static_files_tls.py` to measure static files of 300 KiB to
10 MiB over plain HTTP/1.1, and over TLS with HTTP/1.1, HTTP/2 and HTTP/3. Pass the
interpreters of other builds to compare them. It needs Linux and the `openssl` command.

Run `python benchmarks/kernel_tls.py` to compare large files over HTTPS with and without
[kernel TLS](kernel-tls). It needs Linux with the `tls` module and the `openssl` command.

Run `benchmarks/static_files_bench.sh` for the requests per second of static files from 2 KiB
to 10 MiB over plain HTTP/1.1. It takes interpreters to compare as well, and needs `wrk`.
`DEPTHS="0 1 2 4"` measures files with that many directories above them.

Run `python benchmarks/snitun_connector_bench.py piece plugin 2 --out results.jsonl` to
measure a server behind a SniTun tunnel: with the connector plugin, with a client that
forwards to the server's port over loopback TCP, and with no tunnel. `report results.jsonl`
prints the table. It needs Linux, the plugin and the reference SniTun server (installed as above);
the script's docstring names the variants, the cells and what the numbers do not compare.
`--busy 5/10 --cell paced` measures latency at a fixed rate while the application's event loop is busy.

CI runs the first two on macOS with Python 3.14. Rates are informational and have no
pass threshold.

## Signed route benchmark

Run `python benchmarks/signed_routes.py` to measure the server's CPU time per request
for routes without a [signed link](signed-links.md), with a check in the handler and
with `signed=links`, and for routes with a [rate limit](route-rate-limits) in the handler and as an option,
for `async def` and `def` handlers and in threaded mode. Pass
`plain` to run only the first case, for example to compare two versions of the server.

## Forwarding header benchmark

Run `python benchmarks/forwarded_bench.py` to measure what `strict_forwarded`,
`client_ip`, `client_network` and `public_origin` cost per request, directly
and behind one or two trusted proxies. It uses mocked requests without a
network, once with a single client and once with another client per request.
Compare runs on the same machine only.

Run `python benchmarks/networks_bench.py` in the same way to measure the
`networks` and `plain_http` of routes and applications and the `cross_site` check, and what requests pay that
don't use them.

`python benchmarks/headers_bench.py` measures the lookups in `Headers`, for the fields that curl, a browser
and a browser behind a proxy send. The 65 fields of its last line have names of one length, all but one:
the worst case, because a lookup compares the text of names only if they are equally long.
`python benchmarks/security_events_bench.py` measures the route guard without and
with `Application(on_security_event=...)`.

Run `python benchmarks/save_uploads.py` for `part.save()` and `request.save_body()`: throughput and
server CPU next to a server that only reads the uploads. `--dir` chooses the disk.

Run `python benchmarks/login_protection_bench.py` for `Application(login_protection=...)`:
the ban check of every request with and without bans, a login attempt, and
a `RateLimiter` hit for several kinds of key.

Run `python benchmarks/limits_bench.py` for what limits and bans take per request: a `rate_limit` by kind of key,
[`RateLimitTiers`](rate-limit-tiers) by kind of caller, and the check of a `BanList`.

Run `python benchmarks/login_bench.py` to measure `AuthConfig` with and without
`identify`, next to a verifier that opens the login attempt by hand, and with a
second credential source and an optional route.

## Checks

Before pushing, run what the CI lint job runs:

```bash
ruff check . && ruff format --check .
mypy -p wirehawk.client -p wirehawk.web -p wirehawk.http -p wirehawk.tls -p wirehawk.websocket -p wirehawk.testing -p wirehawk.plugins -p wirehawk.plugins.snitun
mypy tests/typing                       # typing checks of the public API (expected errors are type: ignore'd)
python scripts/check_version.py
python scripts/sync_readme.py --check   # meta/README.md is generated: edit README.md, then run it without --check
```

CI (`.github/workflows/`): `ci.yml` runs lint, the test suite on Linux
x86_64/aarch64 for CPython 3.12–3.15 (with a 99% Python line coverage
gate on Linux x86_64 with CPython 3.14), ASan/UBSan, ThreadSanitizer and fuzz smoke tests.
The ThreadSanitizer job runs the native tests only. It and the ASan/UBSan job run only for pull requests and pushes to `main` that change
the C++ core or the native side of a connector plugin: native sources, headers
and tests, CMake files or the nanobind
version. Changes to Python code (including `core/python`) or documentation skip
them, and so do the weekly and manual runs. To check other changes with the
sanitizers, run the commands of the `sanitizers` and `thread-sanitizer` jobs in `ci.yml` locally.
The tests of [kernel TLS](kernel-tls) (`tests/test_kernel_tls.py`, `test_h1_kernel_tls` and part of
`test_tls_transport`) are skipped on a system without it. Load the module with `sudo modprobe tls`
to run them. The x86-64 job with CPython 3.14 and the sanitizer jobs do that and set
`WIREHAWK_REQUIRE_KERNEL_TLS=1`, so that the tests fail there instead of being skipped. In the other
Linux jobs they run if the runner's kernel has the module loaded.
macOS runners are scarce: pull requests and pushes test macOS only if they change
the C++ core as well, with CPython 3.14 and once lint and the Linux tests passed.
The Linux jobs cover changes to Python code. The weekly run tests 3.12–3.15 on
macOS whatever changed, and so does a manual one:
`gh workflow run ci.yml --ref <branch>`. Start one for Python code that depends
on the platform.
The macOS 3.14 job also runs some native tests against libc++, for what differs there: the
HTTP/2 server without TLS (`test_h2_server notls`), to check that response callbacks
fire exactly once, file sending (`test_file_send`, `test_file_pump`), the TLS key log
(`test_keylog`) and the wakeup of the event loop (`test_completion_queue`).
`wheels.yml` builds the release artefacts (see above) with cibuildwheel and runs
the full pytest suite against every `wirehawk-core` wheel, including musllinux.
Each of its jobs compiles the libraries and the engine once and links them into
the wheels of all CPython versions; no build cache is shared between runs.
The `wirehawk-plugin-snitun` wheels are built after them, one per platform,
against the core and server wheels of the same run, and tested with every
CPython version. The CI jobs build the core as a wheel first for the same
reason: the plugin's build requires it.
For a release, one job then uploads all packages to PyPI together.
`native-deps.yml` checks the C/C++ libraries pinned in
`core/cmake/WirehawkDeps.cmake` and in `connectors/*/cmake/` weekly
(`python scripts/check_native_deps.py`)
and keeps one issue listing outdated ones; `release-drafter.yml` keeps the
draft release and labels pull requests, and `labels.yml` syncs
`.github/labels.yml`. Dependabot covers GitHub Actions and Python
dependencies.

When updating a native dependency, change its version and archive SHA-256 in
`core/cmake/WirehawkDeps.cmake` and its version in `core/THIRD_PARTY_NOTICES.md`
(for a plugin: `connectors/<name>/cmake/` and its own `THIRD_PARTY_NOTICES.md`).
Rebuild the extension and run the native and Python suites. The offline
dependency tests check that the notices match the pins.

Native options (CMake, `core/`): `WIREHAWK_SANITIZE` (ASan/UBSan),
`WIREHAWK_NATIVE_TESTS`, `WIREHAWK_FUZZ`, `WIREHAWK_WERROR` (warnings in
wirehawk's own code are errors; on in the CI sanitizer build). Set `WIREHAWK_DEPS_CACHE` to a
directory to keep downloaded dependency archives between builds. To build the
extension for several CPython versions, build `core/` once with
`-DWIREHAWK_PYTHON=OFF` and set `WIREHAWK_NATIVE_DIR` to that build directory;
it isn't updated when the sources change.

(native-engine-limits)=
## Limits of the native engine

### Out of memory

When a task allocation fails, `IoThread::submit()` and `try_submit()` throw
without queuing the task. Later submissions still work. The TCP listener
can drop a connection if admission fails and keep accepting others.

A connection whose own work has no memory is closed, and the server's books
stay right: the connection counts of its listener and of the server, and the
client's place in `max_connections` and `max_connections_per_client`. This
holds for HTTP/1.x, HTTP/2 and a WebSocket that was upgraded from HTTP/1.x,
on sockets with and without TLS and on connections in memory.
[HTTP/3](http3-out-of-memory) has rules of its own. These places see to it:

- `ServerCore::add()` counts a connection only once its entry exists.
- `ServerCore::begin()` catches what the connection's `start()` throws. With
  cleartext HTTP/2 enabled, `start()` handles the first request of a
  plaintext connection, which arrives with the bytes that were read to tell
  the two protocols apart.
- A write on a socket with TLS that takes several sends goes on from the
  callback of each send. Without memory there it ends in its own callback,
  with `no_memory`, and no further write is sent: whoever waits for the write
  has only that callback. `write()` itself has its caller to tell and throws;
  only when it is the buffer of the records that it does not get, it ends in
  its callback with an error as well.
- `H1ServerConn`, `H2ServerSession` and `WebSocket` run their reads, writes,
  timers and the calls of an exchange in `step()`, or catch in the callback
  itself. A `std::bad_alloc` there gives the connection up.
- An operation of an `Exchange` or a `WebSocket` that was given a callback
  answers it once, or throws. `tell_once()` (`base/told.hpp`) wraps the
  callback: when its last copy is dropped without a call, the drop itself
  calls it with `ErrorKind::closed`. So a handler that waits on another thread
  is told, wherever on the way the memory ran out. Wrap the callback of every
  new operation. A call that throws on its way to the loop has to `forget()`
  the callback while something still holds it: name what holds it, since a
  temporary would drop it, and so call it, before the `catch`.
- A task that a manual loop has taken stays queued if there is no memory to
  wake the thread that serves the loop. The call doesn't throw then, and the
  task runs when the loop is next served: with the next event of the stream,
  the next timer or the next submission. On a quiet connection that can take
  long. `submit_patiently()` may wait, and asks again until there is memory.
- A worker thread that sends a file, or reads one, has nobody to throw to. It
  tries again until the loop takes its result (`IoThread::submit_patiently()`,
  `FilePump`). A file that cannot be read on over HTTP/2 or HTTP/3 may end
  with its stream; the connection goes on then.
- asio may run out of memory before it calls a handler, which it then only
  destroys. A server connection gives `set_on_lost()` a function for that,
  and a transport that drops a callback calls it.
- A `WebSocket` tells an exception of the application from its own. When the
  function that takes a message throws, the message was whole and the session
  goes on with the next `receive()`; it keeps reading meanwhile, since only a
  read tells it that the peer is gone. Anything else that fails while a read
  is worked on ends the session: the bytes of the read, a frame or a fragment
  would be missing, and the application must never get a message with a hole
  in it. A read that cannot be started ends it as well.
- The end of a `WebSocket` reaches everybody who waits for it, the server's
  registry among them, also when the receiver throws on the close message or
  when there is no memory to tell it.
- `H1ServerConn::upgrade_websocket()` and the handover to the session catch
  what the upgrade throws. Between the two, neither the HTTP/1 connection
  nor the session would otherwise answer for the connection. The callback of
  `accept_websocket()` is called without a session then.
- A handler that watched the peer before it accepted the WebSocket leaves a
  read of the HTTP/1 connection pending, which brings the session's first
  bytes. Without memory to hand them over, the session gets a failed read
  instead and ends.

- A close by force (the deadline of a drain, a loop that is left) runs in a
  task of the connection's thread. Without memory for what it tells, an
  HTTP/1.x or HTTP/2 connection is given up, and an HTTP/3 connection ends
  untold, so that its listener can close.

`give_up()` of the connection or session closes it whatever state it is in.
An HTTP connection is closed as one that broke
(`Transport::reset_on_close()`): the client must not take what it got for
the whole answer. The callbacks matter because a pending read or write is
often all that keeps the connection object, and all that would ever call it
again. Without the catch a connection with nothing else pending stays for
good, with its counts and its limit places: a listener would never count as
idle, and the client would be refused from then on.

A connection in memory (`MemoryTransport`) completes reads and writes through
tasks of the loop. When there is no memory for such a task the callback is
kept: `read_some()` and `write()` throw to the connection that called them,
as a socket does; `lost()` and `pause_output(false)`, which the peer's side
calls, end the transport as reset and complete what waits with
`operation_aborted`, in the same call if that cannot be posted either. Not
from inside `Peer::output()`, where the connection may be in the middle of
its own call: the end then waits until `output()` has returned, and what
waits is completed there, whoever called. Nothing is thrown for it: the
caller may be the application, sending on a WebSocket it holds.

A connection in memory that closes itself completes what waits in the same
way: what cannot be posted is called at once, or after `Peer::output()` has
returned.

`tests/native/test_connection_nomem.cpp` makes every allocation of a request,
of an answer of 1 MiB, of an upload, of a WebSocket handshake and of a
WebSocket message fail in turn, and those of
a completion that waits for the peer, also with every later allocation
failing. It covers a peer that goes while the application holds the session,
and one that loses the connection from inside `output()`, and the forced
close of a connection with a request open. It also runs handlers on a thread of
their own (an answer, a streamed one, a file, an upload, a WebSocket) and checks
that each call is answered exactly once and that the client gets its answer or
an end. The same handlers run with the memory out on their own thread, where a
call that throws must not call its callback too, and on the thread of a file
worker. `tests/native/test_ws_keepalive.cpp` does the same for the frames and
fragments of a message.

The end of a drain asks for no memory. It runs when the last hold of a
listener or of the server is let go of (`~ListenerHold()`, on any thread),
where nothing can be reported. What it needs is made when the drain begins:
`ServerCore::drain()` throws if that fails, and has then begun nothing and
kept no waiter: `Server::stop()`, `close_unix()` and `close_adopted()` can be
called again. Once the drain has begun the call does not fail. What it could
not do for want of memory (close a connection that waits without a request,
tell a connection or an owner) is left to the deadline, or to a later call
with a sooner one. A waiter or an owner
that throws is not heard, and the others are still told.

The deadline does not fail either. It tells the owners one at a time, without
a list of them, and so do an engine that stops and `Server::~Server()`. Only
the connections need memory to be told: when there is none at the deadline
they are told once more 50 ms later, when the drain stops waiting for them.
A connection that could not be told then either ends with its request or
with its timeouts.

`Server::stop()` that fails has asked some of its listeners, with and without
HTTP/3, or none: the next call asks the rest. `Server::~Server()` cannot
fail: a listening socket whose thread could not be asked to close it is
closed with the server. `tests/native/test_drain_nomem.cpp` fails each
allocation in turn where a drain begins, and all of them where it ends, at
the deadline, when the engine stops and when the server is destroyed.

The client keeps the same promise: a request that a pool has taken ends once,
at the latest with an "out of memory" error (`ErrorKind::internal`), and the
pool goes on with the others. This covers HTTP/1.1, HTTP/2 and the handshake
of a WebSocket, with and without TLS. These rules see to it:

- `Pool::dispatch()` never throws. If a pass over the waiting requests has no
  memory, one request fails and the rest are tried again. An error text that is
  a literal needs none (`Error::make()`).
- A dial is counted in `open_connection()`, which takes that back if it throws.
  Otherwise the callback of `connect_transport()` comes and counts it out.
- asio may run out of memory before it calls a handler, which it then only
  destroys. The handlers of a dial notice that (`DialHandler`) and let the
  dial's own timer report it. A `TlsTransport` calls what
  `set_on_lost()` was given.
- `H1ClientConn` and `H2ClientConn` run each callback of a socket, a timer or
  an upload in `step()`. Without memory the connection closes and its requests
  fail. HTTP/2 requests that were never sent go to another connection.
- A transport can also tell a callback that there was no memory
  (`asio::error::no_memory`). `throw_if_no_memory()` makes that the same case,
  so that the request doesn't fail with "write failed" or the like.
- `ClientConn::submit()` throws only with the connection as it was. The pool
  fails the request then.
- What wakes requests that wait for a slot is a timer that was armed when they
  began to wait: to cancel it needs no memory. Nor does the list of idle
  connections, whose entries belong to the connections.

A callback of the caller that runs out of memory itself is not called again.
In Python this is the task that hands the result to the event loop: without
memory for it, the awaiting coroutine is not told. In these cases a request
ends only with its timeouts, or a lookup with that of its caller:

- a plain TCP write of several parts, if asio loses its callback between two,
- the native DNS resolver, which has no such catch.

`tests/native/test_client_nomem.cpp` makes every allocation on the I/O thread
fail in turn, from the arrival of a request to its end, also with every later
one failing. It checks that the request ends within two seconds, once, and
that the only connection place of the pool is free for the next one.

(http3-out-of-memory)=
#### HTTP/3

Every HTTP/3 connection of a listener shares its socket. Without memory for a
packet or a timer only the connection that it belongs to ends, on either
side. Its peer gets a CONNECTION_CLOSE if there is memory for one, and finds
out by its idle timeout otherwise. On the server whoever waits in a handler is
told, and the counts and limit places are given back. On the client the
requests fail with "out of memory", and those that were never sent go to
another connection. These rules see to it:

- Whatever a packet, a timer, the socket, a posted task or the application
  begins runs in `QuicConnBase::step()`. A `std::bad_alloc` there ends the
  connection (`give_up()`). So a function may throw with its work half done:
  nothing goes on with it, and no flag has to be put back. One order counts:
  what takes a request, a stream or a callback out of the books comes after the
  last thing that can fail, since `give_up()` tells those that are still there.
- ngtcp2 and nghttp3 are C libraries, and no exception may pass through them.
  They get each callback as `FromC<callback>::call`. That catches what the
  callback throws and returns the library's error. The library is called in
  `in_lib()`, which throws `std::bad_alloc` once it has returned, so the
  connection never ends below a library that still uses it. Wrap each new
  callback, and pass the result of other calls through `checked()`, which
  throws when the library itself had no memory.
- The two libraries allocate through the connection (`quic_mem_`, `h3_mem_`),
  which remembers a failure. In a callback of OpenSSL it would otherwise come
  out as a failed TLS handshake.
- The listener reads on without memory: the vector of received packets, the
  wait for the next ones and the turn it takes after many (`HandlerRoom`) have
  their place from the start. The handlers go to asio as they are, since a
  `std::function` would need memory of its own.
- `H3Listener::accept()` registers a new connection in its first `step()`. The
  end of the connection undoes what is registered by then. A packet that has no
  connection yet is dropped, as if it was lost, and the client sends it again.
- An exchange that the application lets go of returns its place in the peer's
  stream limit. It counts itself, so that the next one, or the next packet,
  returns the place if there was no memory for the task.
- `H3Dialer` uses `DialHandler` like the TCP dial.

`tests/native/test_h3_server_nomem.cpp` and
`tests/native/test_h3_client_nomem.cpp` make every allocation on the I/O
thread fail in turn, those of ngtcp2 and nghttp3 included (on Linux), also with
every later one failing. The server's cases are a handshake, answers, an
upload, a reset, a refused request, the timers, a close and a stop. After each
one a connection that was there before and a new one must be served, and the
places must be free. The client's cases are new and kept connections, bodies in
both directions, requests that wait, a cancellation, a timeout, a GOAWAY and a
closed pool. Each program takes the number of a case and of the allocation to
begin with, for the debugger. `tests/native/test_h3_accept_memory.cpp` has the
forced close and the calls of a handler.

### Loops that an event loop serves

The connections of an [async adopted stream](adopted-streams) live on an
`IoThread` without a thread of its own (`Engine::add_manual()`): the event
loop's thread serves it between `enter()` and `leave()`, inside the stream's
callbacks, and nothing else ever runs its tasks or timers. Three rules follow
for code on the server side:

- Use `wh::Timer`, never `asio::steady_timer`, and `IoThread::submit()`, never
  `asio::post()` on `io.context()`. A loop of this kind does not run its
  `io_context`: it keeps the waiting timer handlers itself, runs those that
  are due in `pump()` and destroys the rest when it stops. On an I/O thread
  `wh::Timer` is an `asio::steady_timer` behind one branch.
- A connection there has no socket. `Transport::socket()` of a
  `MemoryTransport` is one that was never opened, so every socket call fails
  with `bad_descriptor`; ask `Transport::is_memory()` before a path that
  needs a descriptor (`sendfile`).
- The loop can end before the server does, when its event loop is closed.
  Whoever serves it loses its connections first, then calls
  `ServerCore::forsake()` for those that wait for a handler, then
  `IoThread::stop()`. A stopped loop drops its tasks, its timer handlers and
  the callbacks of its transports (`IoThread::park()`), with what they hold.

`core/tests/native/test_memory_stream.cpp` covers these; the `sanitizers` job runs it
under ASan and UBSan.

### Input that waits for a connection without a socket

`MemoryTransport` keeps what was fed and not read yet in blocks of 64 KiB at most
(`MemoryTransport::Backlog`), plaintext and TLS records alike, so that a step never
handles all of it again: the application may let it grow to hundreds of MiB, as the
SniTun connector does for a tunnel on protocol version 0. A block is freed when it was
read.

Do not let the TLS engine's memory BIO hold it. A write to a memory BIO moves all the
BIO holds to its front (`mem_buf_sync()`), onto itself if nothing was read since.
That costs nothing only where `memmove()` returns for equal pointers: glibc's does on
x86-64, musl's does not there, and a feed then takes as long as the backlog is large.
After a read the move is real on every platform. The BIO also grows by a third at a
time, copying and wiping all it holds, and never gives its room back. So
`MemoryTransport::feed()` writes to the BIO only when it is empty and nothing waits
behind it, which is the connection that keeps up, and `tls_refill()` hands it one block
each time the engine asks for more. The test "a backlog is not copied" in
`test_memory_stream.cpp` fails if a buffer of the TLS library holds more than that.

### Directories of static files

`find_file()` uses `openat2()` for two or more nested directories if the build found it
in the Linux headers. After `ENOSYS` or `EPERM` the process never tries it again. After
an unexpected error the directories are opened one by one for that lookup only: a system
that always answers with such an error costs one more call per nested lookup.

As the result is the same, a mistake in the call would go unnoticed:
`test_linux_has_openat2` fails if a Linux build doesn't have it, or if it doesn't work.
`_core._openat2()` is for these tests only.

### Loops that share threads

An `IoThread` is an event loop. Those of a client's engine, and of a server
with `IoThreadScaling.FIXED`, have a thread each. With an `IoRange` (`Engine::create()`)
the loops of an engine are served by `Carrier` threads, more or fewer of them:

- Each loop stays an `io_context` of its own with its own epoll, so
  connections, timers and protocol code know nothing of it. A carrier waits in
  an epoll of its loops' epolls, and runs up to 128 handlers of one before it
  looks at the next.
- A loop changes its carrier between two rounds, when none of its handlers is
  on a stack. The old carrier hands it over itself. `IoThread::in_thread()` is
  right all the time; a thread id that was stored for later is not, and
  `thread_local` state must not outlive a handler. To ask from outside
  which loop runs on this thread, compare with `IoThread::current()`.
- Code on one loop must never wait for another loop: both may be on the same
  thread.
- `IoScaling` decides, without clocks or threads of its own, so that
  `test_scaling.cpp` can test it with made-up loads. `Adaptive` measures and
  moves: a timer on the first loop, ten times a second (once a second while
  nothing happens). It counts the CPU time of the threads that run Python code
  as well, and adds no I/O thread while they are the limit.

A carrier that sleeps must hear of a `post()` from another thread. asio
interrupts a reactor only while it believes a thread to wait in it, so
`carrier.cpp` sets that flag of asio's scheduler before it sleeps and takes it
back afterwards. It reaches four private members of asio by explicit template
instantiation. `test_carrier.cpp` fails, or doesn't compile, if an update of
asio changes them: run it after each one. That exists with epoll and timerfd
only; `Engine::can_scale()` is false elsewhere, and each loop has its thread.

### Stopping an engine that is in use

Nothing in wirehawk stops an engine while a server or a client still uses
it: `Server::stop()` comes first, and the engine goes with its last
reference. `Engine::stop()` on an engine in use is for embedders and the
native tests, and it leaves nothing behind that would keep the stopped
engine alive. In this order:

1. Each loop is stopped and its thread joined, and the queued tasks are
   destroyed unrun.
2. Whoever parked something on a loop (`IoThread::park()`) is told on the
   stopping thread. A client pool ends its requests: those in flight and
   those that wait get an error. When the last thread has stopped, a server
   tells its listeners' owners and ends its drains, and then closes every
   connection on the engine's threads as `ServerCore::forsake()` does. A
   connection that keeps the exchange of an open request would otherwise
   keep the server's core, and that the engine.
3. `IoThread::drop_waiting()` destroys the handlers that still wait in each
   `io_context` (a read of a kept connection, a timer, an accept), with what
   they hold. asio keeps them until the `io_context` is destroyed, which the
   engine owns: a handler that owns a connection would keep the engine
   through the server for ever.

From then on a task that is submitted to one of the loops is destroyed where
it is submitted, as on a manual loop that was stopped. `Pool::close(done)`
calls `done` all the same, so that nobody waits for a close that no thread
will run: on the caller's thread when the loop refuses the close, and on the
stopping thread when step 1 drops one that the loop had taken. Closing a
client after its engine was stopped returns at once, in both forms.

The destructors of what is dropped, and the callbacks of step 2, run on the
thread that called `stop()`, under the engine's teardown lock. They may call
`stop()` or `halt()` again, which return at once, and they may let go of the
last reference to the engine: `stop()` holds one of its own, and the engine
is destroyed when it returns (after a stop from one of its own threads, when
the handler is over: see below). An exception from a callback of step 2 ends
that callback and is dropped; the stop goes on. `Engine.stop()` in the
bindings runs without the GIL; a Python object that a dropped handler held
takes it for its release (`PyHandle`).

`stop()` returns when all of this is done, and it waits for two things that
it cannot cut short: a handler that runs on a loop at that moment, and a
name lookup of the system resolver (`getaddrinfo`) that is in flight. asio
runs these lookups on a thread of its own, and step 3 joins it, as the
destructor of the engine always did: a lookup that takes eight seconds holds
`stop()` for as long.

Step 3 uses `asio::execution_context::shutdown()`, which asio also runs when
an `io_context` is destroyed, and twice then. It takes no locks for the
reactor's lists. So while `Engine::stop()` runs, no other thread opens,
closes or uses a socket or a timer of the engine by itself; what goes
through `IoThread::submit()` is safe. Afterwards no socket is opened on
these loops, because asio would give the reactor's record of an older socket
away a second time.

The rule is about whatever owns a socket or a timer of the engine: a
listener, a connection, a pool. None of them is opened or destroyed by a
thread itself while `Engine::stop()` runs. wirehawk lets go of them through
the loop: a task takes the object to its thread, with
`IoThread::try_submit()` where a stopped loop must not keep it. A loop that
refuses the task destroys it where it was offered, and the object with it.
That is safe before the stop and after it, but not beside step 3, so a task
that is refused while `Engine::stop()` is at the loop is kept and destroyed
by that stop, behind step 3. A `Server` that is destroyed on another thread
during a stop is safe by this: its listeners close with the stop, and their
ports are free when both calls have returned. So is whatever else lets go
of a socket in this way, and a `Pool::close()`, whose `done` the stop calls
then.

What does not go through the loop is the caller's to keep apart from a
stop, and nothing enforces it:

- `Server::listen()` and `listen_unix()` open their sockets on the calling
  thread. They refuse on an engine that is stopped, but they look first and
  open afterwards, with no lock between the two: a stop that begins in
  between meets the open. The engine's teardown lock cannot be that lock. It
  is held while the threads are joined and the callbacks of step 2 run, so a
  `listen()` that waited for it from one of them would never return.
- A `Pool` owns timers of its loop, which are made and destroyed with it on
  whatever thread does that.
- A stop that follows a halt: the halt keeps nothing for a later stop, so
  what its loops refuse is destroyed on the spot, also if that stop has
  begun meanwhile.
- A task that cannot be handed over for lack of memory is destroyed where it
  was offered.

A stop from one of the engine's own threads returns without steps 2 and 3
for the loops of that thread: its handler is still on the stack. They come when the
engine is destroyed, so a server with a connection on that thread keeps the
engine. The handler may let go of the last reference: the engine is then
destroyed on a helper thread, which joins the handler's thread first. If
another thread lets go of it meanwhile, that thread waits for the handler, so
the handler must not wait for it. Nor may a handler that holds no reference
of its own use the engine after its `stop()`: a second `stop()` or `halt()`
could wait for the thread that is waiting for the handler.

A stop that follows a halt is as silent as the halt: nobody is told, and no
connection is closed.

`tests/native/test_engine_stop.cpp` has the cases, and
`tests/test_engine_stop.py` a request in flight from Python.

### Terminal halt at interpreter exit

During normal shutdown, `Server::stop()` keeps the I/O loops running while
it closes listeners, gives requests time to finish and closes any remaining
connections. `Engine::stop()` stops the loops, joins the threads and drops
queued tasks and what waited in the loops (see above).

At interpreter exit, `quiesce_native()` in `core/src/bindings/lifecycle.cpp`
calls `Engine::halt()`. This stops the loops and joins the threads while
retaining queued tasks. Pending callbacks and futures may never complete.
Blocking waits that check for interpreter shutdown raise
`ConnectionClosedError`. The engine refuses new work through `try_submit()`
so a late `Server::stop()` can return.

The halt runs without the GIL. Queued tasks may hold Python objects, buffers
still in use by a write or the last reference to the engine itself. Leave
those tasks in the queue until the engine is destroyed, even if that keeps
them alive until process exit.

## Build the documentation

Run these commands from the repository root in a virtual environment. The documentation build does not require the native extension.

```bash
python -m pip install -r docs/requirements.txt
python -m sphinx -W -b html docs build/docs
```

Open `build/docs/index.html` locally. Edit the Markdown files in `docs/` and add new pages to the navigation in `docs/index.md`. Pull requests build the site with warnings treated as errors. Pushes to `main` publish it through GitHub Pages.
