# Development

Test and tool dependencies are defined once, in `requirements-test.txt`
(pytest, pytest-asyncio, pytest-timeout, pytest-xdist, pytest-cov, cryptography, aioquic, h2) and
`requirements-dev.txt` (adds ruff, mypy, build tools, h2/hypercorn interop
peers); CI and the wheel builds install the same files.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e ./core -e ./client -e ./server -e ./pytest-plugin
python -m pytest -n 4
```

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
file threads, and streamed as over TLS. It reports throughput and server
CPU time for a cached 32 MiB file with one and eight clients.

CI runs both on macOS with Python 3.14. Rates are informational and have no
pass threshold.

## Checks

Before pushing, run what the CI lint job runs:

```bash
ruff check . && ruff format --check .
mypy -p wirehawk.client -p wirehawk.web -p wirehawk.http -p wirehawk.tls -p wirehawk.websocket -p wirehawk.testing
mypy tests/typing                       # typing checks of the public API (expected errors are type: ignore'd)
python scripts/check_version.py
python scripts/sync_readme.py --check   # meta/README.md is generated: edit README.md, then run it without --check
```

CI (`.github/workflows/`): `ci.yml` runs lint, the test suite on Linux
x86_64/aarch64 for CPython 3.12–3.15 (with a 99% Python line coverage
gate on Linux x86_64 with CPython 3.14), ASan/UBSan and fuzz smoke tests.
macOS runners are scarce: pull requests and pushes test macOS with CPython 3.14
only, once lint and the Linux tests passed. The weekly run covers 3.12–3.15
there, and so does a manual one: `gh workflow run ci.yml --ref <branch>`.
The macOS 3.14 job also runs three native tests against libc++: the HTTP/2
server without TLS (`test_h2_server notls`), to check that response callbacks
fire exactly once, file sending (`test_file_send`) and the TLS key log
(`test_keylog`).
`wheels.yml` builds the release artefacts (see above) with cibuildwheel and runs
the full pytest suite against every `wirehawk-core` wheel, including musllinux.
Each of its jobs compiles the libraries and the engine once and links them into
the wheels of all CPython versions; no build cache is shared between runs.
`native-deps.yml` checks the C/C++ libraries pinned in
`core/cmake/WirehawkDeps.cmake` weekly (`python scripts/check_native_deps.py`)
and keeps one issue listing outdated ones; `release-drafter.yml` keeps the
draft release and labels pull requests, and `labels.yml` syncs
`.github/labels.yml`. Dependabot covers GitHub Actions and Python
dependencies.

When updating a native dependency, change its version and archive SHA-256 in
`core/cmake/WirehawkDeps.cmake` and its version in `core/THIRD_PARTY_NOTICES.md`.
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

Two situations are deliberately not recovered from. Keep the guarantees below
when you change this code.

### Out of memory

A failed allocation is contained where the code can still undo everything:

- `IoThread::submit()` and `try_submit()` throw and leave nothing behind. Later
  submissions are not affected.
- A TCP connection that can't be admitted is lost, and its listener goes on.
- `H3Listener::accept()` catches `std::bad_alloc` only while it takes the
  connection's slots (`max_connections`, `max_connections_per_client`). Nothing
  is registered yet, so it gives back the slots and drops the datagram. The
  client sends it again.

This is not a general recovery. In an HTTP/3 listener, a `std::bad_alloc` from
any later step, such as creating the connection, registering it or processing a
packet, leaves `on_readable()` before the next read is armed. The I/O thread
goes on, but the listener takes no more packets, neither for new connections
nor for those it has, until the server is restarted. Don't widen the `catch` to
hide that: the connection may already be in some of the tables (connection IDs,
the listener's connections, the count of handshakes, the server's registry) and
not in others, and going on would route packets to a half-registered one. A
recovery there first needs a registration that can be undone at every step.

### Terminal halt at interpreter exit

There are three ways to end native work:

- `Server::stop()` is the normal stop. The loops still run: the listeners
  close, requests get their grace period, the rest is closed by force, and the
  completion is reported.
- `Engine::stop()` ends the loops, joins the threads and drops the tasks that
  were still queued.
- `Engine::halt()` is terminal. The exit hook (`quiesce_native()` in
  `core/src/bindings/lifecycle.cpp`) calls it before the interpreter finalizes.
  It ends the loops and joins the threads, but keeps the queued tasks.

After a halt no loop is left to make progress, so pending work is neither run
nor reported as failed: its callbacks and futures may never complete. Blocking
waits don't hang, they raise `ConnectionClosedError`. `try_submit()` refuses
new tasks, so a late `Server::stop()` still returns.

The halt doesn't drop the queue because it runs without the GIL, and the tasks
may own Python objects, buffers that a write still refers to, or the last
reference to the engine itself. They are released with the engine, by whoever
destroys it, or not at all if the process ends first. Don't discard or call
them during the halt, and don't free their buffers early.

## Build the documentation

Run these commands from the repository root in a virtual environment. The documentation build does not require the native extension.

```bash
python -m pip install -r docs/requirements.txt
python -m sphinx -W -b html docs build/docs
```

Open `build/docs/index.html` locally. Edit the Markdown files in `docs/` and add new pages to the navigation in `docs/index.md`. Pull requests build the site with warnings treated as errors. Pushes to `main` publish it through GitHub Pages.
