# Installation

Choose one of the following commands for your application.

```bash
# client
pip install wirehawk

# client + server
pip install "wirehawk[server]"

# server only
pip install wirehawk-server

# server for ASGI applications (FastAPI, Starlette, Django, Quart)
pip install "wirehawk[asgi]"

# server for WSGI applications (Flask, Django, Pyramid, Bottle)
pip install "wirehawk[wsgi]"

# pytest fixtures and client mocking
pip install pytest-wirehawk

# server with the SniTun connector plugin
pip install "wirehawk[server,snitun]"
```

Python 3.12+ · Linux (x86_64, aarch64, glibc and musl), macOS (arm64). Windows is not supported yet.
`wirehawk-core` ships one binary wheel per CPython version (3.12–3.15)
and platform (manylinux_2_28, musllinux_1_2, macOS 11+); there is no
abi3 wheel, and free-threaded builds are not shipped yet.
`wirehawk-plugin-snitun` ships one abi3 wheel per platform, for CPython 3.12
and every later version. The other packages
are pure Python. All eight are released together with the same version.

(file-streaming)=
## File streaming

Linux wheels include a statically linked copy of liburing. No system
liburing package or kernel setting is required. Concurrent async streams of regular files
share one io_uring queue per event loop. Each stream has at most one
outstanding read. When all 32 queue slots are occupied, additional reads
use the executor until capacity is available. The queue is released when
its last reader goes away. If the kernel,
container policy or filesystem disallows it, wirehawk falls back to the
file object's standard reads. macOS uses the same fallback. In asyncio
code those reads run in the default executor. Blocking readers always use
the file object directly.

The native reader handles plain binary files opened for reading and
unbuffered regular files. File wrappers, buffered files opened for both
reading and writing, and non-seekable sources use their own read methods.
Both paths respect the current position. The caller must avoid moving or
closing the file while a transfer is active.

## Packages

| Distribution | Contents |
|---|---|
| `wirehawk-core` | native engine, TLS, shared types (`wirehawk`) |
| `wirehawk-client` | `wirehawk.client` |
| `wirehawk-server` | `wirehawk.web` |
| `wirehawk-asgi` | `wirehawk.asgi`: runs ASGI applications on the server; `wirehawk[asgi]` adds both |
| `wirehawk-wsgi` | `wirehawk.wsgi`: runs WSGI applications on the server; `wirehawk[wsgi]` adds both |
| `wirehawk` | core + client; `wirehawk[server]` adds the server |
| `pytest-wirehawk` | `wirehawk.testing`: pytest fixtures, test server/client, client mocking |
| `wirehawk-plugin-snitun` | `wirehawk.plugins.snitun`: SniTun connector plugin for the server; `wirehawk[snitun]` adds it |

## License

MPL-2.0 (Mozilla Public License 2.0). Bundled third-party code: see `core/THIRD_PARTY_NOTICES.md`, and
`connectors/snitun/THIRD_PARTY_NOTICES.md` for the SniTun connector.
