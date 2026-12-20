# Installation

Choose one of the following commands for your application.

```bash
pip install wirehawk            # client
pip install "wirehawk[server]"  # client + server
pip install wirehawk-server     # server only
pip install pytest-wirehawk     # pytest fixtures and client mocking
```

Python 3.12+ · Linux (x86_64, aarch64, glibc and musl), macOS (arm64). Windows is not supported yet.
`wirehawk-core` ships one binary wheel per CPython version (3.12–3.15)
and platform (manylinux_2_28, musllinux_1_2, macOS 11+); there is no
abi3 wheel, and free-threaded builds are not shipped yet. The other packages
are pure Python. All five are released together with the same version.

## Packages

| Distribution | Contents |
|---|---|
| `wirehawk-core` | native engine, TLS, shared types (`wirehawk`) |
| `wirehawk-client` | `wirehawk.client` |
| `wirehawk-server` | `wirehawk.web` |
| `wirehawk` | core + client; `wirehawk[server]` adds the server |
| `pytest-wirehawk` | `wirehawk.testing`: pytest fixtures, test server/client, client mocking |

## License

MPL-2.0 (Mozilla Public License 2.0). Bundled third-party code: see `core/THIRD_PARTY_NOTICES.md`.
