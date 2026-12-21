# wirehawk

Fast HTTP for Python: an aiohttp-style **server** and a requests-style
**client**, both with sync *and* async APIs, over **HTTP/1.1, HTTP/2 and
HTTP/3**, with **WebSockets** and **mutual TLS**. The protocol engine is
C++20 (Asio, AWS-LC, llhttp, nghttp2, ngtcp2/nghttp3, ada, c-ares) bound with nanobind;
the Python layer is plain, typed, dataclass-configured OOP.

[Documentation](https://social-home-io.github.io/wirehawk/) · [Installation](https://social-home-io.github.io/wirehawk/installation.html) · [Client](https://social-home-io.github.io/wirehawk/client.html) · [Server](https://social-home-io.github.io/wirehawk/server.html) · [Testing](https://social-home-io.github.io/wirehawk/testing.html)
· [Migrating from aiohttp](https://social-home-io.github.io/wirehawk/aiohttp-migration.html)

## License

MPL-2.0 (Mozilla Public License 2.0). Bundled third-party code: see `core/THIRD_PARTY_NOTICES.md`.
