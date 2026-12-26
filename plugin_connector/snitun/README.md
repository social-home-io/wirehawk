# wirehawk-plugin-snitun

The SniTun connector plugin for [wirehawk](https://github.com/social-home-io/wirehawk)
servers, imported as `wirehawk.plugins.snitun`.

```bash
pip install "wirehawk[server,snitun]"
# or
pip install wirehawk-plugin-snitun
```

It is released together with the other wirehawk distributions, with the same
version, and requires exactly that version of `wirehawk-server` and
`wirehawk-core`. There is one wheel per platform (Linux x86_64 and aarch64 with
glibc and musl, macOS arm64); it works with CPython 3.12 and every later
version.

It connects a wirehawk server out to a SniTun server and serves the callers of
that tunnel natively: TLS, HTTP and WebSockets are the server's own, with no
socket per caller and no Python on the data path. `AsyncSniTunConnector` and
`SyncSniTunConnector` are documented in
[SniTun connector](https://wirehawk.net/snitun.html).

License: MPL-2.0. Maintainer: Pascal Vizeli. The rules for connector plugins are in
[`plugin_connector/README.md`](https://github.com/social-home-io/wirehawk/blob/main/plugin_connector/README.md).

[Wirehawk documentation](https://wirehawk.net/)
