# Third-party software

The `wirehawk-core` binary wheels statically link the following projects.
Their license texts are reproduced in the source distributions of each
project at the listed version.

| Project | Version | License | Use |
|---|---|---|---|
| [AWS-LC](https://github.com/aws/aws-lc) | 5.18.0 | Apache-2.0 AND ISC AND OpenSSL/SSLeay | TLS 1.2/1.3, QUIC crypto |
| [llhttp](https://github.com/nodejs/llhttp) | 9.5.0 | MIT | HTTP/1.1 parser |
| [nghttp2](https://github.com/nghttp2/nghttp2) | 1.71.0 | MIT | HTTP/2 |
| [ngtcp2](https://github.com/ngtcp2/ngtcp2) | 1.26.0 | MIT | QUIC |
| [nghttp3](https://github.com/ngtcp2/nghttp3) | 1.19.0 | MIT | HTTP/3 |
| [ada](https://github.com/ada-url/ada) | 4.1.1 | Apache-2.0 OR MIT | URL parsing |
| [Asio](https://think-async.com/Asio/) | 1.39.0 | BSL-1.0 | I/O event loop |
| [zlib-ng](https://github.com/zlib-ng/zlib-ng) | 2.3.3 | Zlib | gzip/deflate, permessage-deflate |
| [Brotli](https://github.com/google/brotli) | 1.2.1 | MIT | br content coding |
| [Zstandard](https://github.com/facebook/zstd) | 1.6.0 | BSD-3-Clause | zstd content coding |
| [c-ares](https://github.com/c-ares/c-ares) | 1.34.9 | MIT | opt-in native DNS resolver (`NativeResolver`) |
| [nanobind](https://github.com/wjakob/nanobind) | 3.1.0 | BSD-3-Clause | Python bindings |

Runtime dependency (not bundled): [nbjson](https://github.com/social-home-io/nbjson).
