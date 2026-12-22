# Third-party software

The `wirehawk-core` binary wheels statically link the following projects.
Their license texts are reproduced in the source distributions of each
project at the listed version.

| Project | Version | License | Use |
|---|---|---|---|
| [AWS-LC](https://github.com/aws/aws-lc) | 5.18.0 | Apache-2.0 AND ISC AND OpenSSL/SSLeay | TLS 1.2/1.3, QUIC crypto |
| [llhttp](https://github.com/nodejs/llhttp) | 9.5.0 | MIT | HTTP/1.1 parser |
| [nghttp2](https://github.com/nghttp2/nghttp2) | 1.72.0 | MIT | HTTP/2 |
| [ngtcp2](https://github.com/ngtcp2/ngtcp2) | 1.27.0 | MIT | QUIC |
| [nghttp3](https://github.com/ngtcp2/nghttp3) | 1.20.0 | MIT | HTTP/3 |
| [ada](https://github.com/ada-url/ada) | 4.1.1 | Apache-2.0 OR MIT | URL parsing |
| [Asio](https://think-async.com/Asio/) | 1.40.0 | BSL-1.0 | I/O event loop |
| [liburing](https://github.com/axboe/liburing) | 2.12 | MIT | Linux file reads |
| [zlib-ng](https://github.com/zlib-ng/zlib-ng) | 2.3.3 | Zlib | gzip/deflate, permessage-deflate |
| [Brotli](https://github.com/google/brotli) | 1.2.1 | MIT | br content coding |
| [Zstandard](https://github.com/facebook/zstd) | 1.6.0 | BSD-3-Clause | zstd content coding |
| [c-ares](https://github.com/c-ares/c-ares) | 1.34.9 | MIT | opt-in native DNS resolver (`NativeResolver`) |
| [nanobind](https://github.com/wjakob/nanobind) | 3.1.0 | BSD-3-Clause | Python bindings |

Runtime dependency (not bundled): [nbjson](https://github.com/social-home-io/nbjson).

## liburing

Copyright 2020 Jens Axboe

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
