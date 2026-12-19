// wirehawk._core: native engine module.
#include <openssl/crypto.h>

#include "pyutil.hpp"

namespace whpy {
void init_core(nb::module_& m);
void init_websocket(nb::module_& m);
void init_server(nb::module_& m);
void init_client(nb::module_& m);
}  // namespace whpy

NB_MODULE(_core, m) {
  m.doc() = "wirehawk native engine (C++20 / Asio / AWS-LC / nghttp2 / ngtcp2 / nghttp3)";
  m.attr("tls_library") = OpenSSL_version(OPENSSL_VERSION);
#ifdef NDEBUG
  // Interpreter shutdown with live daemon threads skips module cleanup, so
  // nanobind's exit-time leak check reports false positives there. Sanitizer
  // and debug builds keep the check.
  nb::set_leak_warnings(false);
#endif
  whpy::init_core(m);
  whpy::init_websocket(m);
  whpy::init_server(m);
  whpy::init_client(m);
}
