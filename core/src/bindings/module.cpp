// wirehawk._core: native engine module.
#include "pyutil.hpp"  // first: includes Python.h

#include <nghttp2/nghttp2.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <openssl/crypto.h>

#include <string>

#include "base/io.hpp"

namespace whpy {
void init_core(nb::module_& m);
void init_file(nb::module_& m);
void init_websocket(nb::module_& m);
void init_server(nb::module_& m);
void init_memory_stream(nb::module_& m);
void init_client(nb::module_& m);
void init_form(nb::module_& m);
void init_url(nb::module_& m);
void init_forwarded(nb::module_& m);
void init_headers(nb::module_& m);
void init_gateway(nb::module_& m);
}  // namespace whpy

namespace {
// Engine teardown joins I/O threads that may be waiting for the GIL (to
// release a Python object, resolve a future...). Join with the GIL released;
// while the interpreter is finalizing such a thread can never get the GIL
// again, so the engine is abandoned instead of joined. (The atexit hook,
// see lifecycle.cpp, has normally joined every I/O thread by then.)
bool engine_abandon() { return whpy::py_finalizing(); }

void engine_blocking(void (*fn)(void*), void* arg) {
  if (!Py_IsInitialized() || !PyGILState_Check()) {
    fn(arg);
    return;
  }
  whpy::GilRelease release;
  fn(arg);
}
}  // namespace

NB_MODULE(_core, m) {
  m.doc() = "wirehawk native engine (C++23 / Asio / AWS-LC / nghttp2 / ngtcp2 / nghttp3)";
  m.attr("tls_library") = OpenSSL_version(OPENSSL_VERSION);
  m.attr("http2_library") = std::string("nghttp2/") + nghttp2_version(0)->version_str;
  m.attr("http3_library") = std::string("nghttp3/") + nghttp3_version(0)->version_str;
  m.attr("quic_library") = std::string("ngtcp2/") + ngtcp2_version(0)->version_str;
#ifdef NDEBUG
  // Interpreter shutdown with live daemon threads skips module cleanup, so
  // nanobind's exit-time leak check reports false positives there. Sanitizer
  // and debug builds keep the check.
  nb::set_leak_warnings(false);
#endif
  wh::Engine::set_teardown_hooks({&engine_abandon, &engine_blocking});
  whpy::install_exit_hook();
  whpy::init_core(m);
  whpy::init_file(m);
  whpy::init_websocket(m);
  whpy::init_memory_stream(m);
  whpy::init_server(m);
  whpy::init_client(m);
  whpy::init_form(m);
  whpy::init_url(m);
  whpy::init_forwarded(m);
  whpy::init_headers(m);
  whpy::init_gateway(m);
}
