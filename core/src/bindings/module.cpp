// wirehawk._core: native engine module.
#include "pyutil.hpp"  // first: includes Python.h

#include <openssl/crypto.h>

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
  PyThreadState* ts = PyEval_SaveThread();
  fn(arg);
  PyEval_RestoreThread(ts);
}
}  // namespace

NB_MODULE(_core, m) {
  m.doc() = "wirehawk native engine (C++20 / Asio / AWS-LC / nghttp2 / ngtcp2 / nghttp3)";
  m.attr("tls_library") = OpenSSL_version(OPENSSL_VERSION);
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
}
