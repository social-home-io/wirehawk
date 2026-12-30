// Engine, Bridge, TLS contexts, codecs.
#include "pyutil.hpp"  // first: includes Python.h

#include <algorithm>

#include "base/adaptive.hpp"
#include "codec/decoder.hpp"
#include "tls/tls.hpp"
#include "worker_pool.hpp"

namespace whpy {

namespace {
void count_python(wh::Engine& e, const WorkerPool* workers, bool this_thread) {
  std::vector<wh::PythonThreads> threads;
  if (workers) threads.push_back({.clocks = workers->clocks(), .at_once = 1});
#ifdef Py_GIL_DISABLED
  if (workers) threads.back().at_once = threads.back().clocks.size();
  if (this_thread) threads.push_back({.clocks = {wh::CpuClock::mine()}, .at_once = 1});
  // For PyServer::count_this_thread(): an executor with as many threads as the pool.
  threads.push_back({.clocks = {}, .at_once = workers ? std::max<size_t>(1, workers->clocks().size()) : 1});
#else
  // One at a time, whoever it is.
  if (!workers) threads.emplace_back();
  if (this_thread) threads.back().clocks.push_back(wh::CpuClock::mine());
#endif
  e.count_python(std::move(threads));
}
}  // namespace

void init_core(nb::module_& m) {
  m.def(
      "set_error_factory", &set_error_factory, nb::arg("factory"),
      nb::sig("def set_error_factory(factory: collections.abc.Callable[[int, str, int, int], BaseException]) -> None"),
      "Register factory(kind: int, message: str, detail: int, os_errno: int) -> Exception used for native errors.");

  nb::class_<wh::Engine>(m, "Engine")
      .def_prop_ro("threads", &wh::Engine::size)
      .def_prop_ro(
          "serving",
          [](const wh::Engine& e) {
            const auto t = e.serving();
            return nb::make_tuple(t.active, t.grown, t.shrunk);
          },
          nb::sig("def serving(self) -> tuple[int, int, int]"),
          "How many threads serve the loops now, and how often one was added and taken away.")
      .def("count_python", &count_python, nb::arg("workers").none(), nb::arg("this_thread"),
           "The threads that run Python code for what the engine serves: `workers`, and the calling one. While\n"
           "they are the limit, the engine adds no I/O threads.")
      .def_prop_ro("python_threads", &wh::Engine::python_threads,
                   "How many threads count_python() and Server.count_this_thread() have named; 0 if all serve always.")
      .def("stop", [](wh::Engine& e) {
        GilRelease r;
        e.stop();
      });
  m.def("can_scale", &wh::Engine::can_scale, "new_engine() takes `least` and `most` here.");
  // Engines are shared between servers/pools via shared_ptr.
  m.def(
      "new_engine",
      [](unsigned threads, unsigned least, unsigned most) {
        check_running();  // after the exit hook, new threads could outlive it
        auto e = wh::Engine::create(threads, most ? std::optional(wh::IoRange{least, most}) : std::nullopt);
        register_engine(e);
        return e;
      },
      nb::arg("threads"), nb::arg("least") = 0, nb::arg("most") = 0,
      "`threads` event loops. Each has a thread of its own, or, with `most`, between `least` and `most`\n"
      "threads serve them all, by the load (where can_scale() is false: as without).");

  nb::class_<Bridge>(m, "Bridge")
      .def(nb::init<>())
      .def_prop_ro("fd", &Bridge::fd)
      .def("drain", &Bridge::drain, "True if its time was over: more may wait.")
      .def("set_signal", &Bridge::set_signal, nb::arg("fn").none(),
           nb::sig("def set_signal(self, fn: collections.abc.Callable[[], object] | None) -> None"))
      .def("close", &Bridge::close)
      .def(
          "share",
          [](std::shared_ptr<Bridge> b) {
            return nb::capsule(new std::shared_ptr<Bridge>(std::move(b)),
                               [](void* p) noexcept { delete static_cast<std::shared_ptr<Bridge>*>(p); });
          },
          nb::sig("def share(self) -> object"),
          "An object that owns a native reference to this bridge. While it lives, native calls that are\n"
          "passed the bridge share that reference instead of taking (and giving back, on an I/O thread\n"
          "and with the GIL) one of their own.");

  // ---- TLS
  nb::class_<wh::TlsOptions>(m, "TlsOptions")
      .def(nb::init<>())
      .def_rw("server", &wh::TlsOptions::server)
      .def_rw("verify", &wh::TlsOptions::verify)
      .def_rw("check_hostname", &wh::TlsOptions::check_hostname)
      .def_rw("use_system_store", &wh::TlsOptions::use_system_store)
      .def_rw("ca_file", &wh::TlsOptions::ca_file)
      .def_rw("ca_dir", &wh::TlsOptions::ca_dir)
      .def_rw("ca_data", &wh::TlsOptions::ca_data)
      .def_rw("pins_sha256", &wh::TlsOptions::pins_sha256)
      .def_rw("cert_file", &wh::TlsOptions::cert_file)
      .def_rw("key_file", &wh::TlsOptions::key_file)
      .def_rw("cert_data", &wh::TlsOptions::cert_data)
      .def_rw("key_data", &wh::TlsOptions::key_data)
      .def_rw("key_password", &wh::TlsOptions::key_password)
      .def_rw("pkcs12_file", &wh::TlsOptions::pkcs12_file)
      .def("set_pkcs12_data", [](wh::TlsOptions& o, nb::bytes b) { o.pkcs12_data.assign(b.c_str(), b.size()); })
      .def_rw("pkcs12_password", &wh::TlsOptions::pkcs12_password)
      .def_rw("client_auth", &wh::TlsOptions::client_auth)
      .def_rw("min_version", &wh::TlsOptions::min_version)
      .def_rw("max_version", &wh::TlsOptions::max_version)
      .def_rw("ciphers", &wh::TlsOptions::ciphers)
      .def_rw("alpn", &wh::TlsOptions::alpn)
      .def_rw("keylog_file", &wh::TlsOptions::keylog_file)
      .def_rw("quic", &wh::TlsOptions::quic);

  nb::class_<wh::TlsContext>(m, "TlsContext")
      .def_static(
          "create",
          [](const wh::TlsOptions& o) {
            wh::Error err;
            std::shared_ptr<wh::TlsContext> ctx;
            {
              GilRelease r;
              ctx = wh::TlsContext::create(o, err);
            }
            if (!ctx) raise_error(err);
            return ctx;
          },
          nb::arg("options"))
      // For the client's TLSContextCache only.
      .def("_stop_keylog", &wh::TlsContext::stop_keylog);

  nb::class_<wh::TlsInfo>(m, "TlsInfo")
      .def_ro("version", &wh::TlsInfo::version)
      .def_ro("cipher", &wh::TlsInfo::cipher)
      .def_ro("alpn", &wh::TlsInfo::alpn)
      .def_prop_ro("sni",
                   [](const wh::TlsInfo& i) {
                     return nb::steal<nb::str>(
                         PyUnicode_DecodeLatin1(i.sni.data(), static_cast<Py_ssize_t>(i.sni.size()), nullptr));
                   })
      .def_ro("session_reused", &wh::TlsInfo::session_reused)
      .def_prop_ro(
          "peer_cert_der",
          [](const wh::TlsInfo& i) -> nb::object {
            if (i.peer_cert_der.empty()) return nb::none();
            return to_bytes(i.peer_cert_der);
          },
          nb::for_getter(nb::sig("def peer_cert_der(self, /) -> bytes | None")))
      .def_prop_ro(
          "peer_chain_der",
          [](const wh::TlsInfo& i) {
            nb::list l;
            for (auto& c : i.peer_chain_der) l.append(to_bytes(c));
            return l;
          },
          nb::for_getter(nb::sig("def peer_chain_der(self, /) -> list[bytes]")));

  // ---- content codings
  m.def(
      "encode",
      [](const std::string& enc, nb::bytes data, int level) {
        std::string out;
        wh::Error e;
        {
          std::string_view in(data.c_str(), data.size());
          GilRelease r;
          e = wh::codec::encode(enc, in, out, level);
        }
        if (e) raise_error(e);
        return to_bytes(out);
      },
      nb::arg("encoding"), nb::arg("data"), nb::arg("level") = -1);
}

}  // namespace whpy
