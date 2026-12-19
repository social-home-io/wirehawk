// Engine, Bridge, TLS contexts, codecs.
#include "codec/decoder.hpp"
#include "pyutil.hpp"
#include "tls/tls.hpp"

namespace whpy {

void init_core(nb::module_& m) {
  m.def("set_error_factory", &set_error_factory, nb::arg("factory"),
        "Register factory(kind: int, message: str) -> Exception used for native errors.");

  nb::class_<wh::Engine>(m, "Engine")
      .def_prop_ro("threads", &wh::Engine::size)
      .def("stop", [](wh::Engine& e) {
        nb::gil_scoped_release r;
        e.stop();
      });
  // Engines are shared between servers/pools via shared_ptr.
  m.def("default_engine", [] { return wh::Engine::default_engine(); });
  m.def("new_engine", [](unsigned threads) { return wh::Engine::create(threads); },
        nb::arg("threads"));

  nb::class_<Bridge>(m, "Bridge")
      .def(nb::init<>())
      .def_prop_ro("fd", &Bridge::fd)
      .def("drain", &Bridge::drain)
      .def("set_signal", &Bridge::set_signal, nb::arg("fn").none())
      .def("close", &Bridge::close);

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
      .def_static("create", [](const wh::TlsOptions& o) {
        wh::Error err;
        std::shared_ptr<wh::TlsContext> ctx;
        {
          nb::gil_scoped_release r;
          ctx = wh::TlsContext::create(o, err);
        }
        if (!ctx) raise_error(err);
        return ctx;
      }, nb::arg("options"));

  nb::class_<wh::TlsInfo>(m, "TlsInfo")
      .def_ro("version", &wh::TlsInfo::version)
      .def_ro("cipher", &wh::TlsInfo::cipher)
      .def_ro("alpn", &wh::TlsInfo::alpn)
      .def_ro("sni", &wh::TlsInfo::sni)
      .def_ro("session_reused", &wh::TlsInfo::session_reused)
      .def_prop_ro("peer_cert_der", [](const wh::TlsInfo& i) -> nb::object {
        if (i.peer_cert_der.empty()) return nb::none();
        return to_bytes(i.peer_cert_der);
      })
      .def_prop_ro("peer_chain_der", [](const wh::TlsInfo& i) {
        nb::list l;
        for (auto& c : i.peer_chain_der) l.append(to_bytes(c));
        return l;
      });

  // ---- content codings
  m.def("encode", [](const std::string& enc, nb::bytes data, int level) {
    std::string out;
    wh::Error e;
    {
      std::string_view in(data.c_str(), data.size());
      nb::gil_scoped_release r;
      e = wh::codec::encode(enc, in, out, level);
    }
    if (e) raise_error(e);
    return to_bytes(out);
  }, nb::arg("encoding"), nb::arg("data"), nb::arg("level") = -1);
  m.def("decode", [](const std::string& enc, nb::bytes data, uint64_t limit) {
    std::string out;
    wh::Error e;
    {
      std::string_view in(data.c_str(), data.size());
      nb::gil_scoped_release r;
      e = wh::codec::decode(enc, in, out, limit);
    }
    if (e) raise_error(e);
    return to_bytes(out);
  }, nb::arg("encoding"), nb::arg("data"), nb::arg("limit") = 0);

  m.def("http_date", [] { return std::string(wh::http_date_now()); });
}

}  // namespace whpy
