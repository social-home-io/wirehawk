// Native client: connection pool, responses, response streams, WebSocket connect.
#include <nanobind/stl/optional.h>

#include "bind_common.hpp"
#include "client/pool.hpp"
#include "client/shards.hpp"
#include "proxy/forward.hpp"

namespace whpy {

namespace {

// A single rendezvous between the connection and the Python producer.
// Never run Python on an I/O thread or hold the mutex across a Python call.
struct PyUpload final : wh::Upload {
  std::mutex mutex;
  std::function<void(bool)> waiter;
  std::function<void(wh::Payload)> consumer;
  wh::IoThread* thread = nullptr;
  bool stopped = false;
  bool supplied = false;
  // A retry may detach the old connection while the iterator is running.
  // Hold at most its first chunk until the new connection asks for it.
  wh::Payload pending;
  bool buffered = false;

  bool detach_for_retry() override {
    std::lock_guard lock(mutex);
    if (supplied) return false;
    consumer = {};
    return true;
  }

  PyRef iterator;

  void pull(wh::IoThread& io, std::function<void(wh::Payload)> consume) override {
    std::unique_lock lock(mutex);
    if (stopped) return;
    consumer = std::move(consume);
    thread = &io;
    if (buffered) {
      buffered = false;
      dispatch(std::exchange(pending, {}));
      return;
    }
    auto notify = std::exchange(waiter, {});
    lock.unlock();
    if (notify) notify(true);
  }

  void wait(std::function<void(bool)> ready) {
    std::unique_lock lock(mutex);
    if (!stopped && !consumer) {
      waiter = std::move(ready);
      return;
    }
    bool want = !stopped;
    lock.unlock();
    ready(want);
  }

  void feed(wh::Payload data) {
    std::unique_lock lock(mutex);
    if (stopped) return;
    supplied = true;
    if (!consumer) {
      pending = std::move(data);
      buffered = true;
      return;
    }
    dispatch(std::move(data));
  }

  void dispatch(wh::Payload data) {
    thread->submit([fn = std::exchange(consumer, {}), data = std::move(data)]() mutable { fn(std::move(data)); });
  }

  void stop() {
    std::unique_lock lock(mutex);
    stopped = true;
    consumer = {};
    auto notify = std::exchange(waiter, {});
    lock.unlock();
    if (notify) notify(false);
  }
};

struct RequestOptions {
  double connect_timeout = 10.0;
  double read_timeout = 30.0;
  double write_timeout = 30.0;
  double pool_timeout = 30.0;
  double total_timeout = 0.0;  // 0 = none
  bool stream = false;
  bool decompress = true;
  uint64_t max_body_size = 0;
  uint64_t max_decoded_size = 256ull * 1024 * 1024;
  int version = 0;
  bool fresh_connection = false;
};

using RespPtr = std::shared_ptr<wh::ClientResponse>;
using PoolPtr = std::shared_ptr<wh::Pool>;

wh::ClientRequest build(const std::string& method, const std::string& scheme, const std::string& host, uint16_t port,
                        const std::string& target, nb::handle headers, nb::handle body, const RequestOptions& o,
                        const std::vector<std::string>& connect_to) {
  wh::ClientRequest r;
  r.method = method;
  r.origin.scheme = scheme;
  r.origin.host = host;
  r.origin.port = port;
  if (!connect_to.empty())
    if (wh::Error e = wh::set_pin(r.origin, connect_to)) raise_error(e);
  r.target = target;
  r.headers = to_headers(headers);
  if (nb::isinstance<PyUpload>(body)) {
    r.upload = nb::cast<std::shared_ptr<PyUpload>>(body);
    r.has_body = true;
    for (auto& [k, v] : r.headers)
      if (wh::iequals(k, "content-length")) r.upload->length = v;
  } else if (nb::isinstance<wh::ForwardBody>(body)) {
    if (wh::Error e = nb::cast<std::shared_ptr<wh::ForwardBody>>(body)->attach(r)) raise_error(e);
  } else if (!body.is_none()) {
    r.body = to_payload(body);
    r.has_body = true;
  }
  r.connect_timeout = o.connect_timeout;
  r.read_timeout = o.read_timeout;
  r.write_timeout = o.write_timeout;
  r.pool_timeout = o.pool_timeout;
  r.total_timeout = o.total_timeout;
  r.stream = o.stream;
  r.decompress = o.decompress;
  r.max_body_size = o.max_body_size;
  r.max_decoded_size = o.max_decoded_size;
  r.version = o.version;
  r.fresh_connection = o.fresh_connection;
  return r;
}

std::shared_ptr<PyUpload> py_upload(nb::handle body) {
  return nb::isinstance<PyUpload>(body) ? nb::cast<std::shared_ptr<PyUpload>>(body) : nullptr;
}

wh::RequestHandlePtr submit(const PoolPtr& pool, wh::ClientRequest req, nb::handle body, wh::ResponseCb cb) {
  std::shared_ptr<wh::ForwardBody> forwarded;
  if (nb::isinstance<wh::ForwardBody>(body)) forwarded = nb::cast<std::shared_ptr<wh::ForwardBody>>(body);
  auto h = pool->request(std::move(req), std::move(cb));
  if (forwarded) forwarded->bind(h);
  return h;
}

struct ReqResult {
  RespPtr resp;
  wh::Error err;
};

struct WsResult {
  wh::WsConnectResult r;
  wh::Error err;
};

struct DnsResult {
  wh::DnsAnswer a;
  wh::Error err;
};

// (addresses as canonical numeric strings, joined_age in nanoseconds)
nb::object dns_answer_to_py(const wh::DnsAnswer& a) {
  nb::list addrs;
  for (const auto& ip : a.addresses) addrs.append(nb::str(wh::canonical_address(ip).c_str()));
  auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(a.joined_age).count();
  return nb::make_tuple(addrs, static_cast<long long>(ns < 0 ? 0 : ns));
}

nb::str latin1(const std::string& s) {
  return nb::steal<nb::str>(PyUnicode_DecodeLatin1(s.data(), static_cast<Py_ssize_t>(s.size()), nullptr));
}

// Handshake header values are peer bytes: Latin-1, like every other header.
// A failed conversion aborts the session (nobody else would close it).
nb::object ws_result_to_py(const wh::WsConnectResult& r) {
  try {
    return nb::make_tuple(nb::cast(r.ws), nb::cast(r.response), latin1(r.subprotocol), latin1(r.extensions));
  } catch (...) {
    if (r.ws) r.ws->abort();
    throw;
  }
}

// Wait for a sync result; if waiting is interrupted (Ctrl-C, interpreter
// shutdown) the native operation is cancelled.
template <class T>
T wait_or_cancel(const std::shared_ptr<wh::SyncSlot<T>>& slot, const wh::RequestHandlePtr& h) {
  try {
    return wait_slot(slot);
  } catch (...) {
    h->cancel();
    throw;
  }
}

}  // namespace

void init_client(nb::module_& m) {
  // The longest ClientConfig.unix_path in bytes: 107 on Linux, 103 on macOS.
  m.attr("UNIX_PATH_MAX") = wh::kUnixPathMax;
  nb::class_<PyUpload>(m, "Upload")
      .def(nb::init<>())
      .def(
          "set_iterator", [](PyUpload& u, nb::handle it) { u.iterator = ref(it); },
          nb::sig("def set_iterator(self, it: collections.abc.Iterator[bytes]) -> None"))
      .def(
          "wait",
          [](PyUpload& u, std::shared_ptr<Bridge> b, nb::handle fut) {
            u.wait([b, f = ref(fut)](bool ready) {
              post_settle(b, f, [ready](nb::handle fu) { resolve(fu, nb::bool_(ready)); });
            });
          },
          nb::sig("def wait(self, bridge: Bridge, future: " WH_FUTURE("bool") ") -> None"))
      .def("feed", [](PyUpload& u, nb::bytes data) { u.feed(to_payload(data, /*borrow_small=*/true)); });

  nb::class_<wh::ForwardBody>(m, "ForwardBody", "A server request's body as the body of a client request.")
      // Shared from the start: a watcher of the exchange refers to it weakly.
      .def(nb::new_([](std::shared_ptr<wh::Exchange> ex, std::optional<nb::bytes> body) {
             return body ? std::make_shared<wh::ForwardBody>(std::move(ex), to_payload(*body))
                         : std::make_shared<wh::ForwardBody>(std::move(ex));
           }),
           nb::arg("exchange"), nb::arg("body") = nb::none(),
           "`body`: the complete body if the application has read it, None if it is still with the exchange.")
      .def_prop_ro(
          "failure",
          [](const wh::ForwardBody& f) -> nb::object {
            wh::Error e = f.failure();
            return e ? make_exception(e) : nb::none();
          },
          nb::for_getter(nb::sig("def failure(self, /) -> Exception | None")),
          "Why the server's side ended the request (its client went away, the body is too large, ...), if it did.");

  nb::class_<RequestOptions>(m, "RequestOptions")
      .def(nb::init<>())
      .def(
          "copy", [](const RequestOptions& o) { return o; }, "A copy with every field.")
      .def_rw("connect_timeout", &RequestOptions::connect_timeout)
      .def_rw("read_timeout", &RequestOptions::read_timeout)
      .def_rw("write_timeout", &RequestOptions::write_timeout)
      .def_rw("pool_timeout", &RequestOptions::pool_timeout)
      .def_rw("total_timeout", &RequestOptions::total_timeout)
      .def_rw("stream", &RequestOptions::stream)
      .def_rw("decompress", &RequestOptions::decompress)
      .def_rw("max_body_size", &RequestOptions::max_body_size)
      .def_rw("max_decoded_size", &RequestOptions::max_decoded_size)
      .def_rw("version", &RequestOptions::version)
      .def_rw("fresh_connection", &RequestOptions::fresh_connection);

  nb::class_<wh::ProxyOptions>(m, "ProxyOptions")
      .def(nb::init<>())
      .def_rw("scheme", &wh::ProxyOptions::scheme)
      .def_rw("host", &wh::ProxyOptions::host)
      .def_rw("port", &wh::ProxyOptions::port)
      .def_rw("authorization", &wh::ProxyOptions::authorization)
      .def_rw("username", &wh::ProxyOptions::username)
      .def_rw("password", &wh::ProxyOptions::password);

  nb::class_<wh::ClientConnLimits>(m, "ClientConnLimits")
      .def(nb::init<>())
      .def_rw("max_header_size", &wh::ClientConnLimits::max_header_size)
      .def_rw("max_headers", &wh::ClientConnLimits::max_headers)
      .def_rw("h2_initial_window_size", &wh::ClientConnLimits::h2_initial_window_size)
      .def_rw("h2_connection_window_size", &wh::ClientConnLimits::h2_connection_window_size)
      .def_rw("h2_max_header_list_size", &wh::ClientConnLimits::h2_max_header_list_size)
      .def_rw("h3_initial_max_data", &wh::ClientConnLimits::h3_initial_max_data)
      .def_rw("h3_initial_max_stream_data", &wh::ClientConnLimits::h3_initial_max_stream_data)
      .def_rw("h3_idle_timeout", &wh::ClientConnLimits::h3_idle_timeout);

  nb::class_<wh::DnsOptions>(m, "DnsOptions")
      .def(nb::init<>())
      .def_rw("enabled", &wh::DnsOptions::enabled)
      .def_rw("nameservers", &wh::DnsOptions::nameservers)
      .def_rw("timeout_ms", &wh::DnsOptions::timeout_ms)
      .def_rw("tries", &wh::DnsOptions::tries)
      .def_rw("rotate", &wh::DnsOptions::rotate);

  nb::class_<wh::WebSocketLimit>(m, "WebSocketLimit")
      .def(nb::new_([](size_t max) { return std::make_shared<wh::WebSocketLimit>(max); }), nb::arg("max"))
      .def_prop_ro("open", &wh::WebSocketLimit::open)
      .def_prop_ro("sessions", &wh::WebSocketLimit::sessions, "Of a server: those in their handshake left out.");

  nb::class_<wh::PoolOptions>(m, "PoolOptions")
      .def(nb::init<>())
      .def_prop_rw(
          "tls", [](const wh::PoolOptions& o) { return o.tls; },
          [](wh::PoolOptions& o, std::shared_ptr<wh::TlsContext> v) { o.tls = std::move(v); },
          nb::for_getter(nb::sig("def tls(self, /) -> TlsContext | None")), nb::for_setter(nb::arg("value").none()),
          nb::for_setter(nb::sig("def tls(self, value: TlsContext | None, /) -> None")))
      .def_prop_rw(
          "tls_h1", [](const wh::PoolOptions& o) { return o.tls_h1; },
          [](wh::PoolOptions& o, std::shared_ptr<wh::TlsContext> v) { o.tls_h1 = std::move(v); },
          nb::for_getter(nb::sig("def tls_h1(self, /) -> TlsContext | None")), nb::for_setter(nb::arg("value").none()),
          nb::for_setter(nb::sig("def tls_h1(self, value: TlsContext | None, /) -> None")))
      .def_prop_rw(
          "quic_tls", [](const wh::PoolOptions& o) { return o.quic_tls; },
          [](wh::PoolOptions& o, std::shared_ptr<wh::TlsContext> v) { o.quic_tls = std::move(v); },
          nb::for_getter(nb::sig("def quic_tls(self, /) -> TlsContext | None")),
          nb::for_setter(nb::arg("value").none()),
          nb::for_setter(nb::sig("def quic_tls(self, value: TlsContext | None, /) -> None")))
      .def_rw("max_connections", &wh::PoolOptions::max_connections)
      .def_rw("max_connections_per_host", &wh::PoolOptions::max_connections_per_host)
      .def_prop_rw(
          "websocket_limit", [](const wh::PoolOptions& o) { return o.websocket_limit; },
          [](wh::PoolOptions& o, std::shared_ptr<wh::WebSocketLimit> v) { o.websocket_limit = std::move(v); },
          nb::for_getter(nb::sig("def websocket_limit(self, /) -> WebSocketLimit | None")),
          nb::for_setter(nb::arg("value").none()),
          nb::for_setter(nb::sig("def websocket_limit(self, value: WebSocketLimit | None, /) -> None")))
      .def_rw("keepalive_expiry", &wh::PoolOptions::keepalive_expiry)
      .def_rw("force_close", &wh::PoolOptions::force_close)
      .def_rw("http1", &wh::PoolOptions::http1)
      .def_rw("http2", &wh::PoolOptions::http2)
      .def_rw("http3", &wh::PoolOptions::http3)
      .def_rw("happy_eyeballs_delay", &wh::PoolOptions::happy_eyeballs_delay)
      .def_rw("local_address", &wh::PoolOptions::local_address)
      .def_rw("unix_path", &wh::PoolOptions::unix_path)
      .def_rw("proxy", &wh::PoolOptions::proxy)
      .def_rw("limits", &wh::PoolOptions::limits)
      .def_prop_rw(
          "dns", [](const wh::PoolOptions& o) { return o.dns; },
          [](wh::PoolOptions& o, const wh::DnsOptions& v) {
            if (wh::Error e = wh::validate_dns_options(v)) raise_error(e);
            o.dns = v;
          });

  nb::class_<wh::ResponseBody>(m, "ResponseStream")
      .def(
          "read",
          [](std::shared_ptr<wh::ResponseBody> s, std::shared_ptr<Bridge> b, nb::handle fut) {
            auto f = ref(fut);
            s->read([b, f](wh::Payload p, bool eof, wh::Error e) {
              post_settle(b, f, [p = std::move(p), eof, e = std::move(e)](nb::handle fu) {
                settle_error(fu, e, [&] { return eof ? nb::bytes("", 0) : nb::bytes(p.data, p.size); });
              });
            });
          },
          nb::arg("bridge"), nb::arg("future"),
          nb::sig("def read(self, bridge: Bridge, future: " WH_FUTURE("bytes") ") -> None"))
      .def("read_sync",
           [](std::shared_ptr<wh::ResponseBody> s) {
             struct R {
               wh::Payload p;
               bool eof = false;
               wh::Error e;
             };
             auto slot = std::make_shared<wh::SyncSlot<R>>();
             s->read([slot](wh::Payload p, bool eof, wh::Error e) { slot->set(R{std::move(p), eof, std::move(e)}); });
             R r = wait_slot(slot);
             if (r.e) raise_error(r.e);
             return r.eof ? nb::bytes("", 0) : nb::bytes(r.p.data, r.p.size);
           })
      .def("cancel", [](std::shared_ptr<wh::ResponseBody> s) { s->cancel(); });

  nb::class_<wh::RequestHandle>(m, "RequestHandle")
      .def(
          "cancel", [](std::shared_ptr<wh::RequestHandle> h) { h->cancel(); },
          "Abandon the request or WebSocket connect (idempotent; any thread).")
      .def(
          "discard", [](std::shared_ptr<wh::RequestHandle> h) { h->discard(); },
          "cancel(), and nobody takes the WebSocket: if it is open by now, it ends.");

  nb::class_<wh::ClientResponse>(m, "Response")
      .def_ro("status", &wh::ClientResponse::status)
      .def_prop_ro("reason", [](const wh::ClientResponse& r) { return latin1(r.reason); })
      .def_ro("version", &wh::ClientResponse::version)
      .def_prop_ro(
          "headers", [](const wh::ClientResponse& r) { return headers_to_list(r.headers); },
          nb::for_getter(nb::sig("def headers(self, /) -> list[tuple[str, str]]")))
      .def(
          "has_header",
          [](const wh::ClientResponse& r, const std::string& name) {
            // Cheap presence check (no header list materialised in Python).
            for (auto& [k, v] : r.headers)
              if (wh::iequals(k, name)) return true;
            return false;
          },
          nb::arg("name"))
      .def("take_body",
           [](wh::ClientResponse& r) {
             nb::bytes b(r.body.data(), r.body.size());
             std::string().swap(r.body);
             return b;
           })
      .def_prop_ro(
          "stream", [](const wh::ClientResponse& r) { return r.stream; },
          nb::for_getter(nb::sig("def stream(self, /) -> ResponseStream | None")))
      .def_prop_ro(
          "remote", [](const wh::ClientResponse& r) { return nb::make_tuple(r.remote_address, r.remote_port); },
          nb::for_getter(nb::sig("def remote(self, /) -> tuple[str, int]")))
      .def_prop_ro(
          "tls",
          [](const wh::ClientResponse& r) -> nb::object {
            if (!r.tls) return nb::none();
            return nb::cast(*r.tls);
          },
          nb::for_getter(nb::sig("def tls(self, /) -> TlsInfo | None")));

  nb::class_<wh::Pool>(m, "Pool")
      .def_static(
          "create",
          [](std::shared_ptr<wh::Engine> e, const wh::PoolOptions& o) { return wh::Pool::create(std::move(e), o); },
          nb::arg("engine"), nb::arg("options"))
      .def(
          "request",
          [](PoolPtr pool, const std::string& method, const std::string& scheme, const std::string& host, uint16_t port,
             const std::string& target, nb::handle headers, nb::handle body, const RequestOptions& o,
             std::shared_ptr<Bridge> b, nb::handle fut, const std::vector<std::string>& connect_to) {
            auto req = build(method, scheme, host, port, target, headers, body, o, connect_to);
            auto f = ref(fut);
            auto upload = py_upload(body);
            return submit(pool, std::move(req), body, [b, f, upload](RespPtr r, wh::Error e) {
              if (upload) upload->stop();
              post_settle(b, f, [r = std::move(r), e = std::move(e)](nb::handle fu) {
                settle_error(fu, e, [&] { return nb::cast(r); });
              });
            });
          },
          nb::arg("method"), nb::arg("scheme"), nb::arg("host"), nb::arg("port"), nb::arg("target"), nb::arg("headers"),
          nb::arg("body").none(), nb::arg("options"), nb::arg("bridge"), nb::arg("future"),
          nb::arg("connect_to") = std::vector<std::string>(),
          nb::sig("def request(self, method: str, scheme: str, host: str, port: int, target: str, headers: " WH_HEADERS
                  ", body: " WH_BODY
                  " | Upload | ForwardBody | None, options: RequestOptions, bridge: Bridge, future: " WH_FUTURE(
                      "Response") ", connect_to: collections.abc.Sequence[str] = ...) -> RequestHandle"))
      .def(
          "request_sync",
          [](PoolPtr pool, const std::string& method, const std::string& scheme, const std::string& host, uint16_t port,
             const std::string& target, nb::handle headers, nb::handle body, const RequestOptions& o,
             const std::vector<std::string>& connect_to) {
            auto req = build(method, scheme, host, port, target, headers, body, o, connect_to);
            auto slot = std::make_shared<wh::SyncSlot<ReqResult>>();
            auto upload = py_upload(body);
            auto h = submit(pool, std::move(req), body, [slot, upload](RespPtr r, wh::Error e) {
              if (upload) upload->stop();
              slot->set(ReqResult{std::move(r), std::move(e)});
            });
            if (upload) {
              try {
                for (;;) {
                  auto ready = std::make_shared<wh::SyncSlot<bool>>();
                  upload->wait([ready](bool want) { ready->set(want); });
                  if (!wait_slot(ready)) break;
                  nb::object data =
                      nb::steal<nb::object>(call_python([&] { return PyIter_Next(upload->iterator->get().ptr()); }));
                  if (!data.is_valid()) {
                    if (PyErr_Occurred()) throw nb::python_error();
                    upload->feed({});
                    break;
                  }
                  upload->feed(to_payload(data, /*borrow_small=*/true));
                }
              } catch (...) {
                h->cancel();
                throw;
              }
            }
            ReqResult r = wait_or_cancel(slot, h);
            if (r.err) raise_error(r.err);
            return r.resp;
          },
          nb::arg("method"), nb::arg("scheme"), nb::arg("host"), nb::arg("port"), nb::arg("target"), nb::arg("headers"),
          nb::arg("body").none(), nb::arg("options"), nb::arg("connect_to") = std::vector<std::string>(),
          nb::sig(
              "def request_sync(self, method: str, scheme: str, host: str, port: int, target: str, headers: " WH_HEADERS
              ", body: " WH_BODY " | Upload | ForwardBody | None, options: RequestOptions, connect_to: "
              "collections.abc.Sequence[str] = ...) "
              "-> Response"))
      .def(
          "websocket",
          [](PoolPtr pool, const std::string& scheme, const std::string& host, uint16_t port, const std::string& target,
             nb::handle headers, const RequestOptions& o, wh::WsOptions ws, std::shared_ptr<Bridge> b, nb::handle fut,
             const std::vector<std::string>& connect_to, std::shared_ptr<wh::ForwardBody> forward) {
            auto req = build("GET", scheme, host, port, target, headers, nb::none(), o, connect_to);
            auto f = ref(fut);
            auto h = pool->websocket(std::move(req), ws, [b, f](wh::WsConnectResult r, wh::Error e) {
              b->post([f, r = std::move(r), e = std::move(e)] {
                settle(f->get(), [&] {
                  // Nobody awaits a cancelled connect: close the session it produced.
                  if (!e && r.ws && future_is_done(f->get())) {
                    r.ws->abort();
                    return;
                  }
                  if (r.response && r.response->status != 101)
                    return settle_error(f->get(), {}, [&] { return ws_result_to_py(r); });
                  settle_error(f->get(), e, [&] { return ws_result_to_py(r); });
                });
              });
            });
            if (forward) forward->bind(h);
            return h;
          },
          nb::arg("scheme"), nb::arg("host"), nb::arg("port"), nb::arg("target"), nb::arg("headers"),
          nb::arg("options"), nb::arg("ws_options"), nb::arg("bridge"), nb::arg("future"),
          nb::arg("connect_to") = std::vector<std::string>(), nb::arg("forward").none() = nb::none(),
          nb::sig("def websocket(self, scheme: str, host: str, port: int, target: str, headers: " WH_HEADERS
                  ", options: RequestOptions, ws_options: WsOptions, bridge: Bridge, future: " WH_FUTURE(
                      "tuple[WebSocket, Response, str, str]") ", connect_to: collections.abc.Sequence[str] = ..., "
                                                              "forward: ForwardBody | None = None) -> RequestHandle"),
          "``forward``: cancel the handshake when the peer of its exchange goes away.")
      .def(
          "websocket_sync",
          [](PoolPtr pool, const std::string& scheme, const std::string& host, uint16_t port, const std::string& target,
             nb::handle headers, const RequestOptions& o, wh::WsOptions ws, const std::vector<std::string>& connect_to,
             std::shared_ptr<wh::ForwardBody> forward) {
            auto req = build("GET", scheme, host, port, target, headers, nb::none(), o, connect_to);
            auto slot = std::make_shared<wh::SyncSlot<WsResult>>();
            auto h = pool->websocket(std::move(req), ws, [slot](wh::WsConnectResult r, wh::Error e) {
              slot->set(WsResult{std::move(r), std::move(e)});
            });
            if (forward) forward->bind(h);
            WsResult r;
            try {
              r = wait_or_cancel(slot, h);
            } catch (...) {  // a signal: nobody else ends a session that came just now, or comes yet
              h->discard();
              throw;
            }
            if (r.err && (!r.r.response || r.r.response->status == 101)) raise_error(r.err);
            return ws_result_to_py(r.r);
          },
          nb::arg("scheme"), nb::arg("host"), nb::arg("port"), nb::arg("target"), nb::arg("headers"),
          nb::arg("options"), nb::arg("ws_options"), nb::arg("connect_to") = std::vector<std::string>(),
          nb::arg("forward").none() = nb::none(),
          nb::sig("def websocket_sync(self, scheme: str, host: str, port: int, target: str, "
                  "headers: " WH_HEADERS ", options: RequestOptions, ws_options: WsOptions, "
                  "connect_to: collections.abc.Sequence[str] = ..., forward: ForwardBody | None = None) "
                  "-> tuple[WebSocket, Response, str, str]"))
      .def(
          "resolve",
          [](PoolPtr pool, const std::string& host, double timeout, std::shared_ptr<Bridge> b, nb::handle fut) {
            auto f = ref(fut);
            return pool->resolve(host, timeout, [b, f](wh::DnsAnswer a, wh::Error e) {
              post_settle(b, f, [a = std::move(a), e = std::move(e)](nb::handle fu) {
                settle_error(fu, e, [&] { return dns_answer_to_py(a); });
              });
            });
          },
          nb::arg("host"), nb::arg("timeout"), nb::arg("bridge"), nb::arg("future"),
          nb::sig("def resolve(self, host: str, timeout: float, bridge: Bridge, future: " WH_FUTURE(
              "tuple[list[str], int]") ") -> RequestHandle"),
          "Resolve ``host`` with the native resolver: ``(addresses, joined_age_ns)``.")
      .def(
          "resolve_sync",
          [](PoolPtr pool, const std::string& host, double timeout) {
            auto slot = std::make_shared<wh::SyncSlot<DnsResult>>();
            auto h = pool->resolve(host, timeout, [slot](wh::DnsAnswer a, wh::Error e) {
              slot->set(DnsResult{std::move(a), std::move(e)});
            });
            auto r = wait_or_cancel(slot, h);
            if (r.err) raise_error(r.err);
            return dns_answer_to_py(r.a);
          },
          nb::arg("host"), nb::arg("timeout"),
          nb::sig("def resolve_sync(self, host: str, timeout: float) -> tuple[list[str], int]"),
          "Blocking :meth:`resolve`.")
      .def("close", [](PoolPtr pool) { pool->close(); })
      .def("close_sync",
           [](PoolPtr pool) {
             // Waits until every connection was told to close (bounded wait).
             auto slot = std::make_shared<wh::SyncSlot<bool>>();
             pool->close([slot] { slot->set(true); });
             GilRelease r;
             slot->wait_for(std::chrono::seconds(5));
           })
      .def_prop_ro("connection_count", &wh::Pool::connection_count)
      .def_prop_ro("inflight", &wh::Pool::inflight)
      .def_prop_ro("load", &wh::Pool::load,
                   "Requests waiting for a response, plus 8 for each response that moves much data right now.")
      .def_prop_ro(
          "tight", [](const wh::Pool& p) { return p.slots().tight(); },
          "A connection limit is reached, by requests and idle connections together.")
      .def(
          "shortage",
          [](const wh::Pool& p, std::string scheme, std::string host, uint16_t port, bool alone) {
            wh::Origin o;
            o.scheme = std::move(scheme);
            o.host = std::move(host);
            o.port = port;
            return static_cast<int>(p.slots().shortage(o, alone));
          },
          nb::arg("scheme"), nb::arg("host"), nb::arg("port"), nb::arg("alone") = false,
          "A request for that origin now: 0 gets a connection that is there, 1 opens one, 2 closes an idle one "
          "for it (to another origin, or one it can't use), 3 waits for one, 4 waits and streamed responses "
          "have them all. Always 0 without limits. "
          "`alone`: it never shares a connection.")
      .def_prop_ro("origins", &wh::Pool::origin_count);

  nb::class_<wh::PoolShards>(m, "PoolShards", "The pools of a PoolGroup, one per I/O thread.")
      .def(
          "__init__",
          [](wh::PoolShards* s, std::vector<PoolPtr> pools) {
            if (pools.empty()) throw nb::value_error("no pools");
            new (s) wh::PoolShards(std::move(pools));
          },
          nb::arg("pools"))
      .def("pick", &wh::PoolShards::pick, nb::arg("spill"), nb::arg("limited"),
           "The index of the first pool if its load is below `spill`, else of the least loaded one. "
           "-1 if `limited` and a pool has reached a connection limit.")
      .def_prop_ro("waiting", &wh::PoolShards::waiting,
                   "Requests that wait for a connection and belong to no pool yet. For tests.")
      .def_prop_ro("queue_locks", &wh::PoolShards::queue_locks,
                   "How often the lock of their queue was taken: never while no limit is reached. For tests.");
}

}  // namespace whpy
