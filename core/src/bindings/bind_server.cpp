// Native server, request exchanges and the sync worker pool.
#include <condition_variable>
#include <deque>
#include <thread>

#include "bind_common.hpp"
#include "server/server.hpp"

namespace whpy {

namespace {

using ExPtr = std::shared_ptr<wh::Exchange>;

// Validate synchronously so user errors raise in the calling Python frame.
wh::Headers response_headers(nb::handle seq) {
  wh::Headers h = to_headers(seq);
  for (auto& [k, v] : h) {
    if (k != wh::kReasonField && !wh::is_token(k)) throw nb::value_error(("invalid header name: " + k).c_str());
    if (!wh::is_valid_field_value(v))
      throw nb::value_error(("header value contains CR, LF or NUL: " + k).c_str());
  }
  return h;
}

void check_status(int status) {
  if (status < 100 || status > 999) throw nb::value_error("status code must be in [100, 999]");
}

// Native threads running Python callables (sync handlers).
//
// GIL strategy (as in aiolibdatachannel's inbox): a worker takes the GIL
// once and keeps it while the queue has work, draining bursts without a
// GIL hand-off per job. More workers are woken only when needed:
//  * immediately, when queued jobs outnumber draining workers;
//  * by a supervisor thread, when the oldest queued job has waited longer
//    than `kStall` (the draining workers are probably blocked in I/O with
//    the GIL released). The supervisor only ticks while jobs are queued.
// CPU-bound bursts therefore stay on one thread (no GIL ping-pong), while
// blocking handlers still overlap.
class WorkerPool {
 public:
  using Job = std::function<void()>;  // runs with the GIL held
  static constexpr auto kStall = std::chrono::microseconds(1000);

  explicit WorkerPool(unsigned n) {
    if (n == 0) n = 1;
    for (unsigned i = 0; i < n; ++i) threads_.emplace_back([this] { run(); });
    if (n > 1) supervisor_ = std::thread([this] { supervise(); });
  }
  ~WorkerPool() { stop(); }

  void push(Job job) {
    bool wake, was_empty;
    {
      std::lock_guard lk(mu_);
      was_empty = q_.empty();
      q_.push_back(Entry{std::move(job), Clock::now()});
      wake = q_.size() > draining_ && idle_ > 0;
    }
    if (wake) cv_.notify_one();
    if (was_empty) sup_cv_.notify_one();
  }

  void stop() {
    {
      std::lock_guard lk(mu_);
      if (stopped_) return;
      stopped_ = true;
    }
    cv_.notify_all();
    sup_cv_.notify_all();
    auto self = std::this_thread::get_id();
    for (auto& t : threads_)
      if (t.joinable() && t.get_id() != self) t.join();
    if (supervisor_.joinable() && supervisor_.get_id() != self) supervisor_.join();
  }

 private:
  using Clock = std::chrono::steady_clock;
  struct Entry {
    Job job;
    Clock::time_point queued;
  };

  void run() {
    std::unique_lock lk(mu_);
    for (;;) {
      ++idle_;
      cv_.wait(lk, [&] { return stopped_ || !q_.empty(); });
      --idle_;
      if (q_.empty()) return;  // stopped and drained
      ++draining_;
      lk.unlock();
      if (!Py_IsInitialized()) return;
      {
        nb::gil_scoped_acquire g;
        for (;;) {
          Job job;
          {
            std::lock_guard l2(mu_);
            if (q_.empty()) break;
            job = std::move(q_.front().job);
            q_.pop_front();
          }
          job();  // destroyed under the GIL at the end of this scope
        }
      }
      lk.lock();
      --draining_;
    }
  }

  void supervise() {
    std::unique_lock lk(mu_);
    while (!stopped_) {
      if (q_.empty()) {
        sup_cv_.wait(lk, [&] { return stopped_ || !q_.empty(); });
        continue;
      }
      auto age = Clock::now() - q_.front().queued;
      if (age >= kStall) {
        if (idle_ > 0) cv_.notify_one();
        sup_cv_.wait_for(lk, kStall);
      } else {
        sup_cv_.wait_for(lk, kStall - age);
      }
    }
  }

  std::vector<std::thread> threads_;
  std::thread supervisor_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable sup_cv_;
  std::deque<Entry> q_;
  size_t draining_ = 0;
  size_t idle_ = 0;
  bool stopped_ = false;
};

// Server handler job: call the Python handler, answer 500 if it raises.
WorkerPool::Job handler_job(const PyRef& handler, ExPtr ex) {
  return [handler, ex = std::move(ex)] {
    try {
      handler->get()(nb::cast(ex));
    } catch (nb::python_error& e) {
      e.discard_as_unraisable("wirehawk sync handler");
      ex->respond(500, {}, wh::Payload::from_string("Internal Server Error"), nullptr);
    }
  };
}

class PyServer {
 public:
  PyServer(std::shared_ptr<wh::Engine> engine, wh::ServerConfig cfg, nb::object handler,
           std::shared_ptr<Bridge> bridge, unsigned workers)
      : bridge_(std::move(bridge)) {
    auto h = ref(handler);
    wh::RequestHandler native;
    if (bridge_) {
      auto b = bridge_;
      native = [b, h](ExPtr ex) {
        b->post([h, ex = std::move(ex)]() mutable { h->get()(nb::cast(std::move(ex))); });
      };
    } else {
      pool_ = std::make_shared<WorkerPool>(workers ? workers : 1);
      auto p = pool_;
      native = [p, h](ExPtr ex) { p->push(handler_job(h, std::move(ex))); };
    }
    srv_ = std::make_unique<wh::Server>(std::move(engine), std::move(cfg), std::move(native));
  }
  ~PyServer() {
    nb::gil_scoped_release r;
    if (pool_) pool_->stop();
  }

  uint16_t listen(const std::string& host, uint16_t port, std::shared_ptr<wh::TlsContext> tls, bool reuse_port,
                  int backlog, bool http3, std::shared_ptr<wh::TlsContext> quic_tls) {
    wh::ListenSpec spec;
    spec.host = host;
    spec.port = port;
    spec.tls = std::move(tls);
    spec.reuse_port = reuse_port;
    spec.backlog = backlog;
    spec.http3 = http3;
    spec.quic_tls = std::move(quic_tls);
    uint16_t bound = 0;
    wh::Error e;
    {
      nb::gil_scoped_release r;
      e = srv_->listen(spec, bound);
    }
    if (e) raise_error(e);
    return bound;
  }
  void start() { srv_->start(); }
  void stop(double grace, std::shared_ptr<Bridge> b, nb::handle fut) {
    auto f = ref(fut);
    srv_->stop(grace, [b, f] { b->post([f] { resolve(f->get(), nb::none()); }); });
  }
  void stop_sync(double grace) {
    auto slot = std::make_shared<wh::SyncSlot<bool>>();
    srv_->stop(grace, [slot] { slot->set(true); });
    wait_slot(slot);
    if (pool_) {
      nb::gil_scoped_release r;
      pool_->stop();
    }
  }
  size_t connection_count() { return srv_->connection_count(); }

 private:
  std::shared_ptr<Bridge> bridge_;
  std::shared_ptr<WorkerPool> pool_;
  std::unique_ptr<wh::Server> srv_;
};

// Generic async/sync helpers for Exchange::DoneCb operations.
template <class Op>
void op_async(std::shared_ptr<Bridge> b, nb::handle fut, Op&& op) {
  if (fut.is_none()) {
    op(wh::Exchange::DoneCb{});
    return;
  }
  auto f = ref(fut);
  op([b, f](wh::Error e) {
    b->post([f, e = std::move(e)] {
      if (e)
        reject(f->get(), e);
      else
        resolve(f->get(), nb::none());
    });
  });
}

template <class Op>
void op_sync(Op&& op) {
  auto slot = std::make_shared<wh::SyncSlot<wh::Error>>();
  op([slot](wh::Error e) { slot->set(std::move(e)); });
  wh::Error e = wait_slot(slot);
  if (e) raise_error(e);
}

nb::object chunk_to_py(const wh::Payload& p, bool eof) {
  if (eof) return nb::bytes("", 0);
  return nb::bytes(p.data, p.size);
}

}  // namespace

void init_server(nb::module_& m) {
  nb::class_<wh::ServerLimits>(m, "ServerLimits")
      .def(nb::init<>())
      .def_rw("max_request_line", &wh::ServerLimits::max_request_line)
      .def_rw("max_header_size", &wh::ServerLimits::max_header_size)
      .def_rw("max_headers", &wh::ServerLimits::max_headers)
      .def_rw("max_body_size", &wh::ServerLimits::max_body_size)
      .def_rw("inline_body_limit", &wh::ServerLimits::inline_body_limit)
      .def_rw("body_high_water", &wh::ServerLimits::body_high_water)
      .def_rw("max_connections", &wh::ServerLimits::max_connections);
  nb::class_<wh::ServerTimeouts>(m, "ServerTimeouts")
      .def(nb::init<>())
      .def_rw("keepalive", &wh::ServerTimeouts::keepalive)
      .def_rw("request_header", &wh::ServerTimeouts::request_header)
      .def_rw("body_read", &wh::ServerTimeouts::body_read)
      .def_rw("write", &wh::ServerTimeouts::write)
      .def_rw("tls_handshake", &wh::ServerTimeouts::tls_handshake);
  nb::class_<wh::Http1Settings>(m, "Http1Settings")
      .def(nb::init<>())
      .def_rw("enabled", &wh::Http1Settings::enabled)
      .def_rw("keepalive", &wh::Http1Settings::keepalive)
      .def_rw("max_pipelined", &wh::Http1Settings::max_pipelined);
  nb::class_<wh::Http2Settings>(m, "Http2Settings")
      .def(nb::init<>())
      .def_rw("enabled", &wh::Http2Settings::enabled)
      .def_rw("cleartext", &wh::Http2Settings::cleartext)
      .def_rw("max_concurrent_streams", &wh::Http2Settings::max_concurrent_streams)
      .def_rw("initial_window_size", &wh::Http2Settings::initial_window_size)
      .def_rw("connection_window_size", &wh::Http2Settings::connection_window_size)
      .def_rw("max_frame_size", &wh::Http2Settings::max_frame_size)
      .def_rw("max_header_list_size", &wh::Http2Settings::max_header_list_size)
      .def_rw("enable_connect_protocol", &wh::Http2Settings::enable_connect_protocol)
      .def_rw("max_rst_per_second", &wh::Http2Settings::max_rst_per_second);
  nb::class_<wh::Http3Settings>(m, "Http3Settings")
      .def(nb::init<>())
      .def_rw("enabled", &wh::Http3Settings::enabled)
      .def_rw("max_streams_bidi", &wh::Http3Settings::max_streams_bidi)
      .def_rw("idle_timeout", &wh::Http3Settings::idle_timeout)
      .def_rw("initial_max_data", &wh::Http3Settings::initial_max_data)
      .def_rw("initial_max_stream_data", &wh::Http3Settings::initial_max_stream_data)
      .def_rw("alt_svc_max_age", &wh::Http3Settings::alt_svc_max_age)
      .def_rw("enable_connect_protocol", &wh::Http3Settings::enable_connect_protocol);
  nb::class_<wh::ServerConfig>(m, "ServerConfig")
      .def(nb::init<>())
      .def_rw("limits", &wh::ServerConfig::limits)
      .def_rw("timeouts", &wh::ServerConfig::timeouts)
      .def_rw("http1", &wh::ServerConfig::http1)
      .def_rw("http2", &wh::ServerConfig::http2)
      .def_rw("http3", &wh::ServerConfig::http3)
      .def_rw("server_header", &wh::ServerConfig::server_header)
      .def_rw("date_header", &wh::ServerConfig::date_header)
      .def_rw("alt_svc", &wh::ServerConfig::alt_svc);

  nb::class_<WorkerPool>(m, "WorkerPool")
      .def(nb::init<unsigned>(), nb::arg("threads"))
      .def("submit", [](WorkerPool& p, nb::callable fn, nb::args args) {
        auto f = ref(fn);
        auto a = ref(args);
        p.push([f, a] {
          try {
            f->get()(*nb::borrow<nb::tuple>(a->get()));
          } catch (nb::python_error& e) {
            e.discard_as_unraisable("wirehawk worker");
          }
        });
      }, nb::arg("fn"), nb::arg("args"))
      .def("stop", [](WorkerPool& p) {
        nb::gil_scoped_release r;
        p.stop();
      });

  nb::class_<PyServer>(m, "Server")
      .def(nb::init<std::shared_ptr<wh::Engine>, wh::ServerConfig, nb::object, std::shared_ptr<Bridge>, unsigned>(),
           nb::arg("engine"), nb::arg("config"), nb::arg("handler"), nb::arg("bridge").none(),
           nb::arg("workers") = 0)
      .def("listen", &PyServer::listen, nb::arg("host"), nb::arg("port"), nb::arg("tls").none(),
           nb::arg("reuse_port") = false, nb::arg("backlog") = 1024, nb::arg("http3") = false,
           nb::arg("quic_tls").none() = nb::none())
      .def("start", &PyServer::start)
      .def("stop", &PyServer::stop, nb::arg("grace"), nb::arg("bridge"), nb::arg("future"))
      .def("stop_sync", &PyServer::stop_sync, nb::arg("grace"))
      .def_prop_ro("connection_count", &PyServer::connection_count);

  nb::class_<wh::Exchange>(m, "Exchange")
      .def_prop_ro("method", [](const wh::Exchange& e) { return e.head.method; })
      .def_prop_ro("target", [](const wh::Exchange& e) {
        return nb::steal<nb::str>(PyUnicode_DecodeLatin1(e.head.target.data(),
                                                         static_cast<Py_ssize_t>(e.head.target.size()), nullptr));
      })
      .def_prop_ro("scheme", [](const wh::Exchange& e) { return e.head.scheme; })
      .def_prop_ro("authority", [](const wh::Exchange& e) {
        return nb::steal<nb::str>(PyUnicode_DecodeLatin1(e.head.authority.data(),
                                                         static_cast<Py_ssize_t>(e.head.authority.size()), nullptr));
      })
      .def_prop_ro("protocol", [](const wh::Exchange& e) { return e.head.protocol; })
      .def_prop_ro("version", [](const wh::Exchange& e) { return e.http_version(); })
      .def_prop_ro("keep_alive", [](const wh::Exchange& e) { return e.head.keep_alive; })
      .def_prop_ro("upgrade", [](const wh::Exchange& e) { return e.head.upgrade; })
      .def_prop_ro("content_length", [](const wh::Exchange& e) { return e.head.content_length; })
      .def_prop_ro("headers", [](const wh::Exchange& e) { return headers_to_list(e.head.headers); })
      .def_prop_ro("body_complete", [](const wh::Exchange& e) { return e.body_complete; })
      .def("take_body", [](wh::Exchange& e) {
        // The inline body, handed out once (avoids keeping two copies).
        nb::bytes b(e.body.data(), e.body.size());
        std::string().swap(e.body);
        return b;
      })
      .def_prop_ro("remote", [](const wh::Exchange& e) { return nb::make_tuple(e.peer.address, e.peer.port); })
      .def_prop_ro("tls", [](const wh::Exchange& e) -> nb::object {
        if (!e.peer.tls) return nb::none();
        return nb::cast(*e.peer.tls);
      })
      .def("respond", [](ExPtr ex, int status, nb::handle headers, nb::handle body) {
        check_status(status);
        wh::Headers h = response_headers(headers);
        wh::Payload p = to_payload(body);
        ex->respond(status, std::move(h), std::move(p), nullptr);
      }, nb::arg("status"), nb::arg("headers"), nb::arg("body").none())
      .def("respond_sync", [](ExPtr ex, int status, nb::handle headers, nb::handle body) {
        check_status(status);
        wh::Headers h = response_headers(headers);
        wh::Payload p = to_payload(body);
        op_sync([&](wh::Exchange::DoneCb cb) { ex->respond(status, std::move(h), std::move(p), std::move(cb)); });
      })
      .def("start_response", [](ExPtr ex, int status, nb::handle headers, std::shared_ptr<Bridge> b, nb::handle fut) {
        check_status(status);
        wh::Headers h = response_headers(headers);
        op_async(b, fut, [&](wh::Exchange::DoneCb cb) { ex->start_response(status, std::move(h), std::move(cb)); });
      }, nb::arg("status"), nb::arg("headers"), nb::arg("bridge"), nb::arg("future").none())
      .def("start_response_sync", [](ExPtr ex, int status, nb::handle headers) {
        check_status(status);
        wh::Headers h = response_headers(headers);
        op_sync([&](wh::Exchange::DoneCb cb) { ex->start_response(status, std::move(h), std::move(cb)); });
      })
      .def("write", [](ExPtr ex, nb::handle data, std::shared_ptr<Bridge> b, nb::handle fut) {
        wh::Payload p = to_payload(data);
        op_async(b, fut, [&](wh::Exchange::DoneCb cb) { ex->write(std::move(p), std::move(cb)); });
      }, nb::arg("data"), nb::arg("bridge"), nb::arg("future").none())
      .def("write_sync", [](ExPtr ex, nb::handle data) {
        wh::Payload p = to_payload(data);
        op_sync([&](wh::Exchange::DoneCb cb) { ex->write(std::move(p), std::move(cb)); });
      })
      .def("finish", [](ExPtr ex, nb::handle trailers, std::shared_ptr<Bridge> b, nb::handle fut) {
        wh::Headers t = response_headers(trailers);
        op_async(b, fut, [&](wh::Exchange::DoneCb cb) { ex->finish(std::move(t), std::move(cb)); });
      }, nb::arg("trailers").none(), nb::arg("bridge"), nb::arg("future").none())
      .def("finish_sync", [](ExPtr ex, nb::handle trailers) {
        wh::Headers t = response_headers(trailers);
        op_sync([&](wh::Exchange::DoneCb cb) { ex->finish(std::move(t), std::move(cb)); });
      }, nb::arg("trailers").none())
      .def("read", [](ExPtr ex, std::shared_ptr<Bridge> b, nb::handle fut) {
        auto f = ref(fut);
        ex->read_body([b, f](wh::Payload p, bool eof, wh::Error e) {
          b->post([f, p = std::move(p), eof, e = std::move(e)] {
            if (e)
              reject(f->get(), e);
            else
              resolve(f->get(), chunk_to_py(p, eof));
          });
        });
      }, nb::arg("bridge"), nb::arg("future"))
      .def("read_sync", [](ExPtr ex) {
        struct R {
          wh::Payload p;
          bool eof = false;
          wh::Error e;
        };
        auto slot = std::make_shared<wh::SyncSlot<R>>();
        ex->read_body([slot](wh::Payload p, bool eof, wh::Error e) { slot->set(R{std::move(p), eof, std::move(e)}); });
        R r = wait_slot(slot);
        if (r.e) raise_error(r.e);
        return chunk_to_py(r.p, r.eof);
      })
      .def("accept_websocket", [](ExPtr ex, nb::handle headers, wh::WsOptions opts, std::shared_ptr<Bridge> b,
                                  nb::handle fut) {
        wh::Headers h = response_headers(headers);
        auto f = ref(fut);
        ex->accept_websocket(std::move(h), opts, [b, f](std::shared_ptr<wh::WebSocket> ws, wh::Error e) {
          b->post([f, ws = std::move(ws), e = std::move(e)] {
            if (e)
              reject(f->get(), e);
            else
              resolve(f->get(), nb::cast(ws));
          });
        });
      }, nb::arg("headers"), nb::arg("options"), nb::arg("bridge"), nb::arg("future"))
      .def("accept_websocket_sync", [](ExPtr ex, nb::handle headers, wh::WsOptions opts) {
        wh::Headers h = response_headers(headers);
        struct R {
          std::shared_ptr<wh::WebSocket> ws;
          wh::Error e;
        };
        auto slot = std::make_shared<wh::SyncSlot<R>>();
        ex->accept_websocket(std::move(h), opts,
                             [slot](std::shared_ptr<wh::WebSocket> ws, wh::Error e) { slot->set(R{std::move(ws), std::move(e)}); });
        R r = wait_slot(slot);
        if (r.e) raise_error(r.e);
        return r.ws;
      })
      .def("abort", [](ExPtr ex) { ex->abort(); });
}

}  // namespace whpy
