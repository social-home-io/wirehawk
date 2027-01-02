// Native server, request exchanges and the sync worker pool binding.
#include "bind_common.hpp"

#include <fcntl.h>
#include <nanobind/stl/optional.h>
#include <nanobind/stl/tuple.h>
#include <algorithm>
#include <memory>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>
#include "connector/host.hpp"
#include "gateway/cgi.hpp"
#include "gateway/response_head.hpp"
#include "memory_stream.hpp"
#include "net/kernel_tls.hpp"
#include "proxy/forward.hpp"
#include "server/file_send.hpp"
#include "server/find_file.hpp"
#include "server/forwarded.hpp"
#include "server/server.hpp"
#include "worker_pool.hpp"

namespace whpy {

namespace {

using ExPtr = std::shared_ptr<wh::Exchange>;

// Informational (1xx) responses cannot be sent through respond/start_response
// (101 is accept_websocket's), and the core would refuse them.
void check_status(int status) {
  if (status < 200 || status > 999) throw nb::value_error("status code must be in [200, 999]");
}

// The handler could not take the exchange: answer 500, or drop the
// connection/stream when a response is already under way. Thread-safe.
void fail_exchange(const ExPtr& ex) {
  if (!ex->try_claim_response()) {
    ex->abort();
    return;
  }
  ex->respond(500, {}, wh::Payload::from_string("Internal Server Error"), [ex](wh::Error e) {
    if (e) ex->abort();
  });
}

// Run the Python handler (GIL held) on one exchange; never leave the client
// without an answer when it raises.
void call_handler(const PyRef& handler, const ExPtr& ex, bool on_loop) {
  const char* const where = on_loop ? "wirehawk handler" : "wirehawk sync handler";
  try {
    nb::object arg = nb::cast(ex);  // not a temporary inside: that would be released without the GIL
    call_python([&] { handler->get()(arg); });
  } catch (nb::python_error& e) {
    fail_exchange(ex);
    // An event loop on a daemon thread serves on while the process exits. The worker pool is stopped then,
    // so every request fails: that is no news, and printing it at exit can make Python abort.
    if (on_loop && quiesced() && e.matches(make_exception(wh::Error::make(wh::ErrorKind::closed, "")).type())) return;
    write_unraisable(e, where);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    // A C++ exception (std::bad_alloc, a failed cast): report it; escaping
    // would terminate the process.
    report_native_exception(where);
    try {
      ex->abort();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  }
}

// Server handler job: call the Python handler, answer 500 if it raises.
WorkerPool::Job handler_job(PyRef handler, ExPtr ex) {
  return [handler = std::move(handler), ex = std::move(ex)] { call_handler(handler, ex, /*on_loop=*/false); };
}

// Owns an exchange on its way to the event loop. Destroyed without having
// been handed to the handler (the loop's bridge was closed, the process is
// exiting), it aborts the exchange instead of leaving the peer waiting.
struct PendingDispatch {
  explicit PendingDispatch(ExPtr e) : ex(std::move(e)) {}
  ~PendingDispatch() {
    if (!ex) return;
    try {
      ex->abort();
    } catch (...) {
    }
  }
  PendingDispatch(const PendingDispatch&) = delete;
  PendingDispatch& operator=(const PendingDispatch&) = delete;
  ExPtr ex;
};

// Tells the dispatcher of exchanges whose client went away (Exchange::on_disconnect), through the queue that
// also brings it the exchanges. One per server: an exchange only shares `state`, so that the I/O thread that
// drops it has nothing of Python's to release (which takes the GIL).
struct DisconnectHook {
  struct State {
    std::shared_ptr<wh::CompletionQueue> loop;  // of the bridge
    PyRef callback;
  };
  std::shared_ptr<const State> state;
};

class PyServer {
 public:
  PyServer(std::shared_ptr<wh::Engine> engine, wh::ServerConfig cfg, nb::object handler, std::shared_ptr<Bridge> bridge,
           unsigned workers, const DisconnectHook* on_disconnect, nb::object on_accept_failure,
           std::shared_ptr<Bridge> failure_bridge)
      : bridge_(std::move(bridge)),
        handler_(ref(handler)),
        on_accept_failure_(on_accept_failure.is_none() ? nullptr : ref(on_accept_failure)) {
    if (on_disconnect && !bridge_) throw nb::value_error("on_disconnect requires a bridge");
    if (!failure_bridge) failure_bridge = bridge_;
    if (on_accept_failure_) {
      if (!failure_bridge) throw nb::value_error("on_accept_failure requires a bridge");
      // Not on the I/O thread, as logging may block, nor on the threads of the handlers: they can all be busy
      // for long, just when connections pile up.
      cfg.on_accept_failure = [b = std::move(failure_bridge), failed = std::weak_ptr<PyHandle>(on_accept_failure_)](
                                  int code, uint64_t count) {
        auto fn = failed.lock();  // weak, as the handler below
        if (fn && !b->closed()) b->post([fn = std::move(fn), code, count] { fn->get()(code, count); });
      };
    }
    // Weak: a WebSocket or request that the application keeps holds the native
    // server, and that would hold the application, in a cycle that Python's
    // garbage collector can't see. This object goes when the server has stopped.
    std::weak_ptr<PyHandle> weak = handler_;
    wh::RequestHandler native;
    if (bridge_) {
      auto b = bridge_;
      auto gone = on_disconnect ? on_disconnect->state : nullptr;
      native = [b, weak, gone](ExPtr ex) {
        auto h = weak.lock();
        // The server object is gone, or its event loop was closed without stopping it.
        if (!h || b->closed()) return ex->abort();
        auto pd = std::make_shared<PendingDispatch>(ex);
        b->post([h = std::move(h), pd] {
          ExPtr e = std::move(pd->ex);
          call_handler(h, e, /*on_loop=*/true);
        });
        // Watched from here on, without another trip to this thread. After the post: the same queue
        // carries both, so the dispatcher knows the exchange before it hears that its client left.
        if (gone)
          ex->on_disconnect([gone](const ExPtr& lost) {
            if (gone->loop->closed()) return;
            gone->loop->push([gone, lost] { gone->callback->get()(nb::cast(lost)); });
          });
      };
    } else {
      check_running();
      pool_ = WorkerPool::create(workers ? workers : 1);
      register_pool(pool_);
      auto p = pool_;
      native = [p, weak, watch = cfg.watch_clients](ExPtr ex) {
        auto h = weak.lock();
        if (!h || !p->push(handler_job(std::move(h), ex))) return ex->abort();  // stopped: the job would never run
        if (watch) ex->disconnected();
      };
    }
    srv_ = std::make_unique<wh::Server>(std::move(engine), std::move(cfg), std::move(native));
  }
  ~PyServer() {
    GilRelease r;
    if (pool_) pool_->stop();
  }

  // The port, and the addresses the machine doesn't have.
  std::pair<uint16_t, std::vector<std::string>> listen(std::vector<std::string> addresses, uint16_t port,
                                                       std::shared_ptr<wh::TlsContext> tls, bool reuse_port,
                                                       int backlog, bool http3,
                                                       std::shared_ptr<wh::TlsContext> quic_tls, bool ipv6_only,
                                                       std::vector<int> udp_sockets) {
    wh::ListenSpec spec;
    spec.addresses = std::move(addresses);
    spec.ipv6_only = ipv6_only;
    spec.port = port;
    spec.tls = std::move(tls);
    spec.reuse_port = reuse_port;
    spec.backlog = backlog;
    spec.http3 = http3;
    spec.quic_tls = std::move(quic_tls);
    spec.udp_sockets = std::move(udp_sockets);
    uint16_t bound = 0;
    std::vector<std::string> skipped;
    wh::Error e;
    {
      GilRelease r;
      e = srv_->listen(spec, bound, &skipped);
    }
    if (e) raise_error(e);
    return {bound, std::move(skipped)};
  }
  void start() { srv_->start(); }
  void set_tls(const std::vector<std::pair<std::shared_ptr<wh::TlsContext>, std::shared_ptr<wh::TlsContext>>>& tls,
               std::vector<std::pair<uint32_t, std::shared_ptr<wh::TlsContext>>> adopted) {
    std::vector<wh::ListenerTls> contexts;
    contexts.reserve(tls.size());
    for (auto& [tcp, quic] : tls) contexts.push_back({tcp, quic});
    wh::Error e;
    {
      GilRelease r;
      e = srv_->set_tls(contexts, adopted);
      contexts.clear();
      adopted.clear();
    }
    if (e) raise_error(e);
  }
  void stop(double grace, std::shared_ptr<Bridge> b, nb::handle fut) {
    auto f = ref(fut);
    srv_->stop(grace, [b, f] { post_settle(b, f, [](nb::handle fu) { resolve(fu, nb::none()); }); });
  }
  void stop_sync(double grace) {
    auto slot = std::make_shared<wh::SyncSlot<bool>>();
    srv_->stop(grace, [slot] { slot->set(true); });
    wait_slot(slot);
    if (pool_) {
      GilRelease r;
      pool_->stop();
    }
  }
  size_t connection_count() { return srv_->connection_count(); }
  nb::tuple load() const {
    const auto& core = *srv_->core();
    const auto t = core.engine->serving();
    return nb::make_tuple(srv_->connection_count(), core.connections->count(), core.websockets->sessions(), t.active,
                          t.grown, t.shrunk, core.accept_failures.total());
  }
  const std::shared_ptr<wh::WebSocketLimit>& websockets() const { return srv_->core()->websockets; }
  std::shared_ptr<WorkerPool> workers() const { return pool_; }

  // Returns the listener's id, for close_unix_sync() of this server only. `listener` is Exchange.listener
  // of its requests: handed over before the socket accepts, so that the first request has it, and held by
  // the native listener, its connections and their exchanges, so that it outlives none of those that ask.
  uint32_t listen_unix(std::string path, unsigned mode, std::optional<uint32_t> group, int backlog,
                       nb::object listener) {
    wh::UnixListenSpec spec;
    spec.path = std::move(path);
    spec.mode = mode;
    spec.group = group ? static_cast<int64_t>(*group) : -1;
    spec.backlog = backlog;
    if (!listener.is_none()) spec.tag = ref(listener);
    uint32_t id = 0;
    wh::Error e;
    {
      GilRelease r;
      e = srv_->listen_unix(spec, id);
    }
    if (e) raise_error(e);
    return id;
  }
  bool close_unix_sync(uint32_t id, double grace) {
    auto slot = std::make_shared<wh::SyncSlot<bool>>();
    const bool found = srv_->close_unix(id, grace, [slot] { slot->set(true); });
    wait_slot(slot);
    return found;
  }

  // An adopted listener: `listener` is Exchange.listener of its requests, held as listen_unix() holds its own.
  uint32_t open_adopted(std::shared_ptr<wh::TlsContext> tls, nb::object listener) {
    wh::AdoptedListenSpec spec;
    spec.tls = std::move(tls);
    if (!listener.is_none()) spec.tag = ref(listener);
    uint32_t id = 0;
    wh::Error e;
    {
      GilRelease r;
      e = srv_->open_adopted(spec, id);
      spec = {};
    }
    if (e) raise_error(e);
    return id;
  }
  // `sock` is a socket.socket that the caller has checked. True: the server took its descriptor, and the
  // object is detached here, where no Python exception can come between the two. False: there is no such
  // listener (any more) and `sock` is as it was, as it is when this raises.
  static asio::ip::address peer_address(const std::string& address) {
    asio::error_code ec;
    const auto peer = asio::ip::make_address(address, ec);
    if (ec || peer.is_unspecified()) throw nb::value_error(("not the IP address of a peer: " + address).c_str());
    return peer;
  }
  bool adopt(uint32_t id, nb::object sock, const std::string& address) {
    const auto peer = peer_address(address);
    const int fd = nb::cast<int>(sock.attr("fileno")());
    if (fd < 0) throw nb::value_error("the socket is closed");
    wh::Adopted result;
    {
      GilRelease r;
      result = srv_->adopt(id, fd, wh::tcp::endpoint(peer, 0));
    }
    if (!wh::took_descriptor(result)) return false;
    sock.attr("detach")();
    return true;
  }
  // The running event loop as an I/O thread of this server's engine, for adopt_loop_stream().
  nb::object stream_loop(std::shared_ptr<Bridge> bridge, nb::object call_soon, nb::object call_later,
                         nb::object call_soon_threadsafe) {
    return make_stream_loop(srv_->core(), std::move(bridge), call_soon, call_later, call_soon_threadsafe);
  }
  nb::object adopt_loop_stream(uint32_t id, const std::string& address, nb::object loop, nb::object write,
                               nb::object pause_reading, nb::object resume_reading, nb::object close,
                               nb::object abort) {
    return whpy::adopt_loop_stream(*srv_, id, peer_address(address), loop, write, pause_reading, resume_reading, close,
                                   abort);
  }
  nb::object adopt_blocking_stream(uint32_t id, const std::string& address) {
    return whpy::adopt_blocking_stream(*srv_, id, peer_address(address));
  }
  // What a connector plugin attaches to (wirehawk/connector.h, section 2): the capsule owns the ref, which
  // names the listener without keeping it or the server alive.
  nb::object connector_host(uint32_t id) {
#if WH_CONNECTOR_HOST
    auto listener = wh::connector::make_listener(srv_->core(), id);
    nb::capsule made(&listener->ref, WH_CONNECTOR_CAPSULE, [](void* ref) noexcept {
      delete static_cast<wh::connector::Listener*>(static_cast<wh_connector_ref*>(ref)->listener);
    });
    static_cast<void>(listener.release());
    return made;
#else
    (void)id;
    throw std::runtime_error("this build of wirehawk has no connector host: the interface is for 64-bit platforms");
#endif
  }
  bool close_adopted_sync(uint32_t id, double grace) {
    auto slot = std::make_shared<wh::SyncSlot<bool>>();
    const bool found = srv_->close_adopted(id, grace, [slot] { slot->set(true); });
    wait_slot(slot);
    return found;
  }

 private:
  std::shared_ptr<Bridge> bridge_;
  PyRef handler_;
  PyRef on_accept_failure_;  // may be null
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
    post_settle(b, f, [e = std::move(e)](nb::handle fu) { settle_error(fu, e, [] { return nb::none(); }); });
  });
}

// Claims the response for this caller; only then does its write timeout count.
bool claim_response(wh::Exchange& ex, std::optional<double> write_timeout) {
  if (!ex.try_claim_response()) return false;
  ex.release_websocket();
  if (write_timeout) ex.set_write_timeout(*write_timeout);
  return true;
}

template <class Op>
void op_sync(Op&& op) {
  auto slot = std::make_shared<wh::SyncSlot<wh::Error>>();
  op([slot](wh::Error e) { slot->set(std::move(e)); });
  wh::Error e = wait_slot(slot);
  if (e) raise_error(e);
}

// Part of a file to send; `body` is gone once a response took it.
struct FileRange {
  std::shared_ptr<wh::FileBody> body;
  std::unique_ptr<wh::FileParts> parts{};  // null: the range is the whole body
  // The response with it as its body.
  void respond(wh::Exchange& ex, int status, wh::Headers h, std::shared_ptr<wh::FileBody> f,
               wh::Exchange::DoneCb done) {
    if (parts)
      ex.respond_file_parts(status, std::move(h), std::move(f), std::move(*parts), std::move(done));
    else
      ex.respond_file(status, std::move(h), std::move(f), std::move(done));
  }
  std::shared_ptr<wh::FileBody> take() {
    if (!body) throw nb::value_error("the file range was sent already");
    return std::exchange(body, nullptr);
  }
  // Takes the descriptor, unless it throws.
  static FileRange of(wh::Fd& file, int64_t offset, int64_t length, size_t chunk) {
    if (offset < 0 || length < 0 || chunk == 0) throw nb::value_error("invalid file range or chunk size");
    FileRange r{std::make_shared<wh::FileBody>(file.get(), offset, static_cast<uint64_t>(length), chunk)};
    file.release();
    return r;
  }
};

struct FoundFile {
  mode_t mode;
  int64_t size, mtime, mtime_ns;
  bool is_index;
  int variant;
  std::optional<Content> content;
  wh::Fd file;
};

// A call of wh::find_file(): run() without the GIL, then result() with it.
class FileQuery {
 public:
  FileQuery(const nb::bytes& r, const nb::bytes& p, const std::optional<nb::bytes>& i, int64_t max,
            std::vector<std::string> variants)
      : root_(r.c_str(), r.size()), path_(p.c_str(), p.size()), variants_(std::move(variants)), max_read_(max) {
    if (i) index_.emplace(i->c_str(), i->size());
  }
  void run() noexcept {
    try {
      found_ = wh::find_file(root_, path_, index_, max_read_, variants_);
    } catch (const std::system_error& e) {
      error_ = e.code().value();
    } catch (const std::bad_alloc&) {
      error_ = ENOMEM;
    }
  }
  std::optional<FoundFile> result();

 private:
  const std::string root_, path_;
  std::optional<std::string> index_;
  const std::vector<std::string> variants_;
  const int64_t max_read_;
  std::optional<wh::FoundFile> found_;
  int error_ = 0;
};

std::optional<FoundFile> FileQuery::result() {
  if (error_) {
    errno = error_;
    PyErr_SetFromErrno(PyExc_OSError);
    throw nb::python_error();
  }
  auto& f = found_;
  if (!f) return std::nullopt;
  std::optional<Content> content;
  if (f->content) {
    std::shared_ptr<const char[]> data = std::move(f->content);
    auto& p = content.emplace().data;
    p.data = data.get();
    p.size = static_cast<size_t>(f->size);
    p.owner = std::move(data);
  }
  return FoundFile{f->mode,     f->size,    f->mtime,           f->mtime_ns,
                   f->is_index, f->variant, std::move(content), std::move(f->file)};
}

nb::bytes chunk_to_py(const wh::Payload& p, bool eof) {
  if (eof) return nb::bytes("", 0);
  return nb::bytes(p.data, p.size);
}

}  // namespace

void init_server(nb::module_& m) {
  m.def(
      "check_response_head",
      [](int status, nb::handle headers) {
        check_status(status);
        response_headers(headers);
      },
      nb::arg("status"), nb::arg("headers"),
      nb::sig("def check_response_head(status: int, headers: " WH_HEADERS ") -> None"),
      "Raise the ValueError with which an exchange refuses this head (for mocked requests).");
  m.def(
      "cgi_variables",
      [](nb::dict into, size_t prefix, const std::string& scheme, const std::string& method, const std::string& target,
         const std::string& version, const std::string& authority, const std::tuple<std::string, uint16_t>& remote,
         const std::tuple<std::string, uint16_t>& local, nb::handle headers) {
        const wh::Headers fields = to_headers(headers);
        cgi_variables({.method = method,
                       .target = target,
                       .version = version,
                       .authority = authority,
                       .remote_address = std::get<0>(remote),
                       .remote_port = std::get<1>(remote),
                       .local_address = std::get<0>(local),
                       .local_port = std::get<1>(local),
                       .headers = fields},
                      std::move(into), prefix, scheme);
      },
      nb::arg("into"), nb::arg("prefix"), nb::arg("scheme"), nb::arg("method"), nb::arg("target"), nb::arg("version"),
      nb::arg("authority"), nb::arg("remote"), nb::arg("local"), nb::arg("headers"),
      nb::sig("def cgi_variables(into: dict[str, typing.Any], prefix: int, scheme: str, method: str, target: str, "
              "version: str, authority: str, remote: tuple[str, int], local: tuple[str, int], headers: " WH_HEADERS
              ") -> None"),
      "Exchange.cgi_variables() without an exchange (for mocked requests).");
  nb::class_<wh::ServerLimits>(m, "ServerLimits")
      .def(nb::init<>())
      .def_rw("max_request_line", &wh::ServerLimits::max_request_line)
      .def_rw("max_header_size", &wh::ServerLimits::max_header_size)
      .def_rw("max_headers", &wh::ServerLimits::max_headers)
      .def_rw("max_body_size", &wh::ServerLimits::max_body_size)
      .def_rw("inline_body_limit", &wh::ServerLimits::inline_body_limit)
      .def_rw("body_high_water", &wh::ServerLimits::body_high_water)
      .def_rw("max_connections", &wh::ServerLimits::max_connections)
      .def_rw("max_connections_per_client", &wh::ServerLimits::max_connections_per_client)
      .def_rw("max_websockets", &wh::ServerLimits::max_websockets)
      .def_rw("client_ipv6_prefix", &wh::ServerLimits::client_ipv6_prefix)
      .def_rw("exempt_clients", &wh::ServerLimits::exempt_clients);
  nb::class_<wh::ServerTimeouts>(m, "ServerTimeouts")
      .def(nb::init<>())
      .def_rw("keepalive", &wh::ServerTimeouts::keepalive)
      .def_rw("request_header", &wh::ServerTimeouts::request_header)
      .def_rw("body_read", &wh::ServerTimeouts::body_read)
      .def_rw("body_total", &wh::ServerTimeouts::body_total)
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
      .def_rw("alt_svc_port", &wh::Http3Settings::alt_svc_port)
      .def_rw("enable_connect_protocol", &wh::Http3Settings::enable_connect_protocol);
  nb::class_<wh::HostList>(
      m, "HostList", "The hosts of ServerConfig.allowed_hosts, normalized as in there; \"[*]\" is every IP address.")
      .def(nb::init<std::vector<std::string>>(), nb::arg("hosts"))
      .def(
          "allows", [](const wh::HostList& h, const std::string& authority) { return h.allows(authority); },
          nb::arg("authority"), "Whether a request with this authority (Host, :authority) names one of them.");
  nb::class_<wh::RefusalCounter>(m, "RefusalCounter",
                                 "Counts per reason and client what the server refuses before a handler runs. The "
                                 "reasons are the values of wirehawk.web.RefusalReason.")
      .def(nb::init<size_t, unsigned, std::vector<std::string>>(), nb::arg("max_groups"), nb::arg("client_ipv6_prefix"),
           nb::arg("trusted_proxies"))
      .def(
          "count",
          [](wh::RefusalCounter& c, const std::string& reason, const std::string& client) {
            const auto r = wh::refusal_of(reason);
            if (!r) throw nb::value_error("unknown refusal reason");
            c.count(*r, client);
          },
          nb::arg("reason"), nb::arg("client"), "Count one refusal of `client`, an IP address.")
      .def(
          "take",
          [](wh::RefusalCounter& c) {
            nb::list out;
            for (const auto& g : c.take()) {
              nb::object client = nb::none();
              if (g.client)
                client = nb::bytes(reinterpret_cast<const char*>(g.client->bytes.data()), g.client->v4 ? 4 : 16);
              // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage): a literal, null-terminated
              const char* reason = wh::kRefusalNames[static_cast<size_t>(g.reason)].data();
              out.append(nb::make_tuple(nb::str(reason), client, g.count));
            }
            return out;
          },
          nb::sig("def take(self) -> list[tuple[str, bytes | None, int]]"),
          "(reason, client, count) of what was counted since the last call. The client is the packed address, of an "
          "IPv6 network the first one. None: unknown, a trusted proxy, or past `max_groups`.");
  nb::class_<wh::ServerConfig>(m, "ServerConfig")
      .def(nb::init<>())
      .def_rw("limits", &wh::ServerConfig::limits)
      .def_rw("timeouts", &wh::ServerConfig::timeouts)
      .def_rw("http1", &wh::ServerConfig::http1)
      .def_rw("http2", &wh::ServerConfig::http2)
      .def_rw("http3", &wh::ServerConfig::http3)
      .def_rw("server_header", &wh::ServerConfig::server_header)
      .def_rw("date_header", &wh::ServerConfig::date_header)
      .def_rw("file_threads", &wh::ServerConfig::file_threads)
      .def_prop_rw(
          "allowed_hosts", [](const wh::ServerConfig& c) { return c.allowed_hosts.hosts(); },
          [](wh::ServerConfig& c, std::vector<std::string> hosts) { c.allowed_hosts = wh::HostList(std::move(hosts)); })
      .def_rw("kernel_tls_min_file", &wh::ServerConfig::kernel_tls_min_file)
      .def_rw("error_headers", &wh::ServerConfig::error_headers)
      .def_rw("refusals", &wh::ServerConfig::refusals, nb::arg().none(),
              nb::for_getter(nb::sig("def refusals(self, /) -> RefusalCounter | None")))
      .def_rw("watch_clients", &wh::ServerConfig::watch_clients,
              "Without a bridge: whether every exchange is watched from its dispatch on, so that the first read of "
              "`Exchange.disconnected` tells. (With one, `on_disconnect` does that.)");

  m.def("kernel_tls_available", &wh::kernel_tls_available,
        "Whether this system has kernel TLS: Linux with its `tls` module loaded.");

  nb::class_<FileRange>(m, "FileRange", "Part of a file for Exchange.respond_file(). The constructor duplicates `fd`.")
      .def(
          "__init__",
          [](FileRange* self, int fd, int64_t offset, int64_t length, size_t chunk) {
            wh::Fd own(::fcntl(fd, F_DUPFD_CLOEXEC, 0));
            if (!own) {
              PyErr_SetFromErrno(PyExc_OSError);
              throw nb::python_error();
            }
            new (self) FileRange(FileRange::of(own, offset, length, chunk));
          },
          nb::arg("fd"), nb::arg("offset"), nb::arg("length"), nb::arg("chunk_size"))
      .def(
          "split",
          [](FileRange& self, const std::vector<std::tuple<nb::bytes, int64_t, int64_t>>& parts, nb::bytes end) {
            auto all = std::make_unique<wh::FileParts>();
            for (const auto& [head, offset, length] : parts) {
              if (offset < 0 || length <= 0) throw nb::value_error("invalid part of a file");
              all->parts.push_back({{head.c_str(), head.size()}, offset, static_cast<uint64_t>(length)});
            }
            if (all->parts.empty()) throw nb::value_error("no part of the file");
            all->end.assign(end.c_str(), end.size());
            self.parts = std::move(all);
          },
          nb::arg("parts"), nb::arg("end"),
          "Send these parts of the file instead: (what goes before it, offset, length), and `end` after the last one.");

  nb::class_<Content>(m, "Content", "What a native thread read of a file. Exchange.respond() sends it without a copy.")
      .def("__len__", [](const Content& c) { return c.data.size; })
      .def("__bytes__", [](const Content& c) { return to_bytes(c.data.view()); })
      .def(
          "part",
          [](const Content& c, size_t offset, size_t length) {
            if (offset > c.data.size || length > c.data.size - offset)
              throw nb::value_error("not a part of the content");
            Content part = c;
            part.data.data += offset;
            part.data.size = length;
            return part;
          },
          nb::arg("offset"), nb::arg("length"), "A part of it, which shares the memory.");
  nb::class_<FoundFile>(m, "FoundFile", "What find_file() found, with the names of os.stat_result.")
      .def_ro("st_mode", &FoundFile::mode)
      .def_ro("st_size", &FoundFile::size)
      .def_prop_ro(
          "st_mtime_ns",
          [](const FoundFile& f) {  // after the year 2262 it needs more than 64 bits
            return nb::int_(f.mtime) * nb::int_(1'000'000'000) + nb::int_(f.mtime_ns);
          },
          nb::sig("def st_mtime_ns(self) -> int"))
      .def_ro("is_index", &FoundFile::is_index, "The path is a directory, and this its index file.")
      .def_ro("variant", &FoundFile::variant, "Which of the `variants` it is; -1: the file itself.")
      .def_ro("content", &FoundFile::content, "The whole file, or None if it was not read.")
      .def(
          "detach",
          [](FoundFile& f) -> std::optional<int> {
            if (!f.file) return std::nullopt;
            return f.file.release();
          },
          "The descriptor of a file that is too large to be read, once: the caller closes it. None: it isn't open.")
      .def_prop_ro("is_open", [](const FoundFile& f) { return static_cast<bool>(f.file); })
      .def(
          "close",
          [](FoundFile& f) {
            wh::Fd file(std::move(f.file));
            GilRelease release;  // it may block
            file = wh::Fd();
          },
          "Close the file if it is still open.")
      .def(
          "range",
          [](FoundFile& f, int64_t offset, int64_t length, size_t chunk) {
            if (!f.file) throw nb::value_error("the file is not open");
            return FileRange::of(f.file, offset, length, chunk);
          },
          nb::arg("offset"), nb::arg("length"), nb::arg("chunk_size"),
          "Part of the open file for Exchange.respond_file(), which takes its descriptor.");
  m.def(
      "find_file",
      [](nb::bytes root, nb::bytes path, std::optional<nb::bytes> index, int64_t max_read,
         std::vector<std::string> variants) {
        FileQuery q(root, path, index, max_read, std::move(variants));
        {
          GilRelease release;
          q.run();
        }
        return q.result();
      },
      nb::arg("root"), nb::arg("path"), nb::arg("index").none(), nb::arg("max_read"),
      nb::arg("variants") = std::vector<std::string>(),
      "The regular file `path` below the directory `root` (`index`: if that is a directory, this one in it), without "
      "following symlinks. Its content comes with it if it has at most `max_read` bytes; a larger one is open (-1: "
      "neither). The first file next to it with one of the suffixes `variants` takes its place. Blocks.");
  m.def("_openat2", &wh::openat2_for_tests, nb::arg("state").none() = nb::none(),
        "For the tests only: how find_file() uses openat2(), and set that. None: this build doesn't have it.");

  nb::class_<wh::FileWorkers>(m, "FileWorkers", "Threads for file system calls, without the GIL. Started on demand.")
      .def(nb::init<unsigned>(), nb::arg("threads"))
      .def(
          "find_file",
          [](wh::FileWorkers& w, nb::bytes root, nb::bytes path, std::optional<nb::bytes> index, int64_t max_read,
             std::shared_ptr<Bridge> b, nb::handle fut, std::vector<std::string> variants) {
            auto q = std::make_shared<FileQuery>(root, path, index, max_read, std::move(variants));
            // The thread hands `f` on, and doesn't hold `b`: to release one of them it would have to wait for the GIL.
            bool queued = w.post([q = std::move(q), done = b->queue(), f = ref(fut)]() mutable {
              q->run();
              done->push([q = std::move(q), f = std::move(f)] {
                settle(f->get(), [&] { resolve(f->get(), nb::cast(q->result())); });
              });
            });
            if (!queued) throw std::runtime_error("no thread for file operations");
          },
          nb::arg("root"), nb::arg("path"), nb::arg("index").none(), nb::arg("max_read"), nb::arg("bridge"),
          nb::arg("future"), nb::arg("variants") = std::vector<std::string>(),
          nb::sig("def find_file(self, root: bytes, path: bytes, index: bytes | None, max_read: int, bridge: Bridge, "
                  "future: " WH_FUTURE("FoundFile | None") ", variants: collections.abc.Sequence[str] = ()) -> None"));

  // Held by shared_ptr so the exit hook can reach (and outlive) live pools.
  nb::class_<WorkerPool>(m, "WorkerPool")
      .def(nb::new_([](unsigned threads) {
             check_running();
             auto p = WorkerPool::create(threads);
             register_pool(p);
             return p;
           }),
           nb::arg("threads"))
      .def(
          "submit",
          [](WorkerPool& p, nb::callable fn, nb::args args) {
            auto f = ref(fn);
            auto a = ref(args);
            bool queued = p.push([f, a] {
              try {
                auto call_args = nb::borrow<nb::tuple>(a->get());
                call_python([&] { f->get()(*call_args); });
              } catch (nb::python_error& e) {
                write_unraisable(e, "wirehawk worker");
              }
              WH_RETHROW_FORCED_UNWIND
              catch (...) {
                report_native_exception("wirehawk worker");
              }
            });
            // A stopped pool never runs the job: tell the caller (the dispatcher
            // then fails the exchange) instead of dropping it silently.
            if (!queued) raise_error(wh::Error::make(wh::ErrorKind::closed, "worker pool is stopped"));
          },
          nb::arg("fn"), nb::arg("args"),
          nb::sig("def submit(self, fn: collections.abc.Callable[..., object], /, *args: object) -> None"))
      .def(
          "load",
          [](WorkerPool& p) {
            const auto l = p.load();
            return nb::make_tuple(l.threads, l.busy, l.queued, l.waited, l.taken);
          },
          nb::sig("def load(self) -> tuple[int, int, int, float, int]"),
          "Its threads, those that are at a job, the jobs that wait for one, the seconds that the oldest of them "
          "has waited for, and how many got a thread since the start.")
      .def("stop", [](WorkerPool& p) {
        GilRelease r;
        p.stop();
      });

  nb::class_<DisconnectHook>(m, "DisconnectHook",
                             "Calls `callback(exchange)` on the bridge's loop when the client of an exchange went "
                             "away before its response was handed over (Server(on_disconnect=...)). The callback "
                             "must not refer to the server: Python's garbage collector can't see through this.")
      .def(
          "__init__",
          [](DisconnectHook* self, const Bridge& bridge, nb::callable callback) {
            new (self) DisconnectHook{
                std::make_shared<DisconnectHook::State>(DisconnectHook::State{bridge.queue(), ref(callback)})};
          },
          nb::arg("bridge"), nb::arg("callback"),
          nb::sig(
              "def __init__(self, bridge: Bridge, callback: collections.abc.Callable[[Exchange], object]) -> None"));

  nb::class_<PyServer>(m, "Server")
      .def(nb::init<std::shared_ptr<wh::Engine>, wh::ServerConfig, nb::object, std::shared_ptr<Bridge>, unsigned,
                    const DisconnectHook*, nb::object, std::shared_ptr<Bridge>>(),
           nb::arg("engine"), nb::arg("config"), nb::arg("handler"), nb::arg("bridge").none(), nb::arg("workers") = 0,
           nb::arg("on_disconnect").none() = nb::none(), nb::arg("on_accept_failure") = nb::none(),
           nb::arg("failure_bridge").none() = nb::none(),
           nb::sig("def __init__(self, engine: Engine, config: ServerConfig, "
                   "handler: collections.abc.Callable[[Exchange], object], bridge: Bridge | None, "
                   "workers: int = 0, on_disconnect: DisconnectHook | None = None, "
                   "on_accept_failure: collections.abc.Callable[[int, int], object] | None = None, "
                   "failure_bridge: Bridge | None = None) -> None"),
           "With `on_disconnect` (and a bridge), every exchange is watched from its dispatch on. "
           "`on_accept_failure(errno, count)` hears of connections that could not be accepted, at most once a "
           "minute, on the loop of `failure_bridge` (by default `bridge`; one of them is needed): `count` is how many "
           "there were since it was called last.")
      .def("listen", &PyServer::listen, nb::arg("addresses"), nb::arg("port"), nb::arg("tls").none(),
           nb::arg("reuse_port") = false, nb::arg("backlog") = 1024, nb::arg("http3") = false,
           nb::arg("quic_tls").none() = nb::none(), nb::arg("ipv6_only") = false,
           nb::arg("udp_sockets") = std::vector<int>{},
           nb::sig("def listen(self, addresses: collections.abc.Sequence[str], port: int, tls: TlsContext | None, "
                   "reuse_port: bool = False, backlog: int = 1024, http3: bool = False, "
                   "quic_tls: TlsContext | None = None, ipv6_only: bool = False, "
                   "udp_sockets: collections.abc.Sequence[int] = ()) -> tuple[int, list[str]]"),
           "Returns the port and the addresses the machine doesn't have. `udp_sockets`, for `http3`: per address the "
           "descriptor of a UDP socket that is bound to it already, of which a duplicate is used, or -1.")
      .def("start", &PyServer::start)
      .def("set_tls", &PyServer::set_tls, nb::arg("contexts"),
           nb::arg("adopted") = std::vector<std::pair<uint32_t, std::shared_ptr<wh::TlsContext>>>{},
           nb::sig("def set_tls(self, contexts: collections.abc.Sequence[tuple[TlsContext | None, "
                   "TlsContext | None]], adopted: collections.abc.Sequence[tuple[int, TlsContext | None]] = ()) "
                   "-> None"),
           "New TLS contexts for new connections, all or nothing: one pair (TCP, QUIC) per listen() call, and "
           "those of adopted listeners by their id.")
      .def("stop", &PyServer::stop, nb::arg("grace"), nb::arg("bridge"), nb::arg("future"),
           nb::sig("def stop(self, grace: float, bridge: Bridge, future: " WH_FUTURE("None") ") -> None"))
      .def("stop_sync", &PyServer::stop_sync, nb::arg("grace"))
      .def_prop_ro("connection_count", &PyServer::connection_count)
      .def("load", &PyServer::load, nb::sig("def load(self) -> tuple[int, int, int, int, int, int, int]"),
           "What it is doing now: connections that it serves, those that count against max_connections (0 without "
           "that limit), open WebSockets; and of its engine the I/O threads that serve, how often one was added "
           "and how often one was taken away; and how often it could not accept a connection.")
      .def_prop_ro("websockets", &PyServer::websockets, "Counts the open WebSockets, also without a limit.")
      .def_prop_ro("workers", &PyServer::workers, nb::sig("def workers(self) -> WorkerPool | None"),
                   "The threads that run the handler; ``None`` with a bridge.")
      .def("listen_unix", &PyServer::listen_unix, nb::arg("path"), nb::arg("mode") = 0600,
           nb::arg("group") = nb::none(), nb::arg("backlog") = 1024, nb::arg("listener") = nb::none(),
           "Listen on a Unix domain socket, also on a running server. `listener` is Exchange.listener of its "
           "requests, from the first one on. Returns the id for close_unix_sync().")
      .def("close_unix_sync", &PyServer::close_unix_sync, nb::arg("listener"), nb::arg("grace"),
           "Close one Unix listener and wait until its connections are gone (force-closed after `grace` "
           "seconds). False: no such listener.")
      .def("open_adopted", &PyServer::open_adopted, nb::arg("tls").none(), nb::arg("listener") = nb::none(),
           nb::sig("def open_adopted(self, tls: TlsContext | None, listener: object | None = None) -> int"),
           "Open a listener without a socket, for adopt(), also on a running server. `tls`: the server ends "
           "TLS on its connections. `listener` is Exchange.listener of its requests. Returns the id for adopt() "
           "and close_adopted_sync().")
      .def("adopt", &PyServer::adopt, nb::arg("listener"), nb::arg("sock"), nb::arg("address"),
           nb::sig("def adopt(self, listener: int, sock: socket.socket, address: str) -> bool"),
           "Serve the connected stream socket `sock` as a connection of the adopted listener whose peer is "
           "`address`, an IP address. True: the server owns the descriptor and `sock` is detached. False: no "
           "such listener; `sock` is untouched, as it is when this raises (ValueError for the address).")
      .def("stream_loop", &PyServer::stream_loop, nb::arg("bridge"), nb::arg("call_soon"), nb::arg("call_later"),
           nb::arg("call_soon_threadsafe"),
           nb::sig("def stream_loop(self, bridge: Bridge, call_soon: collections.abc.Callable[..., object], "
                   "call_later: collections.abc.Callable[..., object], call_soon_threadsafe: "
                   "collections.abc.Callable[..., object]) -> StreamLoop"),
           "On the thread of a running event loop: that loop as an I/O thread of the server's engine, on which "
           "adopt_loop_stream() serves connections. `bridge`: the loop's.")
      .def("adopt_loop_stream", &PyServer::adopt_loop_stream, nb::arg("listener"), nb::arg("address"), nb::arg("loop"),
           nb::arg("write"), nb::arg("pause_reading"), nb::arg("resume_reading"), nb::arg("close"), nb::arg("abort"),
           nb::sig("def adopt_loop_stream(self, listener: int, address: str, loop: StreamLoop, write: "
                   "collections.abc.Callable[[bytes], object], pause_reading: collections.abc.Callable[[], object], "
                   "resume_reading: collections.abc.Callable[[], object], close: collections.abc.Callable[[], "
                   "object], abort: collections.abc.Callable[[], object]) -> LoopStream | bool | None"),
           "A connection of an adopted listener without a socket, served on the thread of `loop`: feed the "
           "result; the callables (an asyncio transport's methods) get its output. False: no such listener. "
           "None: a connection limit refused it.")
      .def("adopt_blocking_stream", &PyServer::adopt_blocking_stream, nb::arg("listener"), nb::arg("address"),
           nb::sig("def adopt_blocking_stream(self, listener: int, address: str) -> BlockingStream | bool | None"),
           "A connection of an adopted listener without a socket, served on an I/O thread: read() and write() "
           "the result. False: no such listener. None: a connection limit refused it.")
      .def("connector_host", &PyServer::connector_host, nb::arg("listener"),
           nb::sig("def connector_host(self, listener: int) -> object"),
           "A capsule named 'wirehawk.connector.v1' for a connector plugin to attach to the adopted listener: "
           "a wh_connector_ref of wirehawk/connector.h.")
      .def("close_adopted_sync", &PyServer::close_adopted_sync, nb::arg("listener"), nb::arg("grace"),
           "Close one adopted listener and wait until its connections are gone (force-closed after `grace` "
           "seconds). False: no such listener.");

  nb::class_<wh::Exchange>(m, "Exchange")
      .def_prop_ro("method", [](const wh::Exchange& e) { return e.head.method; })
      .def_prop_ro("target",
                   [](const wh::Exchange& e) {
                     return nb::steal<nb::str>(PyUnicode_DecodeLatin1(
                         e.head.target.data(), static_cast<Py_ssize_t>(e.head.target.size()), nullptr));
                   })
      .def_prop_ro("scheme", [](const wh::Exchange& e) { return e.head.scheme; })
      .def_prop_ro("authority",
                   [](const wh::Exchange& e) {
                     return nb::steal<nb::str>(PyUnicode_DecodeLatin1(
                         e.head.authority.data(), static_cast<Py_ssize_t>(e.head.authority.size()), nullptr));
                   })
      .def_prop_ro("protocol",
                   [](const wh::Exchange& e) {
                     return nb::steal<nb::str>(PyUnicode_DecodeLatin1(
                         e.head.protocol.data(), static_cast<Py_ssize_t>(e.head.protocol.size()), nullptr));
                   })
      .def_prop_ro("version", [](const wh::Exchange& e) { return e.http_version(); })
      .def_prop_ro("keep_alive", [](const wh::Exchange& e) { return e.head.keep_alive; })
      .def_prop_ro("upgrade", [](const wh::Exchange& e) { return e.head.upgrade; })
      .def_prop_ro("content_length", [](const wh::Exchange& e) { return e.head.content_length; })
      .def_prop_ro(
          "headers", [](const wh::Exchange& e) { return headers_to_list(e.head.headers); },
          nb::for_getter(nb::sig("def headers(self, /) -> list[tuple[str, str]]")))
      .def_prop_ro(
          "raw_headers", [](const wh::Exchange& e) { return headers_to_raw_list(e.head.headers); },
          nb::for_getter(nb::sig("def raw_headers(self, /) -> list[tuple[bytes, bytes]]")),
          "The headers as bytes, with their names in lower case. A new list each time.")
      .def(
          "cgi_variables",
          [](const wh::Exchange& e, nb::dict into, size_t prefix, const std::string& scheme, nb::handle headers) {
            const wh::Headers changed = to_headers(headers);
            cgi_variables(cgi_request(e, headers.is_none() ? e.head.headers : changed), std::move(into), prefix,
                          scheme);
            return has_body(e);
          },
          nb::arg("into"), nb::arg("prefix"), nb::arg("scheme"), nb::arg("headers") = nb::none(),
          nb::sig("def cgi_variables(self, into: dict[str, typing.Any], prefix: int, scheme: str, "
                  "headers: " WH_HEADERS " | None = None) -> bool"),
          "Add the CGI/1.1 variables of the request to `into`, with the bytes of their values as Latin-1. PATH_INFO "
          "is the path without its first `prefix` characters. `headers`: those to use in place of the request's. "
          "Returns whether the request has a body. Left out are names with '_', Proxy and Transfer-Encoding.")
      .def_prop_ro(
          "has_forwarding_headers",
          [](const wh::Exchange& e) {
            return std::ranges::any_of(e.head.headers,
                                       [](const auto& field) { return wh::forwarded::is_forwarding(field.first); });
          },
          "Whether there is a field that only a trusted proxy may send. Makes no list of the headers.")
      .def_prop_ro("empty_stream", &wh::Exchange::empty_stream)
      .def_prop_ro(
          "body_touched", [](const wh::Exchange& e) { return e.body_touched(); },
          "Whether anything read (part of) the body.")
      .def_prop_ro("body_complete", [](const wh::Exchange& e) { return !e.collecting() && e.body_complete; })
      // Inspect an inline body without taking it or committing the request cap.
      .def_prop_ro("has_inline_body", [](const wh::Exchange& e) { return !e.collecting() && !e.body.empty(); })
      .def("take_body",
           [](ExPtr ex) {
             if (ex->collecting()) return nb::bytes("", 0);  // the I/O thread's; read() hands it out
             // The first body access commits the cap: a declared length or inline
             // body over it is not read any further and raises here.
             if (ex->commit_body_limit()) {
               ex->reject_body();
               raise_error(wh::Error::make(wh::ErrorKind::too_large, "request body too large"));
             }
             // The inline body, handed out once (avoids keeping two copies).
             ex->body_taken();
             nb::bytes b(ex->body.data(), ex->body.size());
             std::string().swap(ex->body);
             return b;
           })
      .def_prop_ro("max_body_size", [](const wh::Exchange& e) { return e.body_limit(); })
      .def(
          "set_max_body_size", [](wh::Exchange& e, uint64_t n) { return e.set_body_limit(n); }, nb::arg("size"),
          "Change the body cap (0 = unlimited); False once the body was taken or read.")
      // Timeouts in seconds; the exchange starts with the server's.
      .def_prop_ro("body_read_timeout", [](const wh::Exchange& e) { return e.body_timeout(); })
      .def(
          "set_body_read_timeout", [](wh::Exchange& e, double s) { e.set_body_timeout(s); }, nb::arg("seconds"))
      .def_prop_ro("body_total_timeout", [](const wh::Exchange& e) { return e.body_total(); })
      .def(
          "set_body_total_timeout", [](wh::Exchange& e, double s) { e.set_body_total(s); }, nb::arg("seconds"),
          "Limit for the time that the body takes to arrive (0 = unlimited).")
      .def(
          "set_write_timeout", [](wh::Exchange& e, double s) { e.set_write_timeout(s); }, nb::arg("seconds"),
          "For a response that brings no write timeout of its own.")
      .def_prop_ro(
          "remote", [](const wh::Exchange& e) { return nb::make_tuple(e.peer.address, e.peer.port); },
          nb::for_getter(nb::sig("def remote(self, /) -> tuple[str, int]")))
      .def_prop_ro(
          "local", [](const wh::Exchange& e) { return nb::make_tuple(e.peer.local_address, e.peer.local_port); },
          nb::for_getter(nb::sig("def local(self, /) -> tuple[str, int]")),
          "Where the connection arrived; ('', 0) if its listener is no IP listener.")
      // Only listen_unix() and open_adopted() above set a tag, so every one is a PyHandle.
      .def_prop_ro(
          "listener",
          [](const wh::Exchange& e) -> nb::object {
            if (!e.peer.listener_tag) return nb::none();
            return nb::borrow(static_cast<const PyHandle*>(e.peer.listener_tag.get())->get());
          },
          nb::for_getter(nb::sig("def listener(self, /) -> object | None")),
          "None: an IP listener; otherwise the `listener` given to Server.listen_unix(), and `remote` is "
          "('::', 0). The exchange keeps the object alive.")
      .def_prop_ro(
          "tls",
          [](const wh::Exchange& e) -> nb::object {
            if (!e.peer.tls) return nb::none();
            return nb::cast(*e.peer.tls);
          },
          nb::for_getter(nb::sig("def tls(self, /) -> TlsInfo | None")))
      .def_prop_ro(
          "disconnected", [](wh::Exchange& e) { return e.disconnected(); },
          "Whether the client went away before the response was handed over completely (or a WebSocket "
          "accepted, or the exchange aborted). Unless the server watches every exchange, the first "
          "read starts watching and answers False.")
      .def_prop_ro(
          "loss", [](const wh::Exchange& e) { return wh::loss_text(e.loss()); },
          "Why, once `disconnected` is true: 'client disconnected', 'response write timeout' (the client "
          "took none of the response for its write timeout), 'listener stopped' (the server closed the "
          "connection), 'ended by the application' (end()) or 'connection closed' (nothing says who ended it). Empty "
          "until then.")
      .def(
          "wait_disconnected",
          [](ExPtr ex, std::shared_ptr<Bridge> b, nb::handle fut) {
            ex->when_settled([b, f = ref(fut)](bool gone) {
              post_settle(b, f, [gone](nb::handle fu) { resolve(fu, nb::bool_(gone)); });
            });
          },
          nb::arg("bridge"), nb::arg("future"),
          nb::sig("def wait_disconnected(self, bridge: Bridge, future: " WH_FUTURE("bool") ") -> None"),
          "The future: True once `disconnected` is, False once it can't become True any more.")
      .def(
          "wait_disconnected_sync",
          [](ExPtr ex, std::optional<double> timeout) -> bool {
            return wait_slot_for(ex->settled_slot(), timeout).value_or(false);
          },
          nb::arg("timeout") = nb::none(),
          "Blocks as long as the future of `wait_disconnected` would be pending, or for `timeout` seconds: False then.")
      .def_prop_ro("response_claimed", &wh::Exchange::response_claimed,
                   "A response (or WebSocket) was accepted for sending. One with an invalid head never is.")
      .def(
          "respond",
          [](ExPtr ex, int status, nb::handle headers, nb::handle body, std::shared_ptr<Bridge> bridge,
             nb::handle on_head, std::optional<double> write_timeout) {
            check_status(status);
            wh::Headers h = response_headers(headers);
            wh::Payload p = to_payload(body);
            wh::Exchange::DoneCb done;
            if (!on_head.is_none()) {
              if (!bridge) throw nb::value_error("on_head requires a bridge");
              // Report the head result on the loop, never on the I/O thread.
              // Neither the handler nor a worker waits for socket writability.
              done = [bridge, cb = ref(on_head)](wh::Error e) { bridge->post([cb, sent = !e] { cb->get()(sent); }); };
            }
            if (!claim_response(*ex, write_timeout)) return false;
            ex->respond(status, std::move(h), std::move(p), std::move(done), /*notify_head=*/true);
            return true;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("body").none(), nb::arg("bridge") = nb::none(),
          nb::arg("on_head") = nb::none(), nb::arg("write_timeout") = nb::none(),
          nb::sig(
              "def respond(self, status: int, headers: " WH_HEADERS ", body: Content | " WH_BODY
              " | None, bridge: Bridge | None = None, on_head: collections.abc.Callable[[bool], None] | None = None, "
              "write_timeout: float | None = None) -> bool"))
      .def(
          "respond_head",
          [](ExPtr ex, const ResponseHead& head, nb::handle body) { return respond_head(*ex, head, to_payload(body)); },
          nb::arg("head"), nb::arg("body"),
          nb::sig("def respond_head(self, head: ResponseHead, body: " WH_BODY ") -> bool"),
          "respond() with a head made before.")
      .def(
          "start_response",
          [](ExPtr ex, int status, nb::handle headers, std::shared_ptr<Bridge> b, nb::handle fut,
             std::optional<double> write_timeout) {
            check_status(status);
            wh::Headers h = response_headers(headers);
            if (!claim_response(*ex, write_timeout)) return false;
            op_async(b, fut, [&](wh::Exchange::DoneCb cb) { ex->start_response(status, std::move(h), std::move(cb)); });
            return true;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("bridge"), nb::arg("future").none(),
          nb::arg("write_timeout") = nb::none(),
          nb::sig("def start_response(self, status: int, headers: " WH_HEADERS ", bridge: Bridge, future: " WH_FUTURE(
              "None") " | None, write_timeout: float | None = None) -> bool"))
      .def(
          "start_response_sync",
          [](ExPtr ex, int status, nb::handle headers, std::optional<double> write_timeout) {
            check_status(status);
            wh::Headers h = response_headers(headers);
            if (!claim_response(*ex, write_timeout)) return false;
            op_sync([&](wh::Exchange::DoneCb cb) { ex->start_response(status, std::move(h), std::move(cb)); });
            return true;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("write_timeout") = nb::none(),
          nb::sig("def start_response_sync(self, status: int, headers: " WH_HEADERS
                  ", write_timeout: float | None = None) -> bool"))
      .def(
          "write",
          [](ExPtr ex, nb::handle data, std::shared_ptr<Bridge> b, nb::handle fut) {
            wh::Payload p = to_payload(data, /*borrow_small=*/true);
            op_async(b, fut, [&](wh::Exchange::DoneCb cb) { ex->write(std::move(p), std::move(cb)); });
          },
          nb::arg("data"), nb::arg("bridge"), nb::arg("future").none(),
          nb::sig("def write(self, data: " WH_BODY ", bridge: Bridge, future: " WH_FUTURE("None") " | None) -> None"))
      .def(
          "write_sync",
          [](ExPtr ex, nb::handle data) {
            wh::Payload p = to_payload(data, /*borrow_small=*/true);
            op_sync([&](wh::Exchange::DoneCb cb) { ex->write(std::move(p), std::move(cb)); });
          },
          nb::arg("data"), nb::sig("def write_sync(self, data: " WH_BODY ") -> None"))
      .def(
          "write_ahead",
          [](ExPtr ex, nb::handle data) {
            // Small chunks are copied: freeing a borrowed one takes the GIL, and the sender goes on using that.
            return ex->write_ahead(to_payload(data));
          },
          nb::arg("data"), nb::sig("def write_ahead(self, data: " WH_BODY ") -> bool"),
          "Hand over a chunk without waiting until it is written. False: it was not taken, because too much is "
          "under way, an earlier chunk failed or the exchange was aborted; use write(), which reports that.")
      .def(
          "respond_file",
          [](ExPtr ex, int status, nb::handle headers, FileRange& file, std::shared_ptr<Bridge> b, nb::handle fut,
             std::optional<double> write_timeout) {
            auto f = file.take();  // first: closed as well if the head is refused
            check_status(status);
            wh::Headers h = response_headers(headers);
            if (!claim_response(*ex, write_timeout)) return false;
            op_async(b, fut, [&](wh::Exchange::DoneCb cb) {
              file.respond(*ex, status, std::move(h), std::move(f), std::move(cb));
            });
            return true;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("file"), nb::arg("bridge"), nb::arg("future"),
          nb::arg("write_timeout") = nb::none(),
          nb::sig("def respond_file(self, status: int, headers: " WH_HEADERS ", file: FileRange, bridge: Bridge, "
                  "future: " WH_FUTURE("None") ", write_timeout: float | None = None) -> bool"))
      .def(
          "respond_file_sync",
          [](ExPtr ex, int status, nb::handle headers, FileRange& file, std::optional<double> write_timeout) {
            auto f = file.take();  // first: closed as well if the head is refused
            check_status(status);
            wh::Headers h = response_headers(headers);
            if (!claim_response(*ex, write_timeout)) return false;
            op_sync(
                [&](wh::Exchange::DoneCb cb) { file.respond(*ex, status, std::move(h), std::move(f), std::move(cb)); });
            return true;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("file"), nb::arg("write_timeout") = nb::none(),
          nb::sig("def respond_file_sync(self, status: int, headers: " WH_HEADERS
                  ", file: FileRange, write_timeout: float | None = None) -> bool"))
      .def(
          "relay",
          [](ExPtr ex, int status, nb::handle headers, std::shared_ptr<wh::ResponseBody> body,
             std::shared_ptr<Bridge> b, nb::handle fut, std::optional<double> write_timeout) {
            check_status(status);
            wh::Headers h = response_headers(headers);
            if (!claim_response(*ex, write_timeout)) return false;
            auto f = ref(fut);
            wh::relay_response(ex, status, std::move(h), std::move(body), [b, f](wh::RelayResult r) {
              post_settle(b, f, [r = std::move(r)](nb::handle fu) {
                settle_error(fu, r.error, [&] { return nb::bool_(!r.peer_gone); });
              });
            });
            return true;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("body"), nb::arg("bridge"), nb::arg("future"),
          nb::arg("write_timeout") = nb::none(),
          nb::sig("def relay(self, status: int, headers: " WH_HEADERS ", body: ResponseStream, bridge: Bridge, "
                  "future: " WH_FUTURE("bool") ", write_timeout: float | None = None) -> bool"),
          "Send a client response's body as this response. The future: False if the peer went away; an error if the "
          "upstream's body broke off (the exchange is then aborted).")
      .def(
          "relay_sync",
          [](ExPtr ex, int status, nb::handle headers, std::shared_ptr<wh::ResponseBody> body,
             std::optional<double> write_timeout) -> std::optional<bool> {
            check_status(status);
            wh::Headers h = response_headers(headers);
            if (!claim_response(*ex, write_timeout)) return std::nullopt;
            auto slot = std::make_shared<wh::SyncSlot<wh::RelayResult>>();
            wh::relay_response(ex, status, std::move(h), std::move(body),
                               [slot](wh::RelayResult r) { slot->set(std::move(r)); });
            wh::RelayResult r = wait_slot(slot);
            if (r.error) raise_error(r.error);
            return !r.peer_gone;
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("body"), nb::arg("write_timeout") = nb::none(),
          nb::sig("def relay_sync(self, status: int, headers: " WH_HEADERS ", body: ResponseStream, "
                  "write_timeout: float | None = None) -> bool | None"),
          "Blocking :meth:`relay`; ``None``: the response was already started.")
      .def(
          "finish",
          [](ExPtr ex, nb::handle trailers, std::shared_ptr<Bridge> b, nb::handle fut) {
            wh::Headers t = response_headers(trailers);
            op_async(b, fut, [&](wh::Exchange::DoneCb cb) { ex->finish(std::move(t), std::move(cb)); });
          },
          nb::arg("trailers").none(), nb::arg("bridge"), nb::arg("future").none(),
          nb::sig("def finish(self, trailers: " WH_HEADERS
                  " | None, bridge: Bridge, future: " WH_FUTURE("None") " | None) -> None"))
      .def(
          "finish_sync",
          [](ExPtr ex, nb::handle trailers) {
            wh::Headers t = response_headers(trailers);
            op_sync([&](wh::Exchange::DoneCb cb) { ex->finish(std::move(t), std::move(cb)); });
          },
          nb::arg("trailers").none(), nb::sig("def finish_sync(self, trailers: " WH_HEADERS " | None) -> None"))
      .def(
          "read",
          [](ExPtr ex, std::shared_ptr<Bridge> b, nb::handle fut) {
            auto f = ref(fut);
            ex->read_body([b, f](wh::Payload p, bool eof, wh::Error e) {
              post_settle(b, f, [p = std::move(p), eof, e = std::move(e)](nb::handle fu) {
                settle_error(fu, e, [&] { return chunk_to_py(p, eof); });
              });
            });
          },
          nb::arg("bridge"), nb::arg("future"),
          nb::sig("def read(self, bridge: Bridge, future: " WH_FUTURE("bytes") ") -> None"))
      .def(
          "collect",
          [](ExPtr ex, std::shared_ptr<Bridge> b, nb::handle fut) {
            auto f = ref(fut);
            ex->collect_body([b, f](wh::Error) { post_settle(b, f, [](nb::handle fu) { resolve(fu, nb::none()); }); });
          },
          nb::arg("bridge"), nb::arg("future"),
          nb::sig("def collect(self, bridge: Bridge, future: " WH_FUTURE("None") ") -> None"),
          "Receive the rest of the body, then settle the future: the body is complete (``body_complete``), or "
          "the next read raises why it isn't.")
      .def(
          "collect_sync",
          [](ExPtr ex) {
            auto slot = std::make_shared<wh::SyncSlot<bool>>();
            ex->collect_body([slot](wh::Error) { slot->set(true); });
            wait_slot(slot);
          },
          "Blocking :meth:`collect`.")
      .def(
          "collect_then",
          [](ExPtr ex, std::shared_ptr<WorkerPool> pool, nb::callable then) {
            // `then` moves on to the worker, so that this thread is never the one to free it (it would
            // wait for the GIL). A server that stops ends every connection, and with it the wait, before
            // its pool: a refused job is one of a process that exits.
            ex->collect_body([ex, pool, h = ref(then)](wh::Error) mutable {
              if (!pool->push(handler_job(std::move(h), ex))) ex->abort();
            });
          },
          nb::arg("workers"), nb::arg("then"),
          nb::sig("def collect_then(self, workers: WorkerPool, then: collections.abc.Callable[[Exchange], object]) "
                  "-> None"),
          "As :meth:`collect`, then call ``then(exchange)`` on a thread of ``workers``.")
      .def("read_sync",
           [](ExPtr ex) {
             struct R {
               wh::Payload p;
               bool eof = false;
               wh::Error e;
             };
             auto slot = std::make_shared<wh::SyncSlot<R>>();
             ex->read_body(
                 [slot](wh::Payload p, bool eof, wh::Error e) { slot->set(R{std::move(p), eof, std::move(e)}); });
             R r = wait_slot(slot);
             if (r.e) raise_error(r.e);
             return chunk_to_py(r.p, r.eof);
           })
      .def("reserve_websocket", &wh::Exchange::reserve_websocket, nb::arg("limit"),
           "Take a place for the WebSocket that the request asks for, before anything else of it runs. False: none is "
           "free. Any other response, abort() and the end of the session give it back.")
      .def(
          "accept_websocket",
          [](ExPtr ex, nb::handle headers, wh::WsOptions opts, std::shared_ptr<Bridge> b, nb::handle fut) {
            wh::Headers h = response_headers(headers);
            auto f = ref(fut);
            if (!ex->try_claim_response())
              raise_error(wh::Error::make(wh::ErrorKind::invalid, "response already started"));
            ex->accept_websocket(std::move(h), opts, [b, f](std::shared_ptr<wh::WebSocket> ws, wh::Error e) {
              b->post([f, ws = std::move(ws), e = std::move(e)] {
                settle(f->get(), [&] {
                  // Nobody awaits a cancelled accept: close the session it produced.
                  if (!e && ws && future_is_done(f->get())) {
                    ws->abort();
                    return;
                  }
                  settle_error(f->get(), e, [&] { return nb::cast(ws); });
                });
              });
            });
          },
          nb::arg("headers"), nb::arg("options"), nb::arg("bridge"), nb::arg("future"),
          nb::sig("def accept_websocket(self, headers: " WH_HEADERS
                  ", options: WsOptions, bridge: Bridge, future: " WH_FUTURE("WebSocket") ") -> None"))
      .def(
          "accept_websocket_sync",
          [](ExPtr ex, nb::handle headers, wh::WsOptions opts) {
            wh::Headers h = response_headers(headers);
            struct R {
              std::shared_ptr<wh::WebSocket> ws;
              wh::Error e;
            };
            auto slot = std::make_shared<wh::SyncSlot<R>>();
            if (!ex->try_claim_response())
              raise_error(wh::Error::make(wh::ErrorKind::invalid, "response already started"));
            ex->accept_websocket(std::move(h), opts, [slot](std::shared_ptr<wh::WebSocket> ws, wh::Error e) {
              slot->set(R{std::move(ws), std::move(e)});
            });
            R r = wait_slot(slot);
            if (r.e) raise_error(r.e);
            return r.ws;
          },
          nb::arg("headers"), nb::arg("options"),
          nb::sig("def accept_websocket_sync(self, headers: " WH_HEADERS ", options: WsOptions) -> WebSocket"))
      .def(
          "abort", [](ExPtr ex, bool connection) { ex->abort(connection); }, nb::arg("connection") = false)
      .def(
          "end", [](ExPtr ex) { ex->end(); },
          "Drop the exchange from outside of its handler, for which the client is gone then. Never blocks.");
}

}  // namespace whpy
