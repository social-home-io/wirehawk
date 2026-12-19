// HTTP/3 interop driver (used with aioquic, see the HTTP/3 notes):
//
//   test_h3_interop server PORT CERT KEY [retry]
//       Run the wirehawk HTTP/3 server until stdin closes. Routes:
//       /hello, /echo (POST), /stream?n=&size= (chunked + trailers),
//       /big?size=, /ws (RFC 9220 WebSocket echo).
//   test_h3_interop client HOST PORT CAFILE
//       Exercise the wirehawk HTTP/3 client against a server that serves
//       GET /hello -> "hello", POST /echo -> body, GET /big?size=N -> N bytes.
#include <charconv>
#include <cstring>
#include <iostream>

#include "test_h3_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::h3test;

namespace {

std::string pattern(size_t n) {
  std::string s(n, '\0');
  for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>('a' + (i * 7 + i / 1000) % 26);
  return s;
}

size_t query_num(const std::string& target, const char* key, size_t def) {
  auto p = target.find(std::string(key) + "=");
  if (p == std::string::npos) return def;
  size_t v = def;
  std::from_chars(target.data() + p + std::strlen(key) + 1, target.data() + target.size(), v);
  return v;
}

void ws_echo_loop(std::shared_ptr<WebSocket> ws) {
  ws->receive([ws](WsMessage m) {
    if (m.type == WsMessage::close || m.type == WsMessage::error) {
      std::fprintf(stderr, "[server] ws closed code=%u\n", m.close_code);
      return;
    }
    std::fprintf(stderr, "[server] ws message (%zu bytes)\n", m.data.size());
    ws->send(m.type, Payload::from_string("echo:" + m.data), [](Error) {});
    ws_echo_loop(ws);
  });
}

void handler(std::shared_ptr<Exchange> ex) {
  const auto& h = ex->head;
  std::string path = h.target.substr(0, h.target.find('?'));
  std::fprintf(stderr, "[server] %s %s (h%s, body_complete=%d)\n", h.method.c_str(), h.target.c_str(),
               ex->http_version(), ex->body_complete ? 1 : 0);
  if (path == "/hello") {
    ex->respond(200, {{"content-type", "text/plain"}}, Payload::from_string("hello"), nullptr);
  } else if (path == "/echo") {
    auto acc = std::make_shared<std::string>();
    auto step = std::make_shared<std::function<void()>>();
    *step = [ex, acc, step] {
      ex->read_body([ex, acc, step](Payload p, bool eof, Error e) {
        if (e || eof) {
          ex->respond(e ? 500 : 200, {}, Payload::from_string(e ? e.message : std::move(*acc)), nullptr);
          *step = nullptr;
          return;
        }
        acc->append(p.data, p.size);
        (*step)();
      });
    };
    (*step)();
  } else if (path == "/stream") {
    size_t n = query_num(h.target, "n", 10), size = query_num(h.target, "size", 1000);
    auto i = std::make_shared<size_t>(0);
    auto chunk = std::make_shared<std::string>(pattern(size));
    auto step = std::make_shared<std::function<void(Error)>>();
    *step = [ex, i, n, chunk, step](Error e) {
      if (e) {
        *step = nullptr;
        return;
      }
      if (*i == n) {
        ex->finish({{"x-checksum", std::to_string(n * chunk->size())}}, [step](Error) { *step = nullptr; });
        return;
      }
      ++*i;
      ex->write(Payload::from_string(*chunk), *step);
    };
    ex->start_response(200, {}, *step);
  } else if (path == "/big") {
    ex->respond(200, {}, Payload::from_string(pattern(query_num(h.target, "size", 1 << 20))), nullptr);
  } else if (path == "/ws") {
    ex->accept_websocket({}, WsOptions{}, [](std::shared_ptr<WebSocket> ws, Error e) {
      if (e) {
        std::fprintf(stderr, "[server] websocket accept failed: %s\n", e.message.c_str());
        return;
      }
      ws_echo_loop(ws);
    });
  } else {
    ex->respond(404, {}, Payload::from_string("not found"), nullptr);
  }
}

int run_server(int argc, char** argv) {
  if (argc < 5) return 2;
  uint16_t port = static_cast<uint16_t>(std::atoi(argv[2]));
  if (argc > 5 && std::string(argv[5]) == "retry") h3::set_retry_threshold(0);
  TlsOptions o;
  o.server = true;
  o.quic = true;
  o.cert_file = argv[3];
  o.key_file = argv[4];
  o.alpn = {"h3"};
  Error err;
  auto tls = TlsContext::create(o, err);
  if (err) {
    std::fprintf(stderr, "tls: %s\n", err.message.c_str());
    return 1;
  }
  auto engine = std::make_shared<Engine>(2);
  ServerConfig cfg;
  cfg.http3.enabled = true;
  auto server_ptr = std::make_unique<Server>(engine, cfg, handler);
  Server& server = *server_ptr;
  ListenSpec spec;
  spec.host = "127.0.0.1";
  spec.port = port;
  spec.http3 = true;
  spec.quic_tls = tls;
  uint16_t bound = 0;
  if (Error e = server.listen(spec, bound)) {
    std::fprintf(stderr, "listen: %s\n", e.message.c_str());
    return 1;
  }
  server.start();
  std::printf("READY %u\n", bound);
  std::fflush(stdout);
  std::string line;
  while (std::getline(std::cin, line)) {
  }
  std::promise<void> p;
  server.stop(2.0, [&p] { p.set_value(); });
  p.get_future().wait();
  std::fprintf(stderr, "[server] stopped, connections=%zu\n", server.connection_count());
  // Destroy the Server while the engine still runs and let the I/O threads
  // process the acceptor close: Server::TcpListener's pending async_accept
  // handler holds the listener (-> ServerCore -> Engine) strongly, so stopping
  // the engine before it completes leaks that cycle (shared-code issue).
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  server_ptr.reset();
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  engine->stop();
  return 0;
}

int run_client(int argc, char** argv) {
  if (argc < 5) return 2;
  std::string host = argv[2];
  uint16_t port = static_cast<uint16_t>(std::atoi(argv[3]));
  std::string ca;
  {
    FILE* f = std::fopen(argv[4], "rb");
    char buf[4096];
    size_t n;
    while (f && (n = std::fread(buf, 1, sizeof(buf), f)) > 0) ca.append(buf, n);
    if (f) std::fclose(f);
  }
  auto engine = std::make_shared<Engine>(1);
  IoThread& io = engine->at(0);
  auto owner = std::make_shared<Owner>();
  auto cr = connect(io, port, client_quic_tls(ca), owner, host.c_str());
  if (cr.err) std::fprintf(stderr, "connect: %s\n", cr.err.message.c_str());
  H3CHECK(!cr.err && cr.conn);
  if (!cr.conn) return finish("interop-client");
  auto conn = cr.conn;
  {
    auto r = request_async(io, conn, make_req(port, "GET", "/hello", host.c_str())).get();
    if (r.err) std::fprintf(stderr, "GET /hello: %s\n", r.err.message.c_str());
    H3CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body == "hello");
  }
  {
    std::vector<std::future<Result>> fs;
    for (int i = 0; i < 200; ++i) fs.push_back(request_async(io, conn, make_req(port, "GET", "/hello", host.c_str())));
    int ok = 0;
    for (auto& f : fs) {
      auto r = f.get();
      if (!r.err && r.resp && r.resp->body == "hello") ++ok;
    }
    std::fprintf(stderr, "200 concurrent GETs: %d ok\n", ok);
    H3CHECK(ok == 200);
  }
  {
    auto req = make_req(port, "POST", "/echo", host.c_str());
    std::string data = pattern(5 * 1024 * 1024);
    req.body = Payload::from_string(data);
    req.has_body = true;
    auto r = request_async(io, conn, req).get();
    if (r.err) std::fprintf(stderr, "POST /echo: %s\n", r.err.message.c_str());
    H3CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body == data);
  }
  {
    auto req = make_req(port, "GET", "/big?size=10000000", host.c_str());
    req.stream = true;
    auto r = request_async(io, conn, req).get();
    H3CHECK(!r.err && r.resp && r.resp->stream);
    if (r.resp && r.resp->stream) {
      std::string out;
      Error e = read_all(r.resp->stream, out);
      H3CHECK(!e && out.size() == 10000000u);
    }
  }
  conn->close();
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  H3CHECK(owner->closed.load() == 1);
  engine->stop();
  return finish("interop-client");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc > 1 && std::string(argv[1]) == "server") return run_server(argc, argv);
  if (argc > 1 && std::string(argv[1]) == "client") return run_client(argc, argv);
  std::fprintf(stderr, "usage: test_h3_interop server PORT CERT KEY [retry] | client HOST PORT CAFILE\n");
  return 0;  // no-arg run (e.g. from a test sweep) is a no-op
}
