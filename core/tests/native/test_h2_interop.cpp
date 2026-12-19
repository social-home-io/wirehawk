// HTTP/2 interop: wirehawk server against curl / nghttp / h2load / python-h2
// (rapid reset, CONTINUATION flood, RFC 8441 WebSocket), and the wirehawk
// client against hypercorn. External tools that are missing are skipped (failures with WH_INTEROP_REQUIRED=1).
//
// Environment: WH_H2_PYTHON = python interpreter with `h2` (and `hypercorn`)
// installed (default: python3).
#include <fstream>

#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::test;

namespace {

std::string g_py = "python3";

void ws_echo(std::shared_ptr<WebSocket> ws) {
  ws->receive([ws](WsMessage m) {
    if (m.type == WsMessage::text || m.type == WsMessage::binary) {
      ws->send(m.type, Payload::from_string(m.data), [](Error) {});
      ws_echo(ws);
    }
  });
}

void handler(std::shared_ptr<Exchange> ex) {
  const std::string path = ex->head.target.substr(0, ex->head.target.find('?'));
  if (path == "/hello") {
    ex->respond(200, {{"content-type", "text/plain"}}, Payload::from_string("hello"), [](Error) {});
  } else if (path == "/sum") {
    read_all(ex, [ex](std::string body, Error err) {
      ex->respond(err ? 500 : 200, {}, Payload::from_string(err ? err.message : std::to_string(body.size())),
                  [](Error) {});
    });
  } else if (path == "/stream") {
    ex->start_response(200, {}, [ex](Error e) {
      if (e) return;
      ex->write(Payload::from_string(std::string(100000, 'x')), [ex](Error) {
        ex->finish({{"x-trailer", "done"}}, [](Error) {});
      });
    });
  } else if (path == "/ws") {
    ex->accept_websocket({}, WsOptions{}, [](std::shared_ptr<WebSocket> ws, Error e) {
      if (!e) ws_echo(ws);
    });
  } else if (path == "/not-ws") {
    ex->accept_websocket({}, WsOptions{}, [ex](std::shared_ptr<WebSocket>, Error e) {
      ex->respond(e.kind == ErrorKind::invalid ? 400 : 500, {}, Payload::from_string("no"), [](Error) {});
    });
  } else {
    ex->respond(404, {}, {}, [](Error) {});
  }
}

bool have(const std::string& tool) { return std::system(("command -v " + tool + " >/dev/null 2>&1").c_str()) == 0; }

std::string write_tmp(const std::filesystem::path& dir, const std::string& name, const std::string& content) {
  auto p = dir / name;
  std::ofstream(p) << content;
  return p.string();
}

const char* kRapidReset = R"PY(
import socket, sys, h2.connection, h2.config, h2.events, h2.errors
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port))
c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
c.initiate_connection()
s.sendall(c.data_to_send())
hdrs = [(":method", "GET"), (":scheme", "http"), (":authority", "x"), (":path", "/hello")]
for i in range(1000):
    sid = c.get_next_available_stream_id()
    c.send_headers(sid, hdrs, end_stream=True)
    c.reset_stream(sid)
try:
    s.sendall(c.data_to_send())
except OSError:
    pass
s.settimeout(5)
code = None
try:
    while code is None:
        d = s.recv(65536)
        if not d:
            break
        for ev in c.receive_data(d):
            if isinstance(ev, h2.events.ConnectionTerminated):
                code = ev.error_code
except Exception as e:
    pass
print("GOAWAY", int(code) if code is not None else -1)
)PY";

const char* kContinuationFlood = R"PY(
import socket, struct, sys
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port))
def frame(t, f, sid, p): return struct.pack(">I", len(p))[1:] + bytes([t, f]) + struct.pack(">I", sid) + p
out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"")
out += frame(1, 0, 1, b"\x82\x86\x84\x41\x01x")   # HEADERS without END_HEADERS
for i in range(200):
    out += frame(9, 0, 1, b"\x00\x01a\x01b")         # CONTINUATION (no END_HEADERS)
try:
    s.sendall(out)
except OSError:
    pass
s.settimeout(5)
got = b""
try:
    while True:
        d = s.recv(65536)
        if not d: break
        got += d
except Exception:
    pass
# find a GOAWAY frame (type 7)
i, goaway = 0, None
while i + 9 <= len(got):
    ln = int.from_bytes(got[i:i+3], "big"); t = got[i+3]
    if t == 7: goaway = int.from_bytes(got[i+13:i+17], "big")
    i += 9 + ln
print("CLOSED", goaway if goaway is not None else -1)
)PY";

const char* kWebSocket = R"PY(
import socket, sys, os, struct, h2.connection, h2.config, h2.events, h2.settings
port, path = int(sys.argv[1]), sys.argv[2]
s = socket.create_connection(("127.0.0.1", port))
s.settimeout(5)
c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, validate_outbound_headers=False,
                                                         normalize_outbound_headers=False))
c.initiate_connection()
s.sendall(c.data_to_send())
# wait for the server SETTINGS (ENABLE_CONNECT_PROTOCOL)
enabled = None
while enabled is None:
    for ev in c.receive_data(s.recv(65536)):
        if isinstance(ev, h2.events.RemoteSettingsChanged):
            st = ev.changed_settings.get(8)
            enabled = st.new_value if st else 0
    s.sendall(c.data_to_send())
sid = c.get_next_available_stream_id()
c.send_headers(sid, [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "http"),
                     (":path", path), (":authority", "localhost"), ("sec-websocket-version", "13")])
s.sendall(c.data_to_send())
status, echoed = None, b""
def ws_frame(text):
    key = os.urandom(4); p = text.encode()
    return bytes([0x81, 0x80 | len(p)]) + key + bytes(b ^ key[i % 4] for i, b in enumerate(p))
sent = False
try:
    while True:
        d = s.recv(65536)
        if not d: break
        for ev in c.receive_data(d):
            if isinstance(ev, h2.events.ResponseReceived):
                status = dict(ev.headers)[b":status"].decode()
                if status == "200" and not sent:
                    c.send_data(sid, ws_frame("hello-ws")); sent = True
            elif isinstance(ev, h2.events.DataReceived):
                c.acknowledge_received_data(ev.flow_controlled_length, sid)
                echoed += ev.data
            elif isinstance(ev, h2.events.StreamEnded):
                raise StopIteration
        s.sendall(c.data_to_send())
        if len(echoed) >= 10 or (status and status != "200"):
            break
except (StopIteration, socket.timeout):
    pass
msg = echoed[2:2 + echoed[1]].decode() if len(echoed) >= 2 else ""
print("WS", enabled, status, msg)
)PY";

const char* kHypercornApp = R"PY(
async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            m = await receive()
            if m["type"] == "lifespan.startup": await send({"type": "lifespan.startup.complete"})
            elif m["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"}); return
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"): break
    out = (scope["method"] + " " + scope["path"] + " " + scope["http_version"] + " " + str(len(body))).encode()
    if scope["path"] == "/big": out = b"y" * (3 << 20)
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"text/plain"), (b"alt-svc", b'h3=":9"')]})
    await send({"type": "http.response.body", "body": out})
)PY";

// A missing external tool skips its section, unless WH_INTEROP_REQUIRED is
// set (CI), where a skip counts as a failure so coverage cannot silently vanish.
void skip_missing(const char* tool) {
  std::fprintf(stderr, "  %s missing: skipped\n", tool);
  if (std::getenv("WH_INTEROP_REQUIRED")) ++::wh::test::g_failures;
}

void test_curl(uint16_t h2c_port, uint16_t tls_port, const std::filesystem::path& dir) {
  if (!have("curl")) {
    skip_missing("curl");
    return;
  }
  int st = 0;
  auto out = run_cmd("curl -s --http2-prior-knowledge -w ' %{http_version}' http://127.0.0.1:" +
                     std::to_string(h2c_port) + "/hello", &st);
  CHECK_EQ(out, std::string("hello 2"));
  out = run_cmd("curl -sk --http2 -w ' %{http_version}' https://127.0.0.1:" + std::to_string(tls_port) + "/hello", &st);
  CHECK_EQ(out, std::string("hello 2"));
  auto file = write_tmp(dir, "upload.bin", std::string(5 << 20, 'u'));
  out = run_cmd("curl -s --http2-prior-knowledge --data-binary @" + file + " http://127.0.0.1:" +
                    std::to_string(h2c_port) + "/sum",
                &st);
  CHECK_EQ(out, std::to_string(5 << 20));
  out = run_cmd("curl -sI --http2-prior-knowledge http://127.0.0.1:" + std::to_string(h2c_port) + "/hello", &st);
  CHECK(out.find("HTTP/2 200") != std::string::npos);
  CHECK(out.find("content-length: 5") != std::string::npos);
  std::fprintf(stderr, "  curl ok\n");
}

void test_nghttp(uint16_t h2c_port, uint16_t tls_port) {
  if (!have("nghttp")) {
    skip_missing("nghttp");
    return;
  }
  auto out = run_cmd("nghttp -nv http://127.0.0.1:" + std::to_string(h2c_port) + "/stream 2>&1");
  CHECK(out.find("x-trailer: done") != std::string::npos);
  CHECK(out.find("SETTINGS_ENABLE_CONNECT_PROTOCOL(0x08):1") != std::string::npos);
  out = run_cmd("nghttp -nv https://127.0.0.1:" + std::to_string(tls_port) + "/stream 2>&1");
  CHECK(out.find("x-trailer: done") != std::string::npos);
  // many concurrent streams in one connection
  std::string urls;
  for (int i = 0; i < 100; ++i) urls += " http://127.0.0.1:" + std::to_string(h2c_port) + "/hello?i=" + std::to_string(i);
  out = run_cmd("nghttp -ns" + urls + " 2>&1 | grep -c '/hello'");
  CHECK(std::atoi(out.c_str()) == 100);
  std::fprintf(stderr, "  nghttp ok\n");
}

void test_h2load(uint16_t h2c_port, uint16_t tls_port) {
  if (!have("h2load")) {
    skip_missing("h2load");
    return;
  }
  auto out = run_cmd("h2load -n 20000 -c 10 -m 10 http://127.0.0.1:" + std::to_string(h2c_port) + "/hello 2>&1");
  CHECK(out.find("20000 succeeded, 0 failed, 0 errored") != std::string::npos);
  out = run_cmd("h2load -n 5000 -c 10 -m 10 https://127.0.0.1:" + std::to_string(tls_port) + "/hello 2>&1");
  CHECK(out.find("5000 succeeded, 0 failed, 0 errored") != std::string::npos);
  // POST bodies (data frames in both directions)
  out = run_cmd("h2load -n 2000 -c 4 -m 8 -d /etc/os-release http://127.0.0.1:" + std::to_string(h2c_port) +
                "/sum 2>&1");
  CHECK(out.find("2000 succeeded, 0 failed, 0 errored") != std::string::npos);
  std::fprintf(stderr, "  h2load ok\n");
}

void test_python(uint16_t h2c_port, const std::filesystem::path& dir) {
  if (std::system((g_py + " -c 'import h2' >/dev/null 2>&1").c_str()) != 0) {
    skip_missing("python h2");
    return;
  }
  auto port = std::to_string(h2c_port);
  auto out = run_cmd(g_py + " " + write_tmp(dir, "rr.py", kRapidReset) + " " + port);
  std::fprintf(stderr, "  rapid reset: %s", out.c_str());
  CHECK_EQ(out, std::string("GOAWAY 11\n"));  // ENHANCE_YOUR_CALM
  out = run_cmd(g_py + " " + write_tmp(dir, "cf.py", kContinuationFlood) + " " + port);
  std::fprintf(stderr, "  continuation flood: %s", out.c_str());
  CHECK(out.rfind("CLOSED", 0) == 0);
  auto ws = write_tmp(dir, "ws.py", kWebSocket);
  out = run_cmd(g_py + " " + ws + " " + port + " /ws");
  std::fprintf(stderr, "  websocket: %s", out.c_str());
  CHECK_EQ(out, std::string("WS 1 200 hello-ws\n"));
  // accept_websocket on a plain GET is refused
  if (have("curl")) {
    out = run_cmd("curl -s -o /dev/null -w '%{http_code}' --http2-prior-knowledge http://127.0.0.1:" + port + "/not-ws");
    CHECK_EQ(out, std::string("400"));
  }
}

void test_client_vs_hypercorn(const TempCert& cert, const std::filesystem::path& dir) {
  if (std::system((g_py + " -c 'import hypercorn' >/dev/null 2>&1").c_str()) != 0) {
    skip_missing("hypercorn");
    return;
  }
  // pick a free port
  uint16_t port;
  {
    asio::io_context ctx;
    tcp::acceptor a(ctx, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
    port = a.local_endpoint().port();
  }
  write_tmp(dir, "hcapp.py", kHypercornApp);
  std::string cmd = "cd " + dir.string() + " && exec " + g_py + " -m hypercorn --certfile " + cert.cert +
                    " --keyfile " + cert.key + " -b 127.0.0.1:" + std::to_string(port) +
                    " hcapp:app >/dev/null 2>&1 & echo $!";
  auto pid = run_cmd("sh -c '" + cmd + "'");
  bool up = false;
  for (int i = 0; i < 100 && !up; ++i) {
    asio::io_context ctx;
    tcp::socket s(ctx);
    asio::error_code ec;
    s.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
    up = !ec;
    if (!up) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  CHECK(up);
  if (up) {
    auto engine = std::make_shared<Engine>(1);
    IoThread& io = engine->at(0);
    auto owner = std::make_shared<Owner>();
    auto conn = connect_h2(io, port, owner, client_tls());
    CHECK(conn != nullptr);
    if (conn) {
      auto r = request_async(io, conn, make_req(port, "GET", "/x", true)).get();
      CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body == "GET /x 2 0");
      auto req = make_req(port, "POST", "/up", true);
      req.body = Payload::from_string(std::string(2 << 20, 'p'));
      req.has_body = true;
      r = request_async(io, conn, req).get();
      CHECK(!r.err && r.resp && r.resp->body == "POST /up 2 " + std::to_string(2 << 20));
      std::vector<std::future<Result>> fs;
      for (int i = 0; i < 50; ++i) fs.push_back(request_async(io, conn, make_req(port, "GET", "/big", true)));
      int ok = 0;
      for (auto& f : fs) {
        auto res = f.get();
        if (!res.err && res.resp && res.resp->body.size() == (3u << 20)) ++ok;
      }
      CHECK_EQ(ok, 50);
      {
        std::lock_guard lk(owner->mu);
        CHECK(!owner->alt.empty() && owner->alt[0] == "h3=\":9\"");
      }
      io.submit([conn] { conn->close(); });
      std::fprintf(stderr, "  client vs hypercorn ok\n");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    engine->stop();
  }
  std::system(("kill " + pid).c_str());
}

}  // namespace

int main() {
  if (const char* p = std::getenv("WH_H2_PYTHON")) g_py = p;
  auto engine = std::make_shared<Engine>(2);
  TempCert cert;
  {
    TestServer h2c(engine, ServerConfig{}, handler);
    TestServer tls(engine, ServerConfig{}, handler, server_tls(cert));
    std::fprintf(stderr, "[curl]\n");
    test_curl(h2c.port, tls.port, cert.dir);
    std::fprintf(stderr, "[nghttp]\n");
    test_nghttp(h2c.port, tls.port);
    std::fprintf(stderr, "[h2load]\n");
    test_h2load(h2c.port, tls.port);
    std::fprintf(stderr, "[python h2]\n");
    test_python(h2c.port, cert.dir);
    h2c.stop(0.5);
    tls.stop(0.5);
    std::this_thread::sleep_for(std::chrono::milliseconds(600));  // let stop's grace timers fire
  }
  std::fprintf(stderr, "[client vs hypercorn]\n");
  test_client_vs_hypercorn(cert, cert.dir);
  engine->stop();
  return finish_tests("test_h2_interop");
}
