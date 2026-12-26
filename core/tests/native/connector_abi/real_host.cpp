// The real host behind the driver's interface (stub_api.h): a server with one adopted listener on an
// engine with one I/O thread, so that the driver (negotiate.c) puts to wirehawk itself what it puts to
// the stub host, with plugins that were built on their own against the frozen 1.0 header.
//
// The driver has one thread and turns the host's loop by hand (stub_host_run). Here the loop is a real
// thread, so this file holds it still: the I/O thread waits in a task of its own (the gate) and does
// what the driver asks, one call at a time. Every function of the table that the driver and the
// plugins are given runs through it, and so on the I/O thread, as a plugin's calls do. One turn of the
// loop lets the I/O thread run everything that was queued up to then, and no more.
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>

#include "connector/host.hpp"
#include "server/server.hpp"
#include "stub_api.h"

namespace {

using namespace wh;

struct Real {
  std::shared_ptr<Engine> engine = Engine::create(1);
  std::unique_ptr<Server> server;
  std::unique_ptr<connector::Listener> listener;
  wh_connector_host table;  // the real one, each function through the gate
  wh_connector_ref ref;
  int attached = 0, last_minor = 0, connects = 0, opens = 0;

  std::mutex mu;
  std::condition_variable cv;
  std::function<void()> job;  // for the I/O thread
  bool job_done = false;
  bool turn = false;  // the gate lets the loop run
  bool quit = false;
  uint64_t gates = 0;  // gates entered

  Real() {
    server = std::make_unique<Server>(engine, ServerConfig{}, [](std::shared_ptr<Exchange> ex) { ex->abort(); });
    uint32_t id = 0;
    server->open_adopted({}, id);
    server->start();
    listener = connector::make_listener(server->core(), id);
    engine->at(0).submit([this] { gate(); });
    std::unique_lock lk(mu);
    cv.wait(lk, [&] { return gates == 1; });
  }
  ~Real() {
    {
      std::lock_guard lk(mu);
      quit = true;
    }
    cv.notify_all();
    std::promise<void> stopped;
    server->stop(0.0, [&] { stopped.set_value(); });
    stopped.get_future().wait();
    server.reset();
    engine->stop();
  }

  // On the I/O thread: does what the driver asks until it asks for a turn of the loop.
  void gate() {
    std::unique_lock lk(mu);
    ++gates;
    cv.notify_all();
    for (;;) {
      cv.wait(lk, [&] { return job || turn || quit; });
      if (job) {
        auto fn = std::move(job);
        job = nullptr;
        lk.unlock();
        fn();
        lk.lock();
        job_done = true;
        cv.notify_all();
        continue;
      }
      if (quit) return;
      turn = false;
      // Behind everything that is queued now: that is the turn.
      engine->at(0).submit([this] { gate(); });
      return;
    }
  }

  void on_loop(const std::function<void()>& fn) {
    if (engine->at(0).in_thread()) return fn();
    std::unique_lock lk(mu);
    job = fn;
    job_done = false;
    cv.notify_all();
    cv.wait(lk, [&] { return job_done; });
  }

  void run() {
    std::unique_lock lk(mu);
    const uint64_t next = gates + 1;
    turn = true;
    cv.notify_all();
    cv.wait(lk, [&] { return gates == next; });
  }
};

Real& real() {
  static Real instance;
  return instance;
}
const wh_connector_host* host() { return connector::host(); }

template <class F>
int call(F&& f) {
  int rc = 0;
  real().on_loop([&] { rc = f(); });
  return rc;
}

int attach(void* listener, const wh_attach* args, wh_att** out) noexcept {
  return call([&] {
    const int rc = host()->attach(listener, args, out);
    if (rc == WH_OK) {
      ++real().attached;
      real().last_minor = connector::minor_of(*out);
    }
    return rc;
  });
}
int detach(wh_att* att) noexcept {
  return call([&] { return host()->detach(att); });
}
void release(wh_att* att) noexcept {
  real().on_loop([&] { host()->release(att); });
}
int info(wh_att* att, wh_info* out) noexcept {
  return call([&] { return host()->info(att, out); });
}
int post(wh_att* att, void (*fn)(void* arg, int run) noexcept, void* arg) noexcept {
  return call([&] { return host()->post(att, fn, arg); });
}
int timer_set(wh_att* att, uint64_t id, uint64_t deadline_ns) noexcept {
  return call([&] { return host()->timer_set(att, id, deadline_ns); });
}
int timer_cancel(wh_att* att, uint64_t id) noexcept {
  return call([&] { return host()->timer_cancel(att, id); });
}
int tcp_connect(wh_att* att, const wh_tcp_connect* args, wh_sock* out) noexcept {
  return call([&] {
    const int rc = host()->tcp_connect(att, args, out);
    real().connects += rc == WH_OK;
    return rc;
  });
}
int tcp_writev(wh_att* att, wh_sock sock, const wh_iovec* iov, size_t count) noexcept {
  return call([&] { return host()->tcp_writev(att, sock, iov, count); });
}
int tcp_pause_read(wh_att* att, wh_sock sock, int paused) noexcept {
  return call([&] { return host()->tcp_pause_read(att, sock, paused); });
}
int tcp_close(wh_att* att, wh_sock sock) noexcept {
  return call([&] { return host()->tcp_close(att, sock); });
}
int conn_open(wh_att* att, const wh_conn_open* args, wh_conn* out) noexcept {
  return call([&] {
    const int rc = host()->conn_open(att, args, out);
    real().opens += rc == WH_OK;
    return rc;
  });
}
int conn_feed(wh_att* att, wh_conn conn, const uint8_t* data, size_t size) noexcept {
  return call([&] { return host()->conn_feed(att, conn, data, size); });
}
int conn_pause_output(wh_att* att, wh_conn conn, int paused) noexcept {
  return call([&] { return host()->conn_pause_output(att, conn, paused); });
}
int conn_close(wh_att* att, wh_conn conn, int reset) noexcept {
  return call([&] { return host()->conn_close(att, conn, reset); });
}

}  // namespace

extern "C" {

const void* stub_host_ref(void) {
  Real& r = real();
  static std::once_flag once;
  std::call_once(once, [&] {
    r.table = *host();  // the clock and the crypto functions as they are: any thread
    r.table.attach = attach;
    r.table.detach = detach;
    r.table.release = release;
    r.table.info = info;
    r.table.post = post;
    r.table.timer_set = timer_set;
    r.table.timer_cancel = timer_cancel;
    r.table.tcp_connect = tcp_connect;
    r.table.tcp_writev = tcp_writev;
    r.table.tcp_pause_read = tcp_pause_read;
    r.table.tcp_close = tcp_close;
    r.table.conn_open = conn_open;
    r.table.conn_feed = conn_feed;
    r.table.conn_pause_output = conn_pause_output;
    r.table.conn_close = conn_close;
    r.ref = r.listener->ref;
    r.ref.host = &r.table;
  });
  return &r.ref;
}

int stub_host_get(int which) {
  Real& r = real();
  int value = 0;
  r.on_loop([&] {
    if (which == STUB_HOST_ATTACHED) value = r.attached;
    if (which == STUB_HOST_LIVE) value = static_cast<int>(connector::live_attachments());
    if (which == STUB_HOST_LAST_MINOR) value = r.last_minor;
    if (which == STUB_HOST_PLAIN_CONNECTS) value = r.connects;
    if (which == STUB_HOST_CONN_OPENS) value = r.opens;
  });
  return value;
}

void stub_host_run(void) { real().run(); }

}  // extern "C"
