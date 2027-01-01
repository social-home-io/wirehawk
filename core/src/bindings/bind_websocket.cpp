// WebSocket sessions (shared by the server and the client).
#include "bind_common.hpp"
#include "proxy/ws_relay.hpp"
#include "websocket/websocket.hpp"

#include <nanobind/stl/optional.h>

#include <cmath>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace whpy {

nb::object ws_message_to_py(const wh::WsMessage& m) {
  nb::object data;
  if (m.type == wh::WsMessage::text) {
    PyObject* s = PyUnicode_DecodeUTF8(m.data.data(), static_cast<Py_ssize_t>(m.data.size()), "strict");
    if (!s) throw nb::python_error();
    data = nb::steal(s);
  } else if (m.type == wh::WsMessage::binary || m.type == wh::WsMessage::ping || m.type == wh::WsMessage::pong) {
    data = to_bytes(m.data);
  } else {
    data = nb::none();
  }
  return nb::make_tuple(static_cast<int>(m.type), data, m.close_code, nb::str(m.reason.data(), m.reason.size()));
}

namespace {
using WsPtr = std::shared_ptr<wh::WebSocket>;

void done_to_future(std::shared_ptr<Bridge> b, nb::handle fut, std::function<void(wh::WebSocket::DoneCb)> op) {
  if (fut.is_none()) {
    op(nullptr);
    return;
  }
  auto f = ref(fut);
  op([b, f](wh::Error e) {
    post_settle(b, f, [e = std::move(e)](nb::handle fu) { settle_error(fu, e, [] { return nb::none(); }); });
  });
}

// A blocking receive() that may give up (timeout, Ctrl-C): a message that
// arrives after its caller left is put back for the next receive().
struct SyncReceive {
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  bool abandoned = false;
  wh::WsMessage msg;
};

// `timeout` < 0: no limit.
std::optional<wh::WsMessage> receive_sync(const WsPtr& ws, double timeout, bool drain) {
  auto st = std::make_shared<SyncReceive>();
  std::weak_ptr<wh::WebSocket> weak = ws;
  uint64_t id = ws->receive(
      [st, weak](wh::WsMessage m) {
        {
          std::lock_guard lk(st->mu);
          if (!st->abandoned) {
            st->msg = std::move(m);
            st->done = true;
            st->cv.notify_all();
            return;
          }
        }
        if (auto w = weak.lock()) w->unreceive(std::move(m));
      },
      drain);
  using Clock = std::chrono::steady_clock;
  const bool bounded = timeout >= 0;
  const auto deadline = Clock::now() + std::chrono::duration_cast<Clock::duration>(
                                           std::chrono::duration<double>(bounded ? timeout : 0.0));
  // Stop waiting: false if the message arrived meanwhile (then it is ours).
  auto abandon = [&] {
    {
      std::lock_guard lk(st->mu);
      if (st->done) return false;
      st->abandoned = true;
    }
    ws->cancel_receive(id);
    return true;
  };
  for (;;) {
    bool done;
    {
      GilRelease r;
      std::unique_lock lk(st->mu);
      auto until = Clock::now() + std::chrono::milliseconds(200);
      if (bounded && deadline < until) until = deadline;
      done = st->cv.wait_until(lk, until, [&] { return st->done; });
    }
    // A signal (Ctrl-C) that came while waiting is raised before a message
    // is handed out, which would otherwise be lost with the exception.
    try {
      if (PyErr_CheckSignals() != 0) throw nb::python_error();
      check_running();
    } catch (...) {
      if (done || !abandon()) ws->unreceive(std::move(st->msg));  // keep it for the next receive()
      throw;
    }
    if (done) return std::move(st->msg);
    if (bounded && Clock::now() >= deadline) {
      if (abandon()) return std::nullopt;
      return std::move(st->msg);
    }
  }
}

void done_sync(std::function<void(wh::WebSocket::DoneCb)> op) {
  auto slot = std::make_shared<wh::SyncSlot<wh::Error>>();
  op([slot](wh::Error e) { slot->set(std::move(e)); });
  wh::Error e = wait_slot(slot);
  if (e) raise_error(e);
}

// What a send that waits hands to the I/O thread, which is likely to release it. Not an object of a subclass of
// bytes: its __del__ could wait for that very thread.
wh::Payload to_send(nb::handle data) {
  if (!PyBytes_Check(data.ptr()) || PyBytes_CheckExact(data.ptr())) return to_payload(data);
  return wh::Payload::from_string(
      std::string(PyBytes_AS_STRING(data.ptr()), static_cast<size_t>(PyBytes_GET_SIZE(data.ptr()))));
}

// What try_send() queues of `data`, bytes or str, whose text is `text`.
//
// A broadcast sends one object to many sockets, one after the other: they share one copy. If the queues held the
// object itself, the I/O threads would have to take the GIL to release it, which the sender, as it goes on, is
// likely to hold. The last copy, and the object if it is small, stay until another message over kSmall is queued:
// at most WebSocket::kMaxAlone. Called under the GIL.
wh::Payload to_queue(nb::handle data, std::string_view text) {
  constexpr size_t kSmall = 4096;  // a copy costs less than sharing
  constexpr size_t kOnce = 40 * 1024;
  static auto& copy = *new wh::Payload;  // not destroyed at exit: I/O threads may still run
  static PyObject* held = nullptr;       // what `copy` is of, if that is no larger than kOnce
  static const void* address = nullptr;  // where it was, if it is larger
  const bool bytes = PyBytes_CheckExact(data.ptr());
  // Not for a subclass: see to_send().
  if (text.size() <= kSmall || (text.size() <= kOnce && !bytes && !PyUnicode_CheckExact(data.ptr())))
    return wh::Payload::from_string(std::string(text));
  if (text.size() <= kOnce) {
    if (held != data.ptr()) {
      address = nullptr;
      copy = {};
      PyObject* const before = std::exchange(held, Py_NewRef(data.ptr()));
      Py_XDECREF(before);
      // The first time bytes are queued themselves, as they may not be sent again: the I/O thread, which waits
      // for the GIL then, writes several messages when it wakes up. Larger ones are worth a wake-up each.
      if (bytes) return to_payload(data);
    }
    if (!copy.owner) copy = wh::Payload::from_string(std::string(text));
    return copy;
  }
  // A large object isn't kept alive, which would cost more than it saves: the next message couldn't have its
  // memory, and the system gives new memory page by page. So another one may be at its address: compare them.
  if (address == data.ptr() && copy.view() == text) return copy;
  address = data.ptr();
  copy = {};
  Py_CLEAR(held);
  return copy = wh::Payload::from_string(std::string(text));
}
}  // namespace

void init_websocket(nb::module_& m) {
  nb::class_<wh::WsOptions>(m, "WsOptions")
      .def(nb::init<>())
      .def_rw("max_message_size", &wh::WsOptions::max_message_size)
      .def_rw("max_queue", &wh::WsOptions::max_queue)
      .def_rw("max_queue_bytes", &wh::WsOptions::max_queue_bytes)
      .def_rw("write_timeout", &wh::WsOptions::write_timeout)
      .def_rw("max_decompressed_ratio", &wh::WsOptions::max_decompressed_ratio)
      .def_rw("ping_interval", &wh::WsOptions::ping_interval)
      .def_rw("ping_timeout", &wh::WsOptions::ping_timeout)
      .def_rw("close_timeout", &wh::WsOptions::close_timeout)
      .def_rw("compress", &wh::WsOptions::compress)
      .def_rw("server_max_window_bits", &wh::WsOptions::server_max_window_bits)
      .def_rw("client_max_window_bits", &wh::WsOptions::client_max_window_bits)
      .def_rw("server_no_context_takeover", &wh::WsOptions::server_no_context_takeover)
      .def_rw("client_no_context_takeover", &wh::WsOptions::client_no_context_takeover)
      .def_rw("compress_threshold", &wh::WsOptions::compress_threshold);

  m.def("ws_accept_key", [](const std::string& key) { return wh::ws::accept_key(key); });
  m.def("ws_valid_key", [](const std::string& key) { return wh::ws::valid_key(key); });
  m.def(
      "ws_negotiate_deflate",
      [](const std::string& offer, wh::WsOptions opts) {
        std::string resp;
        bool ok = wh::ws::negotiate_deflate_server(offer, opts, resp);
        return nb::make_tuple(ok, resp, opts);
      },
      nb::arg("offer"), nb::arg("options"),
      nb::sig("def ws_negotiate_deflate(offer: str, options: WsOptions) -> tuple[bool, str, WsOptions]"));

  nb::class_<wh::WebSocket>(m, "WebSocket")
      .def_prop_ro("closed", &wh::WebSocket::closed)
      .def_prop_ro("close_code", &wh::WebSocket::close_code)
      .def_prop_ro("close_reason", &wh::WebSocket::close_reason)
      .def_prop_ro("ended", &wh::WebSocket::ended, "end() was called: no message is for the handler any more.")
      .def_prop_ro("failure", &wh::WebSocket::failure)
      .def(
          "receive",
          [](WsPtr ws, std::shared_ptr<Bridge> b, nb::handle fut, bool drain) {
            auto f = ref(fut);
            std::weak_ptr<wh::WebSocket> weak = ws;
            return ws->receive(
                [b, f, weak](wh::WsMessage msg) {
                  b->post([f, weak, msg = std::move(msg)]() mutable {
                    settle(f->get(), [&] {
                      // The receiver went away (cancelled): never lose the message.
                      if (future_is_done(f->get())) {
                        if (auto w = weak.lock()) w->unreceive(std::move(msg));
                        return;
                      }
                      resolve(f->get(), ws_message_to_py(msg));
                    });
                  });
                },
                drain);
          },
          nb::arg("bridge"), nb::arg("future"), nb::arg("drain") = false,
          nb::sig("def receive(self, bridge: Bridge, future: " WH_FUTURE(
              "tuple[int, str | bytes | None, int, str]") ", drain: bool = False) -> int"))
      .def(
          "take",
          [](WsPtr ws) -> nb::object {
            auto m = ws->take();
            if (!m) return nb::none();
            return ws_message_to_py(*m);
          },
          nb::sig("def take(self) -> tuple[int, str | bytes | None, int, str] | None"),
          "The next message if one waits already; not while a `receive` has not been answered.")
      .def("interrupt_receive", &wh::WebSocket::interrupt_receive)
      .def(
          "receive_sync",
          [](WsPtr ws, std::optional<double> timeout, bool drain) -> nb::object {
            double t = -1.0;  // no limit: None, inf, NaN or beyond any real wait
            if (timeout && std::isfinite(*timeout) && *timeout <= 1e9) t = std::max(*timeout, 0.0);
            auto m = receive_sync(ws, t, drain);
            if (!m) return nb::none();
            return ws_message_to_py(*m);
          },
          nb::arg("timeout").none() = nb::none(), nb::arg("drain") = false,
          nb::sig("def receive_sync(self, timeout: float | None = None, drain: bool = False) -> "
                  "tuple[int, str | bytes | None, int, str] | None"))
      .def(
          "send",
          [](WsPtr ws, int opcode, nb::handle data, std::shared_ptr<Bridge> b, nb::handle fut) {
            wh::Payload p = to_send(data);
            done_to_future(b, fut, [&](wh::WebSocket::DoneCb cb) { ws->send(opcode, std::move(p), std::move(cb)); });
          },
          nb::arg("opcode"), nb::arg("data"), nb::arg("bridge"), nb::arg("future").none(),
          nb::sig("def send(self, opcode: int, data: " WH_BODY
                  ", bridge: Bridge, future: " WH_FUTURE("None") " | None) -> None"))
      .def(
          "try_send",
          [](WsPtr ws, int opcode, nb::handle data) {
            std::string_view v;
            if (PyBytes_Check(data.ptr())) {
              v = {PyBytes_AS_STRING(data.ptr()), static_cast<size_t>(PyBytes_GET_SIZE(data.ptr()))};
            } else if (PyUnicode_Check(data.ptr())) {
              // In UTF-8 it is no shorter: don't encode what is too long anyway.
              if (!ws->has_room(static_cast<size_t>(PyUnicode_GET_LENGTH(data.ptr())))) return false;
              Py_ssize_t n = 0;
              const char* utf8 = PyUnicode_AsUTF8AndSize(data.ptr(), &n);
              if (!utf8) throw nb::python_error();
              v = {utf8, static_cast<size_t>(n)};
            } else {
              wh::Payload p = to_payload(data);
              return ws->try_send(opcode, p);
            }
            if (!ws->has_room(v.size())) return false;  // before the copy
            wh::Payload p = to_queue(data, v);
            return ws->try_send(opcode, p);
          },
          nb::arg("opcode"), nb::arg("data"), nb::sig("def try_send(self, opcode: int, data: " WH_BODY ") -> bool"),
          "Queue a text or binary message; false if the session has ended or enough wait to be written: use `send`.")
      .def(
          "send_sync",
          [](WsPtr ws, int opcode, nb::handle data) {
            wh::Payload p = to_send(data);
            done_sync([&](wh::WebSocket::DoneCb cb) { ws->send(opcode, std::move(p), std::move(cb)); });
          },
          nb::arg("opcode"), nb::arg("data"), nb::sig("def send_sync(self, opcode: int, data: " WH_BODY ") -> None"))
      .def(
          "set_max_message_size", [](WsPtr ws, uint64_t size) { ws->set_max_message_size(size); }, nb::arg("size"))
      .def(
          "close",
          [](WsPtr ws, uint16_t code, std::string reason, std::shared_ptr<Bridge> b, nb::handle fut) {
            done_to_future(b, fut,
                           [&](wh::WebSocket::DoneCb cb) { ws->close(code, std::move(reason), std::move(cb)); });
          },
          nb::arg("code"), nb::arg("reason"), nb::arg("bridge"), nb::arg("future").none(),
          nb::sig(
              "def close(self, code: int, reason: str, bridge: Bridge, future: " WH_FUTURE("None") " | None) -> None"))
      .def(
          "close_sync",
          [](WsPtr ws, uint16_t code, std::string reason) {
            done_sync([&](wh::WebSocket::DoneCb cb) { ws->close(code, std::move(reason), std::move(cb)); });
          },
          nb::arg("code"), nb::arg("reason"))
      .def(
          "end", [](WsPtr ws, uint16_t code, std::string reason) { ws->end(code, std::move(reason)); }, nb::arg("code"),
          nb::arg("reason"),
          "Close the session from outside of its handler: nothing the peer sent reaches a receive() any more, "
          "which gets CLOSE at once. Never blocks.")
      .def("abort", [](WsPtr ws) { ws->abort(); });

  m.def(
      "relay_websockets",
      [](WsPtr a, WsPtr b, std::shared_ptr<Bridge> bridge, nb::handle fut) {
        auto f = ref(fut);
        wh::relay_websockets(std::move(a), std::move(b), [bridge, f] {
          post_settle(bridge, f, [](nb::handle fu) { settle_error(fu, {}, [] { return nb::none(); }); });
        });
      },
      nb::arg("a"), nb::arg("b"), nb::arg("bridge"), nb::arg("future"),
      nb::sig(
          "def relay_websockets(a: WebSocket, b: WebSocket, bridge: Bridge, future: " WH_FUTURE("None") ") -> None"),
      "Pass messages and the closing on in both directions; the future is done once both sessions have ended.");
  m.def(
      "relay_websockets_sync",
      [](WsPtr a, WsPtr b) {
        auto slot = std::make_shared<wh::SyncSlot<wh::Error>>();
        wh::relay_websockets(std::move(a), std::move(b), [slot] { slot->set({}); });
        wait_slot(slot);
      },
      nb::arg("a"), nb::arg("b"), nb::sig("def relay_websockets_sync(a: WebSocket, b: WebSocket) -> None"),
      "Blocking :func:`relay_websockets`.");
}

}  // namespace whpy
