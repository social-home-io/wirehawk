// wirehawk bindings: GIL-safe handles, the asyncio bridge and conversions.
#pragma once

// Python.h (via nanobind) must precede every system header: it defines
// _POSIX_C_SOURCE/_XOPEN_SOURCE. Every bindings source includes this first.
#include <nanobind/nanobind.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/shared_ptr.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>
#include <string>

#include "base/common.hpp"
#include "base/io.hpp"
#include "base/unwind.hpp"

namespace nb = nanobind;

// Python spellings used in nb::sig, so the generated stub is precise where a
// binding takes an nb::handle (headers, bodies, futures).
#define WH_HEADERS "collections.abc.Iterable[tuple[str | bytes, str | bytes]]"
#define WH_BODY "collections.abc.Buffer | str"
#define WH_FUTURE(T) "asyncio.Future[" T "]"

namespace whpy {

class WorkerPool;

// True when the calling thread has an attached thread state (holds the GIL).
inline bool holds_gil() noexcept {
#if PY_VERSION_HEX >= 0x030D0000
  return PyThreadState_GetUnchecked() != nullptr;
#else
  return _PyThreadState_UncheckedGet() != nullptr;
#endif
}

// Runs `f`, which takes the GIL back or runs Python code that may, on a thread that can belong to the
// application. CPython 3.12 and 3.13 pthread_exit() such a thread once the interpreter shuts down
// (base/unwind.hpp), and C++ frames can't be unwound then: destructors, noexcept functions (nanobind's
// wrappers of every bound function, too) and catch (...) abort the process or go on without the GIL. The
// thread stops here instead, as 3.14 does it by itself: the process is about to exit, and nothing waits for a
// daemon thread. Every call into Python that can run Python code or print belongs in it.
//
// The stop is a destructor, as catch (abi::__forced_unwind&) terminates while another exception is being
// handled. Not inlined: the compiler may drop a destructor of a noexcept function on the way to terminate().
template <class F>
[[gnu::noinline]] decltype(auto) call_python(F&& f) {
  struct Stop {
    ~Stop() {
      while (!holds_gil()) ::pause();  // after f() returned or threw, the thread holds it
    }
  } stop;
  return f();
}

// Releases the GIL for a scope that blocks. Use this, never nb::gil_scoped_release, whose destructor takes the
// GIL back without call_python(). A thread that stops there keeps what it took inside the scope, so release
// locks before the scope ends where that is possible.
class GilRelease {
 public:
  GilRelease() noexcept : state_(PyEval_SaveThread()) {}
  ~GilRelease() {
    call_python([this] { PyEval_RestoreThread(state_); });
  }
  GilRelease(const GilRelease&) = delete;
  GilRelease& operator=(const GilRelease&) = delete;

 private:
  PyThreadState* const state_;
};

// ---- interpreter state, safe to query from any thread
inline bool py_finalizing() noexcept {
#if PY_VERSION_HEX >= 0x030D0000
  return Py_IsFinalizing() != 0;
#else
  return _Py_IsFinalizing() != 0;  // public as Py_IsFinalizing() from 3.13
#endif
}

// Run f() with the GIL from a native (non-Python) thread. Returns false
// without running f when the interpreter is gone or finalizing: CPython
// 3.12/3.13 pthread_exit() a thread that takes the GIL then (3.14 blocks it
// forever). The check alone is not enough: a thread already waiting for
// the GIL when finalization starts is exited too. The exit hook (see
// lifecycle.cpp) closes that window by stopping every native thread before
// the finalizing flag is set.
//
// Never call this from a noexcept frame (destructors included): a forced
// unwind out of PyGILState_Ensure must reach the thread entry point. When
// it unwinds, the GIL is not held and must not be released.
template <class F>
bool with_gil(F&& f) {
  if (!Py_IsInitialized() || py_finalizing()) return false;
  PyGILState_STATE st = PyGILState_Ensure();
  try {
    f();
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    PyGILState_Release(st);
    throw;
  }
  PyGILState_Release(st);
  return true;
}

// ---- process exit
// True once the atexit hook ran: every native engine and worker pool has
// been stopped, and creating new ones raises a closed error.
bool quiesced() noexcept;
// Raise a closed error (GIL held) if quiesced().
void check_running();
// Track an engine / worker pool so the exit hook can stop it.
void register_engine(const std::shared_ptr<wh::Engine>& e);
void register_pool(const std::shared_ptr<WorkerPool>& p);
// Registers the exit hook with Python's atexit module (module init).
void install_exit_hook();

// Owns a strong reference to a Python object and can be destroyed from any
// thread: it attaches to the interpreter if needed before releasing.
class PyHandle {
 public:
  explicit PyHandle(nb::handle h) : obj_(h.ptr()) { Py_XINCREF(obj_); }
  ~PyHandle() {
    if (!obj_ || !Py_IsInitialized()) return;
    if (holds_gil()) {
      Py_DECREF(obj_);
      return;
    }
    // A thread without the GIL (typically an I/O thread). While the
    // interpreter finalizes, attaching would pthread_exit this thread from
    // inside a noexcept destructor (3.12/3.13: std::terminate) or block it
    // forever (3.14): leak the reference instead.
    if (py_finalizing()) return;
    PyGILState_STATE st = PyGILState_Ensure();
    Py_DECREF(obj_);
    PyGILState_Release(st);
  }
  PyHandle(const PyHandle&) = delete;
  PyHandle& operator=(const PyHandle&) = delete;
  nb::handle get() const noexcept { return obj_; }

 private:
  PyObject* obj_;
};
using PyRef = std::shared_ptr<PyHandle>;
inline PyRef ref(nb::handle h) { return std::make_shared<PyHandle>(h); }

// The bridge between I/O threads and one asyncio event loop. Callbacks are
// queued from I/O threads and executed by drain() on the loop thread.
//
// enable_shared_from_this is for nanobind's shared_ptr caster, not for
// shared_from_this(): with it, converting an argument reuses the control
// block of a std::shared_ptr<Bridge> that is alive, and only makes a new
// one, which owns a reference to the Python object, when there is none.
// Without it every call made its own, and the completion handler that
// dropped it on an I/O thread had to take the GIL for the Py_DECREF: once
// per request, write or WebSocket message. LoopBridge keeps one alive for
// as long as it exists (share()), so that only happens to operations that
// outlive their loop. The Bridge itself lives in its Python object and is
// destroyed by it, with the GIL held.
class Bridge : public std::enable_shared_from_this<Bridge> {
 public:
  ~Bridge() { q_->close(); }
  void post(std::function<void()> fn) { q_->push(std::move(fn)); }
  // For a thread that must not wait for the GIL, which the end of a bridge needs.
  std::shared_ptr<wh::CompletionQueue> queue() const { return q_; }
  int fd() const noexcept { return q_->fd(); }
  void set_signal(nb::object fn);
  // Runs what is queued, and what is queued meanwhile for about 100 µs:
  // then the event loop has its turn, and is woken again for the rest. True: some may be left.
  bool drain();
  // drain() from inside a callback that drain() itself may be running (a
  // completion handler that feeds a connection served on this thread):
  // `batch` is the caller's, and not in use.
  bool drain_into(std::vector<wh::CompletionQueue::Fn>& batch);
  // Completions that drain() has not run are dropped: with the GIL held.
  void close() { q_->close(); }
  bool closed() const noexcept { return q_->closed(); }

 private:
  const std::shared_ptr<wh::CompletionQueue> q_ = std::make_shared<wh::CompletionQueue>();
  std::vector<wh::CompletionQueue::Fn> batch_;
};

// ---- error conversion (exception classes live in Python)
void set_error_factory(nb::object factory);
nb::object make_exception(const wh::Error& e);
[[noreturn]] void raise_error(const wh::Error& e);
// Pass the error to sys.unraisablehook. Use this, never nb::python_error::discard_as_unraisable() or
// PyErr_WriteUnraisable(): the hook is Python code, and prints (see call_python).
void write_unraisable(nb::python_error& e, const char* where) noexcept;
void write_unraisable(nb::handle where) noexcept;  // the error that is set
// From inside a catch handler, GIL held: report the exception being handled
// as an unraisable RuntimeError (sys.unraisablehook). Never throws.
void report_native_exception(const char* where) noexcept;

// ---- future helpers (GIL held)
bool future_is_done(nb::handle fut);
void resolve(nb::handle fut, nb::handle value);
void reject(nb::handle fut, const wh::Error& e);
void reject_obj(nb::handle fut, nb::handle exc);
// From inside a catch handler: reject `fut` with the exception in flight
// (a C++ exception becomes RuntimeError). Never throws.
void settle_failed(nb::handle fut) noexcept;

// Run `body` (GIL held, loop thread) to resolve or reject `fut`. Whatever
// it throws (a failed conversion, MemoryError, ...) rejects the future
// instead: an awaiting coroutine is never stranded.
template <class F>
void settle(nb::handle fut, F&& body) noexcept {
  try {
    call_python(body);
  } catch (...) {
    settle_failed(fut);
  }
}
// Queue the completion of `fut` (a PyRef) on the bridge, settled by `body`.
template <class F>
void post_settle(const std::shared_ptr<Bridge>& b, PyRef fut, F&& body) {
  b->post([fut = std::move(fut), body = std::forward<F>(body)]() mutable {
    settle(fut->get(), [&] { body(fut->get()); });
  });
}
// Settle `fut` from a wh::Error: reject on error, else resolve with value().
template <class V>
void settle_error(nb::handle fut, const wh::Error& e, V&& value) {
  if (e)
    reject(fut, e);
  else
    resolve(fut, value());
}

// ---- conversions
// Bytes that a native thread read, for a response body: never copied into a Python object.
struct Content {
  wh::Payload data;
};
// bytes, Content (zero-copy), bytearray/memoryview/str (copy). Content works for every body, but is internal: only
// the stub of Exchange.respond() names it.
wh::Payload to_payload(nb::handle obj, bool borrow_small = false);
// The bytes of a header's name or value, or of a reason: Latin-1, or UTF-8 if there is any other character.
std::string to_str(nb::handle o);
wh::Headers to_headers(nb::handle seq);  // iterable of (name, value) str/bytes pairs
nb::list headers_to_list(const wh::Headers& h);
// The same as bytes, with the names in lower case.
nb::list headers_to_raw_list(const wh::Headers& h);
inline nb::bytes to_bytes(std::string_view s) { return nb::bytes(s.data(), s.size()); }

// Wait for a SyncSlot with the GIL released, honouring Ctrl-C. Raises a
// closed error once the exit hook stopped the engines (the slot would never
// be completed).
template <class T>
T wait_slot(const std::shared_ptr<wh::SyncSlot<T>>& slot);
// The same for at most `seconds` (none: no limit); nullopt: the time is up.
template <class T>
std::optional<T> wait_slot_for(const std::shared_ptr<wh::SyncSlot<T>>& slot, std::optional<double> seconds);

}  // namespace whpy

// ---- template implementation
namespace whpy {
template <class T>
std::optional<T> wait_slot_for(const std::shared_ptr<wh::SyncSlot<T>>& slot, std::optional<double> seconds) {
  using Seconds = std::chrono::duration<double>;
  const auto from = seconds ? wh::Clock::now() : wh::Clock::time_point();
  for (;;) {
    Seconds step = std::chrono::milliseconds(200);
    if (seconds) step = std::clamp(Seconds(*seconds - Seconds(wh::Clock::now() - from).count()), Seconds(0), step);
    bool ready;
    {
      GilRelease r;
      ready = slot->wait_for(step);
    }
    if (ready) return slot->take();
    if (PyErr_CheckSignals() != 0) throw nb::python_error();
    check_running();
    if (seconds && Seconds(wh::Clock::now() - from).count() >= *seconds) return std::nullopt;
  }
}
template <class T>
T wait_slot(const std::shared_ptr<wh::SyncSlot<T>>& slot) {
  return *wait_slot_for(slot, std::nullopt);
}
}  // namespace whpy
