// wirehawk bindings: GIL-safe handles, the asyncio bridge and conversions.
#pragma once

#include <nanobind/nanobind.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/shared_ptr.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include <chrono>
#include <memory>
#include <string>

#include "base/common.hpp"
#include "base/io.hpp"

namespace nb = nanobind;

namespace whpy {

// Owns a strong reference to a Python object and can be destroyed from any
// thread: it attaches to the interpreter if needed before releasing.
class PyHandle {
 public:
  explicit PyHandle(nb::handle h) : obj_(h.ptr()) { Py_XINCREF(obj_); }
  ~PyHandle() {
    if (!obj_ || !Py_IsInitialized()) return;
    // PyGILState_Ensure is re-entrant (cheap when this thread already holds
    // the GIL) and, unlike PyGILState_Check, part of the stable ABI.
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
class Bridge {
 public:
  void post(std::function<void()> fn) { q_.push(std::move(fn)); }
  int fd() const noexcept { return q_.fd(); }
  void set_signal(nb::object fn);
  void drain();
  void close() { q_.close(); }

 private:
  wh::CompletionQueue q_;
  std::vector<wh::CompletionQueue::Fn> batch_;
};

// ---- error conversion (exception classes live in Python)
void set_error_factory(nb::object factory);
nb::object make_exception(const wh::Error& e);
[[noreturn]] void raise_error(const wh::Error& e);

// ---- future helpers (GIL held)
void resolve(nb::handle fut, nb::handle value);
void reject(nb::handle fut, const wh::Error& e);
void reject_obj(nb::handle fut, nb::handle exc);

// ---- conversions
wh::Payload to_payload(nb::handle obj);  // bytes (zero-copy), bytearray/memoryview/str (copy)
wh::Headers to_headers(nb::handle seq);  // iterable of (name, value) str/bytes pairs
nb::list headers_to_list(const wh::Headers& h);
inline nb::bytes to_bytes(std::string_view s) { return nb::bytes(s.data(), s.size()); }

// Wait for a SyncSlot with the GIL released, honouring Ctrl-C.
template <class T>
T wait_slot(const std::shared_ptr<wh::SyncSlot<T>>& slot);

// Run `fn` on the Python side for an async op: through the bridge when
// given, otherwise directly (sync callers never use this path).
inline void post_to(Bridge* b, std::function<void()> fn) {
  if (b)
    b->post(std::move(fn));
  else {
    nb::gil_scoped_acquire g;
    fn();
  }
}

}  // namespace whpy

// ---- template implementation
namespace whpy {
template <class T>
T wait_slot(const std::shared_ptr<wh::SyncSlot<T>>& slot) {
  for (;;) {
    bool ready;
    {
      nb::gil_scoped_release r;
      ready = slot->wait_for(std::chrono::milliseconds(200));
    }
    if (ready) return slot->take();
    if (PyErr_CheckSignals() != 0) throw nb::python_error();
  }
}
}  // namespace whpy
