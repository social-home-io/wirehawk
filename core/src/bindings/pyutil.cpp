#include "pyutil.hpp"

namespace whpy {

namespace {
PyObject* g_error_factory = nullptr;

PyObject* interned(const char* s) {
  PyObject* o = PyUnicode_InternFromString(s);
  return o;  // immortal enough: kept for process lifetime
}
PyObject* s_done() {
  static PyObject* o = interned("done");
  return o;
}
PyObject* s_set_result() {
  static PyObject* o = interned("set_result");
  return o;
}
PyObject* s_set_exception() {
  static PyObject* o = interned("set_exception");
  return o;
}

// args[0] is the object.
template <std::size_t N>
PyObject* call_method(PyObject* name, PyObject* (&&args)[N]) {
  PyObject* r =
      call_python([&] { return PyObject_VectorcallMethod(name, args, N | PY_VECTORCALL_ARGUMENTS_OFFSET, nullptr); });
  if (!r) throw nb::python_error();
  return r;
}

// How long drain_into() goes on taking new batches: under a steady load the queue is never empty,
// and the timers and tasks of the event loop wait meanwhile. Going back to the loop costs some
// microseconds, too little to show in the throughput.
constexpr std::chrono::microseconds kDrainFor{100};

bool future_done(nb::handle fut) {
  PyObject* r = call_method(s_done(), {fut.ptr()});
  bool done = PyObject_IsTrue(r) == 1;
  Py_DECREF(r);
  return done;
}
}  // namespace

void Bridge::set_signal(nb::object fn) {
  if (fn.is_none()) {
    q_->set_signal(nullptr);
    return;
  }
  auto h = ref(fn);
  // Called on I/O threads (not noexcept: see with_gil).
  q_->set_signal([h] {
    with_gil([&] {
      try {
        h->get()();
      } catch (nb::python_error& e) {
        write_unraisable(e, "wirehawk bridge signal");
      }
    });
  });
}

bool Bridge::drain() { return drain_into(batch_); }

bool Bridge::drain_into(std::vector<wh::CompletionQueue::Fn>& batch) {
  const auto until = wh::Clock::now() + kDrainFor;
  for (;;) {
    batch.clear();
    q_->take(batch);
    if (batch.empty()) return false;
    for (auto& fn : batch) {
      try {
        call_python(fn);
      } catch (nb::python_error& e) {
        write_unraisable(e, "wirehawk callback");
      } catch (const std::exception& e) {
        PyErr_SetString(PyExc_RuntimeError, e.what());
        write_unraisable(nb::handle());
      }
    }
    // Destroy captured Python references while we still hold the GIL.
    batch.clear();
    // The loop's turn. take() cleared the signal, so whatever was queued since has woken the loop again.
    if (wh::Clock::now() >= until) return true;
  }
}

void set_error_factory(nb::object factory) {
  Py_XDECREF(g_error_factory);
  g_error_factory = factory.ptr();
  Py_XINCREF(g_error_factory);
}

nb::object make_exception(const wh::Error& e) {
  // Messages may quote peer bytes: never fail on invalid UTF-8.
  nb::object msg =
      nb::steal(PyUnicode_DecodeUTF8(e.message.data(), static_cast<Py_ssize_t>(e.message.size()), "backslashreplace"));
  if (!msg) throw nb::python_error();
  if (g_error_factory) {
    nb::handle f(g_error_factory);
    return call_python([&] { return f(static_cast<int>(e.kind), msg, static_cast<int>(e.detail), e.os_errno); });
  }
  nb::object exc = nb::steal(PyObject_CallFunctionObjArgs(PyExc_RuntimeError, msg.ptr(), nullptr));
  if (!exc) throw nb::python_error();
  return exc;
}

void settle_failed(nb::handle fut) noexcept {
  // From inside a catch handler (see settle()).
  try {
    try {
      throw;
    } catch (nb::python_error& e) {
      try {
        reject_obj(fut, e.value());
      } catch (nb::python_error& e2) {
        write_unraisable(e2, "wirehawk completion");
        write_unraisable(e, "wirehawk completion");
      }
    } catch (const std::exception& e) {
      nb::object exc = nb::steal(PyObject_CallFunction(PyExc_RuntimeError, "s", e.what()));
      if (!exc) throw nb::python_error();
      reject_obj(fut, exc);
    }
  } catch (nb::python_error& e) {
    write_unraisable(e, "wirehawk completion");
  } catch (...) {
    PyErr_Clear();
  }
}

void write_unraisable(nb::handle where) noexcept {
  call_python([&] { PyErr_WriteUnraisable(where.ptr()); });
}

void write_unraisable(nb::python_error& e, const char* where) noexcept {
  PyObject* context = PyUnicode_FromString(where);
  if (!context) PyErr_Clear();
  e.restore();
  write_unraisable(nb::handle(context));
  Py_XDECREF(context);
}

void report_native_exception(const char* where) noexcept {
  // Callers rethrow abi::__forced_unwind before reaching their catch (...),
  // so the exception in flight here is never a thread cancellation.
  try {
    std::string what = "unknown C++ exception";
    try {
      throw;
    } catch (const std::exception& e) {
      what = e.what();
    } catch (...) {
    }
    PyErr_Format(PyExc_RuntimeError, "unexpected native exception: %s", what.c_str());
    nb::python_error err;
    write_unraisable(err, where);
  } catch (...) {
    PyErr_Clear();
  }
}

void raise_error(const wh::Error& e) {
  nb::object exc = make_exception(e);
  PyErr_SetObject(reinterpret_cast<PyObject*>(Py_TYPE(exc.ptr())), exc.ptr());
  throw nb::python_error();
}

bool future_is_done(nb::handle fut) { return future_done(fut); }

void resolve(nb::handle fut, nb::handle value) {
  if (future_done(fut)) return;
  Py_DECREF(call_method(s_set_result(), {fut.ptr(), value.ptr()}));
}

void reject_obj(nb::handle fut, nb::handle exc) {
  if (future_done(fut)) return;
  Py_DECREF(call_method(s_set_exception(), {fut.ptr(), exc.ptr()}));
}

void reject(nb::handle fut, const wh::Error& e) { reject_obj(fut, make_exception(e)); }

wh::Payload to_payload(nb::handle obj, bool borrow_small) {
  wh::Payload p;
  if (obj.is_none()) return p;
  if (PyBytes_Check(obj.ptr())) {
    char* data = nullptr;
    Py_ssize_t n = 0;
    PyBytes_AsStringAndSize(obj.ptr(), &data, &n);
    if (n == 0) return p;
    if (!borrow_small && n <= 4096) return wh::Payload::from_string(std::string(data, static_cast<size_t>(n)));
    p.owner = std::make_shared<PyHandle>(obj);  // zero-copy: bytes are immutable
    p.data = data;
    p.size = static_cast<size_t>(n);
    return p;
  }
  if (PyUnicode_Check(obj.ptr())) {
    Py_ssize_t n = 0;
    const char* s = PyUnicode_AsUTF8AndSize(obj.ptr(), &n);
    if (!s) throw nb::python_error();
    return wh::Payload::from_string(std::string(s, static_cast<size_t>(n)));
  }
  if (const Content* content; nb::try_cast(obj, content) && content) return content->data;
  Py_buffer view;
  if (PyObject_GetBuffer(obj.ptr(), &view, PyBUF_SIMPLE) != 0) throw nb::python_error();
  std::string copy(static_cast<const char*>(view.buf), static_cast<size_t>(view.len));
  PyBuffer_Release(&view);
  return wh::Payload::from_string(std::move(copy));
}

namespace {
std::string to_str(nb::handle o) {
  if (PyUnicode_Check(o.ptr())) {
    // Latin-1, the inverse of how we decode; UTF-8 if there is any other character.
    // CPython stores a string of one byte per character as Latin-1.
    if (PyUnicode_KIND(o.ptr()) == PyUnicode_1BYTE_KIND)
      return std::string(reinterpret_cast<const char*>(PyUnicode_1BYTE_DATA(o.ptr())),
                         static_cast<size_t>(PyUnicode_GET_LENGTH(o.ptr())));
    Py_ssize_t n = 0;
    const char* s = PyUnicode_AsUTF8AndSize(o.ptr(), &n);
    if (!s) throw nb::python_error();
    return std::string(s, static_cast<size_t>(n));
  }
  if (PyBytes_Check(o.ptr())) {
    char* d = nullptr;
    Py_ssize_t n = 0;
    PyBytes_AsStringAndSize(o.ptr(), &d, &n);
    return std::string(d, static_cast<size_t>(n));
  }
  throw nb::type_error("header names and values must be str or bytes");
}
}  // namespace

wh::Headers to_headers(nb::handle seq) {
  wh::Headers out;
  if (seq.is_none()) return out;
  if (PyList_Check(seq.ptr())) out.reserve(static_cast<size_t>(PyList_Size(seq.ptr())));
  for (nb::handle item : seq) {
    if (PyTuple_Check(item.ptr()) && PyTuple_Size(item.ptr()) == 2) {
      out.emplace_back(to_str(PyTuple_GetItem(item.ptr(), 0)), to_str(PyTuple_GetItem(item.ptr(), 1)));
    } else {
      nb::object it = nb::steal(PyObject_GetIter(item.ptr()));
      if (!it) throw nb::python_error();
      nb::object k = nb::steal(PyIter_Next(it.ptr()));
      nb::object v = k ? nb::steal(PyIter_Next(it.ptr())) : nb::object();
      if (!k || !v) throw nb::type_error("headers must be (name, value) pairs");
      out.emplace_back(to_str(k), to_str(v));
    }
  }
  return out;
}

nb::list headers_to_list(const wh::Headers& h) {
  PyObject* list = PyList_New(static_cast<Py_ssize_t>(h.size()));
  if (!list) throw nb::python_error();
  Py_ssize_t i = 0;
  for (auto& [k, v] : h) {
    // Header bytes are not guaranteed to be UTF-8; decode as Latin-1 like
    // the WSGI/ASGI conventions so every byte round-trips.
    PyObject* kk = PyUnicode_DecodeLatin1(k.data(), static_cast<Py_ssize_t>(k.size()), nullptr);
    PyObject* vv = PyUnicode_DecodeLatin1(v.data(), static_cast<Py_ssize_t>(v.size()), nullptr);
    if (!kk || !vv) {
      Py_XDECREF(kk);
      Py_XDECREF(vv);
      Py_DECREF(list);
      throw nb::python_error();
    }
    PyObject* t = PyTuple_New(2);
    PyTuple_SetItem(t, 0, kk);
    PyTuple_SetItem(t, 1, vv);
    PyList_SetItem(list, i++, t);
  }
  return nb::steal<nb::list>(list);
}

nb::list headers_to_raw_list(const wh::Headers& h) {
  nb::object list = nb::steal(PyList_New(static_cast<Py_ssize_t>(h.size())));
  if (!list) throw nb::python_error();
  Py_ssize_t i = 0;
  for (const auto& [k, v] : h) {
    nb::object name = nb::steal(PyBytes_FromStringAndSize(nullptr, static_cast<Py_ssize_t>(k.size())));
    nb::object value = nb::steal(PyBytes_FromStringAndSize(v.data(), static_cast<Py_ssize_t>(v.size())));
    nb::object field = nb::steal(PyTuple_New(2));
    if (!name || !value || !field) throw nb::python_error();
    std::ranges::transform(k, PyBytes_AsString(name.ptr()), wh::ascii_lower);
    PyTuple_SetItem(field.ptr(), 0, name.release().ptr());
    PyTuple_SetItem(field.ptr(), 1, value.release().ptr());
    PyList_SetItem(list.ptr(), i++, field.release().ptr());
  }
  return nb::steal<nb::list>(list.release());
}

}  // namespace whpy
