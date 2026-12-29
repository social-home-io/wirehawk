// SPDX-License-Identifier: MPL-2.0
// wirehawk.plugins.snitun._native: the Python binding of tunnel.hpp. CPython's limited API only, so
// one binary serves every CPython from 3.12 on. The functions are private to the package: the classes
// in _connector.py are the API, and they check what is passed here.
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <cstring>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include <wirehawk/connector.h>

#include "tunnel.hpp"

namespace {

constexpr const char* handle_name = "wirehawk.plugins.snitun.handle";

whsnitun::Handle* handle_of(PyObject* capsule) {
  return static_cast<whsnitun::Handle*>(PyCapsule_GetPointer(capsule, handle_name));
}

// Runs `call` without the GIL: the host's functions take locks of their own, and wait() blocks.
// Never call this below a noexcept function, a destructor or a catch (...): Python 3.12 and 3.13 end a
// thread that takes the GIL back at exit with pthread_exit(), and unwinding it through one of those aborts
// the process. The core has whpy::GilRelease for that.
template <typename Call>
auto without_gil(Call&& call) {
  PyThreadState* const saved = PyEval_SaveThread();
  auto result = call();
  PyEval_RestoreThread(saved);
  return result;
}

void free_handle(PyObject* capsule) {
  if (auto* handle = static_cast<whsnitun::Handle*>(PyCapsule_GetPointer(capsule, handle_name))) {
    without_gil([&] {
      whsnitun::destroy(handle);
      return 0;
    });
  }
}

std::span<const std::byte> bytes_of(const char* data, Py_ssize_t size) {
  return {reinterpret_cast<const std::byte*>(data), static_cast<std::size_t>(size)};
}

// attach(connector_host, wake_fd) -> handle
PyObject* native_attach(PyObject*, PyObject* args) {
  PyObject* capsule = nullptr;
  int wake_fd = 0;
  if (!PyArg_ParseTuple(args, "Op", &capsule, &wake_fd)) return nullptr;
  if (!PyCapsule_IsValid(capsule, WH_CONNECTOR_CAPSULE)) {
    PyErr_SetString(PyExc_TypeError,
                    "not a connector host of this wirehawk: expected the object that "
                    "Listener.connector_host() returns (capsule " WH_CONNECTOR_CAPSULE ")");
    return nullptr;
  }
  const auto* ref = static_cast<const wh_connector_ref*>(PyCapsule_GetPointer(capsule, WH_CONNECTOR_CAPSULE));
  whsnitun::Handle* handle = nullptr;
  const int rc = without_gil([&] { return whsnitun::attach(ref, wake_fd != 0, &handle); });
  switch (rc) {
    case WH_OK: break;
    case whsnitun::no_memory:
    case WH_E_NOMEM: return PyErr_NoMemory();
    case WH_E_VERSION: {
      unsigned major = 0, minor = 0;
      if (whsnitun::host_version(ref, &major, &minor)) {
        PyErr_Format(PyExc_RuntimeError,
                     "this wirehawk-core cannot serve wirehawk-plugin-snitun: the plugin is built for the connector "
                     "interface %d.%d, and the server offers %u.%u. Install versions of the two that fit",
                     WH_CONNECTOR_MAJOR, WH_CONNECTOR_MINOR, major, minor);
      } else {
        PyErr_Format(PyExc_RuntimeError,
                     "this wirehawk-core cannot serve wirehawk-plugin-snitun: the plugin is built for the connector "
                     "interface %d.%d, and what the server offers is no version of it",
                     WH_CONNECTOR_MAJOR, WH_CONNECTOR_MINOR);
      }
      return nullptr;
    }
    case WH_E_LISTENER_CLOSED:
      PyErr_SetString(PyExc_RuntimeError, "the listener is closed or its server has stopped");
      return nullptr;
    case WH_E_STOPPED:
      PyErr_SetString(PyExc_RuntimeError, "the server's engine is stopped, or this process is the child of a fork()");
      return nullptr;
    default: PyErr_Format(PyExc_RuntimeError, "the server refused the connector (WH_E %d)", rc); return nullptr;
  }
  PyObject* result = PyCapsule_New(handle, handle_name, &free_handle);
  if (result == nullptr) whsnitun::destroy(handle);
  return result;
}

// connect(handle, host, port, timeout_ms, token, aes_key, aes_iv, protocol_version) -> attempt (> 0) or
// a negative result of tunnel.hpp
PyObject* native_connect(PyObject*, PyObject* args) {
  PyObject* capsule = nullptr;
  const char* host = nullptr;
  const char* token = nullptr;
  const char* key = nullptr;
  const char* iv = nullptr;
  Py_ssize_t host_size = 0, token_size = 0, key_size = 0, iv_size = 0;
  unsigned int port = 0, timeout_ms = 0, version = 0;
  if (!PyArg_ParseTuple(args, "Os#IIy#y#y#I", &capsule, &host, &host_size, &port, &timeout_ms, &token, &token_size,
                        &key, &key_size, &iv, &iv_size, &version)) {
    return nullptr;
  }
  whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  if (port == 0 || port > 65535) return PyLong_FromLong(whsnitun::invalid);
  try {
    whsnitun::ConnectArgs connect;
    connect.host.assign(host, static_cast<std::size_t>(host_size));
    connect.port = static_cast<std::uint16_t>(port);
    connect.timeout_ms = timeout_ms;
    connect.credentials.token = snitun::Secret(bytes_of(token, token_size));
    connect.credentials.aes_key = snitun::Secret(bytes_of(key, key_size));
    connect.credentials.aes_iv = snitun::Secret(bytes_of(iv, iv_size));
    connect.credentials.protocol_version = version;
    std::uint64_t attempt = 0;
    const int rc = without_gil([&] { return whsnitun::connect(handle, std::move(connect), &attempt); });
    if (rc != WH_OK) return PyLong_FromLong(rc);
    return PyLong_FromUnsignedLongLong(attempt);
  } catch (const std::bad_alloc&) {
    return PyErr_NoMemory();
  }
}

// disconnect(handle, attempt) -> result
PyObject* native_disconnect(PyObject*, PyObject* args) {
  PyObject* capsule = nullptr;
  unsigned long long attempt = 0;
  if (!PyArg_ParseTuple(args, "OK", &capsule, &attempt)) return nullptr;
  whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  return PyLong_FromLong(without_gil([&] { return whsnitun::disconnect(handle, attempt); }));
}

// set_access_list(handle, action, networks) -> result. action: -1 no list, 0 allow, 1 block. networks:
// 18 bytes each: the family (4 or 6), the prefix length, 16 bytes of address (IPv4 in the first 4).
PyObject* native_set_access_list(PyObject*, PyObject* args) {
  PyObject* capsule = nullptr;
  int action = -1;
  const char* packed = nullptr;
  Py_ssize_t packed_size = 0;
  if (!PyArg_ParseTuple(args, "Oiy#", &capsule, &action, &packed, &packed_size)) return nullptr;
  whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  if (action < -1 || action > 1 || packed_size % 18 != 0) return PyLong_FromLong(whsnitun::invalid);
  try {
    std::optional<snitun::AccessList> list;
    if (action >= 0) {
      list.emplace();
      list->action = action == 0 ? snitun::AccessList::Action::allow : snitun::AccessList::Action::block;
      for (Py_ssize_t at = 0; at < packed_size; at += 18) {
        const auto* entry = reinterpret_cast<const unsigned char*>(packed + at);
        if (entry[0] != 4 && entry[0] != 6) return PyLong_FromLong(whsnitun::invalid);
        snitun::Network network;
        network.address.family = entry[0] == 4 ? snitun::Address::Family::v4 : snitun::Address::Family::v6;
        std::copy(entry + 2, entry + 18, network.address.bytes.begin());
        network.prefix_length = entry[1];
        list->networks.push_back(network);
      }
    }
    return PyLong_FromLong(without_gil([&] { return whsnitun::set_access_list(handle, std::move(list)); }));
  } catch (const std::bad_alloc&) {
    return PyErr_NoMemory();
  }
}

// state(handle) -> (serial, phase, attempt, connect_error, disconnects, disconnect_reason)
PyObject* native_state(PyObject*, PyObject* capsule) {
  const whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  const whsnitun::State state = whsnitun::state(handle);
  return Py_BuildValue("(KiKiKi)", static_cast<unsigned long long>(state.serial), static_cast<int>(state.phase),
                       static_cast<unsigned long long>(state.attempt), state.connect_error,
                       static_cast<unsigned long long>(state.disconnects), state.disconnect_reason);
}

// counters(handle) -> a tuple in the order of whsnitun::Counters
PyObject* native_counters(PyObject*, PyObject* capsule) {
  const whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  const whsnitun::Counters counters = whsnitun::counters(handle);
  PyObject* result = PyTuple_New(whsnitun::Counters::count);
  if (result == nullptr) return nullptr;
  for (unsigned i = 0; i < whsnitun::Counters::count; ++i) {
    PyObject* value = PyLong_FromUnsignedLongLong(counters.value[i]);
    if (value == nullptr || PyTuple_SetItem(result, i, value) != 0) {
      Py_DECREF(result);
      return nullptr;
    }
  }
  return result;
}

// wait(handle, serial, timeout_ms, interruptible) -> whether the state changed. timeout_ms < 0: no
// limit. interruptible: the caller is Python's main thread, the only one that handles signals; the wait
// is then cut into pieces so that Ctrl-C ends it.
PyObject* native_wait(PyObject*, PyObject* args) {
  PyObject* capsule = nullptr;
  unsigned long long serial = 0;
  long long timeout_ms = -1;
  int interruptible = 0;
  if (!PyArg_ParseTuple(args, "OKLp", &capsule, &serial, &timeout_ms, &interruptible)) return nullptr;
  const whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  constexpr long long piece = 200;
  for (;;) {
    long long now = timeout_ms;
    if (interruptible != 0 && (timeout_ms < 0 || timeout_ms > piece)) now = piece;
    if (without_gil([&] { return whsnitun::wait(handle, serial, now); })) Py_RETURN_TRUE;
    if (timeout_ms >= 0) {
      timeout_ms -= now;
      if (timeout_ms <= 0) Py_RETURN_FALSE;
    }
    if (PyErr_CheckSignals() != 0) return nullptr;
  }
}

// fileno(handle) -> the read end of the wake pipe, or -1. The handle owns it.
PyObject* native_fileno(PyObject*, PyObject* capsule) {
  const whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  return PyLong_FromLong(whsnitun::wake_fd(handle));
}

// close(handle): ends the tunnel and the attachment
PyObject* native_close(PyObject*, PyObject* capsule) {
  whsnitun::Handle* handle = handle_of(capsule);
  if (handle == nullptr) return nullptr;
  without_gil([&] {
    whsnitun::close(handle);
    return 0;
  });
  Py_RETURN_NONE;
}

PyMethodDef module_methods[] = {
    {"attach", native_attach, METH_VARARGS, nullptr},
    {"connect", native_connect, METH_VARARGS, nullptr},
    {"disconnect", native_disconnect, METH_VARARGS, nullptr},
    {"set_access_list", native_set_access_list, METH_VARARGS, nullptr},
    {"state", native_state, METH_O, nullptr},
    {"counters", native_counters, METH_O, nullptr},
    {"wait", native_wait, METH_VARARGS, nullptr},
    {"fileno", native_fileno, METH_O, nullptr},
    {"close", native_close, METH_O, nullptr},
    {nullptr, nullptr, 0, nullptr},
};

int module_exec(PyObject* module) {
  // The results of tunnel.hpp that _connector.py tells apart.
  return PyModule_AddIntConstant(module, "BUSY", whsnitun::busy) == 0 &&
                 PyModule_AddIntConstant(module, "INVALID", whsnitun::invalid) == 0 &&
                 PyModule_AddIntConstant(module, "CLOSED", whsnitun::closed) == 0 &&
                 PyModule_AddIntConstant(module, "NO_MEMORY", whsnitun::no_memory) == 0 &&
                 PyModule_AddIntConstant(module, "LISTENER_CLOSED", whsnitun::reason_listener_closed) == 0 &&
                 PyModule_AddIntConstant(module, "NO_TLS", whsnitun::reason_no_tls) == 0 &&
                 PyModule_AddStringConstant(module, "INTERFACE", WH_CONNECTOR_CAPSULE) == 0
             ? 0
             : -1;
}

PyModuleDef_Slot module_slots[] = {
    {Py_mod_exec, reinterpret_cast<void*>(&module_exec)},
    {0, nullptr},
};

PyModuleDef module_def = {
    PyModuleDef_HEAD_INIT,
    "_native",                                  // m_name
    "Native part of wirehawk.plugins.snitun.",  // m_doc
    0,                                          // m_size
    module_methods,                             // m_methods
    module_slots,                               // m_slots
    nullptr,                                    // m_traverse
    nullptr,                                    // m_clear
    nullptr,                                    // m_free
};

}  // namespace

// NOLINTNEXTLINE(bugprone-reserved-identifier): the name Python looks for
PyMODINIT_FUNC PyInit__native(void) { return PyModuleDef_Init(&module_def); }
