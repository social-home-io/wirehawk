// Batch the normalized pairs of a form or query in one Python call.
#include "pyutil.hpp"  // first: includes Python.h

#include <string>
#include <string_view>

#include "codec/form.hpp"

namespace whpy {
namespace {

void quote_into(std::string& out, PyObject* text) {
  if (PyUnicode_IS_ASCII(text)) {
    wh::form::quote_into(out, {static_cast<const char*>(PyUnicode_DATA(text)),
                               static_cast<size_t>(PyUnicode_GET_LENGTH(text))});
    return;
  }
  // Not PyUnicode_AsUTF8AndSize(): it would keep the UTF-8 copy in the caller's string.
  nb::object utf8 = nb::steal(PyUnicode_AsUTF8String(text));
  if (!utf8.is_valid()) throw nb::python_error();
  wh::form::quote_into(out, {PyBytes_AS_STRING(utf8.ptr()), static_cast<size_t>(PyBytes_GET_SIZE(utf8.ptr()))});
}

nb::object urlencode(nb::list pairs) {
  // Only read exact builtins. A subclass can override iteration, str() or
  // encode(), in which case Python retries the whole operation with urllib.
  if (!PyList_CheckExact(pairs.ptr())) return nb::none();
  std::string out;
  for (Py_ssize_t i = 0; i < PyList_GET_SIZE(pairs.ptr()); ++i) {
    PyObject* pair = PyList_GET_ITEM(pairs.ptr(), i);
    if (!PyTuple_CheckExact(pair) || PyTuple_GET_SIZE(pair) != 2) return nb::none();
    PyObject* key = PyTuple_GET_ITEM(pair, 0);
    PyObject* value = PyTuple_GET_ITEM(pair, 1);
    if (!PyUnicode_CheckExact(key) || !PyUnicode_CheckExact(value)) return nb::none();
    if (i) out.push_back('&');
    quote_into(out, key);
    out.push_back('=');
    quote_into(out, value);
  }
  PyObject* result = PyUnicode_DecodeASCII(out.data(), static_cast<Py_ssize_t>(out.size()), nullptr);
  if (!result) throw nb::python_error();
  return nb::steal(result);
}

nb::object decode(std::string_view piece, std::string& scratch) {
  const auto bytes = wh::form::unquote(piece, scratch);
  PyObject* text = PyUnicode_DecodeUTF8(bytes.data(), static_cast<Py_ssize_t>(bytes.size()), "replace");
  if (!text) throw nb::python_error();
  return nb::steal(text);
}

nb::list parse_form(nb::str text, size_t max_fields) {
  if (!PyUnicode_IS_ASCII(text.ptr())) throw nb::value_error("expected ASCII form");
  const std::string_view input(static_cast<const char*>(PyUnicode_DATA(text.ptr())),
                               static_cast<size_t>(PyUnicode_GET_LENGTH(text.ptr())));
  nb::list out;
  if (!out.is_valid()) throw nb::python_error();
  std::string scratch;
  const bool ok = wh::form::parse(input, max_fields, [&](std::string_view key, std::string_view value) {
    auto name = decode(key, scratch);
    auto pair = nb::make_tuple(name, decode(value, scratch));
    if (PyList_Append(out.ptr(), pair.ptr()) < 0) throw nb::python_error();
  });
  if (!ok) throw nb::value_error("Max number of fields exceeded");
  return out;
}

}  // namespace

void init_form(nb::module_& m) {
  m.def("_urlencode", &urlencode, nb::sig("def _urlencode(pairs: list[tuple[str, str]], /) -> str | None"));
  m.def("_parse_form", &parse_form, nb::sig("def _parse_form(text: str, max_fields: int, /) -> list[tuple[str, str]]"));
}

}  // namespace whpy
