// The lookups of wirehawk.http.Headers in its list of (name, value) pairs.
#include "pyutil.hpp"  // first: includes Python.h

#include <algorithm>
#include <string_view>

#include "base/common.hpp"

namespace whpy {
namespace {

// A field name to look for, letter case aside: names are the same if their str.lower() is.
class Name {
 public:
  explicit Name(nb::str name) : name_(std::move(name)) {
    if (PyUnicode_IS_ASCII(name_.ptr())) text_ = view(name_.ptr());
  }

  bool matches(PyObject* other) {
    if (text_.data() && PyUnicode_IS_ASCII(other)) return wh::iequals(view(other), text_);
    return matches_unicode(other);  // not valid on the wire
  }

 private:
  static std::string_view view(PyObject* s) noexcept {
    return {static_cast<const char*>(PyUnicode_DATA(s)), static_cast<size_t>(PyUnicode_GET_LENGTH(s))};
  }

  bool matches_unicode(PyObject* other) {
    PyObject* name = name_.ptr();
    const Py_ssize_t n = PyUnicode_GET_LENGTH(name), m = PyUnicode_GET_LENGTH(other);
    for (Py_ssize_t i = 0; i < std::min(n, m); ++i) {
      const Py_UCS4 a = PyUnicode_READ_CHAR(name, i), b = PyUnicode_READ_CHAR(other, i);
      if (special(a) || special(b)) {
        if (!lower_.is_valid()) lower_ = lower(name);
        return PyUnicode_Compare(lower(other).ptr(), lower_.ptr()) == 0;
      }
      if (Py_UNICODE_TOLOWER(a) != Py_UNICODE_TOLOWER(b)) return false;
    }
    return n == m;
  }
  // The only characters that str.lower() doesn't replace by one that depends on nothing else: I with a dot
  // becomes two, and a sigma is another one at the end of a word.
  static bool special(Py_UCS4 c) noexcept { return c == 0x130 || c == 0x3A3; }
  static nb::object lower(PyObject* s) {
    nb::object text = nb::steal(PyUnicode_FromObject(s));  // not a subclass: its lower() might change the list
    if (!text.is_valid()) throw nb::python_error();
    static PyObject* const method = PyUnicode_InternFromString("lower");  // for the life of the process
    if (!method) throw nb::python_error();
    nb::object result = nb::steal(PyObject_CallMethodNoArgs(text.ptr(), method));
    if (!result.is_valid()) throw nb::python_error();
    return result;
  }

  nb::str name_;
  nb::object lower_;       // once it is needed
  std::string_view text_;  // if it is ASCII
};

PyObject* pair_at(const nb::list& items, Py_ssize_t i) {
  PyObject* pair = PyList_GET_ITEM(items.ptr(), i);
  if (!PyTuple_Check(pair) || PyTuple_GET_SIZE(pair) != 2 || !PyUnicode_Check(PyTuple_GET_ITEM(pair, 0)))
    throw nb::type_error("a header item is no (name, value) pair");
  return pair;
}

nb::object first(const nb::list& items, nb::str name, nb::object missing) {
  Name wanted(std::move(name));
  for (Py_ssize_t i = 0; i < PyList_GET_SIZE(items.ptr()); ++i) {
    PyObject* pair = pair_at(items, i);
    if (wanted.matches(PyTuple_GET_ITEM(pair, 0))) return nb::borrow(PyTuple_GET_ITEM(pair, 1));
  }
  return missing;
}

nb::list all(const nb::list& items, nb::str name) {
  Name wanted(std::move(name));
  nb::list out;
  for (Py_ssize_t i = 0; i < PyList_GET_SIZE(items.ptr()); ++i) {
    PyObject* pair = pair_at(items, i);
    if (wanted.matches(PyTuple_GET_ITEM(pair, 0))) out.append(nb::handle(PyTuple_GET_ITEM(pair, 1)));
  }
  return out;
}

nb::list without(const nb::list& items, nb::str name) {
  Name unwanted(std::move(name));
  nb::list out;
  for (Py_ssize_t i = 0; i < PyList_GET_SIZE(items.ptr()); ++i) {
    PyObject* pair = pair_at(items, i);
    if (!unwanted.matches(PyTuple_GET_ITEM(pair, 0))) out.append(nb::handle(pair));
  }
  return out;
}

}  // namespace

void init_headers(nb::module_& m) {
  m.def("_header_first", &first, nb::arg("items"), nb::arg("name"), nb::arg("missing").none(),
        nb::sig("def _header_first[T](items: list[tuple[str, str]], name: str, missing: T, /) -> str | T"));
  m.def("_header_all", &all, nb::sig("def _header_all(items: list[tuple[str, str]], name: str, /) -> list[str]"));
  m.def("_header_without", &without,
        nb::sig("def _header_without(items: list[tuple[str, str]], name: str, /) -> list[tuple[str, str]]"));
}

}  // namespace whpy
