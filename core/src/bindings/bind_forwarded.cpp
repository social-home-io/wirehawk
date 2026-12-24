// The forwarding headers of a request, read in one pass over its fields.
#include "pyutil.hpp"  // first: includes Python.h

#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "server/forwarded.hpp"

namespace whpy {
namespace {

using wh::forwarded::Address;
using wh::forwarded::Networks;

// The text of a str. Only ASCII characters mean anything in these headers:
// any other one is a "\x80", also a lone surrogate, which has no UTF-8.
std::string_view text(PyObject* s, std::string& buffer) {
  const Py_ssize_t n = PyUnicode_GET_LENGTH(s);
  if (PyUnicode_IS_ASCII(s)) return {static_cast<const char*>(PyUnicode_DATA(s)), static_cast<size_t>(n)};
  buffer.resize(static_cast<size_t>(n));
  const auto kind = PyUnicode_KIND(s);
  const void* data = PyUnicode_DATA(s);
  for (Py_ssize_t i = 0; i < n; ++i) {
    const Py_UCS4 c = PyUnicode_READ(kind, data, i);
    buffer[static_cast<size_t>(i)] = c < 0x80 ? static_cast<char>(c) : '\x80';
  }
  return buffer;
}

// `s` starts with `lower` (lower-case ASCII), letter case aside.
bool starts(std::string_view s, std::string_view lower) noexcept {
  if (s.size() < lower.size()) return false;
  for (size_t i = 0; i < lower.size(); ++i) {
    const char c = s[i];
    if ((c >= 'A' && c <= 'Z' ? static_cast<char>(c | 0x20) : c) != lower[i]) return false;
  }
  return true;
}
bool is(std::string_view s, std::string_view lower) noexcept { return s.size() == lower.size() && starts(s, lower); }

nb::tuple scan_forwarded(nb::list headers, nb::str peer, nb::bytes trusted, nb::object hops, bool strict) {
  std::string buffer;
  const auto networks = Networks::of({trusted.c_str(), trusted.size()});
  if (!networks) throw nb::value_error("malformed trusted networks");
  auto client = wh::forwarded::parse_address(text(peer.ptr(), buffer));
  if (!client) {  // the server records every peer's address when it accepts the connection
    PyErr_Format(PyExc_ValueError, "not an IP address: %R", peer.ptr());
    throw nb::python_error();
  }
  long long max_hops = std::numeric_limits<long long>::max();
  if (!hops.is_none()) {
    int overflow = 0;
    const long long n = PyLong_AsLongLongAndOverflow(hops.ptr(), &overflow);
    if (n == -1 && PyErr_Occurred()) throw nb::python_error();
    if (!overflow) max_hops = n;
  }

  const bool believed = networks->contain(*client);
  bool refused = false;
  // References of their own: an item that is no tuple runs Python code, which may change the list.
  std::vector<nb::object> chain;
  nb::list protos, hosts;
  for (Py_ssize_t i = 0; i < PyList_GET_SIZE(headers.ptr()); ++i) {
    nb::object item = nb::borrow(PyList_GET_ITEM(headers.ptr(), i));
    if (!PyTuple_Check(item.ptr())) {
      item = nb::steal(PySequence_Tuple(item.ptr()));
      if (!item.is_valid()) throw nb::python_error();
    }
    if (PyTuple_GET_SIZE(item.ptr()) != 2) throw nb::value_error("a header item is no (name, value) pair");
    PyObject* key = PyTuple_GET_ITEM(item.ptr(), 0);
    if (!PyUnicode_Check(key)) continue;
    const std::string_view name = text(key, buffer);
    if (!starts(name, "x-forwarded-")) {
      refused = refused || (!believed && (is(name, "forwarded") || is(name, "x-real-ip")));
      continue;
    }
    if (!believed) {
      refused = true;
      continue;
    }
    const std::string_view field = name.substr(12);
    const bool is_for = is(field, "for"), is_proto = is(field, "proto");
    if (!is_for && !is_proto && !is(field, "host")) continue;
    PyObject* value = PyTuple_GET_ITEM(item.ptr(), 1);
    if (!PyUnicode_Check(value)) throw nb::type_error("a header value is no str");
    if (is_for)
      chain.push_back(nb::borrow(value));
    else
      (is_proto ? protos : hosts).append(nb::handle(value));
  }

  // Each proxy appends the address it was called from, so only the right end
  // of the list is reliable: everything left of the first untrusted address
  // is what that client claimed. Several header lines are one list (RFC 9110,
  // section 5.3).
  long long passed = 0;
  bool walking = true;
  for (auto line = chain.rbegin(); line != chain.rend() && (walking || strict) && !refused; ++line) {
    std::string_view rest = text(line->ptr(), buffer);
    for (bool more = true; more && (walking || strict);) {
      const auto comma = rest.rfind(',');
      more = comma != rest.npos;
      const auto hop = wh::forwarded::parse_entry(more ? rest.substr(comma + 1) : rest);
      if (more) rest = rest.substr(0, comma);
      if (!hop) {  // nothing beyond it can be trusted: the last proxy stands for the client
        walking = false;
        refused = true;
        break;
      }
      if (!walking) continue;
      client = hop;
      walking = ++passed != max_hops && networks->contain(*hop);
    }
  }

  nb::object address;
  if (client->v4) {
    const auto& b = client->bytes;
    address = nb::int_(uint32_t{b[0]} << 24 | uint32_t{b[1]} << 16 | uint32_t{b[2]} << 8 | uint32_t{b[3]});
  } else {
    address = nb::bytes(client->bytes.data(), client->bytes.size());
  }
  return nb::make_tuple(address, passed, believed, refused, protos, hosts);
}

}  // namespace

void init_forwarded(nb::module_& m) {
  m.def("scan_forwarded", &scan_forwarded, nb::arg("headers"), nb::arg("peer"), nb::arg("trusted"),
        nb::arg("hops").none(), nb::arg("strict"),
        nb::sig("def scan_forwarded(headers: list[tuple[str, str]], peer: str, trusted: bytes, hops: int | None,"
                " strict: bool) -> tuple[int | bytes, int, bool, bool, list[str], list[str]]"),
        "Read the forwarding headers in one pass.\n\n"
        "Returns ``(client, passed, trusted, refused, protos, hosts)``: the client's\n"
        "address (IPv4 as ``int``, IPv6 as 16 ``bytes``) and how many proxies it is\n"
        "away, whether the peer is in ``trusted``, and if so every line of\n"
        "``X-Forwarded-Proto`` and ``X-Forwarded-Host``. ``refused``: an untrusted\n"
        "peer sent a forwarding header, or an entry of ``X-Forwarded-For`` is no\n"
        "address (``strict``: also one beyond the client). ``trusted`` has 18 bytes\n"
        "per network: IP version, prefix length, address padded with zeros.");
}

}  // namespace whpy
