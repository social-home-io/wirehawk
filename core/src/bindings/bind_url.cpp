// WHATWG URL parsing (ada): the parser behind wirehawk.http.URL.
#include "pyutil.hpp"  // first: includes Python.h

#include <nanobind/stl/optional.h>

#include <ada.h>

#include <optional>
#include <string_view>

namespace whpy {
namespace {

// UTF-8 view of a str; nullopt for a str that cannot be encoded (lone
// surrogates), which is no URL.
std::optional<std::string_view> utf8(nb::handle s) {
  Py_ssize_t n = 0;
  const char* p = PyUnicode_AsUTF8AndSize(s.ptr(), &n);
  if (!p) {
    PyErr_Clear();
    return std::nullopt;
  }
  return std::string_view(p, static_cast<size_t>(n));
}

// ada's serialisation is ASCII: hosts are punycode, everything else is percent-encoded.
nb::str ascii(std::string_view s) { return nb::str(s.data(), s.size()); }

// s without its first character (the ':' / '?' / '#' delimiter WHATWG getters include).
std::string_view tail(std::string_view s) { return s.empty() ? s : s.substr(1); }

nb::object parse_url(nb::str input, std::optional<nb::str> base) {
  auto in = utf8(input);
  if (!in) return nb::none();
  ada::result<ada::url_aggregator> url;
  if (base) {
    auto b = utf8(*base);
    if (!b) return nb::none();
    auto base_url = ada::parse<ada::url_aggregator>(*b);
    if (!base_url) return nb::none();
    url = ada::parse<ada::url_aggregator>(*in, &*base_url);
  } else {
    url = ada::parse<ada::url_aggregator>(*in);
  }
  if (!url) return nb::none();
  // The getters are views into the one serialised buffer (no copies).
  std::string_view protocol = url->get_protocol();  // "http:"
  protocol.remove_suffix(1);
  const uint32_t port = url->get_components().port;
  // In wirehawk.http.URL's field order, so URL(*parts) builds one.
  return nb::make_tuple(ascii(protocol), ascii(url->get_hostname()),
                        port == ada::url_components::omitted ? nb::object(nb::none()) : nb::object(nb::int_(port)),
                        ascii(url->get_pathname()), ascii(tail(url->get_search())), ascii(tail(url->get_hash())),
                        ascii(url->get_username()), ascii(url->get_password()));
}

}  // namespace

void init_url(nb::module_& m) {
  m.def("parse_url", &parse_url, nb::arg("input"), nb::arg("base") = nb::none(),
        nb::sig("def parse_url(input: str, base: str | None = None)"
                " -> tuple[str, str, int | None, str, str, str, str, str] | None"),
        "Parse ``input`` (resolved against ``base``) as a WHATWG URL with ada.\n\n"
        "Returns ``(scheme, host, port, path, query, fragment, username, password)``\n"
        "as a browser's URL object holds them: scheme without ``:``, userinfo\n"
        "percent-encoded, host ASCII (IDNA UTS 46, IPv4 canonical, IPv6 in\n"
        "brackets), port ``None`` when absent or the scheme's default, query and\n"
        "fragment without ``?`` / ``#``. ``None`` when the input is not a valid URL.");
}

}  // namespace whpy
