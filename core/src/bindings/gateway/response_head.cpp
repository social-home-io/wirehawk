#include "gateway/response_head.hpp"  // first: includes Python.h

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>

#include <algorithm>
#include <charconv>
#include <utility>

#include "bind_common.hpp"

namespace whpy {

wh::Headers response_headers(nb::handle seq) {
  wh::Headers h = to_headers(seq);
  for (auto& [k, v] : h) {
    if (k != wh::kReasonField && !wh::is_token(k)) throw nb::value_error(("invalid header name: " + k).c_str());
    if (!wh::is_valid_field_value(v)) throw nb::value_error(("header value contains CR, LF or NUL: " + k).c_str());
  }
  return h;
}

namespace {
bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }
}  // namespace

ResponseHead ResponseHead::parse(const std::string& line, nb::handle fields) {
  ResponseHead head;
  const bool code =
      line.size() >= 3 && std::all_of(line.begin(), line.begin() + 3, is_digit) && (line.size() == 3 || line[3] == ' ');
  if (code) head.status = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
  if (head.status < 200) {
    throw nb::value_error(("invalid status '" + line + "': it is a code from 200 on and a reason, '200 OK'").c_str());
  }
  head.headers = response_headers(fields);
  for (const auto& [name, value] : head.headers) {
    if (name == wh::kReasonField) throw nb::value_error(("invalid header name: " + name).c_str());
    if (!wh::iequals(name, "content-length")) continue;
    int64_t n = -1;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), n);
    if (value.empty() || !is_digit(value[0]) || error != std::errc() || end != value.data() + value.size() ||
        (head.length && *head.length != n)) {
      throw nb::value_error(("invalid Content-Length: " + value).c_str());
    }
    head.length = n;
  }
  if (line.size() > 4) {
    std::string reason = line.substr(4);
    if (!wh::is_valid_field_value(reason)) throw nb::value_error("the reason contains CR, LF or NUL");
    if (reason != wh::reason_phrase(head.status)) head.reason = std::move(reason);
  }
  return head;
}

bool respond_head(wh::Exchange& ex, const ResponseHead& head, wh::Payload body) {
  wh::Headers headers = head.headers;
  if (head.reason) headers.emplace_back(wh::kReasonField, *head.reason);
  if (!ex.try_claim_response()) return false;
  ex.release_websocket();
  ex.respond(head.status, std::move(headers), std::move(body), {}, /*notify_head=*/true);
  return true;
}

void bind_response_head(nb::module_& m) {
  nb::class_<ResponseHead>(
      m, "ResponseHead",
      "A response's status and headers, checked and ready for Exchange.respond_head(). `status` is "
      "a status line as of CGI, '200 OK'. A ValueError for what can't be sent.")
      .def(
          "__init__",
          [](ResponseHead* self, nb::str status, nb::handle headers) {
            new (self) ResponseHead(ResponseHead::parse(to_str(status), headers));
          },
          nb::arg("status"), nb::arg("headers"),
          nb::sig("def __init__(self, status: str, headers: " WH_HEADERS ") -> None"))
      .def_ro("status", &ResponseHead::status)
      .def_prop_ro(
          "reason",
          [](const ResponseHead& h) -> nb::object {
            if (!h.reason) return nb::none();
            nb::object text =
                nb::steal(PyUnicode_DecodeLatin1(h.reason->data(), static_cast<Py_ssize_t>(h.reason->size()), nullptr));
            if (!text) throw nb::python_error();
            return text;
          },
          nb::for_getter(nb::sig("def reason(self, /) -> str | None")), "None: the usual one of the status.")
      .def_ro("length", &ResponseHead::length, "The declared Content-Length.")
      .def_prop_ro(
          "headers", [](const ResponseHead& h) { return headers_to_list(h.headers); },
          nb::for_getter(nb::sig("def headers(self, /) -> list[tuple[str, str]]")));
}

}  // namespace whpy
