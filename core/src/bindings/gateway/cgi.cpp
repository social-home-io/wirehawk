#include "gateway/cgi.hpp"  // first: includes Python.h

#include <algorithm>
#include <string>
#include <string_view>

#include "base/common.hpp"
#include "net/transport.hpp"

namespace nb = nanobind;

namespace whpy {
namespace {

// Set variables[name] to the bytes of `value`, each as the character with its number.
void put(PyObject* variables, PyObject* name, std::string_view value) {
  PyObject* v = PyUnicode_DecodeLatin1(value.data(), static_cast<Py_ssize_t>(value.size()), nullptr);
  if (!v) throw nb::python_error();
  const int failed = PyDict_SetItem(variables, name, v);
  Py_DECREF(v);
  if (failed) throw nb::python_error();
}

// A name that is used for each request: made once, and never freed.
#define WH_CGI_NAME(text)                                           \
  ([]() -> PyObject* {                                              \
    static PyObject* const name = PyUnicode_InternFromString(text); \
    if (!name) throw nb::python_error();                            \
    return name;                                                    \
  }())

int hex(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  c = wh::ascii_lower(c);
  return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

std::string percent_decoded(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size() && hex(s[i + 1]) >= 0 && hex(s[i + 2]) >= 0) {
      out.push_back(static_cast<char>(hex(s[i + 1]) * 16 + hex(s[i + 2])));
      i += 2;
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

// `address` without the "::ffff:" that an IPv4 client has on a listener for both families.
std::string_view plain_address(std::string_view address) noexcept {
  constexpr std::string_view mapped = "::ffff:";
  if (address.starts_with(mapped) && address.find('.') != std::string_view::npos) address.remove_prefix(mapped.size());
  return address;
}

void put_header(PyObject* variables, std::string_view name, std::string_view value) {
  if (name.find('_') != std::string_view::npos) return;  // X_Foo would be HTTP_X_FOO, the variable of X-Foo
  PyObject* key = nullptr;
  nb::object made;
  std::string_view separator = ",";
  switch (name.size()) {
    case 5:
      if (wh::iequals(name, "proxy")) return;  // HTTP_PROXY configures HTTP clients (CVE-2016-5385)
      break;
    case 6:
      if (wh::iequals(name, "accept")) key = WH_CGI_NAME("HTTP_ACCEPT");
      if (wh::iequals(name, "cookie")) {
        key = WH_CGI_NAME("HTTP_COOKIE");
        separator = "; ";
      }
      break;
    case 10:
      if (wh::iequals(name, "user-agent")) key = WH_CGI_NAME("HTTP_USER_AGENT");
      break;
    case 12:
      if (wh::iequals(name, "content-type")) key = WH_CGI_NAME("CONTENT_TYPE");
      break;
    case 14:
      if (wh::iequals(name, "content-length")) key = WH_CGI_NAME("CONTENT_LENGTH");
      break;
    case 15:
      if (wh::iequals(name, "accept-encoding")) key = WH_CGI_NAME("HTTP_ACCEPT_ENCODING");
      if (wh::iequals(name, "accept-language")) key = WH_CGI_NAME("HTTP_ACCEPT_LANGUAGE");
      break;
    case 17:
      if (wh::iequals(name, "transfer-encoding")) return;  // the body comes without it
      break;
    default: break;
  }
  if (!key) {
    std::string variable = "HTTP_";
    variable.reserve(variable.size() + name.size());
    for (const char c : name) variable.push_back(c == '-' ? '_' : c >= 'a' && c <= 'z' ? static_cast<char>(c - 32) : c);
    made = nb::steal(PyUnicode_DecodeLatin1(variable.data(), static_cast<Py_ssize_t>(variable.size()), nullptr));
    if (!made) throw nb::python_error();
    key = made.ptr();
  }
  PyObject* before = PyDict_GetItemWithError(variables, key);  // borrowed
  if (!before) {
    if (PyErr_Occurred()) throw nb::python_error();
    put(variables, key, value);
    return;
  }
  nb::object more = nb::steal(PyUnicode_DecodeLatin1(value.data(), static_cast<Py_ssize_t>(value.size()), nullptr));
  nb::object joint =
      nb::steal(PyUnicode_DecodeLatin1(separator.data(), static_cast<Py_ssize_t>(separator.size()), nullptr));
  if (!more || !joint) throw nb::python_error();
  nb::object head = nb::steal(PyUnicode_Concat(before, joint.ptr()));
  nb::object all = head ? nb::steal(PyUnicode_Concat(head.ptr(), more.ptr())) : nb::object();
  if (!all || PyDict_SetItem(variables, key, all.ptr())) throw nb::python_error();
}

}  // namespace

void cgi_variables(const CgiRequest& request, nb::dict into, size_t prefix, std::string_view scheme) {
  PyObject* const env = into.ptr();
  put(env, WH_CGI_NAME("REQUEST_METHOD"), request.method);
  put(env, WH_CGI_NAME("SERVER_PROTOCOL"), std::string("HTTP/").append(request.version));
  const std::string_view target = request.target;
  const size_t mark = target.find('?');
  const std::string_view raw = target.substr(0, mark);
  put(env, WH_CGI_NAME("QUERY_STRING"), mark == std::string_view::npos ? std::string_view() : target.substr(mark + 1));
  put(env, WH_CGI_NAME("REQUEST_URI"), target);
  if (raw.find('%') == std::string_view::npos) {
    put(env, WH_CGI_NAME("PATH_INFO"), raw.substr(std::min(prefix, raw.size())));
  } else {
    const std::string path = percent_decoded(raw);
    put(env, WH_CGI_NAME("PATH_INFO"), std::string_view(path).substr(std::min(prefix, path.size())));
  }
  if (request.remote_address != wh::kUnixPeerAddress || request.remote_port != 0) {
    put(env, WH_CGI_NAME("REMOTE_ADDR"), plain_address(request.remote_address));
    put(env, WH_CGI_NAME("REMOTE_PORT"), std::to_string(request.remote_port));
  }
  // The request is for the authority: that of HTTP/2 and HTTP/3, which have no Host, or of an absolute target.
  std::string_view authority = request.authority;
  bool host = request.version == "2" || request.version == "3";
  for (const auto& [name, value] : request.headers) {
    if (wh::iequals(name, "host")) {
      host = true;
    } else {
      put_header(env, name, value);
    }
  }
  if (authority.empty()) {  // HTTP/1.0
    const bool known = !request.local_address.empty();
    put(env, WH_CGI_NAME("SERVER_NAME"), known ? plain_address(request.local_address) : "localhost");
    put(env, WH_CGI_NAME("SERVER_PORT"),
        known ? std::to_string(request.local_port) : std::string(scheme == "https" ? "443" : "80"));
    return;
  }
  if (host) put(env, WH_CGI_NAME("HTTP_HOST"), authority);
  const size_t colon = authority.rfind(':');
  const bool port = colon != std::string_view::npos && authority.find(']', colon) == std::string_view::npos;
  const std::string_view number = port ? authority.substr(colon + 1) : std::string_view();
  put(env, WH_CGI_NAME("SERVER_NAME"), port ? authority.substr(0, colon) : authority);
  put(env, WH_CGI_NAME("SERVER_PORT"), !number.empty() ? number : scheme == "https" ? "443" : "80");
}

CgiRequest cgi_request(const wh::Exchange& ex, const wh::Headers& headers) {
  return {.method = ex.head.method,
          .target = ex.head.target,
          .version = ex.http_version(),
          .authority = ex.head.authority,
          .remote_address = ex.peer.address,
          .remote_port = ex.peer.port,
          .local_address = ex.peer.local_address,
          .local_port = ex.peer.local_port,
          .headers = headers};
}

bool has_body(const wh::Exchange& ex) noexcept {
  return ex.collecting() || !ex.body_complete || !ex.body.empty() || ex.head.content_length > 0;
}

}  // namespace whpy
