// The variables of CGI/1.1 (RFC 3875) for a request, which gateways to other interfaces start from.
#pragma once

#include "pyutil.hpp"  // first: includes Python.h

#include <cstdint>
#include <string_view>

#include "base/common.hpp"
#include "server/exchange.hpp"

namespace whpy {

struct CgiRequest {
  std::string_view method;
  std::string_view target;
  std::string_view version;  // as of Exchange::http_version()
  std::string_view authority;
  std::string_view remote_address;
  uint16_t remote_port = 0;
  std::string_view local_address;
  uint16_t local_port = 0;
  const wh::Headers& headers;
};

// Add the variables of the request to `into`. `prefix`: how much of the decoded path belongs to SCRIPT_NAME,
// which is left to the caller. `scheme`: the one that clients use, for the port of a Host that has none.
void cgi_variables(const CgiRequest& request, nanobind::dict into, size_t prefix, std::string_view scheme);

// The request of an exchange, with these headers.
CgiRequest cgi_request(const wh::Exchange& ex, const wh::Headers& headers);

// Whether the request has a body, here or still to come.
bool has_body(const wh::Exchange& ex) noexcept;

}  // namespace whpy
