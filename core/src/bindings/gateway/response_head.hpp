// The head of a response as an application with another interface gives it.
#pragma once

#include "pyutil.hpp"  // first: includes Python.h

#include <cstdint>
#include <optional>
#include <string>

#include "base/common.hpp"
#include "server/exchange.hpp"

namespace whpy {

// Headers for a response, checked: a ValueError in the calling Python frame for what can't be sent.
wh::Headers response_headers(nanobind::handle seq);

// What an application gave as its status line and headers.
struct ResponseHead {
  int status = 0;
  std::optional<std::string> reason;  // unless it is the usual one
  std::optional<int64_t> length;
  wh::Headers headers;

  static ResponseHead parse(const std::string& line, nanobind::handle fields);
};

// Hand over the complete response. False: the exchange has one.
bool respond_head(wh::Exchange& ex, const ResponseHead& head, wh::Payload body);

void bind_response_head(nanobind::module_& m);

}  // namespace whpy
