// wirehawk core: IPV6_V6ONLY of listening sockets (TCP and UDP).
#pragma once

#include "base/common.hpp"
#include "base/io.hpp"

namespace wh {

// Set IPV6_V6ONLY on an open IPv6 socket before it is bound. A socket that
// must not take IPv4 connections has to have it: without it, the error ends
// the listen() call. Turning it off is best effort (some systems can't).
template <class Socket>
Error set_v6_only(Socket& s, bool on) {
  asio::error_code ec;
  s.set_option(asio::ip::v6_only(on), ec);
  if (!ec || !on) return {};
  Error e = Error::make_bind("IPV6_V6ONLY", ec);
  e.fatal = true;
  return e;
}

}  // namespace wh
