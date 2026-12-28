// wirehawk core: request-head validation shared by the HTTP/1.1, HTTP/2 and
// HTTP/3 servers.
#pragma once

#include <string>
#include <string_view>

#include "server/config.hpp"
#include "server/exchange.hpp"

namespace wh {

// A request the server answers itself (the handler never sees it).
struct RequestReject {
  int status = 0;
  const char* reason = nullptr;
  explicit operator bool() const noexcept { return status != 0; }
};

// Request-target length rule of every version (HTTP/1 request-target, :path).
inline bool target_too_long(size_t n, const ServerLimits& lim) noexcept { return n > lim.max_request_line; }

// Checks common to all versions once the request head is complete:
// authority syntax, CONNECT / :protocol, request-target form (origin-form,
// or "*" for OPTIONS). The declared body size is not checked here: it is
// held against the exchange's own cap when the body is first read.
// `hosts` are those it may name (ServerConfig::allowed_hosts).
RequestReject check_request(const RequestHead& h, const HostList& hosts);

// Accumulates one HTTP/2 or HTTP/3 request field section into a RequestHead.
// Size accounting is the same for both: every field (pseudo-headers
// included) costs name + value + kFieldOverhead bytes (the field-section
// size of RFC 9113 6.5.2 / RFC 9114 4.2.2), checked against limit().
class FieldSection {
 public:
  static constexpr size_t kFieldOverhead = 32;
  static size_t limit(const ServerLimits& l) noexcept { return l.max_header_size + l.max_request_line; }
  // Past this the decoder stops (HPACK/QPACK can amplify a small block).
  static size_t hard_cap(const ServerLimits& l) noexcept { return 4 * limit(l); }

  // Adds a request header field. Returns false once the section is past
  // hard_cap(): the protocol then stops decoding the stream altogether.
  bool add(RequestHead& h, const ServerLimits& lim, std::string_view name, std::string_view value);
  // Trailer fields are not used but still count against hard_cap().
  bool add_trailer(const ServerLimits& lim, std::string_view name, std::string_view value) noexcept {
    bytes_ += name.size() + value.size() + kFieldOverhead;
    return bytes_ <= hard_cap(lim);
  }
  // End of the header section: joins cookie crumbs, reconciles Host with
  // :authority (RFC 9113 8.3.1 / RFC 9114 4.3.1), parses Content-Length,
  // sets the scheme from the connection and runs check_request().
  RequestReject finish(RequestHead& h, bool tls, const HostList& allowed);

 private:
  size_t bytes_ = 0;
  size_t count_ = 0;
  RequestReject reject_;
  std::string cookie_;
};

}  // namespace wh
