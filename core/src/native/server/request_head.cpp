#include "server/request_head.hpp"

#include <charconv>

namespace wh {

RequestReject check_request(const RequestHead& h, const HostList& hosts) {
  if (!valid_authority(h.authority)) return {400, "invalid authority"};
  if (h.method == "CONNECT") {
    // Only extended CONNECT (RFC 8441 / RFC 9220) is served; the HTTP/1
    // parser never sets :protocol.
    if (h.protocol.empty()) return {405, "CONNECT is not supported"};
  } else if (!h.protocol.empty()) {
    return {400, ":protocol without CONNECT"};
  }
  // Origin-form, or asterisk-form for OPTIONS (RFC 9112 3.2). The HTTP/1
  // server has already rewritten an http(s) absolute-form target to origin-form;
  // anything else (ftp://h/x, or a :path of x://h/x with :scheme ftp, which the
  // HTTP/2 and HTTP/3 libraries let through) would reach routing as a path no
  // URL can hold.
  if (h.target.empty() || (h.target[0] != '/' && !(h.target == "*" && h.method == "OPTIONS")))
    return {400, "invalid request target"};
  if (!hosts.allows(h.authority)) return {421, "host not allowed"};
  // The body cap is the exchange's (Exchange::body_limit): the application
  // may raise it per route or request, so the declared length is checked
  // when the body is first read, not here.
  return {};
}

bool FieldSection::add(RequestHead& h, const ServerLimits& lim, std::string_view name, std::string_view value) {
  bytes_ += name.size() + value.size() + kFieldOverhead;
  if (bytes_ > hard_cap(lim)) return false;
  if (reject_) return true;
  if (bytes_ > limit(lim)) {
    reject_ = {431, "request header too large"};
    return true;
  }
  if (!name.empty() && name[0] == ':') {
    if (name == ":method") {
      h.method.assign(value);
    } else if (name == ":path") {
      if (target_too_long(value.size(), lim)) {
        reject_ = {414, "request target too long"};
        return true;
      }
      h.target.assign(value);
    } else if (name == ":scheme") {
      h.scheme.assign(value);
    } else if (name == ":authority") {
      h.authority.assign(value);
    } else if (name == ":protocol") {
      h.protocol.assign(value);
    }
    return true;  // the protocol libraries reject unknown pseudo-headers
  }
  if (++count_ > lim.max_headers) {
    reject_ = {431, "too many request headers"};
    return true;
  }
  if (name == "cookie") {  // RFC 9113 8.2.3 / RFC 9114 4.2.1: recombine crumbs
    if (!cookie_.empty()) cookie_ += "; ";
    cookie_.append(value);
    return true;
  }
  h.headers.emplace_back(std::string(name), std::string(value));
  return true;
}

RequestReject FieldSection::finish(RequestHead& h, bool tls, const HostList& allowed) {
  if (!cookie_.empty()) {
    h.headers.emplace_back("cookie", std::move(cookie_));
    cookie_ = std::string();
  }
  // request.secure must reflect the connection, not what the peer claims.
  h.scheme = tls ? "https" : "http";
  if (reject_) return reject_;
  const std::string* host = nullptr;
  int hosts = 0;
  for (auto& [k, v] : h.headers) {  // field names are lower case in HTTP/2 and HTTP/3
    if (k == "host") {
      ++hosts;
      host = &v;
    } else if (k == "content-length") {
      int64_t n = -1;
      auto r = std::from_chars(v.data(), v.data() + v.size(), n);
      if (r.ec == std::errc() && r.ptr == v.data() + v.size() && n >= 0) h.content_length = n;
    }
  }
  if (hosts > 1) return reject_ = {400, "duplicate Host header"};
  if (host) {
    if (h.authority.empty())
      h.authority = *host;
    else if (!iequals(*host, h.authority))
      return reject_ = {400, "Host does not match :authority"};
  }
  return reject_ = check_request(h, allowed);
}

}  // namespace wh
