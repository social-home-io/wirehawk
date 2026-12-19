// wirehawk core: the response-head policy shared by the HTTP/1.1, HTTP/2 and
// HTTP/3 servers. The policy decides which fields are sent and how the body
// is framed; each protocol only serializes the result.
#pragma once

#include <charconv>
#include <string_view>

#include "base/common.hpp"
#include "server/config.hpp"

namespace wh {

// body_size argument of build_response_head() for a response whose length
// is not known up front (start_response, WebSocket handshakes).
inline constexpr int64_t kStreamedBody = -1;

struct ResponseFraming {
  // Content-Length the serializer sends; -1: none. For a streamed HTTP/1.1
  // response -1 means chunked (or close-delimited for HTTP/1.0).
  int64_t content_length = -1;
  // HEAD, 1xx, 204 and 304 responses: no content follows the head.
  bool no_content = false;
  // The handler sent "Connection: close" (HTTP/1.1 only).
  bool close = false;
};

enum class ResponseField {
  plain,
  content_length,
  connection,
  upgrade,
  dropped,  // connection-specific (RFC 9113 8.2.2 / RFC 9114 4.2) or framing: never forwarded
  server,
  date,
  alt_svc,
};

// Case-insensitive classification of a response field name.
inline ResponseField classify_response_field(std::string_view n) noexcept {
  switch (n.size()) {
    case 2:
      if (iequals(n, "te")) return ResponseField::dropped;
      break;
    case 4:
      if (iequals(n, "date")) return ResponseField::date;
      break;
    case 6:
      if (iequals(n, "server")) return ResponseField::server;
      break;
    case 7:
      if (iequals(n, "alt-svc")) return ResponseField::alt_svc;
      if (iequals(n, "upgrade")) return ResponseField::upgrade;
      break;
    case 10:
      if (iequals(n, "connection")) return ResponseField::connection;
      if (iequals(n, "keep-alive")) return ResponseField::dropped;
      break;
    case 14:
      if (iequals(n, "content-length")) return ResponseField::content_length;
      break;
    case 16:
      if (iequals(n, "proxy-connection")) return ResponseField::dropped;
      break;
    case 17:
      if (iequals(n, "transfer-encoding")) return ResponseField::dropped;
      break;
    default:
      break;
  }
  return ResponseField::plain;
}

// Comma-separated, case-insensitive token search ("Connection: keep-alive, close").
bool header_has_token(std::string_view value, std::string_view token) noexcept;

// HTTP/1 reason phrase: the handler's kReasonField if given, else the
// standard phrase. HTTP/2 and HTTP/3 have no reason phrase.
std::string_view response_reason(int status, const Headers& hs) noexcept;

// Applies the response policy. Calls emit(name, value) for every field to
// send, in order: the handler's fields minus kReasonField, Content-Length,
// connection-specific fields (Connection, Keep-Alive, Proxy-Connection,
// Transfer-Encoding, TE; Upgrade too except for HTTP/1.1), then the default
// Server / Date / Alt-Svc fields the handler did not set (Alt-Svc only when
// `alt_svc` is true). Names keep the handler's case; HTTP/2 and HTTP/3
// serializers lower-case them. The caller serializes `out` (Content-Length,
// HTTP/1.1 framing and Connection) itself.
//
// Content-Length policy:
//  * 1xx, 204 and 2xx answers to CONNECT: never;
//  * 304 and streamed responses (body_size == kStreamedBody): the handler's
//    value if it is a valid length, else none;
//  * HEAD with an empty body: the handler's value if valid (RFC 9110 9.3.2,
//    the length of the GET body), else 0;
//  * otherwise: body_size (the handler's value is replaced).
//
// Returns false for a status outside [200, 999] or an invalid field (bad
// name, CR/LF/NUL in a value).
template <class Emit>
bool build_response_head(const ServerConfig& cfg, std::string_view method, int status, const Headers& hs,
                         int64_t body_size, bool http1, bool alt_svc, ResponseFraming& out, Emit&& emit) {
  if (status < 200 || status > 999) return false;
  const bool is_head = method == "HEAD";
  out = ResponseFraming{};
  out.no_content = is_head || status == 204 || status == 304;
  int64_t user_length = -1;
  bool has_server = false, has_date = false, has_alt = false;
  for (const auto& [k, v] : hs) {
    if (!is_valid_field_value(v)) return false;
    if (k == kReasonField) continue;
    if (!is_token(k)) return false;
    switch (classify_response_field(k)) {
      case ResponseField::content_length:
        if (user_length < 0) {
          int64_t n = -1;
          auto r = std::from_chars(v.data(), v.data() + v.size(), n);
          if (r.ec == std::errc() && r.ptr == v.data() + v.size() && n >= 0) user_length = n;
        }
        continue;
      case ResponseField::connection:
        if (http1 && header_has_token(v, "close")) out.close = true;
        continue;
      case ResponseField::dropped:
        continue;
      case ResponseField::upgrade:
        if (!http1) continue;
        break;
      case ResponseField::server:
        has_server = true;
        break;
      case ResponseField::date:
        has_date = true;
        break;
      case ResponseField::alt_svc:
        has_alt = true;
        break;
      case ResponseField::plain:
        break;
    }
    emit(std::string_view(k), std::string_view(v));
  }
  if (!has_server && !cfg.server_header.empty()) emit(std::string_view("Server"), std::string_view(cfg.server_header));
  if (!has_date && cfg.date_header) emit(std::string_view("Date"), http_date_now());
  if (alt_svc && !has_alt && !cfg.alt_svc.empty()) emit(std::string_view("Alt-Svc"), std::string_view(cfg.alt_svc));

  const bool tunnel = method == "CONNECT" && status < 300;
  if (status == 204 || tunnel)
    out.content_length = -1;
  else if (status == 304 || body_size == kStreamedBody)
    out.content_length = user_length;
  else if (is_head && body_size == 0 && user_length >= 0)
    out.content_length = user_length;
  else
    out.content_length = body_size;
  return true;
}

// Trailer fields that may be forwarded: valid, and neither framing nor
// connection-specific fields.
template <class Emit>
void for_each_trailer(const Headers& hs, Emit&& emit) {
  for (const auto& [k, v] : hs) {
    if (!is_token(k) || !is_valid_field_value(v)) continue;
    switch (classify_response_field(k)) {
      case ResponseField::content_length:
      case ResponseField::connection:
      case ResponseField::upgrade:
      case ResponseField::dropped:
        continue;
      default:
        emit(std::string_view(k), std::string_view(v));
    }
  }
}

}  // namespace wh
