// wirehawk core: native server configuration. Mirrors the Python dataclasses
// in wirehawk.web.config (the Python side is the source of truth for
// defaults and validation; these defaults only matter for C++ tests).
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "base/common.hpp"
#include "server/accept_failures.hpp"
#include "server/host_list.hpp"
#include "server/refusals.hpp"

namespace wh {

struct ServerLimits {
  size_t max_request_line = 8 * 1024;
  size_t max_header_size = 16 * 1024;  // total request head bytes
  size_t max_headers = 128;
  uint64_t max_body_size = 64ull * 1024 * 1024;  // 0 = unlimited
  size_t inline_body_limit = 256 * 1024;         // bodies up to this arrive with the request
  size_t body_high_water = 1024 * 1024;          // stream backpressure threshold
  size_t max_connections = 0;                    // 0 = unlimited
  size_t max_connections_per_client = 0;         // 0 = unlimited; see ClientLimiter
  unsigned client_ipv6_prefix = 64;              // IPv6 addresses that share it are one client
  size_t max_websockets = 0;                     // 0 = unlimited; open ones, with those in their handshake
  std::vector<std::string> exempt_clients;       // networks ("10.0.0.0/8") without a per-client limit
};

struct ServerTimeouts {
  double keepalive = 75.0;       // idle keep-alive connection
  double request_header = 30.0;  // first byte -> complete head (slowloris)
  double body_read = 60.0;       // idle gap while receiving a request body
  double body_total = 0;         // until a request body has arrived; 0 = unlimited
  double write = 60.0;           // idle gap while sending a response
  double tls_handshake = 10.0;
};

struct Http1Settings {
  bool enabled = true;
  bool keepalive = true;
  // Pipelined requests are answered in order, one at a time; the next one is
  // parsed as soon as the current response is queued, while fewer than this
  // many responses are still being written (0 behaves like 1: the next
  // request waits until the previous response was written) and they are small
  // (H1ServerConn::may_read_ahead).
  size_t max_pipelined = 16;
};

struct Http2Settings {
  bool enabled = true;
  bool cleartext = true;  // h2c with prior knowledge on plaintext listeners
  uint32_t max_concurrent_streams = 128;
  uint32_t initial_window_size = 1024 * 1024;
  uint32_t connection_window_size = 16 * 1024 * 1024;
  uint32_t max_frame_size = 16 * 1024;
  uint32_t max_header_list_size = 64 * 1024;
  bool enable_connect_protocol = true;  // RFC 8441 (WebSocket over h2)
  uint32_t max_rst_per_second = 100;    // rapid-reset mitigation
};

struct Http3Settings {
  bool enabled = false;  // listeners with ListenSpec::http3 are refused unless set
  uint64_t max_streams_bidi = 100;
  double idle_timeout = 30.0;
  uint64_t initial_max_data = 16 * 1024 * 1024;
  uint64_t initial_max_stream_data = 1024 * 1024;
  uint32_t alt_svc_max_age = 86400;
  uint16_t alt_svc_port = 0;            // 0 = the port of the QUIC listener
  bool enable_connect_protocol = true;  // RFC 9220
};

struct ServerConfig {
  ServerLimits limits;
  ServerTimeouts timeouts;
  Http1Settings http1;
  Http2Settings http2;
  Http3Settings http3;
  std::string server_header = "wirehawk";  // empty: omit
  bool date_header = true;
  unsigned file_threads = 4;  // see FileWorkers
  // Kernel TLS (see kernel_tls.hpp) for files of at least this size, over
  // HTTP/1.x. 0: never.
  uint64_t kernel_tls_min_file = 0;
  std::string alt_svc;     // computed when HTTP/3 listeners exist
  HostList allowed_hosts;  // others get a 421
  // Added to the error responses the server answers itself, before (or
  // without) the application seeing the request: 400, 408, 413, 414, 421, 431,
  // 501, 505 (HTTP/1), 400/421/431/500 (HTTP/2, HTTP/3). Validated by the
  // Python side (token names, no CR/LF/NUL, no framing fields).
  Headers error_headers;
  // Counts what the server refuses by itself. Null: nothing is counted.
  std::shared_ptr<RefusalCounter> refusals;
  // Hears of connections that could not be accepted. May be empty.
  AcceptFailures::Report on_accept_failure;
  // For a server whose handler runs on a pool of threads: watch the client of every exchange from its dispatch
  // on, so that Exchange::disconnected() tells whether it left while the exchange waited for a thread.
  bool watch_clients = false;
};

}  // namespace wh
