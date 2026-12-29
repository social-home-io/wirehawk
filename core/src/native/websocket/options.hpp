// wirehawk core: WebSocket session options.
#pragma once

#include <cstddef>
#include <cstdint>

namespace wh {

struct WsOptions {
  bool is_client = false;
  uint64_t max_message_size = 4ull * 1024 * 1024;
  size_t max_queue = 32;                          // buffered inbound messages before backpressure
  uint64_t max_queue_bytes = 4ull * 1024 * 1024;  // buffered inbound bytes before backpressure
  // Deadline for one whole write (up to 64 queued frames at once), whether or
  // not the peer reads some of it (0: none). It is the only one after an
  // HTTP/1.1 upgrade; an HTTP/2 or HTTP/3 server stream also keeps
  // ServerTimeouts::write, which bounds a stall.
  double write_timeout = 30.0;
  double ping_interval = 20.0;  // from the start or the last answered ping; 0 disables keepalive pings
  double ping_timeout = 20.0;
  double close_timeout = 5.0;
  // permessage-deflate (RFC 7692); `compress` is the negotiated result.
  bool compress = false;
  int server_max_window_bits = 15;
  int client_max_window_bits = 15;
  bool server_no_context_takeover = false;
  bool client_no_context_takeover = false;
  size_t compress_threshold = 128;      // don't compress tiny messages
  uint64_t max_decompressed_ratio = 0;  // 0: only max_message_size applies
};

}  // namespace wh
