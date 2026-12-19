// wirehawk core: process-wide HTTP/3 tuning knobs (mostly for tests).
#pragma once

#include <cstddef>

namespace wh::h3 {

// Address validation policy of HTTP/3 listeners: a Retry packet is sent to
// every new client while at least `n` handshakes are in progress on that
// listener. 0 = always validate, SIZE_MAX = never. Default: 128.
void set_retry_threshold(size_t n) noexcept;
size_t retry_threshold() noexcept;

}  // namespace wh::h3
