// zlib-ng, ready for use on any thread. Include this and not <zlib-ng.h>.
#pragma once

#include <zlib-ng.h>

namespace wh::codec {

// The library picks its functions for this CPU at its first call and stores them without a lock: a data race if two
// I/O threads make that call together. So it is made here, when the program or the extension is loaded.
inline const bool zlib_ready = [] {
  const uint8_t byte = 0;
  return zng_adler32(1, &byte, 1) != 0;
}();

}  // namespace wh::codec
