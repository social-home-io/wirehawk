// wirehawk core: several parts of a file as one response body (multipart/byteranges).
#pragma once

#include <memory>

#include "server/exchange.hpp"
#include "server/file_send.hpp"

namespace wh {

// The whole response with `parts` of `file` as its body, one after the other. Each part goes the way of a file
// that is sent alone: with Exchange::write_file() if `direct`, otherwise with pump_file_body(). On the I/O thread;
// `done` runs once, when all was written or on an error. A file that can't be read, or is too short, aborts
// the exchange, and no later part is sent.
void send_file_parts(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, int status, Headers headers,
                     std::shared_ptr<FileBody> file, FileParts parts, bool direct, Exchange::DoneCb done);

}  // namespace wh
