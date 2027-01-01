// wirehawk core: file response bodies for connections that can't use sendfile() (TLS, HTTP/2, HTTP/3).
#pragma once

#include <memory>

#include "server/exchange.hpp"
#include "server/file_send.hpp"

namespace wh {

// The whole response with `file` as its body: threads of `workers` read it in parts, and `ex` writes them. A
// file of at most file->chunk bytes is one part, sent with the head; the parts of a larger one have half that
// size. One part is read ahead while the one before it goes out, never more: a slow client holds up to
// file->chunk bytes. On the I/O thread; `done` runs once, when all was written or on an
// error. A file that can't be read, or is too short, aborts the exchange.
void pump_file(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, int status, Headers headers,
               std::shared_ptr<FileBody> file, Exchange::DoneCb done);

// The same for a chunk of a response that has started: file->remaining bytes (not 0) of `file`, without the head and
// the end of the response. `done` runs when they were written, and the pump doesn't use `file` any more.
void pump_file_body(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, std::shared_ptr<FileBody> file,
                    Exchange::DoneCb done);

}  // namespace wh
