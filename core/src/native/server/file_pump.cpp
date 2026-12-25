#include "server/file_pump.hpp"

#include <unistd.h>

#include <algorithm>
#include <asio.hpp>
#include <cerrno>
#include <new>
#include <utility>
#include <vector>

namespace wh {
namespace {

class FilePump : public std::enable_shared_from_this<FilePump> {
 public:
  FilePump(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, std::shared_ptr<FileBody> file,
           Exchange::DoneCb done)
      : ex_(std::move(ex)), workers_(std::move(workers)), file_(std::move(file)), done_(std::move(done)),
        // Two parts take the memory of one chunk.
        part_(file_->remaining <= file_->chunk ? file_->remaining : (file_->chunk + 1) / 2) {
    file_->workers = workers_;
  }
  ~FilePump() {
    // Dropped unfinished: the I/O thread stopped with a step still queued.
    if (!done_) return;
    try {
      done_(Error::make(ErrorKind::closed, "connection closed"));
    } catch (...) {
    }
  }

  void start(int status, Headers headers) {
    if (ex_->head.method == "HEAD" || status == 204 || status == 304 || !file_->remaining) {
      ex_->respond(status, std::move(headers), {}, last());
      return;
    }
    if (file_->remaining <= part_) {  // one write sends it with the head
      status_ = status;
      headers_ = std::move(headers);
    } else {
      ex_->start_response(status, std::move(headers), [self = shared_from_this()](Error e) {
        if (e) self->end(std::move(e));
      });
    }
    read();
  }

 private:
  static constexpr int kParts = 2;  // read or written at a time

  // A worker reads the next part.
  void read() {
    if (!done_ || reading_ || writing_ >= kParts || !file_->remaining) return;
    reading_ = true;
    const size_t n = static_cast<size_t>(std::min<uint64_t>(file_->remaining, part_));
    std::shared_ptr<char[]> part;
    for (auto& p : parts_)
      if (p.use_count() == 1) part = p;  // nobody writes it any more
    if (!part) {
      part.reset(new (std::nothrow) char[n]);  // (the last part is the smallest)
      if (!part) return fail_later("out of memory for a part of the file");
      parts_.push_back(part);
    }
    const bool queued = workers_->post([self = shared_from_this(), part, n]() mutable {
      size_t got = 0;
      int error = 0;
      while (got < n) {
        const auto at = static_cast<off_t>(self->file_->offset + static_cast<int64_t>(got));
        const ssize_t r = ::pread(self->file_->fd, part.get() + got, n - got, at);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) error = errno;
        if (r <= 0) break;
        got += static_cast<size_t>(r);
      }
      auto ex = self->ex_;
      ex->run_on_io([self = std::move(self), part = std::move(part), n, got, error]() mutable {
        self->on_read(std::move(part), n, got, error);
      });
    });
    if (!queued) fail_later("cannot start a file worker thread");
  }

  // Not at once: the caller is still busy with the exchange.
  void fail_later(const char* why) {
    asio::post(ex_->io().context(), [self = shared_from_this(), why] {
      self->reading_ = false;
      self->fail(Error::make(ErrorKind::internal, why));
    });
  }

  void on_read(std::shared_ptr<char[]> part, size_t n, size_t got, int error) {
    reading_ = false;
    if (!done_) {
      file_.reset();
      return;
    }
    if (error)
      return fail(Error::make(ErrorKind::internal,
                              "file read failed: " + asio::error_code(error, asio::system_category()).message()));
    if (got < n)
      return fail(Error::make(ErrorKind::invalid, "response ended before the declared Content-Length was sent"));
    file_->offset += static_cast<int64_t>(n);
    file_->remaining -= n;
    Payload chunk;
    chunk.data = part.get();
    chunk.size = n;
    chunk.owner = std::move(part);
    if (status_) return ex_->respond(status_, std::move(headers_), std::move(chunk), last());
    ++writing_;
    ex_->write(std::move(chunk), [self = shared_from_this()](Error e) {
      --self->writing_;
      if (e) return self->fail(std::move(e));
      self->read();
    });
    if (!done_) return;  // the write has failed
    if (file_->remaining)
      read();
    else
      ex_->finish({}, last());
  }

  Exchange::DoneCb last() {
    return [self = shared_from_this()](Error e) { self->end(std::move(e)); };
  }

  // Never leave a response that has begun without its end.
  void fail(Error e) {
    if (!done_) return;
    auto ex = ex_;
    end(std::move(e));
    ex->abort();
  }

  void end(Error e) {
    if (!done_) return;
    if (!reading_) file_.reset();  // before the callback: nothing is left to abort
    std::exchange(done_, nullptr)(std::move(e));
  }

  const std::shared_ptr<Exchange> ex_;
  const std::shared_ptr<FileWorkers> workers_;
  std::shared_ptr<FileBody> file_;  // a worker's while it reads
  Exchange::DoneCb done_;           // null once it ran
  const uint64_t part_;             // bytes of a part
  std::vector<std::shared_ptr<char[]>> parts_;
  int status_ = 0;  // of a head that waits for the only part
  Headers headers_;
  int writing_ = 0;
  bool reading_ = false;
};

}  // namespace

void pump_file(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, int status, Headers headers,
               std::shared_ptr<FileBody> file, Exchange::DoneCb done) {
  std::make_shared<FilePump>(std::move(ex), std::move(workers), std::move(file), std::move(done))
      ->start(status, std::move(headers));
}

}  // namespace wh
