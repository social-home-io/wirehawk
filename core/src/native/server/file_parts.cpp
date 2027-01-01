#include "server/file_parts.hpp"

#include <utility>

#include "server/file_pump.hpp"

namespace wh {
namespace {

class FilePartsSender : public std::enable_shared_from_this<FilePartsSender> {
 public:
  FilePartsSender(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, std::shared_ptr<FileBody> file,
                  FileParts parts, bool direct, Exchange::DoneCb done)
      : ex_(std::move(ex)),
        workers_(std::move(workers)),
        parts_(std::move(parts)),
        direct_(direct),
        file_(std::move(file)),
        done_(std::move(done)) {
    file_->workers = workers_;  // they close it, whatever comes of the response
  }
  ~FilePartsSender() {
    // Dropped unfinished: the I/O thread stopped, or a step had no memory.
    if (!done_) return;
    try {
      done_(Error::make(ErrorKind::closed, "connection closed"));
    } catch (...) {
    }
    try {
      ex_->abort();  // never leave a response that has begun without its end
    } catch (...) {
    }
  }

  void start(int status, Headers headers) {
    if (ex_->head.method == "HEAD" || status == 204 || status == 304)
      return ex_->respond(status, std::move(headers), {}, last());
    ex_->start_response(status, std::move(headers), [self = shared_from_this()](Error e) {
      if (e) self->end(std::move(e));  // no abort: if the head is refused, the application may still answer
    });
    step();
  }

 private:
  // The next part. Nobody else uses the file at this point.
  void step() {
    if (!done_) return;
    if (next_ == parts_.parts.size()) {
      write(parts_.end);
      if (done_) ex_->finish({}, last());
      return;
    }
    const FilePart& part = parts_.parts[next_++];
    file_->offset = part.offset;
    file_->remaining = part.length;
    write(part.head);
    if (!done_) return;  // the write has failed
    auto then = [self = shared_from_this()](Error e) {
      if (e) return self->fail(std::move(e));
      self->step();
    };
    if (direct_)
      ex_->write_file(file_, std::move(then));
    else
      pump_file_body(ex_, workers_, file_, std::move(then));
  }

  // Doesn't wait: what follows is queued behind it.
  void write(const std::string& bytes) {
    Payload chunk;
    chunk.data = bytes.data();
    chunk.size = bytes.size();
    chunk.owner = shared_from_this();
    ex_->write(std::move(chunk), [self = shared_from_this()](Error e) {
      if (e) self->fail(std::move(e));
    });
  }

  Exchange::DoneCb last() {
    return [self = shared_from_this()](Error e) { self->end(std::move(e)); };
  }

  void fail(Error e) {
    if (!done_) return;
    auto ex = ex_;
    end(std::move(e));
    ex->abort();
  }

  void end(Error e) {
    if (!done_) return;
    file_.reset();  // before the callback: nothing is left to abort
    std::exchange(done_, nullptr)(std::move(e));
  }

  const std::shared_ptr<Exchange> ex_;
  const std::shared_ptr<FileWorkers> workers_;
  const FileParts parts_;
  const bool direct_;
  std::shared_ptr<FileBody> file_;
  Exchange::DoneCb done_;  // null once it ran
  size_t next_ = 0;
};

}  // namespace

void send_file_parts(std::shared_ptr<Exchange> ex, std::shared_ptr<FileWorkers> workers, int status, Headers headers,
                     std::shared_ptr<FileBody> file, FileParts parts, bool direct, Exchange::DoneCb done) {
  std::make_shared<FilePartsSender>(std::move(ex), std::move(workers), std::move(file), std::move(parts), direct,
                                    std::move(done))
      ->start(status, std::move(headers));
}

}  // namespace wh
