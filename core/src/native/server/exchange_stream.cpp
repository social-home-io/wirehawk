#include "server/exchange_stream.hpp"

#include <cstring>

namespace wh {

ExchangeStream::ExchangeStream(std::shared_ptr<Exchange> ex) : ex_(std::move(ex)) { ex_->set_body_timeout(0); }

size_t ExchangeStream::take(asio::mutable_buffer buf) {
  size_t n = std::min(buf.size(), cur_.size - off_);
  std::memcpy(buf.data(), cur_.data + off_, n);
  off_ += n;
  if (off_ >= cur_.size) {
    cur_ = Payload();
    off_ = 0;
  }
  return n;
}

// Completions are always delivered through the I/O thread's queue, never
// inline, like a socket's.
void ExchangeStream::read_some(asio::mutable_buffer buf, IoCallback cb) {
  if (cur_.size > off_) {
    size_t n = take(buf);
    io().submit([cb = std::move(cb), n] { cb({}, n); });
    return;
  }
  if (eof_ || !open_) {
    io().submit([cb = std::move(cb)] { cb(asio::error::eof, 0); });
    return;
  }
  auto self = shared_from_this();
  auto cbp = std::make_shared<IoCallback>(std::move(cb));
  ex_->read_body([self, buf, cbp](Payload p, bool eof, Error err) {
    if (err || eof || p.size == 0) {
      self->eof_ = true;
      auto ec = err ? asio::error_code(asio::error::connection_reset) : asio::error_code(asio::error::eof);
      self->io().submit([cbp, ec] { (*cbp)(ec, 0); });
      return;
    }
    self->cur_ = std::move(p);
    self->off_ = 0;
    size_t n = self->take(buf);
    self->io().submit([cbp, n] { (*cbp)({}, n); });
  });
}

void ExchangeStream::write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
  if (!open_) {
    io().submit([cb = std::move(cb)] { cb(asio::error::broken_pipe, 0); });
    return;
  }
  std::string data;
  size_t total = 0;
  for (auto& b : bufs) total += b.size();
  data.reserve(total);
  for (auto& b : bufs) data.append(static_cast<const char*>(b.data()), b.size());
  ex_->write(Payload::from_string(std::move(data)), [cb = std::move(cb), total](Error e) {
    cb(e ? asio::error_code(asio::error::broken_pipe) : asio::error_code(), e ? 0 : total);
  });
}

void ExchangeStream::close() {
  // WebSocket::finish_close() calls close() right after its close frame was
  // accepted by write(). Resetting the stream here could discard that frame
  // (HTTP/3 completes writes before the peer acknowledged them), so end the
  // stream cleanly (queued data first) and reset only if that fails.
  if (!open_) return;
  open_ = false;
  auto ex = ex_;
  ex->finish({}, [ex](Error e) {
    if (e) ex->abort();
  });
}

void ExchangeStream::abort() {
  if (!open_) return;
  open_ = false;
  ex_->abort();
}

void ExchangeStream::shutdown(std::function<void()> done) {
  if (!open_) {
    if (done) done();
    return;
  }
  open_ = false;
  ex_->finish({}, [done = std::move(done)](Error) {
    if (done) done();
  });
}

}  // namespace wh
