#include "client/request.hpp"

namespace wh {

std::string Origin::authority() const {
  std::string h = host.find(':') != std::string::npos ? "[" + host + "]" : host;
  bool default_port = ((scheme == "http" || scheme == "ws") && port == 80) ||
                      ((scheme == "https" || scheme == "wss") && port == 443);
  if (!default_port) h += ":" + std::to_string(port);
  return h;
}

// ------------------------------------------------------------ ResponseBody
void ResponseBody::push(Payload p) {
  if (cancelled_ || eof_) return;
  if (p.size == 0) return;
  queued_ += p.size;
  chunks_.push_back(std::move(p));
  pump();
}

void ResponseBody::finish(Error err) {
  if (eof_) return;
  eof_ = true;
  err_ = std::move(err);
  pump();
}

void ResponseBody::pump() {
  if (!waiter_) return;
  if (!chunks_.empty()) {
    auto cb = std::move(waiter_);
    waiter_ = nullptr;
    Payload p = std::move(chunks_.front());
    chunks_.pop_front();
    bool was_full = queued_ >= high_water_;
    queued_ -= p.size;
    cb(std::move(p), false, {});
    if (was_full && queued_ < high_water_ && on_drain_) on_drain_();
    return;
  }
  if (eof_) {
    auto cb = std::move(waiter_);
    waiter_ = nullptr;
    if (err_)
      cb({}, false, err_);
    else
      cb({}, true, {});
  }
}

void ResponseBody::read(ChunkCb cb) {
  auto self = shared_from_this();
  auto fn = [self, cb = std::move(cb)]() mutable {
    if (self->cancelled_) {
      cb({}, false, Error::make(ErrorKind::cancelled, "response stream closed"));
      return;
    }
    if (self->waiter_) {
      cb({}, false, Error::make(ErrorKind::invalid, "concurrent reads on response stream"));
      return;
    }
    self->waiter_ = std::move(cb);
    self->pump();
    if (self->waiter_ && !self->eof_ && self->on_drain_) self->on_drain_();
  };
  if (io_.in_thread())
    fn();
  else
    io_.submit(std::move(fn));
}

void ResponseBody::cancel() {
  auto self = shared_from_this();
  auto fn = [self] {
    if (self->cancelled_) return;
    self->cancelled_ = true;
    self->chunks_.clear();
    self->queued_ = 0;
    if (self->waiter_) {
      auto cb = std::move(self->waiter_);
      self->waiter_ = nullptr;
      cb({}, false, Error::make(ErrorKind::cancelled, "response stream closed"));
    }
    if (!self->eof_ && self->on_cancel_) {
      auto c = std::move(self->on_cancel_);
      self->on_cancel_ = nullptr;
      c();
    }
  };
  if (io_.in_thread())
    fn();
  else
    io_.submit(std::move(fn));
}

// ---------------------------------------------------------- PendingRequest
PendingRequest::PendingRequest(IoThread& io_thread, ClientRequest r, ResponseCb cb)
    : req(std::move(r)), io(io_thread), deadline(io_thread), cb_(std::move(cb)) {}

PendingRequest::~PendingRequest() {
  if (!fired_ && cb_) {
    // Never drop a callback: the caller (and Python) is waiting on it.
    auto cb = std::move(cb_);
    cb(nullptr, Error::make(ErrorKind::cancelled, "request abandoned"));
  }
}

bool PendingRequest::deliver_head(int status, Headers headers, const char* version,
                                  std::shared_ptr<const TlsInfo> tls, const std::string& addr,
                                  uint16_t port) {
  if (finished_) return false;
  resp_ = std::make_shared<ClientResponse>();
  resp_->status = status;
  resp_->version = version;
  resp_->headers = std::move(headers);
  resp_->tls = std::move(tls);
  resp_->remote_address = addr;
  resp_->remote_port = port;
  bool has_body = req.method != "HEAD" && status != 204 && status != 304 && !(status >= 100 && status < 200);
  if (req.decompress && has_body) {
    for (auto& [k, v] : resp_->headers) {
      if (iequals(k, "content-encoding")) {
        Error err;
        // Bound the decoded size in both modes: a few hundred compressed
        // bytes can expand to gigabytes.
        uint64_t lim = req.stream ? 0 : req.max_body_size;
        if (req.max_decoded_size && (!lim || req.max_decoded_size < lim)) lim = req.max_decoded_size;
        decoder_ = ContentDecoder::create(v, lim, err);
        if (err) {
          fail(err);
          return false;
        }
        break;
      }
    }
  }
  if (req.stream) {
    resp_->stream = std::make_shared<ResponseBody>(io);
    fired_ = true;
    auto cb = std::move(cb_);
    cb_ = nullptr;
    cb(resp_, {});
  }
  return true;
}

bool PendingRequest::deliver_data(const char* data, size_t n) {
  if (finished_ || !resp_) return false;
  received_ += n;
  if (!req.stream) {
    if (decoder_) {
      if (Error e = decoder_->feed(std::string_view(data, n), resp_->body)) {
        fail(e);
        return false;
      }
    } else {
      if (req.max_body_size && resp_->body.size() + n > req.max_body_size) {
        fail(Error::make(ErrorKind::too_large, "response body exceeds max_body_size"));
        return false;
      }
      resp_->body.append(data, n);
    }
    return true;
  }
  if (decoder_) {
    std::string out;
    if (Error e = decoder_->feed(std::string_view(data, n), out)) {
      fail(e);
      return false;
    }
    if (!out.empty()) resp_->stream->push(Payload::from_string(std::move(out)));
  } else {
    resp_->stream->push(Payload::from_string(std::string(data, n)));
  }
  return true;
}

void PendingRequest::deliver_end(Error err) {
  if (finished_) return;
  if (err) {
    fail(std::move(err));
    return;
  }
  if (!resp_) {
    fail(Error::make(ErrorKind::protocol, "response ended without headers"));
    return;
  }
  if (decoder_) {
    std::string tail;
    if (Error e = decoder_->finish(req.stream ? tail : resp_->body)) {
      fail(e);
      return;
    }
    if (req.stream && !tail.empty()) resp_->stream->push(Payload::from_string(std::move(tail)));
  }
  finished_ = true;
  abort_ = nullptr;
  deadline.cancel();
  if (req.stream) {
    resp_->stream->finish({});
  } else {
    fire({});
  }
}

void PendingRequest::cancel() {
  if (finished_) return;
  cancelled_ = true;
  if (auto a = std::move(abort_)) {
    abort_ = nullptr;
    a();
  }
  fail(Error::make(ErrorKind::cancelled, "request cancelled"));
}

void PendingRequest::fail(Error err) {
  if (finished_) return;
  finished_ = true;
  abort_ = nullptr;
  deadline.cancel();
  if (!fired_) {
    fired_ = true;
    auto cb = std::move(cb_);
    cb_ = nullptr;
    if (cb) cb(nullptr, std::move(err));
  } else if (resp_ && resp_->stream) {
    resp_->stream->finish(std::move(err));
  }
}

void PendingRequest::fire(Error err) {
  if (fired_) return;
  fired_ = true;
  auto cb = std::move(cb_);
  cb_ = nullptr;
  if (cb) cb(err ? nullptr : resp_, std::move(err));
}

bool PendingRequest::wants_more() const {
  if (!req.stream || !resp_ || !resp_->stream) return true;
  return resp_->stream->wants_more();
}

void PendingRequest::set_on_drain(std::function<void()> fn) {
  if (resp_ && resp_->stream) resp_->stream->set_on_drain(std::move(fn));
}

void PendingRequest::set_on_cancel(std::function<void()> fn) {
  if (resp_ && resp_->stream) resp_->stream->set_on_cancel(std::move(fn));
}

}  // namespace wh
