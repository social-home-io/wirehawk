#include "client/request.hpp"

#include <algorithm>
#include <charconv>

namespace wh {

Error set_pin(Origin& o, const std::vector<std::string>& addresses) {
  if (addresses.size() > kMaxPinnedAddresses)
    return Error::make(ErrorKind::invalid, "too many pinned addresses (at most " +
                                               std::to_string(kMaxPinnedAddresses) + ")");
  std::vector<std::string> pin;
  for (const auto& s : addresses) {
    // make_address accepts numeric forms only (inet_pton; a scope id after
    // '%' for IPv6): never a name, so this cannot trigger a lookup.
    asio::error_code ec;
    asio::ip::address a;
    if (!s.empty() && s.size() <= 64) a = asio::ip::make_address(s, ec);
    if (s.empty() || s.size() > 64 || ec)
      return Error::make(ErrorKind::invalid, "invalid pinned address: " + printable(s, 64));
    std::string canon = canonical_address(a);
    if (std::find(pin.begin(), pin.end(), canon) == pin.end()) pin.push_back(std::move(canon));
  }
  std::string id;
  for (const auto& a : pin) {
    if (!id.empty()) id += ',';
    id += a;
  }
  o.pin = std::move(pin);
  o.pin_id = std::move(id);
  return {};
}

bool Origin::allows_peer(const std::string& peer) const {
  if (pin.empty()) return true;
  return !peer.empty() && std::find(pin.begin(), pin.end(), peer) != pin.end();
}

std::string canonical_address(const asio::ip::address& a) { return unmapped(a).to_string(); }

asio::ip::address pinned_address(const std::string& a, asio::error_code& ec) {
  return asio::ip::make_address(a, ec);
}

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
  if (eof_ || cancelled_) return;
  eof_ = true;
  err_ = std::move(err);
  pump();
  release_if_over();
}

void ResponseBody::set_keepalive(std::shared_ptr<void> k) {
  std::lock_guard lk(mu_);
  if (!released_) keepalive_ = std::move(k);
}

void ResponseBody::release_if_over() {
  if (!over()) return;
  std::shared_ptr<void> last;  // goes after the lock
  std::lock_guard lk(mu_);
  if (released_) return;
  if (keepalive_) {
    // Behind the calls that are queued: the loop may go with it.
    try {
      io_.try_submit([k = keepalive_] {});
    } catch (const std::bad_alloc&) {
      return;  // the body keeps it until it is destroyed
    }
  }
  released_ = true;
  last.swap(keepalive_);
}

bool ResponseBody::submit(std::function<void()>& task) {
  if (inherited()) {  // before the lock: a thread of the parent may have held it. As IoThread::submit()
    new std::function<void()>(std::exchange(task, {}));
    return true;
  }
  std::lock_guard lk(mu_);  // to be queued before release_if_over() lets go of the loop
  if (released_) return false;
  io_.submit_kept(task);
  return true;
}

bool ResponseBody::in_thread() {
  if (inherited()) return false;
  std::lock_guard lk(mu_);
  return !released_ && io_.in_thread();
}

void ResponseBody::tell_end(ChunkCb& cb) const {
  if (cancelled_)
    tell(cb, Payload{}, false, Error::make(ErrorKind::cancelled, "response stream closed"));
  else if (err_)
    tell(cb, Payload{}, false, err_.copy());
  else
    tell(cb, Payload{}, true, Error{});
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
    tell(cb, std::move(p), false, Error{});
    if (was_full && queued_ < high_water_ && on_drain_) on_drain_();
    release_if_over();
    return;
  }
  if (eof_) {
    auto cb = std::move(waiter_);
    waiter_ = nullptr;
    tell_end(cb);
  }
}

void ResponseBody::read(ChunkCb cb) {
  auto self = shared_from_this();
  auto fn = [self, cb = std::move(cb)]() mutable {
    if (self->over()) {
      self->tell_end(cb);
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
  if (in_thread())
    fn();
  else
    post(std::move(fn));
}

void ResponseBody::cancel() {
  auto self = shared_from_this();
  auto fn = [self] {
    if (self->over()) return;
    self->cancelled_ = true;
    self->chunks_.clear();
    self->queued_ = 0;
    if (self->waiter_) {
      auto cb = std::move(self->waiter_);
      self->waiter_ = nullptr;
      tell(cb, Payload{}, false, Error::make(ErrorKind::cancelled, "response stream closed"));
    }
    if (!self->eof_ && self->on_cancel_) {
      auto c = std::move(self->on_cancel_);
      self->on_cancel_ = nullptr;
      c();
    }
    self->release_if_over();
  };
  if (in_thread())
    fn();
  else
    post(std::move(fn));
}

// ---------------------------------------------------------- PendingRequest
PendingRequest::PendingRequest(IoThread& io_thread, ClientRequest&& r, ResponseCb&& cb)
    : io(io_thread), deadline(io_thread), total_deadline(io_thread) {
  // Not above: the timers need memory.
  req = std::move(r);
  cb_ = std::move(cb);
}

PendingRequest::~PendingRequest() {
  leave_bulk();
  slot.reset();
  if (!finished_) end_upload();
  if (!fired_ && cb_) {
    // Never drop a callback: the caller (and Python) is waiting on it.
    auto cb = std::move(cb_);
    tell(cb, nullptr, Error::make(ErrorKind::cancelled, "request abandoned"));
  }
}

bool PendingRequest::deliver_head(int status, Headers headers, const char* version,
                                  std::shared_ptr<const TlsInfo> tls, const std::string& addr,
                                  uint16_t port, std::string reason) {
  if (finished_) return false;
  resp_ = std::make_shared<ClientResponse>();
  resp_->status = status;
  resp_->reason = std::move(reason);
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
  if (!req.stream && !decoder_ && has_body) {
    for (auto& [k, v] : resp_->headers) {
      if (!iequals(k, "content-length")) continue;
      uint64_t n = 0;
      if (std::from_chars(v.data(), v.data() + v.size(), n).ec != std::errc()) break;
      if (req.max_body_size) n = std::min<uint64_t>(n, req.max_body_size);
      announced_ = static_cast<size_t>(std::min<uint64_t>(n, resp_->body.max_size()));
      break;
    }
  }
  if (req.stream) {
    resp_->stream = std::make_shared<ResponseBody>(io);
    // The caller drives the producer until this callback fires. An early
    // head must not end an upload while the peer still wants its body.
    if (!req.upload || upload_complete_ || req.upload->early_response()) {
      if (producing_) arm_deadline();  // from now on the caller waits for the server
      fire({});
    }
  }
  if (sending_ && !finished_) arm_deadline();  // the longer timeout from now on
  return true;
}

void PendingRequest::upload_complete() {
  upload_complete_ = true;
  sending_ = false;
  if (resp_ && req.stream && !finished_) fire({});
}

bool PendingRequest::deliver_data(const char* data, size_t n) {
  if (finished_ || !resp_) return false;
  received_ += n;
  if (bulk) count_bulk(n);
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
      std::string& body = resp_->body;
      // Not all of what the server announced at once: that is only its claim.
      if (const size_t size = body.size() + n; size > body.capacity() && size <= announced_)
        body.reserve(size > announced_ / 16 ? announced_ : size * 16);
      body.append(data, n);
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
  leave_bulk();
  slot.reset();  // before the caller learns of the end, and sends the next one
  end_upload();
  abort_ = nullptr;
  deadline.cancel();
  total_deadline.cancel();
  if (req.stream) {
    resp_->stream->finish({});
  }
  fire({});
}

void PendingRequest::upgraded(std::shared_ptr<ClientResponse> answer) {
  if (finished_) return;
  resp_ = std::move(answer);
  deliver_end({});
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

void PendingRequest::expire_total() {
  if (finished_) return;
  // Fail first, so the caller sees the timeout rather than the abort hook's
  // own error (HTTP/1.1 fails the request as cancelled when it closes).
  auto abort = std::move(abort_);
  abort_ = nullptr;
  fail(Error::make(ErrorKind::timeout, "total timeout", ErrorDetail::total_timeout));
  if (abort) abort();
}

void PendingRequest::fail(Error err) {
  if (finished_) return;
  finished_ = true;
  leave_bulk();
  slot.reset();  // before the caller learns of the end, and sends the next one
  end_upload();
  abort_ = nullptr;
  deadline.cancel();
  total_deadline.cancel();
  if (!fired_) {
    fired_ = true;
    auto cb = std::move(cb_);
    cb_ = nullptr;
    if (cb) tell(cb, nullptr, std::move(err));
  } else if (resp_ && resp_->stream) {
    resp_->stream->finish(std::move(err));
  }
}

void PendingRequest::count_bulk(size_t n) {
  const auto now = Clock::now();
  if (now - interval_start_ >= timer_duration(kBulkInterval)) {
    if (interval_bytes_ < kBulkBytes) leave_bulk();
    interval_start_ = now;
    interval_bytes_ = 0;
  }
  interval_bytes_ += n;
  if (!in_bulk_ && interval_bytes_ >= kBulkBytes) {
    if (!bulk_quiet_) {
      bulk_quiet_ = std::make_unique<Deadline>(io);
      bulk_quiet_->on_expire([this] { leave_bulk(); });  // a member: it doesn't outlive this
    }
    in_bulk_ = true;
    bulk->fetch_add(1, std::memory_order_relaxed);
  }
  if (in_bulk_) bulk_quiet_->expire_after(kBulkInterval);
}

void PendingRequest::leave_bulk() noexcept {
  if (!std::exchange(in_bulk_, false)) return;
  bulk->fetch_sub(1, std::memory_order_relaxed);
  bulk_quiet_->cancel();
}

void PendingRequest::end_upload() {
  if (req.upload) req.upload->ended();
}

void PendingRequest::fire(Error err) {
  if (fired_) return;
  fired_ = true;
  auto cb = std::move(cb_);
  cb_ = nullptr;
  if (cb) tell(cb, err ? nullptr : resp_, std::move(err));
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
