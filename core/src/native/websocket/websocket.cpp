#include "websocket/websocket.hpp"

#include <openssl/base64.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <cassert>
#include <charconv>
#include <cstring>
#include <exception>

#include "base/unwind.hpp"

namespace wh {

// ======================================================================
// helpers
// ======================================================================
namespace ws {

std::string accept_key(std::string_view key) {
  static constexpr std::string_view kGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  std::string in;
  in.reserve(key.size() + kGuid.size());
  in.append(key);
  in.append(kGuid);
  uint8_t digest[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const uint8_t*>(in.data()), in.size(), digest);
  char out[64];
  size_t n = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out), digest, sizeof(digest));
  return std::string(out, n);
}

std::string make_key() {
  uint8_t raw[16];
  RAND_bytes(raw, sizeof(raw));
  char out[32];
  size_t n = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out), raw, sizeof(raw));
  return std::string(out, n);
}

bool valid_key(std::string_view key) {
  if (key.size() != 24) return false;
  uint8_t out[32];
  size_t outlen = 0;
  return EVP_DecodeBase64(out, &outlen, sizeof(out), reinterpret_cast<const uint8_t*>(key.data()), key.size()) == 1 &&
         outlen == 16;
}

// UTF-8 validation per RFC 3629 (well-formed byte sequences, Table 3-7 of
// the Unicode standard), with an 8-byte ASCII fast path.
bool valid_utf8(std::string_view s) noexcept {
  const auto* p = reinterpret_cast<const uint8_t*>(s.data());
  const size_t n = s.size();
  size_t i = 0;
  auto cont = [&](size_t k, uint8_t lo = 0x80, uint8_t hi = 0xBF) { return p[k] >= lo && p[k] <= hi; };
  while (i < n) {
    while (i + 8 <= n) {
      uint64_t w;
      std::memcpy(&w, p + i, 8);
      if (w & 0x8080808080808080ull) break;
      i += 8;
    }
    if (i >= n) break;
    const uint8_t c = p[i];
    if (c < 0x80) {
      ++i;
    } else if (c >= 0xC2 && c <= 0xDF) {
      if (i + 1 >= n || !cont(i + 1)) return false;
      i += 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
      if (i + 2 >= n) return false;
      const uint8_t lo = c == 0xE0 ? 0xA0 : 0x80;  // no overlongs
      const uint8_t hi = c == 0xED ? 0x9F : 0xBF;  // no surrogates
      if (!cont(i + 1, lo, hi) || !cont(i + 2)) return false;
      i += 3;
    } else if (c >= 0xF0 && c <= 0xF4) {
      if (i + 3 >= n) return false;
      const uint8_t lo = c == 0xF0 ? 0x90 : 0x80;  // no overlongs
      const uint8_t hi = c == 0xF4 ? 0x8F : 0xBF;  // <= U+10FFFF
      if (!cont(i + 1, lo, hi) || !cont(i + 2) || !cont(i + 3)) return false;
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

void apply_mask(char* data, size_t n, const uint8_t key[4], size_t offset) noexcept {
  uint8_t k[8];
  for (int i = 0; i < 8; ++i) k[i] = key[(offset + static_cast<size_t>(i)) & 3];
  uint64_t k64;
  std::memcpy(&k64, k, 8);
  size_t i = 0;
  for (; i + 8 <= n; i += 8) {
    uint64_t w;
    std::memcpy(&w, data + i, 8);
    w ^= k64;
    std::memcpy(data + i, &w, 8);
  }
  for (; i < n; ++i) data[i] = static_cast<char>(data[i] ^ k[i & 7]);
}

namespace {
std::string_view trim(std::string_view v) {
  while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
  while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
  return v;
}

struct DeflateParams {
  bool ok = true;
  bool server_no_ctx = false, client_no_ctx = false;
  int server_bits = 15, client_bits = 15;
  bool client_bits_present = false, client_bits_valued = false;
};

bool parse_bits(std::string_view v, int& out) {
  if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
  int b = 0;
  auto r = std::from_chars(v.data(), v.data() + v.size(), b);
  if (r.ec != std::errc() || r.ptr != v.data() + v.size() || b < 8 || b > 15) return false;
  out = b;
  return true;
}

// Parse one "permessage-deflate; a; b=c" element.
DeflateParams parse_deflate(std::string_view elem, bool& is_deflate) {
  DeflateParams p;
  size_t semi = elem.find(';');
  is_deflate = trim(elem.substr(0, semi)) == "permessage-deflate";
  if (!is_deflate) return p;
  std::string_view rest = semi == std::string_view::npos ? std::string_view() : elem.substr(semi + 1);
  bool seen[4] = {};
  while (!rest.empty()) {
    size_t s2 = rest.find(';');
    std::string_view kv = trim(rest.substr(0, s2));
    rest = s2 == std::string_view::npos ? std::string_view() : rest.substr(s2 + 1);
    if (kv.empty()) continue;
    size_t eq = kv.find('=');
    std::string_view k = trim(kv.substr(0, eq));
    std::string_view v = eq == std::string_view::npos ? std::string_view() : trim(kv.substr(eq + 1));
    int idx = -1;
    if (k == "server_no_context_takeover") {
      idx = 0;
      p.server_no_ctx = true;
      if (!v.empty()) p.ok = false;
    } else if (k == "client_no_context_takeover") {
      idx = 1;
      p.client_no_ctx = true;
      if (!v.empty()) p.ok = false;
    } else if (k == "server_max_window_bits") {
      idx = 2;
      if (!parse_bits(v, p.server_bits)) p.ok = false;
    } else if (k == "client_max_window_bits") {
      idx = 3;
      p.client_bits_present = true;
      if (!v.empty()) {
        p.client_bits_valued = true;
        if (!parse_bits(v, p.client_bits)) p.ok = false;
      }
    } else {
      p.ok = false;  // unknown parameter: decline this offer
    }
    if (idx >= 0) {
      if (seen[idx]) p.ok = false;  // duplicates are invalid
      seen[idx] = true;
    }
  }
  return p;
}
}  // namespace

bool negotiate_deflate_server(std::string_view offer, WsOptions& o, std::string& response) {
  // Offers are comma separated; accept the first acceptable one.
  while (!offer.empty()) {
    size_t comma = offer.find(',');
    std::string_view elem = offer.substr(0, comma);
    offer = comma == std::string_view::npos ? std::string_view() : offer.substr(comma + 1);
    bool is_deflate = false;
    DeflateParams p = parse_deflate(elem, is_deflate);
    if (!is_deflate || !p.ok) continue;
    o.compress = true;
    o.server_no_context_takeover = o.server_no_context_takeover || p.server_no_ctx;
    o.client_no_context_takeover = o.client_no_context_takeover || p.client_no_ctx;
    o.server_max_window_bits = std::min(o.server_max_window_bits, p.server_bits);
    if (o.server_max_window_bits < 9) o.server_max_window_bits = 9;
    // Only limit the client's window if it said it can be limited.
    if (p.client_bits_present) {
      int want = p.client_bits_valued ? std::min(p.client_bits, o.client_max_window_bits) : o.client_max_window_bits;
      o.client_max_window_bits = std::max(want, 9);
    } else {
      o.client_max_window_bits = 15;
    }
    response = "permessage-deflate";
    if (o.server_no_context_takeover) response += "; server_no_context_takeover";
    if (o.client_no_context_takeover) response += "; client_no_context_takeover";
    if (o.server_max_window_bits < 15)
      response += "; server_max_window_bits=" + std::to_string(o.server_max_window_bits);
    if (p.client_bits_present && o.client_max_window_bits < 15)
      response += "; client_max_window_bits=" + std::to_string(o.client_max_window_bits);
    return true;
  }
  o.compress = false;
  return false;
}

std::string deflate_offer(const WsOptions& o) {
  std::string s = "permessage-deflate; client_max_window_bits";
  if (o.client_max_window_bits < 15) s += "=" + std::to_string(o.client_max_window_bits);
  if (o.server_no_context_takeover) s += "; server_no_context_takeover";
  if (o.client_no_context_takeover) s += "; client_no_context_takeover";
  if (o.server_max_window_bits < 15) s += "; server_max_window_bits=" + std::to_string(o.server_max_window_bits);
  return s;
}

bool accept_deflate_client(std::string_view response, WsOptions& o) {
  bool is_deflate = false;
  DeflateParams p = parse_deflate(response, is_deflate);
  if (!is_deflate || !p.ok) return false;
  if (response.find(',') != std::string_view::npos) return false;  // server must pick one
  o.compress = true;
  o.server_no_context_takeover = p.server_no_ctx;
  o.client_no_context_takeover = p.client_no_ctx || o.client_no_context_takeover;
  o.server_max_window_bits = p.server_bits;
  if (p.client_bits_valued) o.client_max_window_bits = p.client_bits;
  return true;
}

}  // namespace ws

// ======================================================================
// WebSocket
// ======================================================================
namespace {
constexpr size_t kReadChunk = 64 * 1024;
// About what a queued message costs besides its bytes.
constexpr size_t kMessageCost = 128;

// At most `max` bytes of `s`, never splitting a UTF-8 sequence.
std::string utf8_prefix(std::string_view s, size_t max) {
  if (s.size() <= max) return std::string(s);
  size_t n = max;
  while (n > 0 && (static_cast<uint8_t>(s[n]) & 0xC0) == 0x80) --n;
  return std::string(s.substr(0, n));
}

bool valid_close_code(uint16_t c) {
  if (c >= 3000 && c <= 4999) return true;
  switch (c) {
    case 1000:
    case 1001:
    case 1002:
    case 1003:
    case 1007:
    case 1008:
    case 1009:
    case 1010:
    case 1011:
    case 1012:
    case 1013:
    case 1014: return true;
    default: return false;
  }
}
}  // namespace

std::shared_ptr<WebSocket> WebSocket::create(std::shared_ptr<ByteStream> s, WsOptions opts, std::string leftover) {
  return std::shared_ptr<WebSocket>(new WebSocket(std::move(s), opts, std::move(leftover)));
}

WebSocket::WebSocket(std::shared_ptr<ByteStream> s, WsOptions opts, std::string leftover)
    : stream_(std::move(s)),
      io_(&stream_->io()),
      opts_(opts),
      rbuf_(std::move(leftover)),
      ping_timer_(std::in_place, *io_),
      close_timer_(std::in_place, *io_),
      write_timer_(std::in_place, *io_) {
  readchunk_ = std::make_unique_for_overwrite<char[]>(kReadChunk);
  if (opts_.compress) {
    bool client = opts_.is_client;
    int out_bits = client ? opts_.client_max_window_bits : opts_.server_max_window_bits;
    int in_bits = client ? opts_.server_max_window_bits : opts_.client_max_window_bits;
    bool out_reset = client ? opts_.client_no_context_takeover : opts_.server_no_context_takeover;
    bool in_reset = client ? opts_.server_no_context_takeover : opts_.client_no_context_takeover;
    deflater_ = std::make_unique<ws::Deflater>(out_bits, out_reset);
    inflater_ = std::make_unique<ws::Inflater>(in_bits, in_reset);
  }
}

WebSocket::~WebSocket() = default;

void WebSocket::start() {
  auto self = shared_from_this();
  on_io([self] {
    if (self->started_) return;
    self->started_ = true;
    if (self->stream_)
      self->stream_->set_on_lost([weak = self->weak_from_this()] {
        if (auto ws = weak.lock()) ws->give_up();
      });
    self->step([&] { self->arm_ping(); });
    if (!self->rbuf_.empty() && !self->process()) return;
    self->do_read();
  });
}

void WebSocket::arm_ping() {
  if (opts_.ping_interval <= 0 || state_ != State::open) return;
  auto self = shared_from_this();
  ping_timer_->expires_after(timer_duration(awaiting_pong_ ? opts_.ping_timeout : opts_.ping_interval));
  ping_timer_->async_wait([self](const asio::error_code& ec) {
    if (ec || self->state_ != State::open) return;
    // Re-armed by a pong after this wait had ended, before this callback ran.
    if (self->ping_timer_->expiry() > Clock::now()) return;
    if (self->awaiting_pong_) {
      // Reads are paused by inbox backpressure, so a pong may simply be
      // waiting unread: that is the application being slow, not a dead peer.
      bool paused;
      {
        std::lock_guard lk(self->inbox_mu_);
        paused = self->paused_;
      }
      self->step([&] {
        if (paused)
          self->arm_ping();
        else
          self->fail(1011, "keepalive ping timeout");  // a dead peer
      });
      return;
    }
    self->step([&] {
      self->awaiting_pong_ = true;
      self->ping_queued_ = true;
      self->queue_frame(WsMessage::ping, "wh", {}, false, nullptr, /*keepalive=*/true);
      self->arm_ping();
    });
  });
}

void WebSocket::do_read() {
  // A message delivered by process() may ask for the next one: that may be in
  // rbuf_ already, and what is left there must not wait for new bytes.
  if (reading_ || processing_ || state_ == State::closed) return;
  if (pause_if_full()) return;  // backpressure until receive() or take()
  auto self = shared_from_this();
  auto on = [self](const asio::error_code& ec, size_t n) {
    try {
      self->on_read(ec, n);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      // The application's receiver threw. The session is whole (anything else that fails ends it,
      // see process_frames()) and goes on with what the application asks for next, but it must
      // read meanwhile: only a read tells it of the peer's end, and without one the server would
      // count the connection for good.
      self->do_read();
      throw;
    }
  };
  reading_ = true;
  try {
    stream_->read_some(asio::buffer(readchunk_.get(), kReadChunk), std::move(on));
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // no memory to read with, and a session that does not read never hears of its end
    reading_ = false;
    give_up();
  }
}

void WebSocket::give_up() {
  auto self = shared_from_this();
  if (state_ != State::closed) {
    stream_->reset_on_close();  // the peer must not take this for an orderly end
    try {
      lose(Error::kNoMemory);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
    try {
      finish_close(true);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {  // the application's: all is done by then
    }
  }
  // The write in flight may have gone with the memory, without its callback: the senders are told
  // now, as in write_timed_out().
  for (auto& o : inflight_) {
    if (!o.done) continue;
    try {
      std::exchange(o.done, nullptr)(Error::make(ErrorKind::closed, "websocket write failed"));
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  }
}

void WebSocket::on_read(const asio::error_code& ec, size_t n) {
  reading_ = false;
  if (state_ == State::closed) return release_when_idle();
  if (ec) {
    if (!close_received_) {
      lose("connection lost");
      // finish_close() tells a waiting receiver, once try_send() accepts nothing any more.
      if (!waiter_) {
        WsMessage m;
        m.type = WsMessage::close;
        m.close_code = close_code_;
        m.reason = reason_now();
        deliver(std::move(m));
      }
    }
    finish_close();
    return;
  }
  if (rpos_ > 0 && rpos_ == rbuf_.size()) {
    rbuf_.clear();
    rpos_ = 0;
  }
  try {
    rbuf_.append(readchunk_.get(), n);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // these bytes are lost: the stream would go on with a hole
    return give_up();
  }
  if (!process()) return;
  do_read();
}

bool WebSocket::process() {
  if (processing_) return true;  // the caller further up goes on
  struct Scope {                 // also if a callback throws
    bool& flag;
    ~Scope() { flag = false; }
  } scope{processing_ = true};
  return process_frames();
}

bool WebSocket::process_frames() {
  for (;;) {
    if (state_ == State::closed) return false;
    // One read can carry many (compressed) messages: stop expanding them once
    // the application is behind; resume() goes on from rbuf_.
    if (pause_if_full()) break;
    if (close_received_) {  // RFC 6455 1.4: what follows a close frame is ignored
      rbuf_.clear();
      rpos_ = 0;
      break;
    }
    size_t avail = rbuf_.size() - rpos_;
    if (avail < 2) break;
    const auto* p = reinterpret_cast<const uint8_t*>(rbuf_.data() + rpos_);
    bool fin = p[0] & 0x80;
    bool rsv1 = p[0] & 0x40;
    bool rsv23 = p[0] & 0x30;
    int opcode = p[0] & 0x0f;
    bool masked = p[1] & 0x80;
    uint64_t len = p[1] & 0x7f;
    size_t hdr = 2;
    if (len == 126) {
      if (avail < 4) break;
      len = (uint64_t(p[2]) << 8) | p[3];
      hdr = 4;
      if (len < 126) {
        fail(1002, "non-minimal length");
        return false;
      }
    } else if (len == 127) {
      if (avail < 10) break;
      len = 0;
      for (int i = 0; i < 8; ++i) len = (len << 8) | p[2 + i];
      hdr = 10;
      if (len < 65536 || (len >> 63)) {
        fail(1002, "invalid length");
        return false;
      }
    }
    if (rsv23 || (rsv1 && !opts_.compress)) {
      fail(1002, "reserved bits set");
      return false;
    }
    if (masked == opts_.is_client) {
      fail(1002, opts_.is_client ? "masked frame from server" : "unmasked frame from client");
      return false;
    }
    bool control = opcode & 0x8;
    if (control && (len > 125 || !fin)) {
      fail(1002, "invalid control frame");
      return false;
    }
    if (control && rsv1) {
      fail(1002, "compressed control frame");
      return false;
    }
    if (!control && opcode != 0 && opcode != 1 && opcode != 2) {
      fail(1002, "unknown opcode");
      return false;
    }
    if (control && opcode != 8 && opcode != 9 && opcode != 10) {
      fail(1002, "unknown opcode");
      return false;
    }
    uint64_t limit = opts_.max_message_size;
    if (limit && !control && len + frag_.size() > limit) {
      fail(1009, "message too big");
      return false;
    }
    size_t mask_off = hdr;
    if (masked) hdr += 4;
    if (avail < hdr + len) {
      // Make sure the buffer can grow to hold the whole frame.
      if (rpos_ > 0 && rpos_ > rbuf_.size() / 2) {
        rbuf_.erase(0, rpos_);
        rpos_ = 0;
      }
      break;
    }
    char* payload = rbuf_.data() + rpos_ + hdr;
    if (masked) {
      uint8_t key[4];
      std::memcpy(key, p + mask_off, 4);
      ws::apply_mask(payload, static_cast<size_t>(len), key, 0);
    }
    std::string_view pl(payload, static_cast<size_t>(len));
    rpos_ += hdr + static_cast<size_t>(len);
    bool more;
    receiver_threw_ = false;
    try {
      more = handle_frame(opcode, fin, rsv1, pl);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      // The frame is out of the buffer. A receiver that threw had its whole message, and the
      // session goes on. Anything else lost the frame, or a part of what it was to do: the session
      // ends, it does not hand out a message with a hole in it.
      if (!std::exchange(receiver_threw_, false)) give_up();
      throw;
    }
    if (!more) return false;
  }
  if (rpos_ == rbuf_.size()) {
    rbuf_.clear();
    rpos_ = 0;
  }
  return true;
}

bool WebSocket::handle_frame(int opcode, bool fin, bool rsv1, std::string_view pl) {
  switch (opcode) {
    case WsMessage::ping:
      if (state_ == State::open) {
        // RFC 6455 5.5.3: answering only the most recent ping is allowed.
        // Keeps a peer that pings but never reads from growing outq_.
        for (auto it = outq_.begin(); it != outq_.end(); ++it) {
          if (it->opcode == WsMessage::pong && !it->done) {
            outq_.erase(it);
            break;
          }
        }
        queue_frame(WsMessage::pong, pl, {}, false, nullptr);
      }
      return true;
    case WsMessage::pong:
      // An unsolicited one changes nothing, nor does one that overtakes the
      // ping: the next ping would be queued behind it.
      if (awaiting_pong_ && !ping_queued_) {
        awaiting_pong_ = false;
        arm_ping();  // the next ping is due an interval from now, not at the end of the timeout
      }
      return true;
    case WsMessage::close: {
      uint16_t code = 1005;
      std::string reason;
      if (pl.size() == 1) {
        fail(1002, "invalid close payload");
        return false;
      }
      if (pl.size() >= 2) {
        code = static_cast<uint16_t>((uint8_t(pl[0]) << 8) | uint8_t(pl[1]));
        if (!valid_close_code(code)) {
          fail(1002, "invalid close code");
          return false;
        }
        reason.assign(pl.substr(2));
        if (!ws::valid_utf8(reason)) {
          fail(1007, "invalid close reason");
          return false;
        }
      }
      close_received_ = true;
      close_code_ = code;
      note_close(reason, false);
      if (!close_sent_) {
        // Echo the close frame (RFC 6455 5.5.1)
        std::string echo;
        if (code != 1005) {  // the code and reason, so both ends report the same
          echo.push_back(static_cast<char>(code >> 8));
          echo.push_back(static_cast<char>(code & 0xff));
          echo += reason;
        }
        close_sent_ = true;
        state_ = State::closing;
        auto self = shared_from_this();
        queue_frame(WsMessage::close, echo, {}, false, [self](Error) {
          if (!self->opts_.is_client) self->finish_close();
        });
      } else if (!opts_.is_client) {
        finish_close();
      }
      WsMessage m;
      m.type = WsMessage::close;
      m.close_code = code;
      m.reason = std::move(reason);
      deliver(std::move(m));
      if (opts_.is_client) {
        // Client waits for the server to close TCP, bounded by close_timeout.
        auto self = shared_from_this();
        close_timer_->expires_after(timer_duration(opts_.close_timeout));
        close_timer_->async_wait([self](const asio::error_code& ec) {
          if (!ec) self->step([&] { self->finish_close(); });
        });
      }
      return true;
    }
    default: break;
  }
  if (opcode == 0) {
    if (frag_opcode_ == 0) {
      fail(1002, "unexpected continuation");
      return false;
    }
    frag_.append(pl);
  } else {
    if (frag_opcode_ != 0) {
      fail(1002, "expected continuation");
      return false;
    }
    frag_opcode_ = opcode;
    frag_compressed_ = rsv1;
    frag_.assign(pl);
  }
  if (!fin) return true;
  WsMessage m;
  m.type = static_cast<WsMessage::Type>(frag_opcode_);
  if (frag_compressed_) {
    uint64_t cap = opts_.max_message_size;
    if (opts_.max_decompressed_ratio) {
      uint64_t by_ratio = std::max<uint64_t>(frag_.size(), 1) * opts_.max_decompressed_ratio;
      if (!cap || by_ratio < cap) cap = std::max<uint64_t>(by_ratio, 4096);
    }
    Error e = inflater_->decompress(frag_, m.data, cap);
    if (e) {
      fail(e.kind == ErrorKind::too_large ? 1009 : 1007, e.message);
      return false;
    }
  } else {
    m.data = std::move(frag_);
  }
  frag_.clear();
  frag_opcode_ = 0;
  frag_compressed_ = false;
  if (m.type == WsMessage::text && !ws::valid_utf8(m.data)) {
    fail(1007, "invalid UTF-8 in text message");
    return false;
  }
  deliver(std::move(m));
  return true;
}

void WebSocket::deliver(WsMessage m) {
  const bool closes = m.type == WsMessage::close;
  if (closes) leave_place();
  if (ended_ && !closes) return;
  if (waiter_) {
    auto cb = std::move(waiter_);
    waiter_ = nullptr;
    try {
      cb(std::move(m));
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      receiver_threw_ = true;  // the message was the application's by then
      throw;
    }
    return;
  }
  std::lock_guard lk(inbox_mu_);
  if (ended_ && !closes) return;  // just now: end() has emptied the inbox
  inbox_bytes_ += m.data.size();
  inbox_.push_back(std::move(m));
}

bool WebSocket::pause_if_full() {
  std::lock_guard lk(inbox_mu_);
  if (full()) paused_ = true;
  return paused_;
}

std::optional<WsMessage> WebSocket::pop_locked() {
  if (inbox_.empty()) return std::nullopt;
  std::optional<WsMessage> m(std::move(inbox_.front()));
  inbox_.pop_front();
  inbox_bytes_ -= m->data.size();
  return m;
}

std::optional<WsMessage> WebSocket::take() {
  std::optional<WsMessage> m;
  bool more;
  {
    std::lock_guard lk(inbox_mu_);
    if (interrupted_ || putting_back_ || ended_) return std::nullopt;
    m = pop_locked();
    more = paused_ && !resuming_ && roomy();
    if (more) resuming_ = true;
  }
  if (more) {
    try {
      on_io([self = shared_from_this()] { self->resume(); });
    } catch (...) {  // no memory: the message isn't lost, and the next call tries again
      std::lock_guard lk(inbox_mu_);
      resuming_ = false;
    }
  }
  return m;
}

void WebSocket::resume() {
  {
    std::lock_guard lk(inbox_mu_);
    resuming_ = false;
    if (full()) return;
    paused_ = false;
  }
  // Frames left in rbuf_ while the inbox was full come first.
  if (!reading_ && rpos_ < rbuf_.size() && !process()) return;
  do_read();
}

uint64_t WebSocket::receive(RecvCb cb, bool drain) {
  auto self = shared_from_this();
  const uint64_t id = ++next_receive_id_;
  on_io([self, id, drain, cb = std::move(cb)]() mutable {
    std::optional<WsMessage> next;
    bool closing;
    {
      std::lock_guard lk(self->inbox_mu_);
      closing = self->interrupted_ && !drain;
      if (!closing) next = self->pop_locked();
      // A caller that has given up puts it back in its callback: until then, take() must not give that
      // caller the message behind it.
      if (next) ++self->putting_back_;
    }
    if (closing) {  // a local close() runs: only its drain reads
      WsMessage m;
      m.type = WsMessage::closing;
      cb(std::move(m));
      return;
    }
    if (next) {
      {
        struct Scope {  // also if the callback throws
          WebSocket& ws;
          ~Scope() {
            std::lock_guard lk(ws.inbox_mu_);
            --ws.putting_back_;
          }
        } scope{*self};
        cb(std::move(*next));
      }
      self->resume();
      return;
    }
    // Also after end(): its CLOSE may have gone to a receive() that had just given up.
    if (self->state_ == State::closed || (self->ended_ && self->close_sent_)) {
      WsMessage m;
      m.type = WsMessage::close;
      m.close_code = self->close_code_ ? self->close_code_.load() : 1006;
      m.reason = self->reason_now();
      cb(std::move(m));
      return;
    }
    if (self->waiter_) {
      WsMessage m;
      m.type = WsMessage::error;
      m.reason = "concurrent receive() calls";
      cb(std::move(m));
      return;
    }
    self->waiter_ = std::move(cb);
    self->waiter_id_ = id;
    self->resume();
  });
  return id;
}

void WebSocket::cancel_receive(uint64_t id) {
  auto self = shared_from_this();
  on_io([self, id] {
    if (self->waiter_ && self->waiter_id_ == id) self->waiter_ = nullptr;
  });
}

void WebSocket::interrupt_receive() {
  auto self = shared_from_this();
  on_io([self] {
    {
      std::lock_guard lk(self->inbox_mu_);
      self->interrupted_ = true;
    }
    if (!self->waiter_) return;
    auto cb = std::move(self->waiter_);
    self->waiter_ = nullptr;
    WsMessage m;
    m.type = WsMessage::closing;
    cb(std::move(m));
  });
}

void WebSocket::lose(std::string_view reason) {
  // RFC 6455 7.1.5: without a close frame from the peer the close code is
  // 1006. A failure already recorded (fail()) keeps its code and reason.
  if (close_received_ || state_ == State::closed) return;
  {
    std::lock_guard lk(info_mu_);
    if (failed_) return;
  }
  close_code_ = 1006;
  note_close(reason, true);
}

void WebSocket::note_close(std::string_view reason, bool failed) {
  std::lock_guard lk(info_mu_);
  if (failed_) return;  // the failure that ended the session stays
  reason_set_ = true;
  failed_ = failed;
  close_reason_.assign(reason);
}

std::string WebSocket::reason_now() const noexcept {
  std::lock_guard lk(info_mu_);
  try {
    return close_reason_;
  } catch (const std::bad_alloc&) {
    return Error::kNoMemory;
  }
}

std::optional<std::string> WebSocket::close_reason() const {
  std::lock_guard lk(info_mu_);
  if (!reason_set_) return std::nullopt;
  return close_reason_;
}

std::optional<std::string> WebSocket::failure() const {
  std::lock_guard lk(info_mu_);
  if (!failed_) return std::nullopt;
  return close_reason_;
}

void WebSocket::unreceive(WsMessage m) {
  if (m.type != WsMessage::text && m.type != WsMessage::binary && m.type != WsMessage::ping &&
      m.type != WsMessage::pong)
    return;  // close / error messages are regenerated from the state
  {
    std::lock_guard lk(inbox_mu_);
    ++putting_back_;  // take() must not overtake it
  }
  try {
    on_io([self = shared_from_this(), m = std::move(m)]() mutable {
      try {
        self->put_back(std::move(m));
      }
      WH_RETHROW_FORCED_UNWIND
      catch (...) {  // as on the I/O thread, also if that is this one: on_io() throws only if this never ran
      }
    });
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // no memory: this message is lost, but take() still gives the others
    std::lock_guard lk(inbox_mu_);
    --putting_back_;
    throw;
  }
}

void WebSocket::set_max_message_size(uint64_t size) {
  auto self = shared_from_this();
  on_io([self, size] { self->opts_.max_message_size = size; });
}

void WebSocket::put_back(WsMessage m) {
  {
    std::lock_guard lk(inbox_mu_);
    --putting_back_;
    if (ended_) return;
    if (!waiter_) {
      const size_t n = m.data.size();
      inbox_.push_front(std::move(m));
      inbox_bytes_ += n;
      return;
    }
  }
  auto cb = std::exchange(waiter_, nullptr);
  cb(std::move(m));
}

namespace {
// Counts a message in, and out once: by out(), or at the latest when it is destroyed. (A copy, which std::function
// wants to be able to make, counts nothing.)
class Counted {
 public:
  Counted(std::atomic<size_t>& total, size_t n) noexcept : total_(&total), n_(n) {
    total.fetch_add(n, std::memory_order_relaxed);
  }
  Counted(Counted&& o) noexcept : total_(std::exchange(o.total_, nullptr)), n_(o.n_) {}
  Counted(const Counted&) noexcept {}
  Counted& operator=(const Counted&) = delete;
  ~Counted() { out(); }
  void out() noexcept {
    if (auto* total = std::exchange(total_, nullptr)) total->fetch_sub(n_, std::memory_order_relaxed);
  }

 private:
  std::atomic<size_t>* total_ = nullptr;
  size_t n_ = 0;
};
}  // namespace

void WebSocket::send(int opcode, Payload data, DoneCb done) {
  // The session outlives its callbacks: it calls each of them itself, or drops it.
  done = [counted = Counted(unsent_, data.size + kMessageCost), done = std::move(done)](Error e) mutable {
    counted.out();
    if (done) done(std::move(e));
  };
  Told* const told = tell_once(done);
  post_message(opcode, std::move(data), std::move(done), told);
}

void WebSocket::post_message(int opcode, Payload data, DoneCb done, Told* told) {
  auto self = shared_from_this();
  route(
      [self, opcode, data = std::move(data), done = std::move(done)]() mutable {
        if (self->state_ != State::open) {
          if (done) done(Error::make(ErrorKind::closed, "websocket is closed"));
          return;
        }
        if (opcode != WsMessage::text && opcode != WsMessage::binary && opcode != WsMessage::ping &&
            opcode != WsMessage::pong) {
          if (done) done(Error::make(ErrorKind::invalid, "invalid opcode"));
          return;
        }
        bool control = opcode >= 8;
        if (control && data.size > 125) {
          if (done) done(Error::make(ErrorKind::invalid, "control frame payload too large"));
          return;
        }
        if (!control && self->deflater_ && data.size >= self->opts_.compress_threshold) {
          bool sent = false;
          self->step([&] {
            std::string comp;
            if (!self->deflater_->compress(data.view(), comp)) return;
            sent = true;
            Payload p = Payload::from_string(std::move(comp));
            std::string_view v = p.view();
            self->queue_frame(opcode, v, std::move(p), true, std::move(done));
          });
          if (sent || self->state_ == State::closed) return;
        }
        std::string_view v = data.view();
        self->step([&] { self->queue_frame(opcode, v, std::move(data), false, std::move(done)); });
      },
      /*here=*/true, told);
}

bool WebSocket::fits(size_t waiting, size_t size) noexcept {
  return waiting ? size <= kMaxUnsent && waiting + size + kMessageCost <= kMaxUnsent : size <= kMaxAlone;
}

bool WebSocket::try_send(int opcode, Payload& data) {
  if (state_ != State::open || ending_) return false;
  if (opcode != WsMessage::text && opcode != WsMessage::binary) return false;  // send() may refuse it
  const size_t n = data.size + kMessageCost;
  size_t waiting = unsent_.load(std::memory_order_relaxed);
  do {  // of several senders that find nothing waiting, one gets the room
    if (!fits(waiting, data.size)) return false;
  } while (!unsent_.compare_exchange_weak(waiting, waiting + n, std::memory_order_relaxed));
  // As in send(), but small enough for std::function to hold without an allocation.
  try {
    post_message(opcode, std::move(data), [this, n](Error) { unsent_.fetch_sub(n, std::memory_order_relaxed); });
  } catch (...) {  // no memory
    unsent_.fetch_sub(n, std::memory_order_relaxed);
    throw;
  }
  return true;
}

void WebSocket::queue_frame(int opcode, std::string_view payload, Payload keep, bool rsv1, DoneCb done,
                            bool keepalive) {
  Out o;
  o.keepalive = keepalive;
  uint8_t h[14];
  size_t hl = 0;
  h[hl++] = static_cast<uint8_t>(0x80 | (rsv1 ? 0x40 : 0) | (opcode & 0x0f));
  uint8_t mbit = opts_.is_client ? 0x80 : 0;
  size_t n = payload.size();
  if (n < 126) {
    h[hl++] = static_cast<uint8_t>(mbit | n);
  } else if (n <= 0xffff) {
    h[hl++] = static_cast<uint8_t>(mbit | 126);
    h[hl++] = static_cast<uint8_t>(n >> 8);
    h[hl++] = static_cast<uint8_t>(n);
  } else {
    h[hl++] = static_cast<uint8_t>(mbit | 127);
    for (int i = 7; i >= 0; --i) h[hl++] = static_cast<uint8_t>(uint64_t(n) >> (8 * i));
  }
  if (opts_.is_client) {
    uint8_t key[4];
    RAND_bytes(key, 4);
    std::memcpy(h + hl, key, 4);
    hl += 4;
    o.owned.assign(payload);
    ws::apply_mask(o.owned.data(), o.owned.size(), key, 0);
  } else if (keep.size == 0 || keep.data != payload.data()) {
    o.owned.assign(payload);
  } else {
    o.body = std::move(keep);
  }
  o.head.assign(reinterpret_cast<char*>(h), hl);
  o.opcode = opcode;
  o.done = std::move(done);
  outq_.push_back(std::move(o));
  flush();
}

void WebSocket::flush() {
  // One write at a time: also when a callback of the last one sent something.
  if (writing_ || outq_.empty() || state_ == State::closed) return;
  writing_ = true;
  inflight_.clear();
  wbufs_.clear();
  while (!outq_.empty() && inflight_.size() < 64) {
    if (outq_.front().keepalive) ping_queued_ = false;
    inflight_.push_back(std::move(outq_.front()));
    outq_.pop_front();
  }
  for (auto& o : inflight_) {
    wbufs_.emplace_back(o.head.data(), o.head.size());
    if (!o.owned.empty()) wbufs_.emplace_back(o.owned.data(), o.owned.size());
    if (o.body.size) wbufs_.emplace_back(o.body.data, o.body.size);
  }
  auto self = shared_from_this();
  if (opts_.write_timeout > 0) {
    write_timer_->expires_after(timer_duration(opts_.write_timeout));
    std::weak_ptr<WebSocket> w = self;
    write_timer_->async_wait([w, id = write_id_](const asio::error_code& ec) {
      if (ec) return;
      if (auto s = w.lock(); s && s->write_id_ == id) s->step([&] { s->write_timed_out(); });  // peer stopped reading
    });
  }
  stream_->write(wbufs_, [self](const asio::error_code& ec, size_t) {
    self->writing_ = false;
    self->end_write_timeout();
    self->step([&] {
      auto items = std::move(self->inflight_);
      self->inflight_.clear();
      Error err = ec ? Error::make(ErrorKind::closed, "websocket write failed") : Error{};
      if (ec) {
        self->lose("connection lost");
        self->finish_close();  // before the senders know: none of them may queue another message then
      }
      for (auto& o : items)
        if (o.done) o.done(err.copy());
      self->flush();  // nothing, if it has ended
      self->release_when_idle();
    });
  });
}

// cancel() does not reach a timeout that expired already and whose callback is
// queued: its id tells it that it no longer counts (the write is over, or the
// session is closed).
void WebSocket::end_write_timeout() {
  ++write_id_;
  write_timer_->cancel();
}

// An HTTP/2 or HTTP/3 stream may report the write in flight long after its
// reset (or complete it): the senders are told now. The buffers stay until
// then, the stream may refer to them.
void WebSocket::write_timed_out() {
  lose("write timeout");
  std::vector<DoneCb> dones;
  for (auto& o : inflight_)
    if (o.done) dones.push_back(std::exchange(o.done, {}));
  finish_close(/*aborted=*/true);
  for (auto& d : dones) d(Error::make(ErrorKind::closed, "websocket write failed"));
}

void WebSocket::close(uint16_t code, std::string reason, DoneCb done) {
  auto self = shared_from_this();
  Told* const told = tell_once(done);
  // 1005: without a code, as the peer of a relayed session did it.
  const bool valid =
      (code == 1005 && reason.empty()) || (valid_close_code(code) && reason.size() <= 123 && ws::valid_utf8(reason));
  if (valid) ending_ = true;
  route(
      [self, code, valid, reason = std::move(reason), done = std::move(done)]() mutable {
        if (self->close_sent_ || self->state_ == State::closed) {
          if (done) done({});
          return;
        }
        if (!valid) {
          if (done) done(Error::make(ErrorKind::invalid, "invalid close code or reason too long"));
          return;
        }
        self->step([&] {
          self->begin_close(code, reason);
          if (done) done({});
          self->do_read();
        });
      },
      /*here=*/true, told);
}

void WebSocket::begin_close(uint16_t code, std::string_view reason) {
  std::string pl;
  if (code != 1005) {
    pl.push_back(static_cast<char>(code >> 8));
    pl.push_back(static_cast<char>(code & 0xff));
    pl += reason;
  }
  close_sent_ = true;
  state_ = State::closing;
  close_code_ = code;
  note_close(reason, false);
  queue_frame(WsMessage::close, pl, {}, false, nullptr);
  // Wait for the peer's close frame, bounded by close_timeout.
  close_timer_->expires_after(timer_duration(opts_.close_timeout));
  close_timer_->async_wait([self = shared_from_this()](const asio::error_code& ec) {
    if (ec) return;
    self->step([&] {
      self->lose("close handshake timeout");  // the peer never answered our close frame
      self->finish_close();
    });
  });
}

void WebSocket::end(uint16_t code, std::string reason) {
  if (!valid_close_code(code) || reason.size() > 123 || !ws::valid_utf8(reason)) {
    code = 1008;
    reason.clear();
  }
  // Here, not on the I/O thread: that may be busy with what the peer sends, and take() must give none of it
  // once this has returned.
  std::deque<WsMessage> dropped;  // freed without the lock
  {
    std::lock_guard lk(inbox_mu_);
    if (interrupted_ || end_posted_) return;
    ended_ = true;
    dropped.swap(inbox_);
    inbox_bytes_ = 0;
  }
  ending_ = true;
  auto close = [self = shared_from_this(), code, reason = std::move(reason)] {
    self->step([&] {
      if (!self->close_sent_ && self->state_ != State::closed) self->begin_close(code, reason);
      WsMessage m;
      m.type = WsMessage::close;
      m.close_code = self->close_code_;
      m.reason = self->reason_now();
      self->deliver(std::move(m));
      if (self->state_ != State::closed) self->resume();  // read on for the peer's close frame
    });
  };
  on_io(std::move(close));  // twice does no harm, if two threads end the session
  std::lock_guard lk(inbox_mu_);
  end_posted_ = true;
}

void WebSocket::fail(uint16_t code, std::string reason) {
  if (state_ == State::closed) return;
  note_close(reason, true);
  WsMessage m;
  m.type = WsMessage::close;
  m.close_code = code;
  m.reason = reason;
  if (!close_sent_) {
    std::string pl;
    pl.push_back(static_cast<char>(code >> 8));
    pl.push_back(static_cast<char>(code & 0xff));
    pl += utf8_prefix(reason, 123);
    close_sent_ = true;
    state_ = State::closing;
    close_code_ = code;
    auto self = shared_from_this();
    queue_frame(WsMessage::close, pl, {}, false, [self](Error) { self->finish_close(); });
    // The close frame may never drain (a peer that stopped reading, with
    // write_timeout disabled): bound the wait so the session always ends.
    close_timer_->expires_after(timer_duration(opts_.close_timeout > 0 ? opts_.close_timeout : 5.0));
    close_timer_->async_wait([self](const asio::error_code& ec) {
      if (!ec) self->step([&] { self->finish_close(); });
    });
  } else {
    finish_close();
  }
  deliver(std::move(m));
}

void WebSocket::when_answered(std::function<void()> cb) {
  assert(close_sent_ || state_ == State::closed);
  if (state_ == State::closed || (!writing_ && outq_.empty())) {
    cb();
    return;
  }
  auto once = [f = std::make_shared<std::function<void()>>(std::move(cb))] {
    if (auto run = std::exchange(*f, {})) run();
  };
  Out& last = outq_.empty() ? inflight_.back() : outq_.back();  // nothing is queued after a close frame
  last.done = [once, done = std::move(last.done)](Error e) {
    if (done) done(std::move(e));
    once();
  };
  add_on_close(once);
  if (opts_.is_client) return;  // close_timer_ already bounds it (or will: handle_frame())
  close_timer_->expires_after(timer_duration(opts_.close_timeout));
  close_timer_->async_wait([once](const asio::error_code& ec) {
    if (!ec) once();
  });
}

void WebSocket::abort() {
  ending_ = true;
  leave_place();  // now: the caller may open the next one before the I/O thread gets here
  auto self = shared_from_this();
  on_io([self] { self->step([&] { self->finish_close(); }); });
}

void WebSocket::finish_close(bool aborted) {
  if (state_ == State::closed) return;
  state_ = State::closed;
  leave_place();
  ping_timer_->cancel();
  close_timer_->cancel();
  end_write_timeout();
  if (close_code_ == 0) close_code_ = 1006;
  {
    std::lock_guard lk(info_mu_);
    reason_set_ = true;  // e.g. abort(): no reason, but closed
  }
  // What a callback of the application throws keeps nothing here from happening: the stream is
  // closed, and whoever waits for the end (the server's books) hears of it. The first of them is
  // thrown on when all of it is done.
  std::exception_ptr thrown;
  for (auto& o : outq_) {
    if (!o.done) continue;
    try {
      o.done(Error::make(ErrorKind::closed, "websocket closed"));
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      if (!thrown) thrown = std::current_exception();
    }
  }
  outq_.clear();
  try {
    if (aborted)
      stream_->abort();
    else
      stream_->close();
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    if (!thrown) thrown = std::current_exception();
  }
  if (waiter_) {
    auto cb = std::move(waiter_);
    waiter_ = nullptr;
    WsMessage m;
    m.type = WsMessage::close;
    m.close_code = close_code_;
    m.reason = reason_now();
    try {
      cb(std::move(m));
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {  // the receiver's
      if (!thrown) thrown = std::current_exception();
    }
  }
  for (auto& cb : std::exchange(on_close_, {})) {
    try {
      cb();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      if (!thrown) thrown = std::current_exception();
    }
  }
  release_when_idle();
  if (thrown) std::rethrow_exception(thrown);
}

void WebSocket::release_when_idle() {
  if (!keepalive_ || releasing_ || state_ != State::closed || reading_ || writing_) return;
  // Not here: the stream and the session's own code are still running. (A loop
  // that was told to stop goes with the session, as if it had not ended.)
  // Without memory the session keeps what it has, as in release_io().
  try {
    io_->try_submit([self = shared_from_this()] { self->release_io(); });
    releasing_ = true;
  } catch (const std::bad_alloc&) {
  }
}

void WebSocket::release_io() {
  // Calls submitted before `draining_` is set are still queued: the end goes behind
  // them. It also comes if the loop doesn't run it any more, when the loop drops it.
  struct End {
    std::shared_ptr<void> keepalive;  // destroyed last: the loop may go with it
    std::shared_ptr<WebSocket> ws;
    void operator()() {
      if (auto s = std::exchange(ws, {})) s->finish_release();
    }
    ~End() { (*this)(); }
  };
  auto end = std::make_shared<End>();  // first: without memory the session keeps what it has
  ping_timer_.reset();
  close_timer_.reset();
  write_timer_.reset();
  stream_.reset();
  deflater_.reset();
  inflater_.reset();
  readchunk_ = {};
  rbuf_ = {};
  rpos_ = 0;
  frag_ = {};
  {
    std::lock_guard lk(io_mu_);
    draining_ = true;
  }
  end->keepalive = std::exchange(keepalive_, {});
  end->ws = shared_from_this();
  io_->try_submit([end] { (*end)(); });
}

void WebSocket::finish_release() {
  {
    std::lock_guard lk(io_mu_);
    io_ = nullptr;
    late_runner_ = std::this_thread::get_id();
  }
  run_late();
}

void WebSocket::run_late() {
  struct Turn {
    WebSocket& s;
    bool over = false;
    ~Turn() {  // a thread that the process ends: another one may go on
      if (over) return;
      std::lock_guard lk(s.io_mu_);
      s.late_runner_ = {};
    }
  } turn{*this};
  for (;;) {
    std::function<void()> f;
    {
      std::lock_guard lk(io_mu_);
      if (late_.empty()) {
        late_runner_ = {};
        turn.over = true;
        return;
      }
      f = std::move(late_.front());
      late_.pop_front();
    }
    try {
      f();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {  // as on the I/O thread
    }
  }
}

}  // namespace wh
