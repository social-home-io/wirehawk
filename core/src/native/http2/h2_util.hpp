// wirehawk core: helpers shared by the HTTP/2 client and server sessions.
#pragma once

#include <nghttp2/nghttp2.h>

#include <asio.hpp>

#include <algorithm>
#include <deque>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/common.hpp"

namespace wh::h2 {

using DoneFn = std::function<void(Error)>;

// One gathered write: frame bytes copied out of nghttp2 (owned) interleaved
// with zero-copy references to application payloads (DATA frames sent with
// NGHTTP2_DATA_FLAG_NO_COPY). Completion callbacks attached to the batch run
// once the transport accepted every byte of it.
class OutBatch {
 public:
  void append(const uint8_t* p, size_t n) {
    if (n == 0) return;
    if (!segs_.empty() && segs_.back().owned) {
      segs_.back().len += n;
    } else {
      segs_.push_back(Seg{true, owned_.size(), n, {}});
    }
    owned_.append(reinterpret_cast<const char*>(p), n);
    bytes_ += n;
  }
  void append_ref(const Payload& p, size_t off, size_t n) {
    if (n == 0) return;
    if (n <= 1024) {  // small slices: copying is cheaper than an iovec
      append(reinterpret_cast<const uint8_t*>(p.data + off), n);
      return;
    }
    Payload slice = p;
    slice.data = p.data + off;
    slice.size = n;
    segs_.push_back(Seg{false, 0, n, std::move(slice)});
    bytes_ += n;
  }
  // `stream` waits at most `timeout` seconds for the write (<= 0: no limit
  // of its own), see take_expired().
  void add_done(DoneFn fn, int32_t stream = 0, double timeout = 0) {
    if (fn) dones_.push_back(Done{std::move(fn), stream, timeout});
  }
  size_t bytes() const noexcept { return bytes_; }
  bool empty() const noexcept { return bytes_ == 0; }
  bool has_dones() const noexcept { return !dones_.empty(); }

  const std::vector<asio::const_buffer>& buffers() {
    bufs_.clear();
    for (auto& s : segs_) {
      if (s.owned)
        bufs_.emplace_back(owned_.data() + s.off, s.len);
      else
        bufs_.emplace_back(s.ref.data, s.ref.size);
    }
    return bufs_;
  }
  // Moves the completion callbacks out and resets the batch.
  std::vector<DoneFn> take_dones() {
    std::vector<DoneFn> out;
    out.reserve(dones_.size());
    for (auto& d : dones_) out.push_back(std::move(d.fn));
    dones_.clear();
    return out;
  }
  // Moves one of them out; not for an empty list. Needs no memory.
  DoneFn take_done() noexcept {
    DoneFn fn = std::exchange(dones_.back().fn, nullptr);
    dones_.pop_back();
    return fn;
  }
  // Moves the callbacks out that do not wait `elapsed` seconds, and appends
  // their streams.
  std::vector<DoneFn> take_expired(double elapsed, std::vector<int32_t>& streams) {
    std::vector<DoneFn> out;
    auto expired = std::stable_partition(dones_.begin(), dones_.end(),
                                         [&](const Done& d) { return d.timeout <= 0 || elapsed <= d.timeout; });
    for (auto it = expired; it != dones_.end(); ++it) {
      out.push_back(std::move(it->fn));
      streams.push_back(it->stream);
    }
    dones_.erase(expired, dones_.end());
    return out;
  }
  void clear() {
    owned_.clear();
    if (owned_.capacity() > (1u << 20)) owned_.shrink_to_fit();
    segs_.clear();
    bufs_.clear();
    bytes_ = 0;
  }

 private:
  struct Done {
    DoneFn fn;
    int32_t stream;
    double timeout;
  };
  struct Seg {
    bool owned;
    size_t off;
    size_t len;
    Payload ref;
  };
  std::string owned_;
  std::vector<Seg> segs_;
  std::vector<asio::const_buffer> bufs_;
  std::vector<Done> dones_;
  size_t bytes_ = 0;
};

// Queue of outbound body chunks for one stream (consumed zero-copy).
struct OutQueue {
  struct Chunk {
    Payload data;
    size_t off = 0;
    DoneFn done;
  };
  std::deque<Chunk> q;
  size_t bytes = 0;

  void push(Payload p, DoneFn done) {
    bytes += p.size;
    q.push_back(Chunk{std::move(p), 0, std::move(done)});
  }
  // Emits exactly `n` bytes into the batch, moving finished chunks'
  // callbacks into it (see OutBatch::add_done).
  void emit(size_t n, OutBatch& b, int32_t stream = 0, double timeout = 0) {
    while (n > 0 && !q.empty()) {
      auto& c = q.front();
      size_t take = std::min(n, c.data.size - c.off);
      b.append_ref(c.data, c.off, take);
      c.off += take;
      n -= take;
      bytes -= take;
      if (c.off == c.data.size) {
        b.add_done(std::move(c.done), stream, timeout);
        q.pop_front();
      }
    }
  }
  void fail_all(std::vector<DoneFn>& out) {
    for (auto& c : q)
      if (c.done) out.push_back(std::move(c.done));
    q.clear();
    bytes = 0;
  }
};

// Header list with backing storage for nghttp2_nv.
class NvList {
 public:
  void add(std::string name, std::string value) {
    store_.emplace_back(std::move(name), std::move(value));
  }
  const nghttp2_nv* data() {
    nv_.clear();
    nv_.reserve(store_.size());
    for (auto& [k, v] : store_) {
      nv_.push_back(nghttp2_nv{reinterpret_cast<uint8_t*>(k.data()), reinterpret_cast<uint8_t*>(v.data()),
                               k.size(), v.size(), NGHTTP2_NV_FLAG_NONE});
    }
    return nv_.data();
  }
  size_t size() const noexcept { return store_.size(); }

 private:
  std::deque<std::pair<std::string, std::string>> store_;
  std::vector<nghttp2_nv> nv_;
};

// Connection-specific header fields forbidden in HTTP/2 (RFC 9113 8.2.2).
bool is_connection_specific(std::string_view lower_name) noexcept;
// Lower-cases `name` and validates it as an HTTP/2 field name; also checks the
// value. Returns false when the field must be rejected.
bool normalize_field(std::string& name, std::string_view value) noexcept;
std::string error_string(int lib_error);

}  // namespace wh::h2
