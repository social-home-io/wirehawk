#include "codec/decoder.hpp"

#include <brotli/decode.h>
#include <brotli/encode.h>
#include <zstd.h>

#include <algorithm>
#include <cstdint>

#include "codec/zlib.hpp"

namespace wh {

namespace {

constexpr size_t kOut = 32 * 1024;

class Single {
 public:
  virtual ~Single() = default;
  virtual Error feed(std::string_view in, std::string& out, uint64_t limit) = 0;
  virtual Error finish(std::string& out, uint64_t limit) = 0;
};

Error too_large() { return Error::make(ErrorKind::too_large, "decoded response body exceeds limit"); }
Error truncated() {
  return Error::make(ErrorKind::protocol, "truncated compressed response body", ErrorDetail::decoding);
}

// zlib counts in uInt (32 bits): feed larger inputs in slices.
constexpr size_t kZlibSlice = size_t(1) << 30;

class ZlibDec final : public Single {
 public:
  // mode: 0 = gzip, 1 = deflate (zlib wrapper, raw fallback)
  explicit ZlibDec(int mode) : mode_(mode) { ok_ = zng_inflateInit2(&s_, mode == 0 ? 16 + 15 : 15) == Z_OK; }
  ~ZlibDec() override {
    if (ok_) zng_inflateEnd(&s_);
  }
  Error feed(std::string_view in, std::string& out, uint64_t limit) override {
    while (in.size() > kZlibSlice) {
      if (Error e = feed_slice(in.substr(0, kZlibSlice), out, limit)) return e;
      in.remove_prefix(kZlibSlice);
    }
    return feed_slice(in, out, limit);
  }
  // A stream that never reached its end marker was cut short. (An empty
  // body is accepted: servers label empty answers with their coding.)
  Error finish(std::string&, uint64_t) override { return done_ || !fed_ ? Error{} : truncated(); }

 private:
  Error feed_slice(std::string_view in, std::string& out, uint64_t limit) {
    if (!ok_) return Error::make(ErrorKind::internal, "zlib init failed");
    if (done_) return {};  // ignore trailing garbage after the stream
    if (!in.empty()) fed_ = true;
    s_.next_in = reinterpret_cast<const uint8_t*>(in.data());
    s_.avail_in = static_cast<uint32_t>(in.size());
    char buf[kOut];
    for (;;) {
      s_.next_out = reinterpret_cast<uint8_t*>(buf);
      s_.avail_out = sizeof(buf);
      int rc = zng_inflate(&s_, Z_NO_FLUSH);
      if (rc == Z_DATA_ERROR && mode_ == 1 && !tried_raw_ && s_.total_out == 0) {
        // Some servers send raw deflate for "deflate"; retry without header.
        tried_raw_ = true;
        zng_inflateEnd(&s_);
        ok_ = zng_inflateInit2(&s_, -15) == Z_OK;
        return feed_slice(in, out, limit);
      }
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR)
        return Error::make(ErrorKind::protocol, "invalid compressed response body", ErrorDetail::decoding);
      size_t produced = sizeof(buf) - s_.avail_out;
      if (limit && out.size() + produced > limit) return too_large();
      out.append(buf, produced);
      if (rc == Z_STREAM_END) {
        done_ = true;
        return {};
      }
      if (s_.avail_in == 0 && s_.avail_out > 0) return {};
      if (produced == 0) return {};
    }
  }

  zng_stream s_{};
  int mode_;
  bool ok_ = false;
  bool done_ = false;
  bool fed_ = false;
  bool tried_raw_ = false;
};

class BrotliDec final : public Single {
 public:
  BrotliDec() : st_(BrotliDecoderCreateInstance(nullptr, nullptr, nullptr)) {}
  ~BrotliDec() override { BrotliDecoderDestroyInstance(st_); }
  Error feed(std::string_view in, std::string& out, uint64_t limit) override {
    if (!in.empty()) fed_ = true;
    size_t avail_in = in.size();
    const uint8_t* next_in = reinterpret_cast<const uint8_t*>(in.data());
    uint8_t buf[kOut];
    for (;;) {
      size_t avail_out = sizeof(buf);
      uint8_t* next_out = buf;
      auto rc = BrotliDecoderDecompressStream(st_, &avail_in, &next_in, &avail_out, &next_out, nullptr);
      size_t produced = sizeof(buf) - avail_out;
      if (limit && out.size() + produced > limit) return too_large();
      out.append(reinterpret_cast<char*>(buf), produced);
      if (rc == BROTLI_DECODER_RESULT_ERROR)
        return Error::make(ErrorKind::protocol, "invalid brotli response body", ErrorDetail::decoding);
      if (rc == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) continue;
      return {};
    }
  }
  Error finish(std::string&, uint64_t) override {
    return !fed_ || BrotliDecoderIsFinished(st_) ? Error{} : truncated();
  }

 private:
  BrotliDecoderState* st_;
  bool fed_ = false;
};

class ZstdDec final : public Single {
 public:
  ZstdDec() : st_(ZSTD_createDStream()) {
    ZSTD_initDStream(st_);
    // Cap the window to 8 MiB (RFC 8878 recommendation for HTTP).
    ZSTD_DCtx_setParameter(st_, ZSTD_d_windowLogMax, 23);
  }
  ~ZstdDec() override { ZSTD_freeDStream(st_); }
  Error feed(std::string_view in, std::string& out, uint64_t limit) override {
    if (!in.empty()) fed_ = true;
    ZSTD_inBuffer ib{in.data(), in.size(), 0};
    char buf[kOut];
    while (ib.pos < ib.size) {
      ZSTD_outBuffer ob{buf, sizeof(buf), 0};
      size_t rc = ZSTD_decompressStream(st_, &ob, &ib);
      if (ZSTD_isError(rc))
        return Error::make(ErrorKind::protocol, "invalid zstd response body", ErrorDetail::decoding);
      frame_done_ = rc == 0;
      if (limit && out.size() + ob.pos > limit) return too_large();
      out.append(buf, ob.pos);
    }
    // drain buffered output
    for (;;) {
      ZSTD_outBuffer ob{buf, sizeof(buf), 0};
      ZSTD_inBuffer empty{nullptr, 0, 0};
      size_t rc = ZSTD_decompressStream(st_, &ob, &empty);
      if (ZSTD_isError(rc))
        return Error::make(ErrorKind::protocol, "invalid zstd response body", ErrorDetail::decoding);
      // Without input at a frame boundary rc is the next header's size hint.
      if (ob.pos > 0 || rc == 0) frame_done_ = rc == 0;
      if (limit && out.size() + ob.pos > limit) return too_large();
      out.append(buf, ob.pos);
      if (ob.pos < sizeof(buf)) break;
    }
    return {};
  }
  // ZSTD_decompressStream returns 0 once a frame is complete and flushed.
  Error finish(std::string&, uint64_t) override { return !fed_ || frame_done_ ? Error{} : truncated(); }

 private:
  ZSTD_DStream* st_;
  bool fed_ = false;
  bool frame_done_ = false;
};

class Chain final : public ContentDecoder {
 public:
  explicit Chain(uint64_t limit) : limit_(limit) {}
  void add(std::unique_ptr<Single> s) { stages_.push_back({std::move(s)}); }  // applied in order
  Error feed(std::string_view in, std::string& out) override {
    std::string cur(in), next;
    for (size_t i = 0; i < stages_.size(); ++i) {
      Stage& s = stages_[i];
      const uint64_t limit = i + 1 == stages_.size() ? limit_ : between();
      next.clear();
      if (Error e = s.single->feed(cur, next, limit ? std::max<uint64_t>(limit - s.total, 1) : 0)) return e;
      s.total += next.size();
      if (limit && s.total > limit) return too_large();
      cur.swap(next);
    }
    out.append(cur);
    return {};
  }
  Error finish(std::string& out) override {
    for (auto& s : stages_)
      if (Error e = s.single->finish(out, limit_)) return e;
    return {};
  }

 private:
  struct Stage {
    std::unique_ptr<Single> single;
    uint64_t total = 0;  // of its output
  };
  // What a stage before the last may put out in all: a stream that decodes to little or nothing
  // costs as much time as the body would. Data that doesn't compress grows a bit when it is coded.
  uint64_t between() const {
    const uint64_t more = limit_ / 16 + 1024;
    return limit_ == 0 || limit_ > UINT64_MAX - more ? 0 : limit_ + more;
  }
  std::vector<Stage> stages_;
  uint64_t limit_;
};

class One final : public ContentDecoder {
 public:
  One(std::unique_ptr<Single> s, uint64_t limit) : s_(std::move(s)), limit_(limit) {}
  Error feed(std::string_view in, std::string& out) override {
    size_t before = out.size();
    uint64_t remaining = limit_ ? (limit_ > total_ ? limit_ - total_ : 1) : 0;
    std::string tmp;
    Error e = s_->feed(in, tmp, remaining);
    if (e) return e;
    total_ += tmp.size();
    if (limit_ && total_ > limit_) return too_large();
    if (before == 0 && out.empty())
      out.swap(tmp);
    else
      out.append(tmp);
    return {};
  }
  Error finish(std::string& out) override { return s_->finish(out, limit_); }

 private:
  std::unique_ptr<Single> s_;
  uint64_t limit_;
  uint64_t total_ = 0;
};

std::unique_ptr<Single> make_single(std::string_view name, Error& err) {
  if (iequals(name, "gzip") || iequals(name, "x-gzip")) return std::make_unique<ZlibDec>(0);
  if (iequals(name, "deflate")) return std::make_unique<ZlibDec>(1);
  if (iequals(name, "br")) return std::make_unique<BrotliDec>();
  if (iequals(name, "zstd")) return std::make_unique<ZstdDec>();
  err = Error::make(ErrorKind::protocol, "unsupported content-encoding: " + printable(name, 64), ErrorDetail::decoding);
  return nullptr;
}

std::string_view trim(std::string_view v) {
  while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
  while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
  return v;
}

}  // namespace

std::unique_ptr<ContentDecoder> ContentDecoder::create(std::string_view ce, uint64_t limit, Error& err) {
  std::vector<std::string_view> names;
  while (!ce.empty()) {
    size_t c = ce.find(',');
    auto n = trim(ce.substr(0, c));
    ce = c == std::string_view::npos ? std::string_view() : ce.substr(c + 1);
    if (n.empty() || iequals(n, "identity")) continue;
    names.push_back(n);
  }
  if (names.empty()) return nullptr;
  if (names.size() > 2) {  // stacked codings only multiply a bomb's ratio
    err = Error::make(ErrorKind::protocol, "too many content codings", ErrorDetail::decoding);
    return nullptr;
  }
  if (names.size() == 1) {
    auto s = make_single(names[0], err);
    if (!s) return nullptr;
    return std::make_unique<One>(std::move(s), limit);
  }
  auto chain = std::make_unique<Chain>(limit);
  for (auto it = names.rbegin(); it != names.rend(); ++it) {
    auto s = make_single(*it, err);
    if (!s) return nullptr;
    chain->add(std::move(s));
  }
  return chain;
}

namespace codec {

Error encode(std::string_view enc, std::string_view in, std::string& out, int level) {
  out.clear();
  if (iequals(enc, "gzip") || iequals(enc, "deflate")) {
    zng_stream s{};
    int wbits = iequals(enc, "gzip") ? 16 + 15 : 15;
    if (zng_deflateInit2(&s, level < 0 ? 6 : std::min(level, 9), Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK)
      return Error::make(ErrorKind::internal, "deflateInit failed");
    // zlib counts in 32 bits: stream through slices so inputs (and outputs)
    // of 4 GiB and more are not truncated.
    out.resize(std::min<size_t>(zng_deflateBound(&s, std::min(in.size(), kZlibSlice)) + 32, kZlibSlice));
    size_t used = 0;
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
      size_t take = std::min(in.size(), kZlibSlice);
      s.next_in = reinterpret_cast<const uint8_t*>(in.data());
      s.avail_in = static_cast<uint32_t>(take);
      const int flush = take == in.size() ? Z_FINISH : Z_NO_FLUSH;
      do {
        if (out.size() - used < 64 * 1024) out.resize(out.size() + std::max<size_t>(out.size() / 2, 64 * 1024));
        size_t room = std::min(out.size() - used, kZlibSlice);
        s.next_out = reinterpret_cast<uint8_t*>(out.data() + used);
        s.avail_out = static_cast<uint32_t>(room);
        rc = zng_deflate(&s, flush);
        used += room - s.avail_out;
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) break;
      } while (s.avail_in > 0 || (flush == Z_FINISH && rc != Z_STREAM_END));
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) break;
      in.remove_prefix(take);
    }
    out.resize(used);
    zng_deflateEnd(&s);
    if (rc != Z_STREAM_END) return Error::make(ErrorKind::internal, "deflate failed");
    return {};
  }
  if (iequals(enc, "br")) {
    size_t cap = BrotliEncoderMaxCompressedSize(in.size());
    if (cap == 0) cap = in.size() + 1024;
    out.resize(cap);
    size_t n = cap;
    int q = level < 0 ? 4 : std::min(level, 11);
    if (!BrotliEncoderCompress(q, BROTLI_DEFAULT_WINDOW, BROTLI_MODE_GENERIC, in.size(),
                               reinterpret_cast<const uint8_t*>(in.data()), &n, reinterpret_cast<uint8_t*>(out.data())))
      return Error::make(ErrorKind::internal, "brotli compression failed");
    out.resize(n);
    return {};
  }
  if (iequals(enc, "zstd")) {
    out.resize(ZSTD_compressBound(in.size()));
    size_t n = ZSTD_compress(out.data(), out.size(), in.data(), in.size(), level < 0 ? 3 : level);
    if (ZSTD_isError(n)) return Error::make(ErrorKind::internal, "zstd compression failed");
    out.resize(n);
    return {};
  }
  return Error::make(ErrorKind::invalid, "unsupported encoding: " + std::string(enc));
}

Error decode(std::string_view enc, std::string_view in, std::string& out, uint64_t limit) {
  Error err;
  auto d = ContentDecoder::create(enc, limit, err);
  if (err) return err;
  out.clear();
  if (!d) {
    out.assign(in);
    return {};
  }
  if (Error e = d->feed(in, out)) return e;
  return d->finish(out);
}

}  // namespace codec
}  // namespace wh
