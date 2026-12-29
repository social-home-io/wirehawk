// PendingRequest: how much memory a buffered response body takes, whatever the server announces.
#include <cstdio>
#include <future>

#include "client/request.hpp"

using namespace wh;

static int g_failures = 0;
static void check(int line, bool ok) {
  if (ok) return;
  ++g_failures;
  std::fprintf(stderr, "FAIL %s:%d\n", __FILE__, line);
}
#define CHECK(x) check(__LINE__, (x))

namespace {
struct Got {
  std::shared_ptr<ClientResponse> response;
  Error error;
};

Got receive(IoThread& io, const std::string& length, size_t chunks, size_t chunk, uint64_t limit = 0) {
  Got got;
  std::promise<void> done;
  io.submit([&] {
    ClientRequest req;
    req.method = "GET";
    req.max_body_size = limit;
    auto pr = std::make_shared<PendingRequest>(io, std::move(req), [&](std::shared_ptr<ClientResponse> r, Error e) {
      got.response = std::move(r);
      got.error = std::move(e);
    });
    pr->deliver_head(200, {{"content-length", length}}, "1.1", nullptr, "", 0);
    const std::string data(chunk, 'x');
    for (size_t i = 0; i < chunks && pr->deliver_data(data.data(), data.size()); ++i) {
    }
    pr->deliver_end({});
    done.set_value();
  });
  done.get_future().wait();
  return got;
}
}  // namespace

int main() {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  constexpr size_t kib = 1024, mib = 1024 * kib;

  // The memory fits the body. A string at least doubles when it grows, so not for 17 and 300.
  for (size_t chunks : {1, 3, 16, 17, 100, 300}) {
    const size_t size = chunks * 64 * kib;
    const Got got = receive(io, std::to_string(size), chunks, 64 * kib);
    CHECK(!got.error && got.response && got.response->body == std::string(size, 'x'));
    CHECK(got.response &&
          got.response->body.capacity() < (chunks % 100 == 17 || chunks == 300 ? 2 * size : size) + kib);
  }
  // Only a claim: what arrived decides.
  for (const char* claim : {"1099511627776", "18446744073709551615"}) {
    const Got got = receive(io, claim, 2, 1000);
    CHECK(got.response && got.response->body.size() == 2000 && got.response->body.capacity() < 40000);
  }
  // Too small, or no number: the body counts.
  for (const char* claim : {"0", "10", "-5", "x", "99999999999999999999999"}) {
    const Got got = receive(io, claim, 5, 1000);
    CHECK(got.response && got.response->body.size() == 5000);
  }
  // Never more than the limit.
  const Got got = receive(io, std::to_string(100 * mib), 100, 64 * kib, mib);
  CHECK(got.error && got.error.kind == ErrorKind::too_large);
  const Got below = receive(io, std::to_string(100 * mib), 2, 64 * kib, mib);
  CHECK(below.response && below.response->body.capacity() < mib + kib);

  std::printf("test_buffered_body: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
