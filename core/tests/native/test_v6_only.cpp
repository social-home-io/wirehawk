// set_v6_only(): a listener that must not take IPv4 connections fails if the
// kernel refuses IPV6_V6ONLY, whatever the error is.
#include <cerrno>
#include <cstdio>

#include "net/v6_only.hpp"

using namespace wh;

static int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

template <class Protocol, class Socket>
static void test(const char* name) {
  asio::io_context io;
  Socket s(io);
  // A closed socket: setsockopt() fails.
  Error e = set_v6_only(s, true);
  CHECK(e.kind == ErrorKind::bind && e.os_errno == EBADF && e.fatal);
  CHECK(e.message.rfind("IPV6_V6ONLY: ", 0) == 0);
  CHECK(!set_v6_only(s, false));  // best effort

  asio::error_code ec;
  s.open(Protocol::v6(), ec);
  if (ec) {
    std::fprintf(stderr, "%s: no IPv6 here, skipped: %s\n", name, ec.message().c_str());
    return;
  }
  for (bool on : {false, true}) {
    CHECK(!set_v6_only(s, on));
    asio::ip::v6_only got;
    s.get_option(got, ec);
    CHECK(!ec && got.value() == on);
  }
}

int main() {
  test<asio::ip::tcp, asio::ip::tcp::acceptor>("tcp");
  test<asio::ip::udp, asio::ip::udp::socket>("udp");
  // Other bind errors may be overcome with another address or port.
  CHECK(!Error::make_bind("bind", asio::error_code(EADDRINUSE, asio::system_category())).fatal);
  std::fprintf(stderr, "v6 only: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
