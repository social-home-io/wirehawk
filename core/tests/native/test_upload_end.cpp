// Upload::ended(): once per request, however it ends, and not for a retry.
#include <cstdio>
#include <functional>
#include <memory>

#include "client/request.hpp"

using namespace wh;

static int g_failures = 0;
static void check(int line, int got, int want) {
  if (got == want) return;
  ++g_failures;
  std::fprintf(stderr, "FAIL %s:%d: ended %d times, not %d\n", __FILE__, line, got, want);
}

namespace {
struct Counting final : Upload {
  int ends = 0;
  void pull(IoThread&, std::function<void(Payload)>) override {}
  bool detach_for_retry() override { return true; }
  void ended() override { ++ends; }
};
}  // namespace

int main() {
  IoThread io;  // never started: nothing here waits
  using Step = std::function<void(PendingRequest&)>;
  const Step head = [](PendingRequest& p) { p.deliver_head(200, {}, "1.1", nullptr, "", 0); };
  const Step nothing = [](PendingRequest&) {};
  struct Case {
    int line;
    bool stream;
    Step first, end;
  };
  const Case cases[] = {
      {__LINE__, false, head, [](PendingRequest& p) { p.deliver_end({}); }},
      {__LINE__, true, head, [](PendingRequest& p) { p.deliver_end({}); }},
      {__LINE__, true, head, [](PendingRequest& p) { p.deliver_end(Error::make(ErrorKind::closed, "x")); }},
      {__LINE__, false, nothing, [](PendingRequest& p) { p.fail(Error::make(ErrorKind::closed, "x")); }},
      {__LINE__, false, nothing, [](PendingRequest& p) { p.cancel(); }},
      {__LINE__, false, nothing, [](PendingRequest& p) { p.expire_total(); }},
      {__LINE__, false, [](PendingRequest& p) { p.restart_upload(); }, nothing},  // dropped
  };
  for (const Case& c : cases) {
    auto upload = std::make_shared<Counting>();
    ClientRequest req;
    req.upload = upload;
    req.has_body = true;
    req.stream = c.stream;
    {
      auto pr = std::make_shared<PendingRequest>(io, std::move(req), [](std::shared_ptr<ClientResponse>, Error) {});
      c.first(*pr);
      check(c.line, upload->ends, 0);
      c.end(*pr);
      if (pr->done()) pr->fail(Error::make(ErrorKind::closed, "again"));
    }
    check(c.line, upload->ends, 1);
  }
  std::fprintf(stderr, "upload end: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
