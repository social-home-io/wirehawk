// h2load benchmark against an h2c hello-world handler (responds on the I/O
// thread). Usage: test_h2_bench [io_threads] [h2load args...]
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

int main(int argc, char** argv) {
  unsigned threads = argc > 1 ? static_cast<unsigned>(std::atoi(argv[1])) : 4;
  std::string extra = "-n 200000 -c 50 -m 10 -t 4";
  if (argc > 2) {
    extra.clear();
    for (int i = 2; i < argc; ++i) extra += std::string(argv[i]) + " ";
  }
  if (std::system("command -v h2load >/dev/null 2>&1") != 0) {
    std::fprintf(stderr, "h2load missing: skipped\n");
    return 0;
  }
  auto engine = std::make_shared<Engine>(threads);
  auto body = Payload::from_string("Hello, World!");
  int rc = 0;
  {
    TestServer srv(engine, ServerConfig{}, [body](std::shared_ptr<Exchange> ex) {
      ex->respond(200, {{"content-type", "text/plain"}}, body, nullptr);
    });
    std::string out = run_cmd("h2load " + extra + " http://127.0.0.1:" + std::to_string(srv.port) + "/ 2>&1");
    std::printf("io_threads=%u\n%s", threads, out.c_str());
    if (out.find(" 0 failed, 0 errored") == std::string::npos) rc = 1;
    srv.stop(0.5);
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
  }
  // ~Server closes its acceptors via submitted tasks; let them run before
  // stopping the engine (a pending task would keep the engine alive).
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  engine->stop();
  return rc;
}
