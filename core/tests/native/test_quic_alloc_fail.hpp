// test_alloc_fail.hpp for a program that tests HTTP/3: the allocations of ngtcp2 and nghttp3 fail as well, counted
// with those of C++. CMakeLists.txt links these programs with --wrap for the two functions (Linux only: elsewhere
// the libraries keep malloc()).
#pragma once

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_alloc_fail.hpp"

namespace wh::test {

inline void* c_malloc(size_t n, void*) { return allocation_fails() ? nullptr : std::malloc(n); }
inline void* c_calloc(size_t n, size_t size, void*) { return allocation_fails() ? nullptr : std::calloc(n, size); }
inline void* c_realloc(void* p, size_t n, void*) { return allocation_fails() ? nullptr : std::realloc(p, n); }
inline void c_free(void* p, void*) { std::free(p); }

// What the test does itself on the thread whose allocations fail never fails.
struct Mine {
  const size_t fail_in = std::exchange(t_fail_in, 0);
  ~Mine() { t_fail_in = fail_in; }
};

// ThreadSanitizer keeps the processors busy: fewer cases at a time, more time for each, and only every second
// allocation (the other builds take each).
#if defined(__SANITIZE_THREAD__)
inline constexpr bool kSlow = true;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
inline constexpr bool kSlow = true;
#else
inline constexpr bool kSlow = false;
#endif
#else
inline constexpr bool kSlow = false;
#endif

// What went wrong, with the allocation that failed: "older connection: 3 17".
using Trouble = std::vector<std::pair<std::string, size_t>>;

// Something that is run again and again, with the next allocation failing each time (`stays`: and all after it),
// until it is through without a failure.
struct NomemCase {
  const char* name;
  bool stays;
  std::function<bool(size_t nth, Trouble& trouble)> run;  // true: an allocation failed

  std::mutex mu{};
  size_t next = 1, last_hit = 0, failed = 0, misses = 0, bad = 0;
  Trouble trouble{};
};

// Runs them all, several at a time: most of it is waiting. True: nothing went wrong.
// `argv`: one case, from one of its allocations on, for the debugger.
inline bool run_nomem_cases(std::vector<std::unique_ptr<NomemCase>>& cases, int argc, char** argv) {
  if (argc > 1) {
    auto only = std::move(cases.at(std::strtoul(argv[1], nullptr, 10)));
    if (argc > 2) only->next = std::strtoul(argv[2], nullptr, 10);
    cases.clear();
    cases.push_back(std::move(only));
  }
  const auto work = [&] {
    for (auto& c : cases)
      for (;;) {
        std::unique_lock lk(c->mu);
        // Which allocation comes next depends on how the packets arrive: one round without a failure may be chance.
        // Each one that goes wrong takes its time limits.
        if (c->misses >= 2 || c->bad >= 4) break;
        const size_t nth = c->next;
        c->next += kSlow ? 2 : 1;
        lk.unlock();
        Trouble trouble;
        const bool hit = c->run(nth, trouble);
        lk.lock();
        if (hit) ++c->failed;
        if (hit && nth > c->last_hit) c->last_hit = nth, c->misses = 0;
        if (!hit && nth > c->last_hit) ++c->misses;
        if (!trouble.empty()) ++c->bad;
        c->trouble.insert(c->trouble.end(), trouble.begin(), trouble.end());
      }
  };
  std::vector<std::thread> threads;
  for (int i = 0; i < (argc > 1 ? 1 : kSlow ? 10 : 24); ++i) threads.emplace_back(work);
  for (auto& t : threads) t.join();
  bool good = true;
  for (auto& c : cases) {
    std::fprintf(stderr, "%s: %zu allocations failed %s\n", c->name, c->failed,
                 c->stays ? "with all that followed" : "in turn");
    std::sort(c->trouble.begin(), c->trouble.end());
    for (auto& [what, nth] : c->trouble) std::fprintf(stderr, "    %zu: %s\n", nth, what.c_str());
    good &= c->trouble.empty() && c->failed > 0;
  }
  return good;
}

}  // namespace wh::test

extern "C" {
const ngtcp2_mem* __wrap_ngtcp2_mem_default(void);
const nghttp3_mem* __wrap_nghttp3_mem_default(void);
const ngtcp2_mem* __wrap_ngtcp2_mem_default(void) {
  static const ngtcp2_mem mem{nullptr, wh::test::c_malloc, wh::test::c_free, wh::test::c_calloc, wh::test::c_realloc};
  return &mem;
}
const nghttp3_mem* __wrap_nghttp3_mem_default(void) {
  static const nghttp3_mem mem{nullptr, wh::test::c_malloc, wh::test::c_free, wh::test::c_calloc, wh::test::c_realloc};
  return &mem;
}
}
