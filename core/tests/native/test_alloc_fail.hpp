// Allocations that fail on request, for one test program (header only; not a
// test). It replaces operator new and aligned_alloc(), which asio uses for its
// handlers: include it in one source file only.
#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <new>

namespace wh::test {

// All of the calling thread. Which allocation fails is a matter of its order,
// never of its size.
inline thread_local size_t t_allocations = 0;             // made so far
inline thread_local long t_live = 0;                      // made and not freed yet
inline thread_local size_t t_fail_in = 0;                 // 1: the next one fails, 2: the one after it, ...
inline thread_local bool t_fail_stays = false;            // and every one after it, until t_fail_in is set again
inline thread_local void (*t_on_allocation)() = nullptr;  // called before each one; must not allocate
inline thread_local size_t t_failed = 0;                  // how many failed

inline bool allocation_fails() {
  ++t_allocations;
  if (t_on_allocation) t_on_allocation();
  bool fail = false;
  if (t_fail_in == 1) {
    fail = true;
    if (!t_fail_stays) t_fail_in = 0;
  } else if (t_fail_in) {
    --t_fail_in;
  }
  if (fail) ++t_failed;
  return fail;
}

}  // namespace wh::test

// Not inlined: GCC would take malloc() and free() for a mismatched pair (-Wmismatched-new-delete).
[[gnu::noinline]] void* operator new(size_t n) {
  if (wh::test::allocation_fails()) throw std::bad_alloc();
  void* p = std::malloc(n ? n : 1);
  if (!p) throw std::bad_alloc();
  ++wh::test::t_live;
  return p;
}
[[gnu::noinline]] void operator delete(void* p) noexcept {
  if (p) --wh::test::t_live;
  std::free(p);
}
[[gnu::noinline]] void operator delete(void* p, size_t) noexcept { ::operator delete(p); }

#if defined(__GLIBC__)
#define WH_TEST_C_NOEXCEPT noexcept
#else
#define WH_TEST_C_NOEXCEPT
#endif
extern "C" [[gnu::noinline]] void* aligned_alloc(size_t align, size_t n) WH_TEST_C_NOEXCEPT {
  void* p = nullptr;
  if (wh::test::allocation_fails() || ::posix_memalign(&p, align, n) != 0) {
    errno = ENOMEM;
    return nullptr;
  }
  return p;
}
