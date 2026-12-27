// Allocations that fail on request, for one test program (header only; not a
// test). It replaces operator new and aligned_alloc(), which asio uses for its
// handlers: include it in one source file only.
#pragma once

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <new>

#if defined(__APPLE__)
#include <malloc/malloc.h>
#else
#include <malloc.h>
#endif

namespace wh::test {

// All of the calling thread. Which allocation fails is a matter of its order,
// never of its size.
inline thread_local size_t t_allocations = 0;             // made so far
inline thread_local long t_live = 0;                      // made and not freed yet
inline thread_local size_t t_fail_in = 0;                 // 1: the next one fails, 2: the one after it, ...
inline thread_local bool t_fail_stays = false;            // and every one after it, until t_fail_in is set again
inline thread_local void (*t_on_allocation)() = nullptr;  // called before each one; must not allocate
inline thread_local size_t t_failed = 0;                  // how many failed

// Of the threads that are not spared, counted together: for a thread that the test doesn't start, as a file worker.
inline std::atomic<long> g_fail_in{0};         // as t_fail_in
inline std::atomic<size_t> g_failed{0};        // how many failed
inline thread_local bool t_spared = false;

// Of all threads: the bytes that operator new gave out and that are not freed
// yet, as the allocator sizes them. For tests that say when memory is given
// back, which a count of what a container holds cannot (it may keep its room).
inline std::atomic<long long> g_live_bytes{0};
// Of all threads, since a test set them to 0: the largest block that was asked for, the bytes
// asked for in all, and in how many blocks. For tests that say what a step may cost, whatever is
// free again after it.
inline std::atomic<size_t> g_largest_block{0};
inline std::atomic<unsigned long long> g_asked_bytes{0};
inline std::atomic<unsigned long long> g_asked_blocks{0};
inline void count_asked(size_t n) {
  g_asked_bytes.fetch_add(n, std::memory_order_relaxed);
  g_asked_blocks.fetch_add(1, std::memory_order_relaxed);
  for (size_t seen = g_largest_block.load(std::memory_order_relaxed);
       n > seen && !g_largest_block.compare_exchange_weak(seen, n, std::memory_order_relaxed);) {
  }
}
inline size_t block_size(void* p) {
#if defined(__APPLE__)
  return ::malloc_size(p);
#else
  return ::malloc_usable_size(p);
#endif
}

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
  if (!t_spared && g_fail_in.load(std::memory_order_relaxed) > 0 && g_fail_in.fetch_sub(1) == 1) {
    ++g_failed;
    fail = true;
  }
  return fail;
}

}  // namespace wh::test

// Not inlined: GCC would take malloc() and free() for a mismatched pair (-Wmismatched-new-delete).
[[gnu::noinline]] void* operator new(size_t n) {
  if (wh::test::allocation_fails()) throw std::bad_alloc();
  wh::test::count_asked(n);
  void* p = std::malloc(n ? n : 1);
  if (!p) throw std::bad_alloc();
  ++wh::test::t_live;
  wh::test::g_live_bytes.fetch_add(static_cast<long long>(wh::test::block_size(p)), std::memory_order_relaxed);
  return p;
}
[[gnu::noinline]] void operator delete(void* p) noexcept {
  if (p) {
    --wh::test::t_live;
    wh::test::g_live_bytes.fetch_sub(static_cast<long long>(wh::test::block_size(p)), std::memory_order_relaxed);
  }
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
