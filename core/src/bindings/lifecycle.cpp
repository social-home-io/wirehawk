// Process exit: stop every native thread before the interpreter finalizes.
//
// Native threads (engine I/O threads, worker pools) take the GIL to run
// handlers, resolve futures and release Python objects. Once finalization
// has started, CPython 3.12/3.13 pthread_exit() such a thread inside
// PyGILState_Ensure; unwinding through a noexcept frame (any destructor
// releasing a Python object) then aborts the process. 3.14 blocks the
// thread forever instead. The atexit hook below runs before the finalizing
// flag is set and stops all live engines and pools, so no native thread is
// left to touch Python afterwards.
#include "pyutil.hpp"  // first: includes Python.h

#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <new>
#include <vector>

#include "worker_pool.hpp"

namespace whpy {

namespace {

// Upper bounds for the exit hook. Workers get time to finish their current
// handler (blocking sync waits fail fast with a closed error once quiesced);
// a handler that is still running afterwards is abandoned.
constexpr auto kPoolGrace = std::chrono::milliseconds(3000);
constexpr auto kDeferredGrace = std::chrono::milliseconds(1000);

long current_pid() { return static_cast<long>(::getpid()); }

template <class T>
struct Entry {
  std::weak_ptr<T> ref;
  long pid;  // threads do not survive fork(): skip a parent's objects
};

struct Registry {
  std::mutex mu;
  std::vector<Entry<wh::Engine>> engines;
  std::vector<Entry<WorkerPool>> pools;
  // Pools whose workers did not finish in time: they still reference the
  // pool, which therefore lives until process exit.
  std::vector<std::shared_ptr<WorkerPool>> abandoned;
};

// Leaked on purpose: may be used while static destructors run.
Registry& registry() {
  static auto* r = new Registry;
  return *r;
}

std::atomic<bool> g_quiesced{false};

template <class T>
void add(std::vector<Entry<T>>& v, const std::shared_ptr<T>& p) {
  std::erase_if(v, [](const Entry<T>& e) { return e.ref.expired(); });
  v.push_back(Entry<T>{p, current_pid()});
}

template <class T>
std::vector<std::shared_ptr<T>> take_live(std::vector<Entry<T>>& v) {
  std::vector<std::shared_ptr<T>> out;
  long self = current_pid();
  for (auto& e : v)
    if (e.pid == self)
      if (auto p = e.ref.lock()) out.push_back(std::move(p));
  v.clear();
  return out;
}

#if PY_VERSION_HEX >= 0x030F0000 && PY_VERSION_HEX < 0x03100000
#define WH_GUARD_REPAIR 1
// Works around python/cpython#164116 (CPython 3.15): without it a fork()
// child can hang forever when it exits.
//
// Since 3.15 Py_Finalize() waits until no "finalization guard" (PEP 788) is
// held, and two ways into the interpreter hold one: PyGILState_Ensure()
// while it creates a thread state for a native thread (wirehawk's with_gil
// and PyHandle, pyutil.hpp), and PyThreadState_EnsureFromView() from before
// it waits for the GIL until the thread leaves again (how nanobind attaches
// native threads on 3.15, e.g. an I/O thread dropping the last reference
// to a Python-owned object). os.fork() runs with the GIL held, so an I/O
// thread that wants into Python at that moment is counted. The child
// inherits the count, the thread that would release the guard does not
// exist there, and CPython does not reset the count after fork(): the
// child's Py_Finalize() waits forever. Most such guards are not recorded
// anywhere, so they cannot be found and closed one by one.
//
// The repair works on the count instead, and only closes guards at exit:
//  1. fork() child handler (inside fork(), reads only): the excess over
//     what the forking thread itself holds (own_guards) is stale.
//  2. os.register_at_fork(after_in_child), after CPython's own after-fork
//     cleanup: measured again, keeping the smaller value, so a CPython that
//     fixes this itself turns the repair into a no-op.
//  3. Exit hook (quiesce_native, before Py_Finalize() waits on the count):
//     closes min(stale, current excess) guards. Guards the child itself
//     still holds then are never closed, so the count cannot underflow.
// own_guards() cannot see a guard the forking thread holds through
// PyInterpreterGuard_FromCurrent(); counted as stale at fork, it is
// excluded again at exit if the child closed it, and harmless otherwise.
//
// Reading the count needs _PyInterpreterState_GuardCountdown(), an exported
// internal test helper, looked up once at import (not in the child: dlsym()
// takes the loader lock, which a parent thread may have held at fork());
// without it nothing is repaired. Closing goes through the public
// PyInterpreterGuard_Close(), which only reads the interpreter from the
// guard (struct PyInterpreterGuard { PyInterpreterState *interp; }) and
// frees it with PyMem_RawFree(). The count reads -1 once guards are
// disabled (finalization started): no excess then. 3.15 only: re-check the
// struct and helper for a later CPython, and drop this once CPython resets
// the count itself.
using CountGuardsFn = Py_ssize_t (*)(PyInterpreterState*);
CountGuardsFn g_count_guards = nullptr;  // set by install_exit_hook()
Py_ssize_t g_stale_guards = 0;           // fork() child: guards nobody will release

// Guards the calling thread holds itself: an attachment by
// PyThreadState_EnsureFromView() (owned_guard) or PyThreadState_Ensure()
// with the caller's guard (counter).
Py_ssize_t own_guards(PyThreadState* ts) noexcept {
  return ts && (ts->ensure.owned_guard || ts->ensure.counter > 0) ? 1 : 0;
}

// Guards counted beyond the calling thread's own; 0 if unknown.
Py_ssize_t excess_guards(PyInterpreterState** interp) noexcept {
  if (!g_count_guards || !Py_IsInitialized()) return 0;
  PyThreadState* self = PyThreadState_GetUnchecked();
  if (!self) self = PyGILState_GetThisThreadState();
  if (!self) return 0;
  *interp = self->interp;
  Py_ssize_t n = g_count_guards(self->interp) - own_guards(self);
  return n > 0 ? n : 0;
}

void note_stale_guards() noexcept {
  PyInterpreterState* interp = nullptr;
  g_stale_guards = excess_guards(&interp);
}

void recheck_stale_guards() noexcept {
  if (!g_stale_guards) return;
  PyInterpreterState* interp = nullptr;
  g_stale_guards = std::min(g_stale_guards, excess_guards(&interp));
}

void close_stale_guards() noexcept {
  if (!g_stale_guards) return;
  PyInterpreterState* interp = nullptr;
  Py_ssize_t n = std::min(g_stale_guards, excess_guards(&interp));
  g_stale_guards = 0;
  for (; n > 0; --n) {
    auto* guard = static_cast<PyInterpreterState**>(PyMem_RawMalloc(sizeof(PyInterpreterState*)));
    if (!guard) return;
    *guard = interp;
    PyInterpreterGuard_Close(reinterpret_cast<PyInterpreterGuard*>(guard));
  }
}
#else
#define WH_GUARD_REPAIR 0
#endif

// atexit callback; GIL held.
void quiesce_native() {
  if (g_quiesced.exchange(true)) return;
  std::vector<std::shared_ptr<wh::Engine>> engines;
  std::vector<std::shared_ptr<WorkerPool>> pools;
  {
    std::lock_guard lk(registry().mu);
    engines = take_live(registry().engines);
    pools = take_live(registry().pools);
  }
  // 1. Worker pools first, while the engines still run: a handler in flight
  //    may wait for I/O. Jobs that have not started are dropped here, under
  //    the GIL (they own Python references).
  for (auto& p : pools) p->cancel();
  std::vector<bool> joined(pools.size(), true);
  {
    GilRelease r;
    auto deadline = std::chrono::steady_clock::now() + kPoolGrace;
    for (size_t i = 0; i < pools.size(); ++i) {
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      joined[i] = pools[i]->join_for(std::max(left, std::chrono::milliseconds(0)));
    }
    // 2. Engines: stop the loops and join the I/O threads. Queued tasks are
    //    kept and dropped later, by whoever destroys the engine.
    for (auto& e : engines) e->halt();
    wh::Engine::wait_deferred_deletes(kDeferredGrace);
  }
  for (size_t i = 0; i < pools.size(); ++i)
    if (!joined[i]) {
      std::lock_guard lk(registry().mu);
      registry().abandoned.push_back(pools[i]);
    }
  // Our references are released here with the GIL held; an engine whose
  // last reference this was is destroyed now (its threads are joined).
#if WH_GUARD_REPAIR
  close_stale_guards();  // fork() child: see python/cpython#164116 above
#endif
}

}  // namespace

bool quiesced() noexcept { return g_quiesced.load(std::memory_order_relaxed); }

void check_running() {
  if (quiesced())
    raise_error(wh::Error::make(wh::ErrorKind::closed, "wirehawk is shut down: the interpreter is exiting"));
}

void register_engine(const std::shared_ptr<wh::Engine>& e) {
  std::lock_guard lk(registry().mu);
  add(registry().engines, e);
}

void register_pool(const std::shared_ptr<WorkerPool>& p) {
  std::lock_guard lk(registry().mu);
  add(registry().pools, p);
}

namespace {

// pthread_atfork child handler: a parent thread may have held these locks.
// Engines and pools created by the parent are left alone (see
// Engine::inherited / WorkerPool::inherited); the Python layer drops its
// references to them (wirehawk._runtime.engine).
void after_fork_child() noexcept {
  new (&registry().mu) std::mutex;  // the old one is leaked, never destroyed
#if WH_GUARD_REPAIR
  note_stale_guards();
#endif
}
}  // namespace

void install_exit_hook() {
  static std::once_flag once;
  std::call_once(once, [] {
#if WH_GUARD_REPAIR
    g_count_guards = reinterpret_cast<CountGuardsFn>(::dlsym(RTLD_DEFAULT, "_PyInterpreterState_GuardCountdown"));
#endif
    // The core counts the forks itself; from here on, not from the first engine.
    (void)wh::detail::watched_fork_generation();
    ::pthread_atfork(nullptr, nullptr, &after_fork_child);
  });
#if WH_GUARD_REPAIR
  if (g_count_guards)
    nb::module_::import_("os").attr("register_at_fork")(nb::arg("after_in_child") =
                                                            nb::cpp_function(&recheck_stale_guards));
#endif
  // atexit callbacks run before Py_FinalizeEx sets the finalizing flag and
  // after non-daemon threads were joined.
  nb::module_::import_("atexit").attr("register")(nb::cpp_function(&quiesce_native));
}

}  // namespace whpy
