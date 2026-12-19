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
    nb::gil_scoped_release r;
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
  wh::Engine::after_fork_child();
}
}  // namespace

void install_exit_hook() {
  static std::once_flag once;
  std::call_once(once, [] { ::pthread_atfork(nullptr, nullptr, &after_fork_child); });
  // atexit callbacks run before Py_FinalizeEx sets the finalizing flag and
  // after non-daemon threads were joined.
  nb::module_::import_("atexit").attr("register")(nb::cpp_function(&quiesce_native));
}

}  // namespace whpy
