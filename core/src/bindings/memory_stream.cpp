#include "memory_stream.hpp"

#include <nanobind/stl/shared_ptr.h>

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "net/memory_transport.hpp"

namespace whpy {

// ------------------------------------------------------------- StreamLoop
class StreamLoop;

// PyObject_CallOneArg() is not among the symbols that nanobind lets a macOS extension import.
static PyObject* call_one(PyObject* fn, PyObject* arg) noexcept {
  PyObject* args[] = {nullptr, arg};  // room for the `self` of a bound method
  return call_python([&] { return PyObject_Vectorcall(fn, args + 1, 1 | PY_VECTORCALL_ARGUMENTS_OFFSET, nullptr); });
}

// The methods of the asyncio transport, called on the loop's thread.
struct LoopPeer final : wh::MemoryTransport::Peer {
  PyRef write, pause_reading, resume_reading, close, abort;
  std::weak_ptr<StreamLoop> loop;
  uint64_t id = 0;                   // in StreamLoop::streams_
  wh::MemoryTransport* t = nullptr;  // owns this

  // `fn` by value: the call may end in release(). False if it raised.
  static bool call(PyRef fn, PyObject* arg) noexcept {
    if (!fn) return true;
    PyObject* const f = fn->get().ptr();
    PyObject* r = arg ? call_one(f, arg) : call_python([&] { return PyObject_CallNoArgs(f); });
    if (r) {
      Py_DECREF(r);
      return true;
    }
    write_unraisable(fn->get());
    return false;
  }
  void attached(wh::MemoryTransport& transport) override { t = &transport; }
  void output(std::string_view data) override {
    PyObject* b = PyBytes_FromStringAndSize(data.data(), static_cast<Py_ssize_t>(data.size()));
    if (!b) write_unraisable(nb::handle());
    const bool sent = b && call(write, b);
    Py_XDECREF(b);
    if (!sent) broken();
  }
  // Bytes for the peer are missing: it must get nothing after the hole.
  void broken();
  void input_wanted(bool wanted) override { call(wanted ? resume_reading : pause_reading, nullptr); }
  void closed(bool reset) override;
  void abandoned() override { release(); }
  // The transport's methods hold the transport, which holds the protocol and
  // so this: a cycle through C++ that Python's collector cannot see.
  void release() noexcept { write = pause_reading = resume_reading = close = abort = nullptr; }
};

class StreamLoop : public std::enable_shared_from_this<StreamLoop> {
 public:
  StreamLoop(const std::shared_ptr<wh::ServerCore>& core, std::shared_ptr<Bridge> bridge, nb::object call_soon,
             nb::object call_later, nb::object call_threadsafe)
      : core_(core),
        engine_(core->engine),
        bridge_(std::move(bridge)),
        queue_(bridge_->queue()),
        call_soon_(ref(call_soon)),
        call_later_(ref(call_later)),
        call_threadsafe_(ref(call_threadsafe)),
        thread_(std::this_thread::get_id()),
        fork_(wh::Engine::fork_generation()) {}
  ~StreamLoop() { retire(); }
  StreamLoop(const StreamLoop&) = delete;
  StreamLoop& operator=(const StreamLoop&) = delete;

  // After the constructor: what refers to this object weakly.
  void attach() {
    std::weak_ptr<StreamLoop> weak = weak_from_this();
    run_ = ref(nb::cpp_function([weak] {
      if (auto p = weak.lock()) p->run();
    }));
    timer_ = ref(nb::cpp_function([weak] {
      if (auto p = weak.lock()) p->timer_fired();
    }));
    // On other threads, which may be I/O threads: nothing that could end
    // this object there (its end needs the GIL), only the queue.
    io_ = &engine_->add_manual([weak, queue = queue_, thread = thread_] {
      if (std::this_thread::get_id() == thread && holds_gil()) {
        if (auto p = weak.lock()) p->wake_soon();
        return;
      }
      queue->push([weak] {
        if (auto p = weak.lock()) p->run();
      });
    });
  }

  wh::IoThread& io() noexcept { return *io_; }

  // The calling thread serves the loop for as long as one lives; when the
  // outermost goes, what the calls inside it left to do is done: tasks,
  // timers, and the completions for Python that they produced, without a
  // wakeup of the event loop. With the GIL held. Not `ok()`: the loop is
  // retired, or another thread retires it right now; nothing must be done.
  class Scope {
   public:
    explicit Scope(StreamLoop& p) : p_(p), ok_(p.enter()) {}
    ~Scope() {
      if (ok_) p_.leave();
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
    bool ok() const noexcept { return ok_; }

   private:
    StreamLoop& p_;
    const bool ok_;
  };

  uint64_t add(const std::shared_ptr<wh::MemoryTransport>& t, LoopPeer* peer) {
    streams_.emplace(next_stream_, Stream{t, peer});
    return next_stream_++;
  }
  void remove(uint64_t id) { streams_.erase(id); }

  // End the loop: its connections are lost, what that leaves to do is done,
  // and nothing of it runs afterwards. From any thread, with the GIL held;
  // from another thread than the event loop's it waits, without the GIL, for
  // a call that serves the loop right now. Idempotent.
  void retire() {
    if (!io_ || retired_ || inherited()) return;
    if (io_->in_thread()) {  // from inside a call that serves it: when that ends
      retire_at_leave_ = true;
      return;
    }
    // Kept: while this thread waits, a call on the event loop's thread may
    // retire the loop, which lets go of the engine.
    auto engine = engine_;
    wh::IoThread* const io = io_;
    bool entered;
    if (std::this_thread::get_id() == thread_) {
      entered = io->enter();
    } else {
      GilRelease release;
      entered = io->enter_wait();
    }
    if (entered) {
      if (!std::exchange(retired_, true)) finish();
      io->leave();
      forget();
    } else {
      // The engine has stopped it, or another thread retires it right now and
      // is not done: that one lets go of the rest.
      retired_ = true;
      if (io->stopped()) forget();
    }
    GilRelease release;  // the engine may end with `engine`, which waits for its threads
    engine.reset();
  }

  bool retired() const noexcept { return retired_; }

 private:
  struct Stream {
    std::weak_ptr<wh::MemoryTransport> t;
    LoopPeer* peer;  // owned by `t`
  };

  // A child of fork(): the engine, its loops and their locks belong to the parent.
  bool inherited() const noexcept { return fork_ != wh::Engine::fork_generation(); }

  bool enter() {
    if (retired_ || inherited()) return false;  // first: a retired loop has no io_ any more
    if (io_->in_thread()) {                     // inside a call that serves it already
      ++depth_;
      return true;
    }
    if (!io_->enter()) return false;
    depth_ = 1;
    queue_->expect_take();  // leave() drains: what is pushed until then wakes nobody
    return true;
  }

  void leave() {
    if (--depth_) return;
    depth_ = 1;  // what the callbacks below call is inside
    // Bounded, as IoThread::pump() is: the event loop gets its turn.
    for (int round = 0;; ++round) {
      io_->pump();
      bridge_->drain_into(batch_);  // Python callbacks; they may submit to the loop again
      // The promise of a take() only where the next round keeps it. After
      // the last round nothing may be promised: the call that continues is
      // not certain (the loop is retired first, or stopped), and the event
      // loop would never be woken again, for anything.
      if (round == 7 || !io_->has_tasks()) break;
      queue_->expect_take();
    }
    if (retire_at_leave_) {
      retire_at_leave_ = false;
      retired_ = true;
      finish();
    } else {
      arm_timer();
    }
    depth_ = 0;
    io_->leave();  // asks for a wake() if tasks are left
    if (retired_) forget();
  }

  // While serving the loop: every connection is lost, and the loop stopped.
  // The application's transport of each is aborted: nothing reads what it
  // sends from now on, and nothing would close it once its peer has taken
  // the rest. On the event loop's thread at once, from another one through
  // the event loop (a closed one has no transports left).
  void finish() {
    auto streams = std::exchange(streams_, {});
    const bool own = std::this_thread::get_id() == thread_;
    for (auto& [id, s] : streams)
      if (auto t = s.t.lock()) {
        t->lost();
        if (PyRef abort = s.peer->abort) {
          if (own) {
            LoopPeer::call(abort, nullptr);
          } else if (call_threadsafe_) {
            PyObject* r = call_one(call_threadsafe_->get().ptr(), abort->get().ptr());
            if (r)
              Py_DECREF(r);
            else
              PyErr_Clear();
          }
        }
        s.peer->release();
      }
    settle();
    // What did not end with that waits for a handler, which a stopped loop would never hear of.
    if (auto core = core_.lock()) core->forsake(*io_);
    settle();
    io_->stop();  // what is left goes when the caller leaves
  }

  void settle() {
    for (int round = 0; round < 64 && (round == 0 || io_->has_tasks()); ++round) io_->pump();
  }

  // Retired: nothing of the event loop is kept, and the engine not either,
  // which the protocols of an event loop that was closed may outlive. The
  // engine may end here, which waits for its threads: without the GIL.
  void forget() {
    if (timer_handle_ && std::this_thread::get_id() == thread_) LoopPeer::call(cancel_of(timer_handle_), nullptr);
    timer_handle_ = call_soon_ = call_later_ = call_threadsafe_ = run_ = timer_ = nullptr;
    io_ = nullptr;
    GilRelease release;
    engine_.reset();
  }

  static PyRef cancel_of(const PyRef& handle) {
    PyObject* m = PyObject_GetAttrString(handle->get().ptr(), "cancel");
    if (!m) {
      PyErr_Clear();
      return nullptr;
    }
    PyRef r = ref(nb::handle(m));
    Py_DECREF(m);
    return r;
  }

  // call_soon(), or the callback of the bridge's queue.
  void run() {
    soon_ = false;
    Scope scope(*this);
  }

  void timer_fired() {
    timer_handle_ = nullptr;
    armed_ = wh::Clock::time_point::max();
    Scope scope(*this);
  }

  // The event loop sleeps until the earliest timer of the loop. Moved only
  // to an earlier time: a timer that was cancelled or put off costs one
  // wakeup at its old time, not a call into Python each time it is set.
  void arm_timer() {
    const auto next = io_->next_timer();
    if (next >= armed_ || !call_later_) return;
    if (timer_handle_) LoopPeer::call(cancel_of(timer_handle_), nullptr);
    timer_handle_ = nullptr;
    armed_ = wh::Clock::time_point::max();
    const double delay = std::max(0.0, std::chrono::duration<double>(next - wh::Clock::now()).count());
    PyObject* d = PyFloat_FromDouble(delay);
    if (!d) return PyErr_Clear();
    PyObject* h = call_python(
        [&] { return PyObject_CallFunctionObjArgs(call_later_->get().ptr(), d, timer_->get().ptr(), nullptr); });
    Py_DECREF(d);
    if (!h) return PyErr_Clear();  // the event loop is closed: retire() comes
    timer_handle_ = ref(nb::handle(h));
    Py_DECREF(h);
    armed_ = next;
  }

  // Tasks or timers wait, and the event loop's own thread says so, outside
  // a call that serves the loop (a handler sends on its own initiative): no
  // system call is needed.
  void wake_soon() {
    if (depth_ || soon_ || !call_soon_) return;
    soon_ = true;
    PyObject* r = call_one(call_soon_->get().ptr(), run_->get().ptr());
    if (r) {
      Py_DECREF(r);
      return;
    }
    PyErr_Clear();  // the event loop is closed: retire() comes
    soon_ = false;
  }

  const std::weak_ptr<wh::ServerCore> core_;
  std::shared_ptr<wh::Engine> engine_;  // owns io_; until the loop is retired
  wh::IoThread* io_ = nullptr;
  const std::shared_ptr<Bridge> bridge_;
  const std::shared_ptr<wh::CompletionQueue> queue_;
  PyRef call_soon_, call_later_, call_threadsafe_, run_, timer_, timer_handle_;
  const std::thread::id thread_;  // the event loop's
  const unsigned fork_;
  // The rest belongs to the thread that serves the loop, or holds the GIL on the event loop's thread.
  std::vector<wh::CompletionQueue::Fn> batch_;
  std::unordered_map<uint64_t, Stream> streams_;
  uint64_t next_stream_ = 1;
  wh::Clock::time_point armed_ = wh::Clock::time_point::max();  // what timer_handle_ waits for
  unsigned depth_ = 0;
  bool soon_ = false;  // run() is scheduled with call_soon()
  bool retire_at_leave_ = false;
  bool retired_ = false;
};

void LoopPeer::broken() {
  t->lost();
  call(abort, nullptr);
  release();
  if (auto p = loop.lock()) p->remove(id);
}

void LoopPeer::closed(bool reset) {
  call(reset ? abort : close, nullptr);
  release();
  if (auto p = loop.lock()) p->remove(id);
}

nb::object make_stream_loop(const std::shared_ptr<wh::ServerCore>& core, std::shared_ptr<Bridge> bridge,
                            nb::object call_soon, nb::object call_later, nb::object call_threadsafe) {
  auto p = std::make_shared<StreamLoop>(core, std::move(bridge), call_soon, call_later, call_threadsafe);
  p->attach();
  return nb::cast(std::move(p));
}

namespace {

// What the protocol feeds. Every call is on the event loop's thread.
struct LoopStream {
  std::shared_ptr<wh::MemoryTransport> t;
  std::shared_ptr<StreamLoop> loop;
  LoopPeer* peer = nullptr;  // owned by `t`

  void feed(nb::bytes data) {
    StreamLoop::Scope scope(*loop);
    if (scope.ok()) t->feed(std::string_view(data.c_str(), data.size()));
  }
  void eof() {
    StreamLoop::Scope scope(*loop);
    if (scope.ok()) t->feed_eof();
  }
  void lost() {
    StreamLoop::Scope scope(*loop);
    if (!scope.ok()) return;
    t->lost();
    peer->release();
    loop->remove(peer->id);
  }
  void pause(bool paused) {
    StreamLoop::Scope scope(*loop);
    if (scope.ok()) t->pause_output(paused);
  }
  bool ended() const { return t->ended(); }
};

// ----------------------------------------------------------- BlockingStream

// What joins the I/O thread of a connection and the threads that read and
// write it. Bounded both ways: the connection stops writing while kOutHigh
// bytes wait to be read (its write timeout runs then, as with a socket whose
// peer does not read), and write() waits while the connection has enough input.
struct Pipe {
  static constexpr size_t kOutHigh = 256 * 1024;
  static constexpr size_t kInQueued = 256 * 1024;  // handed to the I/O thread, not fed yet
  static constexpr size_t kInChunk = 64 * 1024;

  std::mutex mu;
  std::condition_variable readable, writable;
  std::string out;          // from the server, for read()
  bool out_paused = false;  // the connection was told to stop writing
  bool ended = false;       // the connection is gone, from whichever side: read() ends once `out` is empty
  bool reset = false;       // the server gave up in the middle of a response
  bool closed = false;      // close() was called
  bool in_wanted = true;    // the connection takes input
  size_t in_queued = 0;

  void end(bool was_reset) {
    {
      std::lock_guard lk(mu);
      ended = true;
      reset = reset || was_reset;
    }
    readable.notify_all();
    writable.notify_all();
  }
};

// On the I/O thread: never the GIL, never a wait.
struct BlockingPeer final : wh::MemoryTransport::Peer {
  explicit BlockingPeer(std::shared_ptr<Pipe> p) : pipe(std::move(p)) {}
  // However the transport goes (a loop that was stopped drops it): nobody waits for ever.
  ~BlockingPeer() override { pipe->end(false); }
  const std::shared_ptr<Pipe> pipe;
  wh::MemoryTransport* t = nullptr;  // owns this

  void attached(wh::MemoryTransport& transport) override { t = &transport; }
  void output(std::string_view data) override {
    bool pause = false;
    {
      std::lock_guard lk(pipe->mu);
      if (pipe->closed) return;
      pipe->out.append(data);
      if (pipe->out.size() >= Pipe::kOutHigh && !pipe->out_paused) pipe->out_paused = pause = true;
    }
    pipe->readable.notify_one();
    if (pause) t->pause_output(true);
  }
  void input_wanted(bool wanted) override {
    {
      std::lock_guard lk(pipe->mu);
      pipe->in_wanted = wanted;
    }
    if (wanted) pipe->writable.notify_all();
  }
  void closed(bool reset) override { pipe->end(reset); }
  void abandoned() override { pipe->end(false); }
};

// Input on its way to the I/O thread. Destroyed unrun (the loop stopped), it ends the stream.
struct Input {
  Input(std::shared_ptr<Pipe> p, std::string d) : pipe(std::move(p)), data(std::move(d)) {}
  ~Input() {
    {
      std::lock_guard lk(pipe->mu);
      pipe->in_queued -= data.size();
      if (!fed) pipe->ended = true;
    }
    pipe->writable.notify_all();
    if (!fed) pipe->readable.notify_all();
  }
  Input(const Input&) = delete;
  Input& operator=(const Input&) = delete;
  const std::shared_ptr<Pipe> pipe;
  const std::string data;
  bool fed = false;
};

// Waits for `pred` in slices, as every blocking call of the bindings does: a
// signal (Ctrl-C) is raised, and the end of the interpreter does not hang.
// `lk` is held on entry and on return, and so is the GIL; the lock is never
// held while this thread waits for the GIL.
template <class Pred>
void wait_for(std::condition_variable& cv, std::unique_lock<std::mutex>& lk, Pred pred) {
  while (!pred()) {
    lk.unlock();
    {
      GilRelease release;
      lk.lock();
      cv.wait_for(lk, std::chrono::milliseconds(200), pred);
      lk.unlock();
    }
    if (PyErr_CheckSignals() != 0) throw nb::python_error();
    check_running();
    lk.lock();
  }
}

struct BlockingStream {
  std::shared_ptr<wh::MemoryTransport> t;
  std::shared_ptr<Pipe> pipe;
  // The I/O thread of `t` lives as long as the engine, which this object may
  // outlive: the application keeps it for as long as it likes.
  std::weak_ptr<wh::Engine> engine;

  // To the I/O thread, if there still is one. Without the GIL: the engine may
  // end here, and what is refused is destroyed here.
  template <class F>
  void submit(F&& task) {
    GilRelease release;
    if (auto alive = engine.lock()) t->io().try_submit(std::forward<F>(task));
  }

  // The next bytes for the peer; b"" once the connection has ended and all was read.
  nb::bytes read() {
    std::string got;
    bool resume, reset;
    {
      std::unique_lock lk(pipe->mu);
      wait_for(pipe->readable, lk, [&] { return !pipe->out.empty() || pipe->ended || pipe->closed; });
      got.swap(pipe->out);
      resume = std::exchange(pipe->out_paused, false);
      reset = got.empty() && pipe->reset && !pipe->closed;
    }
    if (resume) submit([t = t] { t->pause_output(false); });
    if (reset) {
      PyErr_SetString(PyExc_ConnectionResetError, "the server gave up the connection in the middle of a response");
      throw nb::python_error();
    }
    return nb::bytes(got.data(), got.size());
  }

  void write(nb::bytes data) {
    const char* p = data.c_str();
    size_t left = data.size();
    while (left) {
      const size_t n = std::min(left, Pipe::kInChunk);
      {
        std::unique_lock lk(pipe->mu);
        wait_for(pipe->writable, lk,
                 [&] { return pipe->ended || pipe->closed || (pipe->in_wanted && pipe->in_queued < Pipe::kInQueued); });
        if (pipe->ended || pipe->closed) {
          lk.unlock();
          PyErr_SetString(PyExc_BrokenPipeError, "the connection has ended");
          throw nb::python_error();
        }
        pipe->in_queued += n;
      }
      auto input = std::make_shared<Input>(pipe, std::string(p, n));
      // Refused by a loop that was told to stop: `input` goes, and ends the stream.
      submit([t = t, input = std::move(input)] {
        t->feed(input->data);
        input->fed = true;
      });
      p += n;
      left -= n;
    }
  }

  void write_eof() {
    submit([t = t] { t->feed_eof(); });
  }

  void close() {
    {
      std::lock_guard lk(pipe->mu);
      if (pipe->closed) return;
      pipe->closed = pipe->ended = true;
      pipe->out.clear();
    }
    pipe->readable.notify_all();
    pipe->writable.notify_all();
    submit([t = t] { t->lost(); });
  }

  bool ended() {
    std::lock_guard lk(pipe->mu);
    return pipe->ended;
  }
};

}  // namespace

nb::object adopt_loop_stream(wh::Server& server, uint32_t listener, const asio::ip::address& peer,
                             nb::handle loop_object, nb::object write, nb::object pause_reading,
                             nb::object resume_reading, nb::object close, nb::object abort) {
  auto loop = nb::cast<std::shared_ptr<StreamLoop>>(loop_object);
  StreamLoop::Scope scope(*loop);
  if (!scope.ok()) return nb::none();  // retired: as for a server that stops
  auto app = std::make_unique<LoopPeer>();
  app->write = ref(write);
  app->pause_reading = ref(pause_reading);
  app->resume_reading = ref(resume_reading);
  app->close = ref(close);
  app->abort = ref(abort);
  app->loop = loop;
  LoopPeer* raw = app.get();
  std::shared_ptr<wh::MemoryTransport> t;
  const wh::Adopted result = server.adopt_memory(listener, wh::tcp::endpoint(peer, 0), std::move(app), &loop->io(), t);
  if (!wh::took_descriptor(result)) return nb::bool_(false);  // no listener for it
  if (!t) return nb::none();
  raw->id = loop->add(t, raw);
  LoopStream st;
  st.t = std::move(t);
  st.loop = std::move(loop);
  st.peer = raw;
  return nb::cast(std::move(st));
}

nb::object adopt_blocking_stream(wh::Server& server, uint32_t listener, const asio::ip::address& peer) {
  auto pipe = std::make_shared<Pipe>();
  std::shared_ptr<wh::MemoryTransport> t;
  wh::Adopted result;
  {
    GilRelease release;
    result =
        server.adopt_memory(listener, wh::tcp::endpoint(peer, 0), std::make_unique<BlockingPeer>(pipe), nullptr, t);
  }
  if (!wh::took_descriptor(result)) return nb::bool_(false);  // no listener for it
  if (!t) return nb::none();
  BlockingStream st;
  st.t = std::move(t);
  st.pipe = std::move(pipe);
  st.engine = server.core()->engine;
  return nb::cast(std::move(st));
}

void init_memory_stream(nb::module_& m) {
  nb::class_<StreamLoop>(m, "StreamLoop")
      .def("retire", &StreamLoop::retire,
           "End the loop: its connections are lost and nothing of it runs afterwards. From any thread; idempotent.")
      .def_prop_ro("retired", &StreamLoop::retired);

  nb::class_<LoopStream>(m, "LoopStream")
      .def("feed", &LoopStream::feed, nb::arg("data"), "What the peer sent.")
      .def("eof", &LoopStream::eof, "The peer sends no more.")
      .def("lost", &LoopStream::lost, "The connection is gone.")
      .def("pause", &LoopStream::pause, nb::arg("paused"), "The peer takes no more output for now, or again.")
      .def_prop_ro("ended", &LoopStream::ended);

  nb::class_<BlockingStream>(m, "BlockingStream")
      .def("read", &BlockingStream::read,
           "Wait for the next bytes for the peer. b'' once the connection has ended and all was read; "
           "ConnectionResetError if the server gave it up in the middle of a response.")
      .def("write", &BlockingStream::write, nb::arg("data"),
           "What the peer sent. Waits while the connection has enough input; BrokenPipeError once it has ended.")
      .def("write_eof", &BlockingStream::write_eof, "The peer sends no more.")
      .def("close", &BlockingStream::close, "The connection is gone. Releases read() and write() of other threads.")
      .def_prop_ro("ended", &BlockingStream::ended);
}

}  // namespace whpy
