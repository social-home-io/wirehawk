// One queue per active event loop. user_data indexes the buffer owned by
// each in-flight read, so completions may arrive in any order.
#include "pyutil.hpp"

#ifdef WH_HAVE_LIBURING
#include <array>
#include <liburing.h>
#include <unistd.h>
#endif

namespace whpy {
namespace {
class FileRing {
 public:
  FileRing() {
#ifdef WH_HAVE_LIBURING
    active_ = io_uring_queue_init(depth, &ring_, 0) == 0;
#endif
  }
  FileRing(const FileRing&) = delete;
  FileRing& operator=(const FileRing&) = delete;
  ~FileRing() {
#ifdef WH_HAVE_LIBURING
    if (fd() < 0) return;
    // Only abnormal loop shutdown can leave reads outstanding here.
    while (count_) {
      if (!wait()) {
        abandon();
        return;
      }
      auto slot = front();
      if (slot < 0) continue;
      consume();
      pending_[slot].reset();
    }
    io_uring_queue_exit(&ring_);
#endif
  }

  int fd() const {
#ifdef WH_HAVE_LIBURING
    if (active_ && pid_ == getpid()) return ring_.ring_fd;
#endif
    return -1;
  }

  int submit(int file, int64_t offset, unsigned size) {
#ifdef WH_HAVE_LIBURING
    if (fd() < 0 || waiting_ || failed_ || count_ == depth || !size || size > 16 * 1024 * 1024 || offset < 0) return -1;
    unsigned slot = 0;
    while (pending_[slot].is_valid()) ++slot;
    auto buffer = nb::steal<nb::bytes>(PyBytes_FromStringAndSize(nullptr, size));
    if (!buffer.is_valid()) throw nb::python_error();
    auto* sqe = io_uring_get_sqe(&ring_);
    if (!sqe) return -1;
    io_uring_prep_read(sqe, file, PyBytes_AS_STRING(buffer.ptr()), size, offset);
    io_uring_sqe_set_data64(sqe, slot);
    if (io_uring_submit(&ring_) != 1) {
      // Never resubmit the rejected SQE. Let earlier submissions finish.
      failed_ = true;
      retire_if_idle();
      return -1;
    }
    pending_[slot] = std::move(buffer);
    ++count_;
    return static_cast<int>(slot);
#else
    (void)file; (void)offset; (void)size;
    return -1;
#endif
  }

  int front() {
#ifdef WH_HAVE_LIBURING
    if (fd() >= 0 && !waiting_ && io_uring_peek_cqe(&ring_, &front_) == 0)
      return static_cast<int>(io_uring_cqe_get_data64(front_));
#endif
    return -1;
  }

  nb::object finish() {
#ifdef WH_HAVE_LIBURING
    if (fd() < 0 || !count_ || waiting_) throw nb::value_error("no pending file read");
    int slot = front();
    if (slot < 0) {
      // Loops without fd watches use one executor wait, never concurrently
      // with another request on this ring.
      if (count_ != 1) throw nb::value_error("completion not ready");
      waiting_ = true;
      bool ok;
      {
        nb::gil_scoped_release release;
        ok = wait();
      }
      waiting_ = false;
      if (!ok || (slot = front()) < 0) {
        abandon();
        return nb::none();
      }
    }
    int n = consume();
    retire_if_idle();
    auto buffer = std::exchange(pending_[slot], nb::bytes());
    if (n >= 0) {
      if (static_cast<size_t>(n) == buffer.size()) return buffer;
      return nb::bytes(buffer.c_str(), static_cast<size_t>(n));
    }
    if (n != -EINVAL && n != -EOPNOTSUPP && n != -ENOSYS && n != -EPERM && n != -EAGAIN) {
      errno = -n;
      PyErr_SetFromErrno(PyExc_OSError);
      throw nb::python_error();
    }
#endif
    return nb::none();
  }

 private:
#ifdef WH_HAVE_LIBURING
  bool wait() {
    io_uring_cqe* cqe = nullptr;
    int rc;
    do {
      rc = io_uring_wait_cqe(&ring_, &cqe);
    } while (rc == -EINTR);
    return rc == 0;
  }

  int consume() {
    int n = front_->res;
    io_uring_cqe_seen(&ring_, front_);
    front_ = nullptr;
    --count_;
    return n;
  }

  void retire_if_idle() {
    if (failed_ && count_ == 0) {
      io_uring_queue_exit(&ring_);
      active_ = false;
    }
  }

  void abandon() {
    // A fatal wait failure is not a completion. The kernel may still write.
    for (auto& buffer : pending_) (void)buffer.release();
    io_uring_queue_exit(&ring_);
    active_ = false;
  }

  static constexpr unsigned depth = 32;
  io_uring ring_{};
  io_uring_cqe* front_ = nullptr;
  const pid_t pid_ = getpid();
  bool active_ = false;
  bool waiting_ = false;
  bool failed_ = false;
  unsigned count_ = 0;
  std::array<nb::bytes, depth> pending_;
#endif
};
}  // namespace

void init_file(nb::module_& m) {
  nb::class_<FileRing>(m, "FileRing")
      .def(nb::init<>())
      .def_prop_ro("fd", &FileRing::fd)
      .def("submit", &FileRing::submit)
      .def("front", &FileRing::front)
      .def("finish", &FileRing::finish, nb::sig("def finish(self) -> bytes | None"));
}
}  // namespace whpy
