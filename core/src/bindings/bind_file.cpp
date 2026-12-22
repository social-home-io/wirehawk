// One positional read in flight per stream. The Python reader owns the file
// and advances its logical cursor only after a successful completion.
#include "pyutil.hpp"

#ifdef WH_HAVE_LIBURING
#include <optional>
#include <liburing.h>
#include <unistd.h>
#endif

namespace whpy {
namespace {
class FileRing {
 public:
  FileRing() {
#ifdef WH_HAVE_LIBURING
    active_ = io_uring_queue_init(2, &ring_, 0) == 0;
#endif
  }
  FileRing(const FileRing&) = delete;
  FileRing& operator=(const FileRing&) = delete;
  ~FileRing() {
#ifdef WH_HAVE_LIBURING
    if (!active_ || pid_ != getpid()) return;
    if (pending_.is_valid() && !drain()) (void)pending_.release();
    io_uring_queue_exit(&ring_);
#endif
  }

  int fd() const {
#ifdef WH_HAVE_LIBURING
    if (active_ && pid_ == getpid()) return ring_.ring_fd;
#endif
    return -1;
  }

  bool submit(int file, int64_t offset, unsigned size) {
#ifdef WH_HAVE_LIBURING
    if (fd() < 0 || waiting_ || pending_.is_valid() || !size || size > 16 * 1024 * 1024 || offset < 0) return false;
    auto buffer = nb::steal<nb::bytes>(PyBytes_FromStringAndSize(nullptr, size));
    if (!buffer.is_valid()) throw nb::python_error();
    auto* sqe = io_uring_get_sqe(&ring_);
    if (!sqe) return false;
    io_uring_prep_read(sqe, file, PyBytes_AS_STRING(buffer.ptr()), size, offset);
    int rc = io_uring_submit(&ring_);
    if (rc != 1) {
      io_uring_queue_exit(&ring_);
      active_ = false;
      return false;
    }
    pending_ = std::move(buffer);
    return true;
#else
    (void)file; (void)offset; (void)size;
    return false;
#endif
  }

  bool ready() const {
#ifdef WH_HAVE_LIBURING
    return fd() >= 0 && io_uring_cq_ready(&ring_) != 0;
#else
    return false;
#endif
  }

  nb::object finish() {
#ifdef WH_HAVE_LIBURING
    if (fd() < 0 || !pending_.is_valid() || waiting_) throw nb::value_error("no pending file read");
    std::optional<int> result;
    if (ready()) {
      result = drain();
    } else {
      waiting_ = true;
      {
        nb::gil_scoped_release release;
        result = drain();
      }
      waiting_ = false;
    }
    if (!result) {
      // A failed wait is not a completion. The kernel can still write to
      // this allocation after queue_exit, so relinquish it permanently.
      (void)pending_.release();
      io_uring_queue_exit(&ring_);
      active_ = false;
      return nb::none();
    }
    int n = *result;
    auto buffer = std::exchange(pending_, nb::bytes());
    if (n >= 0) {
      if (static_cast<size_t>(n) == buffer.size()) return buffer;
      return nb::bytes(buffer.c_str(), static_cast<size_t>(n));
    }
    // Retry through the file object at the unchanged offset for filesystems
    // or kernels that rejected the opcode. Preserve actual I/O errors.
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
  std::optional<int> drain() {
    io_uring_cqe* cqe = nullptr;
    int rc;
    do {
      rc = io_uring_wait_cqe(&ring_, &cqe);
    } while (rc == -EINTR);
    if (rc < 0) return std::nullopt;
    int n = cqe->res;
    io_uring_cqe_seen(&ring_, cqe);
    return n;
  }

  io_uring ring_{};
  const pid_t pid_ = getpid();
  bool active_ = false;
  bool waiting_ = false;
  nb::bytes pending_;
#endif
};
}  // namespace

void init_file(nb::module_& m) {
  nb::class_<FileRing>(m, "FileRing")
      .def(nb::init<>())
      .def_prop_ro("fd", &FileRing::fd)
      .def("submit", &FileRing::submit)
      .def("ready", &FileRing::ready)
      .def("finish", &FileRing::finish, nb::sig("def finish(self) -> bytes | None"));
}
}  // namespace whpy
