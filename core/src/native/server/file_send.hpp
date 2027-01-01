// wirehawk core: threads for file response bodies, and sending these with sendfile().
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace wh {

// A few threads for file operations, which may block on the disk and must
// therefore never run on an I/O thread. They never touch the language
// runtime (no GIL) and leave signals to the other threads. Started on demand.
//
// Destroying the pool never waits: running and queued jobs finish on the
// (detached) threads, which then exit. In a fork() child the threads do not
// exist: post() refuses.
class FileWorkers {
 public:
  explicit FileWorkers(unsigned threads);
  ~FileWorkers();
  FileWorkers(const FileWorkers&) = delete;
  FileWorkers& operator=(const FileWorkers&) = delete;

  // Thread-safe. False (the job is dropped) in a fork() child or when not a
  // single thread could be started.
  bool post(std::function<void()> job);

 private:
  struct State;
  static void run(const std::shared_ptr<State>& st);
  const std::shared_ptr<State> st_;
};

// The unsent part of a file and the socket it goes to. Owns both
// descriptors. Used by one thread at a time.
struct FileBody {
  static constexpr bool supported() noexcept {
#if defined(__linux__) || defined(__APPLE__)
    return true;
#else
    return false;
#endif
  }

  FileBody(int file, int64_t offset, uint64_t length, size_t chunk) noexcept
      : fd(file), offset(offset), remaining(length), chunk(chunk) {}
  ~FileBody();
  FileBody(const FileBody&) = delete;
  FileBody& operator=(const FileBody&) = delete;

  const int fd;
  int sock = -1;  // a duplicate: the connection may close (and the process reuse) its own meanwhile
  int64_t offset;
  uint64_t remaining;
  const size_t chunk;                    // bytes per system call
  bool copy = false;                     // sendfile() does not support this file: pread() and send()
  std::shared_ptr<FileWorkers> workers;  // closes `fd` (close() may block, too)
};

// Several parts of one file as one body: `head` goes before a part, `end` after the last one.
struct FilePart {
  std::string head;
  int64_t offset;
  uint64_t length;  // not 0
};
struct FileParts {
  std::vector<FilePart> parts;
  std::string end;
};

struct FileProgress {
  enum class State {
    more,     // the budget is used up
    blocked,  // the socket is full
    done,
    truncated,     // the file ended before `remaining` bytes
    read_failed,   // `error` is the errno
    write_failed,  // `error` is the errno
  };
  State state = State::more;
  int error = 0;
};

// Send until the socket is full, `budget` bytes went out or nothing is left.
// Blocks on the file only: `sock` must be non-blocking.
FileProgress send_file_part(FileBody& f, uint64_t budget) noexcept;

}  // namespace wh
