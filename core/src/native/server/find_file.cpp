#include "find_file.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__) && __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#include <sys/syscall.h>
#if defined(__NR_openat2) && defined(RESOLVE_BENEATH) && defined(RESOLVE_NO_SYMLINKS)
#define WH_HAVE_OPENAT2 1
#endif
#endif

#include <atomic>
#include <cerrno>
#include <string_view>
#include <system_error>

namespace wh {

namespace {

// To look up names in a directory takes the search permission alone.
#if defined(O_PATH)
constexpr int kSearch = O_PATH;
#elif defined(O_SEARCH)
constexpr int kSearch = O_SEARCH;
#else
constexpr int kSearch = O_RDONLY;
#endif
constexpr int kDirectory = kSearch | O_DIRECTORY | O_CLOEXEC;
// Not blocking: a pipe may have taken the place of the file.
constexpr int kRead = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;

// After a failed call: false if that means that there is no such file. Throws if
// it says nothing about the file.
bool found_nothing() {
  switch (errno) {
    case ENOENT:
    case ENOTDIR:
    case ELOOP:  // a symlink
    case EACCES:
    case EPERM:
    case ENAMETOOLONG:
    case EINVAL:  // not a name on this file system
    case EILSEQ:  // the same (macOS)
      return false;
    default: throw std::system_error(errno, std::generic_category(), "static file");
  }
}

Fd open_at(int dir, const char* name, int flags) {
  int fd;
  do {
    fd = ::openat(dir, name, flags);
  } while (fd < 0 && errno == EINTR);
  return Fd(fd);
}

// The next part of `path` from `at` on, which moves behind it. Empty: there is none.
std::string_view next_part(std::string_view path, size_t& at) {
  while (at < path.size()) {
    size_t end = path.find('/', at);
    if (end == std::string_view::npos) end = path.size();
    std::string_view part = path.substr(at, end - at);
    at = end + 1;
    if (!part.empty() && part != ".") return part;
  }
  return {};
}

#ifdef WH_HAVE_OPENAT2
std::atomic<int> openat2_state{kOpenat2Untried};

// `path` below `dir`, a directory, in one call. Like open_at() for each part of it.
Fd open_beneath(int dir, const char* path) {
  if (int error = openat2_state.load(std::memory_order_relaxed); error > 0) {  // of a test
    errno = error;
    return Fd();
  }
  open_how how{};
  how.flags = kDirectory | O_NOFOLLOW;
  how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;
  long fd;
  do {
    fd = ::syscall(__NR_openat2, dir, path, &how, sizeof(how));
  } while (fd < 0 && errno == EINTR);
  return Fd(static_cast<int>(fd));
}
#endif

// `dir` becomes the directory `path` below it, which has `depth` parts, without
// following a symlink. False with errno if there is none. Overwrites `buf`.
bool descend(Fd& dir, std::string_view path, size_t depth, std::string& buf) {
#ifdef WH_HAVE_OPENAT2
  // A single directory takes one call either way.
  if (depth > 1 && openat2_state.load(std::memory_order_relaxed) != kOpenat2Unavailable) {
    buf = path;
    if (Fd next = open_beneath(dir.get(), buf.c_str())) {
      int untried = kOpenat2Untried;
      openat2_state.compare_exchange_strong(untried, kOpenat2Works, std::memory_order_relaxed);
      dir = std::move(next);
      return true;
    }
    switch (errno) {
      case ENOENT:
      case ENOTDIR:
      case ELOOP: return false;
      case ENOSYS:  // an old kernel, or a seccomp filter
      case EPERM:   // a seccomp filter
        openat2_state.store(kOpenat2Unavailable, std::memory_order_relaxed);
        break;
      default: break;
    }
    // Anything else may be about the call, not the path: the loop below finds out.
  }
#endif
  size_t at = 0;
  for (; depth > 0; --depth) {
    buf = next_part(path, at);
    Fd next = open_at(dir.get(), buf.c_str(), kDirectory | O_NOFOLLOW);
    if (!next) return false;
    dir = std::move(next);
  }
  return true;
}

// `dir` becomes the directory of the last part of `path`, `name`, without following
// a symlink. An empty path is `dir` itself. False if there is no such directory.
bool enter(Fd& dir, std::string_view path, std::string& name) {
  if (path.find('\0') != std::string_view::npos) return false;
  std::string_view first, last;
  size_t parts = 0;
  for (size_t at = 0;; ++parts) {
    std::string_view part = next_part(path, at);
    if (part.empty()) break;
    if (part == "..") return false;
    if (parts == 0) first = part;
    last = part;
  }
  if (parts > 1) {
    // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage): both views are of `path`
    std::string_view parents(first.data(), static_cast<size_t>(last.data() - first.data()));
    if (!descend(dir, parents, parts - 1, name)) return found_nothing();
  }
  name = parts ? last : ".";
  return true;
}

// The same, and what `path` is, itself no symlink to follow either.
bool walk(Fd& dir, std::string_view path, std::string& name, struct stat& st) {
  return enter(dir, path, name) &&
         (::fstatat(dir.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 || found_nothing());
}

void describe(FoundFile& f, const struct stat& st) {
#ifdef __APPLE__
  const timespec& t = st.st_mtimespec;
#else
  const timespec& t = st.st_mtim;
#endif
  f.mode = st.st_mode;
  f.size = st.st_size;
  f.mtime = t.tv_sec;
  f.mtime_ns = t.tv_nsec;
}

// `size` bytes and no more.
std::unique_ptr<char[]> read_all(int fd, size_t size) {
  std::unique_ptr<char[]> data(new char[size + 1]);
  size_t got = 0;
  while (got <= size) {
    ssize_t n = ::read(fd, data.get() + got, size + 1 - got);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return nullptr;
    if (n == 0) break;
    got += static_cast<size_t>(n);
  }
  return got == size ? std::move(data) : nullptr;
}

// Reads the open file `f`, or keeps it open if it is too large. False if its size changed meanwhile, or that fails.
bool take(FoundFile& f, Fd file, int64_t max_read) {
  if (f.size > max_read) {
    f.file = std::move(file);
    return true;
  }
  f.content = read_all(file.get(), static_cast<size_t>(f.size));
  return f.content != nullptr;
}

}  // namespace

std::optional<int> openat2_for_tests(std::optional<int> state) {
#ifdef WH_HAVE_OPENAT2
  if (state) return openat2_state.exchange(*state);
  return openat2_state.load();
#else
  (void)state;
  return std::nullopt;
#endif
}

std::optional<FoundFile> find_file(const std::string& root, const std::string& path,
                                   const std::optional<std::string>& index, int64_t max_read,
                                   const std::vector<std::string>& variants) {
  Fd dir = open_at(AT_FDCWD, root.c_str(), kDirectory);
  std::string name;
  struct stat st{};
  if (!(dir || found_nothing()) || !walk(dir, path, name, st)) return std::nullopt;
  FoundFile f;
  if (S_ISDIR(st.st_mode) && index) {
    f.is_index = true;
    if (name != ".") {
      Fd next = open_at(dir.get(), name.c_str(), kDirectory | O_NOFOLLOW);
      if (!next && !found_nothing()) return std::nullopt;
      dir = std::move(next);
    }
    if (!walk(dir, *index, name, st)) return std::nullopt;
  }
  if (!S_ISREG(st.st_mode)) return std::nullopt;
  for (size_t i = 0; i < variants.size(); ++i) {
    const std::string& suffix = variants[i];
    if (suffix.find('/') != std::string::npos || suffix.find('\0') != std::string::npos) continue;
    const std::string sibling = name + suffix;
    struct stat other{};
    if (::fstatat(dir.get(), sibling.c_str(), &other, AT_SYMLINK_NOFOLLOW) != 0) {
      found_nothing();
      continue;
    }
    if (!S_ISREG(other.st_mode)) continue;
    FoundFile v;
    v.is_index = f.is_index;
    v.variant = static_cast<int>(i);
    describe(v, other);
    if (max_read < 0) {
      v.dir = std::move(dir);
      v.name = sibling;
      return v;
    }
    Fd file = open_at(dir.get(), sibling.c_str(), kRead);
    if (!file || ::fstat(file.get(), &other) != 0 || !S_ISREG(other.st_mode)) continue;
    describe(v, other);
    if (take(v, std::move(file), max_read)) return v;
  }
  describe(f, st);
  if (max_read >= 0) {
    Fd file = open_at(dir.get(), name.c_str(), kRead);
    if (!file && errno == ELOOP) return std::nullopt;  // a symlink did
    if (file) {                                        // otherwise sending it finds out again, and reports it
      if (::fstat(file.get(), &st) != 0 || !S_ISREG(st.st_mode)) return std::nullopt;
      describe(f, st);  // of what is read
      if (take(f, std::move(file), max_read)) return f;
    }
  }
  f.dir = std::move(dir);
  f.name = std::move(name);
  return f;
}

Fd open_file(const std::string& root, const std::string& path) {
  Fd dir = open_at(AT_FDCWD, root.c_str(), kDirectory);
  std::string name;
  if (!(dir || found_nothing()) || !enter(dir, path, name)) return Fd();
  return open_file(dir, name);
}

Fd open_file(const Fd& dir, const std::string& name) {
  Fd file = open_at(dir.get(), name.c_str(), kRead);
  if (!file && errno == EWOULDBLOCK) {  // somebody has a lease on it: wait for its end
    struct stat st{};
    if (::fstatat(dir.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) return Fd();
    file = open_at(dir.get(), name.c_str(), kRead & ~O_NONBLOCK);
  }
  if (!file) {
    if (errno == ENXIO || errno == EOPNOTSUPP) return Fd();  // a socket (the second one on macOS)
    if (errno == EACCES || errno == EPERM) throw std::system_error(errno, std::generic_category(), "static file");
    found_nothing();
    return Fd();
  }
  struct stat st{};
  if (::fstat(file.get(), &st) != 0 || !S_ISREG(st.st_mode)) return Fd();
  return file;
}

}  // namespace wh
