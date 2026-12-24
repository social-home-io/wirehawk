#include "find_file.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <string_view>
#include <system_error>
#include <utility>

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

class Fd {
 public:
  explicit Fd(int fd = -1) : fd_(fd) {}
  Fd(Fd&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
  Fd& operator=(Fd&& o) noexcept {
    std::swap(fd_, o.fd_);
    return *this;
  }
  ~Fd() {
    if (fd_ >= 0) ::close(fd_);
  }
  int get() const { return fd_; }
  explicit operator bool() const { return fd_ >= 0; }

 private:
  int fd_;
};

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
    default:
      throw std::system_error(errno, std::generic_category(), "static file");
  }
}

Fd open_at(int dir, const char* name, int flags) {
  int fd;
  do {
    fd = ::openat(dir, name, flags);
  } while (fd < 0 && errno == EINTR);
  return Fd(fd);
}

// What `path` is, without following a symlink; `dir` becomes the directory of
// its last part, `name`. An empty path is `dir` itself.
bool walk(Fd& dir, std::string_view path, std::string& name, struct stat& st) {
  if (path.find('\0') != std::string_view::npos) return false;
  name = ".";
  for (size_t at = 0; at < path.size();) {
    size_t end = path.find('/', at);
    if (end == std::string_view::npos) end = path.size();
    std::string_view part = path.substr(at, end - at);
    at = end + 1;
    if (part.empty() || part == ".") continue;
    if (part == "..") return false;
    if (name != ".") {
      Fd next = open_at(dir.get(), name.c_str(), kDirectory | O_NOFOLLOW);
      if (!next) return found_nothing();
      dir = std::move(next);
    }
    name = part;
  }
  return ::fstatat(dir.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 || found_nothing();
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

}  // namespace

std::optional<FoundFile> find_file(const std::string& root, const std::string& path,
                                   const std::optional<std::string>& index, int64_t max_read) {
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
  describe(f, st);
  if (f.size > max_read) return f;
  // Not blocking: a pipe may have taken its place.
  Fd file = open_at(dir.get(), name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (!file) {
    if (errno == ELOOP) return std::nullopt;  // a symlink did
    return f;  // sending it finds out again, and reports it
  }
  if (::fstat(file.get(), &st) != 0 || !S_ISREG(st.st_mode)) return std::nullopt;
  describe(f, st);  // of what is read
  if (f.size <= max_read) f.content = read_all(file.get(), static_cast<size_t>(f.size));
  return f;
}

}  // namespace wh
