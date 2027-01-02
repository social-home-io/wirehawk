// A file below a directory, for the static file handler.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/fd.hpp"

namespace wh {

struct FoundFile {
  mode_t mode = 0;
  int64_t size = 0;
  int64_t mtime = 0;  // seconds, and nanoseconds
  int64_t mtime_ns = 0;
  bool is_index = false;            // the path is a directory, this is its index file
  int variant = -1;                 // which of the `variants` this is (-1: the file itself)
  std::unique_ptr<char[]> content;  // all `size` bytes, if they were read
  Fd file;                          // at its beginning, if it is too large for that
  Fd dir;                           // if neither: where it is, for open_file()
  std::string name;
};

// The regular file `path` below the directory `root`, or `index` below it if it
// is a directory. Nothing if there is none, and if `path` or `index` contains
// ".." or a symlink. Each directory is opened from the one before it, so one
// that is replaced by a symlink meanwhile doesn't lead out of `root`; or Linux
// opens several at once with openat2(), under the same rules. The file
// is read if it has at most `max_read` bytes, and left open otherwise (-1: neither
// of both); there is nothing of it if that fails, or if the size changes
// meanwhile. Without either, its directory stays open. Throws std::system_error if it can't be known, e.g. without a
// free descriptor. Blocks. `variants` are suffixes: the first regular file that has the name of the found one with such
// a suffix, next to it, takes its place. One that can't be opened is passed over, but only noticed if the file is to be
// read or opened.
std::optional<FoundFile> find_file(const std::string& root, const std::string& path,
                                   const std::optional<std::string>& index, int64_t max_read,
                                   const std::vector<std::string>& variants = {});

// Opens the regular file `path` below the directory `root` for reading, under the same
// rules. Nothing if there is none. Throws std::system_error if it can't be known, or if
// the file may not be read. Blocks.
Fd open_file(const std::string& root, const std::string& path);
// The same for the regular file `name` in `dir`, such as those of a FoundFile.
Fd open_file(const Fd& dir, const std::string& name);

// Whether find_file() and open_file() open nested directories with openat2(). Without it, it opens
// them one by one, with the same result.
inline constexpr int kOpenat2Untried = 0;
inline constexpr int kOpenat2Works = -1;
inline constexpr int kOpenat2Unavailable = -2;  // for the rest of the process

// For the tests only: the state, and set it to `state`. A positive one is the errno
// of every call from then on. Nothing if this build has no openat2().
std::optional<int> openat2_for_tests(std::optional<int> state);

}  // namespace wh
