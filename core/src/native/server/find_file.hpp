// A file below a directory, for the static file handler.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace wh {

struct FoundFile {
  mode_t mode = 0;
  int64_t size = 0;
  int64_t mtime = 0;  // seconds, and nanoseconds
  int64_t mtime_ns = 0;
  bool is_index = false;          // the path is a directory, this is its index file
  std::unique_ptr<char[]> content;  // all `size` bytes, if they were read
};

// The regular file `path` below the directory `root`, or `index` below it if it
// is a directory. Nothing if there is none, and if `path` or `index` contains
// ".." or a symlink. Each directory is opened from the one before it, so one
// that is replaced by a symlink meanwhile doesn't lead out of `root`. The file
// is read if it has at most `max_read` bytes (-1: never); there is no content
// if that fails, or if the size changes meanwhile. Throws std::system_error if it
// can't be known, e.g. without a free descriptor. Blocks.
std::optional<FoundFile> find_file(const std::string& root, const std::string& path,
                                   const std::optional<std::string>& index, int64_t max_read);

}  // namespace wh
