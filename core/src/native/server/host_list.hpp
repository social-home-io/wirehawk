// wirehawk core: the hosts that requests may name (ServerConfig.allowed_hosts).
#pragma once

#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "base/common.hpp"

namespace wh {

// Names, IPv4 addresses, "[IPv6]" and "*.name" for all names below one. The
// Python side has normalized them: lower case, IDNA, no port, no final dot.
// Empty: every host is allowed.
class HostList {
 public:
  HostList() = default;
  explicit HostList(std::vector<std::string> hosts) : hosts_(std::move(hosts)) {
    for (const auto& host : hosts_) {
      if (host.rfind("*.", 0) == 0)
        below_.insert(host.substr(1));  // ".name"
      else
        exact_.insert(host);
    }
  }

  const std::vector<std::string>& hosts() const noexcept { return hosts_; }

  // Whether the host of `authority` (Host, :authority) is one of these, on any port.
  bool allows(std::string_view authority) const {
    if (hosts_.empty()) return true;
    std::string_view host = authority;
    const size_t end = host.empty() || host[0] != '[' ? host.find(':') : host.find(']');
    if (end != std::string_view::npos) {
      const size_t size = host[0] == '[' ? end + 1 : end;
      std::string_view port = host.substr(size);
      host = host.substr(0, size);
      if (!port.empty()) {
        if (port[0] != ':') return false;
        for (char c : port.substr(1))
          if (c < '0' || c > '9') return false;
      }
    }
    if (!host.empty() && host.back() == '.') host.remove_suffix(1);
    // No DNS name is longer. It also bounds the lookups below: the client chooses the number of dots.
    if (host.empty() || host.size() > 253) return false;
    std::string name(host);
    for (char& c : name) c = ascii_lower(c);
    if (exact_.count(name)) return true;
    if (below_.empty() || name[0] == '.' || name[0] == '*') return false;
    for (size_t dot = name.find('.'); dot != std::string::npos; dot = name.find('.', dot + 1))
      if (below_.count(name.substr(dot))) return true;
    return false;
  }

 private:
  std::vector<std::string> hosts_;
  std::unordered_set<std::string> exact_;
  std::unordered_set<std::string> below_;
};

}  // namespace wh
