// wirehawk core: the hosts that requests may name (ServerConfig.allowed_hosts).
#pragma once

#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "base/io.hpp"

namespace wh {

// Names, IPv4 addresses, "[IPv6]", "*.name" for all names below one, and
// kIpAddresses. The Python side has normalized them: lower case, IDNA, no
// port, no final dot. Empty: every host is allowed.
class HostList {
 public:
  // The entry for every IP address. No host is written like this.
  static constexpr std::string_view kIpAddresses = "[*]";

  HostList() = default;
  explicit HostList(std::vector<std::string> hosts) : hosts_(std::move(hosts)) {
    for (const auto& host : hosts_) {
      if (host == kIpAddresses)
        ip_addresses_ = true;
      else if (host.rfind("*.", 0) == 0)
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
    if (ip_addresses_ && is_ip_address(name)) return true;
    if (below_.empty()) return false;
    // Here the client chooses a part of the name, which has to be labels: Host may hold more ("a,b", "%61").
    for (size_t i = 0; i < name.size(); ++i) {
      const char c = name[i];
      if (c == '.') {
        if (i == 0 || name[i - 1] == '.') return false;
        if (below_.count(name.substr(i))) return true;
      } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
        return false;
      }
    }
    return false;
  }

 private:
  // "[IPv6]" without a zone, or four decimal numbers. What only some resolvers take for an IPv4 address
  // ("127.1", "0x7f.0.0.1", "010.0.0.1") is a name here.
  static bool is_ip_address(const std::string& host) {
    asio::error_code ec;
    if (host[0] != '[') {
      const auto address = asio::ip::make_address_v4(host, ec);
      return !ec && address.to_string() == host;
    }
    if (host.back() != ']' || host.find('%') != std::string::npos) return false;
    asio::ip::make_address_v6(host.substr(1, host.size() - 2), ec);
    return !ec;
  }

  std::vector<std::string> hosts_;
  std::unordered_set<std::string> exact_;
  std::unordered_set<std::string> below_;
  bool ip_addresses_ = false;
};

}  // namespace wh
