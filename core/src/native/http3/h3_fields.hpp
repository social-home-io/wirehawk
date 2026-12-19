// wirehawk core: HTTP/3 field-list helpers (nghttp3 name/value arrays).
#pragma once

#include <nghttp3/nghttp3.h>

#include <deque>
#include <string>
#include <string_view>
#include <vector>

#include "base/common.hpp"

namespace wh::h3 {

// HTTP/1.x connection-specific fields that must never appear in HTTP/3.
inline bool is_connection_specific(std::string_view lname) noexcept {
  return lname == "connection" || lname == "keep-alive" || lname == "proxy-connection" ||
         lname == "transfer-encoding" || lname == "upgrade" || lname == "te";
}

// Owns the strings behind an nghttp3_nv array (nghttp3 copies on submit).
struct FieldList {
  std::deque<std::string> store;
  std::vector<nghttp3_nv> nv;

  void add(std::string_view name, std::string_view value) {
    store.emplace_back(name);
    const std::string& n = store.back();
    store.emplace_back(value);
    const std::string& v = store.back();
    nv.push_back(nghttp3_nv{reinterpret_cast<const uint8_t*>(n.data()), reinterpret_cast<const uint8_t*>(v.data()),
                            n.size(), v.size(), NGHTTP3_NV_FLAG_NONE});
  }
  // Adds the field with its name lower-cased (HTTP/3 field names).
  void add_lower(std::string_view name, std::string_view value) {
    store.emplace_back(name);
    to_lower_inplace(store.back());
    const std::string& n = store.back();
    store.emplace_back(value);
    const std::string& v = store.back();
    nv.push_back(nghttp3_nv{reinterpret_cast<const uint8_t*>(n.data()), reinterpret_cast<const uint8_t*>(v.data()),
                            n.size(), v.size(), NGHTTP3_NV_FLAG_NONE});
  }
};

inline std::string_view rcbuf_view(nghttp3_rcbuf* b) {
  auto v = nghttp3_rcbuf_get_buf(b);
  return {reinterpret_cast<const char*>(v.base), v.len};
}

}  // namespace wh::h3
