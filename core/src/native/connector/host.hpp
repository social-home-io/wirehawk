// wirehawk core: the host side of connector plugins. The interface, with all
// its rules, is wirehawk/connector.h; this is what stands behind its table.
#pragma once

#include <cstdint>
#include <memory>

// The interface is for 64-bit platforms (the header does not compile for others). A build of the
// core for another one has no connector host: nothing below exists there, and
// Listener.connector_host() says so. WH_NO_CONNECTOR_HOST: such a build on any platform, to
// check that it compiles.
#if !defined(WH_NO_CONNECTOR_HOST) && UINTPTR_MAX == UINT64_MAX && SIZE_MAX == UINT64_MAX
#define WH_CONNECTOR_HOST 1
#else
#define WH_CONNECTOR_HOST 0
#endif

#if WH_CONNECTOR_HOST
#include "wirehawk/connector.h"

namespace wh {
class ServerCore;
}

namespace wh::connector {

// The table of this build: valid as long as the process.
const wh_connector_host* host() noexcept;

// What a capsule points to (wh_connector_ref) and what attach() is given as
// `listener`: one adopted listener of one server. It keeps neither alive: once
// the server is gone, attach() answers WH_E_LISTENER_CLOSED.
struct Listener {
  wh_connector_ref ref;
  uint64_t magic;
  std::weak_ptr<ServerCore> core;
  uint32_t id;
};
// `id` is the listener's in `core`.
std::unique_ptr<Listener> make_listener(const std::shared_ptr<ServerCore>& core, uint32_t id);

// The wh_att objects that exist: each from its attach() until release() and
// the end of on_end(). For tests and for what watches a process for leaks.
long live_attachments() noexcept;
// How often a socket's read or write did not get its memory from the socket's own slot (taken, or
// too small for what asio asked for) and took it from the heap instead. Always 0: for tests.
long slot_misses() noexcept;
// The version that applies to `att`.
int minor_of(const wh_att* att) noexcept;

}  // namespace wh::connector
#endif  // WH_CONNECTOR_HOST
