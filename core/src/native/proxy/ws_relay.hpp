// wirehawk core: joins two WebSocket sessions, on the I/O threads.
#pragma once

#include <functional>
#include <memory>

#include "websocket/websocket.hpp"

namespace wh {

// Pass every message of `a` on to `b` and the reverse, until both sessions
// have ended. Each session keeps its own pings, limits and compression. If
// one side sends messages faster than the other takes them, reading from it
// pauses.
//
// The close code and reason of one side go to the other one. A side that ends
// without a close frame of its peer (a lost connection, a broken protocol, an
// abort) leaves the other one in the same way: that one is dropped, once the
// messages before were written. While our side closes `a` or `b`, the other one
// is closed with 1001. If the first one ends without an answer, the other one is
// dropped once that close frame was written, within its close timeout.
// The relay is not over before a side that closed was sent our answer, within
// its close timeout.
//
// Nobody else may receive from the sessions meanwhile. To stop early, abort
// both. Thread-safe; `done` runs exactly once, in the order of one of the sessions: on an
// I/O thread, or on any thread that calls a session which has let go of it, this call included.
void relay_websockets(std::shared_ptr<WebSocket> a, std::shared_ptr<WebSocket> b, std::function<void()> done);

}  // namespace wh
