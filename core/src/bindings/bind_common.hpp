// wirehawk bindings: declarations shared between binding units.
#pragma once

#include "pyutil.hpp"
#include "websocket/websocket.hpp"

namespace whpy {
nb::object ws_message_to_py(const wh::WsMessage& m);
}  // namespace whpy
