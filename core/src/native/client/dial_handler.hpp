// wirehawk core: the handlers of a dial (TCP or QUIC) that runs out of memory.
#pragma once

#include <memory>
#include <new>
#include <utility>

#include "base/io.hpp"

namespace wh {

// The handler of an operation of a dial. If it runs out of memory, so does the dial. asio itself may do so before it
// gets to call it, and then only destroys it: lose() has the dial tell of that from a later task. (A loop that has
// stopped destroys its handlers, too, but not on its thread.)
//
// Dial has the IoThread `io`, over() (its end was told, or nobody waits for it), fail(Error), which ends it, and
// lose(), which needs no memory: it cancels a timer whose handler then calls fail().
template <class Dial, class F>
struct DialHandler {
  std::shared_ptr<Dial> self;  // null: called, or moved from
  F f;
  DialHandler(std::shared_ptr<Dial> d, F fn) : self(std::move(d)), f(std::move(fn)) {}
  DialHandler(DialHandler&&) = default;
  DialHandler& operator=(DialHandler&&) = delete;
  ~DialHandler() {
    if (self && !self->over() && self->io.in_thread() && !self->io.stopped()) self->lose();
  }
  template <class... Args>
  void operator()(Args&&... args) {
    const auto d = std::move(self);
    try {
      f(std::forward<Args>(args)...);
    } catch (const std::bad_alloc&) {
      d->fail(no_memory_error());
    }
  }
};

// For a std::function, which wants to be able to copy it.
template <class H>
auto copyable(H h) {
  return [p = std::make_shared<H>(std::move(h))](auto&&... args) { (*p)(std::forward<decltype(args)>(args)...); };
}

}  // namespace wh
