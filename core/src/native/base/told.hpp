// wirehawk core: application callbacks that somebody waits for.
#pragma once

#include <functional>
#include <memory>
#include <utility>

#include "base/common.hpp"
#include "base/unwind.hpp"

namespace wh {

// Whoever hands over a callback waits for it, maybe for ever. Between the call and its end the
// callback goes through queues, tasks and writes, and any step on the way can run out of memory
// and drop it. tell_once() makes the drop itself the answer: the callback runs once, called as
// usual or, if its last copy goes uncalled, from there with an error.
class Told {
 public:
  // The call that took the callback throws to its caller, who knows by that: not told as well.
  virtual void forget() noexcept = 0;

 protected:
  ~Told() = default;
};

template <class... A>
class ToldCall final : public Told {
 public:
  using Fn = std::function<void(A...)>;
  using Untold = void (*)(Fn&);
  ToldCall(Fn&& fn, Untold untold) : fn_(std::move(fn)), untold_(untold) {}
  ~ToldCall() {
    if (!fn_) return;
    try {
      untold_(fn_);
    } catch (...) {
    }
  }
  ToldCall(const ToldCall&) = delete;
  ToldCall& operator=(const ToldCall&) = delete;
  void forget() noexcept override { fn_ = nullptr; }
  Fn take_back() noexcept { return std::exchange(fn_, nullptr); }
  void operator()(A... a) {
    if (auto fn = std::exchange(fn_, nullptr)) fn(std::move(a)...);
  }

 private:
  Fn fn_;
  const Untold untold_;
};

// Replaces `fn` by one that keeps the promise above; `untold` calls it with the error. Null, and
// nothing is done, if there is no callback. Without memory this throws, and `fn` is as it was.
// The result is valid as long as a copy of `fn` is.
template <class... A>
Told* tell_once(std::function<void(A...)>& fn, typename ToldCall<A...>::Untold untold) {
  if (!fn) return nullptr;
  auto told = std::make_shared<ToldCall<A...>>(std::move(fn), untold);
  try {
    fn = std::function<void(A...)>([told](A... a) { (*told)(std::move(a)...); });
  } catch (...) {  // its caller gets the exception, and must not get the callback too
    fn = told->take_back();
    throw;
  }
  return told.get();
}

inline Told* tell_once(std::function<void(Error)>& done) {
  return tell_once<Error>(
      done, [](std::function<void(Error)>& fn) { fn(Error::make(ErrorKind::closed, "connection closed")); });
}

}  // namespace wh
