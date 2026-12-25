// Connections of an adopted listener without a socket (wh::Server::adopt_memory), for Python.
//
// Two ways to serve one, for the two forms of the API:
//
// - LoopStream, for asyncio: the connection lives on a manual loop of the
//   engine that the event loop's own thread serves (StreamLoop). Everything
//   of it, TLS and parsing included, runs on that thread, inside the calls
//   that feed it, with the GIL held: no thread is woken and nothing is copied
//   between threads.
// - BlockingStream, for blocking code: the connection lives on an I/O thread
//   like any other, and a bounded pipe in each direction joins it to the
//   threads that read and write. The I/O thread never takes the GIL for it
//   and never waits.
#pragma once

#include "pyutil.hpp"  // first: includes Python.h

#include <memory>

#include "server/server.hpp"

namespace whpy {

// The running event loop as an I/O thread of `engine`: a StreamLoop. On the
// loop's thread. `bridge`: that loop's. `call_soon`, `call_later`: its methods.
nb::object make_stream_loop(const std::shared_ptr<wh::ServerCore>& core, std::shared_ptr<Bridge> bridge,
                            nb::object call_soon, nb::object call_later, nb::object call_threadsafe);

// Both: False if there is no such listener, None if a connection limit (or
// a loop that stopped) refused the connection, otherwise the stream.
//
// On the thread of `loop`, a StreamLoop: a LoopStream. The callables are the
// methods of the asyncio transport that carries the peer's bytes.
nb::object adopt_loop_stream(wh::Server& server, uint32_t listener, const asio::ip::address& peer, nb::handle loop,
                             nb::object write, nb::object pause_reading, nb::object resume_reading, nb::object close,
                             nb::object abort);
// From any thread: a BlockingStream.
nb::object adopt_blocking_stream(wh::Server& server, uint32_t listener, const asio::ip::address& peer);

void init_memory_stream(nb::module_& m);

}  // namespace whpy
