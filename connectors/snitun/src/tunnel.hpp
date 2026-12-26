// SPDX-License-Identifier: MPL-2.0
// The SniTun connector without Python: one attachment to a wirehawk listener that drives one
// snitun::Session at a time through the host's table (wirehawk/connector.h). module.cpp is the Python
// binding of this file; tests/native drives it from C++.
//
// Threads: the functions below are for any thread and never block, except wait(). Everything that
// touches the session runs on the attachment's I/O thread, where the host calls the plugin.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include <wirehawk/connector.h>

#include "snitun/access_list.hpp"
#include "snitun/types.hpp"

namespace whsnitun {

/// Results of the functions below that are not a WH_* value of the host.
inline constexpr int busy = -1;         ///< connect(): a tunnel is up or being made
inline constexpr int invalid = -2;      ///< connect(): credentials or arguments the session refuses
inline constexpr int closed = -3;       ///< the handle was closed, or its attachment has ended
inline constexpr int no_memory = -4;

/// Why a connect attempt or a tunnel ended: a value of snitun::errc, or one of these.
inline constexpr int reason_none = 0;
inline constexpr int reason_listener_closed = 100;  ///< the listener closed or the server stopped
inline constexpr int reason_no_tls = 101;           ///< connect(): the listener does not end TLS
inline constexpr int reason_no_memory = 102;        ///< no memory for the tunnel, or no timer for it

/// What a caller that closes may leave unread with the server, counted from the moment the server said
/// it wants no more input for it. A close in the SniTun protocol ends both directions, so no answer can
/// reach that caller any more: a request this small is still run (a form, an API call sent just before
/// the caller went), and a larger backlog is dropped with the connection instead of staying with the
/// server until a handler that does not read has ended. 1 MiB is the server's default read-ahead for a
/// request body, so what stays is of the size the server holds for a handler anyway.
inline constexpr std::size_t closed_unread_allowance = 1024 * 1024;

enum class Phase : std::uint8_t {
  idle,        ///< no tunnel; connect() is possible
  connecting,  ///< from connect() until the handshake is through or has failed
  connected,
  closed,  ///< the attachment has ended: the listener is closed, or close() was called
};

/// What Python reads. `serial` grows with every change.
struct State {
  std::uint64_t serial = 0;
  Phase phase = Phase::idle;
  std::uint64_t attempt = 0;         ///< the number of the last connect()
  int connect_error = reason_none;   ///< of that attempt, once it is over without a tunnel
  std::uint64_t disconnects = 0;     ///< tunnels that were up and ended
  int disconnect_reason = reason_none;  ///< of the last of them
};

/// Counters over the life of the handle; `channels_open` is the number now.
struct Counters {
  enum : unsigned {
    channels_open,
    channels_opened,
    refused_access,   ///< by the access list, an unspecified address, or more channels than the session takes
    refused_limit,    ///< conn_open(): WH_E_LIMIT (and WH_E_NOMEM)
    refused_address,  ///< conn_open(): WH_E_ADDRESS
    refused_closing,  ///< the listener takes no more
    bytes_received,
    bytes_sent,
    count
  };
  std::uint64_t value[count] = {};
};

struct ConnectArgs {
  std::string host;
  std::uint16_t port = 443;
  std::uint32_t timeout_ms = 30000;  ///< for resolving, connecting and the handshake together
  snitun::Credentials credentials;
};

class Handle;

/// Attaches to the listener of `ref` (the pointer of the capsule from Listener.connector_host()).
/// `wake_fd`: make a pipe whose read end becomes readable with every change of the state.
/// WH_OK, or WH_E_VERSION, or what attach() of the host returns, or `no_memory`.
int attach(const wh_connector_ref* ref, bool wake_fd, Handle** out);
/// The interface version of the host behind `ref`, for the message of a WH_E_VERSION. False: `ref`
/// is too short to say.
bool host_version(const wh_connector_ref* ref, unsigned* major, unsigned* minor);
/// Starts a connect attempt. WH_OK and `*attempt`, or `busy`, `invalid`, `closed`.
int connect(Handle* handle, ConnectArgs args, std::uint64_t* attempt);
/// Ends attempt number `attempt`, or the tunnel that came of it, at once: that one and no later one,
/// whenever the call reaches the I/O thread, also before the connect() it names. `invalid` for a
/// number that connect() has not given out.
int disconnect(Handle* handle, std::uint64_t attempt);
/// For channels opened from now on, and for every later tunnel. Empty: every caller is admitted.
/// `invalid` for a list with a network whose prefix is too long.
int set_access_list(Handle* handle, std::optional<snitun::AccessList> list);
State state(const Handle* handle);
Counters counters(const Handle* handle);
/// Blocks until the state's serial is no longer `serial`, at most `timeout_ms` (negative: no limit).
/// False: the time ran out.
bool wait(const Handle* handle, std::uint64_t serial, std::int64_t timeout_ms);
/// The read end of the wake pipe, or -1. Owned by the handle: never close it.
int wake_fd(const Handle* handle);
/// Ends the tunnel and the attachment. Any number of times.
void close(Handle* handle);
/// close(), then frees the handle. In the child of a fork() it does nothing: the attachment is the
/// parent's, and a lock of the handle may have been held when the process was copied.
void destroy(Handle* handle);

}  // namespace whsnitun
