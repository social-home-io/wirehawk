// wirehawk core: kernel TLS (Linux), for sending only.
//
// AWS-LC has no support for it, but tells the keys of an established
// connection. Given these, the kernel makes the records of all that follows,
// so that a file can go from the page cache to the socket with sendfile().
#pragma once

#include <openssl/ssl.h>

#include <array>
#include <cstdint>

namespace wh {

// Whether this system can do it at all: Linux with its `tls` module loaded
// (or built in). Cheap, but a few system calls.
bool kernel_tls_available() noexcept;

// From here on the kernel encrypts what is sent on `fd`, a TCP socket, as the
// next records of `ssl`, whose handshake is over, on the server's side. All
// that the engine wrote must be in the socket, and it must not send anything
// more. False: nothing has changed, and `ssl` goes on. That is so without
// support in the kernel, or with a cipher it doesn't have.
bool kernel_tls_start(int fd, const SSL* ssl) noexcept;

// Sends an alert (level, description) as a record of its own. 0 or an errno
// (EAGAIN: the socket is full).
int kernel_tls_send_alert(int fd, std::array<uint8_t, 2> alert) noexcept;

// Whether the peer is gone. The kernel says so in no answer to a send: it
// takes and encrypts data for a connection that is over like any other.
bool kernel_tls_lost(int fd) noexcept;

}  // namespace wh
