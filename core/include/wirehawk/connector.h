/* SPDX-License-Identifier: MPL-2.0
 *
 * wirehawk connector plugins: the C interface between a wirehawk server (the
 * host) and a connector plugin. Version 1.0.
 *
 * A connector brings requests into a server that do not arrive on a socket
 * of the server's own: the channels of a tunnel. The plugin holds the
 * tunnel's protocol and nothing else. The host owns the sockets, the timers,
 * the resolver and the crypto library, and it calls the plugin on one I/O
 * thread. A plugin therefore needs no event loop, no TLS or crypto library
 * and no thread, and this header is the only file it compiles against.
 *
 * A plugin hands the server what the tunnel carries through an entry. This
 * version has one, the byte entry (conn_*): the bytes of one client
 * connection. The server ends TLS on them, if its listener has TLS, and
 * speaks HTTP/1.1, HTTP/2 and WebSockets as it does on a socket. A later
 * minor version may add further entries.
 *
 * Sections: 1 versions, 2 handover, 3 what crosses, 4 handles, 5 threads,
 * 6 re-entry, 7 memory and bounds, 8 states (the one table of what begins
 * and ends when), 9 declared addresses.
 *
 *
 * 1. VERSIONS
 *
 * The interface has a major and a minor version. The major version is part
 * of the capsule's name (WH_CONNECTOR_CAPSULE): a plugin never gets the table
 * of another major version. Within a major version the interface only grows,
 * and only at the end:
 * - new functions come after the last member of a table,
 * - new members come after the last member of a struct,
 * - new values are added to an enumeration, new bits to a flags word.
 * Nothing is removed, reordered or given another meaning, and a new member
 * never takes the place of a `zero` member or of padding (there is none).
 *
 * Every table and every struct that may grow starts with `size`. Each minor
 * version fixes the length of each of them for good (WH_*_SIZE_1_0 for this
 * one). `size` is always one of those lengths: the one of the version its
 * maker was compiled against. It never ends inside a member. The structs
 * wh_span, wh_iovec and wh_address have no `size` and never change.
 *
 * Whoever is given a table or a struct checks `size` before it reads
 * anything else, and then:
 * (a) `size` below the 1.0 length, between two lengths the reader knows,
 *     no multiple of 8 (every length is one) or above 4096 (no length of
 *     this major version is): refused (WH_E_INVALID). So is a table whose
 *     `size` is not the length of the version its `minor` names, where the
 *     reader knows that version.
 * (b) `size` is a length of an earlier version than the reader's: the
 *     members beyond it do not exist. The reader takes them for zero, which
 *     always means "absent" or "the default" (WH_HAS tells).
 * (c) `size` is beyond what the reader knows: the reader uses the members it
 *     knows. For a table that is all. For a struct of arguments that the
 *     plugin made, the host refuses the call (WH_E_UNSUPPORTED) unless every
 *     byte beyond its own length is zero: the plugin asked for something
 *     this host cannot do, and must not get something else instead.
 * (d) wh_info is filled by the host: the plugin sets `size` to the length
 *     it knows, the host writes the members of the attachment's version (see
 *     below) that fit, sets `size` to the length it wrote and leaves the
 *     rest alone. (c) does not apply to it.
 * A `zero` member is 0, and so is every bit of a flags word that has no
 * name; the host refuses anything else (WH_E_UNSUPPORTED). An argument that
 * is a choice of 0 or 1 is refused with any other value (WH_E_UNSUPPORTED).
 *
 * One minor version applies to an attachment: the lower of the host's
 * (wh_connector_host.minor) and the plugin's (wh_connector_plugin.minor).
 * It applies in both directions. The host calls no plugin function and
 * passes no value, bit or member that a later version introduced, and it
 * refuses (WH_E_UNSUPPORTED) a value, a bit or a non-zero member from the
 * plugin that a later version introduced, also if the host itself knows it.
 * A plugin that cannot work below some host version says so in
 * wh_attach.min_host_minor and gets WH_E_VERSION from an older host.
 * Functions that take no wh_att go by the host's version alone.
 *
 * So a plugin built against 1.x runs with every host 1.y. y > x: the host
 * behaves as 1.x. y < x: the plugin sees through `size` and `minor` what is
 * missing and does without it, or refuses to attach.
 *
 *
 * 2. HANDOVER
 *
 * The server gives the plugin a PyCapsule whose name is WH_CONNECTOR_CAPSULE
 * and whose pointer is a `const wh_connector_ref*`. In Python that capsule
 * comes from `Listener.connector_host()` of an adopted listener. The ref and
 * its `listener` are valid as long as the capsule object is alive; the host
 * table it points to is valid as long as the process.
 *
 * The plugin checks ref->size, host->size and host->major, then calls
 * host->attach() with ref->listener, its own table and its context pointer.
 * The host copies the plugin's table during attach(): the plugin's copy need
 * not outlive the call. The result is an attachment: one plugin instance on
 * one adopted listener of one server, served on one I/O thread of the
 * server's engine, which the host chooses. Several attachments may share a
 * listener, and one plugin may have several attachments.
 *
 * After attach() the plugin needs neither the capsule nor the listener
 * object. It keeps its own shared library loaded as long as the process
 * lives (Python never unloads an extension module).
 *
 *
 * 3. WHAT CROSSES
 *
 * Fixed-width integers, int (32 bits), size_t, pointers to bytes, the plain
 * structs below, C function pointers and handles, with the platform's
 * default C calling convention and natural alignment. No C++ object, no
 * exception (a function of either side never throws or unwinds into the
 * other; in C++ every function pointer type here is noexcept), and no memory
 * that one side allocates and the other frees. The header is for 64-bit
 * platforms and does not compile for others.
 *
 * A host function that fails has done nothing, and says why with its result.
 * WH_E_NOMEM comes only from functions that begin something (attach, post,
 * timer_set, tcp_connect, tcp_writev, cipher_new, conn_open). A function
 * that passes bytes on (conn_feed) does not fail for want of memory: the
 * host then ends what the bytes were for as it ends one that went wrong
 * (on_conn_closed(reset = 1)).
 *
 *
 * 4. HANDLES
 *
 * wh_att is a pointer; section 8 says how long it is valid.
 *
 * wh_sock and wh_conn are 64-bit numbers which the host makes. 0 is never a
 * handle. Within one attachment no number is used twice, whatever the kind:
 * a wh_sock is never also a wh_conn, and numbers do not run out. A
 * handle means something only together with the attachment it came from. A
 * call with a number that is no handle of that attachment, of that kind,
 * (any more) returns WH_E_STALE and does nothing.
 *
 * When several things are wrong with a call, the result is the first that
 * applies of: WH_E_STOPPED, WH_E_THREAD, WH_E_INVALID or WH_E_UNSUPPORTED
 * (arguments), WH_E_STALE, WH_E_STATE.
 *
 * `user` is a 64-bit number of the plugin's. The host stores it with the
 * handle and passes it to every callback for that handle. The host never
 * reads it. A plugin should put an index or an identifier there, not a
 * pointer, unless it can prove the pointer's lifetime.
 *
 *
 * 5. THREADS
 *
 * Every plugin function is called on the attachment's I/O thread, one at a
 * time. That may be another thread of the system from one call to the next:
 * the server spreads its work over more or fewer threads as the load asks
 * for. All that the last call wrote is there in the next one, but a plugin
 * keeps nothing in thread-local storage and never compares thread ids.
 * Two attachments are served independently, possibly on two threads at
 * once, also on one listener. The exception: when the engine is stopped,
 * on_end() and the dropped tasks of post() are called on whichever thread
 * stops it. That is still never at the same time as another plugin function
 * of the attachment, but the thread may hold the Python GIL or any lock of
 * the application's.
 * on_end() and a dropped task therefore never wait for another thread and
 * never take a lock that a Python thread may hold while it calls the host.
 *
 * The plugin calls host functions from inside its own functions, which is on
 * the I/O thread. From any thread it may call attach(), detach(), release(),
 * post(), now_ns() and the crypto functions. Another host function called
 * from another thread returns WH_E_THREAD and does nothing. To get to the
 * I/O thread, use post().
 *
 * No plugin function may block, and none may take the Python GIL: it runs
 * on the thread that serves everything of the attachment and connections of
 * other listeners. To tell Python something, a plugin function sets its own
 * state and wakes Python without waiting (a pipe or eventfd that the event
 * loop watches, or Py_AddPendingCall()). While the interpreter shuts down, a
 * native thread that asks for the GIL is ended by CPython, which ends the
 * process from inside a plugin function.
 *
 *
 * 6. RE-ENTRY
 *
 * From inside any plugin function the plugin may call any host function, for
 * the same or another handle, unless section 8 says otherwise.
 *
 * A host function returns before the plugin is called again, unless its own
 * description names plugin functions that it may call before it returns. In
 * this version two do: conn_feed() and conn_pause_output(conn, 0) may call
 * on_conn_output(), on_conn_input_wanted() and on_conn_closed() of that same
 * connection. They do so only when they are not themselves called from
 * inside one of those three functions: the host never calls an on_conn_*
 * function from inside another one, for any connection of the attachment.
 * What would be due is done later, from the loop. A plugin looks its own
 * object up again after conn_feed() and conn_pause_output().
 *
 * Everything else comes later, from the loop, also when the result is known
 * at once: on_start, on_drain, on_end, on_timer and every on_tcp_* function
 * are never called from inside a host function.
 *
 *
 * 7. MEMORY AND BOUNDS
 *
 * A pointer that is passed in a call is valid during that call, and the
 * bytes behind it are not kept by the callee. The exceptions:
 * - tcp_writev(): the plugin keeps the bytes (not the wh_iovec array) valid
 *   and unchanged until the first of: on_tcp_written() for that write, its
 *   own tcp_close() of that socket returning, on_end() being entered. After
 *   that the host does not touch them.
 * - on_tcp_read(): the plugin may change the bytes in place during the call
 *   (decryption without a copy).
 * The bytes of on_conn_output() are valid during the call only: a plugin
 * that sends them later copies them.
 *
 * Who bounds what:
 * - conn_feed() always takes what it is given. The host tells the plugin
 *   when it has enough (on_conn_input_wanted). Holding the tunnel's peer to
 *   that is the plugin's duty: only the plugin knows the tunnel's flow
 *   control. What is already under way when the peer is told still arrives;
 *   with a TCP tunnel that can be many megabytes, and the plugin's own limit
 *   has to allow for it. A connector with one stream per socket holds its
 *   peer back with tcp_pause_read(). On a socket that carries several
 *   channels that stops all of them for the sake of one, which a tunnel
 *   seldom wants: there the plugin sets a limit per channel and ends the
 *   channel that overruns it with conn_close(conn, 1), which drops what was
 *   fed and is not read yet (section 8). conn_close(conn, 0) leaves that
 *   with the server until its handler has read it or has ended, however
 *   long that takes.
 * - What the server sends is bounded by the plugin: conn_pause_output(). The
 *   server's write timeout (wh_info.write_timeout_ms) runs meanwhile.
 * - What a plugin opens for the listener counts against the server's limits
 *   from the call that opens it until the plugin's call that closes it
 *   (conn_open() to conn_close()). How the server counts is its
 *   configuration, not part of this interface. The server's own limits and
 *   timeouts for requests apply as on a socket.
 * - What the plugin holds for its tunnel (queued output) is the plugin's to
 *   bound.
 * info() tells the numbers.
 *
 *
 * 8. STATES
 *
 * This table is the whole of what begins and ends when. "Ended" for a
 * handle: every call with it returns WH_E_STALE, and no plugin function is
 * called for it again.
 *
 * Handles are of two sorts. Work of the listener is what the plugin opened
 * for the server to serve: in this version a connection (wh_conn). The
 * plugin's tools are its sockets and timers. A drain waits for the first
 * sort only.
 *
 * THE ATTACHMENT
 *
 *   state     entered by                      plugin functions the host calls
 *   --------  ------------------------------  --------------------------------
 *   attached  attach() returns WH_OK          none yet
 *   started   on_start(), at most once        all
 *   draining  on_drain(), at most once        all; no new work of the listener:
 *                                             conn_open() returns
 *                                             WH_E_LISTENER_CLOSED
 *   ended     on_end(reason), exactly once    none, ever again
 *
 * - If attach() fails, nothing of the plugin is ever called. If it returns
 *   WH_OK, the context must have been ready before the call: plugin
 *   functions may run on the I/O thread before attach() has returned to its
 *   caller. `*out` is written before that, so `out` may point into the
 *   context, and on_start() is given the same pointer.
 * - on_start() comes before every other plugin function. If the attachment
 *   ends before it started, there is no on_start(): then on_end() is the
 *   first and only call, after the dropped tasks.
 * - on_end() comes exactly once for every attach() that returned WH_OK, and
 *   it is the last call. Three cases have no on_end() and no other call
 *   either: a terminal halt of the engine, the engine given up when the
 *   interpreter exits, and a child of fork() for an attachment made in the
 *   parent. In all three the process is ending or the attachment is not
 *   this process's: the plugin leaks its context there.
 * - What ends an attachment, and the reason on_end() gives:
 *     detach() or release() by the plugin        WH_END_DETACHED
 *     listener closed or server stopped, and
 *       all work of the listener closed by
 *       the plugin before the deadline           WH_END_LISTENER_CLOSED
 *     the same, but the deadline came first, or
 *       the server was destroyed                 WH_END_FORCED
 *     the engine stopped                         WH_END_ENGINE_STOPPED
 *   The first of these to happen gives the reason, except that an engine
 *   that stops before on_end() was called always gives
 *   WH_END_ENGINE_STOPPED.
 * - When the attachment ends, every handle of it ends in the same step: its
 *   sockets are closed, its timers cancelled, its connections are lost to
 *   the server as by conn_close(conn, 0). What was fed from inside an
 *   on_conn_* function and not yet handed on to the server is dropped
 *   there. No completion and no other call follows for any of them. Then
 *   the tasks of post() that did not run are called with WH_POST_DROPPED,
 *   then on_end(). Bytes the plugin kept for the host (tcp_writev) are free
 *   when on_end() is entered; bytes the host kept for the plugin, where a
 *   function says it keeps any, are gone when on_end() returns.
 * - In on_end() and in a dropped task the plugin frees its own state. Every
 *   host function that takes a wh_att returns WH_E_STOPPED there and from
 *   then on; release(), now_ns() and the crypto functions work as always.
 *   The same holds in the three cases without on_end(), for as long as the
 *   process still runs: nothing waits, nothing is called, and a wh_cipher
 *   made before may be used and freed.
 * - detach() asks for the end and returns without waiting. Called on the
 *   I/O thread (from inside a plugin function), it ends every handle before
 *   it returns, and the only calls that follow are the dropped tasks and
 *   on_end(), from the loop. From the moment detach() returns on the I/O
 *   thread, every host function that takes a wh_att returns WH_E_STOPPED.
 *   Called on another thread, the same happens on the I/O thread, later;
 *   plugin functions may run until on_end().
 * - Closing the listener or stopping the server: on_drain(deadline_ns) is
 *   called, with the time at which what is left is cut. The deadline may
 *   still move earlier (a server stop with a shorter grace period follows a
 *   listener close); on_drain() is not called again for that. The server
 *   lets open requests finish and closes idle connections, as for a socket
 *   listener; the plugin sees on_conn_closed() and answers each with
 *   conn_close() when the output is on the tunnel's wire or given up. The
 *   listener, and a stop of the server, are complete only when on_end() of
 *   every attachment has returned. The attachment ends as soon as on_drain()
 *   was called and the plugin has no work of the listener open (so at once,
 *   if it has none), and at the deadline at the latest. Its sockets are
 *   closed then; what the kernel has taken of a write is still sent.
 * - wh_att is valid until the plugin has called release() AND on_end() has
 *   returned, whichever is later. Where on_end() never comes (the three
 *   cases above), release() alone ends it. release() on a live attachment
 *   detaches it; on_end() still comes, and the plugin frees its context
 *   there, not after release(). The plugin's threads other than the I/O
 *   thread must not use `att` after one of them called release().
 *
 * TASKS OF post()
 *
 *   A call that returns WH_OK hands `arg` to the host until fn is called,
 *   which happens exactly once (except in the three cases without on_end()):
 *   - fn(arg, WH_POST_RUN) on the I/O thread, after on_start(), in the
 *     order of the post() calls of one thread; possibly before post() has
 *     returned on its own thread; or
 *   - fn(arg, WH_POST_DROPPED) when the attachment ends first: just before
 *     on_end(), on its thread, to free `arg` and nothing else.
 *   A call that does not return WH_OK never calls fn.
 *
 * TIMERS (one per `id`)
 *
 *   set      timer_set(id, deadline)          on_timer(id) once, from the loop,
 *                                             when now_ns() >= deadline (at
 *                                             once if that is the past)
 *   not set  on_timer(id) was called,         no on_timer(id), also not one
 *            timer_cancel(id), or a new       that was already due
 *            timer_set(id) (set again)
 *
 *   A deadline further ahead than the host's clock can hold is taken for the
 *   furthest it can hold. Any number of timers may be set.
 *
 * SOCKETS (wh_sock)
 *
 *   state       entered by                    what follows
 *   ----------  ----------------------------  --------------------------------
 *   connecting  tcp_connect() returns WH_OK   on_tcp_connected(), once
 *   open        on_tcp_connected(WH_OK)       on_tcp_read() while not paused;
 *                                             on_tcp_written() once per
 *                                             tcp_writev(); at the end
 *                                             on_tcp_closed(), once
 *   ended       on_tcp_connected(error),      nothing
 *               on_tcp_closed(),
 *               tcp_close(), or the
 *               attachment ended
 *
 * - tcp_close() ends the handle at once, in every state. Nothing is called
 *   for it afterwards: no on_tcp_connected(), no on_tcp_written() for a
 *   write in flight, no on_tcp_closed(). The plugin's bytes of that write
 *   are free when tcp_close() returns.
 * - A socket that fails or that the peer closes gets on_tcp_closed(). If a
 *   write is in flight then, on_tcp_written(WH_E_IO) comes first and
 *   on_tcp_closed() follows it before any other plugin function, unless the
 *   plugin calls tcp_close() in between or the attachment ends. A write that
 *   failed may have sent a part: the socket is of no more use.
 *
 * BYTE ENTRY (wh_conn)
 *
 *   state          entered by                 the plugin may call
 *   -------------  -------------------------  --------------------------------
 *   open           conn_open() returns WH_OK  conn_feed, conn_pause_output,
 *                                             conn_close
 *   server closed  on_conn_closed(), at most  conn_close; conn_feed and
 *                  once                       conn_pause_output do nothing
 *                                             (WH_OK)
 *   ended          conn_close(), or the       nothing
 *                  attachment ended
 *
 * - conn_close(conn, reset) is the one way for the plugin to end a
 *   connection, and it calls it exactly once per connection unless the
 *   attachment ends first. The handle ends at once, in every state and
 *   whatever `reset` is, and nothing is called for it afterwards. `reset`
 *   is 0 or 1; any other value counts as 1.
 * - In `open`, reset = 0: the client is gone. The server still reads what
 *   was fed, sends nothing more and counts the connection as lost. What was
 *   fed stays in memory until the server has read it, and when it does is
 *   up to the handler of the request.
 * - In `open`, reset = 1: the same, and what was fed and the server has not
 *   read yet is dropped. Its memory is free when conn_close() returns, from
 *   wherever it is called. A handler that reads the request body gets what
 *   the server had read before (its own read-ahead, which its limits bound
 *   whatever was fed) and then the error of a socket that was reset.
 * - In `server closed`: the output is on the wire or given up. `reset` has
 *   no effect there.
 * - on_conn_closed(reset = 0): the plugin sends what it holds for the
 *   channel, closes the channel as the FIN of a socket would, then
 *   conn_close(). reset = 1: it drops what it holds and resets the channel
 *   as an RST would, then conn_close(). reset = 0 does not say that the
 *   answer is whole: the framing of HTTP tells the client that, as on a
 *   socket. A later minor version may report 1 in more cases.
 *
 *
 * 9. DECLARED ADDRESSES
 *
 * A wh_address that a plugin gives for a client (in conn_open()) is what the
 * tunnel claims the client's address to be. Nothing authenticated it. The server uses it as a
 * peer address: for the per-client connection limit, rate limits, bans,
 * route networks and the request's remote address and port. It refuses
 * (WH_E_ADDRESS) at least the unspecified address, the loopback addresses
 * (127.0.0.0/8 and ::1) and every address inside the server's
 * trusted_proxies or exempt_clients: a client of a tunnel is never a trusted
 * proxy and never the machine itself. A later version may refuse more. An
 * IPv4-mapped IPv6 address counts as the IPv4 address, for these checks
 * too. Forwarding headers inside a tunnelled request get no trust from the
 * tunnel. A plugin that cannot name the client's address must
 * not invent one: it refuses the channel. wh_address has no zone; it is for
 * declared addresses only.
 */
#ifndef WIREHAWK_CONNECTOR_H
#define WIREHAWK_CONNECTOR_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#if UINTPTR_MAX != UINT64_MAX || SIZE_MAX != UINT64_MAX || CHAR_BIT != 8 || INT_MAX != INT32_MAX
#error "wirehawk/connector.h is for 64-bit platforms with a 32-bit int"
#endif

#ifdef __cplusplus
#define WH_NOEXCEPT noexcept
extern "C" {
#else
#define WH_NOEXCEPT
#endif

#define WH_CONNECTOR_MAJOR 1
#define WH_CONNECTOR_MINOR 0
/* The name of the capsule. It changes with the major version, and with nothing else. */
#define WH_CONNECTOR_CAPSULE "wirehawk.connector.v1"

/* Whether the table or struct `*(p)` of type `type` holds `member` (section 1). */
#define WH_HAS(type, p, member) ((p)->size >= offsetof(type, member) + sizeof(((const type*)0)->member))

/* ------------------------------------------------------------------ values */

/* Results of host functions and reasons in callbacks. 0 is success. A later minor version may add
 * values: take an unknown one for a failure. */
#define WH_OK 0
#define WH_E_INVALID 1         /* an argument is out of range, or a `size` is none of section 1 */
#define WH_E_VERSION 2         /* attach(): the versions do not fit */
#define WH_E_UNSUPPORTED 3     /* a value, a bit or a member that this attachment's version does not have */
#define WH_E_THREAD 4          /* called on another thread than the attachment's I/O thread */
#define WH_E_STALE 5           /* the handle has ended, or never was one */
#define WH_E_STATE 6           /* not in this state: see section 8 */
#define WH_E_STOPPED 7         /* the attachment has ended, or its engine is stopped */
#define WH_E_NOMEM 8           /* out of memory; nothing was begun */
#define WH_E_LISTENER_CLOSED 9 /* attach(), conn_open(): the listener takes no more */
#define WH_E_LIMIT 10          /* conn_open(): a limit of the server */
#define WH_E_ADDRESS 11        /* conn_open(): the declared address is refused (section 9) */
#define WH_E_RESOLVE 12        /* on_tcp_connected(): the name did not resolve */
#define WH_E_CONNECT 13        /* on_tcp_connected(): no address took the connection */
#define WH_E_TIMEOUT 14        /* a time limit ran out */
#define WH_E_IO 15             /* the socket failed */
#define WH_E_EOF 16            /* on_tcp_closed(): the peer closed */

/* on_end(reason) */
#define WH_END_DETACHED 1
#define WH_END_LISTENER_CLOSED 2
#define WH_END_FORCED 3
#define WH_END_ENGINE_STOPPED 4

#define WH_IPV4 4 /* wh_address.family */
#define WH_IPV6 6
#define WH_CIPHER_AES_256_CBC 1 /* wh_cipher_spec.cipher: key 32 bytes, iv 16, no padding, blocks of 16 */
#define WH_LISTENER_TLS 0x1u    /* wh_info.listener_flags: the listener ends TLS */
#define WH_POST_DROPPED 0       /* the `run` of a posted task */
#define WH_POST_RUN 1

/* ------------------------------------------------- structs that never change */

typedef struct wh_span { /* text or bytes, not terminated by a zero; size 0: `data` may be null */
  const char* data;
  size_t size;
} wh_span;

/* The layout of struct iovec. The host reads an array of these as bytes, so a plugin may pass an array
 * of a type of its own that has this layout. */
typedef struct wh_iovec {
  const void* data;
  size_t size;
} wh_iovec;

typedef struct wh_address {
  uint8_t bytes[16]; /* network order; WH_IPV4 uses the first 4, the others are 0 */
  uint16_t port;     /* host order; 0: unknown */
  uint8_t family;    /* WH_IPV4 or WH_IPV6 */
  uint8_t zero;      /* 0 */
} wh_address;

/* ----------------------------------------------------------------- handles */

typedef struct wh_att wh_att;       /* an attachment (section 8) */
typedef struct wh_cipher wh_cipher; /* from cipher_new() to cipher_free() */
typedef uint64_t wh_sock;           /* a TCP connection the host makes for the plugin */
typedef uint64_t wh_conn;           /* byte entry: one connection of the listener */

/* ---------------------------------------------------- structs that may grow */

typedef struct wh_connector_plugin wh_connector_plugin;

/* attach() */
typedef struct wh_attach {
  uint32_t size;                     /* WH_ATTACH_SIZE_1_0 */
  uint16_t min_host_minor;           /* an older host answers WH_E_VERSION; 0: any */
  uint16_t zero;                     /* 0 */
  const wh_connector_plugin* plugin; /* copied during the call */
  void* ctx;                         /* passed to every plugin function; the host never reads it */
  wh_span name;                      /* for the server's own messages: "snitun". 1 to 64 of [a-z0-9_-] */
} wh_attach;
#define WH_ATTACH_SIZE_1_0 40u

/* info(): what the plugin can rely on for this attachment. The numbers do not change while it lives. */
typedef struct wh_info {
  uint32_t size;             /* in: the length the plugin knows. out: the length the host wrote */
  uint32_t listener_flags;   /* WH_LISTENER_* */
  uint32_t conn_input_high;  /* on_conn_input_wanted(0) comes when more than this many fed bytes wait unread */
  uint32_t conn_input_low;   /* on_conn_input_wanted(1) comes when no more than this many wait */
  uint32_t conn_output_max;  /* one on_conn_output() call hands over at most this many bytes */
  uint32_t tcp_read_max;     /* one on_tcp_read() call hands over at most this many bytes */
  uint32_t iov_max;          /* tcp_writev(): the largest `count`; at least 64 */
  uint32_t write_timeout_ms; /* how long a client may take nothing before the server gives up; 0: no limit */
} wh_info;
#define WH_INFO_SIZE_1_0 32u

/* tcp_connect() */
typedef struct wh_tcp_connect {
  uint32_t size;       /* WH_TCP_CONNECT_SIZE_1_0 */
  uint32_t timeout_ms; /* for resolving and connecting together; 0 is refused */
  wh_span host;        /* a name or an IP literal: 1 to 253 bytes, none of them 0 */
  uint64_t user;
  uint16_t port;    /* not 0 */
  uint16_t zero[3]; /* 0 */
} wh_tcp_connect;
#define WH_TCP_CONNECT_SIZE_1_0 40u

/* cipher_new() */
typedef struct wh_cipher_spec {
  uint32_t size;    /* WH_CIPHER_SPEC_SIZE_1_0 */
  uint16_t cipher;  /* WH_CIPHER_* */
  uint16_t encrypt; /* 1: encrypt, 0: decrypt */
  const uint8_t* key;
  size_t key_size;
  const uint8_t* iv;
  size_t iv_size;
} wh_cipher_spec;
#define WH_CIPHER_SPEC_SIZE_1_0 40u

/* conn_open() */
typedef struct wh_conn_open {
  uint32_t size;  /* WH_CONN_OPEN_SIZE_1_0 */
  uint32_t flags; /* 0 */
  uint64_t user;
  wh_address remote; /* section 9 */
  uint32_t zero;     /* 0 */
} wh_conn_open;
#define WH_CONN_OPEN_SIZE_1_0 40u

/* ------------------------------------------------------ the plugin's table */

/* What the plugin implements. `ctx` is wh_attach.ctx. Section 8 says when each is called.
 *
 * on_start and on_end are required. on_drain may be a null pointer. The others come in groups, and a
 * plugin that uses a group fills all of it: tcp_connect() returns WH_E_INVALID unless the four on_tcp_*
 * are set, timer_set() unless on_timer is, conn_open() unless the three on_conn_* are. `Used by` names
 * the connectors that made a group part of version 1.0. */
struct wh_connector_plugin {
  uint32_t size;  /* WH_CONNECTOR_PLUGIN_SIZE_1_0 */
  uint16_t major; /* WH_CONNECTOR_MAJOR */
  uint16_t minor; /* WH_CONNECTOR_MINOR as the plugin was compiled */
  uint32_t zero;  /* 0 */
  uint32_t zero2; /* 0 */

  /* ---- the attachment. Used by: every connector. */
  /* The attachment is started. `att` is the one attach() wrote. */
  void (*on_start)(void* ctx, wh_att* att) WH_NOEXCEPT;
  /* The listener closes. `deadline_ns` is on the clock of now_ns(). */
  void (*on_drain)(void* ctx, uint64_t deadline_ns) WH_NOEXCEPT;
  /* The attachment has ended (WH_END_*). The last call; see section 5 for its thread. */
  void (*on_end)(void* ctx, int reason) WH_NOEXCEPT;

  /* ---- timers. Used by: snitun. */
  void (*on_timer)(void* ctx, uint64_t id) WH_NOEXCEPT;

  /* ---- TCP client. Used by: snitun, the byte test connector. */
  /* error WH_OK: connected, and the host reads from now on. Otherwise WH_E_RESOLVE, WH_E_CONNECT or
   * WH_E_TIMEOUT. `detail`: the system's error number or 0, for messages only. */
  void (*on_tcp_connected)(void* ctx, wh_sock sock, uint64_t user, int error, int detail) WH_NOEXCEPT;
  /* Bytes from the socket, in order. */
  void (*on_tcp_read)(void* ctx, wh_sock sock, uint64_t user, uint8_t* data, size_t size) WH_NOEXCEPT;
  /* The write is over: all of it was written (WH_OK), or the socket failed (WH_E_IO). */
  void (*on_tcp_written)(void* ctx, wh_sock sock, uint64_t user, int error) WH_NOEXCEPT;
  /* The peer closed (WH_E_EOF) or the socket failed (WH_E_IO). */
  void (*on_tcp_closed)(void* ctx, wh_sock sock, uint64_t user, int error, int detail) WH_NOEXCEPT;

  /* ---- byte entry. Used by: snitun, the byte test connector. */
  /* Bytes the server sends on the connection, in order; with TLS they are records. Always taken: a plugin
   * that has enough says so with conn_pause_output(), also from inside this call. */
  void (*on_conn_output)(void* ctx, wh_conn conn, uint64_t user, const uint8_t* data, size_t size) WH_NOEXCEPT;
  /* wanted 0: enough input waits unread, feed no more for now. wanted 1: feed again. What is fed in
   * between is kept all the same. */
  void (*on_conn_input_wanted)(void* ctx, wh_conn conn, uint64_t user, int wanted) WH_NOEXCEPT;
  /* The server closed the connection: no on_conn_output() follows. reset 0: as the FIN of a socket.
   * reset 1: as an RST, the client must not take what it got for the whole. Section 8. */
  void (*on_conn_closed)(void* ctx, wh_conn conn, uint64_t user, int reset) WH_NOEXCEPT;
};
#define WH_CONNECTOR_PLUGIN_SIZE_1_0 104u /* 16 + 11 functions */

/* -------------------------------------------------------- the host's table */

/* Every function returns WH_OK or a WH_E_* value unless it says otherwise. Besides the values named with
 * a function, each that takes a wh_att may return WH_E_STOPPED, WH_E_THREAD, WH_E_INVALID,
 * WH_E_UNSUPPORTED, WH_E_STALE and WH_E_STATE (sections 4 and 8). */
typedef struct wh_connector_host {
  uint32_t size;  /* the length of the host's version: WH_CONNECTOR_HOST_SIZE_1_0 or more */
  uint16_t major; /* WH_CONNECTOR_MAJOR */
  uint16_t minor; /* the host's WH_CONNECTOR_MINOR */
  uint32_t zero;  /* 0 */
  uint32_t zero2; /* 0 */

  /* ---- the attachment (sections 2 and 8). Used by: every connector. */
  /* Any thread. WH_E_VERSION; WH_E_LISTENER_CLOSED: the listener is closed or its server stopped;
   * WH_E_STOPPED: the engine is stopped, or this is a child of fork(); WH_E_NOMEM. */
  int (*attach)(void* listener, const wh_attach* args, wh_att** out) WH_NOEXCEPT;
  /* Any thread, any number of times. WH_E_STOPPED: it has ended or is ending already. */
  int (*detach)(wh_att* att) WH_NOEXCEPT;
  /* Any thread, once. */
  void (*release)(wh_att* att) WH_NOEXCEPT;
  /* I/O thread. Section 1 (d). */
  int (*info)(wh_att* att, wh_info* out) WH_NOEXCEPT;

  /* ---- executor. Used by: snitun (calls from Python threads), the byte test connector (its test driver). */
  /* Any thread. Section 8. WH_E_NOMEM. */
  int (*post)(wh_att* att, void (*fn)(void* arg, int run) WH_NOEXCEPT, void* arg) WH_NOEXCEPT;
  /* A monotonic clock in nanoseconds. Any thread, always. Never 0. */
  uint64_t (*now_ns)(void) WH_NOEXCEPT;
  /* `deadline_ns` is on the clock of now_ns(). WH_E_NOMEM. */
  int (*timer_set)(wh_att* att, uint64_t id, uint64_t deadline_ns) WH_NOEXCEPT;
  /* WH_OK also if none was set. */
  int (*timer_cancel)(wh_att* att, uint64_t id) WH_NOEXCEPT;

  /* ---- TCP client. Used by: snitun, the byte test connector. */
  /* Resolves the name without blocking and connects to one of its addresses, trying them as wirehawk's
   * own client does. No proxy, no TLS. TCP_NODELAY is set. `*out` is a handle at once. WH_E_NOMEM.
   * WH_E_INVALID: no time limit, port 0, or a name that is empty, longer than 253 bytes or has a 0 in
   * it. */
  int (*tcp_connect)(wh_att* att, const wh_tcp_connect* args, wh_sock* out) WH_NOEXCEPT;
  /* Writes all `count` pieces, in order, as one write: on_tcp_written() follows when the last byte is
   * with the kernel. One write at a time per socket: WH_E_STATE while one is in flight or before
   * on_tcp_connected(). WH_E_INVALID: `count` is 0 or above iov_max, or the pieces hold no byte. */
  int (*tcp_writev)(wh_att* att, wh_sock sock, const wh_iovec* iov, size_t count) WH_NOEXCEPT;
  /* paused 1: the host reads no more from the socket, and on_tcp_read() is not called again until
   * paused 0, also when this is called from inside on_tcp_read(). The kernel's buffer fills and the
   * peer's TCP stops. Bytes the host had read already (at most tcp_read_max) are held and come first
   * after paused 0. While paused the host may not notice that the peer closed: on_tcp_closed(WH_E_EOF)
   * comes after paused 0 and after the bytes before it; on_tcp_closed(WH_E_IO) may come at any time.
   * Writes, their completions and timers go on. The same state again is WH_OK. WH_E_STATE before
   * on_tcp_connected(). A paused socket hears nothing, also no ping. Used by: the byte test connector
   * (one stream per socket). */
  int (*tcp_pause_read)(wh_att* att, wh_sock sock, int paused) WH_NOEXCEPT;
  /* Closes the socket and ends the handle (section 8). What the kernel has taken is still sent. */
  int (*tcp_close)(wh_att* att, wh_sock sock) WH_NOEXCEPT;

  /* ---- crypto, from the server's library. Any thread, always, also without an attachment; one
   * wh_cipher is not used by two threads at once. Used by: snitun. */
  /* WH_E_INVALID: a key or iv of the wrong length. WH_E_UNSUPPORTED: a cipher this host does not have.
   * WH_E_NOMEM. */
  int (*cipher_new)(const wh_cipher_spec* spec, wh_cipher** out) WH_NOEXCEPT;
  /* In place. The state carries over from call to call. WH_E_INVALID: `size` is no multiple of the
   * block size (nothing was changed), or the library failed in the middle, which leaves `data` and the
   * state of the cipher of no use. */
  int (*cipher_update)(wh_cipher* cipher, uint8_t* data, size_t size) WH_NOEXCEPT;
  void (*cipher_free)(wh_cipher* cipher) WH_NOEXCEPT; /* a null pointer is allowed; the key is wiped */
  int (*sha256)(const uint8_t* data, size_t size, uint8_t out[32]) WH_NOEXCEPT;
  /* From the system's generator, fit for keys. WH_E_IO: it failed, and `out` is not to be used. */
  int (*random_bytes)(uint8_t* out, size_t size) WH_NOEXCEPT;

  /* ---- byte entry (section 8). Used by: snitun, the byte test connector. */
  /* A new connection of the listener. WH_E_LISTENER_CLOSED, WH_E_LIMIT, WH_E_ADDRESS, WH_E_NOMEM: there
   * is no connection. It may be fed at once. */
  int (*conn_open)(wh_att* att, const wh_conn_open* args, wh_conn* out) WH_NOEXCEPT;
  /* What the client sent, in order. Always taken, and copied. */
  int (*conn_feed)(wh_att* att, wh_conn conn, const uint8_t* data, size_t size) WH_NOEXCEPT;
  /* paused 1: no on_conn_output() for the connection until paused 0, except TLS records that answer the
   * client (handshake, key update, alert) and what the server's close still hands over: together at
   * most conn_output_max bytes. */
  int (*conn_pause_output)(wh_att* att, wh_conn conn, int paused) WH_NOEXCEPT;
  /* Ends the connection for the plugin, in every state. Before on_conn_closed(): the client is gone.
   * reset 0: the server still reads what was fed. reset 1, and any other value: what the server has not
   * read is dropped before the call returns. After on_conn_closed() `reset` has no effect. Section 8. */
  int (*conn_close)(wh_att* att, wh_conn conn, int reset) WH_NOEXCEPT;

} wh_connector_host;
#define WH_CONNECTOR_HOST_SIZE_1_0 184u /* 16 + 21 functions */

/* The pointer of the capsule (section 2). */
typedef struct wh_connector_ref {
  uint32_t size; /* WH_CONNECTOR_REF_SIZE_1_0 or more */
  uint32_t zero; /* 0 */
  const wh_connector_host* host;
  void* listener; /* for attach() */
} wh_connector_ref;
#define WH_CONNECTOR_REF_SIZE_1_0 24u

#ifdef __cplusplus
} /* extern "C" */
#endif

/* The layout is part of the interface: sizes, offsets and alignment, with no padding anywhere. A build in
 * which one of these fails (a packing pragma around the include, an unusual compiler option) must not
 * ship. */
#if defined(__cplusplus)
#define WH_LAYOUT_(cond) static_assert(cond, #cond)
#define WH_ALIGN_(type) alignof(type)
#else
#define WH_LAYOUT_(cond) _Static_assert(cond, #cond)
#define WH_ALIGN_(type) _Alignof(type)
#endif
WH_LAYOUT_(sizeof(void*) == 8 && sizeof(size_t) == 8 && sizeof(void (*)(void)) == 8 && sizeof(int) == 4);
WH_LAYOUT_(WH_ALIGN_(void*) == 8 && WH_ALIGN_(uint64_t) == 8 && WH_ALIGN_(uint32_t) == 4 && WH_ALIGN_(uint16_t) == 2);
WH_LAYOUT_(sizeof(wh_span) == 16 && WH_ALIGN_(wh_span) == 8 && offsetof(wh_span, size) == 8);
WH_LAYOUT_(sizeof(wh_iovec) == 16 && WH_ALIGN_(wh_iovec) == 8 && offsetof(wh_iovec, size) == 8);
WH_LAYOUT_(sizeof(wh_address) == 20 && WH_ALIGN_(wh_address) == 2 && offsetof(wh_address, port) == 16 &&
           offsetof(wh_address, family) == 18 && offsetof(wh_address, zero) == 19);
WH_LAYOUT_(sizeof(wh_attach) == WH_ATTACH_SIZE_1_0 && WH_ALIGN_(wh_attach) == 8 &&
           offsetof(wh_attach, min_host_minor) == 4 && offsetof(wh_attach, zero) == 6 &&
           offsetof(wh_attach, plugin) == 8 && offsetof(wh_attach, ctx) == 16 && offsetof(wh_attach, name) == 24);
WH_LAYOUT_(sizeof(wh_info) == WH_INFO_SIZE_1_0 && WH_ALIGN_(wh_info) == 4 && offsetof(wh_info, listener_flags) == 4 &&
           offsetof(wh_info, conn_input_high) == 8 && offsetof(wh_info, conn_input_low) == 12 &&
           offsetof(wh_info, conn_output_max) == 16 && offsetof(wh_info, tcp_read_max) == 20 &&
           offsetof(wh_info, iov_max) == 24 && offsetof(wh_info, write_timeout_ms) == 28);
WH_LAYOUT_(sizeof(wh_tcp_connect) == WH_TCP_CONNECT_SIZE_1_0 && WH_ALIGN_(wh_tcp_connect) == 8 &&
           offsetof(wh_tcp_connect, timeout_ms) == 4 && offsetof(wh_tcp_connect, host) == 8 &&
           offsetof(wh_tcp_connect, user) == 24 && offsetof(wh_tcp_connect, port) == 32 &&
           offsetof(wh_tcp_connect, zero) == 34);
WH_LAYOUT_(sizeof(wh_cipher_spec) == WH_CIPHER_SPEC_SIZE_1_0 && WH_ALIGN_(wh_cipher_spec) == 8 &&
           offsetof(wh_cipher_spec, cipher) == 4 && offsetof(wh_cipher_spec, encrypt) == 6 &&
           offsetof(wh_cipher_spec, key) == 8 && offsetof(wh_cipher_spec, key_size) == 16 &&
           offsetof(wh_cipher_spec, iv) == 24 && offsetof(wh_cipher_spec, iv_size) == 32);
WH_LAYOUT_(sizeof(wh_conn_open) == WH_CONN_OPEN_SIZE_1_0 && WH_ALIGN_(wh_conn_open) == 8 &&
           offsetof(wh_conn_open, flags) == 4 && offsetof(wh_conn_open, user) == 8 &&
           offsetof(wh_conn_open, remote) == 16 && offsetof(wh_conn_open, zero) == 36);
WH_LAYOUT_(sizeof(wh_connector_ref) == WH_CONNECTOR_REF_SIZE_1_0 && WH_ALIGN_(wh_connector_ref) == 8 &&
           offsetof(wh_connector_ref, zero) == 4 && offsetof(wh_connector_ref, host) == 8 &&
           offsetof(wh_connector_ref, listener) == 16);
WH_LAYOUT_(sizeof(wh_connector_plugin) == WH_CONNECTOR_PLUGIN_SIZE_1_0 && WH_ALIGN_(wh_connector_plugin) == 8 &&
           offsetof(wh_connector_plugin, major) == 4 && offsetof(wh_connector_plugin, minor) == 6 &&
           offsetof(wh_connector_plugin, on_start) == 16 && offsetof(wh_connector_plugin, on_drain) == 24 &&
           offsetof(wh_connector_plugin, on_end) == 32 && offsetof(wh_connector_plugin, on_timer) == 40 &&
           offsetof(wh_connector_plugin, on_tcp_connected) == 48 && offsetof(wh_connector_plugin, on_tcp_read) == 56 &&
           offsetof(wh_connector_plugin, on_tcp_written) == 64 && offsetof(wh_connector_plugin, on_tcp_closed) == 72 &&
           offsetof(wh_connector_plugin, on_conn_output) == 80 &&
           offsetof(wh_connector_plugin, on_conn_input_wanted) == 88 &&
           offsetof(wh_connector_plugin, on_conn_closed) == 96);
WH_LAYOUT_(sizeof(wh_connector_host) == WH_CONNECTOR_HOST_SIZE_1_0 && WH_ALIGN_(wh_connector_host) == 8 &&
           offsetof(wh_connector_host, major) == 4 && offsetof(wh_connector_host, minor) == 6 &&
           offsetof(wh_connector_host, attach) == 16 && offsetof(wh_connector_host, detach) == 24 &&
           offsetof(wh_connector_host, release) == 32 && offsetof(wh_connector_host, info) == 40 &&
           offsetof(wh_connector_host, post) == 48 && offsetof(wh_connector_host, now_ns) == 56 &&
           offsetof(wh_connector_host, timer_set) == 64 && offsetof(wh_connector_host, timer_cancel) == 72 &&
           offsetof(wh_connector_host, tcp_connect) == 80 && offsetof(wh_connector_host, tcp_writev) == 88 &&
           offsetof(wh_connector_host, tcp_pause_read) == 96 && offsetof(wh_connector_host, tcp_close) == 104 &&
           offsetof(wh_connector_host, cipher_new) == 112 && offsetof(wh_connector_host, cipher_update) == 120 &&
           offsetof(wh_connector_host, cipher_free) == 128 && offsetof(wh_connector_host, sha256) == 136 &&
           offsetof(wh_connector_host, random_bytes) == 144 && offsetof(wh_connector_host, conn_open) == 152 &&
           offsetof(wh_connector_host, conn_feed) == 160 && offsetof(wh_connector_host, conn_pause_output) == 168 &&
           offsetof(wh_connector_host, conn_close) == 176);
#undef WH_LAYOUT_
#undef WH_ALIGN_

#endif /* WIREHAWK_CONNECTOR_H */
