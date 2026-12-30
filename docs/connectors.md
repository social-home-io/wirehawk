# Connector plugins

A connector brings requests into a wirehawk server that do not arrive on a socket of the
server's own: the channels of a tunnel. A connector is a plugin: a Python extension module of
its own, in a package of its own, that talks to the server through one C header,
`wirehawk/connector.h`. The header is in the `wirehawk-core` wheel.

The plugin holds the tunnel's protocol and nothing else. The server owns the sockets, the
timers, the resolver and the crypto library, and it calls the plugin on one of its I/O
threads. A plugin has no event loop, no TLS or crypto library and no thread. Bytes go from
the tunnel's socket to the server's TLS and HTTP code without leaving that thread and without
Python.

`connector.h` is the reference: every function and every rule is written there. This page
explains how the parts fit together and what a plugin author has to decide.

## Stability

The interface is version 1.0 from the first wirehawk release that contains it. Within major
version 1 it only grows, and only at the end of a table or a struct. A plugin built against
1.x works with every later wirehawk of major version 1, and with an earlier one as far as it
can do without what that one lacks. A change that breaks plugins needs a new major version,
which has a new capsule name, and is announced.

Server and plugin each say which minor version they were built for, and the lower one applies
to the attachment in both directions: the server calls nothing and passes nothing that the
plugin's version does not have, and it refuses what a plugin asks for beyond that version
instead of doing something else. A plugin that cannot work with an older server says so in
`attach()` and gets `WH_E_VERSION`.

The header is for 64-bit platforms. A build of wirehawk for another platform has no connector
host, and `Listener.connector_host()` raises `RuntimeError` there.

wirehawk's tests keep a copy of the header as 1.0 fixed it, build a plugin against that copy
alone, and load it into every later host (`core/tests/native/connector_abi/`).

## From Python to an attachment

A connector serves an [adopted listener](server.md). The application starts one and gives its
connector host to the plugin:

```python
listener = await server.start_adopted_listener(AdoptedListenConfig(name="tunnel", tls=tls))
tunnel = AsyncExampleTunnel(listener.connector_host(), ...)  # the plugin's own class
```

`Listener.connector_host()` returns a capsule named `wirehawk.connector.v1`. The plugin's
extension module takes the pointer out of it, checks the versions, and calls `attach()` with
its own table of functions. The result is an **attachment**: one plugin instance on one
listener, served on one I/O thread.

Adopted listeners, and so connectors, need a server with one process
(`WorkersConfig.processes == 1`).

A plugin offers a `Sync` and an `Async` class under `wirehawk.plugins.<name>`, as every
public wirehawk feature has both forms. Those classes are the plugin's own; the C interface
knows nothing of Python.

## The byte entry

A plugin hands the server what its tunnel carries through an entry. Version 1.0 has one, the
byte entry (`conn_*`): the tunnel carries the bytes of a client connection, and the server
does on them what it does on a socket: TLS if the listener has it, HTTP/1.1, HTTP/2 and
WebSockets. One handle is one client connection. SniTun is such a tunnel; its connector is
[`wirehawk.plugins.snitun`](snitun.md). A later minor
version may add further entries.

`conn_open()` makes a connection with the address the tunnel declares for the client.
`conn_feed()` gives the server what the client sent; `on_conn_output()` hands the plugin what
the server sends, valid during the call. Back-pressure works in both directions:
`on_conn_input_wanted()` tells the plugin to hold the client back, `conn_pause_output()`
tells the server to wait. When the server closes the connection, `on_conn_closed()` says how
the plugin closes the channel: with `reset` 0 as a socket is closed with a FIN, after
everything the plugin still holds for the channel; with `reset` 1 as with an RST, dropping
what it holds. `reset` 0 does not say that the answer is complete. That is told by the
framing of HTTP, as on a socket, where a server that gives up a response half way also
closes without a reset in most cases.

The plugin calls `conn_close(conn, reset)` exactly once per connection: when the output is on
the tunnel's wire, or at any time before if the client is gone. Either way the handle ends
with the call. Before `on_conn_closed()` it tells the server that the client is gone, and
`reset` says what becomes of the input that the server has not read:

- `reset` 0: the server still reads what was fed, and sends nothing more. What was fed stays
  in memory until the server has read it, and when it does is up to the handler of the
  request.
- `reset` 1: what was fed and the server has not read yet is dropped, and its memory is free
  when `conn_close()` returns, also when the plugin calls it from inside one of its own
  functions. A handler that reads the request body gets what the server had read before and
  then `ConnectionClosedError`, the error it gets when a socket was reset. What the server
  had read before is its own read-ahead, which `ServerLimits.body_high_water` and the flow
  control of HTTP/2 bound, whatever was fed. Any value other than 0 counts as 1.

After `on_conn_closed()` the value of `reset` changes nothing.

Holding the client back is the plugin's duty, because only the plugin knows the tunnel's flow
control. What is under way when the peer is told still arrives, so the plugin sets a limit
per channel and ends the channel that overruns it with `conn_close(conn, 1)`. `reset` 0 is
the wrong answer to a channel that sent too much: the server would keep all of it until its
handler has read it or has ended, and a client whose requests go to a handler that does not
read could make the process grow without a bound. A connector with one stream per socket
can do without: `tcp_pause_read()` stops the server from reading that socket, and TCP stops
the peer. On a socket that carries several channels this stops all of them for the sake of
one, and a paused socket hears nothing, not even a ping; a tunnel seldom wants that.

## Declared addresses

The address a plugin gives for a client is a claim of the tunnel. The server uses it for the
per-client connection limit, rate limits, bans, route networks and
`Request.remote_address`. It refuses (`WH_E_ADDRESS`) at least

- the unspecified address,
- the loopback addresses, `127.0.0.0/8` and `::1`,
- every address inside `trusted_proxies` or `exempt_clients`.

A client of a tunnel is never a trusted proxy, never one the limits pass over, and never the
machine itself: `BanList` and the network rules of many applications trust loopback without
being told to. An IPv4-mapped IPv6 address counts as its IPv4 address, for the refusal and
for everything else. `X-Forwarded-*` headers inside a tunnelled request get no trust from
the tunnel. A later version may refuse more addresses, so a plugin treats `WH_E_ADDRESS` as
"this client can not be served" whatever the address was.

The refusal needs no setting and has none: the first two hold always, the third follows from
`ServerConfig.trusted_proxies` and `ServerLimits.exempt_clients` as they are. Connections
that the application itself adopts (`adopt_connection()`, `adopt_stream()`) are not
affected; the application may declare any address for those, loopback and a trusted proxy
included.

One deployment needs care. If the tunnel's own server sits behind a proxy on the same
machine and takes the proxy's address for the client's, it declares loopback for every
client, and every one of them is refused. The tunnel's server has to learn the real address
from its proxy (the PROXY protocol, or whatever the two speak) before it declares one.

## Limits

A connection of a connector is a connection of the server: `ServerLimits.max_connections`
and `max_connections_per_client` count it, under the address the plugin declared, and
`conn_open()` answers `WH_E_LIMIT` when there is no room. It counts from `conn_open()` until
the plugin's `conn_close()`. A connection that the server has closed therefore keeps its
place while the plugin still passes its output on to the tunnel, so that a client can not
make a plugin hold more than the limits allow by opening connections faster than its tunnel
takes their answers.

The limit per client is as good as the tunnel's addresses. The server takes a declared
address as it takes the address of a socket, and does not count it more strictly for being
declared. A tunnel that declares a different address for each channel, because it does not
know better or because its far end lies, is bound by `max_connections` alone. Set that
limit with the tunnel in mind.

The server's timeouts and its limits for requests apply as on a socket.
`info()` tells the numbers a plugin sizes its buffers with: how many bytes one
`on_conn_output()` or `on_tcp_read()` call hands over at most, when
`on_conn_input_wanted()` comes, and the server's write timeout.

## The tunnel's socket

The server connects for the plugin: `tcp_connect()` takes a name or an IP literal, a port and
one timeout for resolving and connecting together, and returns a handle at once. It refuses
port 0 and a name that is empty, longer than 253 bytes or has a zero byte in it
(`WH_E_INVALID`). The result
comes with `on_tcp_connected()`: `WH_OK`, or `WH_E_RESOLVE`, `WH_E_CONNECT` (with the
`errno`) or `WH_E_TIMEOUT`, after which the handle has ended.

- **Reading.** `on_tcp_read()` hands over what arrived, valid during the call and the
  plugin's to change in place (a cipher can decrypt it where it is).
  `tcp_pause_read(sock, 1)` stops the server from reading; what it had read already comes
  first after `tcp_pause_read(sock, 0)`, and so does the peer's close.
- **Writing.** `tcp_writev()` takes up to `wh_info.iov_max` pieces and copies nothing: the
  bytes stay valid and unchanged until `on_tcp_written()`. One write is in flight per socket
  (`WH_E_STATE` for a second one), so a plugin queues what comes meanwhile and bounds that
  queue. A write takes no memory and does not fail for the lack of it.
- **The end.** `on_tcp_closed()` says the peer closed (`WH_E_EOF`) or the socket failed
  (`WH_E_IO`). If a write was in flight, `on_tcp_written(WH_E_IO)` comes first. `tcp_close()`
  ends the socket at once from the plugin's side: nothing is called for it afterwards, also
  not for a write in flight.

The socket is plain TCP. What a tunnel needs on top (a handshake, a cipher, framing) is the
plugin's protocol; the crypto functions are there for it.

## Threads, re-entry and Python

Every plugin function runs on the attachment's I/O thread, one at a time. Which thread of the
system that is may change between two calls, so keep nothing in thread-local storage and never
compare thread ids. The plugin calls
the server from inside those functions; from another thread (a Python call) it uses `post()`,
whose task runs on the I/O thread, or is handed back as dropped if the attachment ends first.

The server calls the plugin back from inside a call of the plugin's in one place only:
`conn_feed()` and `conn_pause_output(conn, 0)` may deliver output, `on_conn_input_wanted()`
and `on_conn_closed()` of that connection before they return, and never when they are
themselves called from one of those three functions, for any connection of the attachment.
Everything else, including every callback of sockets and of timers, comes from the loop.
Two attachments know nothing of each other: a plugin that feeds a connection of one from
inside a callback of the other is called back from in there.

A plugin function never blocks and never takes the GIL: it runs on the thread that serves
everything of the attachment. To tell Python something, it stores the event in its own
state and wakes the event loop without waiting, for example by writing to a pipe or `eventfd`
that the loop watches (`loop.add_reader()`), or with `Py_AddPendingCall()`. The plugin's
Python object then reads the state on its own thread.

## Life and shutdown

`on_start()` is the first call and `on_end(reason)` the last. `on_end()` comes exactly once
for every attachment, whatever ended it, and it is where the plugin frees its state. (The
exceptions are a process that is ending anyway: a terminal halt of the engine, an engine
given up at interpreter exit, and the child of a `fork()`.) When an attachment ends, all its
sockets, timers and connections end with it, in one step and without a callback
for any of them; tasks of `post()` that did not run are handed back just before `on_end()`.

Closing the listener or stopping the server runs one sequence with one deadline:

1. `conn_open()` refuses. The plugin gets `on_drain(deadline)`.
2. Open requests finish as on a socket listener.
3. The listener counts as closed only when the plugin has closed every connection, which it
   does when their output is on the wire. Megabytes that wait in a tunnel are therefore not
   cut off. A server stop waits for its connectors in the same way.
4. `on_end(WH_END_LISTENER_CLOSED)`, or `on_end(WH_END_FORCED)` if the deadline came first.

`detach()` or `release()` end an attachment from the plugin's side
(`WH_END_DETACHED`). A stopped engine ends it with `WH_END_ENGINE_STOPPED`; that call may come
on the thread that stops the engine, so `on_end()` never waits for another thread. Whatever
ends the attachment, its sockets are closed before `on_end()` is called. The
attachment's pointer stays valid until the plugin has called `release()` and `on_end()` has
returned. The state table in `connector.h` (section 8) has every case.

## What the server provides

| Group | Functions | For |
|---|---|---|
| Attachment | `attach`, `detach`, `release`, `info` | every connector |
| Executor | `post`, `now_ns`, `timer_set`, `timer_cancel` | calls from Python threads, protocol deadlines |
| TCP client | `tcp_connect`, `tcp_writev`, `tcp_pause_read`, `tcp_close` | the tunnel's socket (the server resolves names) |
| Crypto | `cipher_new`, `cipher_update`, `cipher_free`, `sha256`, `random_bytes` | AES-256-CBC, hashing, keys |
| Byte entry | `conn_open`, `conn_feed`, `conn_pause_output`, `conn_close` | |

Version 1.0 contains what the SniTun connector and wirehawk's byte test connector use, and
nothing else: an interface that is stable does not promise functions nobody has built. Not in
it: logging and statistics (a plugin has its own Python module for both), TLS and UDP or QUIC
clients, passing the server's output on without a copy, a half-closed connection, and an
entry for requests that a tunnel has parsed already. Each can be added in a minor version:
new functions at the end of the tables, new members at the end of a struct. The tests add a
made-up second entry that way and run old and new plugins against old and new hosts.

## Writing a plugin

A plugin is one extension module with a Python class of each form around it. Its build
requires `wirehawk-core`, whose wheel has the header in `wirehawk/include`:

```python
from importlib.resources import files

include_dir = files("wirehawk") / "include"  # contains wirehawk/connector.h
```

The module compiles against that header and links nothing of wirehawk: every function comes
through the capsule at run time.

```c
#include <wirehawk/connector.h>

typedef struct tunnel { const wh_connector_host* host; wh_att* att; wh_info info; /* ... */ } tunnel;

static void on_start(void* ctx, wh_att* att) {
  tunnel* t = ctx;
  t->att = att;
  t->info.size = WH_INFO_SIZE_1_0;
  t->host->info(att, &t->info);
  /* tcp_connect() to the tunnel's server, timer_set() for its deadlines */
}
static void on_end(void* ctx, int reason) { /* every handle has ended: free the state */ }

static const wh_connector_plugin table = {
    .size = WH_CONNECTOR_PLUGIN_SIZE_1_0, .major = WH_CONNECTOR_MAJOR, .minor = WH_CONNECTOR_MINOR,
    .on_start = on_start, .on_end = on_end, /* on_tcp_*, on_conn_*, on_timer, on_drain */
};

/* From the Python method that is given Listener.connector_host(): */
int tunnel_attach(PyObject* capsule, tunnel* t) {
  const wh_connector_ref* ref = PyCapsule_GetPointer(capsule, WH_CONNECTOR_CAPSULE);
  if (!ref || ref->size < WH_CONNECTOR_REF_SIZE_1_0 || ref->host->size < WH_CONNECTOR_HOST_SIZE_1_0 ||
      ref->host->major != WH_CONNECTOR_MAJOR)
    return WH_E_VERSION;
  wh_attach args = {.size = WH_ATTACH_SIZE_1_0, .plugin = &table, .ctx = t,
                    .name = {"example", 7}};
  t->host = ref->host;
  return ref->host->attach(ref->listener, &args, &t->att);
}
```

In the order a plugin meets them:

1. **Attach.** `attach()` may be called from any thread. It checks the table and the versions
   and returns; `on_start()` comes on the I/O thread, possibly before `attach()` has
   returned. Section 2 of the header has the checks a plugin makes on the capsule first.
2. **Work on the I/O thread.** Open the tunnel's socket in `on_start()`, speak the tunnel's
   protocol in `on_tcp_read()`, and for each channel of a client call `conn_open()` with the
   address the tunnel tells, then `conn_feed()` with the channel's bytes. Send what
   `on_conn_output()` hands over through the tunnel.
3. **Hold back.** Follow `on_conn_input_wanted()` with the tunnel's flow control, and use
   `conn_pause_output()` while the tunnel's socket has a write in flight.
4. **Calls from Python** (`close()`, a new setting) go through `post()`. The task runs on the
   I/O thread, or is handed back as dropped: free its argument in both cases.
5. **The end.** In `on_drain()`, stop taking channels and let the open ones finish. In
   `on_end()`, free everything; no handle needs closing any more. The Python object calls
   `release()` when it is done with the attachment, whether or not `on_end()` has come.

Every function returns a result code, `WH_OK` or one of `WH_E_*`; the header lists them and
says which one a call gets when several apply.

`tests/testbyte/byte_test_connector.c` in the repository is a whole connector in
300 lines, written against the header alone: one TCP socket per client, relayed to one
connection of the listener, with back-pressure in both directions. Each rule of the header
that it relies on is named in a comment. wirehawk's tests build it and send requests through
it to servers of both forms (`tests/test_connector_bytes.py`).

## Rules for a plugin

- Compile against `connector.h` only. Link no second event loop and no second TLS or crypto
  library.
- Never block in a plugin function, never take the GIL in one, and never let an exception
  leave one.
- Free the plugin's state in `on_end()`, not after `release()`.
- Bound what a tunnel's peer can make you hold: the server takes everything it is fed.
- Refuse a channel whose client address the tunnel does not tell. Do not invent one.
- Offer both forms in Python, with tests for both.
