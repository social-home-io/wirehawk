# Connector plugins

```{note}
The server has the attachment, the executor, timers and the crypto functions. The TCP client
and the byte entry are not in it yet: `tcp_connect()` and `conn_open()` check their arguments
and return `WH_E_UNSUPPORTED`.
```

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
host, and `Listener.connector_host()` raises `RuntimeError` there. wirehawk's tests keep a copy of the header as 1.0 fixed
it, build a plugin against that copy alone, and load it into every later host
(`core/tests/native/connector_abi/`).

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
WebSockets. One handle is one client connection. SniTun is such a tunnel. A later minor
version may add further entries.

`conn_open()` makes a connection with the address the tunnel declares for the client.
`conn_feed()` gives the server what the client sent; `on_conn_output()` hands the plugin what
the server sends, valid during the call. Back-pressure works in both directions:
`on_conn_input_wanted()` tells the plugin to hold the client back, `conn_pause_output()`
tells the server to wait. When the server closes the connection, `on_conn_closed()` says
whether the client may take what it got for the whole (`reset`). The plugin calls
`conn_close()` exactly once: when the output is on the tunnel's wire, or at any time before
if the client is gone.

Holding the client back is the plugin's duty, because only the plugin knows the tunnel's flow
control. What is under way when the peer is told still arrives, so the plugin sets a limit
per channel and closes the channel that overruns it. A connector with one stream per socket
can do without: `tcp_pause_read()` stops the server from reading that socket, and TCP stops
the peer. On a socket that carries several channels this stops all of them for the sake of
one, and a paused socket hears nothing, not even a ping; a tunnel seldom wants that.

## Declared addresses

The address a plugin gives for a client is a claim of the tunnel. The server uses it for the
per-client connection limit, rate limits, bans, route networks and
`Request.remote_address`. It refuses the unspecified address and every address inside
`trusted_proxies` or `exempt_clients`: a client of a tunnel is never a trusted proxy.
`X-Forwarded-*` headers inside a tunnelled request get no trust from the tunnel.

## Threads, re-entry and Python

Every plugin function runs on the attachment's I/O thread, one at a time. The plugin calls
the server from inside those functions; from another thread (a Python call) it uses `post()`,
whose task runs on the I/O thread, or is handed back as dropped if the attachment ends first.

The server calls the plugin back from inside a call of the plugin's in one place only:
`conn_feed()` and `conn_pause_output(conn, 0)` may deliver output, `on_conn_input_wanted()`
and `on_conn_closed()` of that connection before they return, and never when they are
themselves called from one of those three functions. Everything else, including every
callback of sockets and of timers, comes from the loop.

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
on the thread that stops the engine, so `on_end()` never waits for another thread. The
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

`core/tests/native/connector_abi/examples/` has a connector written against the header
alone: a byte test connector with one stream per socket.

## Rules for a plugin

- Compile against `connector.h` only. Link no second event loop and no second TLS or crypto
  library.
- Never block in a plugin function, never take the GIL in one, and never let an exception
  leave one.
- Free the plugin's state in `on_end()`, not after `release()`.
- Bound what a tunnel's peer can make you hold: the server takes everything it is fed.
- Refuse a channel whose client address the tunnel does not tell. Do not invent one.
- Offer both forms in Python, with tests for both.
