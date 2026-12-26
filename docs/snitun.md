# SniTun connector

`wirehawk.plugins.snitun` connects a wirehawk server out to a
[SniTun](https://github.com/NabuCasa/snitun) server and serves the callers that arrive
through that tunnel. Each caller is an ordinary connection of an
[adopted listener](server.md): the server ends its TLS, speaks HTTP/1.1 or HTTP/2 by ALPN,
upgrades WebSockets and applies its limits, as for a caller on a socket of its own.

The tunnel's protocol runs natively on one of the server's I/O threads, on the server's own
sockets, timers and crypto library. There is no socket pair per caller and no Python between
the tunnel and the HTTP parser: Python starts the tunnel, hears when it ends, and reads its
counters.

```bash
pip install "wirehawk[server,snitun]"
```

The plugin is a [connector plugin](connectors.md), maintained by Pascal Vizeli, under the
MPL-2.0 like the rest of wirehawk.

## A tunnel

A connector serves one adopted listener, and that listener has to end TLS: what a SniTun
server forwards is the caller's TLS connection, picked by its SNI name.

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from wirehawk.plugins.snitun import AsyncSniTunConnector, SniTunConfig, SniTunCredentials
from wirehawk.web import AdoptedListenConfig, Application, AsyncServer, TLSConfig

app = Application()
server = AsyncServer(app)


async def main() -> None:
    await server.start()
    listener = await server.start_adopted_listener(
        AdoptedListenConfig(
            name="remote",
            tls=TLSConfig(cert_file="/ssl/remote/fullchain.pem", key_file="/ssl/remote/privkey.pem"),
        )
    )
    async with AsyncSniTunConnector(listener, SniTunConfig(host="tunnel.example")) as connector:
        await connector.connect(SniTunCredentials(token=token, aes_key=aes_key, aes_iv=aes_iv, protocol_version=1))
        reason = await connector.wait_disconnected()
        print("tunnel down:", reason)
    await server.stop()
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.plugins.snitun import SniTunConfig, SniTunCredentials, SyncSniTunConnector
from wirehawk.web import AdoptedListenConfig, Application, SyncServer, TLSConfig

app = Application()
server = SyncServer(app)


def main() -> None:
    server.start()
    listener = server.start_adopted_listener(
        AdoptedListenConfig(
            name="remote",
            tls=TLSConfig(cert_file="/ssl/remote/fullchain.pem", key_file="/ssl/remote/privkey.pem"),
        )
    )
    with SyncSniTunConnector(listener, SniTunConfig(host="tunnel.example")) as connector:
        connector.connect(SniTunCredentials(token=token, aes_key=aes_key, aes_iv=aes_iv, protocol_version=1))
        reason = connector.wait_disconnected()
        print("tunnel down:", reason)
    server.stop()
```

:::
::::

`token`, `aes_key` and `aes_iv` come from whoever runs the SniTun server; see
[what stays with the application](#what-stays-with-the-application).

Both classes have the same methods, arguments, results and errors. `AsyncSniTunConnector`
belongs to the event loop that first awaits one of its methods; the methods of
`SyncSniTunConnector` may be called from any thread. Both work with every execution mode of
the server and with handlers of either form: the form of the connector is how the
application drives the tunnel, not how requests are handled. Their common base
`SniTunConnector` holds what does not wait (the properties and `set_access_list()`) and is
the type for annotations that take either form.

Like every adopted listener, the connector needs a server with one process
(`WorkersConfig.processes == 1`). A server can have several adopted listeners, each with
its own certificate, and a listener can have several connectors, each with its own tunnel.

## Configuration

`SniTunConfig` says where the tunnel goes. It is frozen and keyword-only.

| `SniTunConfig` | Default | |
|---|---|---|
| `host` | required | The SniTun server: a host name or an IP address. The server's resolver looks a name up for every attempt. |
| `port` | `443` | Its port. |
| `connect_timeout` | `30.0` | Seconds for one `connect()`: resolving, the TCP connection and the handshake together. |
| `access_list` | `None` | An `AccessList`: which callers are admitted. `None` admits everyone. |

`SniTunCredentials` are for one `connect()`. Its `repr()` shows none of the secrets.

| `SniTunCredentials` | Default | |
|---|---|---|
| `token` | required | The Fernet token for the SniTun server, as bytes, as it was issued. |
| `aes_key` | required | 32 bytes. |
| `aes_iv` | required | 16 bytes. |
| `protocol_version` | `0` | 0, 1 or 2: the version the token was issued for. From version 1 on a slow handler holds its caller back through the tunnel; version 2 also carries IPv6 addresses of callers. |

The cipher is AES-256-CBC, the protocol's `aes-cbc`.

## Connecting and disconnecting

| | |
|---|---|
| `connect(credentials)` | Brings the tunnel up, or raises `SniTunConnectError`, whose `reason` is a `SniTunConnectFailure`. `RuntimeError` while a tunnel is up or another `connect()` runs, on a closed connector, and for a listener without TLS. |
| `disconnect()` | Ends the tunnel at once, with every caller's connection in it, and returns when it is down. Nothing happens without a tunnel. |
| `wait_disconnected(timeout=None)` | Waits until the tunnel is down and returns the `SniTunDisconnectReason`. Without a tunnel it returns the reason of the last one at once; `RuntimeError` if there never was one, `TimeoutError` after `timeout` seconds. |
| `close()` | Ends the tunnel and gives up the listener. A closed connector does not connect again. The context manager calls it. A connector that is dropped without it ends its tunnel too, with a `ResourceWarning`. |
| `connected`, `closed` | The state now. |
| `stats` | A `SniTunStats` snapshot, see [below](#callers-and-limits). |

A connector connects any number of times, one tunnel at a time. Cancelling an awaited
`connect()`, or an exception in a blocking one (Ctrl-C), ends the attempt; a `connect()`
that follows at once waits until it has ended, so a time limit around `connect()` and a
retry need nothing in between.

`disconnect()` waits for the tunnel or the attempt it found and for nothing that comes
after it. To change the credentials of a tunnel that a reconnect loop in another task or
thread keeps up, call `disconnect()`: the loop sees `STOPPED` and decides what follows.

A connector belongs to the process that made it. In the child of a `fork()` it reports
`closed`, `close()` does nothing, and everything else raises `RuntimeError`: the child
makes a server, a listener and a connector of its own.

`SniTunConfig.host` is a host name or an IP address by itself: `"tunnel.example"`, not a
URL, and the port is `SniTunConfig.port`.

| `SniTunConnectFailure` | |
|---|---|
| `RESOLVE` | The server's name did not resolve. |
| `CONNECT` | No TCP connection. |
| `TIMEOUT` | Not through the handshake within `connect_timeout`. |
| `REJECTED` | The server closed the connection during the handshake: a token it cannot read, an expired one, or the wrong key. The protocol does not say which. |
| `PROTOCOL_ERROR` | The server sent something the protocol forbids. |
| `STOPPED` | `disconnect()` or `close()` was called, or the listener closed, while the attempt ran. |
| `INTERNAL_ERROR` | The crypto library failed, or the system had no memory for the tunnel. |

| `SniTunDisconnectReason` | |
|---|---|
| `STOPPED` | `disconnect()` or `close()` was called. |
| `LISTENER_CLOSED` | The listener was stopped or the server stopped. The connector is closed with it. |
| `CONNECTION_LOST` | The server closed the connection, or the connection failed. |
| `PING_TIMEOUT` | The server answered no ping, or took no data, for 90 seconds. |
| `PROTOCOL_ERROR` | The server sent something the protocol forbids. |
| `INTERNAL_ERROR` | The crypto library failed, or the system had no memory for the tunnel. |

The protocol has no message that says "accepted": a tunnel counts as up when the client's
answer to the server's challenge is written. A server that drops the tunnel right after the
handshake, as one does for a wrong key, is therefore seen either as a failed `connect()`
(`REJECTED`) or as a tunnel that came up and was lost at once, in which case
`wait_disconnected()` returns `CONNECTION_LOST` without waiting. A reconnect loop has to
treat both as "these credentials did not work".

### Stopping

- `disconnect()` and `close()` cut the open requests of the tunnel.
- To let them finish, stop the listener with a grace period:
  `stop_adopted_listener(listener, grace=30)`, or stop the server. The connector refuses new
  callers from then on (the SniTun server is told for each), the open requests finish, and
  the tunnel ends when the last one is done or the grace period is over. The reason is
  `LISTENER_CLOSED`, and the connector is closed.

## Callers and limits

A caller's address is what the SniTun server declares for it; nothing in the tunnel proves
it. Handlers see it as `request.client_ip` and `request.remote_address` (the port is 0: the
tunnel tells none), and `networks`, rate limits, bans and
`ServerLimits.max_connections_per_client` use it. The server gives a connector less trust
than code of your own: it refuses a caller whose declared address lies in `trusted_proxies`
or `exempt_clients` (see the [security profile](security-profile.md)), and one that is
declared as loopback (`127.0.0.0/8`, `::1`), because the server's own rules trust loopback.

```{note}
This shows when a tunnel is tried on one machine: a SniTun server that is reached over
`127.0.0.1` declares its callers as `127.0.0.1`, and every one of them is refused, with
`stats.refused_address` counting. Reach the SniTun server through an address of the machine
that is not loopback, and the callers come from that address.
```

`AccessList(action=AccessListAction.ALLOW, networks=(...))` admits only callers from the
listed networks; `AccessListAction.BLOCK` refuses those and admits the rest. `networks` is a
tuple of `ipaddress.IPv4Network` and `IPv6Network` objects. With `ALLOW` and no network
nobody is admitted. `connector.set_access_list(access_list)` replaces the list for callers
that arrive from then on, also while a tunnel is up; `None` admits everyone. It is the same
plain call in both forms.

A caller that is refused never reaches the application: the SniTun server gets a close for
it, and `connector.stats` counts it.

| `SniTunStats` | |
|---|---|
| `channels_open` | Callers connected now. |
| `channels_opened` | Callers admitted, over the life of the connector. |
| `refused_access` | Refused by the access list, for an address that is none, or beyond the 1024 callers one tunnel carries at a time. |
| `refused_limit` | Refused by a limit of the server (`max_connections`, `max_connections_per_client`). |
| `refused_address` | Refused for an address inside `trusted_proxies` or `exempt_clients`, or a loopback address. |
| `refused_closing` | Refused because the listener was closing. |
| `bytes_received`, `bytes_sent` | Payload from and to callers, without the tunnel's framing. |

Memory is bounded in both directions, with nothing to configure:

- A handler that writes faster than the tunnel takes is paused as it is on a slow socket:
  above 256 KiB queued for one caller the server stops producing for that caller, and goes
  on below 64 KiB. The server's `write_timeout` applies to what a finished response still
  has queued.
- A handler that reads slower than its caller sends: when 256 KiB wait unread for one
  caller, the tunnel is told to stop for that caller. On protocol versions 1 and 2 the
  SniTun server then holds the caller back; version 0 has no message for it. What still
  arrives is kept for the handler, up to a budget that all callers of the tunnel share
  whose handlers are behind in this way:

  | Protocol version | Unread input one tunnel may hold beyond the 256 KiB per caller |
  |---|---|
  | 1 and 2 | 64 MiB |
  | 0 | 256 MiB |

  A single caller may use the whole budget. When it is exceeded, the caller with the most
  waiting is disconnected, alone, as a socket is by a reset: what the server has not read
  of its request is dropped at once, and a handler that reads the body gets a connection
  error after what the server had read ahead (for HTTP/1.1 at most
  `ServerLimits.body_high_water`, 1 MiB by default, plus 64 KiB), which stays until the
  handler has read it or has ended.
- A caller that closes its connection has closed both directions (the protocol has one
  close), so no answer can reach it any more. What it sent is still handed to the handler
  if no more than 1 MiB arrived after the tunnel was told to stop: a form or an API call
  sent just before the caller went is run. A larger backlog is dropped with the
  connection, also when the handler is reading it, only slowly, and the handler gets a
  connection error as above.
- So the unread input of a tunnel with 1024 callers stays below 64 MiB + 1024 × 256 KiB
  = 320 MiB on versions 1 and 2, and below 256 MiB + 256 MiB = 512 MiB on version 0.
  Callers that are gone leave behind, for each handler of theirs that still runs, at most
  the 256 KiB, the 1 MiB, one read of the tunnel (64 KiB) and the server's read-ahead:
  about 2.4 MiB with the defaults, however much the caller sent. On version 0 a caller
  that uploads faster than its handler reads for more than 256 MiB loses its connection;
  where that matters, ask the service that issues the token for version 1 or 2.
- A tunnel that ends takes its callers with it in the same way: nothing of their unread
  input is kept for a later tunnel to add to.
- The client pings the SniTun server every 50 seconds and gives the tunnel up after 90
  seconds without an answer.

## What stays with the application

The connector is the tunnel and nothing around it:

- **Credentials.** Getting a token and the AES key and IV from the service that runs the
  SniTun server, and getting new ones when a token has expired.
- **Reconnecting.** A tunnel that ends stays down. Wait in `wait_disconnected()`, then
  `connect()` again, with fresh credentials where the old ones were refused. Pause before
  every reconnect, whatever ended the tunnel: a server that drops the tunnel right after
  the handshake (a wrong key, or a second installation that uses the same name and takes
  the tunnel over each time) makes `connect()` succeed and the tunnel end at once, and a
  loop that pauses only after a failed `connect()` would reconnect thousands of times a
  second. Let the pause grow, spread it with a random factor so that many installations
  do not come back in step after an outage, and start over only when a tunnel has stayed
  up for a while:

  ::::{tab-set}
  :::{tab-item} Async
  :sync: async

  ```python
  async def keep_connected(connector: AsyncSniTunConnector) -> None:
      delay = 1.0
      while not connector.closed:
          up_since = None
          try:
              await connector.connect(await fetch_credentials())
              up_since = time.monotonic()
              reason = await connector.wait_disconnected()
              if reason in (SniTunDisconnectReason.STOPPED, SniTunDisconnectReason.LISTENER_CLOSED):
                  return
              log.warning("tunnel down: %s", reason)
          except SniTunConnectError as err:
              log.warning("no tunnel: %s", err.reason)
          if up_since is not None and time.monotonic() - up_since >= 60.0:
              delay = 1.0  # that tunnel worked: start over
          await asyncio.sleep(delay * random.uniform(0.5, 1.5))
          delay = min(delay * 2, 300.0)
  ```

  :::

  :::{tab-item} Sync
  :sync: sync

  ```python
  def keep_connected(connector: SyncSniTunConnector) -> None:
      delay = 1.0
      while not connector.closed:
          up_since = None
          try:
              connector.connect(fetch_credentials())
              up_since = time.monotonic()
              reason = connector.wait_disconnected()
              if reason in (SniTunDisconnectReason.STOPPED, SniTunDisconnectReason.LISTENER_CLOSED):
                  return
              log.warning("tunnel down: %s", reason)
          except SniTunConnectError as err:
              log.warning("no tunnel: %s", err.reason)
          if up_since is not None and time.monotonic() - up_since >= 60.0:
              delay = 1.0  # that tunnel worked: start over
          time.sleep(delay * random.uniform(0.5, 1.5))
          delay = min(delay * 2, 300.0)
  ```

  :::
  ::::

  `disconnect()` from elsewhere ends the loop (`STOPPED`), and so does `close()`.

- **The certificate.** Obtaining and renewing the certificate for the tunnel's host name.
  Replace the files of the listener's `TLSConfig` and call `server.reload_tls()`: new
  callers get the new certificate, and the tunnel stays up.
- **The listener.** Starting it before the connector is made and stopping it when the
  tunnel is no longer wanted. `close()` leaves the listener running.
- **Logging and metrics.** The connector logs nothing. Log the reasons it returns and
  export `stats` as fits the application.

## Coming from the `snitun` Python client

For an application that drives `snitun.utils.aiohttp_client.SniTunClientAioHttp` today:

| `SniTunClientAioHttp` | Here |
|---|---|
| `SniTunClientAioHttp(runner, context, snitun_server, snitun_port)` | An adopted listener with the certificate as `TLSConfig`, and `AsyncSniTunConnector(listener, SniTunConfig(host=..., port=...))` |
| `start(access_list)` | `SniTunConfig(access_list=...)`, later `set_access_list()` |
| `connect(fernet_key, aes_key, aes_iv, throttling, protocol_version)` | `connect(SniTunCredentials(token=..., aes_key=..., aes_iv=..., protocol_version=...))`. It raises `SniTunConnectError` with a reason, and `RuntimeError` when a tunnel is already up. |
| `throttling` | No counterpart: nothing is slowed down on purpose, and a slow side holds the other back. |
| `is_connected` | `connected` |
| `wait()` | `wait_disconnected()`, which returns why |
| `disconnect()` | `disconnect()` |
| `stop()` | `close()` |
| `update_ssl_context(context)` | New certificate files, then `server.reload_tls()` |

`protocol_version` defaults to 0 here: pass the version the token was issued for.
