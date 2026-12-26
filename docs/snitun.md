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
| `disconnect()` | Ends the tunnel at once, with every caller's connection in it. Nothing happens without a tunnel. |
| `wait_disconnected(timeout=None)` | Waits until the tunnel is down and returns the `SniTunDisconnectReason`. Without a tunnel it returns the reason of the last one at once; `RuntimeError` if there never was one, `TimeoutError` after `timeout` seconds. |
| `close()` | Ends the tunnel and gives up the listener. A closed connector does not connect again. The context manager calls it. |
| `connected`, `closed` | The state now. |
| `stats` | A `SniTunStats` snapshot, see [below](#callers-and-limits). |

A connector connects any number of times, one tunnel at a time. Cancelling an awaited
`connect()`, or an exception in a blocking one (Ctrl-C), ends the attempt.

| `SniTunConnectFailure` | |
|---|---|
| `RESOLVE` | The server's name did not resolve. |
| `CONNECT` | No TCP connection. |
| `TIMEOUT` | Not through the handshake within `connect_timeout`. |
| `REJECTED` | The server closed the connection during the handshake: a token it cannot read, an expired one, or the wrong key. The protocol does not say which. |
| `PROTOCOL_ERROR` | The server sent something the protocol forbids. |
| `STOPPED` | `disconnect()` or `close()` was called, or the listener closed, while the attempt ran. |
| `INTERNAL_ERROR` | The crypto library or the system's memory failed. |

| `SniTunDisconnectReason` | |
|---|---|
| `STOPPED` | `disconnect()` or `close()` was called. |
| `LISTENER_CLOSED` | The listener was stopped or the server stopped. The connector is closed with it. |
| `CONNECTION_LOST` | The server closed the connection, or the connection failed. |
| `PING_TIMEOUT` | The server answered no ping, or took no data, for 90 seconds. |
| `PROTOCOL_ERROR` | The server sent something the protocol forbids. |
| `INTERNAL_ERROR` | The crypto library failed. |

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
- A handler that reads slower than its caller sends holds the caller back through the
  tunnel on protocol versions 1 and 2. What still arrives is taken; a caller that goes on
  for more than 64 MiB after being told to stop is disconnected, alone. Version 0 cannot
  tell the SniTun server to stop, so the allowance there is 256 MiB.
- The client pings the SniTun server every 50 seconds and gives the tunnel up after 90
  seconds without an answer.

## What stays with the application

The connector is the tunnel and nothing around it:

- **Credentials.** Getting a token and the AES key and IV from the service that runs the
  SniTun server, and getting new ones when a token has expired.
- **Reconnecting.** A tunnel that ends stays down. Wait in `wait_disconnected()`, then
  `connect()` again, with a pause that grows after failures and with fresh credentials
  where the old ones were refused:

  ::::{tab-set}
  :::{tab-item} Async
  :sync: async

  ```python
  async def keep_connected(connector: AsyncSniTunConnector) -> None:
      delay = 1.0
      while not connector.closed:
          try:
              await connector.connect(await fetch_credentials())
          except SniTunConnectError as err:
              log.warning("no tunnel: %s", err.reason)
              await asyncio.sleep(delay)
              delay = min(delay * 2, 300.0)
              continue
          delay = 1.0
          reason = await connector.wait_disconnected()
          if reason in (SniTunDisconnectReason.STOPPED, SniTunDisconnectReason.LISTENER_CLOSED):
              return
          log.warning("tunnel down: %s", reason)
  ```

  :::

  :::{tab-item} Sync
  :sync: sync

  ```python
  def keep_connected(connector: SyncSniTunConnector) -> None:
      delay = 1.0
      while not connector.closed:
          try:
              connector.connect(fetch_credentials())
          except SniTunConnectError as err:
              log.warning("no tunnel: %s", err.reason)
              time.sleep(delay)
              delay = min(delay * 2, 300.0)
              continue
          delay = 1.0
          reason = connector.wait_disconnected()
          if reason in (SniTunDisconnectReason.STOPPED, SniTunDisconnectReason.LISTENER_CLOSED):
              return
          log.warning("tunnel down: %s", reason)
  ```

  :::
  ::::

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
