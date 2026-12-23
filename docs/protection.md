# Protecting a server

The [safe defaults](defaults.md) need no setup. This page covers what depends on
your deployment and application. Everything here works the same in `async def`
and `def` handlers.

(behind-a-reverse-proxy)=
## Behind a reverse proxy

A reverse proxy opens the connections, so `request.remote_address` is the
proxy's address. List your proxies in `trusted_proxies`, and
`request.client_ip` is the address of the client:

```python
from wirehawk.web import Application, AsyncRequest, Response, ServerConfig

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8", "::1"]))


@app.get("/whoami")
async def whoami(request: AsyncRequest) -> Response:
    return Response(text=str(request.client_ip))
```

| | |
| --- | --- |
| `request.remote_address` | The peer of the connection: a client or a proxy |
| `request.client_ip` | The client, as an `IPv4Address` or `IPv6Address` |
| `request.client_network` | The client to count or refuse by: an IPv4 address, or an IPv6 network of `ServerLimits.client_ipv6_prefix` bits (`/64`), since one IPv6 client can usually use any address in it |

The client comes from the `X-Forwarded-For` header, which each proxy extends
with the address it was called from:

- The header counts only if the peer is a trusted proxy. `trusted_proxies` is
  empty by default, so nobody's is believed.
- It is read from the right. The first address that is no trusted proxy is the
  client; what stands left of it is only what that client claimed. If all are
  trusted proxies, the leftmost is the client.
- An entry may carry a port (`192.0.2.1:4711`, `[2001:db8::1]:4711`), which is
  ignored. One that is no IP address ends the search, and the last trusted proxy
  found stands for the client.
- IPv4-mapped IPv6 addresses such as `::ffff:192.0.2.1` are IPv4 addresses
  here, in `trusted_proxies` as well.

With `trusted_proxies` set, the built-in [access log](logging.md) line shows
`client_ip`. Trusted proxies are also exempt from the
[limit per client](connections-per-client) on connections, which can't tell
their clients apart.

:::{warning}
Only list proxies that set or extend `X-Forwarded-For` themselves. One that
passes the header on unchanged, such as a TCP load balancer, lets every client
choose its own address. List the proxy's own address or network, not all
private networks, if others can connect from there: every host in it can name
any client, and has no limit on its connections.
:::

`X-Forwarded-Proto`, `X-Forwarded-Host` and `Forwarded` are not evaluated:
`request.scheme`, `request.secure` and `request.host` describe the connection
to the proxy.
