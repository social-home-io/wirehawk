# Protecting a server

The [safe defaults](defaults.md) need no setup. This page covers what depends on
your deployment and application. Everything here works the same in `async def`
and `def` handlers.

To let pages of other sites read responses, see [CORS](cors.md). It is no
protection against [forged requests](cors-and-csrf).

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
  trusted proxies, the leftmost is the client, unless `proxy_hops` (below) ends
  the search before.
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

If you can't name the proxies exactly, for example because their addresses
change in a container network, say with `proxy_hops` how many there are:

```python
config = ServerConfig(trusted_proxies=["127.0.0.0/8", "172.16.0.0/12"], proxy_hops=1)
```

At most that many entries are read, and the last of them is the client, whatever
network it is in. Without the bound, a client that reaches the proxy from one of
these networks, for example through Docker's NAT, is taken for another proxy, and
the address it wrote into the header itself for the client. Set the exact
number: with a higher one that can still happen, with a lower one `client_ip`
is a proxy's address. The peer still has to be in `trusted_proxies`, and a host
in there that reaches the server directly can still name any client.

`X-Forwarded-Proto`, `X-Forwarded-Host` and `Forwarded` are not evaluated:
`request.scheme`, `request.secure` and `request.host` describe the connection
to the proxy.

(rate-limits)=
## Limiting attempts

`RateLimiter(limit, window)` allows `limit` hits per key in any `window`
seconds. The key is whatever you count by: the client, a user name, an API key.

- `hit(key)` counts an attempt and returns 0, or returns the seconds to wait and counts nothing.
- `retry_after(key)` returns the same without counting.
- `refund(key)` takes the newest hit back, and `reset(key)` all of them.

`hit()` and `retry_after()` take a `limit` that replaces the limiter's for that
call. Use it for a limit that changes, such as the share of one node in a cluster
(`logins.hit(client, limit=max(1, 100 // nodes))`): the hits counted before stay.

For a login, count every attempt *before* the password check and take it back
if the password was right. Then only failures add up, and many guesses sent at
once can't all pass while the first is still being checked:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import math

from wirehawk.web import (
    Application,
    AsyncRequest,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    RateLimiter,
    Response,
    ServerConfig,
)

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8"]))
by_client = RateLimiter(20, 15 * 60)
by_user = RateLimiter(5, 15 * 60)


@app.post("/login")
async def login(request: AsyncRequest) -> Response:
    client = request.client_network
    if wait := by_client.hit(client):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    form = await request.post()
    user = str(form.get("user", ""))[:200].casefold()
    if wait := by_user.hit(user):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    if not await check_password(user, form.get("password")):
        raise HTTPUnauthorized()
    by_client.refund(client)
    by_user.reset(user)
    return Response(text="welcome")
```

:::

:::{tab-item} Sync
:sync: sync

```python
import math

from wirehawk.web import (
    Application,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    RateLimiter,
    Response,
    ServerConfig,
    SyncRequest,
)

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8"]))
by_client = RateLimiter(20, 15 * 60)
by_user = RateLimiter(5, 15 * 60)


@app.post("/login")
def login(request: SyncRequest) -> Response:
    client = request.client_network
    if wait := by_client.hit(client):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    form = request.post()
    user = str(form.get("user", ""))[:200].casefold()
    if wait := by_user.hit(user):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    if not check_password(user, form.get("password")):
        raise HTTPUnauthorized()
    by_client.refund(client)
    by_user.reset(user)
    return Response(text="welcome")
```

:::
::::

- Use `request.client_network` as the key, not `client_ip`: an IPv6 client can
  switch between more addresses than you can count.
- Behind a proxy that is not in [`trusted_proxies`](behind-a-reverse-proxy), all
  clients share one key and lock each other out.
- A limit per user name stops guesses from many addresses. It also lets anyone
  lock that user out for the window, so keep it short.
- The limiter stores up to `limit` timestamps (8 bytes each) for each of up to `max_keys` keys
  (50,000). Beyond that it forgets the key hit longest ago; keys that have
  reached their limit go only when no others are left. Set `max_keys` above the
  number of keys an attacker can create in a window: with more, the hits of a
  key below its limit can be pushed out. In the example, the limit per client
  bounds how many user names one client can add. Keep keys short.
- If all keys have reached their limit, the one hit longest ago is forgotten, and
  a lockout can end early. With `when_full="refuse"` it never does: `hit()`
  refuses *new* keys instead, and returns the seconds until the first of the
  others may pass again. That protects a key only once it has reached its limit,
  so `max_keys` matters as before. While an attacker keeps the limiter full, that locks out everyone
  who isn't in it yet, so choose it where guessing is the greater danger.

(bans)=
## Banning clients

A `BanList` refuses clients on every route for a while, as fail2ban does. The
application reports failures with `strike()`, and `AsyncBanMiddleware`, or
`SyncBanMiddleware` in the `THREADED` mode, answers banned clients with 403.
Put it first in `middlewares`.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncBanMiddleware, AsyncRequest, BanList, ServerConfig

bans = BanList(strikes=30, window=3600, duration=6 * 3600)
app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    middlewares=[AsyncBanMiddleware(bans)],
)


async def wrong_password(request: AsyncRequest) -> None:
    if bans.strike(request.client_network):
        await notify_admin(f"banned {request.client_network}")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, BanList, ServerConfig, SyncBanMiddleware, SyncRequest

bans = BanList(strikes=30, window=3600, duration=6 * 3600)
app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    middlewares=[SyncBanMiddleware(bans)],
)


def wrong_password(request: SyncRequest) -> None:
    if bans.strike(request.client_network):
        notify_admin(f"banned {request.client_network}")
```

:::
::::

| | |
| --- | --- |
| `strike(client)` | Records a failure. `strikes` of them in `window` seconds ban the client for `duration` seconds. Returns `True` for the one that did: the moment to log or notify. |
| `ban(client, duration)`, `unban(client)` | For a client or a network such as `"198.51.100.0/24"`. `math.inf` bans until `unban()`, which also forgets the strikes. |
| `is_banned(client)` | Also true for a part of a banned network |
| `active()` | The bans with the seconds left of each |

A ban hits everyone behind the address, such as a household or a company. A rate limit
on logins stops guessing just as well and only affects logins, so prefer it, and
set `strikes` well above what people reach by mistake.

Strike `request.client_network`, not `client_ip`: an IPv6 client could spread its
strikes over many addresses. Don't clear strikes when a login succeeds, or
anyone with an account can do so between guesses at others.

Clients in `exempt` are never banned. By default that is the machine itself:
without `trusted_proxies`, a reverse proxy on it stands for all clients. An
exempt address also protects the network around it from strikes, for IPv6 its
whole `client_network`. The middlewares never refuse a proxy in
`trusted_proxies`, which stands for the clients it doesn't name, even if strikes
put it on the list. That goes for every address in there, also with
[`proxy_hops`](behind-a-reverse-proxy): it can be a gateway that many clients
share. Use a rate limit for clients in these networks.

:::{warning}
A proxy on another host or in another container has to be in
[`trusted_proxies`](behind-a-reverse-proxy). Otherwise all clients have its
address, and a few wrong passwords from one of them ban everybody.
:::

A ban refuses new requests; WebSockets and responses under way continue. Errors
the server answers itself never reach the middleware.

:::{note}
`RateLimiter` and `BanList` live in the memory of one process. With several
[worker processes](server.md) each one counts for itself, and a restart
forgets everything. Their methods never block, and async and blocking handlers
can share an instance.

Bans can [survive a restart](storing-bans), and workers can
[share limits](shared-limits) through a database.
:::

(storing-bans)=
## Keeping bans over a restart

By default nothing is stored. To keep the bans of a `BanList`, write a store for
your database and give both to `AsyncBanPersistence` or `SyncBanPersistence`:

::::{tab-set}

:::{tab-item} Async
:sync: async

With Redis (`pip install redis`), in a sorted set with the end of each ban as the score:

```python
import time
from ipaddress import IPv4Network, IPv6Network

from redis.asyncio import Redis
from wirehawk.web import Application, AsyncBanMiddleware, AsyncBanPersistence, AsyncBanStore, BanList


class RedisBans(AsyncBanStore):
    def __init__(self, redis: Redis) -> None:
        self.redis = redis  # with decode_responses=True

    async def load(self) -> list[tuple[str, float]]:
        await self.redis.zremrangebyscore("bans", "-inf", time.time())
        return await self.redis.zrange("bans", 0, -1, withscores=True)

    async def save(self, network: IPv4Network | IPv6Network, expires_at: float) -> None:
        await self.redis.zadd("bans", {str(network): expires_at})

    async def delete(self, network: IPv4Network | IPv6Network) -> None:
        await self.redis.zrem("bans", str(network))


redis = Redis(decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
bans = BanList(strikes=30)
persistence = AsyncBanPersistence(bans, RedisBans(redis))


async def load_bans(app: Application) -> None:
    await persistence.start()


async def save_bans(app: Application) -> None:
    await persistence.stop()
    await redis.aclose()


app = Application(middlewares=[AsyncBanMiddleware(bans)])
app.on_startup.append(load_bans)
app.on_cleanup.append(save_bans)
```

:::

:::{tab-item} Sync
:sync: sync

With SQLite. The methods run in different threads, so each call opens its own connection:

```python
import sqlite3
import time
from contextlib import closing
from ipaddress import IPv4Network, IPv6Network

from wirehawk.web import Application, BanList, SyncBanMiddleware, SyncBanPersistence, SyncBanStore


class SQLiteBans(SyncBanStore):
    def __init__(self, path: str) -> None:
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS bans (network TEXT PRIMARY KEY, expires_at REAL NOT NULL)")

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=2)

    def load(self) -> list[tuple[str, float]]:
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM bans WHERE expires_at <= ?", (time.time(),))
            return db.execute("SELECT network, expires_at FROM bans").fetchall()

    def save(self, network: IPv4Network | IPv6Network, expires_at: float) -> None:
        with closing(self.connect()) as db, db:
            db.execute("INSERT OR REPLACE INTO bans VALUES (?, ?)", (str(network), expires_at))

    def delete(self, network: IPv4Network | IPv6Network) -> None:
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM bans WHERE network = ?", (str(network),))


bans = BanList(strikes=30)
persistence = SyncBanPersistence(bans, SQLiteBans("bans.db"))


def load_bans(app: Application) -> None:
    persistence.start()


def save_bans(app: Application) -> None:
    persistence.stop()


app = Application(middlewares=[SyncBanMiddleware(bans)])
app.on_startup.append(load_bans)
app.on_cleanup.append(save_bans)
```

:::
::::

`strike()`, `ban()`, `unban()` and `is_banned()` stay as they are and never wait for
the store: a task (async) or a thread (sync) writes the changes afterwards. Pick the form that
fits your database driver, not the handlers. Both work in either execution
mode, and `SyncBanPersistence` doesn't block the event loop while the server runs, only
in its own `start()` and `stop()`.

| Store method | |
| --- | --- |
| `load()` | Returns all bans as pairs of network and `expires_at`. Called by `start()`. Expired bans are ignored, and entries that make no sense are skipped with a warning. |
| `save(network, expires_at)` | Adds a ban, or replaces the one of the same network |
| `delete(network)` | Removes a ban. Called for every `unban()`, also if this process doesn't know the ban. |

`expires_at` is an absolute time, in seconds since the epoch as from `time.time()`, or
`math.inf` for a ban without an end. A ban therefore also runs on while the server is
down. It needs a clock that is right when the server starts: on a device without a
battery-backed clock, start the server after the time is synchronized.

- Nothing is called when a ban expires. Remove expired entries yourself, as
  `load()` does above.
- Strikes and the hits of a `RateLimiter` are not stored.
- If `load()` fails, so does `start()`, and with it the start of the server.
  To serve without the stored bans instead, catch the exception in the hook, and call
  `start()` again later: until it succeeds, nothing is written.
- If a write fails, the ban still applies in this process. The error is logged once
  to `wirehawk.web`, and the write is repeated, after 1 second at first and up to 60
  later. `persistence.unsaved` is the number of changes the store doesn't have yet,
  for a health check.
- `stop()` writes the rest and gives up after `timeout` (5) seconds. Changes that are not
  written by then, or when the process is killed, are lost. Give your driver a timeout as
  well: a blocking call that hangs can't be cancelled.
- Changes made before `start()`, such as `bans.ban("198.51.100.0/24", math.inf)`
  while the application is built, take precedence over stored ones and are saved.

Worker processes can use the same store: each loads all bans when it starts, and the last
write for a network wins. This is not a live exchange. A ban or an unban reaches the
other workers only when they restart.

(shared-limits)=
## Sharing limits between workers

With several [worker processes](server.md) or hosts, each `RateLimiter` counts for itself,
so a client gets up to `limit` attempts from each. A `BanStore` doesn't change that, and
is the wrong place for counters: it is written afterwards, while a limit has to be
decided before the attempt. Choose one of these:

- Divide the limit: `RateLimiter(max(1, limit // workers), window)`. It needs no other
  service. Connections aren't spread evenly, so a client may be refused before it has
  used up the whole limit.
- Limit in the reverse proxy, if it sees all requests.
- Count in a shared database, in one *atomic* step that both counts and decides. If you read the
  count, compare it and then write, parallel attempts all read the same number and all pass.

Redis runs a script atomically. This one counts in fixed windows and returns the
milliseconds to wait, 0 for an attempt that may go on:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import math

from redis.asyncio import Redis
from wirehawk.web import Application, AsyncRequest, HTTPTooManyRequests, Response

HIT = """
local hits = redis.call('INCR', KEYS[1])
if hits == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
if hits <= tonumber(ARGV[1]) then return 0 end
return math.max(1, redis.call('PTTL', KEYS[1]))
"""

redis = Redis(socket_timeout=2, socket_connect_timeout=2)
hit = redis.register_script(HIT)
app = Application()


@app.post("/login")
async def login(request: AsyncRequest) -> Response:
    key = f"login:{request.client_network}"
    if wait := await hit(keys=[key], args=[20, 15 * 60 * 1000]):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait / 1000))})
    ...
    return Response(text="welcome")
```

:::

:::{tab-item} Sync
:sync: sync

```python
import math

from redis import Redis
from wirehawk.web import Application, HTTPTooManyRequests, Response, SyncRequest

HIT = """
local hits = redis.call('INCR', KEYS[1])
if hits == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
if hits <= tonumber(ARGV[1]) then return 0 end
return math.max(1, redis.call('PTTL', KEYS[1]))
"""

redis = Redis(socket_timeout=2, socket_connect_timeout=2)
hit = redis.register_script(HIT)
app = Application()


@app.post("/login")
def login(request: SyncRequest) -> Response:
    key = f"login:{request.client_network}"
    if wait := hit(keys=[key], args=[20, 15 * 60 * 1000]):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait / 1000))})
    ...
    return Response(text="welcome")
```

:::
::::

- A fixed window lets up to twice the limit pass around its end. `RateLimiter`
  counts in a sliding window and doesn't.
- Every attempt counts here, also one that succeeds. To take one back, use a script as
  well: a plain `DECR` could create the key again after its window, without an end.
- Decide what happens when the database doesn't answer. An exception refuses the
  login with a 500. To let logins go on instead, catch it and ask a `RateLimiter` of the process.
