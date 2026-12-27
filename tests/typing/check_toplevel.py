"""Static typing checks for the top-level ``wirehawk`` API (mypy --strict, not pytest).

The client is re-exported lazily from ``wirehawk``; these lines follow the
guide's top-level examples so a user's ``mypy --strict`` accepts them.
"""

from __future__ import annotations

import wirehawk
from wirehawk import (
    URL,
    AsyncClient,
    AsyncResponse,
    ClientConfig,
    HTTPStatusError,
    Response,
    SyncClient,
    SyncResponse,
    Timeout,
)

r: SyncResponse = wirehawk.get("https://example.com/api", params={"q": "hawk"})
r.raise_for_status()
print(r.http_version, r.json())

wirehawk.post("https://example.com/items", json={"name": "x"})
wirehawk.request("PUT", "https://example.com/items/1", content=b"x")
with wirehawk.stream("GET", "https://example.com/big") as streamed:
    for chunk in streamed.iter_bytes():
        print(len(chunk))

with wirehawk.SyncClient(base_url="https://internal.example", timeout=wirehawk.Timeout(5)) as c:
    c.post("/items", json={"name": "x"})

client: SyncClient = SyncClient(config=ClientConfig(http3=False), timeout=Timeout(1.0))
SyncClient(timeout=Timeout(total=60))  # aiohttp ClientTimeout(total=60)
SyncClient(limits=wirehawk.Limits(keepalive=False))  # aiohttp TCPConnector(force_close=True)
wirehawk.post("https://example.com", content=b"x", fresh_connection=True)
wirehawk.post("https://example.com", fresh_connection="yes")  # type: ignore[arg-type]
wirehawk.Limits(keepalive="no")  # type: ignore[arg-type]
wirehawk.Limits(max_websockets=50)
wirehawk.Limits(max_websockets="50")  # type: ignore[arg-type]
websocket_limit: type[wirehawk.WebSocketError] = wirehawk.WebSocketLimitError
SyncClient(timeout=Timeout(total="60"))  # type: ignore[arg-type]
total_timeout: type[wirehawk.TimeoutException] = wirehawk.TotalTimeout
client.get("https://example.com", timeout=Timeout(connect=5, total=30))
url: URL = wirehawk.URL("https://example.com")
strict_url: URL = URL.parse("https://example.com", strict=True)
lenient_url: URL = URL.parse(strict_url)
URL.parse(strict_url, strict=True)  # type: ignore[call-overload]  # strict parsing needs the text
url_error: str | None = wirehawk.InvalidURL("bad", error="host-missing").error
version: str = wirehawk.__version__


async def main() -> None:
    result: AsyncResponse = await wirehawk.aget("https://example.com/api", params={"q": "hawk"})
    result.raise_for_status()
    async with wirehawk.astream("GET", "https://example.com/big") as response:
        await response.read()
    async with AsyncClient() as ac:
        resp: AsyncResponse = await ac.get("https://example.com")
        any_form: Response = resp
        print(any_form.status_code)
        try:
            resp.raise_for_status()
        except HTTPStatusError as exc:
            print(exc.response.status_code)
        except wirehawk.TransportError:
            pass


typo = wirehawk.nonexistent  # type: ignore[attr-defined]  # no module __getattr__ for type checkers


async def shared_pool() -> None:
    options: wirehawk.ConnectionPoolOptions = {"limits": wirehawk.Limits(max_connections=5)}
    pool = wirehawk.ConnectionPool(**options)
    try:
        with SyncClient(pool=pool) as sync:
            async with AsyncClient(pool=pool) as client:
                assert sync.is_closed == client.is_closed == pool.is_closed
    finally:
        pool.close()


def borrow_clients() -> tuple[SyncClient, AsyncClient]:
    return wirehawk.SyncClient.default(), wirehawk.AsyncClient.default()
