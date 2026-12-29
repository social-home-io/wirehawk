"""Static typing checks for the two client forms (mypy --strict, not pytest).

``SyncClient`` returns ``SyncResponse`` and ``AsyncClient`` returns
``AsyncResponse``; the method names are identical, the async ones are awaited
(``read()``, ``close()``) or iterated with ``async for`` (``iter_*()``).
``Client`` and ``Response`` are the common bases for annotations that accept
either form.
"""

from __future__ import annotations

from collections.abc import AsyncIterable, Mapping
from os import PathLike
from pathlib import Path
from typing import BinaryIO, assert_type

from wirehawk import ConnectionPool
from wirehawk.client import (
    AsyncClient,
    AsyncResponse,
    AsyncWebSocket,
    Auth,
    Client,
    ClientConfig,
    FunctionAuth,
    HTTPStatusError,
    Request,
    Response,
    SyncClient,
    SyncResponse,
    SyncWebSocket,
)
from wirehawk.client.auth import AuthFlow
from wirehawk.http import SetCookie


def status_of(response: Response) -> int:
    """Accepts either form."""
    assert_type(response.reason_phrase, str)
    assert_type(response.cookies, Mapping[str, SetCookie])
    response.raise_for_status()
    return response.status_code


def base_url_of(client: Client) -> str | None:
    """Accepts either form."""
    return str(client.base_url) if client.base_url is not None else None


class TokenRefresh(Auth):
    """A custom auth flow serves both forms: it receives the common Response base."""

    def auth_flow(self, request: Request) -> AuthFlow:
        response = yield request
        assert_type(response, Response)
        if response.status_code == 401:
            request.headers["Authorization"] = "Bearer new"
            yield request


def sign(request: Request) -> Request:
    return request


async def sign_async(request: Request) -> Request:
    return request


async def sign_wrong(request: Request) -> str:
    return "token"


SyncClient(auth=sign)
AsyncClient(auth=sign)
AsyncClient(auth=sign_async)
AsyncClient(auth=sign_wrong)  # type: ignore[arg-type]
FunctionAuth(sign_async)


def sync_form(file: BinaryIO) -> None:
    with SyncClient(auth=TokenRefresh()) as client:
        base_url_of(client)
        r = client.get("https://example.com")
        assert_type(r, SyncResponse)
        assert_type(client.post("https://example.com", content=file), SyncResponse)
        assert_type(client.post("https://example.com", content=iter([b"data"])), SyncResponse)
        assert_type(client.post("https://example.com", json={}), SyncResponse)
        assert_type(client.request("GET", "https://example.com"), SyncResponse)
        assert_type(client.send(client.build_request("GET", "https://example.com")), SyncResponse)
        assert_type(r.raise_for_status(), SyncResponse)
        assert_type(r.history, list[SyncResponse])
        assert_type(r.read(), bytes)
        status_of(r)
        with client.stream("GET", "https://example.com") as s:
            assert_type(s, SyncResponse)
            for chunk in s.iter_bytes():
                assert_type(chunk, bytes)
            for text in s.iter_text():
                assert_type(text, str)
            for line in s.iter_lines():
                assert_type(line, str)
            s.close()
        with client.get("https://example.com") as ctx:
            assert_type(ctx, SyncResponse)
        try:
            r.raise_for_status()
        except HTTPStatusError as exc:
            assert_type(exc.response, Response)
            if isinstance(exc.response, SyncResponse):
                exc.response.read()
        client.close()


async def async_form(source: AsyncIterable[bytes], file: BinaryIO) -> None:
    async with AsyncClient(auth=TokenRefresh()) as client:
        base_url_of(client)
        r = await client.get("https://example.com")
        assert_type(r, AsyncResponse)
        assert_type(await client.post("https://example.com", content=file), AsyncResponse)
        assert_type(await client.post("https://example.com", content=source), AsyncResponse)
        assert_type(await client.post("https://example.com", json={}), AsyncResponse)
        assert_type(await client.request("GET", "https://example.com"), AsyncResponse)
        assert_type(await client.send(client.build_request("GET", "https://example.com")), AsyncResponse)
        assert_type(r.raise_for_status(), AsyncResponse)
        assert_type(r.history, list[AsyncResponse])
        assert_type(await r.read(), bytes)
        status_of(r)
        async with client.stream("GET", "https://example.com") as s:
            assert_type(s, AsyncResponse)
            async for chunk in s.iter_bytes():
                assert_type(chunk, bytes)
            async for text in s.iter_text():
                assert_type(text, str)
            async for line in s.iter_lines():
                assert_type(line, str)
            await s.close()
        async with await client.get("https://example.com") as ctx:
            assert_type(ctx, AsyncResponse)
        await client.close()


def misuse(async_response: AsyncResponse) -> None:
    for _chunk in async_response.iter_bytes():  # type: ignore[attr-defined]
        pass
    with async_response:  # type: ignore[attr-defined]
        pass


async def async_misuse(sync_response: SyncResponse) -> None:
    async for _chunk in sync_response.iter_bytes():  # type: ignore[attr-defined]
        pass


def verify_option(ca: Path) -> None:
    """``verify=`` is a bool or the path of a CA file."""
    for value in (True, "ca.pem", ca):
        SyncClient(verify=value)
        AsyncClient(verify=value)
        ConnectionPool(verify=value)
    SyncClient(verify=None)  # type: ignore[arg-type]
    AsyncClient(verify=b"ca.pem")  # type: ignore[arg-type]
    ConnectionPool(verify=1.5)  # type: ignore[arg-type]


async def unix_path_option(socket_file: Path) -> None:
    """``unix_path=`` is a ``str`` or a path object, the same for both forms, the pool and the configuration."""
    for path in ("/run/supervisor/api.sock", socket_file):
        SyncClient(unix_path=path)
        AsyncClient(unix_path=path)
        ConnectionPool(unix_path=path)
        assert_type(ClientConfig(unix_path=path).unix_path, str | PathLike[str] | None)
    pool = ConnectionPool(unix_path=socket_file)
    with SyncClient(pool=pool) as sync_client:
        assert_type(sync_client.get("http://supervisor/info"), SyncResponse)
        assert_type(sync_client.websocket("ws://supervisor/logs"), SyncWebSocket)
    async with AsyncClient(pool=pool) as async_client:
        assert_type(await async_client.get("http://supervisor/info"), AsyncResponse)
        assert_type(await async_client.websocket("ws://supervisor/logs"), AsyncWebSocket)
    SyncClient(unix_path=None)
    SyncClient(unix_path=b"/run/api.sock")  # type: ignore[arg-type]
    AsyncClient(unix_path=7)  # type: ignore[arg-type]
    ConnectionPool(unix_path=["/run/api.sock"])  # type: ignore[arg-type]
    ClientConfig(unix_path=b"/run/api.sock")  # type: ignore[arg-type]
