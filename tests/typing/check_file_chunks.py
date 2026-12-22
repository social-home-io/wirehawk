"""File chunk configuration is shared by both forms."""

from typing import assert_type

from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncServer, ServerConfig, SyncServer


def check_chunk_sizes(app: Application) -> None:
    client = ClientConfig(file_chunk_size=512 * 1024)
    assert_type(SyncClient(client), SyncClient)
    assert_type(AsyncClient(client), AsyncClient)
    assert_type(SyncClient(file_chunk_size=65536), SyncClient)
    assert_type(AsyncClient(file_chunk_size=65536), AsyncClient)
    server = ServerConfig(file_chunk_size=512 * 1024)
    assert_type(app.make_sync_server(server), SyncServer)
    assert_type(app.make_async_server(server), AsyncServer)
