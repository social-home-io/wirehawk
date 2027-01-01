"""What an ASGI application is told about a request."""

from __future__ import annotations

from typing import Any, Final

from wirehawk.web import AsyncRequest, ListenerKind

__all__ = ["connection_scope"]

_VERSIONS: Final = {"HTTP/1.0": "1.0", "HTTP/1.1": "1.1", "HTTP/2": "2", "HTTP/3": "3"}
#: They have ``:authority`` in place of ``Host``, which applications know nothing of.
_WITH_AUTHORITY: Final = ("2", "3")
_MAPPED: Final = "::ffff:"  # an IPv4 client of a listener for both families


def _client(request: AsyncRequest, behind_proxy: bool) -> tuple[str, int] | None:
    """The client's address, also behind the trusted proxies of the server's config.

    Its port is 0 if only a proxy knows it. ``None`` on a Unix domain socket,
    unless a proxy there says who the client is.
    """
    peer = request.remote_address
    host = peer.host
    if host.startswith(_MAPPED) and "." in host:
        host = host[len(_MAPPED) :]
    if behind_proxy:
        client = str(request.client_ip)
        if client != host:
            return client, 0
    if request.listener.kind is ListenerKind.UNIX:
        return None
    return host, peer.port


def _server(request: AsyncRequest) -> tuple[str, int | None] | None:
    """Where the connection arrived: an address and port, or a socket file and ``None``."""
    local = request.local_address
    if local is not None:
        return local.host.removeprefix(_MAPPED) if "." in local.host else local.host, local.port
    path = request.listener.path
    return None if path is None else (path, None)


def connection_scope(request: AsyncRequest, root_path: str, prefix: str) -> dict[str, Any]:
    """The part of the scope that HTTP requests and WebSockets have in common.

    ``root_path``: what a proxy took off the path. ``prefix``: where the application is mounted.
    """
    config = request.server.config
    version = _VERSIONS[request.http_version]
    headers = request.raw_headers
    if version in _WITH_AUTHORITY and all(name != b"host" for name, _ in headers):
        headers.insert(0, (b"host", request.host.encode("latin-1")))
    return {
        "http_version": version,
        "scheme": request.public_url.scheme if config.forwarded_origin or config.public_origin else request.scheme,
        "path": root_path + request.path,
        "raw_path": (root_path + request.raw_path).encode("latin-1"),
        "query_string": request.query_string.encode("latin-1"),
        "root_path": root_path + prefix,
        "headers": headers,
        "client": _client(request, bool(config.trusted_proxies)),
        "server": _server(request),
    }
