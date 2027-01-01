"""The command line: ``wirehawk-asgi module:app``, or ``python -m wirehawk.asgi module:app``."""

from __future__ import annotations

import argparse
import asyncio
import enum
import logging
import os
import signal
import sys
from collections.abc import Callable, Sequence
from typing import Any

from wirehawk.exceptions import BindError, TLSError
from wirehawk.tls import TLSConfig
from wirehawk.web import (
    AccessLogConfig,
    ExecutionConfig,
    HardenedServerConfig,
    ListenConfig,
    ServerConfig,
    WorkersConfig,
)

from ._config import ASGIConfig, Lifespan
from ._run import AppImportError, AppNotFoundError, run_asgi

__all__ = ["main"]


class _Loop(enum.StrEnum):
    """The event loop of the server."""

    AUTO = "auto"
    ASYNCIO = "asyncio"
    UVLOOP = "uvloop"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wirehawk-asgi",
        description="Serve an ASGI application with wirehawk.",
        epilog="Everything else, such as limits and timeouts, is set in Python: run_asgi() and mount_asgi().",
    )
    add = parser.add_argument
    add("app", help="the application as module:name, such as shop.main:app")
    add("--factory", action="store_true", help="the name is that of a function that returns the application")
    add("--host", default="127.0.0.1", help="address to listen on (default: %(default)s)")
    add("--port", type=int, default=8000, help="port to listen on, 0 for a free one (default: %(default)s)")
    add("--tls-cert", metavar="FILE", help="certificate chain (PEM): serve HTTPS, with HTTP/2")
    add("--tls-key", metavar="FILE", help="its private key (PEM)")
    add("--http3", action="store_true", help="serve HTTP/3 as well (needs --tls-cert)")
    add("--workers", type=int, default=1, metavar="N", help="processes that share the port (default: %(default)s)")
    add(
        "--trusted-proxy",
        action="append",
        default=[],
        metavar="NETWORK",
        help="address or network of a reverse proxy whose X-Forwarded-For, -Proto and -Host are believed; repeatable",
    )
    add("--root-path", default="", metavar="PATH", help="the prefix that a reverse proxy takes off the path")
    add(
        "--lifespan",
        type=Lifespan,
        choices=list(Lifespan),
        default=Lifespan.AUTO,
        help="whether the application is told about start and stop (default: %(default)s)",
    )
    add(
        "--loop",
        type=_Loop,
        choices=list(_Loop),
        default=_Loop.AUTO,
        help="event loop; auto is uvloop if it is installed (default: %(default)s)",
    )
    add("--hardened", action="store_true", help="stricter defaults for the internet (HardenedServerConfig)")
    add("--no-access-log", action="store_true", help="no line per request")
    add("--log-level", choices=["debug", "info", "warning", "error"], default="info", help="(default: %(default)s)")
    return parser


def _loop_factory(loop: _Loop) -> Callable[[], asyncio.AbstractEventLoop] | None:
    if loop is _Loop.ASYNCIO:
        return None
    try:
        import uvloop
    except ImportError:
        if loop is _Loop.UVLOOP:
            raise
        return None
    factory: Callable[[], asyncio.AbstractEventLoop] = uvloop.new_event_loop
    return factory


def _server_config(args: argparse.Namespace) -> ServerConfig:
    if (args.tls_cert is None) is not (args.tls_key is None):
        raise ValueError("--tls-cert and --tls-key go together")
    if args.http3 and args.tls_cert is None:
        raise ValueError("--http3 needs --tls-cert and --tls-key")
    tls = None if args.tls_cert is None else TLSConfig(cert_file=args.tls_cert, key_file=args.tls_key)
    settings: dict[str, Any] = {
        "listen": [ListenConfig(host=args.host, port=args.port, tls=tls, http3=args.http3)],
        "execution": ExecutionConfig(loop_factory=_loop_factory(args.loop)),
        "workers": WorkersConfig(processes=args.workers),
        "access_log": AccessLogConfig(enabled=not args.no_access_log),
        "trusted_proxies": args.trusted_proxy,
        "forwarded_origin": bool(args.trusted_proxy),
    }
    config = HardenedServerConfig(**settings) if args.hardened else ServerConfig(**settings)
    if tls is not None:
        config.build_tls(config.listen[0])  # files that are wrong are better found here than in every worker
    return config


def main(argv: Sequence[str] | None = None) -> None:
    """Run the command line: exits with status 2 for arguments that can't be right, with 1 if the server can't start."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        config = ASGIConfig(root_path=args.root_path, lifespan=args.lifespan)
        server_config = _server_config(args)
    except (ValueError, ImportError, TLSError) as exc:
        parser.error(str(exc))
    logging.basicConfig(level=args.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if (here := os.getcwd()) not in sys.path:  # the script's own folder is there in its place
        sys.path.insert(0, here)
    try:
        run_asgi(args.app, factory=args.factory, config=config, server_config=server_config)
    except (AppImportError, AppNotFoundError, BindError, TLSError) as exc:  # others need their traceback
        sys.exit(f"{parser.prog}: {exc}")
    except KeyboardInterrupt:  # before the server has its own way to stop
        sys.exit(128 + signal.SIGINT)


if __name__ == "__main__":
    main()
