"""The command line: ``wirehawk-asgi module:app``, or ``python -m wirehawk.asgi module:app``."""

from __future__ import annotations

import argparse
import asyncio
import enum
from collections.abc import Callable, Sequence

from wirehawk.exceptions import TLSError
from wirehawk.web import ExecutionConfig
from wirehawk.web._launch import add_server_options, run_command, server_config

from ._config import ASGIConfig, Lifespan
from ._run import run_asgi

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
    add_server_options(parser)
    add = parser.add_argument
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
    add("--no-access-log", action="store_true", help="no line per request")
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


def main(argv: Sequence[str] | None = None) -> None:
    """Run the command line: exits with status 2 for arguments that can't be right, with 1 if the server can't start."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        config = ASGIConfig(root_path=args.root_path, lifespan=args.lifespan)
        execution = ExecutionConfig(loop_factory=_loop_factory(args.loop))
        settings = server_config(args, execution=execution, access_log=not args.no_access_log)
    except (ValueError, ImportError, TLSError) as exc:
        parser.error(str(exc))
    run_command(parser, args, lambda: run_asgi(args.app, factory=args.factory, config=config, server_config=settings))


if __name__ == "__main__":
    main()
