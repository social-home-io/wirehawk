"""The command line: ``wirehawk-wsgi module:app``, or ``python -m wirehawk.wsgi module:app``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from wirehawk.exceptions import TLSError
from wirehawk.web import ExecutionConfig, ExecutionMode
from wirehawk.web._launch import add_server_options, run_command, server_config

from ._config import WSGIConfig
from ._run import run_wsgi

__all__ = ["main"]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wirehawk-wsgi",
        description="Serve a WSGI application with wirehawk.",
        epilog="Everything else, such as limits and timeouts, is set in Python: run_wsgi() and mount_wsgi().",
    )
    add_server_options(parser)
    add = parser.add_argument
    add("--script-name", default="", metavar="PATH", help="the prefix that a reverse proxy takes off the path")
    add(
        "--threads",
        type=int,
        default=0,
        metavar="N",
        help="requests that a process handles at a time; 0 is 4 more than it has CPUs, at most 32 (default: 0)",
    )
    add("--access-log", action="store_true", help="a line per request")
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Run the command line: exits with status 2 for arguments that can't be right, with 1 if the server can't start."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if not 0 <= args.threads <= 1024:
            raise ValueError("--threads must be in [0, 1024]")
        config = WSGIConfig(script_name=args.script_name)
        execution = ExecutionConfig(mode=ExecutionMode.THREADED, handler_threads=args.threads)
        settings = server_config(args, execution=execution, access_log=args.access_log)
    except (ValueError, TLSError) as exc:
        parser.error(str(exc))
    run_command(parser, args, lambda: run_wsgi(args.app, factory=args.factory, config=config, server_config=settings))


if __name__ == "__main__":
    main()
