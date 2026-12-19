"""Running an :class:`Application`: native listeners, lifecycle, signals and worker processes."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
import threading
from collections.abc import Callable, Coroutine
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk._runtime.engine import EngineProvider

from ._dispatch import AsyncDispatcher, ThreadedDispatcher
from .config import ExecutionMode, ListenConfig, ServerConfig
from .middleware import is_async_middleware

if TYPE_CHECKING:
    from .app import Application

__all__ = ["BoundAddress", "Server", "run_app"]

log = logging.getLogger("wirehawk.web")


@dataclass(frozen=True, slots=True)
class BoundAddress:
    scheme: str
    host: str
    port: int
    http3: bool

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


class Server:
    """Serves one application.

    Async use (inside a running loop)::

        server = Server(app)
        await server.start()
        ...
        await server.stop()

    Blocking use: ``Server(app).run()`` (handles SIGINT/SIGTERM).
    """

    def __init__(self, app: Application, config: ServerConfig | None = None) -> None:
        self.app = app
        self.config = config or app.config
        if config is not None:
            app.config = config
        self.addresses: list[BoundAddress] = []
        self._native: _core.Server | None = None
        self._bridge: LoopBridge | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._workers: _core.WorkerPool | None = None
        self._dispatcher: AsyncDispatcher | ThreadedDispatcher | None = None
        self._stop_event: asyncio.Event | threading.Event | None = None

    @property
    def mode(self) -> ExecutionMode:
        mode = self.config.execution.mode
        return ExecutionMode.ASYNC if mode is ExecutionMode.AUTO else mode

    @property
    def running(self) -> bool:
        return self._native is not None

    @property
    def connection_count(self) -> int:
        return self._native.connection_count if self._native else 0

    # ------------------------------------------------------------ validation
    def _check_app(self) -> None:
        if not len(self.app.router):
            log.warning("starting a server without routes")
        if self.mode is ExecutionMode.THREADED:
            bad = [f"{r.method} {r.path}" for r in self.app.router if r.is_async]
            if bad:
                raise TypeError(f"threaded mode needs plain (non-async) handlers; async: {', '.join(bad)}")
            if any(is_async_middleware(mw) for mw in self.app.middlewares):
                raise TypeError("threaded mode needs blocking middlewares")
        elif any(not is_async_middleware(mw) for mw in self.app.middlewares):
            raise TypeError("async mode needs async middlewares (async def mw(request, handler))")

    def _listen(self, native: _core.Server) -> None:
        self.addresses.clear()
        for spec in self.config.listen:
            tls, quic = self.config.build_tls(spec)
            port = native.listen(
                spec.host,
                spec.port,
                tls,
                reuse_port=spec.reuse_port,
                backlog=spec.backlog,
                http3=spec.http3,
                quic_tls=quic,
            )
            self.addresses.append(BoundAddress(spec.scheme, spec.host, port, spec.http3))

    def _engine(self) -> _core.Engine:
        return EngineProvider.dedicated(self.config.execution.resolved_io_threads)

    # ------------------------------------------------------------ async lifecycle
    async def start(self) -> None:
        """Run startup hooks, bind the listeners and start accepting (async/auto mode)."""
        if self._native is not None:
            raise RuntimeError("server already started")
        if self.mode is ExecutionMode.THREADED:
            raise RuntimeError("threaded mode servers use start_threaded()/run()")
        self._check_app()
        self.app.freeze()
        await self.app.startup()
        loop = asyncio.get_running_loop()
        self._bridge = LoopBridge.for_loop(loop)
        self._executor = ThreadPoolExecutor(
            self.config.execution.resolved_handler_threads, thread_name_prefix="wirehawk-handler"
        )
        self._workers = _core.WorkerPool(self.config.execution.resolved_handler_threads)
        self._dispatcher = AsyncDispatcher(self.app, self._bridge, self._executor, self._workers)
        native = _core.Server(self._engine(), self.config.to_native(), self._dispatcher, self._bridge.native)
        try:
            self._listen(native)
        except BaseException:
            self._executor.shutdown(wait=False)
            self._workers.stop()
            raise
        native.start()
        self._native = native
        for addr in self.addresses:
            log.info("listening on %s%s", addr.url, " (+HTTP/3)" if addr.http3 else "")

    async def stop(self) -> None:
        """Stop accepting, let in-flight requests finish (``shutdown_grace``), run shutdown hooks."""
        native, self._native = self._native, None
        if native is None:
            return
        assert self._bridge is not None
        grace = self.config.timeouts.shutdown_grace
        await self.app.shutdown()
        fut = self._bridge.loop.create_future()
        native.stop(grace, self._bridge.native, fut)
        await fut
        if isinstance(self._dispatcher, AsyncDispatcher):
            await self._dispatcher.drain(1.0)
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
        if self._workers is not None:
            # Let queued/in-flight sync handlers finish (they hold exchanges).
            await asyncio.to_thread(self._workers.stop)
        await self.app.cleanup()

    async def serve_forever(self) -> None:
        """Start (if needed) and serve until :meth:`request_stop` or cancellation."""
        if self._native is None:
            await self.start()
        event = asyncio.Event()
        self._stop_event = event
        try:
            await event.wait()
        finally:
            await self.stop()

    def request_stop(self) -> None:
        """Ask a running :meth:`serve_forever` / :meth:`run` to stop (thread- and signal-safe)."""
        event = self._stop_event
        if isinstance(event, asyncio.Event) and self._bridge is not None:
            self._bridge.loop.call_soon_threadsafe(event.set)
        elif isinstance(event, threading.Event):
            event.set()

    # ------------------------------------------------------------ threaded lifecycle
    def start_threaded(self) -> None:
        if self._native is not None:
            raise RuntimeError("server already started")
        self._check_app()
        self.app.freeze()
        _run_hooks(self.app.startup)
        self._dispatcher = ThreadedDispatcher(self.app)
        native = _core.Server(
            self._engine(),
            self.config.to_native(),
            self._dispatcher,
            None,
            self.config.execution.resolved_handler_threads,
        )
        self._listen(native)
        native.start()
        self._native = native
        for addr in self.addresses:
            log.info("listening on %s (threaded)", addr.url)

    def stop_threaded(self) -> None:
        native, self._native = self._native, None
        if native is None:
            return
        _run_hooks(self.app.shutdown)
        native.stop_sync(self.config.timeouts.shutdown_grace)
        _run_hooks(self.app.cleanup)

    # ------------------------------------------------------------ blocking entry point
    def run(self) -> None:
        """Serve until SIGINT/SIGTERM. Forks worker processes when ``WorkersConfig.processes > 1``."""
        if self.config.workers.processes > 1:
            WorkerSupervisor(self).run()
            return
        self.run_single()

    def run_single(self) -> None:
        if self.mode is ExecutionMode.THREADED:
            event = threading.Event()
            self._stop_event = event
            with _SignalHandlers(event.set):
                self.start_threaded()
                try:
                    while not event.wait(0.5):
                        pass
                finally:
                    self.stop_threaded()
            return
        factory = self.config.execution.loop_factory
        with asyncio.Runner(loop_factory=factory) as runner:
            runner.run(self._serve_with_signals())

    async def _serve_with_signals(self) -> None:
        loop = asyncio.get_running_loop()
        installed: list[signal.Signals] = []
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_stop)
                installed.append(sig)
            except (NotImplementedError, RuntimeError, ValueError):
                pass  # Windows: KeyboardInterrupt cancels the runner instead
        try:
            await self.start()
            await self.serve_forever()
        finally:
            for sig in installed:
                loop.remove_signal_handler(sig)


def _run_hooks(hooks: Callable[[], Coroutine[Any, Any, None]]) -> None:
    """Run async lifecycle hooks from blocking code (even if this thread has a running loop)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(hooks())
        return
    with ThreadPoolExecutor(1) as pool:
        pool.submit(lambda: asyncio.run(hooks())).result()


class _SignalHandlers:
    """Installs SIGINT/SIGTERM handlers in the main thread for blocking servers."""

    def __init__(self, callback) -> None:
        self._callback = callback
        self._previous: dict[int, object] = {}

    def __enter__(self) -> _SignalHandlers:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                self._previous[sig] = signal.signal(sig, lambda *_: self._callback())
        return self

    def __exit__(self, *exc: object) -> None:
        for sig, handler in self._previous.items():
            signal.signal(sig, handler)  # type: ignore[arg-type]


class WorkerSupervisor:
    """Forks ``processes`` workers that share the listening ports via SO_REUSEPORT."""

    def __init__(self, server: Server) -> None:
        if not hasattr(os, "fork"):
            raise RuntimeError("worker processes need os.fork()")
        self.server = server
        cfg = server.config
        listen = tuple(replace(spec, reuse_port=True) for spec in cfg.listen)
        self.config = replace(cfg, listen=listen, workers=replace(cfg.workers, processes=1))
        self.children: dict[int, int] = {}  # pid -> slot
        self.stopping = False

    def _spawn(self, slot: int) -> None:
        pid = os.fork()
        if pid == 0:  # child
            code = 0
            try:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                Server(self.server.app, self.config).run_single()
            except BaseException:
                log.exception("worker %d crashed", os.getpid())
                code = 1
            finally:
                sys.stdout.flush()
                sys.stderr.flush()
                os._exit(code)
        self.children[pid] = slot

    def _signal_children(self, sig: int) -> None:
        for pid in list(self.children):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                self.children.pop(pid, None)

    def run(self) -> None:
        def on_signal(signum: int, _frame: object) -> None:
            self.stopping = True
            self._signal_children(signal.SIGTERM)

        prev = {s: signal.signal(s, on_signal) for s in (signal.SIGINT, signal.SIGTERM)}
        try:
            for slot in range(self.server.config.workers.processes):
                self._spawn(slot)
            while self.children:
                try:
                    pid, status = os.wait()
                except ChildProcessError:
                    break
                except InterruptedError:
                    continue
                if pid not in self.children:
                    continue
                slot = self.children.pop(pid)
                if self.stopping:
                    continue
                code = os.waitstatus_to_exitcode(status)
                log.warning("worker %d exited with %d", pid, code)
                if self.server.config.workers.restart_on_crash:
                    self._spawn(slot)
        finally:
            for s, h in prev.items():
                signal.signal(s, h)  # type: ignore[arg-type]


def run_app(app: Application, *, host: str = "127.0.0.1", port: int = 8080, config: ServerConfig | None = None) -> None:
    """Serve ``app`` (convenience wrapper; pass ``config`` for full control)."""
    if config is None:
        config = replace(app.config, listen=(ListenConfig(host=host, port=port),))
    Server(app, config).run()
