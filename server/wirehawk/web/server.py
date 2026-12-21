"""Running an :class:`Application`: native listeners, lifecycle, signals and worker processes."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Callable, Coroutine
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk._runtime.engine import EngineProvider
from wirehawk.http import Address

from ._dispatch import AsyncDispatcher, ThreadedDispatcher
from .config import ExecutionMode, ListenConfig, ServerConfig
from .middleware import _is_async_middleware

if TYPE_CHECKING:
    from .app import Application

__all__ = ["AsyncServer", "BoundAddress", "Server", "SyncServer", "run_app"]

log = logging.getLogger("wirehawk.web")


@dataclass(frozen=True, slots=True, kw_only=True)
class BoundAddress(Address):
    """A listening address of a running server (the actual port when 0 was configured)."""

    scheme: str
    http3: bool = False

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self}"


class Server:
    """The common base of :class:`AsyncServer` and :class:`SyncServer`: serves one application.

    It holds what doesn't depend on the form: :attr:`app`, :attr:`config`,
    :attr:`addresses`, :attr:`mode`, :attr:`running`,
    :attr:`connection_count` and :meth:`request_stop`. Starting, stopping and
    serving are awaited in ``AsyncServer`` and block in ``SyncServer``, so
    they live only there. Both forms serve every :class:`ExecutionMode`. Use
    ``Server`` in annotations that accept either form; it cannot be
    instantiated itself.
    """

    def __init__(self, app: Application, config: ServerConfig | None = None) -> None:
        if type(self) is Server:
            raise TypeError(
                "Server is the common base of the two server forms; use AsyncServer (asyncio: await "
                "server.start()) or SyncServer (blocking: server.start())"
            )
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
        #: The loop of an asyncio ``_stop_event`` (request_stop() sets it from any thread).
        self._stop_loop: asyncio.AbstractEventLoop | None = None
        #: The server's own event loop thread: the lifecycle hooks of a THREADED server, and
        #: everything of an AUTO server driven by SyncServer.
        self._loop_thread: _LoopThread | None = None
        # Set by request_stop() even before serve_forever()/run() has created
        # its stop event (e.g. SIGTERM while startup hooks run).
        self._stop_requested = False
        #: A start() is in progress (it awaits or blocks before the server runs).
        self._starting = False

    @property
    def mode(self) -> ExecutionMode:
        return self.config.execution.mode

    @property
    def running(self) -> bool:
        return self._native is not None

    @property
    def connection_count(self) -> int:
        return self._native.connection_count if self._native else 0

    def request_stop(self) -> None:
        """Ask a running ``serve_forever()`` / ``run()`` to stop (thread- and signal-safe, never blocks).

        A request made while the server is still starting (or before
        ``serve_forever()`` is called) is remembered and honoured as soon as
        it starts serving; ``stop()`` and ``run()`` reset it.
        """
        self._stop_requested = True
        event = self._stop_event
        if isinstance(event, asyncio.Event) and self._stop_loop is not None:
            with contextlib.suppress(RuntimeError):  # loop closed or gone: nothing left to stop
                self._stop_loop.call_soon_threadsafe(event.set)
        elif isinstance(event, threading.Event):
            event.set()

    # ------------------------------------------------------------ validation
    def _check_app(self) -> None:
        if not len(self.app.router):
            log.warning("starting a server without routes")
        if self.mode is ExecutionMode.THREADED:
            bad = [f"{r.method} {r.path}" for r in self.app.router if r.is_async]
            if bad:
                raise TypeError(
                    f"threaded mode needs plain (non-async) handlers; async: {', '.join(bad)} "
                    "(use ExecutionMode.AUTO for async def handlers)"
                )
            if any(_is_async_middleware(mw) for mw in self.app.middlewares):
                raise TypeError(
                    "threaded mode needs blocking middlewares (SyncMiddleware or def mw(request, handler)); "
                    "AsyncMiddleware needs ExecutionMode.AUTO"
                )
        elif any(not _is_async_middleware(mw) for mw in self.app.middlewares):
            raise TypeError(
                "async mode needs async middlewares (AsyncMiddleware or async def mw(request, handler)); "
                "SyncMiddleware needs ExecutionMode.THREADED"
            )

    def _begin_start(self) -> None:
        """Claim the start (one at a time, never twice); :meth:`_end_start` releases the claim."""
        if self._native is not None or self._starting:
            raise RuntimeError("server already started")
        self._starting = True

    def _end_start(self) -> None:
        self._starting = False

    def _listen(self, native: _core.Server) -> None:
        self.addresses.clear()
        for spec in self.config.listen:
            tls = self.config.build_tls(spec)
            port = native.listen(
                spec.host,
                spec.port,
                tls.tcp,
                reuse_port=spec.reuse_port,
                backlog=spec.backlog,
                http3=spec.http3,
                quic_tls=tls.quic,
            )
            self.addresses.append(BoundAddress(spec.host, port, scheme=spec.scheme, http3=spec.http3))

    def _engine(self) -> _core.Engine:
        return EngineProvider.dedicated(self.config.execution.resolved_io_threads)

    # ------------------------------------------------------------ AUTO mode (on an event loop)
    async def _start_on_loop(self) -> None:
        """Run startup hooks, bind the listeners and start accepting (AUTO mode, on the running loop)."""
        self._check_app()
        self.app.freeze()
        executor: ThreadPoolExecutor | None = None
        workers: _core.WorkerPool | None = None
        try:
            await self.app.startup()
            loop = asyncio.get_running_loop()
            self._bridge = LoopBridge.for_loop(loop)
            threads = self.config.execution.resolved_handler_threads
            executor = self._executor = ThreadPoolExecutor(threads, thread_name_prefix="wirehawk-handler")
            workers = self._workers = _core.WorkerPool(threads)
            self._dispatcher = AsyncDispatcher(self.app, self._bridge, executor, workers)
            native = _core.Server(self._engine(), self.config.to_native(), self._dispatcher, self._bridge.native)
            self._listen(native)
            native.start()
        except BaseException:
            if executor is not None:
                executor.shutdown(wait=False)
            if workers is not None:
                workers.stop()
            # Startup hooks ran (maybe only some): give the app its shutdown/cleanup hooks too.
            await _undo_startup(self.app.shutdown, self.app.cleanup)
            raise
        self._native = native
        for addr in self.addresses:
            log.info("listening on %s%s", addr.url, " (+HTTP/3)" if addr.http3 else "")

    async def _stop_on_loop(self) -> None:
        """Graceful stop of an AUTO server, on its loop (see :meth:`AsyncServer.stop`)."""
        native, self._native = self._native, None
        if native is None:  # pragma: no cover - both callers check first (no await in between, or a lock)
            return
        assert self._bridge is not None
        loop = self._bridge.loop
        grace = self.config.timeouts.shutdown_grace
        deadline = loop.time() + grace
        fut = loop.create_future()
        native.stop(grace, self._bridge.native, fut)  # closes the listeners now
        try:
            try:
                await self.app.shutdown()
            finally:
                await fut  # connections done, or force-closed after the grace period
                if isinstance(self._dispatcher, AsyncDispatcher):
                    await self._dispatcher.drain(max(0.0, deadline - loop.time()))
                    await self._dispatcher.cancel_all(_CANCEL_WAIT)
                if self._executor is not None:
                    self._executor.shutdown(wait=False, cancel_futures=True)
                if self._workers is not None:
                    # Let queued/in-flight sync handlers finish (they hold exchanges).
                    await asyncio.to_thread(self._workers.stop)
                if self._dispatcher is not None:
                    self._dispatcher.close()
        finally:
            self._stop_requested = False
            await self.app.cleanup()

    # ------------------------------------------------------------ THREADED mode (blocking)
    def _start_threaded(self) -> None:
        """Run startup hooks, bind and start (THREADED mode; blocks).

        All lifecycle hooks of a threaded server run on one event loop (on a
        helper thread) that lives until :meth:`_stop_threaded` finished, so
        resources created by startup hooks (connection pools, tasks) are
        still usable from the shutdown and cleanup hooks.
        """
        self._check_app()
        self.app.freeze()
        hooks = self._loop_thread = _LoopThread(self.config.execution.loop_factory)
        try:
            hooks.run(self.app.startup)
            # Async on_response_prepare hooks run on the lifecycle hook loop.
            self._dispatcher = ThreadedDispatcher(self.app, hooks.loop)
            native = _core.Server(
                self._engine(),
                self.config.to_native(),
                self._dispatcher,
                None,
                self.config.execution.resolved_handler_threads,
            )
            self._listen(native)
            native.start()
        except BaseException:
            # Startup hooks ran (maybe only some): give the app its shutdown/cleanup hooks too.
            try:
                hooks.run(lambda: _undo_startup(self.app.shutdown, self.app.cleanup))
            finally:
                self._close_loop_thread()
            raise
        self._native = native
        for addr in self.addresses:
            log.info("listening on %s (threaded)", addr.url)

    def _stop_threaded(self) -> None:
        """Run shutdown hooks, stop (waiting up to ``shutdown_grace``), run cleanup hooks (THREADED mode; blocks)."""
        native, self._native = self._native, None
        if native is None:
            return
        hooks = self._loop_thread
        assert hooks is not None
        try:
            try:
                hooks.run(self.app.shutdown)
            finally:
                grace = self.config.timeouts.shutdown_grace
                if self._dispatcher is not None:
                    # Async on_response_prepare hooks (run on the hook loop for the
                    # worker threads) get the grace period, then are cancelled.
                    hooks.call_later(grace, self._dispatcher.cancel_hook_tasks)
                native.stop_sync(grace)
                if self._dispatcher is not None:
                    self._dispatcher.close()
        finally:
            self._stop_requested = False
            try:
                hooks.run(self.app.cleanup)
            finally:
                self._close_loop_thread()

    def _close_loop_thread(self) -> None:
        loop_thread, self._loop_thread = self._loop_thread, None
        if loop_thread is not None:
            loop_thread.close()


class AsyncServer(Server):
    """Serves one application from asyncio code: ``start()``, ``stop()``, ``serve_forever()`` and ``run()`` are awaited.

    ::

        server = AsyncServer(app)
        await server.start()
        ...
        await server.stop()

    In the ``AUTO`` execution mode the server runs on the calling event
    loop: lifecycle hooks and ``async def`` handlers run there, plain ``def``
    handlers on worker threads. In ``THREADED`` mode the handlers run on
    native worker threads and the lifecycle hooks on the server's own hook
    loop thread (as with :class:`SyncServer`); the blocking start and stop
    steps run in a worker thread, so the calling loop is never blocked.

    :class:`SyncServer` is the same with blocking methods.
    """

    async def start(self) -> None:
        """Run startup hooks, bind the listeners and start accepting."""
        self._begin_start()
        try:
            if self.mode is ExecutionMode.THREADED:
                await _in_thread(self._start_threaded, undo=self._stop_threaded)
            else:
                await self._start_on_loop()
        finally:
            self._end_start()

    async def stop(self) -> None:
        """Shut down gracefully.

        1. stop accepting: the listeners are closed;
        2. run the ``on_shutdown`` hooks;
        3. wait up to ``shutdown_grace`` seconds (counted from step 1) for
           in-flight requests and handlers; connections still open then are
           closed;
        4. cancel the handler tasks still running and wait for them to finish
           (sync handlers already running in worker threads cannot be
           cancelled and are waited for);
        5. run the ``on_cleanup`` hooks.

        The native server is always stopped and the cleanup hooks always run,
        even if a shutdown hook raises. Does nothing if the server is not running.
        """
        if self._native is None:
            return
        if self.mode is ExecutionMode.THREADED:
            await _in_thread(self._stop_threaded)
        else:
            await self._stop_on_loop()

    async def serve_forever(self) -> None:
        """Start (if needed) and serve until :meth:`request_stop` or cancellation, then :meth:`stop`."""
        if self._native is None:
            await self.start()
        event = asyncio.Event()
        self._stop_loop = asyncio.get_running_loop()
        self._stop_event = event
        if self._stop_requested:  # requested before the event existed
            event.set()
        try:
            await event.wait()
        finally:
            self._stop_event = None
            self._stop_loop = None
            await self.stop()

    async def run(self) -> None:
        """Serve until SIGINT/SIGTERM (or :meth:`request_stop`): :meth:`serve_forever` with signal handlers.

        The handlers are installed on the running loop where it supports them
        (the main thread, not on Windows). Worker processes
        (``WorkersConfig.processes > 1``) need the blocking entry point
        (:meth:`SyncServer.run` or :meth:`Application.run`): a process with a
        running event loop cannot fork safely, so they raise ``TypeError`` here.
        """
        if self.config.workers.processes > 1:
            raise TypeError(
                "worker processes (WorkersConfig.processes > 1) cannot be forked from a running event loop; "
                "use SyncServer(app).run() or app.run()"
            )
        self._stop_requested = False  # a fresh run: forget requests made before it
        loop = asyncio.get_running_loop()
        installed: list[signal.Signals] = []
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_stop)
                installed.append(sig)
            except (NotImplementedError, RuntimeError, ValueError):
                pass  # not the main thread, or Windows: KeyboardInterrupt cancels the caller instead
        try:
            await self.serve_forever()
        finally:
            for sig in installed:
                loop.remove_signal_handler(sig)


class SyncServer(Server):
    """Serves one application from blocking code: ``start()``, ``stop()``, ``serve_forever()`` and ``run()`` block.

    ::

        server = SyncServer(app)
        server.start()  # returns once the server accepts connections
        ...
        server.stop()

    ``SyncServer(app).run()`` (what :meth:`Application.run` does) serves
    until SIGINT/SIGTERM and forks worker processes when
    ``WorkersConfig.processes > 1``.

    In ``THREADED`` mode the handlers run on native worker threads and the
    lifecycle hooks on the server's own hook loop thread. In the ``AUTO``
    mode the server runs its own event loop on a background thread
    (``ExecutionConfig.loop_factory`` makes it): lifecycle hooks and ``async
    def`` handlers run there, plain ``def`` handlers on worker threads.

    :class:`AsyncServer` is the same with awaitable methods.
    """

    def __init__(self, app: Application, config: ServerConfig | None = None) -> None:
        super().__init__(app, config)
        #: Serializes start() and stop() calls from several threads.
        self._lifecycle = threading.Lock()

    def start(self) -> None:
        """Run startup hooks, bind the listeners and start accepting (returns once it accepts)."""
        with self._lifecycle:
            self._begin_start()
            try:
                if self.mode is ExecutionMode.THREADED:
                    self._start_threaded()
                    return
                loop_thread = self._loop_thread = _LoopThread(self.config.execution.loop_factory)
                try:
                    loop_thread.run(self._start_on_loop)
                except BaseException:
                    self._close_loop_thread()
                    raise
            finally:
                self._end_start()

    def stop(self) -> None:
        """Shut down gracefully (the steps of :meth:`AsyncServer.stop`); does nothing if not running.

        Concurrent calls from several threads stop the server once; the others
        wait for that stop to finish.
        """
        with self._lifecycle:
            if self._native is None:
                return
            if self.mode is ExecutionMode.THREADED:
                self._stop_threaded()
                return
            loop_thread = self._loop_thread
            assert loop_thread is not None
            try:
                loop_thread.run(self._stop_on_loop)
            finally:
                self._close_loop_thread()

    def serve_forever(self) -> None:
        """Start (if needed) and serve until :meth:`request_stop`, then :meth:`stop`."""
        event = threading.Event()
        self._stop_event = event
        if self._stop_requested:  # requested before the event existed
            event.set()
        try:
            if self._native is None:
                self.start()
            while not event.wait(_STOP_POLL):  # short waits keep the main thread responsive to signals
                pass
        finally:
            self._stop_event = None
            self.stop()

    def run(self) -> None:
        """Serve until SIGINT/SIGTERM (or :meth:`request_stop`): :meth:`serve_forever` with signal handlers.

        The signal handlers are installed when called from the main thread.
        Forks worker processes when ``WorkersConfig.processes > 1``.
        """
        if self.config.workers.processes > 1:
            WorkerSupervisor(self).run()
            return
        self._run_single()

    def _run_single(self) -> None:
        """One process: :meth:`serve_forever` with signal handlers (a worker process runs this)."""
        self._stop_requested = False  # a fresh blocking run: forget requests made before it
        with _SignalHandlers(self.request_stop):
            self.serve_forever()


#: How long stop() waits for cancelled handler tasks to unwind.
_CANCEL_WAIT = 5.0
#: Wake-up interval of the blocking serve_forever() loop (keeps it responsive to signals).
_STOP_POLL = 0.5


async def _in_thread(step: Callable[[], None], *, undo: Callable[[], None] | None = None) -> None:
    """Run a blocking lifecycle ``step`` in a thread without leaving it half done on cancellation.

    A cancelled caller still waits for ``step`` to finish (it cannot be
    interrupted); ``undo`` then reverses a step that succeeded, so a cancelled
    ``start()`` leaves no server running.
    """
    task = asyncio.ensure_future(asyncio.to_thread(step))
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await asyncio.wait({task})
        if undo is not None and not task.cancelled() and task.exception() is None:
            await asyncio.wait({asyncio.ensure_future(asyncio.to_thread(undo))})
        raise


async def _undo_startup(*steps: Callable[[], Coroutine[Any, Any, None]]) -> None:
    """Run shutdown/cleanup hooks after a failed start; errors are logged, not raised."""
    for step in steps:
        try:
            await step()
        except Exception:
            log.exception("error in lifecycle hooks after a failed server start")


class _LoopThread:
    """An event loop on its own thread: the lifecycle hooks of a threaded server, or a whole AUTO SyncServer.

    Async ``on_response_prepare`` hooks run there too (the worker thread
    sending the response waits for them).

    Blocking code (even a thread that runs another loop) submits hook
    coroutines with :meth:`run`; :meth:`close` cancels what the hooks left
    running, finalizes async generators and closes the loop.
    """

    __slots__ = ("_loop", "_thread")

    def __init__(self, loop_factory: Callable[[], asyncio.AbstractEventLoop] | None = None) -> None:
        self._loop = (loop_factory or asyncio.new_event_loop)()
        self._thread = threading.Thread(target=self._main, name="wirehawk-loop", daemon=True)
        self._thread.start()

    def _main(self) -> None:
        loop = self._loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_forever()
            tasks = asyncio.all_tasks(loop)
            for task in tasks:
                task.cancel()
            loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.run_until_complete(loop.shutdown_default_executor())
        finally:
            asyncio.set_event_loop(None)
            loop.close()

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        return self._loop

    def call_later(self, delay: float, callback: Callable[[], None]) -> None:
        """Call ``callback`` on the hook loop after ``delay`` seconds (thread-safe)."""
        self._loop.call_soon_threadsafe(self._loop.call_later, delay, callback)

    def run(self, hooks: Callable[[], Coroutine[Any, Any, None]]) -> None:
        """Run ``hooks()`` on the hook loop and wait for it (its exception is raised here)."""
        asyncio.run_coroutine_threadsafe(hooks(), self._loop).result()

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()


class _SignalHandlers:
    """Installs SIGINT/SIGTERM handlers in the main thread for blocking servers."""

    def __init__(self, callback: Callable[[], None]) -> None:
        self._callback = callback
        self._previous: dict[int, signal._HANDLER] = {}

    def __enter__(self) -> _SignalHandlers:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                self._previous[sig] = signal.signal(sig, lambda *_: self._callback())
        return self

    def __exit__(self, *exc: object) -> None:
        for sig, handler in self._previous.items():
            signal.signal(sig, handler)


@dataclass(slots=True)
class _SlotState:
    """Restart bookkeeping for one worker slot."""

    started: float = 0.0  # monotonic time the current worker was forked
    failures: int = 0  # consecutive exits of short-lived workers


@dataclass(slots=True)
class WorkerSupervisor:
    """Forks ``processes`` workers that share the listening ports via SO_REUSEPORT.

    Exited workers are restarted with exponential backoff (see
    :class:`~wirehawk.web.WorkersConfig`); a slot whose workers keep failing
    quickly is given up after ``max_rapid_restarts`` attempts.

    On SIGINT/SIGTERM the workers get SIGTERM; those still running
    ``shutdown_grace + WorkersConfig.kill_after`` seconds later get SIGKILL.
    """

    server: SyncServer
    config: ServerConfig = field(init=False)
    children: dict[int, int] = field(init=False, default_factory=dict)  # pid -> slot
    stopping: bool = field(init=False, default=False)
    slots: dict[int, _SlotState] = field(init=False, default_factory=dict)
    #: Injectable for tests.
    clock: Callable[[], float] = field(init=False, default=time.monotonic)
    sleep: Callable[[float], None] = field(init=False, default=time.sleep)
    #: Sends SIGKILL to the workers left after the shutdown deadline.
    killer: threading.Timer | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        if not hasattr(os, "fork"):
            raise RuntimeError("worker processes need os.fork()")
        cfg = self.server.config
        listen = tuple(replace(spec, reuse_port=True) for spec in cfg.listen)
        self.config = replace(cfg, listen=listen, workers=replace(cfg.workers, processes=1))

    def _spawn(self, slot: int) -> None:
        pid = os.fork()
        if pid == 0:  # child
            code = 0
            try:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                SyncServer(self.server.app, self.config)._run_single()
            except BaseException:
                log.exception("worker %d crashed", os.getpid())
                code = 1
            finally:
                sys.stdout.flush()
                sys.stderr.flush()
                os._exit(code)
        self.children[pid] = slot
        self.slots.setdefault(slot, _SlotState()).started = self.clock()

    def _restart_delay(self, slot: int) -> float | None:
        """Backoff before restarting ``slot``'s worker, or ``None`` to give the slot up."""
        policy = self.server.config.workers
        state = self.slots.setdefault(slot, _SlotState())
        if self.clock() - state.started > policy.restart_reset_after:
            state.failures = 0  # it ran long enough: not a crash loop
        state.failures += 1
        if state.failures >= policy.max_rapid_restarts:
            return None
        return min(policy.restart_backoff * 2 ** (state.failures - 1), policy.restart_backoff_max)

    def _backoff(self, delay: float) -> None:
        """Sleep ``delay`` seconds, waking early once a stop signal arrives."""
        end = self.clock() + delay
        while not self.stopping and (left := end - self.clock()) > 0:
            self.sleep(min(left, 0.1))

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
            if self.killer is None:
                cfg = self.server.config
                self.killer = threading.Timer(
                    cfg.timeouts.shutdown_grace + cfg.workers.kill_after, self._kill_stragglers
                )
                self.killer.daemon = True
                self.killer.start()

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
                if not self.server.config.workers.restart_on_crash:
                    continue
                delay = self._restart_delay(slot)
                if delay is None:
                    log.error(
                        "worker slot %d failed %d times in a row; not restarting it",
                        slot,
                        self.slots[slot].failures,
                    )
                    continue
                self._backoff(delay)
                if not self.stopping:
                    self._spawn(slot)
        finally:
            if self.killer is not None:
                self.killer.cancel()
            for s, h in prev.items():
                signal.signal(s, h)

    def _kill_stragglers(self) -> None:
        if self.children:
            log.warning("%d worker(s) did not stop in time; killing them", len(self.children))
            self._signal_children(signal.SIGKILL)


def run_app(app: Application, *, host: str = "127.0.0.1", port: int = 8080, config: ServerConfig | None = None) -> None:
    """Serve ``app`` until SIGINT/SIGTERM (blocking: :meth:`SyncServer.run`; pass ``config`` for full control).

    From asyncio code, ``await AsyncServer(app, config).run()`` does the same.
    """
    if config is None:
        config = replace(app.config, listen=(ListenConfig(host=host, port=port),))
    SyncServer(app, config).run()
