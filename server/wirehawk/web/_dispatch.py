"""Request dispatch: the hot path from a native exchange to a handler and back."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import logging
import re
import threading
import time
import traceback
import weakref
from collections.abc import Awaitable, Callable
from concurrent.futures import Executor, Future
from typing import TYPE_CHECKING, Any, NoReturn, cast

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.json import default_codec
from wirehawk.websocket import AsyncWebSocket, CloseCode, SyncWebSocket

from ._channel import AsyncChannel, Cancellable, SyncChannel
from ._error_log import ERROR_INTERVAL, _ErrorRateLimit
from ._forwarded import RawAddress, forwarding_error, scan_client
from ._gateway import GatewayCall
from ._networks import FixedNetworks
from ._prepare import HookCancelled, ResponsePrepare
from ._report_only import ReportOnly
from ._running import RunningRequests
from .access_log import access_log_args
from .auth import AuthConfig, AuthPolicy, CheckedNetworks, NetworkList
from .config import ClientDisconnect, SecurityPolicy
from .context import call_with_request, enter_request, request_scope, take_over
from .cors import cors_policy, requested_method
from .cross_site import CrossSite
from .exceptions import (
    HTTPException,
    HTTPForbidden,
    HTTPMethodNotAllowed,
    HTTPNotFound,
    HTTPRequestEntityTooLarge,
    HTTPRequestTimeout,
    HTTPServiceUnavailable,
    HTTPTooManyRequests,
)
from .login import BanScope
from .plain_http import PlainHTTP, PlainHTTPOption, ToHTTPS
from .rate_limit import Limits, RateLimit, Tiered, count
from .refusals import RefusalReason
from .request import AsyncRequest, Request, SyncRequest, _routing_path, _target_parts
from .response import Response, StreamResponse, request_json_codec
from .routing import (
    AsyncRouteHandler,
    BodyDelivery,
    DefaultLimit,
    MatchInfo,
    Route,
    RouteMatch,
    SyncRouteHandler,
    _RouteTable,
)
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import _bars
from .view import AsyncView, SyncView, View, _serving_method
from .websocket import WebSocketHandshake

if TYPE_CHECKING:
    from ._gateway import Gateway
    from ._reports import Reports
    from .app import Application
    from .config import ServerConfig
    from .server import Server
    from .signed_links import SignedLinks

__all__ = ["AsyncDispatcher", "ThreadedDispatcher"]

log = logging.getLogger("wirehawk.web")

_COMPLETE = BodyDelivery.COMPLETE

#: ``dispatcher``: the dispatcher whose plain handler this thread runs (a server's stop() must not wait there).
_handler_thread = threading.local()

#: What ServerConfig.strict_paths refuses in a raw path: separators inside a segment, empty and dot segments.
_AMBIGUOUS_PATH = re.compile(r"//|\\|%2[Ff]|%5[Cc]|/(?:\.|%2[Ee]){1,2}(?:/|\Z)")


def _consists_of(exc: BaseException, matches: Callable[[BaseException], bool]) -> bool:
    """Whether ``exc`` matches or is an exception group that holds only matching errors."""
    if isinstance(exc, ExceptionGroup):
        return exc.split(matches)[1] is None
    return matches(exc)


class _DispatchBase:
    """Shared error handling, compression and access logging."""

    def __init__(
        self, app: Application, loop: asyncio.AbstractEventLoop | None, config: ServerConfig | None = None
    ) -> None:
        #: Handler tasks (async mode) and async on_response_prepare hooks run for worker threads.
        self.tasks: set[asyncio.Task[None]] = set()
        self.app = app
        #: That of the server. The application has the config of the last server made for it.
        self.config = app.config if config is None else config
        self.cancels = self.config.client_disconnect is ClientDisconnect.CANCEL
        self.router = app.router
        self.strict_paths = self.config.strict_paths
        self.strict_forwarded = self.config.strict_forwarded
        #: Whether refusal() can refuse any request.
        self.strict = self.strict_paths or self.strict_forwarded
        #: By reason: one kind of failure must not hide another. forwarding_error() has only a few.
        self.forwarding_errors: dict[str, _ErrorRateLimit] = {}
        #: ServerConfig.json for json_response(); None for the default codec (nothing to set per request).
        self.codec = self.config.json if self.config.json is not default_codec else None
        #: on_response_prepare hooks + compression, run by the responses right before their head
        #: is sent; None (no per-response cost) when there are neither.
        self.prepare = ResponsePrepare.install(app, self.config, loop, self.tasks)
        #: 404/405 without middlewares go through a task only when hooks may change them.
        self.hooked = self.prepare is not None and bool(self.prepare.hooks)
        #: Whether the application has a CORS config. Without one, only the routes of the request's
        #: table can make it a preflight to answer (``_RouteTable.cors``).
        self.cors = app.cors is not None
        self.auth = app.auth
        #: The rate limits of the routes that have no ``rate_limit`` of their own.
        self.limits = app._limits
        #: Of the routes that have none of their own.
        self.networks = app.networks
        self.plain_http = app.plain_http
        self.to_https = ToHTTPS(self.config)
        self.unlisted_proxies = _ErrorRateLimit(ERROR_INTERVAL)
        protection = app.login_protection
        #: The bans to refuse every request by (BanScope.APPLICATION); None: nothing to check per request.
        self.bans = protection.bans if protection is not None and protection.ban_scope is BanScope.APPLICATION else None
        self.cross_site = app.cross_site
        #: ServerLimits.max_requests_per_client; None: no limit, nothing to count per request.
        self.running = RunningRequests(self.config) if self.config.limits.max_requests_per_client else None
        #: The policies of ServerConfig.report_only, which the two above then don't have; None: all are enforced.
        self.report_only: ReportOnly | None = None
        if policies := self.config.report_only:
            self.report_only = ReportOnly(self.config, self.cross_site, self.running)
            if SecurityPolicy.CROSS_SITE in policies:
                self.cross_site = None
            if SecurityPolicy.MAX_REQUESTS_PER_CLIENT in policies:
                self.running = None
        #: The places of ServerLimits.max_websockets; None: no limit, nothing to look at per request.
        self.websockets: _core.WebSocketLimit | None = None
        #: Whether requests above a rate limit are served and reported.
        self.reports_limits = SecurityPolicy.RATE_LIMIT in self.config.report_only
        #: Whether bans, networks, plain_http, the cross-site check or one of these limits can refuse or
        #: report any request. Without, only a route's own options can (``_RouteTable.bars``).
        checks = (self.bans, self.networks, self.cross_site, self.running, self.report_only)
        self.bars = (
            any(x is not None for x in checks)
            or self.config.limits.max_websockets > 0
            or self.plain_http is not PlainHTTP.ALLOW
        )
        #: Paths that count towards a ban where no route matches; None: nothing to look up.
        self.decoys = app._decoys
        self.request_context = app.request_context
        #: Of this server, if the application asked for any. Set by the server.
        self.reports: Reports | None = None
        #: For Request.server. Set by the server; weak, as that holds this.
        self.server: weakref.ref[Server] | None = None
        access = self.config.access_log
        #: None when the access log is disabled: log_access() is then a single check.
        self.access_log = logging.getLogger(access.logger) if access.enabled else None
        self.access_level = access.level
        self.access_formatter = access.formatter
        self.formatter_errors = _ErrorRateLimit(ERROR_INTERVAL)
        #: Whether nothing here looks at each request or response, so that one for a gateway can go straight to it.
        self.plain = not (
            app.middlewares
            or self.strict
            or self.cors
            or self.bars
            or self.cancels
            or self.request_context
            or self.prepare is not None
            or self.codec is not None
            or self.auth is not None
            or self.limits is not None
            or self.access_log is not None
            or self.config.security_headers is not None
        )
        #: Whether the connection tells who the client is and where it wants to go, and no proxy or setting does.
        self.direct_clients = not (self.config._trusted or self.config.public_origin or self.config.forwarded_origin)

    def make_request(self, channel: SyncChannel, route: Route) -> SyncRequest:
        """The request of a :class:`GatewayCall`."""
        request = SyncRequest(channel, self.app, MatchInfo())
        request._config, request._prepare, request._server = self.config, self.prepare, self.server
        params = route.match(request._routing_path())
        request.match_info._set(RouteMatch(route, params or {}))
        return request

    def gateway_route(self, table: _RouteTable, target: str) -> Route | None:
        """The route that :meth:`call_gateway` can serve, if :attr:`plain`; ``None``: everything else, as usual."""
        if table.cors or table.bars or self.reports is not None:
            return None
        route = table.sole_gateway
        if route is not None and target.startswith("/") and "%0" not in target:  # "%0A": no route matches it
            return route
        path = target.partition("?")[0]
        return table.gateway(path if "%" not in path and path.isascii() else _split_target(target)[0])

    def call_gateway(self, ex: _core.Exchange, route: Route) -> None:
        """Serve a request in this worker thread. ``route``: that of :meth:`gateway_route`."""
        _handler_thread.dispatcher = self
        if route._limited:
            _apply_options(ex, route)
        call = GatewayCall(self, ex, route)
        response: StreamResponse | None = None
        try:
            response = cast("Gateway", route._gateway).answer(call)
            if (request := call._request) is None:
                if response is None and ex.response_claimed:
                    return  # it was sent
                request = call.request
            if not request._channel.aborted:
                response = self.finalize(request, response)
                if response is not None and (
                    request._channel.response is not response or not request._channel.finished
                ):
                    response._send_sync(request)
        except Exception as exc:
            if call.sent:  # as a whole: the client gets all of it, whatever came after
                log.error("Error handling %s %s after its response", ex.method, route._label, exc_info=exc)
                return
            request = call.request
            response = _fail_sync(self, request, exc, 0.0)
        except BaseException:
            if not call.sent:
                _abort(call.request)
            raise
        self.log_access(request, response, 0.0)

    def set_websockets(self, websockets: _core.WebSocketLimit) -> None:
        """What counts the server's WebSockets. Before it starts."""
        if self.config.limits.max_websockets:
            self.websockets = websockets

    def refusal(self, request: Request) -> Response | None:
        """The answer to a request that no middleware or handler may see; ``None``: go on.

        ``ServerConfig.strict_forwarded`` (400) and ``ServerConfig.strict_paths`` (404).
        """
        if self.strict_forwarded and (reason := self.forwarding_error(request)) is not None:
            if self.reports is not None and self.reports.refusals is not None:
                # The peer: what the headers say about the client is what was refused.
                self.reports.refusals.count(RefusalReason.FORWARDING_HEADERS, request._channel.exchange.remote[0])
            return Response(status=400, text=f"400: {reason}")
        if self.strict_paths and _AMBIGUOUS_PATH.search(request.raw_path) is not None:
            if self.reports is not None and self.reports.refusals is not None:
                self.reports.refusals.count(RefusalReason.AMBIGUOUS_PATH, str(request.client_ip))
            return self.no_route(request, frozenset())
        return None

    def forwarding_error(self, request: Request) -> str | None:
        """Why ``ServerConfig.strict_forwarded`` refuses the request, which is also logged."""
        config = self.config
        peer = request._channel.exchange.remote[0]
        reason = forwarding_error(peer, request.headers, config._trusted, config.proxy_hops, config.forwarded_origin)
        if reason is None:
            return None
        limit = self.forwarding_errors.get(reason)
        if limit is None:
            limit = self.forwarding_errors.setdefault(reason, _ErrorRateLimit(ERROR_INTERVAL))
        suppressed = limit.due()
        if suppressed is not None:
            more = f" ({suppressed} more suppressed)" if suppressed else ""
            # Nothing the client chose: header fields can hold addresses and secrets.
            log.warning("Refused a request from %s (strict_forwarded): %s%s", peer, reason, more)
        return reason

    def error_response(self, request: Request, exc: BaseException) -> Response:
        # Returned exceptions and automatic 404/405 responses enter through
        # the normal send path. A hook rejecting one gets the same single
        # fallback as a hook rejecting a raised HTTP exception.
        state = request._channel.prepare_state
        if state is not None:
            page = state[0]
            if isinstance(page, Response) and page._from_http_exception and page._hooks_failed(request):
                return _plain_error_page(request, exc)
        if isinstance(exc, HTTPException):
            return exc.to_response()
        if self.body_timed_out(request, exc):
            return HTTPRequestTimeout().to_response()
        log.error("Error handling %s %s", request.method, _route_label(request), exc_info=exc)
        if self.config.debug:
            text = "".join(traceback.format_exception(exc))
            return Response(status=500, text=text)
        return Response(status=500, text="500: Internal Server Error")

    def client_gone(self, request: Request, exc: Exception) -> bool:
        """The handler let the error pass that told it its client is gone: nobody is left to answer.

        Anyone can cause that, so it is no error of the handler. An outbound
        connection of the handler's own that closed is one, and so is reading
        the body after the response was completed. A ``TaskGroup`` wraps the
        error in an exception group: nothing else may be in it.
        """
        channel = request._channel
        lost = channel.lost() if channel.lost is not None else None
        if lost is None or channel.finished or request._websocket is not None:
            return False
        if not _consists_of(exc, lambda e: e is lost):
            return False
        request.abort()
        return True

    def skipped(self, request: SyncRequest, start: float) -> bool:
        """On a thread that is about to run the handler: whether that is off, as its client left meanwhile.

        Only with ``ClientDisconnect.CANCEL``, which has the engine watch every request.
        """
        ex = request._channel.exchange
        if not self.cancels or not ex.disconnected:
            return False
        log.debug("Cancelled %s %s: %s", request.method, _route_label(request), ex.loss)
        request.abort()
        self.log_access(request, None, start)
        return True

    def body_timed_out(self, request: Request, exc: BaseException) -> bool:
        """The handler let the error of its own body read pass: the client stopped sending, which is a 408.

        As in :meth:`client_gone`, anyone can cause that, so it is no error of
        the handler. The timeout of an outgoing call of the handler's own is
        one, and so is reading the body after the response was completed.
        """
        channel = request._channel
        timeout = channel.body_timeout() if channel.body_timeout is not None else None
        if timeout is None or channel.finished or request._websocket is not None:
            return False
        return _consists_of(exc, lambda e: e is timeout)

    def aborted_failure(self, request: Request, exc: Exception) -> None:
        """A handler raised after its request was aborted: nothing is sent; only real failures are logged."""
        # An HTTP error cannot be sent any more. A write to the dropped
        # exchange fails as closed, but so may an outbound connection of the
        # handler's own: debug level, not silence. Anything else is a bug.
        if isinstance(exc, HTTPException) or self.body_timed_out(request, exc):
            return
        if _consists_of(exc, lambda e: isinstance(e, ConnectionClosedError)):
            log.debug("Aborted %s %s: %s", request.method, _route_label(request), exc)
            return
        log.error("Error handling %s %s", request.method, _route_label(request), exc_info=exc)

    def no_route(self, request: Request, allowed: frozenset[str], *, method: str | None = None) -> Response:
        if request._body_too_large():  # the server-wide cap applies to unrouted requests
            return HTTPRequestEntityTooLarge().to_response()
        if allowed:
            return HTTPMethodNotAllowed(method or request.method, allowed).to_response()
        return HTTPNotFound().to_response()

    def barred(self, request: Request, match: RouteMatch) -> Response | None:
        """The 403 for a client that is banned or in none of the allowed networks, or for a request
        that another site made its browser send, or the 429 for one too many running requests of a
        client, or the 503 for one WebSocket too many, or what sends a client from plain HTTP to
        HTTPS; ``None``: go on.

        Before the middlewares, the route's guard and the handler, also where no route matches: what
        a client learns there must not depend on whether the path exists (a CORS preflight, answered
        before, still tells). The networks and ``plain_http`` are the route's, or else the
        application's.
        """
        bans, route = self.bans, match.route
        networks = route.networks if route is not None and route.networks is not None else self.networks
        plain_http = self.plain_http if route is None or route.plain_http is None else route.plain_http
        if bans is not None and _bars(bans, request):
            kind, reason = SecurityEventKind.BAN, SecurityEventReason.BANNED
        elif networks is not None and not self.in_networks(request, cast("CheckedNetworks", networks)):
            kind, reason = SecurityEventKind.NETWORK, SecurityEventReason.OUTSIDE_NETWORKS
        elif plain_http is not PlainHTTP.ALLOW and self.needs_https(request, plain_http):
            return self.send_to_https(request, match)
        elif (
            self.cross_site is not None
            and (route is None or route.cross_site is CrossSite.CHECK)
            and not self.cross_site._allows(request)
        ):
            kind, reason = SecurityEventKind.CROSS_SITE, SecurityEventReason.FOREIGN_ORIGIN
        elif self.running is not None and not self.running.enter(request):
            kind, reason = SecurityEventKind.THROTTLING, SecurityEventReason.REQUEST_LIMIT
        else:  # with a limit, the request counts now, until _release()
            if (
                self.websockets is not None
                and WebSocketHandshake.is_opening(request)
                and not request._channel.exchange.reserve_websocket(self.websockets)
            ):
                if self.reports is not None and self.reports.refusals is not None:
                    self.reports.refusals.count(RefusalReason.WEBSOCKETS, str(request.client_ip))
                return HTTPServiceUnavailable(headers={"Retry-After": "1"}).to_response()
            if self.report_only is not None:
                self.report_only.check(request, match)
            return None
        request.match_info = MatchInfo(route, match.params, match.allowed)  # the event names the route
        emit(request, kind, SecurityEventOutcome.DENIED, reason)
        if reason is SecurityEventReason.REQUEST_LIMIT:
            # Nobody knows when one of them ends. A second keeps clients from asking again at once.
            return HTTPTooManyRequests(headers={"Retry-After": "1"}).to_response()
        return HTTPForbidden().to_response()

    def needs_https(self, request: Request, plain_http: PlainHTTPOption) -> bool:
        """Whether ``request`` came over plain HTTP and ``plain_http``, which isn't ``ALLOW``, doesn't permit that."""
        if not self.to_https.is_plain(request):
            return False
        return plain_http is PlainHTTP.REDIRECT or not self.in_networks(request, cast("CheckedNetworks", plain_http))

    def send_to_https(self, request: Request, match: RouteMatch) -> Response:
        """The redirect, or the 403 for what can't be redirected."""
        if match.route is None and self.decoys is not None:
            self.decoys.note(request, request._routing_path())
        request.match_info = MatchInfo(match.route, match.params, match.allowed)  # its CORS config
        answer = self.to_https.answer(request)
        if answer.status == 403 and self.reports is not None and self.reports.refusals is not None:
            self.reports.refusals.count(RefusalReason.PLAIN_HTTP, str(request.client_ip))
        return answer

    def guards(self, route: Route) -> bool:
        """Whether ``route`` needs a login. A link alone is checked where the handler runs."""
        return (route.auth is not None or self.auth is not None) and route.auth_policy is not AuthPolicy.PUBLIC

    def guard(self, request: Request, route: Route, *, awaits: bool = False) -> AuthConfig[Any] | None:
        """Check the route's signed link, or what the head tells of a signed request.

        ``awaits``: the caller awaits the check of a link that needs it, before
        the login. Without that, such a link is an error.
        Returns the login that must follow (``None``: none).

        A method that a view does not implement is a 405 before that, as one
        without a route. The cheap check comes first: a client that it
        refuses costs no login attempt. Nor is a body received for it first.
        """
        guards = self.guards(route)
        if not guards and route.signed is None and route.body is not _COMPLETE:
            return None
        if _view_methods(route) is not None:
            cast("type[View]", route.handler)._handler_name(request)
        if route._signature is not None:  # the body comes last: strangers don't fill the memory
            route._signature._check_head(request)
        elif route.signed is not None and not (awaits and route._awaited_links is not None):
            cast("SignedLinks", route.signed).check(request)
        if not guards:
            return None
        return self.auth if route.auth is None else route.auth

    def limits_of(self, route: Route) -> Limits | None:
        """The rate limits of ``route``: its own, or else the application's."""
        own = route._limits
        return self.limits if own is DefaultLimit.APPLICATION else own

    def limited(
        self, request: Request, route: Route, limits: tuple[RateLimit, ...] | Tiered
    ) -> tuple[RateLimit, float] | None:
        """Count ``request`` for ``limits``; the one that refuses it and the seconds to wait, or ``None``: go on."""
        if _view_methods(route) is not None:  # a 405, as in guard(): it doesn't count
            cast("type[View]", route.handler)._handler_name(request)
        auth = (route.auth or self.auth) if route.auth_policy is not AuthPolicy.PUBLIC else None
        if type(limits) is Tiered:
            limits = self.limits_for(request, auth, limits)
            if not limits:
                return None
        refused = count(limits, request, auth)
        if refused is None:
            return None
        outcome = SecurityEventOutcome.REPORTED if self.reports_limits else SecurityEventOutcome.DENIED
        emit(request, SecurityEventKind.THROTTLING, outcome, SecurityEventReason.RATE_LIMIT)
        return None if self.reports_limits else refused

    def limits_for(self, request: Request, auth: AuthConfig[Any] | None, entries: Tiered) -> tuple[RateLimit, ...]:
        """The limits of ``entries`` that count for who sent ``request``. ``auth``: the config that verified it."""
        found: list[RateLimit] = []
        authenticated = auth is not None and request.get(auth.principal) is not None
        client: tuple[RawAddress, bool | None] | None = None
        fits = False  # a tier with networks
        for entry in entries:
            if isinstance(entry, RateLimit):
                found.append(entry)
                continue
            limit = entry.default
            for networks, needs_auth, own in entry._rules:
                if needs_auth and not authenticated:
                    continue
                if networks is not None:
                    if client is None:  # once for all tiers
                        client = self.client(request)
                    if not _is_in(client[0], networks):
                        continue
                    fits = True
                limit = own
                break
            if limit is not None:
                found.append(limit)
        if fits:
            self.warn_unlisted(request, cast("tuple[Any, bool | None]", client)[1])
        return tuple(found)

    def admit(self, request: SyncRequest, route: Route) -> StreamResponse | None:
        """The route's rate limits, guard and login in blocking code; the answer if a limit refuses the request."""
        limits = self.limits_of(route)
        if limits is not None and (first := limits.before) and (refused := self.limited(request, route, first)):
            return refused[0]._refuse(request, refused[1])
        auth = self.guard(request, route)
        if (refused := self.enter(request, route, auth, () if limits is None else limits.after)) is not None:
            return refused[0]._refuse(request, refused[1])
        return None

    def enter(
        self, request: SyncRequest, route: Route, auth: AuthConfig[Any] | None, limits: tuple[RateLimit, ...] | Tiered
    ) -> tuple[RateLimit, float] | None:
        """The login in blocking code. ``limits`` count before ``authorize``: what it refuses isn't free."""
        if auth is not None:
            auth._authenticate_sync(request, route.auth_policy is AuthPolicy.OPTIONAL)
        if limits and (refused := self.limited(request, route, limits)) is not None:
            return refused
        if auth is not None and route.permissions:
            auth._authorize_sync(request, cast("frozenset[str]", route.permissions))
        return None

    def in_networks(self, request: Request, networks: CheckedNetworks) -> bool:
        """Whether the client is in one of ``networks``; warns if one passes that may be an unlisted proxy."""
        address, unlisted = self.client(request)
        if not _is_in(address, networks):
            return False
        self.warn_unlisted(request, unlisted)
        return True

    def client(self, request: Request) -> tuple[RawAddress, bool | None]:
        """The client's address, and whether it may be an unlisted proxy's (``None``: not looked at yet)."""
        config = self.config
        peer = request._channel.exchange.remote[0]
        if config._trusted:  # one pass over the headers answers both questions
            return scan_client(peer, request.headers, config._trusted, config.proxy_hops)
        return peer, None

    def warn_unlisted(self, request: Request, unlisted: bool | None) -> None:
        """Warn about a client that a networks check let pass, if it may be an unlisted proxy."""
        if unlisted is None and not self.strict_forwarded:  # which has refused such requests already
            unlisted = request._channel.exchange.has_forwarding_headers
        if unlisted and (suppressed := self.unlisted_proxies.due()) is not None:
            # Nothing the client chose: header fields can hold addresses and secrets.
            log.warning(
                "Let a request from %s pass a networks check, but it has forwarding headers and that peer is not in "
                "trusted_proxies. If it is a reverse proxy, all its clients pass: add it to "
                "ServerConfig.trusted_proxies. ServerConfig.strict_forwarded refuses such requests%s",
                request._channel.exchange.remote[0],
                f" ({suppressed} more suppressed)" if suppressed else "",
            )

    def preflight(self, request: Request, table: _RouteTable) -> Response | None:
        """The answer to a CORS preflight; ``None``: not one, or its target has no CORS config.

        The browser asks before the actual request, without credentials: the
        answer depends on the route for the *requested* method, and neither
        middlewares nor a handler see it.
        """
        method = requested_method(request)
        if method is None:
            return None
        match = table.resolve(method, request._routing_path())
        previous = request.match_info
        # The hooks and the response's CORS headers go by the target's route.
        request.match_info = MatchInfo(match.route, match.params, match.allowed)
        policy = cors_policy(request)
        if policy is None:
            request.match_info = previous
            return None
        route, allowed = match.route, match.allowed
        implemented = _view_methods(route) if route is not None else None
        if implemented is not None and _serving_method(implemented, method, websocket=False) is None:
            route, allowed = None, allowed | implemented
        if route is None:
            response = self.no_route(request, allowed, method=method)
        elif (reason := policy._refusal(request, method)) is None:
            response = Response(status=204, headers=policy._preflight_headers(method))
        else:
            response = Response(status=403, text=f"403: CORS preflight refused: {reason}")
        response.headers["Vary"] = "Access-Control-Request-Method, Access-Control-Request-Headers"
        return response

    def finalize(self, request: Request, response: object) -> StreamResponse | None:
        """Validate a handler result; ``None`` means nothing to send (WebSocket)."""
        if response is None:
            if request._websocket is not None:
                return None
            raise TypeError(f"handler for {request.method} {_route_label(request)} returned None")
        if isinstance(response, HTTPException):
            response = response.to_response()
        if not isinstance(response, StreamResponse):
            raise TypeError(f"handler returned {type(response).__name__}, expected a Response")
        if request._websocket is not None:
            # The upgrade was the response: one returned after it cannot be sent.
            # Ended like a None result (closed normally, logged as 101).
            return None
        return response

    def cancel_hook_tasks(self) -> None:
        """Shutdown is past its grace period: cancel async hooks run for worker threads, refuse new ones."""
        if self.prepare is not None:
            self.prepare.stopping = True
        for task in list(self.tasks):
            task.cancel()

    def close(self) -> None:
        """The server stopped: forget its on_response_prepare snapshot."""
        ResponsePrepare.uninstall(self.app, self.prepare)

    def log_access(self, request: Request, response: StreamResponse | None, start: float) -> None:
        """Log the finished exchange (and release its channel's response records, see :func:`_release`)."""
        sent = _release(request)
        logger = self.access_log
        if logger is None:
            return
        if not logger.isEnabledFor(self.access_level):
            return
        result = request._channel.head_result
        if result is not None:
            # Release dispatch state now. Only the access line depends on
            # the write, and a refusal never installs a pending result.
            request._channel.head_result = None

            def completed(head: Future[bool]) -> None:
                if not head.result():
                    # The stream is already gone. Do not abort it a second time.
                    request._channel.aborted = True
                self._write_access(logger, request, response, sent, start)

            result.add_done_callback(completed)
            return
        self._write_access(logger, request, response, sent, start)

    def _write_access(
        self,
        logger: logging.Logger,
        request: Request,
        response: StreamResponse | None,
        sent: StreamResponse | None,
        start: float,
    ) -> None:
        duration = time.perf_counter() - start
        if request.aborted:
            response = None
        elif response is not None and sent is not None:
            # Another response went out complete before this one was returned
            # or raised (which could not be sent then): log the one the client got.
            response = sent
        formatter = self.access_formatter
        if formatter is None:  # lazy %-args: the line is built only if a handler takes the record
            fmt, args = access_log_args(request, response, duration)
            logger.log(self.access_level, fmt, *args)
            return
        try:
            line = formatter(request, response, duration)
            if line is None:
                return
            if not isinstance(line, str):
                raise TypeError(f"access log formatter returned {type(line).__name__}, expected str or None")
        except Exception as exc:  # a formatter bug must not fail the exchange (it is already answered)
            self.formatter_errors.report(exc)
            return
        logger.log(self.access_level, "%s", line)


class _NotStarted(Exception):
    """The client left while blocking code for its request waited for a thread."""


class AsyncDispatcher(_DispatchBase):
    """Runs on the event loop. ``async`` handlers run as eager tasks; plain handlers in a thread pool."""

    def __init__(
        self,
        app: Application,
        bridge: LoopBridge,
        executor: Executor,
        workers: _core.WorkerPool,
        config: ServerConfig | None = None,
    ) -> None:
        super().__init__(app, bridge.loop, config)
        self.bridge = bridge
        self.loop = bridge.loop
        self.executor = executor  # sync handlers behind async middlewares (need a result future)
        self.workers = workers  # native pool: sync handlers that send their own response
        #: Finds static files. These threads never take the GIL, so they don't compete with the event loop.
        self.files = _core.FileWorkers(self.config.execution.resolved_handler_threads)
        self.chain = self._build_chain()
        #: Whether nothing but a route can need the async form of a request: no middleware, and no hook
        #: (one may change the server's own answers, which then go through a task).
        self.direct = self.chain is None and not self.hooked
        #: The tasks to cancel when their client goes away. Empty unless
        #: ``ServerConfig.client_disconnect`` is ``CANCEL``.
        self.cancellable = Cancellable()
        #: For the native server: how it reports a client that went away. None (one check per task that
        #: waits): nobody is cancelled. It must not hold this dispatcher (see ``_core.DisconnectHook``).
        self.gone = _core.DisconnectHook(bridge.native, self.cancellable.gone) if self.cancels else None

    def _build_chain(self) -> Callable[[AsyncRequest], Awaitable[Any]] | None:
        """Compose middlewares around the route handler; ``None`` when there are none (fast path)."""
        if not self.app.middlewares:
            return None

        handler: Callable[[AsyncRequest], Awaitable[Any]] = self._call_route
        for mw in reversed(self.app.middlewares):
            # Async mode: every middleware is async (the Server checks it), so the
            # partial is the async rest of the chain. A Callable type cannot name
            # its parameters: mypy does not know about `handler=`.
            chained = functools.partial(mw, handler=handler)  # type: ignore[call-arg]
            handler = cast("Callable[[AsyncRequest], Awaitable[Any]]", chained)
        return handler

    async def _call_route(self, request: AsyncRequest) -> Any:
        """The end of the chain: the guard, then the route's handler."""
        route = request.match_info.route
        if route is None:
            _raise_unmatched(request)
        limits = self.limits_of(route)
        if limits is not None and (first := limits.before) and (refused := self.limited(request, route, first)):
            return await self._refuse(request, route, *refused)
        auth = self.guard(request, route, awaits=True)
        if route._awaited_links is not None:
            await route._awaited_links._check_with_await(request)
        after = () if limits is None else limits.after
        if auth is None or auth._is_async:  # what enter() does, awaiting
            if auth is not None:
                await auth._authenticate_async(request, route.auth_policy is AuthPolicy.OPTIONAL)
            if after and (refused := self.limited(request, route, after)) is not None:
                return await self._refuse(request, route, *refused)
            if auth is not None and route.permissions:
                await auth._authorize_async(request, cast("frozenset[str]", route.permissions))
            auth = None
        waits = _waits_for_body(request, route)
        signature = route._signature
        # Whether something comes between the login and a ``def`` handler: otherwise both run in one call.
        separate = route.is_async or route._static is not None or waits or signature is not None
        if (separate or (limits is not None and limits.awaits)) and (login := auth) is not None:
            refused = await self._in_thread(request, lambda sreq: self.enter(sreq, route, login, after))
            if refused is not None:
                return await self._refuse(request, route, *refused)
            auth = None
        if separate:
            if waits:  # only now: strangers don't fill the memory
                await request._channel.collect()
                if not request._channel.exchange.body_complete:
                    await request.read()  # raises why: too large, timed out, gone
            if signature is not None and (delivery := signature._check_body(request, await request.read())) is not None:
                if signature._claim_async:
                    await signature._claim_with_await(request, delivery)
                else:
                    await self._in_thread(request, lambda sreq: signature._claim_blocking(sreq, delivery))
            if route._static is not None:
                return await route._static._serve(request, self.files, self.bridge)
            if route.is_async:
                return _route_response(await cast("AsyncRouteHandler", route.call)(request))
        sync_handler = cast("SyncRouteHandler", route.call)
        if auth is None:
            return _route_response(await self._in_thread(request, sync_handler))

        def guarded(sreq: SyncRequest) -> StreamResponse | HTTPException | None:
            if (refused := self.enter(sreq, route, auth, after)) is not None:
                return refused[0]._refuse(sreq, refused[1])
            return sync_handler(sreq)

        return _route_response(await self._in_thread(request, guarded))

    async def _refuse(self, request: AsyncRequest, route: Route, limit: RateLimit, wait: float) -> StreamResponse:
        """The answer to a request above ``limit``. A plain ``refusal`` runs where the handler would."""
        if limit.refusal is None or limit._awaits or route.is_async or route._static is not None:
            return await limit._refuse_async(request, wait)
        return await self._in_thread(request, lambda sreq: limit._refuse(sreq, wait))

    async def _in_thread[R](self, request: AsyncRequest, function: Callable[[SyncRequest], R]) -> R:
        """Run blocking code for ``request`` in the executor.

        It sees the context variables of this task, and what it sets is set in the task as well: for what
        comes after a login, and the middlewares. Also if it raises, such as to refuse the request. Not if the
        task is cancelled: the code may still run. And never when this coroutine is only closed, as its event
        loop was: that happens in the context of whatever code runs at that moment.
        """
        sreq = _sync_view(request)
        ctx = contextvars.copy_context()
        if self.request_context:
            function = functools.partial(call_with_request, function)
        if self.cancels:
            function = functools.partial(self._unless_gone, function)
        try:
            result = await self.loop.run_in_executor(self.executor, ctx.run, function, sreq)
        except _NotStarted as exc:
            # As if this task was cancelled while it waited: nothing runs that its middlewares have to wait for.
            # Once: the engine may be about to report the same client.
            self.cancellable.forget(request._channel.exchange)
            raise asyncio.CancelledError(*exc.args) from None
        except Exception:
            take_over(ctx)
            raise
        else:
            take_over(ctx)
            return result
        finally:
            if sreq._websocket is not None:
                request._websocket = sreq._websocket

    def _unless_gone[R](self, function: Callable[[SyncRequest], R], request: SyncRequest) -> R:
        """On a thread of the executor, for ``ClientDisconnect.CANCEL``: ``function``, unless its client left."""
        ex = request._channel.exchange
        # The shutdown cancels the tasks that wait, once; see Cancellable.stopping.
        if ex.disconnected and not self.cancellable.stopping:
            raise _NotStarted(ex.loss)
        return function(request)

    def _runs_in_worker(self, route: Route, ex: _core.Exchange) -> bool:
        """Whether nothing is to be awaited before the ``def`` handler of ``route``: see :meth:`_run_sync`."""
        return not (
            route._static is not None
            or route._awaited_links is not None
            or self.guards(route)
            or ((limits := self.limits_of(route)) is not None and limits.awaits)
            or (route.body is _COMPLETE and (route._signature is not None or _body_missing(ex)))
        )

    # Called by the native bridge, on the loop thread, once per request.
    def __call__(self, ex: _core.Exchange) -> None:
        # One table for the whole request: routes that change meanwhile (runtime_routes) don't split it.
        table = self.router._table
        target = ex.target
        if self.plain and table.gateways and (gateway := self.gateway_route(table, target)) is not None:
            self.workers.submit(contextvars.copy_context().run, self.call_gateway, ex, gateway)
            return
        path, parts = _split_target(target)
        match = table.resolve(ex.method, path)
        route = match.route
        # Decided once, before the checks. They are the same for both forms and use only what Request has:
        # nothing here may wait for the client, as this is the loop's thread.
        handler = self.chain
        in_worker = route is not None and not route.is_async and handler is None and self._runs_in_worker(route, ex)
        request: AsyncRequest | SyncRequest
        if in_worker and self.direct:  # nobody needs the async form: the handler gets this request
            request = SyncRequest(SyncChannel(ex), self.app, MatchInfo(), parts)
        else:
            request = AsyncRequest(AsyncChannel(ex, self.bridge), self.app, MatchInfo(), parts)
        request._config, request._prepare, request._server = self.config, self.prepare, self.server
        if self.access_log is not None and ex.version == "2":
            request._channel.log_bridge = self.bridge.native
        request._channel.reports = self.reports
        if self.strict and (refusal := self.refusal(request)) is not None:
            self._answer(request, refusal)
            return
        if (self.cors or table.cors) and (preflight := self.preflight(request, table)) is not None:
            self._answer(request, preflight)
            return
        if (self.bars or table.bars) and (refusal := self.barred(request, match)) is not None:
            self._answer(request, refusal)
            return
        if route is not None:
            _apply_options(ex, route)  # before middlewares, which may change them again
        elif self.decoys is not None:
            self.decoys.note(request, path)
        request.match_info._set(match)
        if in_worker:
            # In a context of its own, or what this request sets would reach the next one in the thread's queue.
            self.workers.submit(contextvars.copy_context().run, self._run_sync, request, route)
            return
        if TYPE_CHECKING:  # no assert: this is the fast path
            assert isinstance(request, AsyncRequest)
        if handler is None:  # no middlewares: answer unmatched requests right here
            if route is None:
                self._answer(request, self.no_route(request, match.allowed))
                return
            if (
                not route.is_async
                or route._static is not None
                or route.signed is not None
                or self.guards(route)
                or self.limits_of(route) is not None
                or (route.body is _COMPLETE and (route._signature is not None or _body_missing(ex)))
            ):
                handler = self._call_route
            else:
                handler = cast("AsyncRouteHandler", route.call)
        self._start(request, handler)

    def _answer(self, request: AsyncRequest | SyncRequest, response: Response) -> None:
        """Send the server's own answer: no middleware or handler runs."""
        if self.hooked and isinstance(request, AsyncRequest):  # (always) it goes through the hooks: needs a task

            async def answer(_request: AsyncRequest) -> Response:
                return response

            self._start(request, answer)
            return
        start = time.perf_counter() if self.access_log is not None else 0.0
        response._respond(request)  # (compression: these bodies are tiny)
        self.log_access(request, response, start)

    def _start(self, request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[Any]]) -> None:
        task = asyncio.Task(self._run(request, handler), loop=self.loop, eager_start=True)
        if not task.done():
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
            if self.gone is not None:
                self._watch(request, task)

    def _watch(self, request: AsyncRequest, task: asyncio.Task[None]) -> None:
        """Have ``task`` cancelled if the client goes away before the response is handed over.

        Only for an ``async def`` handler: a ``def`` handler behind async
        middlewares goes on in its thread, and cancelling the middlewares
        around it would run their cleanup while it still works.

        The engine watches every exchange of this server since it dispatched
        it, and reports through the queue that brought the exchange: not
        before this ran.
        """
        route = request.match_info.route
        if route is None or not route.is_async:
            return
        channel = request._channel
        # Until _release(): an entry that stayed until the task is done would keep the exchange for
        # one turn of the loop longer, and this thread would be the one to free it.
        channel.watched = watch = self.cancellable
        watch.tasks[channel.exchange] = task

    async def _run(self, request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[Any]]) -> None:
        start = time.perf_counter()
        if self.codec is not None:
            request_json_codec.set(self.codec)  # this task's own context: no reset needed
        if self.request_context:
            enter_request(request)
        response: StreamResponse | None = None
        try:
            result = await handler(request)
            if not request._channel.aborted:  # aborted: the result is ignored
                response = self.finalize(request, result)
                if response is not None:
                    if request._channel.response is not response or not request._channel.finished:  # respond() sent it
                        await response._send_async(request)
                else:  # WebSocket handler returned: end the session if it did not
                    await self._close_websocket(request, CloseCode.NORMAL)
        except asyncio.CancelledError:
            # A handler can outlive its stream or WebSocket during shutdown.
            channel = request._channel
            ws = request._websocket
            if channel.finished:
                response = channel.response
            elif not channel.aborted and (ws is None or not ws.closed):
                request.abort()  # the exchange ended with an upgrade: this ends the session, too
            if self.gone is not None and not self.cancellable.stopping and (why := channel.exchange.loss):
                # Not an error of the handler's, and anyone can cause it: the client that left, or a
                # timeout of the server's, which the line names. Shutdown cancels without this line.
                log.debug("Cancelled %s %s: %s", request.method, _route_label(request), why)
            self.log_access(request, response, start)
            raise
        except Exception as exc:
            if request._channel.aborted or self.client_gone(request, exc):
                self.aborted_failure(request, exc)
            else:
                try:
                    response = await self._fail(request, exc)
                except BaseException:
                    # Cancellation in an error hook or WebSocket close bypasses
                    # the handler's exception clauses above.
                    request.abort()
                    self.log_access(request, None, start)
                    raise
        except BaseException:  # SystemExit, KeyboardInterrupt: not an error page, the exchange is dropped
            _abort(request)
            raise
        self.log_access(request, response, start)

    async def _close_websocket(self, request: AsyncRequest, code: CloseCode) -> None:
        ws = request._websocket
        if ws is None or ws.closed:
            return
        try:
            if isinstance(ws, AsyncWebSocket):
                await ws.close(code)
            else:  # a sync handler behind async middlewares accepted it
                await self.loop.run_in_executor(self.executor, ws.close, code)
        except asyncio.CancelledError:
            request.abort()
            raise
        except Exception:
            ws.abort()

    async def _fail(self, request: AsyncRequest, exc: Exception) -> StreamResponse | None:
        if request._websocket is not None:
            log.error("WebSocket handler failed", exc_info=exc)
            await self._close_websocket(request, CloseCode.INTERNAL_ERROR)
            return None
        response = self.error_response(request, exc)
        if request._channel.started:  # too late for an error page: drop the connection
            request.abort()
            return response
        while True:
            try:
                await response._send_async(request)
                return response
            except Exception as failure:
                fallback = _error_page_failure(request, response, failure)
                if fallback is None:
                    return response
                response = fallback

    def _run_sync(self, request: AsyncRequest | SyncRequest, route: Route) -> None:
        """Plain handler without middlewares or a login: the whole exchange runs in the worker thread."""
        _handler_thread.dispatcher = self
        sreq = request if isinstance(request, SyncRequest) else _sync_view(request)
        start = time.perf_counter()
        response: StreamResponse | None = None
        token = request_json_codec.set(self.codec) if self.codec is not None else None
        scope = enter_request(sreq) if self.request_context else None
        try:
            if self.skipped(sreq, start):
                return
            result: object = None
            if route.signed is not None or self.limits_of(route) is not None:
                result = self.admit(sreq, route)
            if result is None:
                result = cast("SyncRouteHandler", route.call)(sreq)
            if not sreq._channel.aborted:
                response = self.finalize(sreq, result)
                if response is not None:
                    if sreq._channel.response is not response or not sreq._channel.finished:  # respond() sent it
                        response._send_sync(sreq)
                else:
                    _close_websocket_sync(sreq, CloseCode.NORMAL)
        except HookCancelled:
            sreq.abort()
        except Exception as exc:
            response = _fail_sync(self, sreq, exc, start)
        except BaseException:
            _abort(sreq)
            raise
        finally:
            if token is not None:
                request_json_codec.reset(token)
            if scope is not None:
                request_scope.reset(scope)
        self.log_access(sreq, response, start)

    def runs_handler(self, task: asyncio.Task[Any]) -> bool:
        """Is ``task`` one of this dispatcher's request tasks (a handler and its middlewares)?

        Asked only by ``stop()``: the request path pays nothing for it.
        """
        frame = getattr(task.get_coro(), "cr_frame", None)
        return (
            frame is not None and frame.f_code is AsyncDispatcher._run.__code__ and frame.f_locals.get("self") is self
        )

    def stopping(self) -> None:
        """The server begins to stop: from now on only the shutdown cancels handlers, once."""
        self.cancellable.stopping = True

    def abandon(self) -> None:
        """The event loop was closed with handlers waiting on it: they never go on.

        Those that can be cancelled hold this dispatcher, and it holds them through
        the native hook, which Python's garbage collector can't see through. So does
        a call of the application's callbacks for which a ``stop()`` waited.
        """
        if self.reports is not None:
            self.reports.abandon()
            self.reports = None
        self.cancellable.stopping = True
        self.cancellable.tasks.clear()
        self.cancellable.ended.clear()

    async def drain(self, timeout: float) -> None:
        """Wait up to ``timeout`` seconds for the running handler tasks."""
        if self.tasks and timeout > 0:
            await asyncio.wait(set(self.tasks), timeout=timeout)

    async def cancel_all(self, timeout: float) -> None:
        """Cancel the handler tasks still running and wait (up to ``timeout``) until they finished."""
        if self.prepare is not None:
            self.prepare.stopping = True  # worker threads' error pages must not start new hook tasks
        tasks = [t for t in self.tasks if not t.done()]
        if not tasks:
            return
        for task in tasks:
            task.cancel()
        _, pending = await asyncio.wait(tasks, timeout=timeout)
        if pending:
            log.warning("%d handler task(s) did not finish after cancellation", len(pending))


class ThreadedDispatcher(_DispatchBase):
    """Runs on native worker threads; plain handlers and blocking middlewares only."""

    def __init__(
        self, app: Application, loop: asyncio.AbstractEventLoop | None = None, config: ServerConfig | None = None
    ) -> None:
        super().__init__(app, loop, config)
        self.log_bridge: _core.Bridge | None = None
        self.workers: _core.WorkerPool | None = None  # the threads that call this (set by the server)
        handler: Callable[[SyncRequest], Any] = self._call_route
        for mw in reversed(app.middlewares):
            # Threaded mode: every middleware is blocking (the Server checks it).
            # A Callable type cannot name its parameters: mypy does not know about `handler=`.
            chained = functools.partial(mw, handler=handler)  # type: ignore[call-arg]
            handler = cast("Callable[[SyncRequest], Any]", chained)
        self.chain = handler

    def _call_route(self, request: SyncRequest) -> Any:
        route = request.match_info.route
        if route is None:
            _raise_unmatched(request)
        if (refused := self.admit(request, route)) is not None:
            return refused
        if _waits_for_body(request, route):  # middlewares are around this: their thread has to wait
            request._channel.collect()
            _check_collected(request)
        _check_signature(request, route)
        return _route_response(cast("SyncRouteHandler", route.call)(request))

    def __call__(self, ex: _core.Exchange) -> None:
        """Serve a request in a context of its own: what its code sets doesn't reach the next one in the queue."""
        if (
            self.plain
            and (table := self.router._table).gateways
            and (route := self.gateway_route(table, ex.target)) is not None
        ):
            contextvars.copy_context().run(self.call_gateway, ex, route)
            return
        contextvars.copy_context().run(self._serve, ex)

    def _serve(self, ex: _core.Exchange, admitted: tuple[SyncRequest, Route, float] | None = None) -> None:
        """Serve a request, or go on with one that was ``admitted`` and waited for its body without a thread."""
        _handler_thread.dispatcher = self
        if admitted is None:
            request = SyncRequest(SyncChannel(ex), self.app, MatchInfo())
            request._config, request._prepare, request._server = self.config, self.prepare, self.server
            if self.log_bridge is not None and ex.version == "2":
                request._channel.log_bridge = self.log_bridge
            request._channel.reports = self.reports
            start = time.perf_counter()
        else:
            request, _, start = admitted
        response: StreamResponse | None = None
        token = scope = None
        if admitted is None:  # otherwise this runs in the context of the first part, where both are set
            token = request_json_codec.set(self.codec) if self.codec is not None else None
            scope = enter_request(request) if self.request_context else None
        try:
            result: object
            # One table for the whole request: routes that change meanwhile (runtime_routes) don't split it.
            table = self.router._table
            if admitted is not None:
                if self.skipped(request, start):
                    return
                _check_collected(request)
                _check_signature(request, admitted[1])
                result = _route_response(cast("SyncRouteHandler", admitted[1].call)(request))
            elif self.strict and (refusal := self.refusal(request)) is not None:
                result = refusal
            elif (self.cors or table.cors) and (preflight := self.preflight(request, table)) is not None:
                result = preflight
            else:
                match = table.resolve(ex.method, request._routing_path())
                if (self.bars or table.bars) and (refusal := self.barred(request, match)) is not None:
                    result = refusal
                else:
                    request.match_info._set(match)
                    result = None
                    if (route := match.route) is None:
                        if self.decoys is not None:
                            self.decoys.note(request, request._routing_path())
                    else:
                        if self.skipped(request, start):
                            return
                        _apply_options(ex, route)
                        if (
                            route.body is _COMPLETE
                            and self.workers is not None
                            and not self.app.middlewares
                            and _waits_for_body(request, route)
                        ):
                            result = self.admit(request, route)  # before the body: strangers don't fill the memory
                            if result is None:
                                ctx = contextvars.copy_context()  # the handler sees what the login set
                                go_on = functools.partial(self._serve, admitted=(request, route, start))
                                ex.collect_then(self.workers, functools.partial(ctx.run, go_on))
                                return
                    if result is None:
                        result = self.chain(request)
            if not request._channel.aborted:
                response = self.finalize(request, result)
                if response is not None:
                    if request._channel.response is not response or not request._channel.finished:  # respond() sent it
                        response._send_sync(request)
                else:
                    _close_websocket_sync(request, CloseCode.NORMAL)
        except HookCancelled:
            request.abort()
        except Exception as exc:
            response = _fail_sync(self, request, exc, start)
        except BaseException:
            _abort(request)
            raise
        finally:
            if token is not None:
                request_json_codec.reset(token)
            if scope is not None:
                request_scope.reset(scope)
        self.log_access(request, response, start)


def _split_target(target: str) -> tuple[str, tuple[str, str, str]]:
    """The path for the router, and what :func:`_target_parts` makes of the target."""
    path, _, query = target.partition("?")
    if "%" not in path and "#" not in query and target.isascii():  # most targets: nothing to decode
        return path, (path, query, path)
    parts = _target_parts(path, query)
    return _routing_path(path, parts[2]), parts


def _is_in(address: RawAddress, networks: CheckedNetworks) -> bool:
    current = networks.networks if isinstance(networks, NetworkList) else networks
    if not isinstance(current, FixedNetworks):  # of a subclass, or set on a route later
        current = FixedNetworks(current)
    return current.has(address)


def _waits_for_body(request: Request, route: Route) -> bool:
    """Whether the body must arrive before the handler of ``route`` starts (``BodyDelivery.COMPLETE``)."""
    return route.body is _COMPLETE and request._body is None and _body_missing(request._channel.exchange)


def _body_missing(ex: _core.Exchange) -> bool:
    return not ex.body_complete and ex.method != "CONNECT"  # a view's tunnel has no end


def _check_collected(request: SyncRequest) -> None:
    if not request._channel.exchange.body_complete:
        request.read()  # raises why: too large, timed out, gone


def _check_signature(request: SyncRequest, route: Route) -> None:
    """The rest of the check of a signed request, once its body is there."""
    signature = route._signature
    if signature is not None and (delivery := signature._check_body(request, request.read())) is not None:
        signature._claim_blocking(request, delivery)


def _apply_options(ex: _core.Exchange, route: Route) -> None:
    if not route._limited:
        return
    if route.max_body_size is not None:
        ex.set_max_body_size(route.max_body_size)
    if route.body_read_timeout is not None:
        ex.set_body_read_timeout(route.body_read_timeout)
    if route.body_total_timeout is not None:
        ex.set_body_total_timeout(route.body_total_timeout)
    if route.write_timeout is not None:
        ex.set_write_timeout(route.write_timeout)


def _view_methods(route: Route) -> frozenset[str] | None:
    """The methods a view class implements; ``None`` for other handlers and views that decide themselves."""
    handler = route.handler
    if not isinstance(handler, type) or not issubclass(handler, (AsyncView, SyncView)):
        return None
    if handler.dispatch not in (AsyncView.dispatch, SyncView.dispatch):
        return None
    return handler.allowed_methods


def _route_label(request: Request) -> str:
    """The route's pattern, for log lines: the path itself may hold secrets (``/join/{token}``)."""
    route = request.match_info.route
    return "(no route)" if route is None else route._label


def _route_response(result: StreamResponse | HTTPException | None) -> StreamResponse | None:
    """Middleware sees a returned HTTP exception as the response it represents."""
    return result.to_response() if isinstance(result, HTTPException) else result


def _raise_unmatched(request: Request) -> NoReturn:
    """404/405 for a request without a route; 413 first if its declared body is over the server's cap."""
    if request._body_too_large():
        raise HTTPRequestEntityTooLarge()
    request.match_info._raise_unmatched(request.method)


def _sync_view(request: AsyncRequest) -> SyncRequest:
    """A blocking view of an async request (shares state, match info and the body)."""
    channel = SyncChannel(request._channel.exchange, request._channel)
    parts = request._raw_path, request._query_string, request._path
    return SyncRequest(channel, request.app, request.match_info, parts, request)


def _abort(request: Request) -> None:
    """Drop the exchange (and an accepted WebSocket) without answering."""
    if request._websocket is not None:
        request._websocket.abort()
    request._channel.abort()
    _release(request)


def _release(request: Request) -> StreamResponse | None:
    """The exchange is over: drop the channel's references to responses; returns the one that was sent.

    It is no longer the :func:`~wirehawk.web.current_request` of any code either.

    A prepared stream holds its channel, so a channel pointing back at it
    (``response``, ``prepare_state``) would leave the channel, its native
    exchange and the response to the cyclic garbage collector.
    """
    channel = request._channel
    sent: StreamResponse | None = channel.response
    channel.released = True
    channel.response = None
    channel.prepare_state = None
    if (leave := channel.leave) is not None:
        channel.leave = None
        leave()
    if (active := channel.active) is not None:
        channel.active = None
        active.over()
    if channel.watched is not None:  # no longer to be cancelled when the client goes away
        channel.watched.forget(channel.exchange)
        channel.watched = None
    if channel.scope is not None:  # background tasks may still hold it
        channel.scope.request = None
        channel.scope = None
    return sent


def _fail_sync(d: _DispatchBase, request: SyncRequest, exc: Exception, start: float) -> StreamResponse | None:
    try:
        return _send_error_sync(d, request, exc)
    except HookCancelled:
        # A worker has no asyncio task to cancel. Finish the aborted exchange
        # here instead of reporting an unraisable exception to the native pool.
        request.abort()
        return None
    except BaseException:
        request.abort()
        d.log_access(request, None, start)
        raise


def _send_error_sync(d: _DispatchBase, request: SyncRequest, exc: Exception) -> StreamResponse | None:
    if request._channel.aborted or d.client_gone(request, exc):
        d.aborted_failure(request, exc)
        return None
    if request._websocket is not None:
        log.error("WebSocket handler failed", exc_info=exc)
        _close_websocket_sync(request, CloseCode.INTERNAL_ERROR)
        return None
    response = d.error_response(request, exc)
    if request._channel.started:
        request.abort()
        return response
    while True:
        try:
            response._send_sync(request)
            return response
        except Exception as failure:
            fallback = _error_page_failure(request, response, failure)
            if fallback is None:
                return response
            response = fallback


def _plain_error_page(request: Request, exc: BaseException) -> Response:
    log.error(
        "The error response for %s %s could not be sent (invalid, or an on_response_prepare hook failed); trying 500",
        request.method,
        _route_label(request),
        exc_info=exc,
    )
    return Response(status=500, text="500: Internal Server Error")


def _error_page_failure(request: Request, response: Response, exc: Exception) -> Response | None:
    """Retry a rejected HTTP exception once. Never retry I/O or a failed fallback."""
    hooks_failed = response._hooks_failed(request)
    rejected = hooks_failed or isinstance(exc, (TypeError, ValueError))  # or its head is invalid
    if rejected and response._from_http_exception and not request._channel.started and not request.aborted:
        return _plain_error_page(request, exc)
    if hooks_failed:
        log.error(
            "on_response_prepare hook failed on the error response for %s %s; connection dropped",
            request.method,
            _route_label(request),
            exc_info=exc,
        )
    request.abort()
    return None


def _close_websocket_sync(request: SyncRequest, code: CloseCode) -> None:
    """Close a WebSocket its handler left open (1000 on return, 1011 on error)."""
    ws = request._websocket
    if ws is None or ws.closed:
        return
    try:
        if isinstance(ws, SyncWebSocket):
            ws.close(code)
        else:  # not reachable from sync handlers; never block on an async close
            ws.abort()
    except Exception:
        ws.abort()
