"""Handlers that pass requests on to an application with another interface.

Not public: for the packages that are released together with the server.

Such an application has a request and a response format of its own, so most of what the server makes for
a handler is made for nothing: the request object, its headers, the response object. A :class:`Gateway`
gets a :class:`GatewayCall`, which makes them when they are needed, and sends a complete response
straight to the core. The server takes that way if the application and the route have nothing that looks at
each request or response (middlewares, hooks, a login, limits, an access log and the like). Otherwise the
gateway is an ordinary ``def`` handler, and the call is one around its request.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Final

from wirehawk._core import ResponseHead, StartResponse, serve_wsgi
from wirehawk.exceptions import ConnectionClosedError

from ._channel import SyncChannel
from .exceptions import HTTPNotFound
from .request import SyncRequest
from .response import Response, StreamResponse
from .streams import SyncBodyReader

if TYPE_CHECKING:
    from wirehawk import _core

    from ._dispatch import _DispatchBase
    from .config import ServerConfig
    from .routing import Route

__all__ = ["Gateway", "GatewayCall", "ResponseHead", "StartResponse", "serve_wsgi"]

_SLASHES: Final = re.compile("//|%2f", re.IGNORECASE)


class GatewayCall:
    """One request for a :class:`Gateway`, and its way to answer it."""

    __slots__ = ("_channel", "_content", "_dispatcher", "_exchange", "_request", "_route", "sent")

    _request: SyncRequest | None

    def __init__(
        self,
        dispatcher: _DispatchBase,
        exchange: _core.Exchange,
        route: Route,
    ) -> None:
        self._dispatcher: _DispatchBase | None = dispatcher
        self._exchange = exchange
        self._route: Route | None = route
        self._channel: SyncChannel | None = None
        self._content: SyncBodyReader | None = None
        self._request = None
        #: :meth:`respond` has sent a response for which there was no request object.
        self.sent = False

    @classmethod
    def of(cls, request: SyncRequest) -> GatewayCall:
        """For a request that exists already."""
        call = cls.__new__(cls)
        call._request = request
        call._exchange = request._channel.exchange
        call._dispatcher = call._route = call._channel = call._content = None
        call.sent = False
        return call

    @property
    def request(self) -> SyncRequest:
        """Made when it is asked for first."""
        if (request := self._request) is None:
            dispatcher, route = self._dispatcher, self._route
            assert dispatcher is not None
            assert route is not None
            request = dispatcher.make_request(self._own_channel(), route)
            request._content = self._content
            self._request = request
        return request

    @property
    def config(self) -> ServerConfig:
        """That of the server."""
        if (dispatcher := self._dispatcher) is not None:
            return dispatcher.config
        assert self._request is not None
        return self._request._config

    @property
    def processes(self) -> int:
        """How many processes serve the same as this one, with it."""
        dispatcher, request = self._dispatcher, self._request
        server = dispatcher.server if dispatcher is not None else None if request is None else request._server
        found = None if server is None else server()
        return 1 if found is None else found._processes

    @property
    def direct(self) -> _core.Exchange | None:
        """For :func:`serve_wsgi`: the native request, if nothing but that is needed to describe it."""
        dispatcher = self._dispatcher
        return self._exchange if dispatcher is not None and dispatcher.direct_clients else None

    def _own_channel(self) -> SyncChannel:
        if self._channel is None:
            self._channel = SyncChannel(self._exchange)
        return self._channel

    @property
    def content(self) -> SyncBodyReader:
        """``request.content``, without the request. If a middleware has read the body: that again."""
        if self._content is None:
            if (body := self.kept_body) is not None:
                self._content = SyncBodyReader._buffered(body)
            elif self._request is not None:
                self._content = self._request.content
            else:
                self._content = SyncBodyReader(self._own_channel())
        return self._content

    @property
    def kept_body(self) -> bytes | None:
        """The body if a middleware has read it with ``request.read()``."""
        if (request := self._request) is None:
            return None
        if request._body is None and request._origin is not None:
            return request._origin._body
        return request._body

    @property
    def method(self) -> str:
        return self._exchange.method

    @property
    def body_is_here(self) -> bool:
        """There is a body, and all of it has arrived."""
        exchange = self._exchange
        return self.kept_body is not None or (exchange.has_inline_body and exchange.body_complete)

    @property
    def too_large(self) -> bool:
        """Whether the request declares a body above the limit for it."""
        exchange = self._exchange
        length = exchange.content_length
        return length > 0 and 0 < exchange.max_body_size < length

    @property
    def scheme(self) -> str:
        """The one that the client uses: a proxy's word counts where the config trusts it."""
        config = self.config
        if config.forwarded_origin or config.public_origin:
            return self.request.public_scheme
        return self._exchange.scheme

    def add_cgi_variables(self, variables: dict[str, Any], script_name: str, scheme: str) -> bool:
        """Those of :meth:`Request.cgi_variables`, for the mount ``script_name`` and the :attr:`scheme`.

        Returns whether the request has a body.
        """
        if self._request is None and not self.config._trusted:
            variables["SCRIPT_NAME"] = script_name
            return self._exchange.cgi_variables(variables, len(script_name), scheme)
        variables.update(self.request.cgi_variables(script_name))
        return bool(self.kept_body) or self.request.content.body_exists or self._exchange.content_length > 0

    def respond(self, head: ResponseHead, body: bytes) -> StreamResponse | None:
        """Send a complete response now; :meth:`Gateway.answer` goes on and returns what this returns."""
        if self._request is None:
            if not self._exchange.respond_head(head, body):
                raise ConnectionClosedError("the request was answered already")
            self.sent = True
            return None
        response = Response(status=head.status, reason=head.reason, headers=head.headers, body=body)
        self._request.respond(response)
        return response


class Gateway(ABC):
    """A handler that serves an application with another interface. It blocks, as the ``def`` handler that it is."""

    _is_gateway: Final = True  # for the routes, which this module can't be imported by

    @abstractmethod
    def answer(self, call: GatewayCall) -> StreamResponse | None:
        """Serve one request. Returns the response of :meth:`GatewayCall.respond`, or one that isn't sent yet."""

    def __call__(self, request: SyncRequest) -> StreamResponse | None:
        if _SLASHES.search(request.raw_path) is not None:
            # An encoded slash is no separator for the router, and "//" is not "/". Applications route by the decoded
            # path, and many take several slashes for one (Werkzeug): they would serve what another route, or
            # another mount, answers or protects.
            resolve, method, path = request.app.router.resolve, request.method, request.path
            for read in {path, re.sub("//+", "/", path)}:
                route = resolve(method, read).route
                if route is None or route.handler is not self:
                    raise HTTPNotFound()
        return self.answer(GatewayCall.of(request))
