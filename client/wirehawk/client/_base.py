"""Protocol-independent client logic shared by Client and AsyncClient.

Everything here is sans-I/O: request building, cookie handling, proxy
selection and the redirect/auth state machine (`_flow`). The sync and async
clients only differ in how they drive the native pool.
"""

from __future__ import annotations

import threading
from collections.abc import Generator, Mapping
from dataclasses import fields, replace
from typing import TYPE_CHECKING, Any, Final

from wirehawk import _core
from wirehawk._runtime import EngineProvider
from wirehawk.exceptions import InvalidRequestError
from wirehawk.http import URL, Headers, HeadersInput, QueryParams
from wirehawk.tls import TLSConfig

from ._pool import PoolGroup
from .auth import Auth, BasicAuth, FunctionAuth, NoAuth
from .config import ClientConfig, HTTPVersion, ProxyConfig, RedirectConfig, Timeout
from .cookies import CookieJar
from .encoding import FilesInput, RequestBodyEncoder
from .models import Request, Response, TooManyRedirects

if TYPE_CHECKING:
    from wirehawk._runtime.bridge import LoopBridge

__all__ = ["USE_CLIENT_DEFAULT", "AuthInput", "BaseClient", "UseClientDefault"]


_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class UseClientDefault:
    """Sentinel: fall back to the client's configured value."""

    _instance: UseClientDefault | None = None

    def __new__(cls) -> UseClientDefault:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "USE_CLIENT_DEFAULT"


USE_CLIENT_DEFAULT: Final = UseClientDefault()

AuthInput = Auth | tuple[str, str] | None

_CONFIG_FIELDS = frozenset(f.name for f in fields(ClientConfig))
_STRIP_ON_REDIRECT = ("authorization", "cookie", "proxy-authorization")


def _coerce_auth(auth: Any) -> Auth:
    if auth is None:
        return NoAuth()
    if isinstance(auth, Auth):
        return auth
    if isinstance(auth, tuple) and len(auth) == 2:
        return BasicAuth(str(auth[0]), str(auth[1]))
    if callable(auth):
        return FunctionAuth(auth)
    raise TypeError("auth must be an Auth instance, a (username, password) tuple or a callable")


def resolve_config(config: ClientConfig | None, overrides: Mapping[str, Any]) -> ClientConfig:
    """Merge keyword overrides (incl. requests-style shortcuts) into a config."""
    cfg = config or ClientConfig()
    if not overrides:
        return cfg
    direct: dict[str, Any] = {}
    tls_changes: dict[str, Any] = {}
    for key, value in overrides.items():
        if key == "verify":
            if isinstance(value, bool):
                tls_changes["verify"] = value
            else:
                tls_changes["ca_file"] = value
        elif key == "cert":
            if isinstance(value, tuple):
                tls_changes["cert_file"] = value[0]
                tls_changes["key_file"] = value[1] if len(value) > 1 else None
                if len(value) > 2:
                    tls_changes["key_password"] = value[2]
            else:
                tls_changes["cert_file"] = value
        elif key == "timeout":
            direct["timeout"] = Timeout.of(value)
        elif key == "proxy":
            direct["proxy"] = ProxyConfig(value) if isinstance(value, str) else value
        elif key == "follow_redirects":
            direct["redirects"] = replace(direct.get("redirects", cfg.redirects), follow=bool(value))
        elif key == "max_redirects":
            direct["redirects"] = replace(direct.get("redirects", cfg.redirects), max_redirects=int(value))
        elif key in _CONFIG_FIELDS:
            direct[key] = value
        else:
            raise TypeError(f"unexpected client option: {key!r}")
    if tls_changes:
        base_tls: TLSConfig = direct.get("tls", cfg.tls)
        direct["tls"] = replace(base_tls, **tls_changes)
    return replace(cfg, **direct)


class BaseClient:
    """State and request-building shared by the sync and async clients."""

    def __init__(
        self,
        config: ClientConfig | None = None,
        *,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **overrides: Any,
    ) -> None:
        self.config: ClientConfig = resolve_config(config, overrides)
        cfg = self.config
        self.auth: Auth = _coerce_auth(auth)
        self.cookies = CookieJar(cookies)
        self.base_url: URL | None = URL.parse(cfg.base_url) if cfg.base_url else None
        self.headers: Headers = cfg.default_headers()
        self._encoder = RequestBodyEncoder(cfg.json)
        self._engine = EngineProvider.dedicated(cfg.io_threads) if cfg.io_threads else EngineProvider.shared()
        self._pools: dict[str | None, PoolGroup] = {}
        self._pool_lock = threading.Lock()
        self._options_cache: dict[tuple[Any, ...], _core.RequestOptions] = {}
        self._closed = False
        self._env_proxies: dict[tuple[str, str], ProxyConfig | None] = {}
        self._bridge: LoopBridge | None = None  # last event loop bridge (async client)
        self._default_options: list[_core.RequestOptions | None] = [None, None]  # [stream=False, True]

    # ---------------------------------------------------------- properties
    @property
    def is_closed(self) -> bool:
        return self._closed

    # ------------------------------------------------------- request build
    def _merge_url(self, url: str | URL) -> URL:
        parsed = URL.parse(url)
        if not parsed.is_absolute:
            if self.base_url is None:
                raise InvalidRequestError(f"relative URL {str(url)!r} without base_url")
            # base_url acts as a prefix: base "/api" + "users" -> "/api/users"
            base = self.base_url
            joined = base.path.rstrip("/") + "/" + str(url).lstrip("/")
            parsed = URL.parse(f"{base.scheme}://{base.netloc}{joined}")
        if parsed.scheme not in ("http", "https"):
            raise InvalidRequestError(f"unsupported URL scheme: {parsed.scheme!r}")
        return parsed

    def build_request(
        self,
        method: str,
        url: str | URL,
        *,
        params: QueryParams = None,
        headers: HeadersInput = None,
        content: bytes | str | None = None,
        data: Mapping[str, Any] | None = None,
        files: FilesInput | None = None,
        json: Any = None,
        json_given: bool = False,
        cookies: Mapping[str, str] | None = None,
        timeout: Timeout | float | None | UseClientDefault = USE_CLIENT_DEFAULT,
        http_version: HTTPVersion | None = None,
    ) -> Request:
        """Create a :class:`Request` with client defaults merged in."""
        target = self._merge_url(url)
        if params is not None:
            target = target.with_query(params)
        merged = self.headers.copy()
        if headers is not None:
            merged.update(headers)
        body = self._encoder.encode(
            content=content, data=data, json=json, files=files, json_given=json_given or json is not None
        )
        if body.content_type and "content-type" not in merged:
            merged["Content-Type"] = body.content_type
        if cookies:
            extra = "; ".join(f"{k}={v}" for k, v in cookies.items())
            existing = merged.get("cookie")
            merged["Cookie"] = f"{existing}; {extra}" if existing else extra
        if target.username and "authorization" not in merged:
            merged["Authorization"] = BasicAuth(target.username, target.password).header
            target = target.without_credentials()
        return Request(
            method=method,
            url=target.without_fragment(),
            headers=merged,
            content=body.content,
            timeout=None if isinstance(timeout, UseClientDefault) else Timeout.of(timeout),
            http_version=http_version,
        )

    # ----------------------------------------------------------- transport
    def _proxy_for(self, url: URL) -> ProxyConfig | None:
        if self.config.proxy is not None:
            return self.config.proxy
        if self.config.trust_env:
            # Environment proxies are resolved once per (scheme, host) per client.
            key = (url.scheme, url.host)
            try:
                return self._env_proxies[key]
            except KeyError:
                proxy = ProxyConfig.from_environment(url.scheme, url.host)
                if len(self._env_proxies) < 256:
                    self._env_proxies[key] = proxy
                return proxy
        return None

    def _pool_for(self, url: URL) -> _core.Pool:
        proxy = self._proxy_for(url)
        key = proxy.url if proxy else None
        group = self._pools.get(key)
        if group is None:
            with self._pool_lock:
                if self._closed:
                    raise RuntimeError("client is closed")
                group = self._pools.get(key)
                if group is None:
                    shards = self.config.limits.pool_shards or self._engine.threads
                    group = PoolGroup(self._engine, self.config.pool_options(proxy), shards)
                    self._pools[key] = group
        return group.pick()

    def _wire_headers(self, request: Request) -> list[tuple[str, str]]:
        if self.config.cookies and "cookie" not in request.headers:
            cookie = self.cookies.header_for(request.url)
            if cookie:
                request.headers["Cookie"] = cookie
        return request.headers.raw()

    def _options(self, request: Request, stream: bool) -> _core.RequestOptions:
        if request.timeout is None and request.http_version is None:
            opts = self._default_options[stream]
            if opts is not None:
                return opts
            opts = self._default_options[stream] = self._build_options(request, stream)
            return opts
        return self._build_options(request, stream)

    def _build_options(self, request: Request, stream: bool) -> _core.RequestOptions:
        timeout = request.timeout or self.config.timeout
        version = request.http_version if request.http_version is not None else self.config.http_version
        limits = self.config.limits
        key = (
            timeout,
            stream,
            int(version),
            self.config.decompress,
            limits.max_response_body,
            limits.max_decompressed_body,
        )
        opts = self._options_cache.get(key)
        if opts is None:
            opts = _core.RequestOptions()
            timeout.apply(opts)
            opts.stream = stream
            opts.decompress = self.config.decompress
            opts.max_body_size = limits.max_response_body
            opts.max_decoded_size = limits.max_decompressed_body
            opts.version = int(version)
            if len(self._options_cache) < 64:
                self._options_cache[key] = opts
        return opts

    def _native_call(self, request: Request, stream: bool) -> tuple[Any, ...]:
        url = request.url
        return (
            request.method,
            url.scheme,
            url.host,
            url.effective_port,
            url.target,
            self._wire_headers(request),
            request.content,
            self._options(request, stream),
        )

    def _store_cookies(self, response: Response) -> None:
        if self.config.cookies and response._native.has_header("set-cookie"):
            set_cookie = response.headers.get_all("set-cookie")
            if set_cookie:
                self.cookies.extract(response.request.url, set_cookie)

    # ----------------------------------------------- redirects + auth flow
    def _resolve_redirects(self, follow: bool | UseClientDefault) -> RedirectConfig:
        if isinstance(follow, UseClientDefault):
            return self.config.redirects
        return replace(self.config.redirects, follow=follow)

    @staticmethod
    def _redirect_request(request: Request, response: Response) -> Request:
        location = response.headers["location"]
        url = request.url.join(location)
        if url.scheme not in ("http", "https"):
            raise InvalidRequestError(f"refusing redirect to {url.scheme!r} URL")
        method = request.method
        status = response.status_code
        if (status == 303 and method != "HEAD") or (status in (301, 302) and method == "POST"):
            method = "GET"
        headers = request.headers.copy()
        content = request.content
        if method != request.method:
            content = None
            for h in ("content-type", "content-length", "content-encoding", "transfer-encoding"):
                headers.pop(h, None)
        if url.origin != request.url.origin:
            for h in _STRIP_ON_REDIRECT:
                headers.pop(h, None)
        else:
            headers.pop("cookie", None)  # recomputed from the jar
        return Request(method, url.without_fragment(), headers, content, request.timeout, request.http_version)

    def _flow(self, request: Request, auth: Auth, redirects: RedirectConfig) -> Generator[Request, Response, Response]:
        """Sans-I/O driver: yields requests to send, receives responses."""
        history: list[Response] = []
        no_auth = type(auth) is NoAuth
        auth_origin = request.url.origin
        while True:
            # Credentials belong to the origin they were given for: never run
            # the auth flow for a redirect target on another scheme/host/port.
            if not no_auth and request.url.origin != auth_origin:
                no_auth = True
            if no_auth:  # fast path: no auth generator
                response = yield request
            else:
                auth_gen = auth.auth_flow(request)
                outgoing = next(auth_gen)
                while True:
                    response = yield outgoing
                    try:
                        outgoing = auth_gen.send(response)
                    except StopIteration:
                        break
            if not redirects.follow or not response.is_redirect:
                response.history = history
                return response
            if len(history) >= redirects.max_redirects:
                raise TooManyRedirects(f"exceeded {redirects.max_redirects} redirects")
            history.append(response)
            request = self._redirect_request(request, response)

    def _effective_auth(self, auth: AuthInput | UseClientDefault) -> Auth:
        return self.auth if isinstance(auth, UseClientDefault) else _coerce_auth(auth)

    def _close_pools(self) -> None:
        with self._pool_lock:
            self._closed = True
            pools = list(self._pools.values())
            self._pools.clear()
        for pool in pools:
            pool.close_sync()

    # ------------------------------------------------------------ websocket
    def _ws_target(self, url: str | URL) -> URL:
        raw = str(url)
        if raw.startswith(("ws://", "wss://")):
            parsed = URL.parse(raw)
        else:
            parsed = self._merge_url(url)
            parsed = replace(parsed, scheme="wss" if parsed.scheme == "https" else "ws")
        if parsed.scheme not in ("ws", "wss"):
            raise InvalidRequestError("websocket URLs must use ws:// or wss://")
        return parsed
