# Safe defaults

Defaults are chosen for internet-facing use; every limit is a config field.
[`HardenedServerConfig`](security-profile.md) has stricter ones for some of them.

* **Server:** request smuggling defences (no CL+TE, obs-fold, bare CR/LF,
  non-`chunked` transfer codings, HTTP/0.9, `Upgrade` with a body); trailers
  never merge into request headers; Host / `:authority` syntax checked and
  `request.secure` taken from the transport; `X-Forwarded-For` believed only
  from [`trusted_proxies`](behind-a-reverse-proxy), by default from nobody, and
  `X-Forwarded-Proto` and `X-Forwarded-Host` only if you [turn that on](public-origin)
  (others are ignored, or [refused](strict-forwarded) if you want); header, body-read, h2c-sniff,
  write and keep-alive timeouts; HTTP/2 rapid-reset, CONTINUATION and
  SETTINGS flood limits; a request whose HTTP/2 or HTTP/3 stream was reset keeps its place among the streams of
  its connection until the application is done with it: its handler ended, and nothing holds the request object
  any more. So resets don't get a client more handlers. The places are `HTTP2Config.max_concurrent_streams`, where
  a request without one is refused with `REFUSED_STREAM` and clients may repeat it, and
  `HTTP3Config.max_streams_bidi`, where the client has to wait for one. Don't keep request objects after the
  response: behind a proxy, they take places from other users of the connection; at most 10,000 connections per process by default
  (`ServerLimits.max_connections`, TCP and QUIC together, counting handshakes
  in progress), but no
  [limit per client address](connections-per-client) unless you set one, nor one on a client's
  [running requests](requests-per-client);
  [adopted connections](adopted-listeners) and
  [streams](adopted-streams) count for both, by the address
  they are declared with, and the server never takes a socket or a stream it
  is not handed; an
  HTTP/1.1 connection closed with unread input (a refused or unread body,
  pipelined requests) is half-closed (after a TLS close_notify) and drained
  for at most 2 s / 256 KiB first (fixed bounds, not configurable), so the
  kernel does not reset it before the client read the response; a client
  that pipelines HTTP/1.1 requests without reading the responses makes the
  server hold at most 16 of them (`HTTP1Config.max_pipelined`), and the next
  request waits while a file or more than 64 KiB is still to be written;
  `repr(request)` and the access log leave out the query, which often holds
  secrets. A handler is not cancelled when its client disconnects, so no step of
  it is cut short; [`ClientDisconnect.CANCEL`](client-disconnects) changes that
  for `async def` handlers, and skips `def` handlers that still wait for a thread.
* **Server configuration** that could not work, or would silently not apply, is
  refused with a `ValueError` when it is made: timeouts that are not finite, a
  [listener without an HTTP version](http-versions), certificate pins on a
  server, a `server_header` that is no valid header value.
* **CORS:** off, so scripts on other origins can't read responses. Allowed
  origins are [listed exactly](cors.md); a wildcard with credentials is refused.
* **Authentication:** no login required by default. With an
  [`AuthConfig`](authentication.md), every route without `AuthPolicy.PUBLIC` needs a login.
  Routes are open to all addresses unless they or the
  [application](application-networks) have [`networks`](route-networks).
* **Plain HTTP:** a listener without TLS serves every route. To redirect clients to HTTPS, or to allow HTTP for some
  routes or networks only, set [`plain_http`](plain-http).
* **Hosts:** a request may name any. A server without a login, or on a private network, should list its own
  in [`ServerConfig.allowed_hosts`](allowed-hosts).
* **Requests from other sites** are not refused. If browsers log in with cookies, turn that on
  with [`Application(cross_site=...)`](cross-site-requests).
* **Security events:** none are reported. Turn them on with
  [`Application(on_security_event=...)`](security-events.md), and for what the server refuses
  before a handler runs with [`Application(refusals=...)`](early-refusals).
* **Security headers** such as `X-Content-Type-Options` are not sent by default. Turn
  on the [preset](security-headers) with `ServerConfig.security_headers`.
* **WebSocket:** per-message and per-connection inbound byte caps
  (`max_message_size`, `max_queue_bytes`), optional `max_decompressed_ratio`,
  a `write_timeout`, and at most one pending pong; durations must be finite,
  and only `None` or 0 turn `write_timeout` and `ping_interval` off. The server does **not**
  check the `Origin` header by default. Browsers send cookies with
  cross-site WebSocket handshakes, so cookie-authenticated endpoints must set
  `WebSocketConfig(allowed_origins={"same-origin"}, require_origin=True)` or list
  exact origins (a handshake with another `Origin` gets 403). Without
  `require_origin`, a handshake that has no `Origin`, from a non-browser client, is
  accepted. Behind a proxy, `"same-origin"` needs the [public origin](public-origin). The
  application's settings also apply where a handler passes a config
  of its own [without them](#websocket-per-socket-settings). See
  [origins and authentication](websocket-origins).
* **Client, responses:** an HTTP/1 body without a length ends with its connection.
  If the connection is reset, or a TLS connection ends without `close_notify`, the
  body may be cut short and the request fails. So does a response with a transfer
  coding other than `chunked`. A streamed body whose reader is slow is
  held back once 1 MiB is queued, plus the HTTP/2 or HTTP/3 window of its stream
  (`Limits.h2_initial_window_size` and `Limits.h3_initial_max_stream_data`, 4 MiB); it
  doesn't hold back other requests on the same connection. Each response that isn't
  read can take up that much memory, about 5 MiB with the defaults.
* **Client:** credentials and cookies passed with a request (`auth=`,
  `cookies=`, the `Authorization` and `Cookie` headers) are dropped on a
  redirect to another origin (scheme, host or port), while the cookie jar
  chooses its [cookies for the new URL](cookies-across-redirects). Other
  headers, such as `X-Api-Key`, are sent there too.
  The client removes credentials from a request URL (`https://user:pw@host/`)
  and uses them for Basic auth unless the request has its own `Authorization`
  header. It ignores credentials in a redirect's `Location`.
  A redirect may lead to any address, also from a public server into the local network, unless
  you set [`RedirectZones.NO_MORE_PRIVATE`](redirect-zones).

  With `base_url`, a relative reference that parses with credentials
  (`//user:pw@host/x`) raises `InvalidRequestError`. Text that looks like
  credentials in a path is sent as part of the path. For example, with
  `base_url="https://api.example.com/v1"`, the input `user:pw@host/x` requests
  `https://api.example.com/v1/user:pw@host/x`. Keep secrets out of paths.

  The request method, target and host are validated for every protocol.
  Buffered response bodies are capped by `Limits.max_response_body` and
  decompressed bodies by `Limits.max_decompressed_body` (256 MiB each by
  default; stream larger downloads). The cookie jar parses `Set-Cookie` per RFC 6265
  (unknown attributes ignored, lifetimes capped at 400 days), refuses
  single-label and `<registry>.<cc>` domains, `__Secure-` / `__Host-` misuse
  and insecure overwrites of `Secure` cookies, and holds at most 50 cookies
  per domain and 3000 in total. It has no Public Suffix List: other shared
  suffixes (`github.io`, ...) are not recognised. Cookies given without a
  domain (`SyncClient(cookies={...})` / `AsyncClient(cookies={...})`, `client.cookies.set(name, value)`) belong
  to the host of `base_url`, otherwise to the host of the first request the
  client sends (before any redirect), and are only sent there, over https only
  if that URL is https. The first request decides this even if the jar is
  empty at that time, and `client.cookies.clear()` doesn't change it. It also
  decides if it fails: the jar is bound when the headers are prepared, before
  the lookup, the `address_filter` and the connection, so a refused or
  unreachable URL still becomes the origin. If the first URL is not yours to
  choose, bind the jar up front, with `base_url` or
  `client.cookies.bind(URL.parse("https://api.example.com"))`, or name the host
  with `domain=` (and `secure=True` for https only). With a
  client that talks to several hosts, such as the shared
  `SyncClient.default()` / `AsyncClient.default()`, set the cookies of other
  hosts with `domain=`:
  `client.cookies.set(name, value, domain="other.example")` (its subdomains get
  the cookie too).

  `client.cookies.origin` is `None` until the jar is bound. It then holds
  the scheme, host and port of the original URL. It preserves a trailing
  dot in the host. Cookie matching ignores that dot, so `example.com.` and
  `example.com` match the same cookies.

  A standalone `CookieJar` binds when you call `bind(url)` or first look up
  a URL with a usable host. For `/path` and `http://./`, the host is empty
  after removing a trailing dot. Both `cookies_for(url)` and `header_for(url)`
  return no cookies and leave the binding unchanged in these cases.

  A client's first request to `http://./` binds the jar to `.` before any
  redirect. The jar then never sends cookies set without a domain. The same
  applies if you explicitly bind to `http://./` or to a path such as
  `URL.parse("api.example.com")`. Pass a full URL to `bind()`.

  The `path=` and `secure=True` arguments to `client.cookies.set()` apply
  before and after the first request. Cookies with the same name and
  different paths are separate. `client.cookies.get(name)` returns the
  first in the jar.
  `cookie_jar=False` turns the jar off.

  (cookies-across-redirects)=
  *Cookies across redirects:* for every request, redirects included, the jar
  selects cookies by host (or `Domain`), path and `Secure`. As in browsers
  (RFC 6265), the port doesn't count: another port of the same host gets the
  jar's cookies, also those given without a domain, although it is another
  origin and gets no credentials. A `Secure` cookie is not sent over http, a
  cookie without a domain not to other hosts, and one with a domain also to its
  subdomains. If a service on another port must not see the cookies, turn the
  jar off, or turn redirects off (`follow_redirects=False`) and use a separate
  client for that service. Both clients do the same.

  *Caps:* the limits of 50 and 3000 cookies count stored cookies. Cookies given
  without a domain wait, in any number, until the jar is bound to its host;
  then they are stored one after another and the caps apply: of 60, the 50
  newest are kept and sent. With `base_url` they are bound from the start.
  Cookies set with `domain=` are stored, and capped, at once.
* **Client, Unix domain sockets:** off unless you set
  [`unix_path`](client-unix-socket). A client with one connects to nothing
  else: it refuses a redirect to another origin, uses no proxy (those of the
  environment included) and never HTTP/3, and it refuses `address_filter`,
  `resolver`, `proxy` and `local_address` when it is made rather than ignore
  them. `https://` URLs still verify the certificate for the URL's host.
* **Secrets in output:** error messages of `raise_for_status()` and the
  `repr()` of requests, headers, cookies and configuration leave out
  credentials; see [what is hidden](secrets-in-output). `TLSConfig.keylog_file`
  is off by default and only writes to a [private file](tls-key-log).
* **URLs** are parsed as browsers parse them (the WHATWG URL Standard, with
  the bundled [ada](https://github.com/ada-url/ada) parser), so a URL reaches
  the host a browser would: `\` reads as `/` in http(s) URLs
  (`http://a\@b/` is host `a`), legacy IPv4 forms are canonical (`127.1` is
  `127.0.0.1`), non-ASCII host names go through IDNA UTS 46 as browsers
  apply it (`straße.example` is `xn--strae-oqa.example`), and redirects are
  resolved with the same rules. Dot segments are resolved on the client
  too, also against `base_url` (`base_url="https://h/api/"` plus `"../x"`
  or `"%2e%2e/x"` requests `https://h/x`). Unlike a browser, whitespace and
  control characters anywhere in a URL are refused with
  `InvalidRequestError` rather than silently dropped, and so are IPv6 zone
  ids (`[fe80::1%25eth0]`) and the host characters `"`, `` ` ``, `{` and
  `}`, which WHATWG allows but RFC 3986 does not. A `URL` parsed from text
  joins as that text does: `base.join(URL.parse(s)) == base.join(s)`, also
  for references that depend on the base (`"https:x"` is relative to an
  https base, though `URL.parse("https:x")` alone is `https://x/`), and a
  scheme-relative `//h:80/x` keeps its port.
* **Strict URLs:** `URL.parse(text, strict=True)` is for guards that vet a URL
  before the client requests it. It gives the URL the client requests, or
  raises `InvalidURL` (an `InvalidRequestError`) where the text leaves room
  for another destination or path; see [vetting URLs](destinations.md#vetting-a-url).
* **Server URLs:** `request.url` takes its host and port from the `Host`
  header (HTTP/1) or `:authority` (HTTP/2, HTTP/3), never from an
  origin-form target such as `//evil/x` or `/\evil`. For an absolute-form
  target (`GET http://other.example:99/p`, RFC 9112 3.2.2) the target's
  authority replaces `Host`, so `request.host` and `request.url` say
  `other.example:99`, whatever `Host` was sent. A `Host` that is not
  already canonical (`%65vil.example`, `0x7f.1`, `1`) or not a valid host
  makes `request.url` raise `HTTPBadRequest` (a 400), rather than naming
  another host than the peer wrote; equivalent spellings of the same
  endpoint (IPv6 literals such as `[0:0::1]`, ports such as `:080`) are
  accepted. Path and query are taken as sent,
  without dot-segment or backslash normalisation, as routing sees them
  (`unquote(request.url.path) == request.path`; raw non-ASCII bytes are
  percent-encoded there and decoded as UTF-8 in `request.path`).
  Routing also tells an encoded slash (`%2F`), which is part of its segment,
  from a separator; `request.path` doesn't. [`strict_paths`](strict-paths)
  refuses such paths, and empty and dot segments, if the application doesn't use them.
  The query views agree with it: `request.query_string` is
  `request.url.query` (a `#`, which any peer can send, and raw non-ASCII
  bytes, which HTTP/2 and HTTP/3 peers can send, percent-encoded) and `request.query` decodes values as
  UTF-8. `request.path_qs` is the path and query in one string (also `*`),
  with the same escaping; `request.raw_path` is the path alone. A request target must be origin-form (`/p?q`) or, for `OPTIONS`
  only, `*`: any other target (`GET ftp://h/x`, `GET * HTTP/1.1`, an HTTP/2
  or HTTP/3 `:path` such as `x://h/x` sent with a non-http `:scheme`) is
  answered 400 before routing; plain `CONNECT` is answered 405. (An HTTP/2
  `GET *` with an http(s) `:scheme` is reset by nghttp2 before it gets that
  far.) For `OPTIONS *`, `request.path` and
  `request.url.path` are `*` and `str(request.url)` is the origin
  (`http://h`, the target URI of RFC 9112 3.3), not `http://h/*`.
