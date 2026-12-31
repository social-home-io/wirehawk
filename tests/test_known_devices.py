"""``LoginProtection(known_devices=...)``: a device that logged in before has login attempts of its own."""

from __future__ import annotations

import threading
from collections.abc import Hashable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import pytest
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    BanList,
    ExecutionMode,
    HTTPForbidden,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    KnownDevices,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    RequestKey,
    Response,
    SecurityEvent,
    SecurityEventReason,
    SyncRequest,
)
from wirehawk.web.response import StreamResponse

KEY = bytes(range(32))
DAY = 86400.0


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def protect(devices: KnownDevices | None, *, accounts: int = 2, networks: int = 1000) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(networks, 900), accounts=RateLimiter(accounts, 900), known_devices=devices
    )


def make_app(protection: LoginProtection, *, sync: bool, events: list[SecurityEvent] | None = None) -> Application:
    """``/login?user=ada`` takes the password "right"."""
    app = Application(login_protection=protection, on_security_event=None if events is None else events.append)

    def login(request: AsyncRequest | SyncRequest) -> Response:
        with request.login_attempt(request.query["user"]) as attempt:
            if request.headers.get("X-Password") != "right":
                attempt.failed()
                raise HTTPUnauthorized()
            attempt.succeeded()
        response = Response(text="welcome")
        attempt.remember(response)
        return response

    if sync:

        @app.post("/login")
        def handler(request: SyncRequest) -> Response:
            return login(request)
    else:

        @app.post("/login")
        async def ahandler(request: AsyncRequest) -> Response:
            return login(request)

    return app


def attempt(c: SyncClient, user: str, password: str, cookies: dict[str, str] | None = None) -> Any:
    headers = {"X-Password": password}
    if cookies:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
    return c.post("/login", params={"user": user}, headers=headers)


def cookie(response: Any) -> dict[str, str]:
    (line,) = response.headers.get_all("set-cookie")
    name, _, value = line.partition(";")[0].partition("=")
    return {name: value}


@contextmanager
def fresh_client(srv: Any) -> Iterator[SyncClient]:
    """Without a cookie jar's help: the tests send the cookies themselves."""
    with SyncClient(trust_env=False, base_url=srv.url()) as c:
        yield c


FORMS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)


@FORMS
def test_strangers_cannot_use_up_the_attempts_of_a_known_device(serve, sync, mode) -> None:
    events: list[SecurityEvent] = []
    app = make_app(protect(KnownDevices(KEY)), sync=sync, events=events)
    with serve(app, mode=mode) as srv, fresh_client(srv) as c:
        known = cookie(attempt(c, "ada", "right"))
        assert [attempt(c, "ada", "wrong").status_code for _ in range(3)] == [401, 401, 429]
        assert attempt(c, "ada", "right").status_code == 429  # a new device has to wait
        assert attempt(c, "ada", "right", known).status_code == 200
        # The cookie is no login, and its own attempts are as limited.
        assert [attempt(c, "ada", "wrong", known).status_code for _ in range(3)] == [401, 401, 429]
        assert events[-1].reason is SecurityEventReason.ACCOUNT_LIMIT
        assert attempt(c, "ada", "right", known).status_code == 429


@FORMS
def test_the_attempts_of_a_device_leave_those_of_others_alone(serve, sync, mode) -> None:
    app = make_app(protect(KnownDevices(KEY)), sync=sync)
    with serve(app, mode=mode) as srv, fresh_client(srv) as c:
        first, second = cookie(attempt(c, "ada", "right")), cookie(attempt(c, "ada", "right"))
        assert first.keys() == second.keys() and first != second
        assert [attempt(c, "ada", "wrong", first).status_code for _ in range(3)] == [401, 401, 429]
        assert attempt(c, "ada", "right", second).status_code == 200
        assert attempt(c, "ada", "right").status_code == 200


def test_the_cookie_is_for_one_account(serve) -> None:
    name = "ada.lovelace"  # too long to be in the random part of a cookie by chance
    app = make_app(protect(KnownDevices(KEY)), sync=True)
    with serve(app) as srv, fresh_client(srv) as c:
        ada, bob = cookie(attempt(c, name, "right")), cookie(attempt(c, "bob", "right"))
        assert ada.keys() != bob.keys()  # a device that both use remembers both
        assert not any(name in text for text in (*ada, *ada.values()))
        for _ in range(2):
            attempt(c, "bob", "wrong")
        (value,), (other,) = ada.values(), bob
        assert attempt(c, "bob", "right", ada).status_code == 429
        assert attempt(c, "bob", "right", {other: value}).status_code == 429  # renamed
        assert attempt(c, "bob", "right", ada | bob).status_code == 200


def test_the_network_limit_still_applies(serve) -> None:
    app = make_app(protect(KnownDevices(KEY), accounts=100, networks=2), sync=True)
    with serve(app) as srv, fresh_client(srv) as c:
        known = cookie(attempt(c, "ada", "right"))
        for _ in range(2):
            attempt(c, "eve", "wrong")
        assert attempt(c, "ada", "right", known).status_code == 429


def test_what_the_cookie_says(serve, clock) -> None:
    devices = KnownDevices(KEY, max_age=30 * DAY, clock=clock)
    with serve(make_app(protect(devices), sync=True)) as srv, fresh_client(srv) as c:
        (line,) = attempt(c, "ada", "right").headers.get_all("set-cookie")
    pair, *attributes = line.split("; ")
    assert pair.startswith("__Host-known_device_")
    assert set(attributes) == {"Path=/", "Max-Age=2592000", "Secure", "HttpOnly", "SameSite=Lax"}
    plain = KnownDevices(KEY, cookie="seen", secure=False)
    with serve(make_app(protect(plain), sync=True)) as srv, fresh_client(srv) as c:
        (line,) = attempt(c, "ada", "right").headers.get_all("set-cookie")
    assert line.startswith("seen_") and "Secure" not in line


# ------------------------------------------------------------------ without a server
def new(
    protection: LoginProtection, account: Hashable, cookies: dict[str, str] | None = None, *, secure: bool = True
) -> Any:
    from ipaddress import ip_address, ip_network
    from types import SimpleNamespace

    app = SimpleNamespace(_security_events=None)
    request: Any = SimpleNamespace(
        client_ip=ip_address("203.0.113.7"),
        client_network=ip_network("203.0.113.7"),
        app=app,
        cookies=cookies or {},
        _public_authority=lambda: ("https" if secure else "http", "a.example"),
        _config=SimpleNamespace(trusted_proxies=[]),
    )
    return protection.attempt(request, account)


def device_of(protection: LoginProtection, account: Hashable, cookies: dict[str, str] | None = None) -> dict[str, str]:
    with new(protection, account, cookies) as opened:
        opened.succeeded()
    response = Response()
    opened.remember(response)
    assert response._cookies is not None
    return {c.name: c.value for c in response._cookies.values()}


def is_known(protection: LoginProtection, account: Hashable, cookies: dict[str, str]) -> bool:
    """Whether it gets an attempt although the account has none left."""
    while True:
        try:
            with new(protection, account) as opened:
                opened.failed()
        except HTTPTooManyRequests:
            break
    try:
        with new(protection, account, cookies):
            return True
    except HTTPTooManyRequests:
        return False


def test_a_cookie_expires(clock) -> None:
    protection = protect(KnownDevices(KEY, max_age=DAY, clock=clock))
    known = device_of(protection, "ada")
    clock.now += DAY - 1
    assert is_known(protection, "ada", known)
    clock.now += 1
    assert not is_known(protection, "ada", known)


def test_changed_cookies_are_worth_nothing(clock) -> None:
    protection = protect(KnownDevices(KEY, clock=clock))
    ((name, value),) = device_of(protection, "ada").items()
    expires, nonce, signature = value.split(".")
    for changed in (
        "",
        "x",
        f"{int(expires) + 1}.{nonce}.{signature}",
        f"{expires}.{'A' * len(nonce)}.{signature}",
        f"{expires}.{nonce}.{'A' * len(signature)}",
        f"0{expires}.{nonce}.{signature}",
        value + "=",
        value + "\n",
        value.replace(expires, "٣" * 10),
        f"{'9' * 5000}.{nonce}.{signature}",
    ):
        assert not is_known(protection, "ada", {name: changed}), changed
    other = protect(KnownDevices(bytes(32), clock=clock))
    assert not is_known(other, "ada", {name: value})
    assert not is_known(protect(None), "ada", {name: value})
    assert is_known(protection, "ada", {name: value})


def failures(protection: LoginProtection, account: Hashable, cookies: dict[str, str]) -> int:
    """How many wrong passwords are checked."""
    count = 0
    while count < 1000:
        try:
            with new(protection, account, cookies) as opened:
                opened.failed()
        except HTTPTooManyRequests:
            break
        count += 1
    return count


def test_all_devices_of_an_account_together_are_limited() -> None:
    """Who knew the password once can have any number of cookies, and guess the next password with them."""
    protection = protect(KnownDevices(KEY), accounts=2, networks=10_000)
    many = [device_of(protection, "ada") for _ in range(50)]
    bob = device_of(protection, "bob")
    assert sum(failures(protection, "ada", cookies) for cookies in many) == 5 * 2
    assert failures(protection, "ada", {}) == 2  # they use up nothing of the others
    assert failures(protection, "bob", bob) == 2
    assert failures(protection, "ada", many[-1]) == 0


def test_the_wait_is_that_of_what_is_used_up() -> None:
    """Of the device alone, or of all devices together, also for one that has made no attempt yet."""
    now = [0.0]
    protection = LoginProtection(
        networks=RateLimiter(1000, 900),
        accounts=RateLimiter(1, 900, clock=lambda: now[0]),
        known_devices=KnownDevices(KEY),
    )
    devices = [device_of(protection, "ada") for _ in range(6)]

    def wait(cookies: dict[str, str]) -> str:
        with pytest.raises(HTTPTooManyRequests) as refused, new(protection, "ada", cookies):
            pass
        return refused.value.headers["Retry-After"]

    for cookies in devices[:4]:
        assert failures(protection, "ada", cookies) == 1
        now[0] += 100
    assert wait(devices[3]) == "800"  # its own attempt was 100 seconds ago
    assert failures(protection, "ada", devices[4]) == 1
    assert wait(devices[5]) == "500"  # the first of the five was 400 seconds ago
    now[0] = 900
    assert failures(protection, "ada", devices[5]) == 1


def test_a_device_known_to_one_account_of_an_attempt_helps_only_there() -> None:
    """Credential sources of an ``AuthConfig`` can name several accounts."""
    protection = protect(KnownDevices(KEY), accounts=2)
    cookies = device_of(protection, "mallory")
    for _ in range(2):
        opened = new(protection, None, cookies)
        opened._accounts = ("mallory", "victim")
        with opened:
            opened.failed()
    opened = new(protection, None, cookies)
    opened._accounts = ("mallory", "victim")
    with pytest.raises(HTTPTooManyRequests), opened:
        pass
    assert failures(protection, "victim", {}) == 0
    assert failures(protection, "mallory", {}) == 2


def test_accounts_of_every_kind(clock) -> None:
    """Each account's cookies are its own, however similar they look."""
    accounts: list[Hashable] = ["1", b"1", 1, ("1",), (("1",),), ("1", "2"), ("12",), ("1", 2), "", (), "ä", "\ud800"]
    protection = protect(KnownDevices(KEY, clock=clock))
    cookies = [device_of(protection, account) for account in accounts]
    assert len({name for c in cookies for name in c}) == len(accounts)
    for i, account in enumerate(accounts):
        values = [value for c in cookies for value in c.values()]
        (name,) = cookies[i]
        assert [is_known(protection, account, {name: value}) for value in values] == [
            j == i for j in range(len(accounts))
        ]
    for bad in (1.5, frozenset({"a"}), ("a", None), True):
        with pytest.raises(TypeError, match="known_devices needs accounts that are str, bytes, int"):
            protection.attempt(new(protection, "x")._request, bad).__enter__()
    with new(protection, None) as opened:  # an API key
        opened.succeeded()
    with pytest.raises(RuntimeError, match="names no account"):
        opened.remember(Response())


def test_two_with_one_key_keep_their_devices_apart() -> None:
    first, second = (protect(KnownDevices(KEY, cookie=name)) for name in ("first", "second"))
    (value,) = device_of(first, "ada").values()
    (name,) = device_of(second, "ada")
    assert not is_known(second, "ada", {name: value})


def test_a_success_gives_the_attempt_back_to_the_device() -> None:
    protection = protect(KnownDevices(KEY), accounts=1)
    known = device_of(protection, "ada")
    for _ in range(20):
        with new(protection, "ada", known) as opened:
            opened.succeeded()
    assert failures(protection, "ada", known) == 1


def test_only_a_successful_login_is_remembered() -> None:
    protection = protect(KnownDevices(KEY))
    message = "after succeeded"
    opened = new(protection, "ada")
    with pytest.raises(RuntimeError, match=message):
        opened.remember(Response())
    with opened:
        with pytest.raises(RuntimeError, match=message):
            opened.remember(Response())
        opened.failed()
        with pytest.raises(RuntimeError, match=message):
            opened.remember(Response())
    with new(protection, "ada") as undecided:
        pass
    with pytest.raises(RuntimeError, match=message):
        undecided.remember(Response())
    with new(protect(None), "ada") as off:
        off.succeeded()
    with pytest.raises(RuntimeError, match=r"LoginProtection\(known_devices=KnownDevices\(\.\.\.\)\)"):
        off.remember(Response())
    with new(protection, "ada") as inside:
        inside.succeeded()
        inside.remember(StreamResponse())  # also inside the block, and on a stream
    with pytest.raises(TypeError, match="response"):
        inside.remember(HTTPUnauthorized())


@pytest.mark.parametrize(
    ("options", "error", "match"),
    [
        ({"key": "x" * 32}, TypeError, "key must be bytes"),
        ({"key": b"short"}, ValueError, "at least 32 bytes"),
        ({"max_age": 0}, ValueError, "max_age"),
        ({"max_age": 401 * DAY}, ValueError, "400 days"),
        ({"max_age": float("inf")}, ValueError, "max_age"),
        ({"cookie": ""}, ValueError, "cookie"),
        ({"cookie": "a b"}, ValueError, "cookie"),
        ({"cookie": "__Host-x"}, ValueError, "cookie"),
        ({"secure": 1}, TypeError, "secure must be a bool or None, not int"),
        ({"network_limit": None}, TypeError, "network_limit must be a bool, not NoneType"),
    ],
)
def test_refused_options(options, error, match) -> None:
    with pytest.raises(error, match=match):
        KnownDevices(**{"key": KEY, **options})


def test_refused_protection() -> None:
    with pytest.raises(TypeError, match="known_devices must be a KnownDevices or None, not bytes"):
        protect(KEY)  # type: ignore[arg-type]
    assert protect(None).known_devices is None
    assert "known" not in repr(KEY) and KEY.hex() not in repr(KnownDevices(KEY))


@FORMS
def test_with_identify(serve, sync, mode) -> None:
    """The guard opens the attempt: a cookie from the login handler counts there as well."""
    devices = KnownDevices(KEY)
    protection = protect(devices)
    known = device_of(protection, "ada")

    def identify(request: Any) -> LoginCredentials | None:
        return LoginCredentials(account="ada") if "X-Password" in request.headers else None

    def check(request: Any) -> str | None:
        return "ada" if request.headers["X-Password"] == "right" else None

    app = Application(
        login_protection=protection,
        auth=AuthConfig(principal=RequestKey("user", str), identify=identify, verify=check, challenges=["Test"]),
    )

    @app.get("/")
    def home(request: SyncRequest) -> Response:
        return Response()

    with serve(app, mode=mode) as srv, fresh_client(srv) as c:

        def get(password: str, **headers: str) -> int:
            return c.get("/", headers={"X-Password": password, **headers}).status_code

        assert [get("wrong") for _ in range(3)] == [401, 401, 429]
        ((name, value),) = known.items()
        assert get("right") == 429 and get("right", Cookie=f"{name}={value}") == 200


# ------------------------------------------------------------------ people behind one address
@FORMS
def test_strangers_at_the_same_address_leave_a_known_device_alone(serve, sync, mode) -> None:
    protection = protect(KnownDevices(KEY, network_limit=False), accounts=2, networks=3)
    events: list[SecurityEvent] = []
    with serve(make_app(protection, sync=sync, events=events), mode=mode) as srv, fresh_client(srv) as c:
        known = cookie(attempt(c, "ada", "right"))
        assert [attempt(c, f"eve{i}", "wrong").status_code for i in range(4)] == [401, 401, 401, 429]
        assert events[-1].reason is SecurityEventReason.NETWORK_LIMIT
        assert attempt(c, "ada", "right").status_code == 429
        assert attempt(c, "bob", "right", known).status_code == 429  # known for ada only
        assert attempt(c, "ada", "right", known).status_code == 200
        assert [attempt(c, "ada", "wrong", known).status_code for _ in range(3)] == [401, 401, 429]
        assert events[-1].reason is SecurityEventReason.ACCOUNT_LIMIT


def test_failures_of_a_known_device_use_up_nothing_of_the_network() -> None:
    protection = protect(KnownDevices(KEY, network_limit=False), accounts=2, networks=3)
    many = [device_of(protection, "ada") for _ in range(8)]
    assert sum(failures(protection, "ada", cookies) for cookies in many) == 5 * 2
    assert [failures(protection, name, {}) for name in ("bob", "eve")] == [2, 1]


def test_the_network_counts_unless_the_device_is_known_for_all_accounts() -> None:
    protection = protect(KnownDevices(KEY, network_limit=False), accounts=10, networks=2)
    ada, bob = device_of(protection, "ada"), device_of(protection, "bob")

    def guess(accounts: tuple[str, ...], cookies: dict[str, str]) -> None:
        opened = new(protection, None, cookies)
        opened._accounts = accounts
        with opened:
            opened.failed()

    for _ in range(3):
        guess(("ada", "bob"), ada | bob)
    for accounts in (("ada", "bob"), ("bob", "ada")):
        guess(accounts, ada)
    for accounts in (("ada", "bob"), ()):  # an API key names no account
        with pytest.raises(HTTPTooManyRequests):
            guess(accounts, ada)


def test_a_banned_network_is_refused_for_known_devices_too() -> None:
    protection = LoginProtection(
        networks=RateLimiter(1000, 900),
        accounts=RateLimiter(1000, 900),
        bans=BanList(strikes=2),
        known_devices=KnownDevices(KEY, network_limit=False),
    )
    known = device_of(protection, "ada")
    for expected in (False, True):
        with new(protection, "ada", known) as opened:
            assert opened.failed() is expected
    with pytest.raises(HTTPForbidden), new(protection, "ada", known):
        pass


def test_the_network_limit_is_on_by_default() -> None:
    assert KnownDevices(KEY).network_limit is True
    assert KnownDevices(KEY, network_limit=False).network_limit is False


# ------------------------------------------------------------------ HTTP and HTTPS
def test_secure_none_goes_by_the_request() -> None:
    protection = protect(KnownDevices(KEY, secure=None))

    def login(secure: bool) -> Any:
        with new(protection, "ada", secure=secure) as opened:
            opened.succeeded()
        response = Response()
        opened.remember(response)
        ((name, morsel),) = ((c.name, c) for c in response._cookies.values())
        return name, morsel

    (http, plain), (https, safe) = login(False), login(True)
    assert http.startswith("known_device_") and not plain.secure
    assert https.startswith("__Host-known_device_") and safe.secure
    for _ in range(2):
        with new(protection, "ada") as opened:
            opened.failed()
    cookies = {http: plain.value, https: safe.value}
    swapped = {http: safe.value, https: plain.value}
    for secure in (False, True):
        with new(protection, "ada", cookies, secure=secure):
            pass
        only_other = {(http if secure else https): cookies[http if secure else https]}
        for useless in (swapped, only_other):
            with pytest.raises(HTTPTooManyRequests), new(protection, "ada", useless, secure=secure):
                pass


@FORMS
def test_secure_none_over_plain_http_and_tls(serve, sync, mode, pki) -> None:
    protection = protect(KnownDevices(KEY, secure=None))
    app = make_app(protection, sync=sync)
    for tls, begins in ((None, "known_device_"), (pki.server_tls(), "__Host-known_device_")):
        protection.clear_account("ada")

        with serve(app, mode=mode, tls=tls) as srv:

            def client(url: str = srv.url()) -> SyncClient:
                """A new one each time: without the cookies of the last."""
                return SyncClient(trust_env=False, base_url=url, tls=pki.client_tls())

            with client() as c:
                response = attempt(c, "ada", "right")
            (line,) = response.headers.get_all("set-cookie")
            assert line.startswith(begins) and ("; Secure" in line) is (tls is not None)
            with client() as c:
                assert [attempt(c, "ada", "wrong").status_code for _ in range(3)] == [401, 401, 429]
                assert attempt(c, "ada", "right", cookie(response)).status_code == 200


@FORMS
def test_secure_none_behind_a_proxy_that_ends_tls(serve, sync, mode) -> None:
    """By what the browser uses, if the server is told: the connection of the proxy is plain HTTP."""
    trusted = {"trusted_proxies": ["127.0.0.0/8"]}

    def names(protos: tuple[str | None, ...], **config: Any) -> list[str]:
        found = []
        app = make_app(protect(KnownDevices(KEY, secure=None)), sync=sync)
        with serve(app, mode=mode, **config) as srv:
            for proto in protos:
                with fresh_client(srv) as c:
                    forwarded = {} if proto is None else {"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": proto}
                    headers = {"X-Password": "right", **forwarded}
                    response = c.post("/login", params={"user": "ada"}, headers=headers)
                    assert response.status_code == 200
                    (line,) = response.headers.get_all("set-cookie")
                    found.append(line.partition("_")[0] if line.startswith("known") else "secure")
                    assert ("; Secure" in line) is (found[-1] == "secure")
        return found

    assert names(("https", "http", None), forwarded_origin=True, **trusted) == ["secure", "known", "known"]
    assert names(("http", None), public_origin="https://app.example") == ["secure", "secure"]
    assert names(("https",), **trusted) == ["known"]  # it doesn't know


# ------------------------------------------------------------------ clearing
def clearing(*, accounts: int = 5, networks: int = 1000, devices: bool = True) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(networks, 900),
        accounts=RateLimiter(accounts, 900),
        known_devices=KnownDevices(KEY) if devices else None,
        clear_account_on_success=True,
    )


def fail(protection: LoginProtection, times: int, cookies: dict[str, str] | None = None) -> None:
    for _ in range(times):
        with new(protection, "ada", cookies) as opened:
            opened.failed()


def succeed(protection: LoginProtection, cookies: dict[str, str] | None = None) -> None:
    with new(protection, "ada", cookies) as opened:
        opened.succeeded()


@FORMS
def test_a_success_clears_the_failures_of_the_account(serve, sync, mode) -> None:
    with serve(make_app(clearing(), sync=sync), mode=mode) as srv, fresh_client(srv) as c:
        for _ in range(3):
            assert [attempt(c, "ada", "wrong").status_code for _ in range(4)] == [401] * 4
            assert attempt(c, "ada", "right").status_code == 200


@pytest.mark.parametrize("devices", [True, False])
def test_a_success_clears_the_account_and_never_the_network(devices) -> None:
    protection = clearing(networks=9, devices=devices)
    fail(protection, 4)
    succeed(protection)
    assert failures(protection, "bob", {}) == 5
    assert protection.networks.retry_after(new(protection, "ada")._request.client_network) > 0


def test_a_success_clears_only_what_it_was_counted_for() -> None:
    protection = clearing(accounts=2)
    first, second, *many = [device_of(protection, "ada") for _ in range(20)]
    fail(protection, 1)
    fail(protection, 1, first)
    fail(protection, 1, second)
    succeed(protection, first)
    assert failures(protection, "ada", {}) == 1
    assert failures(protection, "ada", second) == 1
    assert failures(protection, "ada", first) == 2
    # The limit of all devices together stays used: whoever knew the old password may have many.
    assert sum(failures(protection, "ada", cookies) for cookies in many) == 5 * 2 - 5


def test_only_a_success_clears() -> None:
    protection = clearing(accounts=2)
    fail(protection, 1)
    with new(protection, "ada"):
        pass
    assert failures(protection, "ada", {}) == 1


def test_nothing_is_cleared_by_default() -> None:
    protection = protect(KnownDevices(KEY), accounts=2)
    assert protection.clear_account_on_success is False and clearing().clear_account_on_success is True
    fail(protection, 1)
    succeed(protection)
    assert failures(protection, "ada", {}) == 1


@FORMS
def test_a_guard_clears_nothing(serve, sync, mode) -> None:
    """It checks each request: a client that polls would give strangers new guesses all the time."""

    def identify(request: Any) -> LoginCredentials | None:
        return LoginCredentials(account="ada")

    def check(request: Any) -> str | None:
        return "ada" if request.headers["X-Password"] == "right" else None

    app = Application(
        login_protection=clearing(accounts=2),
        auth=AuthConfig(principal=RequestKey("user", str), identify=identify, verify=check, challenges=["Test"]),
    )

    @app.get("/")
    def home(request: SyncRequest) -> Response:
        return Response()

    with serve(app, mode=mode) as srv, fresh_client(srv) as c:
        passwords = ("wrong", "right", "wrong", "right")
        assert [c.get("/", headers={"X-Password": p}).status_code for p in passwords] == [401, 200, 401, 429]


@pytest.mark.parametrize("account", ["ada", b"ada", 7, ("home", "ada")])
def test_clear_account_clears_all_its_devices(account) -> None:
    protection = protect(KnownDevices(KEY), accounts=2)
    devices = [device_of(protection, account) for _ in range(6)]
    other = device_of(protection, "bob")
    for cookies in ({}, *devices):
        failures(protection, account, cookies)
    assert failures(protection, "bob", other) == 2 and failures(protection, "bob", {}) == 2
    protection.clear_account(account)
    assert [failures(protection, account, cookies) for cookies in ({}, *devices)] == [2, 2, 2, 2, 2, 2, 0]
    assert failures(protection, "bob", other) == failures(protection, "bob", {}) == 0


def test_clear_account_leaves_the_network_and_works_without_devices() -> None:
    protection = protect(None, accounts=2, networks=3)
    fail(protection, 2)
    protection.clear_account("ada")
    assert failures(protection, "ada", {}) == 1  # the third of the network
    protection.clear_account("nobody")


def test_clear_account_during_an_attempt() -> None:
    """The attempt is gone from the count; ending it takes back nothing of the ones after it."""
    protection = protect(KnownDevices(KEY), accounts=2)
    known = device_of(protection, "ada")
    for cookies in ({}, known):
        with new(protection, "ada", cookies) as opened:
            protection.clear_account("ada")
            opened.succeeded()
        assert failures(protection, "ada", cookies) == 2


def test_clear_account_while_others_log_in() -> None:
    protection = protect(KnownDevices(KEY), accounts=3, networks=1_000_000)
    known = device_of(protection, "ada")
    stop = threading.Event()

    def guess(i: int) -> None:
        while not stop.is_set():
            failures(protection, f"user{i}", {})
            failures(protection, "ada", known)

    with ThreadPoolExecutor(4) as pool:
        running = [pool.submit(guess, i) for i in range(4)]
        for _ in range(300):
            protection.clear_account("ada")
        stop.set()
        for future in running:
            future.result(timeout=10)
    protection.clear_account("ada")
    assert failures(protection, "ada", known) == 3


def test_refused_clearing() -> None:
    with pytest.raises(TypeError, match="clear_account_on_success must be a bool, not int"):
        LoginProtection(
            networks=RateLimiter(1, 1),
            accounts=RateLimiter(1, 1),
            clear_account_on_success=1,  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match="needs the account"):
        protect(None).clear_account(None)
    with pytest.raises(TypeError, match="unhashable"):
        protect(None).clear_account(["ada"])  # type: ignore[arg-type]
