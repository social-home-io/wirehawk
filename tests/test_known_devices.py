"""``LoginProtection(known_devices=...)``: a device that logged in before has login attempts of its own."""

from __future__ import annotations

from collections.abc import Hashable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    ExecutionMode,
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
    app = make_app(protect(KnownDevices(KEY)), sync=True)
    with serve(app) as srv, fresh_client(srv) as c:
        ada, bob = cookie(attempt(c, "ada", "right")), cookie(attempt(c, "bob", "right"))
        assert ada.keys() != bob.keys()  # a device that both use remembers both
        assert not any("ada" in text for text in (*ada, *ada.values()))
        for _ in range(2):
            attempt(c, "bob", "wrong")
        (value,), (name,) = ada.values(), bob
        assert attempt(c, "bob", "right", ada).status_code == 429
        assert attempt(c, "bob", "right", {name: value}).status_code == 429  # renamed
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
def new(protection: LoginProtection, account: Hashable, cookies: dict[str, str] | None = None) -> Any:
    from ipaddress import ip_address, ip_network
    from types import SimpleNamespace

    app = SimpleNamespace(_security_events=None)
    request: Any = SimpleNamespace(
        client_ip=ip_address("203.0.113.7"),
        client_network=ip_network("203.0.113.7"),
        app=app,
        cookies=cookies or {},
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
        ({"secure": 1}, TypeError, "secure must be a bool"),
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
