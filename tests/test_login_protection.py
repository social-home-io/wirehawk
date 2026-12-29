"""``LoginProtection``: ``RateLimiter`` and ``BanList`` combined around a password check."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Hashable
from ipaddress import ip_address, ip_network
from types import SimpleNamespace
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    BanList,
    ExecutionMode,
    HTTPForbidden,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    LoginAttempt,
    LoginProtection,
    RateLimiter,
    Response,
    SyncBanMiddleware,
    SyncRequest,
)
from wirehawk.web.throttle import _stored

CFG = ClientConfig(trust_env=False)
IP = "203.0.113.7"
NETWORK = ip_network(IP)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def protect(clock: Clock, *, networks: int = 5, accounts: int = 3, strikes: int = 100) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(networks, 10, clock=clock),
        accounts=RateLimiter(accounts, 60, clock=clock),
        bans=BanList(strikes=strikes, window=100, duration=1000, clock=clock),
    )


def request(ip: str = IP, *, trusted: tuple[str, ...] = ()) -> Any:
    config = SimpleNamespace(trusted_proxies=[ip_network(n) for n in trusted])
    app = SimpleNamespace(_security_events=None)
    return SimpleNamespace(client_ip=ip_address(ip), client_network=ip_network(ip), app=app, _config=config)


def fail(protection: LoginProtection, account: Hashable = "ada", ip: str = IP) -> bool:
    with protection.attempt(request(ip), account) as attempt:
        return attempt.failed()


def refused(protection: LoginProtection, account: Hashable = "ada", ip: str = IP) -> str:
    """The Retry-After of an attempt that must not get to the verification."""
    with pytest.raises(HTTPTooManyRequests) as info, protection.attempt(request(ip), account):
        pytest.fail("verified")
    return info.value.headers["Retry-After"]


def used(limiter: RateLimiter, key: Hashable) -> int:
    kept = _stored(key)
    hits = limiter._free.get(kept) or limiter._used_up.get(kept)
    return len(hits.times) if hits else 0


def counted(protection: LoginProtection, account: Hashable = "ada") -> tuple[int, int, int]:
    """What is held against the network, the account, and the network in strikes."""
    return (
        used(protection.networks, NETWORK),
        used(protection.accounts, account),
        used(protection.bans._strikes, NETWORK),
    )


# ---------------------------------------------------------------- outcomes
def test_a_failure_counts_everywhere(clock: Clock) -> None:
    protection = protect(clock)
    assert not fail(protection)
    assert counted(protection) == (1, 1, 1)


def test_a_success_takes_back_only_its_own_attempt(clock: Clock) -> None:
    protection = protect(clock)
    fail(protection)
    for _ in range(20):
        with protection.attempt(request(), "ada") as attempt:
            assert counted(protection) == (2, 2, 1)  # reserved while it is checked
            attempt.succeeded()
            assert counted(protection) == (1, 1, 1)  # at once, not at the end of the block
    assert counted(protection) == (1, 1, 1)


def test_without_an_outcome_nothing_counts(clock: Clock) -> None:
    """A challenge, or a denial after the credentials were right."""
    protection = protect(clock)
    for exc in (HTTPUnauthorized(), HTTPForbidden(), OSError("directory down"), asyncio.CancelledError()):
        with pytest.raises(type(exc)), protection.attempt(request(), "ada"):
            raise exc
    with protection.attempt(request(), "ada"):
        pass
    assert counted(protection) == (0, 0, 0)


@pytest.mark.parametrize("exc", [HTTPUnauthorized, OSError, asyncio.CancelledError])
def test_an_exception_after_the_outcome_changes_nothing(clock: Clock, exc: type[BaseException]) -> None:
    protection = protect(clock)
    with pytest.raises(exc), protection.attempt(request(), "ada") as attempt:
        attempt.failed()
        raise exc
    assert counted(protection) == (1, 1, 1)
    with pytest.raises(exc), protection.attempt(request(), "ada") as attempt:
        attempt.succeeded()
        raise exc
    assert counted(protection) == (1, 1, 1)


@pytest.mark.parametrize("first", ["failed", "succeeded"])
@pytest.mark.parametrize("second", ["failed", "succeeded"])
def test_one_outcome_per_attempt(clock: Clock, first: str, second: str) -> None:
    protection = protect(clock)
    with protection.attempt(request(), "ada") as attempt:
        getattr(attempt, first)()
        before = counted(protection)
        with pytest.raises(RuntimeError, match="outcome"):
            getattr(attempt, second)()
    assert counted(protection) == before


def test_an_attempt_is_open_only_in_its_block(clock: Clock) -> None:
    protection = protect(clock)
    attempt = protection.attempt(request(), "ada")
    assert counted(protection) == (0, 0, 0)  # nothing is reserved that nobody would take back
    with pytest.raises(RuntimeError, match="with"):
        attempt.failed()
    with attempt, pytest.raises(RuntimeError, match="once"), attempt:
        pass
    with pytest.raises(RuntimeError, match="outcome"):
        attempt.failed()
    with pytest.raises(RuntimeError, match="once"), attempt:
        pass
    assert counted(protection) == (0, 0, 0)


# ---------------------------------------------------------------- limits
def test_retry_after_and_expiry(clock: Clock) -> None:
    protection = protect(clock, networks=2, accounts=3)
    fail(protection)
    clock.now += 3.5
    fail(protection)
    assert refused(protection) == "7"  # 6.5, rounded up
    clock.now += 6.5
    fail(protection)  # the third for the account
    # Both limits are reached: waiting for the network alone would not be enough.
    assert refused(protection) == "50"
    clock.now += 50
    fail(protection)


def test_an_account_is_limited_across_networks(clock: Clock) -> None:
    protection = protect(clock)
    for i in range(3):
        fail(protection, ip=f"198.51.100.{i}")
    assert refused(protection) == "60"
    assert counted(protection) == (0, 3, 0)  # the refused attempt isn't held against the network
    fail(protection, "bob")


def test_a_network_is_limited_across_accounts(clock: Clock) -> None:
    protection = protect(clock)
    for i in range(5):
        fail(protection, i)
    assert refused(protection, "new") == "10"
    assert counted(protection, "new") == (5, 0, 5)  # and no strike for it
    fail(protection, "new", "203.0.113.8")


def test_people_in_one_network_do_not_add_up(clock: Clock) -> None:
    """One household or company: the successes of some, and the mistakes of others."""
    protection = protect(clock)
    fail(protection, "bob")
    for i in range(30):
        with protection.attempt(request(), f"user {i}") as attempt:
            attempt.succeeded()
    assert counted(protection, "bob") == (1, 1, 1)


def test_credentials_without_an_account(clock: Clock) -> None:
    protection = protect(clock)
    for _ in range(5):
        fail(protection, None)
    assert refused(protection, None) == "10"
    assert used(protection.accounts, None) == 0
    fail(protection, None, "203.0.113.8")


def test_an_account_that_is_no_key_reserves_nothing(clock: Clock) -> None:
    protection = protect(clock)
    with pytest.raises(TypeError, match="unhashable"), protection.attempt(request(), []):  # type: ignore[arg-type]
        pass
    assert counted(protection) == (0, 0, 0)


def test_an_overlapping_success_leaves_the_newer_failure(clock: Clock) -> None:
    """``refund()`` would take back the newest hit: the failure would leave the window too early."""
    protection = protect(clock, networks=1 + 1)
    with protection.attempt(request(), "ada") as slow:
        clock.now += 8
        fail(protection)
        assert refused(protection) == "2"
        slow.succeeded()
    clock.now += 2
    assert counted(protection) == (1, 1, 1)
    fail(protection)
    assert refused(protection) == "8"


def test_a_reservation_that_expired_takes_back_no_other(clock: Clock) -> None:
    protection = protect(clock)
    with protection.attempt(request(), "ada") as slow:
        clock.now += 100  # both windows are over
        fail(protection)
        slow.succeeded()
    assert counted(protection) == (1, 1, 1)
    with protection.attempt(request(), "ada") as slow:
        protection.networks.reset(NETWORK)
        protection.accounts.reset("ada")
    assert counted(protection) == (0, 0, 1)


# ---------------------------------------------------------------- bans
def test_failures_ban_and_the_ban_ends(clock: Clock) -> None:
    protection = protect(clock, networks=50, accounts=50, strikes=3)
    assert [fail(protection) for _ in range(2)] == [False, False]
    with protection.attempt(request(), "ada") as attempt:
        attempt.succeeded()  # clears no strikes
    with protection.attempt(request(), "ada") as under_way:
        assert fail(protection)  # True: the moment to notify somebody
        with pytest.raises(HTTPForbidden), protection.attempt(request(), "ada"):
            pytest.fail("verified")
        assert not under_way.failed()
    before = counted(protection)
    with pytest.raises(HTTPForbidden), protection.attempt(request(), "ada"):
        pytest.fail("verified")
    assert counted(protection) == before == (4, 4, 0)
    clock.now += 1000
    assert not fail(protection)


def test_a_trusted_proxy_is_not_refused_for_a_ban(clock: Clock) -> None:
    protection = protect(clock)
    protection.bans.ban(IP)
    with protection.attempt(request(trusted=("203.0.113.0/24",)), "ada") as attempt:
        attempt.succeeded()
    with pytest.raises(HTTPForbidden), protection.attempt(request(), "ada"):
        pytest.fail("verified")


# ---------------------------------------------------------------- concurrency
def test_threads_get_no_more_than_the_limit() -> None:
    protection = LoginProtection(networks=RateLimiter(100, 600), accounts=RateLimiter(40, 600), bans=BanList())
    verified: list[int] = []
    start, checked = threading.Barrier(8), threading.Barrier(8)

    def worker(n: int) -> None:
        start.wait()
        for _ in range(50):
            try:
                with protection.attempt(request(), "ada") as attempt:
                    verified.append(n)
                    attempt.failed()
            except (HTTPTooManyRequests, HTTPForbidden):
                pass
        checked.wait()
        for _ in range(50):  # successes of others: all is taken back
            with protection.attempt(request("203.0.113.8"), n) as attempt:
                attempt.succeeded()

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert 10 <= len(verified) <= 40  # the ban after ten may come first
    assert used(protection.accounts, "ada") == used(protection.networks, NETWORK) == len(verified)
    assert used(protection.networks, ip_network("203.0.113.8")) == 0


def test_racing_outcomes_settle_an_attempt_once() -> None:
    """A verifier in another thread, while the handler that waited for it is cancelled."""
    protection = LoginProtection(
        networks=RateLimiter(1000, 600), accounts=RateLimiter(1000, 600), bans=BanList(strikes=1000)
    )
    settled: list[str] = []
    for _ in range(200):
        start = threading.Barrier(2)

        def verify(attempt: LoginAttempt, start: threading.Barrier = start) -> None:
            start.wait()
            try:
                attempt.failed()
            except RuntimeError:
                settled.append("late")
            else:
                settled.append("failed")

        with protection.attempt(request(), "ada") as attempt:
            thread = threading.Thread(target=verify, args=(attempt,))
            thread.start()
            start.wait()
        thread.join()
    assert len(settled) == 200
    assert counted(protection) == (settled.count("failed"),) * 3


# ---------------------------------------------------------------- in a server
class Gate:
    """Holds password checks until the test lets them go on."""

    def __init__(self) -> None:
        self.open = threading.Event()
        self.open.set()
        self.checks = 0


def login_app(mode: ExecutionMode, protection: LoginProtection, gate: Gate) -> Application:
    """``POST /login``: the body is ``account:password``, some passwords have a special meaning."""
    app = Application()

    def verify(attempt: LoginAttempt, password: str) -> None:
        """An application's verifier that reports the outcome itself."""
        if password == "down":
            raise OSError("directory down")
        if password == "":
            raise HTTPUnauthorized(headers={"WWW-Authenticate": "Basic"})
        if password == "disabled":  # the credentials are right, the account may not log in
            raise HTTPForbidden()
        if password != "right":
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()

    if mode is ExecutionMode.AUTO:
        app.middlewares.append(AsyncBanMiddleware(protection.bans))

        @app.post("/login")
        async def login(request: AsyncRequest) -> Response:
            account, _, password = (await request.text()).partition(":")
            with protection.attempt(request, account) as attempt:
                gate.checks += 1
                if password == "slow":
                    async with asyncio.timeout(0.05):  # cancels the check
                        await asyncio.sleep(60)
                while not gate.open.is_set():
                    await asyncio.sleep(0.01)
                verify(attempt, password)
            return Response(text="in")
    else:
        app.middlewares.append(SyncBanMiddleware(protection.bans))

        @app.post("/login")
        def sync_login(request: SyncRequest) -> Response:
            account, _, password = request.text().partition(":")
            with protection.attempt(request, account) as attempt:
                gate.checks += 1
                if password == "slow":
                    raise TimeoutError
                gate.open.wait(30)
                verify(attempt, password)
            return Response(text="in")

    return app


def via(client: str) -> dict[str, str]:
    return {"X-Forwarded-For": client}


@pytest.mark.parametrize("mode", ExecutionMode)
async def test_parallel_guesses_do_not_slip_through(serve, mode: ExecutionMode) -> None:
    protection = LoginProtection(networks=RateLimiter(4, 60), accounts=RateLimiter(3, 60), bans=BanList(strikes=100))
    gate = Gate()
    gate.open.clear()
    app = login_app(mode, protection, gate)
    with serve(app, mode=mode, trusted_proxies=["127.0.0.1"], handler_threads=16) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as client:

            async def login(body: str, ip: str = IP) -> tuple[int, str | None]:
                r = await client.post("/login", content=body, headers=via(ip))
                return r.status_code, r.headers.get("retry-after")

            guesses = [asyncio.create_task(login("ada:wrong")) for _ in range(10)]
            try:
                async with asyncio.timeout(20):
                    while sum(t.done() for t in guesses) < 7:  # refused while the others are being checked
                        await asyncio.sleep(0.01)
            finally:
                gate.open.set()
            answers = await asyncio.gather(*guesses)
            assert gate.checks == 3
            assert sorted(status for status, _ in answers) == [401] * 3 + [429] * 7
            assert all(retry is not None and 1 <= int(retry) <= 60 for status, retry in answers if status == 429)
            # Others in the same network can still log in, and don't add up.
            assert [await login(f"user {i}:right") for i in range(6)] == [(200, None)] * 6
            assert (await login("ada:right", "203.0.113.8"))[0] == 429


@pytest.mark.parametrize("mode", ExecutionMode)
def test_only_confirmed_failures_count(serve, mode: ExecutionMode) -> None:
    protection = LoginProtection(networks=RateLimiter(3, 60), accounts=RateLimiter(3, 60), bans=BanList(strikes=3))
    app = login_app(mode, protection, Gate())
    with serve(app, mode=mode, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as client:

        def login(password: str, ip: str = "2001:db8:0:1::1") -> int:
            return client.post(srv.url() + "/login", content=f"ada:{password}", headers=via(ip)).status_code

        for password, status in (("", 401), ("disabled", 403), ("down", 500), ("slow", 500), ("right", 200)):
            assert [login(password) for _ in range(5)] == [status] * 5
        network = ip_network("2001:db8:0:1::/64")
        assert used(protection.networks, network) == used(protection.accounts, "ada") == 0
        # Other addresses of the same /64 are the same client.
        assert [login("wrong", f"2001:db8:0:1::{i}") for i in range(3)] == [401] * 3
        assert login("right", "2001:db8:0:1::99") == 403  # banned
        assert login("right", "2001:db8:0:2::1") == 429  # the account


@pytest.mark.parametrize("name", ["networks", "accounts"])
@pytest.mark.parametrize("value", [None, "x", 20])
def test_the_limiters_are_checked_when_the_protection_is_made(name: str, value: object) -> None:
    limiters: dict[str, Any] = {"networks": RateLimiter(1, 1), "accounts": RateLimiter(1, 1), name: value}
    with pytest.raises(TypeError, match=f"{name} must be a RateLimiter, not {type(value).__name__}"):
        LoginProtection(**limiters)
