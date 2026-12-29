"""Known devices: the same calls in both forms."""

from typing import assert_type

from wirehawk.web import (
    AsyncRequest,
    HTTPSeeOther,
    KnownDevices,
    LoginProtection,
    RateLimiter,
    Response,
    SyncRequest,
)

protection = LoginProtection(
    networks=RateLimiter(20, 900),
    accounts=RateLimiter(5, 900),
    known_devices=KnownDevices(bytes(32), max_age=86400, cookie="seen", secure=False),
)
assert_type(protection.known_devices, KnownDevices | None)

household = LoginProtection(
    networks=RateLimiter(10, 900),
    accounts=RateLimiter(5, 900),
    known_devices=KnownDevices(bytes(32), secure=None, network_limit=False),
    clear_account_on_success=True,
)
assert_type(household.clear_account_on_success, bool)
assert_type(household.clear_account("ada"), None)
assert_type(KnownDevices(bytes(32)).network_limit, bool)


async def ahandler(request: AsyncRequest) -> Response:
    with request.login_attempt("ada") as attempt:
        attempt.succeeded()
    response = HTTPSeeOther("/").to_response()
    assert_type(attempt.remember(response), None)
    return response


def handler(request: SyncRequest) -> Response:
    with request.login_attempt("ada") as attempt:
        attempt.succeeded()
    response = Response()
    attempt.remember(response)
    return response


KnownDevices("text")  # type: ignore[arg-type]
