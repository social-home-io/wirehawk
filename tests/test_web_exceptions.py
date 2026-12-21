"""HTTP exception classes of wirehawk.web: statuses, bodies and aiohttp-compatible signatures."""

from __future__ import annotations

import math

import pytest
import wirehawk.web
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    HTTPBadGateway,
    HTTPClientError,
    HTTPError,
    HTTPException,
    HTTPGatewayTimeout,
    HTTPRequestEntityTooLarge,
    HTTPServerError,
    Response,
)
from wirehawk.web import exceptions as exc_module

#: Every status class and the status it must carry (aiohttp names).
STATUS_CLASSES = {
    "HTTPBadRequest": 400,
    "HTTPUnauthorized": 401,
    "HTTPPaymentRequired": 402,
    "HTTPForbidden": 403,
    "HTTPNotFound": 404,
    "HTTPNotAcceptable": 406,
    "HTTPProxyAuthenticationRequired": 407,
    "HTTPRequestTimeout": 408,
    "HTTPConflict": 409,
    "HTTPGone": 410,
    "HTTPLengthRequired": 411,
    "HTTPPreconditionFailed": 412,
    "HTTPRequestEntityTooLarge": 413,
    "HTTPRequestURITooLong": 414,
    "HTTPUnsupportedMediaType": 415,
    "HTTPRequestRangeNotSatisfiable": 416,
    "HTTPExpectationFailed": 417,
    "HTTPMisdirectedRequest": 421,
    "HTTPUnprocessableEntity": 422,
    "HTTPFailedDependency": 424,
    "HTTPUpgradeRequired": 426,
    "HTTPPreconditionRequired": 428,
    "HTTPTooManyRequests": 429,
    "HTTPRequestHeaderFieldsTooLarge": 431,
    "HTTPInternalServerError": 500,
    "HTTPNotImplemented": 501,
    "HTTPBadGateway": 502,
    "HTTPServiceUnavailable": 503,
    "HTTPGatewayTimeout": 504,
    "HTTPVersionNotSupported": 505,
    "HTTPVariantAlsoNegotiates": 506,
    "HTTPInsufficientStorage": 507,
    "HTTPLoopDetected": 508,
    "HTTPNotExtended": 510,
    "HTTPNetworkAuthenticationRequired": 511,
}


@pytest.mark.parametrize(("name", "status"), sorted(STATUS_CLASSES.items()))
def test_error_classes_status_and_default_body(name, status):
    cls = getattr(wirehawk.web, name)
    assert cls is getattr(exc_module, name)
    assert name in exc_module.__all__ and name in wirehawk.web.__all__
    assert issubclass(cls, HTTPError) and cls.status == status
    err = cls()
    response = err.to_response()
    assert response.status == status
    assert response.body == f"{status}: {err.reason}".encode()
    assert str(err) == f"{status} {err.reason}"


def test_bad_gateway_and_gateway_timeout_reasons():
    assert HTTPBadGateway().reason == "Bad Gateway"
    assert HTTPGatewayTimeout(text="upstream slow").body == b"upstream slow"
    assert HTTPGatewayTimeout().reason == "Gateway Timeout"


def test_request_entity_too_large_without_sizes_is_unchanged():
    err = HTTPRequestEntityTooLarge()
    assert err.body == f"413: {err.reason}".encode()
    assert err.max_size is None and err.actual_size is None
    assert HTTPRequestEntityTooLarge(text="too big").body == b"too big"


def test_request_entity_too_large_aiohttp_signature():
    err = HTTPRequestEntityTooLarge(1024, 4096)
    assert err.max_size == 1024 and err.actual_size == 4096
    assert err.body == b"Maximum request body size 1024 exceeded, actual body size 4096"
    assert err.headers["content-type"] == "text/plain; charset=utf-8"
    err = HTTPRequestEntityTooLarge(max_size=10, actual_size=11, headers={"X-A": "1"})
    assert err.body == b"Maximum request body size 10 exceeded, actual body size 11"
    assert err.headers["x-a"] == "1"
    # An explicit text wins over the generated one, as in aiohttp.
    assert HTTPRequestEntityTooLarge(10, 11, text="nope").body == b"nope"
    assert HTTPRequestEntityTooLarge(10, 11, body=b"raw").body == b"raw"


def test_request_entity_too_large_accepts_floats():
    # aiohttp types both sizes as float.
    err = HTTPRequestEntityTooLarge(1024.0, 2048.5)
    assert err.max_size == 1024.0 and err.actual_size == 2048.5
    assert err.body == b"Maximum request body size 1024.0 exceeded, actual body size 2048.5"


@pytest.mark.parametrize(
    ("max_size", "actual_size"),
    [(10, None), (None, 11), (-1, 2), (1, -2), (True, 2), (1, "2"), (math.nan, 1), (1, math.inf)],
)
def test_request_entity_too_large_rejects_partial_or_invalid_sizes(max_size, actual_size):
    with pytest.raises((TypeError, ValueError)):
        HTTPRequestEntityTooLarge(max_size, actual_size)


def test_bad_gateway_raised_from_handler(serve, client_config):
    app = Application()

    @app.get("/up")
    async def up(request: AsyncRequest) -> Response:
        raise HTTPBadGateway(text="upstream failed")

    @app.get("/big")
    async def big(request: AsyncRequest) -> Response:
        raise HTTPRequestEntityTooLarge(5, 6)

    with serve(app) as srv, SyncClient(base_url=srv.url(), config=client_config) as client:
        r = client.get("/up")
        assert r.status_code == 502 and r.text == "upstream failed"
        r = client.get("/big")
        assert r.status_code == 413 and r.text == "Maximum request body size 5 exceeded, actual body size 6"


def test_http_exception_is_base():
    assert issubclass(HTTPBadGateway, HTTPException)


@pytest.mark.parametrize(("name", "status"), sorted(STATUS_CLASSES.items()))
def test_client_and_server_error_bases(name, status):
    cls = getattr(wirehawk.web, name)
    base = HTTPClientError if status < 500 else HTTPServerError
    other = HTTPServerError if status < 500 else HTTPClientError
    assert issubclass(cls, base) and not issubclass(cls, other)
    assert issubclass(base, HTTPError)
    assert HTTPClientError().status == 400 and HTTPServerError().status == 500
