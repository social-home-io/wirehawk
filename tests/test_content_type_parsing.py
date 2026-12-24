"""The content type of a request: the usual forms are parsed directly, with the result of ``email.message``."""

from __future__ import annotations

import random
from email.message import Message

import pytest
from wirehawk.http import URL
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import multipart


def by_email(value: str) -> tuple[str, dict[str, str]]:
    msg = Message()
    msg["content-type"] = value
    return msg.get_content_type(), {k.lower(): v for k, v in msg.get_params(failobj=[])[1:]}


USUAL = [
    "application/json",
    "Application/JSON",
    "application/vnd.api+json",
    "text/plain; charset=utf-8",
    "text/plain;Charset=UTF-8",
    "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
    "application/x-www-form-urlencoded",
]
UNUSUAL = [
    "",
    "text",
    "text/",
    "/plain",
    "a/b/c",
    " text/plain ",
    "text/plain;",
    "text/plain; charset",
    "text/plain; charset=",
    'text/plain; charset="utf-8"',
    "text/plain; charset*=utf-8''x",
    "text/plain; charset*0=ut; charset*1=f-8",
    "text/plain; charset=a; charset=b",
    "text/plain; charset = utf-8",
    "text/plain ; charset=utf-8",
    "text/plain\n",
    "text/plain; charset=utf-8\n",
    "text/plän",
    "text/plain, text/html",
    "text/plain (comment)",
]


@pytest.mark.parametrize("value", USUAL + UNUSUAL)
def test_same_result_as_email(value):
    assert multipart._parse_content_type(value) == by_email(value)


def test_same_result_as_email_for_random_values():
    rng = random.Random(1)
    parts = [*"/;=*'\"%.+-_$!#^&~`|,() \t\\", "text", "plain", "charset", "utf-8", "boundary", "B", "ß", "; ", "x/y"]
    direct = 0
    for _ in range(50_000):
        value = "".join(rng.choices(parts, k=rng.randrange(1, 8)))
        if rng.random() < 0.7:
            value = "text/x" + rng.choice(("", ";", "; ", "; a=")) + value
        try:
            expected = by_email(value)
        except Exception:  # what email can't read isn't a usual form
            assert multipart._PLAIN_CONTENT_TYPE.fullmatch(value) is None, value
            continue
        assert multipart._parse_content_type(value) == expected, value
        direct += multipart._PLAIN_CONTENT_TYPE.fullmatch(value) is not None
    assert direct > 1000


def test_usual_forms_need_no_message(monkeypatch):
    monkeypatch.delattr(multipart, "Message")
    for value in USUAL:
        multipart._parse_content_type(value)


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_the_url_is_built_once(make, monkeypatch):
    built = []
    for_request = URL._for_request
    monkeypatch.setattr(URL, "_for_request", lambda *args: built.append(args) or for_request(*args))
    request = make("GET", "/a?b=c")
    assert request.url is request.url
    assert (request.url.path, request.url.query) == ("/a", "b=c")
    assert len(built) == 1
