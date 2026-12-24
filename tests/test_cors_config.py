"""``CORSConfig``: what cannot work, or would allow too much, is refused when it is made."""

from __future__ import annotations

from typing import Any

import pytest
from wirehawk.web import Application, CORSConfig

APP = "https://app.example"


@pytest.mark.parametrize(
    "origin",
    [
        "https://app.example",
        "http://localhost:3000",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "https://xn--bcher-kva.example",
        "capacitor://localhost",
        "chrome-extension://abcdefghijklmnop",
        "http://app.example:443",
    ],
)
def test_exact_origins_are_accepted(origin):
    assert CORSConfig(allowed_origins=[origin]).allowed_origins == (origin,)


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "null",
        "app.example",
        "https://",
        "https://app.example/",
        "https://app.example/path",
        "https://App.example",
        "HTTPS://app.example",
        "https://app.example:443",
        "http://app.example:80",
        "https://app.example:0443",
        "https://app.example:70000",
        "https://user@app.example",
        "https://*.app.example",
        "https://bücher.example",
        "https://app.example\n",
        "http://[::1",
        "http://[::zz]",
        "http://[1:2]",
        " https://app.example",
    ],
)
def test_origins_no_browser_sends_are_refused(origin):
    with pytest.raises(ValueError, match="allowed_origins"):
        CORSConfig(allowed_origins=[origin])


def test_wildcard_origin_rules():
    assert CORSConfig(allowed_origins=["*"]).allowed_origins == ("*",)
    with pytest.raises(ValueError, match="allow_credentials"):
        CORSConfig(allowed_origins=["*"], allow_credentials=True)
    with pytest.raises(ValueError, match="only entry"):
        CORSConfig(allowed_origins=["*", APP])


@pytest.mark.parametrize("field", ["allowed_origins", "allowed_methods", "allowed_headers", "expose_headers"])
def test_names_must_be_collections_of_strings(field):
    base: dict[str, Any] = {"allowed_origins": [APP]}
    with pytest.raises(TypeError, match=field):
        CORSConfig(**base | {field: "https://app.example"})
    with pytest.raises(TypeError, match=field):
        CORSConfig(**base | {field: [1]})


def test_methods_headers_and_max_age_are_checked():
    config = CORSConfig(
        allowed_origins=[APP],
        allowed_methods=["put", "PUT", "Get"],
        allowed_headers=["X-Token", "x-token", "Content-Type"],
        expose_headers=["ETag"],
        max_age=0,
    )
    assert config.allowed_methods == ("PUT", "GET")
    assert config.allowed_headers == ("x-token", "content-type")
    assert config.expose_headers == ("etag",)
    for field in ("allowed_methods", "allowed_headers", "expose_headers"):
        for bad in ("*", "a b", ""):
            with pytest.raises(ValueError, match=field):
                CORSConfig(allowed_origins=[APP], **{field: [bad]})
    with pytest.raises(ValueError, match="max_age"):
        CORSConfig(allowed_origins=[APP], max_age=-1)
    for wrong in (1.5, True):
        with pytest.raises(TypeError, match="max_age"):
            CORSConfig(allowed_origins=[APP], max_age=wrong)  # type: ignore[arg-type]


def test_the_cors_options_take_a_cors_config():
    app = Application()
    assert app.cors is None
    with pytest.raises(TypeError, match="CORSConfig"):
        Application(cors=[APP])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="CORSConfig"):
        app.get("/", cors=APP)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="CORSConfig"):
        app.add_static("/s", ".", cors=APP)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["false", 1, 0, None])
def test_allow_credentials_requires_bool(value):
    with pytest.raises(TypeError, match="allow_credentials"):
        CORSConfig(allowed_origins=[APP], allow_credentials=value)
