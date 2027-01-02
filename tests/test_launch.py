"""What starts an application from its name (``wirehawk.web._launch``), for an interface of no package."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.web import Application, ExecutionConfig, HardenedServerConfig, ServerConfig, WorkersConfig
from wirehawk.web._launch import (
    AppImportError,
    AppNotFoundError,
    Imported,
    Interface,
    add_server_options,
    load_app,
    prepare_app,
    run_command,
    server_config,
)

MODULE = """
def app(a, b): return "answer"
def make(): return app
def fails(): raise LookupError("no database")
def wrong(): return 7
def one(a): ...
seven = 7
class Space: inner = staticmethod(app)
"""


def mistaken(found: object) -> str | None:
    return None if callable(found) else repr(found)


X = Interface(name="X", arguments=("a", "b"), mistaken=mistaken)


class Later(Imported[Any]):
    def __call__(self, a: int, b: int) -> Any:
        return self.app(a, b)


@pytest.fixture(autouse=True)
def module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    (tmp_path / "xapps.py").write_text(MODULE)
    (tmp_path / "xbroken.py").write_text("import not_there_at_all")
    monkeypatch.syspath_prepend(str(tmp_path))
    yield
    sys.modules.pop("xapps", None)


@pytest.mark.parametrize(
    ("target", "factory"), [("xapps:app", False), ("xapps:Space.inner", False), ("xapps:make", True)]
)
def test_it_finds_an_application(target: str, factory: bool) -> None:
    assert load_app(target, X, factory=factory)(1, 2) == "answer"  # type: ignore[operator]


@pytest.mark.parametrize(
    ("target", "factory", "message"),
    [
        ("xapps", False, "not of the form"),
        ("nowhere:app", False, "no module 'nowhere'"),
        ("xapps:nothing", False, "has no 'nothing'"),
        ("xapps:seven", False, "is no X application, but 7"),
        ("xapps:one", False, r"does not take \(a, b\)"),
        ("xapps:wrong", True, "is no X application, but 7"),
        ("xapps:one", True, "needs arguments"),
        ("xapps:seven", True, "can't be called"),
    ],
)
def test_a_name_that_stands_for_none(target: str, factory: bool, message: str) -> None:
    with pytest.raises(AppNotFoundError, match=message):
        load_app(target, X, factory=factory)


def test_errors_of_the_module_are_its_own() -> None:
    with pytest.raises(ModuleNotFoundError, match="not_there_at_all") as caught:
        load_app("xbroken:app", X)
    assert not isinstance(caught.value, AppNotFoundError)


def test_one_process_imports_it_at_once() -> None:
    app = Application()
    assert prepare_app(app, "xapps:app", X, Later, factory=False)(1, 2) == "answer"
    assert not app.on_startup
    with pytest.raises(TypeError, match="factory"):
        prepare_app(app, mistaken, X, Later, factory=True)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="there are no workers without fork()")
def test_workers_import_it_for_themselves() -> None:
    app = Application(config=ServerConfig(workers=WorkersConfig(processes=2)))
    later = prepare_app(app, "xapps:app", X, Later, factory=False)
    assert isinstance(later, Later)
    assert "xapps" not in sys.modules
    [load] = app.on_startup
    load(app)
    assert later(1, 2) == "answer"
    with pytest.raises(AppNotFoundError, match="has no 'nothing'"):
        prepare_app(app, "xapps:nothing", X, Later, factory=False)
    with pytest.raises(AppImportError, match="see the error above"):
        prepare_app(app, "xapps:fails", X, Later, factory=True)


def options(*args: str) -> tuple[argparse.ArgumentParser, argparse.Namespace]:
    parser = argparse.ArgumentParser(prog="x")
    add_server_options(parser)
    return parser, parser.parse_args(["xapps:app", *args])


def test_the_options_become_a_config() -> None:
    execution = ExecutionConfig(handler_threads=3)
    config = server_config(options()[1], execution=execution, access_log=True)
    assert type(config) is ServerConfig
    assert (config.listen[0].host, config.listen[0].port, config.workers.processes) == ("127.0.0.1", 8000, 1)
    assert config.access_log.enabled
    assert config.execution is execution
    assert not config.forwarded_origin
    args = options("--hardened", "--trusted-proxy", "10.0.0.0/8", "--workers", "2", "--port", "8001")[1]
    config = server_config(args, execution=execution, access_log=False)
    assert isinstance(config, HardenedServerConfig)
    assert (config.listen[0].port, config.workers.processes) == (8001, 2)
    assert config.forwarded_origin
    assert not config.access_log.enabled
    for wrong in (["--http3"], ["--tls-cert", "a"], ["--tls-key", "a"]):
        with pytest.raises(ValueError, match="--tls-cert"):
            server_config(options(*wrong)[1], execution=execution, access_log=False)


@pytest.mark.parametrize("error", [AppNotFoundError("no such"), AppImportError("no such")])
def test_a_start_that_fails_is_one_line(error: Exception, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "path", list(sys.path))
    parser, args = options()

    def run() -> None:
        raise error

    with pytest.raises(SystemExit) as caught:
        run_command(parser, args, run)
    assert caught.value.code == "x: no such"
