"""``run_app()``: which configuration it serves with."""

from __future__ import annotations

import signal
import ssl
import subprocess
import sys

import pytest
from wirehawk.web import Application, ListenConfig, ServerConfig, ServerLimits, SyncServer, run_app


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[ServerConfig]:
    """The configurations of the servers that were run."""
    seen: list[ServerConfig] = []
    monkeypatch.setattr(SyncServer, "run", lambda self: seen.append(self.config))
    return seen


def test_uses_the_configuration_of_the_application(served, pki) -> None:
    listen = (ListenConfig(host="0.0.0.0", port=8443, tls=pki.server_tls(), http3=True), ListenConfig(port=8080))
    config = ServerConfig(listen=listen, limits=ServerLimits(max_connections=5))
    app = Application(config=config)
    run_app(app)
    app.run()
    assert served == [config, config]


def test_default_address(served) -> None:
    run_app(Application())
    assert [(spec.host, spec.port) for spec in served[0].listen] == [("127.0.0.1", 8080)]


@pytest.mark.parametrize(
    ("address", "want"),
    [
        ({"port": 9443}, ("0.0.0.0", 9443)),
        ({"port": 0}, ("0.0.0.0", 0)),
        ({"host": "::1"}, ("::1", 8443)),
        ({"host": "", "port": 9443}, ("", 9443)),
    ],
)
def test_host_and_port_change_only_the_address(served, pki, address, want) -> None:
    tls = pki.server_tls()
    spec = ListenConfig(host="0.0.0.0", port=8443, tls=tls, http3=True, reuse_port=True, backlog=7)
    limits = ServerLimits(max_connections=5)
    run_app(Application(config=ServerConfig(listen=(spec,), limits=limits)), **address)
    host, port = want
    assert served[0].listen == (ListenConfig(host=host, port=port, tls=tls, http3=True, reuse_port=True, backlog=7),)
    assert served[0].limits == limits


@pytest.mark.parametrize("address", [{"host": "127.0.0.1"}, {"port": 0}])
def test_an_address_for_several_listeners_is_refused(served, address) -> None:
    app = Application(config=ServerConfig(listen=(ListenConfig(port=1), ListenConfig(port=2))))
    with pytest.raises(TypeError, match="which of the 2 listeners"):
        run_app(app, **address)
    assert not served


@pytest.mark.parametrize("address", [{"host": "127.0.0.1"}, {"port": 0}])
def test_an_address_next_to_config_is_refused(served, address) -> None:
    with pytest.raises(TypeError, match="either host and port or config"):
        run_app(Application(), config=ServerConfig(), **address)
    assert not served


def test_config_replaces_the_configuration(served) -> None:
    config = ServerConfig(listen=(ListenConfig(port=1), ListenConfig(port=2)))
    run_app(Application(), config=config)
    assert served == [config]


HTTPS_SCRIPT = """
import sys
from wirehawk.tls import TLSConfig
from wirehawk.web import Application, ListenConfig, ServerConfig, SyncServer, run_app

app = Application(config=ServerConfig(listen=(
    ListenConfig(host="127.0.0.1", port=1, tls=TLSConfig(cert_file=sys.argv[1], key_file=sys.argv[2])),)))
start = SyncServer._start_on_loop

async def report(self):
    await start(self)
    print(self.addresses[0].port, flush=True)

SyncServer._start_on_loop = report
run_app(app, port=0)
"""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_a_changed_port_still_serves_https(pki) -> None:
    args = [sys.executable, "-c", HTTPS_SCRIPT, str(pki.server_cert), str(pki.server_key)]
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
        try:
            assert proc.stdout is not None
            port = int(proc.stdout.readline())
            # Completes a verified TLS handshake.
            assert "BEGIN CERTIFICATE" in ssl.get_server_certificate(("127.0.0.1", port), ca_certs=str(pki.ca))
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                code = proc.wait(5)
            finally:
                proc.kill()  # does nothing once it ended
        assert code == 0
