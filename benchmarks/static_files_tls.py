"""Large static files over plain HTTP/1.1, and over TLS with HTTP/1.1, HTTP/2 and HTTP/3.

python benchmarks/static_files_tls.py [other/.venv/bin/python]...

Compares the builds of wirehawk of several interpreters, which take turns. The first one is that of the
interpreter that runs this script, also used by the clients. These run in processes of their own and can be the
limit, so the CPU time of the server counts, too. ROUNDS (3), SIZES ("300K 1M 10M") and CLIENTS (4) come from the
environment. Linux only.
"""

from __future__ import annotations

import os
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROTOCOLS = ("plain", "h1", "h2", "h3")
SECONDS = 0.8
THREADS = 4  # of a client
UNITS = {"K": 1 << 10, "M": 1 << 20}


def serve(root: str) -> None:
    from wirehawk.tls import TLSConfig
    from wirehawk.web import Application, ListenConfig, ServerConfig, SyncServer

    app = Application()
    app.add_static("/", root)
    tls = TLSConfig(cert_file=f"{root}/.cert", key_file=f"{root}/.key")
    listen = (ListenConfig(port=0), ListenConfig(port=0, tls=tls, http3=True))
    server = SyncServer(app, ServerConfig(listen=listen))
    server.start()
    print(*(a.port for a in server.addresses[:2]), flush=True)
    sys.stdin.read()
    server.stop()


def load(url: str, protocol: str) -> None:
    """Prints how many files it got a second."""
    from wirehawk.client import HTTPVersion, SyncClient

    versions = {"h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    version = versions.get(protocol, HTTPVersion.HTTP_1_1)
    with SyncClient(http_version=version, http3=protocol == "h3", verify=False, trust_env=False) as client:

        def get(until: float) -> int:
            n = 0
            while time.monotonic() < until:
                with client.stream("GET", url) as r:
                    size = sum(len(chunk) for chunk in r.iter_bytes())
                assert r.status_code == 200 and size == int(r.headers["Content-Length"])
                n += 1
            return n

        with ThreadPoolExecutor(THREADS) as threads:
            for seconds in (0.1, SECONDS):
                start = time.monotonic()
                total = sum(threads.map(get, [start + seconds] * THREADS))
                took = time.monotonic() - start
    print(total / took, total)


class Server:
    def __init__(self, python: str, root: str) -> None:
        self.process = subprocess.Popen(
            [python, __file__, "serve", root], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        assert self.process.stdout
        self.plain, self.tls = self.process.stdout.readline().split()

    def cpu(self) -> float:
        fields = Path(f"/proc/{self.process.pid}/stat").read_text().rpartition(")")[2].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def run(self, protocol: str, name: str, clients: int) -> tuple[float, float]:
        """Files a second, and the CPU seconds that the server used per second."""
        url = f"http://127.0.0.1:{self.plain}/{name}" if protocol == "plain" else f"https://localhost:{self.tls}/{name}"
        cpu, start = self.cpu(), time.monotonic()
        jobs = [
            subprocess.Popen([sys.executable, __file__, "load", url, protocol], stdout=subprocess.PIPE, text=True)
            for _ in range(clients)
        ]
        rate = sum(float(job.communicate()[0].split()[0]) for job in jobs)
        return rate, (self.cpu() - cpu) / (time.monotonic() - start)


def main() -> None:
    rounds, clients = int(os.environ.get("ROUNDS", "3")), int(os.environ.get("CLIENTS", "4"))
    names = os.environ.get("SIZES", "300K 1M 10M").split()
    with tempfile.TemporaryDirectory() as root:
        for name in names:
            Path(root, name).write_bytes(os.urandom(int(name[:-1]) * UNITS[name[-1]]))
        certificate = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        files = ["-keyout", f"{root}/.key", "-out", f"{root}/.cert", "-subj", "/CN=localhost", "-days", "2"]
        subprocess.run([*certificate, *files], check=True, capture_output=True)
        servers = [Server(python, root) for python in (sys.executable, *sys.argv[1:])]
        print("| protocol | file |" + "".join(f" build {n + 1}: files/s | CPUs |" for n in range(len(servers))))
        print("|---|---|" + "---|---|" * len(servers))
        for protocol in PROTOCOLS:
            for name in names:
                runs: list[list[tuple[float, float]]] = [[] for _ in servers]
                for turn in range(rounds):
                    for i in range(len(servers)):
                        n = (i + turn) % len(servers)
                        runs[n].append(servers[n].run(protocol, name, clients))
                cells = ""
                for run in runs:
                    rate, cpus = (statistics.median(column) for column in zip(*run, strict=True))
                    cells += f" {rate:.0f} | {cpus:.1f} |"
                print(f"| {protocol} | {name} |{cells}", flush=True)
        for server in servers:
            server.process.communicate()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["serve", root]:
            serve(root)
        case ["load", url, protocol]:
            load(url, protocol)
        case _:
            main()
