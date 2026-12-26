"""Run the reference SniTun server on free loopback ports, for the connector's tests.

The tests start this file as a separate process. It imports the ``snitun``
package, which is GPL software: nothing of that package is part of wirehawk or
of anything built from it, and the tests talk to it through sockets only.

It prints one JSON line with its ports and serves until its standard input
closes, which is when the test process ends or lets go of it.
"""

import argparse
import asyncio
import json
import os
import sys
import threading

from snitun.server.listener_peer import PeerListener
from snitun.server.listener_sni import SNIProxy
from snitun.server.peer_manager import PeerManager


def _exit_with_parent() -> None:
    sys.stdin.buffer.read()
    os._exit(0)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fernet-key", required=True)
    args = parser.parse_args()

    peers = PeerManager([args.fernet_key])
    peer_listener = PeerListener(peers)
    sni_proxy = SNIProxy(peers)
    peer_server = await asyncio.start_server(peer_listener.handle_connection, host="127.0.0.1", port=0)
    sni_server = await asyncio.start_server(sni_proxy.handle_connection, host="127.0.0.1", port=0, backlog=512)
    try:
        sni_server_v6 = await asyncio.start_server(sni_proxy.handle_connection, host="::1", port=0)
        sni_port_v6 = sni_server_v6.sockets[0].getsockname()[1]
    except OSError:
        sni_port_v6 = None
    ports = {
        "peer_port": peer_server.sockets[0].getsockname()[1],
        "sni_port": sni_server.sockets[0].getsockname()[1],
        "sni_port_v6": sni_port_v6,
    }
    sys.stdout.write(json.dumps(ports) + "\n")
    sys.stdout.flush()
    threading.Thread(target=_exit_with_parent, daemon=True).start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
