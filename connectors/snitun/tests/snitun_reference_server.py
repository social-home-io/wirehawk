"""Run the reference SniTun server on free loopback ports, for the connector's tests.

The tests start this file as a separate process. It imports the ``snitun``
package, which is GPL software: nothing of that package is part of wirehawk or
of anything built from it, and the tests talk to it through sockets only.

It prints one JSON line with its ports and serves until its standard input
closes, which is when the test process ends or lets go of it. On SIGUSR1 it
prints one more line, with what it holds for each tunnel.
"""

import argparse
import asyncio
import json
import os
import signal
import sys
import threading

from snitun.server.listener_peer import PeerListener
from snitun.server.listener_sni import SNIProxy
from snitun.server.peer_manager import PeerManager


def _exit_with_parent() -> None:
    sys.stdin.buffer.read()
    os._exit(0)


def _state(peers: PeerManager) -> str:
    """One line on what the server holds for each tunnel, for a test that found a caller stuck.

    It reads the server's private attributes: a version that names them otherwise gets the error.
    """
    tunnels = []
    try:
        for peer in peers.iter_peers():
            multiplexer = peer.multiplexer
            if multiplexer is None:
                tunnels.append({"tunnel": peer.hostname, "connected": False})
                continue
            queue = multiplexer._queue
            transport = multiplexer._writer.transport
            tunnels.append(
                {
                    "tunnel": peer.hostname,
                    "unsent_on_socket": transport.get_write_buffer_size(),
                    "socket_closing": transport.is_closing(),
                    "channels": len(multiplexer._channels),
                    "queued": {
                        str(channel_id)[:8]: {
                            "bytes": channel.total_bytes,
                            "caller_held_back": channel.under_water,
                            "closing": channel.pending_close,
                        }
                        for channel_id, channel in queue._channels.items()
                    },
                }
            )
    except Exception as exc:
        return json.dumps({"error": repr(exc), "tunnels": tunnels})
    return json.dumps({"tunnels": tunnels})


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fernet-key", required=True)
    parser.add_argument("--caller-v4", required=True, help="callers connect to this address of the machine")
    parser.add_argument("--caller-v6")
    args = parser.parse_args()

    peers = PeerManager([args.fernet_key])
    peer_listener = PeerListener(peers)
    sni_proxy = SNIProxy(peers)
    peer_server = await asyncio.start_server(peer_listener.handle_connection, host="127.0.0.1", port=0)
    # The server declares a caller's address as it sees it. Callers come in on an address of the
    # machine that is not loopback, so that is what they come from; loopback has a port of its own.
    sni_server = await asyncio.start_server(sni_proxy.handle_connection, host=args.caller_v4, port=0, backlog=512)
    sni_loopback = await asyncio.start_server(sni_proxy.handle_connection, host="127.0.0.1", port=0)
    sni_port_v6 = None
    if args.caller_v6:
        sni_server_v6 = await asyncio.start_server(sni_proxy.handle_connection, host=args.caller_v6, port=0)
        sni_port_v6 = sni_server_v6.sockets[0].getsockname()[1]
    ports = {
        "peer_port": peer_server.sockets[0].getsockname()[1],
        "sni_port": sni_server.sockets[0].getsockname()[1],
        "sni_port_v6": sni_port_v6,
        "sni_port_loopback": sni_loopback.sockets[0].getsockname()[1],
    }
    sys.stdout.write(json.dumps(ports) + "\n")
    sys.stdout.flush()

    def report() -> None:  # from the loop: no answer says that the loop does not run
        sys.stdout.write(_state(peers) + "\n")
        sys.stdout.flush()

    asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1, report)
    threading.Thread(target=_exit_with_parent, daemon=True).start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
