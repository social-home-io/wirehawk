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
import time

from snitun.server.listener_peer import PeerListener
from snitun.server.listener_sni import SNIProxy
from snitun.server.peer_manager import PeerManager


def _exit_with_parent() -> None:
    sys.stdin.buffer.read()
    os._exit(0)


def _state(peers: PeerManager) -> str:
    """One line on what the server holds for each tunnel and where its tasks wait, for a test that
    found a caller stuck. ``at`` is the time of the answer, by the clock the test reads too.

    It reads the server's private attributes: a version that names them otherwise gets the error.
    """
    answer: dict[str, object] = {"at": time.monotonic()}
    tunnels = []
    try:
        for peer in peers.iter_peers():
            multiplexer = peer.multiplexer
            if multiplexer is None:
                tunnels.append({"tunnel": peer.hostname, "connected": False})
                continue
            transport = multiplexer._writer.transport
            channels: dict[str, dict[str, object]] = {}
            # What waits to be sent to the tunnel for a channel, and whether that holds its caller back.
            for channel_id, queued in multiplexer._queue._channels.items():
                channels[str(channel_id)[:8]] = {
                    "queued_bytes": queued.total_bytes,
                    "queue_holds_caller_back": queued.under_water,
                    "queue_closing": queued.pending_close,
                }
            # Why the server does not read a caller: its own queue, or the tunnel's other end said so.
            for channel_id, channel in multiplexer._channels.items():
                channels.setdefault(str(channel_id)[:8], {}).update(
                    caller_not_read=channel._reader_paused,
                    held_back_by_own_queue=channel._local_output_under_water,
                    held_back_by_tunnel_end=channel._remote_input_under_water,
                    closing=channel._closing,
                )
            tunnels.append(
                {
                    "tunnel": peer.hostname,
                    "unsent_on_socket": transport.get_write_buffer_size(),
                    "socket_closing": transport.is_closing(),
                    "channels": channels,
                }
            )
        answer["tunnels"] = tunnels
        tasks = []
        for task in asyncio.all_tasks():
            stack = task.get_stack()
            where = "done" if task.done() else "running"
            if stack:
                code = stack[-1].f_code
                where = f"{os.path.basename(code.co_filename)}:{stack[-1].f_lineno} {code.co_name}"
            tasks.append(f"{getattr(task.get_coro(), '__qualname__', task.get_name())} at {where}")
        answer["tasks"] = sorted(tasks)
    except Exception as exc:
        answer.update(error=repr(exc), tunnels=tunnels)
    return json.dumps(answer)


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

    def report() -> None:  # from the loop: no answer says that the loop does not run
        sys.stdout.write(_state(peers) + "\n")
        sys.stdout.flush()

    # Before the ports are known to anyone: a signal that came earlier would end the process.
    asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1, report)
    sys.stdout.write(json.dumps(ports) + "\n")
    sys.stdout.flush()
    threading.Thread(target=_exit_with_parent, daemon=True).start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
