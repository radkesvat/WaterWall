"""waterwall.connection_to_packets_slow_reader_probe checks both TCP bridge readers.

The namespace runner owns WaterWall. With one worker both connections share
the packet line. Check observable progress here and exact window sizes in
the native bridge fixtures.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import hashlib
import os
from pathlib import Path
import socket
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest import require
from wwtest.fixtures.stream_progress import stream_pair
from wwtest.linux_commands import require_private_network
from wwtest.sockets import configure_listener, exact


SOCKET_BUFFER = 128 * 1024
REQUEST = hashlib.shake_256(b"unread bridge request").digest(12 << 20)
REPLY = hashlib.shake_256(b"reverse bridge traffic").digest(4 << 20)


def fill_until_blocked(source):
    # Keep the exact cursor. A timed-out sendall would hide how much it sent.
    remaining = memoryview(REQUEST)
    timeout = source.gettimeout()
    source.settimeout(0.25)
    try:
        while remaining:
            written = source.send(remaining)
            require(written > 0, "source closed during the request")
            remaining = remaining[written:]
    except socket.timeout:
        return remaining
    finally:
        source.settimeout(timeout)
    raise AssertionError("the entire request fit without blocking the sender")


def check_progress(listener, source, slow, reader):
    source.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
    source.settimeout(20)
    slow.settimeout(20)
    remaining = fill_until_blocked(source)
    require(slow.recv(1, socket.MSG_PEEK) == REQUEST[:1], "request never reached the reader")
    print(f"{reader} left the request unread, sender blocked with {len(remaining)} bytes left", flush=True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        upload = pool.submit(source.sendall, remaining)
        try:
            # The reply exceeds lwIP's send capacity. It needs returning ACKs.
            reply = pool.submit(slow.sendall, REPLY)
            require(exact(source, len(REPLY), max_chunk=65536) == REPLY, "reverse transfer changed")
            reply.result()
            with stream_pair(listener) as (client, service):
                client.sendall(b"second")
                require(exact(service, 6) == b"second", "sibling request changed")
                service.sendall(b"reply")
                require(exact(client, 5) == b"reply", "sibling reply changed")
            if upload.done():
                upload.result()
                raise AssertionError("sender finished before the reader resumed")
            print("4 MiB reply and sibling exchange completed before resume", flush=True)
            require(exact(slow, len(REQUEST), max_chunk=65536) == REQUEST, "request changed after resume")
            upload.result()
        except BaseException:
            for sock in (source, slow):
                with suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            raise


def main():
    require_private_network()
    with socket.socket() as listener:
        configure_listener(listener, ("127.0.0.1", 27412), timeout=5)
        for reader in ("service", "client"):
            with stream_pair(listener, slow_client=reader == "client", reader_buffer=SOCKET_BUFFER) as (client, service):
                source, slow = (client, service) if reader == "service" else (service, client)
                check_progress(listener, source, slow, reader)
            print(f"{reader} recovered all 12 MiB in order", flush=True)


if __name__ == "__main__":
    main()
