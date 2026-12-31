"""Loopback pairs for TCP bridges and reliable UDP slow-reader probes.

The namespace runner owns WaterWall. Each exchange uses a fresh TCP pair.
For reliable UDP, leave a 192 KiB request unread at each end in turn.
Its 768 KiB reply must arrive before reads resume. Allow two seconds so
the reader can still recover on a stalled connection.

Then echo 4 MiB blocks with overlapping traffic. The component tests cover
internal queue bounds and ACK accounting.
"""
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
import hashlib
import select
import socket
import time

from wwtest import require
from wwtest.fixtures.stream_close import _connect
from wwtest.linux_commands import require_private_network
from wwtest.sockets import configure_listener, exact


BLOCK = 4 * 1024 * 1024
BODY = hashlib.shake_256(b"WaterWall block echo").digest(2 * BLOCK)
REQUEST = hashlib.shake_256(b"unread request").digest(192 * 1024)
REPLY = hashlib.shake_256(b"reverse traffic").digest(768 * 1024)


@contextmanager
def stream_pair(listener, *, slow_client=False, reader_buffer=8192):
    """Keep the readiness connection and check for extra bytes at both ends."""
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20 if slow_client else reader_buffer)
    with _connect(27410, receive_response=not slow_client) as client:
        if slow_client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, reader_buffer)
        client.sendall(b"x")
        with listener.accept()[0] as service:
            for sock in (client, service):
                sock.settimeout(8)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            require(exact(service, 1) == b"x", "wrong service")
            service.sendall(b"x")
            require(exact(client, 1) == b"x", "missing warmup reply")
            yield client, service
            # The last marker catches duplicate bytes after either transfer.
            client.settimeout(8)
            service.settimeout(8)
            client.sendall(b"end")
            require(exact(service, 3) == b"end", "extra bytes after upload")
            service.sendall(b"end")
            require(exact(client, 3) == b"end", "extra bytes after reply")


def _slow_reader(source, slow, label):
    source.sendall(REQUEST)
    require(slow.recv(1, socket.MSG_PEEK) == REQUEST[:1], "request never arrived")
    time.sleep(0.1)  # Keep the request buffered while the reply needs ACKs.
    received = bytearray()
    with ThreadPoolExecutor(max_workers=1) as pool:
        sender = pool.submit(slow.sendall, REPLY)
        deadline = time.monotonic() + 2
        while len(received) < len(REPLY):
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([source], [], [], left)[0]:
                break
            data = source.recv(len(REPLY) - len(received))
            require(data, f"early EOF while {label} was paused")
            received.extend(data)

        before_resume = len(received)
        print(f"While {label} was paused, received {before_resume} of {len(REPLY)} reply bytes", flush=True)
        require(exact(slow, len(REQUEST)) == REQUEST, f"changed request after {label} resumed")
        sender.result(timeout=8)
        received.extend(exact(source, len(REPLY) - before_resume))
        require(received == REPLY, f"changed reply from {label}")
    return before_resume == len(REPLY)


def _upload(client):
    for offset in range(0, len(BODY), 16384):
        client.sendall(BODY[offset:offset + 16384])


def _echo(service):
    for offset in range(0, len(BODY), BLOCK):
        chunk = exact(service, BLOCK)
        require(chunk == BODY[offset:offset + BLOCK], f"changed upload at block {offset // BLOCK}")
        if not offset:
            # Keep block two unread while the first reply needs ACKs.
            require(service.recv(1, socket.MSG_PEEK) == BODY[BLOCK:BLOCK + 1], "second block never arrived")
            time.sleep(0.1)
        print(f"Service echoing block {offset // BLOCK + 1}", flush=True)
        service.sendall(chunk)


def _receive(client):
    require(exact(client, len(BODY), max_chunk=65536) == BODY, "echoed bytes changed")


def _block_echo(client, service):
    for sock in (client, service):
        sock.settimeout(38)
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = {pool.submit(_upload, client): "upload",
                pool.submit(_echo, service): "service echo",
                pool.submit(_receive, client): "client read"}
        try:
            done, pending = wait(jobs, timeout=40, return_when=FIRST_EXCEPTION)
            for job in done:
                job.result()
            require(not pending, f"stalled during {[jobs[job] for job in pending]}")
        except BaseException:
            for sock in (client, service):
                with suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            raise


def run_probe():
    require_private_network()
    stalled = []
    with socket.socket() as listener:
        configure_listener(listener, ("127.0.0.1", 27412), timeout=5)
        for reader in ("service", "client"):
            with stream_pair(listener, slow_client=reader == "client") as (client, service):
                source, slow = (client, service) if reader == "service" else (service, client)
                if not _slow_reader(source, slow, reader):
                    stalled.append(reader)

        listener.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
        with stream_pair(listener) as (client, service):
            _block_echo(client, service)
    require(not stalled, f"reply waited for these readers to resume: {stalled}")
    print("Both 4 MiB blocks arrived in order in both directions")
