"""Loopback peers for the ENet, GNS and KCP close probes.

The namespace runner owns WaterWall. Each round uses the first successful
connection for the transfer, then joins the peer before reusing the listener.
"""
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from wwtest.sockets import configure_listener, exact


HOST = "127.0.0.1"
REQUEST = b"send-then-close"
BODY = bytes(range(256)) * 16384


def _connect(port, *, receive_response=False):
    deadline = time.monotonic() + 5
    while True:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if receive_response:
                # Leave room for a receive burst before the TCP handshake.
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            client.settimeout(10)
            client.connect((HOST, port))
            return client
        except ConnectionRefusedError:
            client.close()
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)
        except BaseException:
            client.close()
            raise


def _expect_body_and_eof(sock, label):
    if exact(sock, len(BODY), max_chunk=1 << 20) != BODY:
        raise AssertionError(f"{label} changed")
    if sock.recv(1) != b"":
        raise AssertionError(f"missing EOF after {label}")


def service_close(listener, executor, port, label):
    """Close the service immediately after its write, while output is queued."""
    def respond():
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(5)
            if exact(peer, len(REQUEST)) != REQUEST:
                raise AssertionError(f"{label} request changed")
            peer.sendall(BODY)

    service = executor.submit(respond)
    with _connect(port, receive_response=True) as client:
        client.sendall(REQUEST)
        _expect_body_and_eof(client, f"{label} response")
    service.result(timeout=5)


def upload_close(listener, executor, port, label):
    """Close the caller before waiting for delivery of its queued upload."""
    def receive():
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(10)
            _expect_body_and_eof(peer, f"{label} upload")

    service = executor.submit(receive)
    with _connect(port) as client:
        client.sendall(BODY)
    service.result(timeout=15)


def run_probe(transfer, *, service_port, udp_port, direct_port, rounds):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        configure_listener(listener, (HOST, service_port), timeout=10)
        with ThreadPoolExecutor(max_workers=1) as executor:
            for number in range(1, rounds + 1):
                for path, port in (("udp path", udp_port), ("direct chain", direct_port)):
                    label = f"{path} round {number}"
                    transfer(listener, executor, port, label)
                    print(f"{label}: passed", flush=True)
