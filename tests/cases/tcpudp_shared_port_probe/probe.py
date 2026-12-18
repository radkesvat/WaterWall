"""Overlapping TCP and UDP with identical application endpoints."""

import socket
import time


ENTRY = ("127.0.0.1", 26760)
BACKEND = ("127.0.0.1", 26761)
CLIENT = ("127.0.0.1", 26763)


def connect():
    deadline = time.monotonic() + 5
    while True:
        try:
            return socket.create_connection(ENTRY, timeout=2, source_address=CLIENT)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.03)


def receive_stream(peer, expected):
    received = bytearray()
    while len(received) < len(expected):
        packet = peer.recv(len(expected) - len(received))
        if not packet:
            break
        received.extend(packet)
    if received != expected:
        raise RuntimeError(f"TCP expected {expected!r}, received {received!r}")


def exchange(client, backend, body, previous=None):
    client.sendto(body, ENTRY)
    payload, origin = backend.recvfrom(1024)
    if payload != body or (previous is not None and origin != previous):
        raise RuntimeError(f"unexpected UDP request {payload!r} from {origin}, previous {previous}")
    reply = body[::-1]
    backend.sendto(reply, origin)
    payload, sender = client.recvfrom(1024)
    if payload != reply or sender != ENTRY:
        raise RuntimeError(f"unexpected UDP reply {payload!r} from {sender}")
    return origin


def main():
    with socket.socket() as listener, socket.socket(type=socket.SOCK_DGRAM) as backend, \
            socket.socket(type=socket.SOCK_DGRAM) as client:
        listener.bind(BACKEND)
        listener.listen()
        backend.bind(BACKEND)
        client.bind(CLIENT)
        for endpoint in (listener, backend, client):
            endpoint.settimeout(2)
        with connect() as stream:
            stream.sendall(b"stream request")
            service, _ = listener.accept()
            with service:
                service.settimeout(2)
                receive_stream(service, b"stream request")
                origin = exchange(client, backend, b"datagram")
                exchange(client, backend, b"", origin)
                service.sendall(b"stream reply")
                receive_stream(stream, b"stream reply")
            if stream.recv(1):
                raise RuntimeError("expected EOF after backend close")
        exchange(client, backend, b"surviving binding", origin)


if __name__ == "__main__":
    main()
