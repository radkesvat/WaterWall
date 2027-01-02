#!/usr/bin/env python3
"""Check UdpOverTcp datagram framing over MUX byte streams across a real TCP carrier in both directions."""

import contextlib
from pathlib import Path
import socket
import time

if not __debug__:
    raise RuntimeError("Run the Mux probe with Python assertions enabled")


INGRESS = ("127.0.0.1", 26790)
CARRIER = ("127.0.0.1", 26791)
SERVICE = ("127.0.0.1", 26792)


def wait_for_listeners() -> None:
    # TCP can listen before UDP binds. Keep the empty datagram as the first send.
    log = Path("stdout.log")
    listeners = (
        f"SocketManager: listening on {INGRESS[0]}:[{INGRESS[1]}] (UDP)",
        f"SocketManager: listening on {CARRIER[0]}:[{CARRIER[1]}] (TCP)",
    )
    deadline = time.monotonic() + 5.0
    while True:
        output = log.read_text(errors="replace") if log.exists() else ""
        missing = [listener for listener in listeners if listener not in output]
        if not missing:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out waiting for {', '.join(missing)}")
        time.sleep(0.02)


def response(payload: bytes) -> bytes:
    if not payload:
        return b""
    return b"\xff" + payload[::-1] + b"\x00"


def require_no_datagram(sock: socket.socket) -> None:
    sock.settimeout(0.1)
    try:
        extra, _ = sock.recvfrom(65535)
    except socket.timeout:
        return
    raise AssertionError(f"unexpected extra datagram of {len(extra)} bytes")


def main() -> None:
    with contextlib.ExitStack() as stack:
        service = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        service.bind(SERVICE)
        service.settimeout(2.0)
        clients = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(2)]
        for client in clients:
            client.bind(("127.0.0.1", 0))
            client.settimeout(2.0)

        wait_for_listeners()

        # Each UDP association has its own UdpOverTcp-framed Mux child stream.
        peers = {}
        for index, client in enumerate(clients):
            first = b"" if index == 0 else b"ready-one"
            client.sendto(first, INGRESS)
            actual, peer = service.recvfrom(65535)
            assert actual == first, "initial datagram changed"
            assert peer not in peers, "different MUX children shared an ambiguous UDP reply endpoint"
            peers[peer] = index
            service.sendto(response(actual), peer)
            reply, _ = client.recvfrom(65535)
            assert reply == response(first), "initial reply changed"

        payloads = [
            [b"first", b"A\x00B", bytes(range(256)) * 200, b"client-zero-tail", b"last"],
            [b"one", b"other-child", b"Z" * 8000, b"\x00", b"tail"],
        ]
        for position in range(len(payloads[0])):
            for index, client in enumerate(clients):
                client.sendto(payloads[index][position], INGRESS)

        received = [0, 0]
        for _ in range(sum(map(len, payloads))):
            try:
                actual, peer = service.recvfrom(65535)
            except socket.timeout as error:
                raise AssertionError(f"service timeout after {received} datagrams per child") from error
            assert peer in peers, "MUX changed the child-to-service association"
            index = peers[peer]
            position = received[index]
            assert position < len(payloads[index]), "extra datagram on a child"
            assert actual == payloads[index][position], (
                f"child {index} request {position} changed, got {len(actual)} bytes"
            )
            received[index] += 1
            service.sendto(response(actual), peer)

        for index, client in enumerate(clients):
            for payload in payloads[index]:
                actual, _ = client.recvfrom(65535)
                assert actual == response(payload), "reply boundary, child, order, or bytes changed"

        for sock in [service, *clients]:
            require_no_datagram(sock)

    print("UdpOverTcp preserved UDP datagrams over MUX streams in both directions")


if __name__ == "__main__":
    main()
