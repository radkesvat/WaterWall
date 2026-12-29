"""Loopback SOCKS UDP peers owned by the probe's ExitStack.

The probe chooses the backend sockets, when each replies and which clients
may receive. Read the actual datagrams synchronously so even an empty body
or a second arrival on the same socket stays observable.
"""

import select
import socket
import struct
import time

from .. import require
from ..sockets import exact

HOST = "127.0.0.1"


def udp_socket(stack, port=0):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((HOST, port))
    sock.settimeout(2)
    return sock


def ipv4_header(port):
    return b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", port)


def domain_header(name, port):
    return b"\x00\x00\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port)


def connect(proxy_port):
    deadline = time.monotonic() + 5
    while True:
        try:
            return socket.create_connection((HOST, proxy_port), timeout=1, source_address=(HOST, 0))
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.05)


class Association:
    def __init__(self, stack, proxy_port):
        self.control = stack.enter_context(connect(proxy_port))

        def read(size):
            return exact(self.control, size, timeout_context=False,
                         eof_error=lambda: AssertionError("SOCKS control connection closed unexpectedly"))

        self.control.sendall(b"\x05\x01\x00")
        require(read(2) == b"\x05\x00", "SOCKS server did not accept no-authentication")
        self.control.sendall(b"\x05\x03\x00\x01" + bytes(6))
        reply = read(10)
        require(reply[:8] == b"\x05\x00\x00\x01" + socket.inet_aton(HOST), f"bad UDP ASSOCIATE reply: {reply!r}")
        self.relay = HOST, struct.unpack("!H", reply[8:])[0]
        require(self.relay[1] != 0, "missing relay port")
        self.client = udp_socket(stack)

    def send(self, header, body, *targets):
        self.client.sendto(header + body, self.relay)
        ready, _, _ = select.select(targets, [], [], 2)
        require(len(ready) == 1, f"expected one backend for {body!r}, got {ready}")
        observed, sender = ready[0].recvfrom(65535)
        require(observed == body, f"wrong datagram at backend: {observed!r}, expected {body!r}")
        return ready[0], sender

    def expect(self, header, body):
        packet, source = self.client.recvfrom(65535)
        require(source == self.relay, f"wrong relay endpoint: {source}, expected {self.relay}")
        require(packet == header + body, f"wrong SOCKS reply: {packet!r}, expected {header + body!r}")
