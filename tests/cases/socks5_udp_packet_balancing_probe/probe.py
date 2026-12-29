#!/usr/bin/env python3
"""Delay and reverse weighted UDP replies in waterwall.socks5_udp_packet_balancing_probe."""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest import require
from wwtest.fixtures.socks_udp import Association, domain_header, ipv4_header, udp_socket

PROXY_PORT = 24720


def main():
    with ExitStack() as stack:
        targets = udp_socket(stack, 24721), udp_socket(stack, 24722)
        a = Association(stack, PROXY_PORT)
        b = Association(stack, PROXY_PORT)
        x = domain_header(b"MiXeD.target.test", 24723)
        y = ipv4_header(24724)
        z = b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", 24725)

        selected, sender = a.send(x, b"first", *targets)
        unused = next(target for target in targets if target is not selected)
        unused.sendto(b"unused candidate", sender)
        ready, _, _ = select.select([a.client, b.client], [], [], .25)
        require(not ready, "a candidate sent an unsolicited reply before its first use")

        # Any draw is valid. Hold every reply until both associations have live
        # flows and each endpoint has had multiple independent selections.
        sockets = {(a, x): sender}
        pending = [(a, x, selected, sender, b"first")]
        for index in range(24):
            client, header = ((a, x), (a, y), (b, z), (b, x))[index % 4]
            body = b"" if index < 4 else f"request-{index}".encode()
            backend, peer = client.send(header, body, *targets)
            require(sockets.setdefault((client, header), peer) == peer, "one flow changed its socket")
            pending.append((client, header, backend, peer, body))
        require(len(set(sockets.values())) == 4, "distinct logical flows shared an outbound socket")

        for client, header, backend, peer, body in reversed(pending):
            backend.sendto(body, peer)
            client.expect(header, body)


if __name__ == "__main__":
    main()
