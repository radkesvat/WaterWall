#!/usr/bin/env python3
"""Check private connector sockets and reply identity in waterwall.socks5_udp_outbound_isolation_probe."""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest import require
from wwtest.fixtures.socks_udp import Association, domain_header, ipv4_header, udp_socket

PROXY_PORT = 24710


def main():
    with ExitStack() as stack:
        first = udp_socket(stack, 24711)
        second = udp_socket(stack, 24712)
        unsolicited = udp_socket(stack, 24713)
        x, y = ipv4_header(24711), ipv4_header(24712)
        a = Association(stack, PROXY_PORT)
        b = Association(stack, PROXY_PORT)
        _, sender_a = a.send(x, b"msg_from_a", first)
        _, sender_b = b.send(y, b"msg_from_b", second)
        require(sender_a != sender_b, "distinct destinations shared an outbound socket")

        second.sendto(b"reply_for_b", sender_b)
        first.sendto(b"reply_for_a", sender_a)
        b.expect(y, b"reply_for_b")
        a.expect(x, b"reply_for_a")

        # Even a backend used by another live line is unknown on A's socket.
        second.sendto(b"wrong line", sender_a)
        unsolicited.sendto(b"unsolicited", sender_a)
        ready, _, _ = select.select([a.client, b.client], [], [], .25)
        require(not ready, "a client received an unsolicited datagram")

        c = Association(stack, PROXY_PORT)
        d = Association(stack, PROXY_PORT)
        domain = domain_header(b"localhost", 24711)
        _, sender_c = c.send(x, b"msg_from_c", first)
        _, sender_d = d.send(domain, b"msg_from_d", first)
        require(len({sender_a, sender_b, sender_c, sender_d}) == 4, "live lines shared an outbound socket")
        first.sendto(b"reply_for_d", sender_d)
        first.sendto(b"reply_for_c", sender_c)
        d.expect(domain, b"reply_for_d")
        c.expect(x, b"reply_for_c")


if __name__ == "__main__":
    main()
