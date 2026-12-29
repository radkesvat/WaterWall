#!/usr/bin/env python3
"""Check overlapping associations after one retires in waterwall.socks5_udp_late_reply_probe."""

from contextlib import ExitStack
import errno
import os
from pathlib import Path
import select
import socket
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest import require
from wwtest.fixtures.socks_udp import Association, ipv4_header, udp_socket

PROXY_PORT = 24730


def wait_released(sender):
    # The connector binds exclusively. Observe its actual release instead of
    # assuming the worker has handled the control EOF after a fixed delay.
    deadline = time.monotonic() + 2
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        while True:
            try:
                probe.bind(sender)
                return
            except OSError as error:
                if error.errno != errno.EADDRINUSE or time.monotonic() >= deadline:
                    raise
                time.sleep(.01)


def main():
    with ExitStack() as stack:
        first = udp_socket(stack, 24731)
        second = udp_socket(stack, 24732)
        x, y = ipv4_header(24731), ipv4_header(24732)
        a = Association(stack, PROXY_PORT)
        b = Association(stack, PROXY_PORT)
        c = Association(stack, PROXY_PORT)
        _, sender_a = a.send(x, b"msg_from_a", first)
        _, sender_b = b.send(y, b"msg_from_b", second)
        _, sender_c = c.send(x, b"msg_from_c", first)
        require(len({sender_a, sender_b, sender_c}) == 3, "live lines shared an outbound socket")

        # C already owns a different port, so OS reuse cannot redirect this reply.
        a.control.close()
        wait_released(sender_a)
        first.sendto(b"delayed_reply_for_a", sender_a)
        ready, _, _ = select.select([a.client, b.client, c.client], [], [], .3)
        require(not ready, "a client received the delayed datagram for A")

        second.sendto(b"valid_reply_for_b", sender_b)
        b.expect(y, b"valid_reply_for_b")
        first.sendto(b"valid_reply_for_c", sender_c)
        c.expect(x, b"valid_reply_for_c")


if __name__ == "__main__":
    main()
