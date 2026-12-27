"""CTest waterwall.mux_credit_wire_probe, run by the isolated loopback probe runner.

Act as independent Credit Mux peers. Exercise MuxServer's admission/idle policy across
two parents and MuxClient's credit, startup and replacement on one fixed slot.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import socket
import struct
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from muxserver_admission_idle_probe.probe import (ECHO_ADDRESS, EchoHandler, EchoServer, connect_with_retry)
from wwtest.sockets import configure_listener, exact


APP = ("127.0.0.1", 26782)
CARRIER = ("127.0.0.1", 26783)
MAGIC = b"WWMUX2\r\n"
PREFACE = struct.Struct("!8s4I")
HEADER = struct.Struct("!II")
OPEN, CLOSE, PAUSE, RESUME, DATA, PING, PONG, RELEASE, RESET, DONE = range(10)
FLOOR = 16 << 10
WINDOW = 1 << 20
OFFER = PREFACE.pack(MAGIC, 2, FLOOR, WINDOW, WINDOW + FLOOR)
# The runner uses M1. Both chains round up to 32 bytes of padding.
# The server's explicit two-slot limit leaves more room for parent payload.
BLOCK = 8192
CLIENT_PREFACE = (MAGIC, 1024, FLOOR, 1894 * BLOCK, 5913 * BLOCK)
SERVER_PREFACE = (MAGIC, 2, FLOOR, 1894 * BLOCK, 7957 * BLOCK)
FULL_WINDOW = bytes(range(256)) * (WINDOW // 256)


def frame(flag, cid, body=b""):
    return HEADER.pack(len(body) << 8 | flag, cid) + body


def release(cid, amount):
    return frame(RELEASE, cid, struct.pack("!Q", amount))


def read(sock):
    first, cid = HEADER.unpack(exact(sock, HEADER.size))
    length, flag = first >> 8, first & 255
    if length > WINDOW or (flag != DATA and length != (8 if flag == RELEASE else 0)):
        raise AssertionError(f"invalid header {flag=} {cid=} {length=}")
    return flag, cid, exact(sock, length)


def expect(sock, flag, cid, body=b""):
    actual = read(sock)
    if actual != (flag, cid, body):
        raise AssertionError(f"expected {flag=} {cid=}, received {actual[:2]} length={len(actual[2])}")


def preface(sock, expected):
    received = PREFACE.unpack(exact(sock, PREFACE.size))
    if received != expected:
        raise AssertionError(f"unexpected receive offer {received=} {expected=}")


def expect_eof(sock):
    if sock.recv(1):
        raise AssertionError("unexpected bytes before EOF")


def expect_quiet(sock):
    if select.select([sock], [], [], 0.1)[0]:
        raise AssertionError("parent sent bytes or closed while credit or FlowPause blocked DATA")


@contextmanager
def echo_service():
    with EchoServer(ECHO_ADDRESS, EchoHandler) as service:
        thread = threading.Thread(target=service.serve_forever)
        thread.start()
        try:
            yield
        finally:
            service.shutdown()
            thread.join(2)
            if thread.is_alive() or not service.wait_for_idle(2):
                service.abort_connections()
                raise AssertionError("echo connections remained open")


@contextmanager
def server_connection():
    with connect_with_retry() as sock:
        sock.settimeout(2)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Split the preface and coalesce its tail with a parent control.
        sock.sendall(OFFER[:7])
        expect_quiet(sock)
        sock.sendall(OFFER[7:] + frame(PING, 0xFEED0000))
        preface(sock, SERVER_PREFACE)
        expect(sock, PONG, 0xFEED0000)
        yield sock


def server_echo(sock, cid, payload, previous=0, *, hold_credit=False):
    sock.sendall((frame(OPEN, cid) if not previous else b"") + frame(DATA, cid, payload))
    # A sparse echo must earn a release before any later DATA or terminal.
    received = bytearray()
    released = previous
    paused = False
    while len(received) < len(payload) or released < previous + len(payload) or paused:
        flag, child, body = read(sock)
        if child != cid:
            raise AssertionError(f"unrelated frame during echo {flag=} {child=}")
        if flag == RELEASE:
            offset, = struct.unpack("!Q", body)
            if not released <= offset <= previous + len(payload):
                raise AssertionError(f"invalid progress {offset=}")
            released = offset
        elif flag == DATA and body:
            received.extend(body)
        elif flag == PAUSE and not paused:
            paused = True
        elif flag == RESUME and paused:
            paused = False
        else:
            raise AssertionError(f"unexpected frame during echo {flag=}")
    if received != payload:
        raise AssertionError("echo bytes changed")
    if not hold_credit:
        sock.sendall(release(cid, previous + len(payload)))


def acknowledge_reset(sock, cid, crossed=0):
    released = 0
    reset = False
    while True:
        flag, child, body = read(sock)
        if child == cid and flag == RESET and not reset:
            reset = True
            sock.sendall(frame(CLOSE, cid) + frame(DONE, cid))
        elif child == cid and flag == RELEASE and released <= int.from_bytes(body, "big") <= crossed:
            released = int.from_bytes(body, "big")
        elif child == cid and flag == DONE and reset:
            return
        else:
            raise AssertionError(f"unexpected frame during reset {flag=} {child=}")


def close_child(sock, cid):
    sock.sendall(frame(CLOSE, cid))
    expect(sock, CLOSE, cid)
    expect(sock, DONE, cid)
    sock.sendall(frame(DONE, cid))


def close_parent(sock):
    # A local close can race the next accept while the server still charges this parent.
    sock.shutdown(socket.SHUT_WR)
    expect_eof(sock)


def server_admission():
    with server_connection() as a, server_connection() as b:
        # Two idle M1 parents reserve the entire node budget before any Open.
        with connect_with_retry() as third:
            third.settimeout(2)
            expect_eof(third)
        first = b"first-before-cap"
        server_echo(a, 2, first)
        server_echo(a, 1, b"opened-out-of-order")
        # No parent exceeds K. The instance-wide live-child limit is full.
        crossed = b"already-admitted"
        b.sendall(frame(OPEN, 3) + frame(DATA, 3, crossed))
        b.settimeout(0.75)
        acknowledge_reset(b, 3, len(crossed))
        server_echo(a, 2, b"first-after-cap", len(first))
        close_child(a, 1)
        a.sendall(frame(OPEN, 4) + frame(DATA, 4))
        acknowledge_reset(a, 4)
        server_echo(a, 5, b"reclaimed-slot")
        close_child(a, 5)
        close_child(a, 2)
        close_parent(a)
        close_parent(b)


def server_credit():
    with server_connection() as sock:
        # Consume all download credit with a whole 1 MiB opening frame.
        # The server has released our upload, so the suffix is legal.
        server_echo(sock, 1, FULL_WINDOW, hold_credit=True)
        tail = b"expected only after release"
        sock.sendall(frame(DATA, 1, tail))
        expect(sock, RELEASE, 1, struct.pack("!Q", WINDOW + len(tail)))
        expect_quiet(sock)
        server_echo(sock, 2, b"still writable")
        close_child(sock, 2)
        sock.sendall(release(1, WINDOW))
        verify_data(sock, 1, tail)
        close_child(sock, 1)
        close_parent(sock)


def server_errors():
    for offer in (b"WWMUX1\r\n" + OFFER[8:], PREFACE.pack(MAGIC, 2, FLOOR, WINDOW, WINDOW)):
        with connect_with_retry() as sock:
            sock.settimeout(2)
            sock.sendall(offer)
            expect_eof(sock)
    with server_connection() as sock:
        server_echo(sock, 1, b"released")
        sock.sendall(release(1, 1))
        expect_eof(sock)
    for invalid in (
        frame(OPEN, 0), frame(11, 1), frame(PING, 0, b"x"),
        frame(OPEN, 1) * 2, frame(OPEN, 1) + release(1, 1),
        frame(OPEN, 1) + frame(RELEASE, 1, b"x"), frame(OPEN, 1) + frame(DONE, 1),
        frame(OPEN, 1) + HEADER.pack(((WINDOW + 1) << 8) | DATA, 1),
    ):
        with server_connection() as sock:
            sock.sendall(invalid)
            expect_eof(sock)


def accept_client(listener):
    sock, _ = listener.accept()
    sock.settimeout(2)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def read_open(sock):
    flag, cid, _ = read(sock)
    if flag != OPEN or not cid:
        raise AssertionError(f"missing child Open {flag=} {cid=}")
    return cid


def verify_data(sock, cid, expected):
    offset = 0
    while offset < len(expected):
        flag, child, body = read(sock)
        if flag != DATA or cid != child or not body or body != expected[offset:offset + len(body)]:
            raise AssertionError(f"unexpected DATA at {offset=} {flag=} {child=} length={len(body)}")
        offset += len(body)


def client_credit(listener):
    with socket.create_connection(APP, 3) as app, accept_client(listener) as sock:
        # The client must send first even on an idle application connection.
        preface(sock, CLIENT_PREFACE)
        sock.sendall(OFFER)
        tail = b"final credit-limited suffix"
        app.sendall(FULL_WINDOW + tail)
        first = read_open(sock)
        verify_data(sock, first, FULL_WINDOW)
        expect_quiet(sock)

        with socket.create_connection(APP, 3) as sibling:
            sibling.sendall(b"sibling")
            second = read_open(sock)
            if second == first:
                raise AssertionError("duplicate live CID")
            verify_data(sock, second, b"sibling")
            sock.sendall(frame(DATA, second, b"echo"))
            if exact(sibling, 4) != b"echo":
                raise AssertionError("sibling did not progress with the shared pool exhausted")
            expect(sock, RELEASE, second, struct.pack("!Q", 4))
            close_child(sock, second)
            expect_eof(sibling)

        # A partial control cannot advance credit. A completed RELEASE cannot
        # clear a peer pause. Neither flush depends on another application send.
        report = release(first, 1)
        sock.sendall(report[:-1])
        expect_quiet(sock)
        sock.sendall(report[-1:])
        verify_data(sock, first, tail[:1])
        report = release(first, WINDOW)
        sock.sendall(frame(PAUSE, first) + report + report)
        expect_quiet(sock)
        sock.sendall(frame(RESUME, first))
        verify_data(sock, first, tail[1:])
        close_child(sock, first)
        expect_eof(app)

        # A carrier loss closes its attached child. Wait for that notification
        # before asking the fixed slot for another carrier.
        with socket.create_connection(APP, 3) as doomed:
            doomed.sendall(b"before-loss")
            third = read_open(sock)
            if third in (first, second):
                raise AssertionError("CID reused on the same parent")
            verify_data(sock, third, b"before-loss")
            # Deliver the final DATA immediately before a clean carrier EOF.
            # The carrier can retire before the listener drains its writes.
            final = b"last reply on the lost carrier"
            sock.sendall(frame(DATA, third, final))
            sock.shutdown(socket.SHUT_WR)
            if exact(doomed, len(final)) != final:
                raise AssertionError("carrier retirement lost the last child reply")
            expect_eof(doomed)


def client_timeout(listener):
    with socket.create_connection(APP, 3) as app, accept_client(listener) as sock:
        preface(sock, CLIENT_PREFACE)
        started = time.monotonic()
        sock.settimeout(15)
        expect_eof(sock)
        if time.monotonic() - started < 8:
            raise AssertionError("pending parent closed before handshake timeout")
        expect_eof(app)

    # A replacement starts with a new preface and a clean slot. An application
    # closing without any bytes still sends a matched Open and Close.
    with socket.create_connection(APP, 3) as app, accept_client(listener) as sock:
        preface(sock, CLIENT_PREFACE)
        sock.sendall(OFFER)
        app.shutdown(socket.SHUT_WR)
        cid = read_open(sock)
        expect(sock, CLOSE, cid)
        sock.sendall(frame(CLOSE, cid))
        expect(sock, DONE, cid)
        sock.sendall(frame(DONE, cid))


if __name__ == "__main__":
    with echo_service():
        server_admission()
        server_credit()
        with server_connection() as healthy:
            server_echo(healthy, 1, b"before")
            server_errors()
            server_echo(healthy, 1, b"after", len(b"before"))
            close_child(healthy, 1)
    with socket.socket() as listener:
        configure_listener(listener, CARRIER, timeout=3)
        client_credit(listener)
        client_timeout(listener)
