"""waterwall.kcp_shared_peer_probe checks ACKs and sibling progress with one slow service."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import select
import socket
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest import require
from wwtest.fixtures.stream_close import _connect
from wwtest.linux_commands import require_private_network
from wwtest.sockets import configure_listener, exact


HOST = "127.0.0.1"
SERVER = (HOST, 27404)
UPLOAD = hashlib.shake_256(b"KCP A upload").digest(256 * 1024)
REPLY = hashlib.shake_256(b"KCP A reply").digest(128 * 1024)


def forward(front, shared, control, stop):
    # KcpClient uses a different UDP socket for each stream. Route the first
    # two client nonces through one source port and the third through another.
    routes = {}
    while not stop.is_set():
        for sock in select.select([front, shared, control], [], [], 0.05)[0]:
            datagram, address = sock.recvfrom(65536)
            require(len(datagram) >= 40 and datagram[:4] == b"WWKC", "bad KCP envelope")
            nonce = datagram[8:24]
            if sock is front:
                if nonce not in routes:
                    require(len(routes) < 3, "unexpected fourth KCP session")
                    routes[nonce] = (address, shared if len(routes) < 2 else control)
                client, path = routes[nonce]
                require(address == client, "client endpoint changed")
                path.sendto(datagram, SERVER)
            else:
                client, path = routes[nonce]
                require(address == SERVER and sock is path, "reply on the wrong carrier")
                front.sendto(datagram, client)
    return len(routes)


def open_pair(stack, listener, tag):
    client = stack.enter_context(_connect(27400, receive_response=True))
    client.sendall(tag)
    service = stack.enter_context(listener.accept()[0])
    service.settimeout(8)
    require(exact(service, 1) == tag, f"wrong service for {tag!r}")
    service.sendall(tag)
    require(exact(client, 1) == tag, f"wrong reply for {tag!r}")
    return client, service


def receive(pending, seconds):
    deadline = time.monotonic() + seconds
    while pending:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        ready = select.select(list(pending), [], [], left)[0]
        if not ready:
            break
        for sock in ready:
            label, remaining = pending[sock]
            data = sock.recv(len(remaining))
            require(data and remaining.startswith(data), f"{label} closed early or changed bytes")
            if len(data) == len(remaining):
                del pending[sock]
            else:
                pending[sock] = label, remaining[len(data):]
    return {label: len(remaining) for label, remaining in pending.values()}


def exercise(stack, listener):
    # Complete each handshake before starting another on the same UDP peer.
    a, service_a = open_pair(stack, listener, b"A")
    b, service_b = open_pair(stack, listener, b"B")
    c, service_c = open_pair(stack, listener, b"C")
    a.sendall(UPLOAD)
    require(service_a.recv(1, socket.MSG_PEEK) == UPLOAD[:1], "A never reached its service")
    time.sleep(0.4)  # Let the unread upload fill the small service TCP buffers.

    # A's reply spans multiple 16-segment windows and needs incoming ACKs.
    service_a.sendall(REPLY)
    b.sendall(b"sibling")
    c.sendall(b"control")
    pending = {a: ("A reply", REPLY), service_b: ("B", b"sibling"), service_c: ("C", b"control")}
    stalled = receive(pending, 6)
    print(f"Bytes missing while A stopped reading = {stalled}", flush=True)

    # Even on failure, distinguish a stall from permanent loss by resuming A.
    pending[service_a] = ("A upload", UPLOAD)
    missing = receive(pending, 8)
    require(not missing, f"bytes still missing after A resumed = {missing}")
    for client, service in ((a, service_a), (b, service_b), (c, service_c)):
        client.sendall(b"end")
        require(exact(service, 3) == b"end", "extra bytes after upload")
        service.sendall(b"end")
        require(exact(client, 3) == b"end", "extra bytes after reply")
    require(not stalled, f"delivery waited for A to resume, missing bytes = {stalled}")


def main():
    require_private_network()
    with ExitStack() as stack:
        def bind_udp(port):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((HOST, port))
            return sock

        front, shared, control = bind_udp(27401), bind_udp(27402), bind_udp(27403)
        listener = stack.enter_context(socket.socket())
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        configure_listener(listener, (HOST, 27405), timeout=5)
        stop = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            relay = pool.submit(forward, front, shared, control, stop)
            try:
                exercise(stack, listener)
            finally:
                stop.set()
                sessions = relay.result(timeout=2)
            require(sessions == 3, "expected three distinct sessions")
    print("A reply, sibling B and control C progressed before A resumed")


if __name__ == "__main__":
    main()
