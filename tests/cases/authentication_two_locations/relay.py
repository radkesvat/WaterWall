"""Loopback carrier with frame-aware, deterministic fault injection. Never logs bodies."""

import hashlib
import json
import select
import socket
import struct
import threading
from contextlib import contextmanager

from wwtest import require
from wwtest.sockets import configure_listener, exact


HOST = "127.0.0.1"
SERVER = 29381
HEADER = struct.Struct("!BII")
START_REQUEST, USAGE_REQUEST, LIVE_REQUEST = 9, 11, 15
USERS_RESPONSE, SESSION_RESPONSE, RESUMED_RESPONSE = 3, 4, 6


def envelope(sock, upstream):
    prefix = exact(sock, 4, eof_returns_none=True)
    if prefix is None:
        return None
    size = int.from_bytes(prefix, "big")
    offset = 64 if upstream else 16
    require(9 <= size - offset <= 16 * 1024 * 1024, "producer envelope out of bounds")
    data = exact(sock, size, eof_returns_none=True)
    if data is None:
        return None
    operation, correlation, length = HEADER.unpack_from(data, offset)
    require(offset + HEADER.size + length == size, "expected one complete producer frame")
    return prefix + data, operation & 0x7f, correlation, data[offset + HEADER.size:]


class Relay:
    def __init__(self, port):
        self.port = port
        self.online = threading.Event()
        self.online.set()
        self.down = threading.Event()
        self.first_image = threading.Event()
        self.first_image_compressed = None
        self.release_image = threading.Event()
        self.stop = threading.Event()
        self.drop_next = threading.Event()
        self.dropped = threading.Event()
        self.hold_next = threading.Event()
        self.held = threading.Event()
        self.error = None
        self.sessions = self.images = self.samples = self.replays = 0
        self.resumes = 0
        self.retry_body = None
        self.compressed_replay = False
        self.session = None

    @contextmanager
    def running(self):
        with socket.socket() as listener:
            configure_listener(listener, (HOST, self.port), timeout=.05)
            thread = threading.Thread(target=self._serve, args=(listener,))
            thread.start()
            try:
                yield self
            finally:
                self.stop.set()
                self.release_image.set()
                thread.join(6)
                require(not thread.is_alive(), "control relay failed to settle")
        self.check()

    def check(self):
        if self.error is not None:
            raise self.error

    def disconnect(self):
        self.online.clear()
        require(self.down.wait(5), "control line remained connected")
        self.check()

    def reconnect(self):
        self.down.clear()
        self.online.set()

    def lose_ack(self):
        require(not self.drop_next.is_set() and self.retry_body is None, "previous attempt unresolved")
        self.dropped.clear()
        self.drop_next.set()

    def _serve(self, listener):
        try:
            while not self.stop.is_set():
                if not self.online.is_set():
                    self.down.set()
                    self.online.wait(.05)
                    continue
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                with client:
                    client.settimeout(4)
                    try:
                        with socket.create_connection((HOST, SERVER), 4) as server:
                            for sock in (client, server):
                                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                            self._forward(client, server)
                    except (ConnectionResetError, BrokenPipeError):
                        # A deliberate process kill can reset a carrier mid-frame.
                        continue
        except BaseException as error:
            self.error = error
            self.down.set()

    def _forward(self, client, server):
        pending = {}
        confirmations = {}
        image_started = False
        while self.online.is_set() and not self.stop.is_set():
            readable, _, _ = select.select([client, server], [], [], .025)
            for source in readable:
                upstream = source is client
                result = envelope(source, upstream)
                if result is None:
                    return
                wire, operation, correlation, body = result
                if upstream:
                    if operation == START_REQUEST:
                        image_started = False
                    if operation == LIVE_REQUEST:
                        self.samples += 1
                    if operation == USAGE_REQUEST:
                        if self.retry_body is not None:
                            if wire[68] & 0x80:
                                require(int.from_bytes(body[:4], "big") == len(self.retry_body),
                                        "compressed replay changed the original byte count")
                                confirmations[correlation] = hashlib.sha256(self.retry_body).hexdigest()
                            else:
                                require(body == self.retry_body, "retry changed the uncertain usage body")
                            self.replays += 1
                            self.retry_body = None
                        if self.hold_next.is_set():
                            self.retry_body = body
                            self.hold_next.clear()
                            self.held.set()
                            continue
                        pending[correlation] = body
                    server.sendall(wire)
                else:
                    if operation == SESSION_RESPONSE:
                        require(len(body) == 190 and body[:64] != self.session, "session identity was reused")
                        self.session = body[:64]
                        self.sessions += 1
                    if operation == RESUMED_RESPONSE:
                        self.resumes += 1
                    if operation == USERS_RESPONSE and not image_started:
                        self.images += 1
                        image_started = True
                    if operation == USERS_RESPONSE and not self.release_image.is_set():
                        # The response type follows the length and two 64-bit revisions.
                        self.first_image_compressed = bool(wire[20] & 0x80)
                        self.first_image.set()
                        require(self.release_image.wait(6), "first image gate timed out")
                    attempt = pending.pop(correlation, None)
                    digest = confirmations.pop(correlation, None)
                    if digest is not None:
                        require(operation == 0 and json.loads(body)["digest"] == digest,
                                "Brotli replay did not settle the original uncompressed body")
                        self.compressed_replay = True
                    if attempt is not None and self.drop_next.is_set():
                        require(operation == 0, "could not lose a successful usage acknowledgement")
                        self.retry_body = attempt
                        self.drop_next.clear()
                        self.dropped.set()
                        continue
                    client.sendall(wire)
