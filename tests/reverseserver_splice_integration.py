#!/usr/bin/env python3
"""Exercise reverse pairing and splice across workers, including a FIN while paused
with and without unread input, and shutdown with an unpaired half. Requires
strace/network namespaces. CTest:
waterwall.reverseserver_workers_1_splice_false, waterwall.reverseserver_workers_1_splice_true,
waterwall.reverseserver_workers_2_splice_false, waterwall.reverseserver_workers_2_splice_true."""
import json
from pathlib import Path
import re
import shutil
import signal
import socket
import sys
import os
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest import require
from wwtest.sockets import connect_when_ready
from wwtest.config import core_config
from wwtest.run_directory import RunDirectory
from wwtest.process import Process, close_on_error, install_termination_handler

from wwtest.sockets import exact
from wwtest.trace import successful_calls


def run(binary, workers, enabled):
    tracer = shutil.which("strace")
    if tracer is None:
        raise RuntimeError("strace is required for pipe-to-socket evidence")
    settings = {"reverse-secret-length": 23, "reverse-secret": "paired"} if workers == 2 else {}
    secret = settings.get("reverse-secret", "").encode()
    handshake = bytes(0xff ^ (secret[i % len(secret)] if secret else 0)
                      for i in range(settings.get("reverse-secret-length", 640)))

    def activation(peer):
        size = int.from_bytes(exact(peer, 4), "big")
        assert 64 <= size <= 1024, "activation outside default range"
        exact(peer, size - 4)

    with RunDirectory("waterwall-reverse-splice-") as directory:
        root = Path(directory)
        nodes = [
            {"name": "peers", "type": "TcpListener", "next": "reverse",
             "settings": {"address": "127.0.0.1", "port": 27981, "nodelay": True}},
            {"name": "reverse", "type": "ReverseServer", "next": "bridge-reverse", "settings": settings},
            {"name": "bridge-reverse", "type": "Bridge", "settings": {"pair": "bridge-users"}},
            {"name": "users", "type": "TcpListener", "next": "bridge-users",
             "settings": {"address": "127.0.0.1", "port": 27982, "nodelay": True}},
            {"name": "bridge-users", "type": "Bridge", "settings": {"pair": "bridge-reverse"}},
        ]
        (root / "config.json").write_text(json.dumps({"name": "reverse-splice", "nodes": nodes}))
        (root / "core.json").write_text(json.dumps({
            "configs": ["config.json"],
            "log": core_config()["log"],
            "misc": {"workers": workers, "splice": enabled, "ram-profile": "minimal", "mtu": 1500,
                     "try-enabling-bbr": False, "tcp-tune": False},
        }))
        with (root / "stdout.log").open("w+") as log:
            with Process([tracer, '-D', '-f', '-yy', '-e', 'trace=splice', '-o', str(root / 'splice.log'), binary], cwd=root, log=log) as process:
                def wait_user_accept(after, deadline):
                    while not re.search(r"TcpListener: Accepted.*\[127\.0\.0\.1:27982\]",
                                        (root / "stdout.log").read_text()[after:]):
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise AssertionError("user source was not accepted")
                        time.sleep(.01)

                deadline = time.monotonic() + 10
                client = connect_when_ready(process, ('127.0.0.1', 27982), deadline=deadline,
                    failure=lambda: AssertionError('WaterWall exited during startup'), timeout=1, pause=0.02)
                with client:
                    client.settimeout(15)
                    client.sendall(b"local-first")
                    wait_user_accept(0, deadline)
                    # These are consecutive accepts. With two workers, round-robin
                    # dispatch puts the waiting user and reverse peer on different WIDs.
                    with socket.create_connection(("127.0.0.1", 27981), timeout=5) as peer:
                        peer.settimeout(15)
                        peer.sendall(handshake)
                        activation(peer)
                        require(exact(peer, 11) == b"local-first", "waiting replay changed bytes")
                        peer.sendall(b"ready")
                        require(exact(client, 5) == b"ready", "pair activation stalled")
                        boundary = len((root / "splice.log").read_text())
                        data = bytes(range(256)) * 4096
                        client.sendall(data)
                        require(exact(peer, len(data)) == data, "opaque user-to-peer data changed")
                        peer.sendall(data[::-1])
                        require(exact(client, len(data)) == data[::-1], "opaque peer-to-user data changed")
                        client.shutdown(socket.SHUT_RDWR)
                        require(peer.recv(1) == b"", "unexpected trailing bytes")
                # A silent user pairs in either arrival order. Consecutive
                # accepts also exercise the idle-peer notification across WIDs.
                for user_first in (False, True):
                    first_port, second_port = (27982, 27981) if user_first else (27981, 27982)
                    # The next arrival would consume this disconnected half if
                    # the listener disabled EOF detection while paused.
                    with socket.create_connection(("127.0.0.1", second_port), timeout=5) as leaving:
                        if user_first:
                            leaving.sendall(handshake)
                        leaving.shutdown(socket.SHUT_WR)
                        try:
                            require(leaving.recv(1) == b"", "unpaired connection received unexpected data")
                        except socket.timeout as error:
                            raise AssertionError(f"paused listener on {second_port} missed EOF") from error
                    with socket.create_connection(("127.0.0.1", first_port), timeout=5) as first:
                        if not user_first:
                            first.sendall(handshake)
                        with socket.create_connection(("127.0.0.1", second_port), timeout=5) as second:
                            user, peer = (first, second) if user_first else (second, first)
                            user.settimeout(10)
                            peer.settimeout(10)
                            if user_first:
                                peer.sendall(handshake)
                            activation(peer)
                            peer.sendall(b"SSH-2.0-test\r\n")
                            require(exact(user, 14) == b"SSH-2.0-test\r\n", "silent user missed greeting")
                            user.shutdown(socket.SHUT_RDWR)
                            require(peer.recv(1) == b"", "activation emitted more than once")
                # FIN behind unread bytes must not discard the waiting user.
                old_log_length = len((root / "stdout.log").read_text())
                with socket.create_connection(("127.0.0.1", 27982), timeout=5) as user:
                    wait_user_accept(old_log_length, time.monotonic() + 5)
                    body = b"sent before pairing"
                    user.sendall(body)
                    user.shutdown(socket.SHUT_WR)
                    with socket.create_connection(("127.0.0.1", 27981), timeout=5) as peer:
                        peer.sendall(handshake)
                        activation(peer)
                        require(exact(peer, len(body)) == body, "paused FIN lost user data")
                        require(peer.recv(1) == b"", "paused FIN must follow the complete body")
                # Keep an unpaired source paused with unread socket input during owner drain.
                old_log_length = len((root / "stdout.log").read_text())
                with socket.create_connection(("127.0.0.1", 27982), timeout=5) as waiting:
                    waiting.sendall(b"waiting during shutdown")
                    deadline = time.monotonic() + 10
                    wait_user_accept(old_log_length, deadline)
                    process.send_signal(signal.SIGTERM)
                    require(process.wait(timeout=10) == 128 + signal.SIGTERM, "unclean reverse shutdown")
                calls = list(successful_calls((root / "splice.log").read_text()[boundary:]))
                outputs = [call for call in calls if re.match(
                    r"splice\(\d+<pipe:\[\d+\]>, NULL, \d+<TCP:", call)]
                if enabled:
                    assert any("127.0.0.1:27981->" in call for call in outputs), "reverse peer writes did not splice"
                    assert any("127.0.0.1:27982->" in call for call in outputs), "local user writes did not splice"
                else:
                    assert not calls, "splice occurred with misc.splice disabled"


if __name__ == "__main__":
    install_termination_handler()
    run(str(Path(sys.argv[1]).resolve()), int(sys.argv[2]), sys.argv[3] == "true")
    print("ReverseServer waiting, pairing, splice and shutdown passed")
