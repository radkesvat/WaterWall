"""CTest waterwall.mux_flow_control_probe, run in the loopback namespace.

Keep two matched carriers active while each real server rejects an incompatible
client. Verify bidirectional traffic, EOF, no fallback and operator diagnostics.
"""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest.sockets import configure_listener, exact


HOST = "127.0.0.1"


def connect(port):
    deadline = time.monotonic() + 5
    while True:
        try:
            return socket.create_connection((HOST, port), timeout=3)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def transfer(source, destination, payload):
    source.sendall(payload)
    if exact(destination, len(payload)) != payload:
        raise AssertionError(f"changed payload {payload!r}")


def open_pair(stack, listener, port, tag):
    app = stack.enter_context(connect(port))
    # MuxClient opens the child lazily on the first payload.
    app.sendall(tag)
    peer = stack.enter_context(listener.accept()[0])
    peer.settimeout(3)
    if exact(peer, len(tag)) != tag:
        raise AssertionError(f"unexpected opening payload for {tag!r}")
    transfer(peer, app, b"reply-" + tag)
    return app, peer


def check_diagnostics():
    required = {
        "expected Credit Mux preface", "received Credit Mux preface",
        "adaptive-window=yes role=MuxServer node=credit-server",
        "adaptive-window=no role=MuxClient node=credit-client",
        "MuxServer: flow-control=reactive wire-version=1 selector-source=default adaptive-window=no",
        "MuxServer: flow-control=credit wire-version=2 selector-source=wire-version adaptive-window=yes",
        "MuxClient: flow-control=reactive wire-version=1 selector-source=flow-control adaptive-window=no",
        "MuxClient: flow-control=credit wire-version=2 selector-source=flow-control adaptive-window=no",
        "MuxClient: flow-control=reactive wire-version=1 selector-source=both adaptive-window=no",
        "MuxClient: flow-control=credit wire-version=2 selector-source=both adaptive-window=no",
    }
    deadline = time.monotonic() + 2
    while required:
        for path in Path("log").glob("network*.log"):
            logs = path.read_text(errors="replace")
            required = {text for text in required if text not in logs}
        if required and time.monotonic() >= deadline:
            raise AssertionError(f"missing Mux diagnostics {sorted(required)}")
        if required:
            time.sleep(0.05)


def main():
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        configure_listener(listener, (HOST, 26916), timeout=3)
        reactive = open_pair(stack, listener, 26910, b"reactive")
        credit = open_pair(stack, listener, 26911, b"credit")

        with connect(26912) as app:
            app.sendall(b"trigger-reactive-open")
            if app.recv(1):
                raise AssertionError("Credit Mux server accepted a Reactive Mux parent")
        with connect(26913) as app:
            # The Credit Mux preface must reach the server without an app write.
            if app.recv(1):
                raise AssertionError("Reactive Mux server accepted a Credit Mux parent")

        check_diagnostics()
        # A closing sibling must preserve its final response and leave the
        # original child active on the fixed carrier in both protocols.
        for port, (app, peer) in ((26910, reactive), (26911, credit)):
            with ExitStack() as children:
                sibling, service = open_pair(children, listener, port, b"sibling")
                last = bytes(range(251)) * 193
                service.sendall(last)
                service.shutdown(socket.SHUT_WR)
                if exact(sibling, len(last)) != last or sibling.recv(1):
                    raise AssertionError(f"lost or repeated bytes before sibling EOF on {port}")
            transfer(app, peer, b"request-after-mismatch")
            transfer(peer, app, b"response-after-mismatch")
        if select.select([listener], [], [], 0.1)[0]:
            raise AssertionError("a mismatched parent opened a backend connection")


if __name__ == "__main__":
    main()
