"""PreConnectClient keeps established spare carriers; PreConnectServer opens the destination only on the
first payload. The probe relays the carrier so it can see when each carrier connection was opened and
which one carried a client's bytes. CTest: waterwall.preconnect_probe. The existing runner supplies a
private Linux network namespace and owns the runtime.
"""

import os
from pathlib import Path
import socket
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest.sockets import exact


HOST = "127.0.0.1"
APPLICATION_PORT = 27110
RELAY_PORT = 27111
CARRIER_IN_PORT = 27112
SERVICE_PORT = 27113
MINIMUM_UNUSED = 2
UNUSED_TIMEOUT = 2.0
SERVER_IDLE_TIMEOUT = 4.0
REQUEST = b"bytes-for-a-pre-opened-carrier"
PARALLEL_CLIENTS = 5

lock = threading.Lock()
carriers = []
service_accepts = [0]


class Carrier:
    def __init__(self):
        self.opened = time.monotonic()
        self.first_upload = None
        self.closed = None


def connect_retry(port, deadline=5):
    end = time.monotonic() + deadline
    while True:
        peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        peer.settimeout(10)
        try:
            peer.connect((HOST, port))
            return peer
        except ConnectionRefusedError:
            peer.close()
            if time.monotonic() >= end:
                raise
            time.sleep(0.02)


def forward(source, target, carrier, upload):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            if upload and carrier.first_upload is None:
                with lock:
                    carrier.first_upload = time.monotonic()
            target.sendall(data)
    except OSError:
        pass
    finally:
        with lock:
            if carrier.closed is None:
                carrier.closed = time.monotonic()
        for peer in (source, target):
            try:
                peer.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def relay(listener):
    while True:
        try:
            incoming, _ = listener.accept()
        except OSError:
            return
        incoming.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        carrier = Carrier()
        with lock:
            carriers.append(carrier)
        outgoing = connect_retry(CARRIER_IN_PORT)
        threading.Thread(target=forward, args=(incoming, outgoing, carrier, True), daemon=True).start()
        threading.Thread(target=forward, args=(outgoing, incoming, carrier, False), daemon=True).start()


def echo(peer):
    with peer:
        try:
            while True:
                data = peer.recv(65536)
                if not data:
                    return
                peer.sendall(data)
        except OSError:
            return


def service_loop(service):
    while True:
        try:
            peer, _ = service.accept()
        except OSError:
            return
        with lock:
            service_accepts[0] += 1
        threading.Thread(target=echo, args=(peer,), daemon=True).start()


def idle_carriers():
    with lock:
        return [c for c in carriers if c.closed is None and c.first_upload is None]


def wait_for_idle_carriers(count, deadline, newer_than=0.0):
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        ready = [c for c in idle_carriers() if c.opened > newer_than]
        if len(ready) >= count:
            return ready
        time.sleep(0.05)
    raise AssertionError(f"expected {count} idle pre-opened carriers, have {len(idle_carriers())}")


def exchange(payload):
    with connect_retry(APPLICATION_PORT) as client:
        client.sendall(payload)
        if exact(client, len(payload)) != payload:
            raise AssertionError("echo changed")


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as service:
        for sock, port in ((listener, RELAY_PORT), (service, SERVICE_PORT)):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((HOST, port))
            sock.listen(64)
        threading.Thread(target=relay, args=(listener,), daemon=True).start()
        threading.Thread(target=service_loop, args=(service,), daemon=True).start()

        # 1. Spares open without any client, and the server side does not dial the destination for them.
        # The pool is per worker. In particular, if some initial opens fail
        # before the relay is listening, one worker may recover later than
        # another. Wait for all pools before requiring the next client to hit.
        workers_file = Path("workers.txt")
        worker_count = int(workers_file.read_text().strip()) if workers_file.exists() else 1
        warm_target = MINIMUM_UNUSED * worker_count
        wait_for_idle_carriers(warm_target, 15)
        time.sleep(0.5)
        wait_for_idle_carriers(warm_target, 10)
        if service_accepts[0] != 0:
            raise AssertionError(f"destination dialed for idle spares: {service_accepts[0]} accepts")
        print("idle spares: passed", flush=True)

        # 2. A client takes an established spare: its bytes ride a carrier opened before it connected.
        started = time.monotonic()
        exchange(REQUEST)
        with lock:
            used = [c for c in carriers if c.first_upload is not None and c.first_upload >= started]
        if len(used) != 1 or used[0].opened >= started:
            raise AssertionError(f"client did not use a pre-opened carrier: {[(c.opened - started) for c in used]}")
        if service_accepts[0] != 1:
            raise AssertionError(f"expected one destination dial, saw {service_accepts[0]}")
        print("take: passed", flush=True)

        # 3. More clients than spares at once: misses open normally and every exchange completes.
        wait_for_idle_carriers(MINIMUM_UNUSED, 10)
        errors = []

        def parallel(index):
            try:
                exchange(REQUEST + str(index).encode())
            except Exception as error:  # reported below
                errors.append(error)

        workers = [threading.Thread(target=parallel, args=(i,)) for i in range(PARALLEL_CLIENTS)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(20)
        if errors:
            raise AssertionError(f"parallel exchanges failed: {errors}")
        print("burst: passed", flush=True)

        # 4. Unused spares expire and are replaced, still without dialing the destination.
        accepts_before = service_accepts[0]
        old = wait_for_idle_carriers(MINIMUM_UNUSED, 10)
        renewed_after = time.monotonic()
        time.sleep(UNUSED_TIMEOUT + 1.0)
        if any(c.closed is None for c in old):
            raise AssertionError("an unused spare outlived unused-timeout-ms")
        wait_for_idle_carriers(MINIMUM_UNUSED, 5, newer_than=renewed_after)
        if service_accepts[0] != accepts_before:
            raise AssertionError("expired spares dialed the destination")
        print("expiry: passed", flush=True)

        # 5. A server-side line that never sends a byte is closed after initial-idle-timeout-ms.
        with connect_retry(CARRIER_IN_PORT) as silent:
            silent.settimeout(SERVER_IDLE_TIMEOUT + 4)
            opened = time.monotonic()
            if silent.recv(1) != b"":
                raise AssertionError("silent carrier received data")
            waited = time.monotonic() - opened
        if waited < SERVER_IDLE_TIMEOUT - 0.5:
            raise AssertionError(f"silent line closed too early: {waited:.2f}s")
        if service_accepts[0] != accepts_before:
            raise AssertionError("silent line dialed the destination")
        print(f"server deadline: passed ({waited:.2f}s)", flush=True)


if __name__ == "__main__":
    main()
