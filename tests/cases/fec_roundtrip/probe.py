"""waterwall.fec_roundtrip exercises real UDP loss recovery on a single loopback path."""

from collections import Counter
import os
from pathlib import Path
import select
import socket
import struct
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                 str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest import require


APP_IN = ("127.0.0.1", 26820)
RELAY = ("127.0.0.1", 26821)
WIRE_IN = ("127.0.0.1", 26822)
SERVICE = ("127.0.0.1", 26823)
HEADER = struct.Struct("!4sQIBBBBHQ")


def wait_for_listeners():
    # A readiness datagram would already occupy a slot in the block under test.
    log = Path("stdout.log")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        output = log.read_text() if log.exists() else ""
        if all(f"{ip}:[{port}] (UDP)" in output for ip, port in (APP_IN, WIRE_IN)):
            return
        time.sleep(0.02)
    raise RuntimeError("both UDP listeners must start before sending the first block")


def capture_block(relay, data_count, parity_count, expected_reply_to):
    frames = {}
    identities = set()
    for _ in range(data_count + parity_count):
        packet, peer = relay.recvfrom(65535)
        magic, session, block, data, parity, actual, index, size, reply_to = HEADER.unpack_from(packet)
        require(magic == b"WWF1" and session and (data, parity) == (4, 2), "unexpected FEC header")
        require(reply_to == expected_reply_to, "FEC shard identifies the wrong client session")
        require(HEADER.size + size == len(packet) <= 1472, "wrong datagram size or MTU exceeded")
        require(actual == (0 if index < data else data_count), "incorrect shortened block size")
        identities.add((peer, session, block))
        frames[index] = packet
    require(len(identities) == 1, "one block spanned multiple peers or identities")
    require(set(frames) == set(range(data_count)) | set(range(4, 4 + parity_count)), "wrong shard set")
    peer, session, _ = identities.pop()
    return frames, peer, session


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as app, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as service:
        relay.bind(RELAY)
        service.bind(SERVICE)
        for sock in (app, relay, service):
            sock.settimeout(3)
        wait_for_listeners()

        requests = [b"a", b"", b"binary\x00payload", bytes(range(256)) * 5 + b"x" * 160]
        for request in requests:
            app.sendto(request, APP_IN)
        upload, client_peer, client_id = capture_block(relay, 4, 2, expected_reply_to=0)

        # Withhold data 1 and 3. Reorder the others, duplicating one data and one parity.
        for index in (5, 2, 2, 0, 5, 4):
            relay.sendto(upload[index], WIRE_IN)
        received = [service.recvfrom(65535) for _ in requests]
        require(Counter(data for data, _ in received) == Counter(requests), "service datagrams changed")
        service_peer = received[0][1]
        require(all(peer == service_peer for _, peer in received), "service peer changed mid-block")
        relay.sendto(upload[1], WIRE_IN)  # Original after successful recovery.

        # A single reply can generate parity only when the partial block timer fires.
        reply = b"one reply\x00"
        service.sendto(reply, service_peer)
        download, server_peer, _ = capture_block(relay, 1, 1, expected_reply_to=client_id)
        require(server_peer == WIRE_IN, "unexpected return path")
        relay.sendto(download[4], client_peer)
        actual, source = app.recvfrom(65535)
        require((actual, source) == (reply, APP_IN), "parity-only reply recovery failed")

        relay.sendto(download[0], client_peer)
        relay.sendto(download[4], client_peer)
        readable, _, _ = select.select([app, service, relay], [], [], 0.2)
        require(not readable, "extra traffic after late originals or duplicate parity")
    print("FEC full and timed partial blocks recovered both directions exactly once")


if __name__ == "__main__":
    main()
