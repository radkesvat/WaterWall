"""Isolated traffic generator and API reader. Neither observes producer messages."""

import asyncio
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import sys
import time
import uuid
from collections import Counter, defaultdict

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TESTS / "support/python"), str(TESTS), str(TESTS / "cases/authentication_two_locations")]
from wwtest import require
from wwtest.linux_commands import require_private_network
from reader import Reader, exchange, page
from relay import HOST

SITES = 20
ACCOUNTS = 20_000
SOCKS, SINK = 24000, 24050
TICK = .5
STAGES = [(0, "connected", 0), (10, "typical", 0), (40, "ramp", 20),
          (50, "peak20", 20), (90, "peak100", 100), (110, "overlap_ramp", 100),
          (120, "skew", 100), (140, "reconnect", 20), (150, "burst", 20),
          (170, "drain", 0), (180, "done", 0)]


def phase(seconds):
    for start, stage, rtt in reversed(STAGES):
        if seconds >= start:
            return stage, rtt
    return "warmup", 0


def quantiles(values):
    ordered = sorted(values)
    return {f"p{p}": round(ordered[math.ceil(p * len(ordered) / 100) - 1], 3) for p in (50, 95, 99)}


def credentials(uid):
    return f"location-user-{uid}", hashlib.sha256(f"fixture-{uid}".encode()).hexdigest()[:24]


def account(uid):
    password = ":".join(credentials(uid))
    if uid > 15000:
        password = str(uuid.UUID(hex=hashlib.sha256(password.encode()).hexdigest()[:32]))
    row = {"id": uid, "name": f"account-{uid}", "password": password, "gid": uid % 11,
           "email": f"member-{uid}@example.invalid", "notes": f"plan {uid % 20}",
           "enabled": uid <= 10000 or uid % 4 != 1,
           "time": {"created-at-ms": 1700000000000, "first-usage-at-ms": 1710000000000 + uid,
                    "expire-at-ms": 1720000000000 if uid > 10000 and uid % 4 == 2 else 0},
           "stats": {"traffic": {"up": uid, "down": 2 * uid}},
           "limit": {"traffic": {"total": 3 * uid if uid > 10000 and uid % 4 == 3 else 10**10 + uid}}}
    if uid > 18000:
        row["wireguard-allowed-ips"] = f"10.40.{uid // 256}.{uid % 256}/32"
    return row


class Sink(asyncio.Protocol):
    """Reply with 32 bytes per complete 64 bytes, independent of TCP segmentation."""

    def connection_made(self, transport):
        self.transport = transport
        self.tail = 0

    def data_received(self, data):
        messages, self.tail = divmod(self.tail + len(data), 64)
        if messages:
            self.transport.write(b"d" * (32 * messages))


async def stream(site, uid, allowed=True):
    rx, tx = await asyncio.open_connection(HOST, SOCKS + site)
    tx.write(b"\x05\x01\x02")
    require(await rx.readexactly(2) == b"\x05\x02", "SOCKS5 method refused")
    auth = b"".join(bytes([len(s)]) + s.encode() for s in credentials(uid))
    tx.write(b"\x01" + auth)
    result = await rx.readexactly(2)
    require(result == (b"\x01\x00" if allowed else b"\x01\x01"), f"unexpected admission for {uid}")
    if not allowed:
        tx.close()
        await tx.wait_closed()
        return
    tx.write(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + SINK.to_bytes(2, "big"))
    require((await rx.readexactly(10))[:4] == b"\x05\x00\x00\x01", "SOCKS5 CONNECT refused")
    return uid, rx, tx


async def traffic(start, scale):
    os.sched_setaffinity(0, {7})
    server = await asyncio.get_running_loop().create_server(Sink, HOST, SINK, backlog=1024)
    async with server:
        await asyncio.gather(*(stream(site, uid, False) for site in range(SITES)
                               for uid in (10001, 10002, 10003)))
        sessions = []
        tally = Counter()
        received = Counter()
        drift = []

        async def open_set(first, last, skew=False):
            for lo in range(first, last + 1, 150):
                batch = [stream(0 if skew else uid % SITES, uid)
                         for uid in range(lo, min(lo + 150, last + 1)) if not skew or uid % SITES]
                sessions.extend(await asyncio.gather(*batch))

        async def finish(rx, tx):
            n = received[tx] * 32
            require(await rx.readexactly(n) == b"d" * n, "corrupt download")
            tx.close()
            await tx.wait_closed()

        await open_set(1, 2000)
        # Opening and ramping have fixed windows. Never reschedule a late tick to a new baseline.
        for tick in range(-40 // scale, 340 // scale):
            seconds = tick * TICK * scale
            due = start + tick * TICK
            await asyncio.sleep(max(0, due - time.monotonic()))
            if seconds == 40:
                await open_set(2001, 8000)
            if seconds == 110:
                await open_set(1, 4500, skew=True)
            if 0 <= seconds < 10 or 40 <= seconds < 50 or 110 <= seconds < 120:
                continue
            drift.append(max(0, (time.monotonic() - due) * 1000))
            count = 8 if seconds >= 150 and seconds % 5 == 0 else 1
            payload = b"u" * (64 * count)
            for uid, _, tx in sessions:
                tx.write(payload)
                tally[uid] += count
                received[tx] += count
        require(len(sessions) == 12275 and len(tally) == 8000, "incorrect workload shape")
        await asyncio.gather(*(finish(rx, tx) for _, rx, tx in sessions))
        Path("traffic.json").write_text(json.dumps({"ticks": tally, "driver_drift_ms": quantiles(drift)}))


def watch(start, scale):
    os.sched_setaffinity(0, {6})
    reader = Reader(expected_sites=SITES)
    observations = defaultdict(list)
    pages = Counter()
    coverage = Counter()
    edit = None
    while True:
        before = time.monotonic()
        seconds = (before - start) * scale
        stage, _ = phase(seconds)
        if seconds >= 153 and edit is None:
            current = exchange("editor", "get-user", {"id": "1"})
            edit = time.monotonic()
            exchange("editor", "update-user", {"id": "1", "if_match": current["edit_token"],
                                               "patch": {"name": "edited-account"}})
        batch = reader.install(page(limit=256, **({"cursor": reader.cursor} if reader.cursor else {})))
        elapsed = (time.monotonic() - before) * 1000
        pages[stage] += len(batch)
        observations[stage + "_poll_ms"].append(elapsed)
        coverage[reader.coverage["state"]] += 1
        if reader.coverage["age_ms"] is not None:
            observations[stage + "_age_ms"].append(int(reader.coverage["age_ms"]) + elapsed)
        if edit is not None and not observations["edit_visible_ms"]:
            if reader.rows["1"]["summary"]["name_preview"] == "edited-account":
                observations["edit_visible_ms"].append((time.monotonic() - edit) * 1000)
        if stage == "done":
            break
        time.sleep(max(0, TICK - (time.monotonic() - before)))
    require(observations["edit_visible_ms"], "profile change lost")
    require(len(reader.rows) == ACCOUNTS, "reader lost accounts")
    counters = {uid: [int(row["usage"]["u"]), int(row["usage"]["d"])] for uid, row in reader.rows.items()}
    require(int(batch[0]["readers"]["gaps"]) == 0, "reader history gap")
    Path("feed.json").write_text(json.dumps({"totals": counters, "pages": pages, "coverage": coverage,
                                             "readers": batch[0]["readers"],
                                             "timings": {key: quantiles(v) for key, v in observations.items()}}))


if __name__ == "__main__":
    require_private_network()
    _, role, epoch, factor = sys.argv
    if role == "traffic":
        asyncio.run(asyncio.wait_for(traffic(float(epoch), int(factor)), timeout=240))
    else:
        require(role == "reader", "unknown participant")
        watch(float(epoch), int(factor))
