#!/usr/bin/env python3
"""Real WaterWall services, fault injection, and a public management reader.

CTest: waterwall.authentication_two_locations. See README.md for artifacts,
ordering and the distinction between delivery deadlines and measurement windows.
"""

import argparse
import json
import socket
import sys
import time
from contextlib import ExitStack
from pathlib import Path

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(TESTS / "support" / "python"), str(TESTS)]

from wwtest import require
from wwtest.linux_commands import require_private_network
from wwtest.process import install_termination_handler
from wwtest.run_directory import RunDirectory
from wwtest.sockets import configure_listener

from api_server_probe import connect, frame, response
from nodes import (ALICE, BOB, GERMANY, MULTIPLIER, NETHERLANDS, SITES, admission, central, edge,
                   initialize, listener, node, offline, start, stop, stream, transfer)
from reader import FEED, PRIVATE, Reader, activity, exchange, page, unsigned
from relay import HOST, Relay


INTERVAL = 500
ZERO = {"u": "0", "d": "0"}


def edit(**patch):
    before = exchange("editor", "get-user", {"id": ALICE})
    return exchange("editor", "update-user" if patch else "reset-user-traffic",
                    {"id": ALICE, "if_match": before["edit_token"], **({"patch": patch} if patch else {})})


def fresh(coverage, elapsed_ms):
    return (coverage["state"] in ("healthy", "partial")
            and unsigned(coverage["age_ms"]) + elapsed_ms < 3 * unsigned(coverage["duration_ms"]))


def wait_view(reader, relays, reason, *, coverage=None, user_id=ALICE, **expected):
    """Bound polling by elapsed time. Only an observed new window renews freshness."""
    deadline = time.monotonic() + 8
    while True:
        for relay in relays.values():
            relay.check()
        started = time.monotonic()
        pages = reader.poll()
        row = reader.rows[user_id]
        if (all(row.get(key) == value for key, value in expected.items())
                and (coverage is None or reader.coverage["state"] == coverage)):
            if coverage == "healthy":
                require(reader.coverage["contributing"] == "2"
                        and unsigned(reader.coverage["duration_ms"]) == INTERVAL
                        and fresh(reader.coverage, (time.monotonic() - started) * 1000),
                        "healthy coverage lacked a fresh common measurement")
            return pages
        require(time.monotonic() < deadline,
                f"{reason}: {reader.coverage}, got {[(key, row.get(key)) for key in expected]}")
        time.sleep(.025)


def admission_at_both(expected):
    for site in SITES:
        admission(site, expected, wait=True)


def check_cold_start(relays):
    for site, relay in relays.items():
        require(relay.first_image.wait(5), f"{site} did not request its first image")
        require(relay.first_image_compressed == (site == GERMANY),
                f"{site} received the wrong encoding for its first image")
        admission(site, False)
    edit(enabled=False)
    for relay in relays.values():
        relay.release_image.set()
    # The updates travel on the same connection in policy order. Observe a
    # positive lookup for a different account before checking the revocation.
    exchange("editor", "create-user", {"id": "5", "password": "a:p"})
    for site in SITES:
        admission(site, True, username=b"a", wait=True)
        admission(site, False)
    temporary = exchange("editor", "get-user", {"id": "5"})
    exchange("editor", "delete-user", {"id": "5", "if_match": temporary["edit_token"]})
    edit(enabled=True)
    admission_at_both(True)
    for site in SITES:
        for username in (b"d", b"e", b"q"):
            admission(site, False, username)


def check_reader(reader, receipts):
    exchange("list-only", "list-users", {"limit": 1})
    receipts["denied"] = exchange("list-only", FEED, {}, expected_error="forbidden")
    exchange("editor", FEED, {}, expected_error="forbidden")
    first = page(limit=1)
    require(first["changes"][0]["id"] == ALICE and first["continuation"], "expected Alice on first page")
    before_creation = edit(name="Alice updated")
    exchange("editor", "create-user", {"id": BOB, "password": "b:p", "config": {"name": "Bob"}})
    receipts["multipart"] = reader.install(first, repeat=True, drop_terminal=True)
    require(len(reader.rows) == 4 and BOB not in reader.rows
            and reader.rows[ALICE]["summary"]["name_preview"] == "Alice",
            "baseline incorporated a later edit")
    for uid in ("2", "3", "4"):
        require(reader.rows[uid]["eligible"] is False, "ineligible membership missing from baseline")
    receipts["after_edits"] = reader.poll()
    require(len(reader.rows) == 5 and reader.rows[BOB]["eligible"]
            and reader.rows[ALICE]["summary"]["name_preview"] == "Alice updated",
            "cursor race lost an edit")
    for site in SITES:
        admission(site, True, username=b"b", wait=True)
    for _ in range(5):
        pages = reader.poll()
        if not pages[0]["changes"]:
            receipts["empty"] = pages
            break
    require("empty" in receipts, "a completed reader cannot reach an empty interval")
    return before_creation["edit_token"]


def check_live_recreation(reader, relays, sink, receipts, stale_token):
    """Keep the original buyer in a frozen baseline and an unresolved batch."""
    nl = relays[NETHERLANDS]
    with stream(GERMANY, sink, username=b"b") as idle, stream(NETHERLANDS, sink, username=b"b") as active:
        nl.lose_ack()
        transfer(active, 251, "u")
        require(nl.dropped.wait(5), "did not withhold the original buyer's ACK")
        previous = {"u": "251", "d": "0"}
        wait_view(reader, relays, "old buyer charged", user_id=BOB, usage=previous)
        old = reader.rows[BOB]["membership"]
        first = page(limit=1)
        require(first["continuation"] and first["changes"][0]["id"] != BOB, "expected Bob on a later part")

        before = exchange("editor", "get-user", {"id": BOB})
        request = {"id": BOB, "if_match": before["edit_token"]}
        receipts["delete_denied"] = exchange("seller", "delete-user", request, expected_error="forbidden")
        exchange("editor", "delete-user", {"id": BOB, "if_match": stale_token}, expected_error="conflict")
        deleted = exchange("editor", "delete-user", request)
        require(deleted["id"] == BOB and deleted["edit_token"] != request["if_match"]
                and unsigned(deleted["config_revision"]) == unsigned(before["config_revision"]) + 1,
                "delete did not advance exactly one configuration revision")
        exchange("editor", "get-user", {"id": BOB}, expected_error="not_found")
        ensure_closed(idle)
        ensure_closed(active)
        for site in SITES:
            admission(site, False, username=b"b")

    exchange("editor", "create-user", {"id": BOB, "password": "r:p", "config": {"name": "Replacement"}})
    for site in SITES:
        admission(site, True, username=b"r", wait=True)
        admission(site, False, username=b"b")
    frozen = Reader()
    receipts["before_removal"] = frozen.install(first, repeat=True)
    require(frozen.rows[BOB]["membership"] == old and frozen.rows[BOB]["usage"] == previous,
            "later deletion leaked into a partial baseline")
    receipts["removal"] = frozen.poll()
    changes = [row for part in receipts["removal"] for row in part["changes"] if row["id"] == BOB]
    require(len(changes) == 2 and changes[0] == {"kind": "remove", "id": BOB, "membership": old}
            and changes[1]["kind"] == "replace" and changes[1]["membership"] != old
            and changes[1]["summary"]["name_preview"] == "Replacement" and changes[1]["usage"] == ZERO,
            "reader lost a retirement or assigned the original buyer's traffic to the new membership")

    # The server must recognize the exact old attempt before checking current
    # membership. Settlement cannot overwrite the new buyer's balance.
    nl.disconnect()
    nl.reconnect()
    deadline = time.monotonic() + 6
    while nl.replays == 0:
        nl.check()
        require(time.monotonic() < deadline, "missing replay for the retired membership")
        time.sleep(.025)
    with stream(NETHERLANDS, sink, username=b"r") as successor:
        transfer(successor, 19, "d")
    wait_view(frozen, relays, "new buyer charged independently", user_id=BOB,
              coverage="healthy", usage={"u": "0", "d": "19"})
    require(nl.replays == 1 and nl.resumes == 1, "retired membership did not settle on a warm resume")
    return frozen


def align():
    """Use a fresh server clock sample. Leave most of the new interval for the burst."""
    started = time.monotonic()
    now = unsigned(exchange("editor", "get-user", {"id": ALICE})["accounting_time_ms"])
    require(time.monotonic() - started < .15, "server clock sample too delayed to place real burst")
    time.sleep((INTERVAL - now % INTERVAL + 65) / 1000)


def numerical_example(reader, relays, sink, receipts):
    ledger = []
    usage = ZERO.copy()
    with ExitStack() as stack:
        pairs = {}
        for site, count in ((GERMANY, 15), (NETHERLANDS, 8)):
            sources = [HOST] * count
            if site == GERMANY:
                sources[-1] = "127.0.0.2"
            pairs[site] = [stack.enter_context(stream(site, sink, source)) for source in sources]
        idle = activity(ips=3, connections=23)
        wait_view(reader, relays, "idle connections", coverage="healthy", activity=idle, usage=usage)
        for direction, amounts in (("d", (5_000_000, 2_000_000)), ("u", (131_072, 65_537))):
            align()
            started = time.monotonic()
            observed = {site: transfer(pairs[site][0], count, direction) for site, count in zip(SITES, amounts)}
            elapsed = (time.monotonic() - started) * 1000
            require(elapsed < 400, f"loopback burst exceeded measurement interval ({elapsed:.1f} ms)")
            charged = sum(MULTIPLIER[site] * volume for site, volume in observed.items())
            rate = sum(observed.values()) * 1000 // INTERVAL
            usage[direction] = str(charged)
            expected = activity(rate if direction == "u" else 0, rate if direction == "d" else 0, 3, 23)
            ledger.append({"direction": direction, "delivered": observed, "multiplier": MULTIPLIER,
                           "duration_ms": INTERVAL, "transfer_ms": round(elapsed, 2),
                           "charged": charged, "bytes_per_second": rate})
            receipts[direction + "_sample"] = wait_view(reader, relays, "known-volume rates",
                                                          coverage="healthy", activity=expected)
            if direction == "d":
                # Hold one read through sample expiry while the active reader advances.
                recorded = time.monotonic()
                delayed = page(limit=1)
                require(fresh(delayed["coverage"], 0) and delayed["changes"][0]["activity"] == expected,
                        "delayed public read did not capture the spike")
            wait_view(reader, relays, "charged totals", usage=usage)
            wait_view(reader, relays, "idle after spike", coverage="healthy", activity=idle, usage=usage)
            # Measurements and charges can reach the public view in either order.
            # Capture a fresh baseline with both balances fully applied.
            settled = Reader()
            receipts[direction + "_settled"] = settled.poll()
            require(settled.rows[ALICE]["usage"] == usage, "fresh totals disagreed with the delta reader")
        receipts["ledger"] = ledger
        due = recorded + (3 * INTERVAL - unsigned(delayed["coverage"]["age_ms"])) / 1000
        time.sleep(max(0, due - time.monotonic()))
        delayed_reader = Reader()
        receipts["delayed"] = delayed_reader.install(delayed)
        require(not fresh(delayed_reader.coverage, (time.monotonic() - recorded) * 1000),
                "slow read treated its frozen rate as fresh")
    wait_view(reader, relays, "closed sockets", coverage="healthy", activity=activity(), usage=usage)


def ensure_closed(pair):
    for sock in pair:
        require(sock.recv(1) == b"", "a blocked account retained a live stream")


def disable_and_resume(reader, relays, sink, receipts):
    with stream(GERMANY, sink) as de, stream(NETHERLANDS, sink) as nl:
        usage = reader.rows[ALICE]["usage"].copy()
        transfer(de, 37, "u")
        usage["u"] = str(int(usage["u"]) + 74)
        edit(enabled=False)
        ensure_closed(de)
        ensure_closed(nl)
        admission_at_both(False)
        wait_view(reader, relays, "disabled account", eligible=False, usage=usage)
    edit(enabled=True)
    admission_at_both(True)
    with ExitStack() as stack:
        channels = [stack.enter_context(stream(GERMANY, sink, source))
                    for source in [HOST] * 14 + ["127.0.0.2"]]
        nl = relays[NETHERLANDS]
        sessions, resumes = nl.sessions, nl.resumes
        nl.disconnect()
        wait_view(reader, relays, "one disconnected location", coverage="partial",
                  activity=activity(ips=2, connections=15))
        require(reader.coverage["contributing"] == "1", "missing location counted as idle")
        admission(NETHERLANDS, True)
        align()
        delivered = transfer(channels[0], 5_000_000, "d")
        usage["d"] = str(int(usage["d"]) + 2 * delivered)
        receipts["partial"] = wait_view(reader, relays, "single-site measurement", coverage="partial",
                                         activity=activity(download=2 * delivered, ips=2, connections=15))
        wait_view(reader, relays, "partial coverage balance", usage=usage)
        # Three ordered changes while the location is offline. The last disables it.
        for patch in ({"enabled": False}, {"enabled": True}, {"enabled": False}):
            edit(**patch)
        for channel in channels:
            ensure_closed(channel)
        admission(NETHERLANDS, True)
        nl.reconnect()
        admission_at_both(False)
        require(nl.sessions == sessions + 1 and nl.resumes == resumes + 1, "warm reconnect failed to resume")
    edit(enabled=True)
    admission_at_both(True)
    wait_view(reader, relays, "restored healthy coverage", coverage="healthy", eligible=True)


def uncertain_reset(reader, relays, sink, receipts):
    edit()
    wait_view(reader, relays, "first reset", usage=ZERO)
    de = relays[GERMANY]
    with stream(GERMANY, sink) as channel:
        de.lose_ack()
        transfer(channel, 1200, "d")
        require(de.dropped.wait(5), "did not intercept a committed usage ACK")
        wait_view(reader, relays, "committed before lost reply", usage={"u": "0", "d": "2400"})
        # The second transfer is still local at reset time. It must survive replay.
        # A charge acknowledgement can precede its measurement boundary.
        # Keep these two directions in distinct grid intervals.
        align()
        previous_samples = de.samples
        transfer(channel, 313, "u")
        wait_view(reader, relays, "sampling during uncertain accounting", coverage="healthy",
                  activity=activity(upload=626, ips=1, connections=1))
        require(de.samples > previous_samples, "an outstanding ACK blocked live samples")
        edit()
        receipts["reset"] = wait_view(reader, relays, "reset before replay", usage=ZERO)
        de.disconnect()
        de.reconnect()
        wait_view(reader, relays, "post-cut debt", usage={"u": "626", "d": "0"}, coverage="healthy")
        require(de.replays == 1, "uncertain attempt was not replayed exactly once")


def check_overshoot(reader, relays, sink, receipts, scale):
    edit()
    # Gate on a concrete eligibility transition to know both locations applied
    # the reset and the new limit before severing their control connections.
    limit = 1_000_000 * scale
    edit(enabled=False, limit={"traffic": {"total": str(limit)}})
    admission_at_both(False)
    edit(enabled=True)
    admission_at_both(True)
    with stream(GERMANY, sink) as de, stream(NETHERLANDS, sink) as nl:
        for relay in relays.values():
            relay.disconnect()
        expected = transfer(de, 350_000 * scale, "d") * 2 + transfer(nl, 800_000 * scale, "d")
        require(expected == 1_500_000 * scale, "independent quota calculation")
        admission_at_both(True)
        receipts["offline"] = wait_view(reader, relays, "both producers offline", coverage="stale", usage=ZERO)
        for relay in relays.values():
            relay.reconnect()
        ensure_closed(de)
        ensure_closed(nl)
    admission_at_both(False)
    usage = {"u": "0", "d": str(expected)}
    receipts["overshoot"] = wait_view(reader, relays, "global overshoot", eligible=False, usage=usage)
    wait_view(reader, relays, "new measurements after overshoot", coverage="healthy", eligible=False, usage=usage)
    measured = Reader()
    receipts["after_reconnect"] = measured.poll()
    current = measured.rows[ALICE]["activity"]
    require(current is not None and current["upload_bytes_per_second"] == "0"
            and current["download_bytes_per_second"] == "0", "catch-up traffic became current activity")
    edit(limit={"traffic": {"total": str(2 * limit)}})
    admission_at_both(True)
    wait_view(reader, relays, "restored quota", eligible=True, usage=usage)
    for relay in relays.values():
        require(relay.images == 1, "an ordinary edit, ACK or retained reconnect triggered an image")
    return usage


def expire_slow_reader(reader, relays, held, opened, receipts):
    started = {site: relay.samples for site, relay in relays.items()}
    for _ in range(3):
        wait_view(reader, relays, "ordinary reader alongside idle cursor", coverage="healthy")
        time.sleep(.45)
    require(all(relay.samples > started[site] for site, relay in relays.items()),
            "idle reader blocked sampling")
    # Keep one incomplete baseline past the 30 s lease. Cursor expiry cannot
    # invalidate a separate reader or request a new producer image.
    while time.monotonic() - opened <= 30.1:
        wait_view(reader, relays, "producer progress during lease", coverage="healthy")
        time.sleep(.25)
    receipts["expired"] = exchange("seller", FEED, {"continuation": held}, expected_error="expired_read")
    wait_view(reader, relays, "committed reader after another lease expired", coverage="healthy")
    require(all(relay.images == 1 for relay in relays.values()), "reader expiry requested a producer image")


def crash_recovery(stack, binary, directory, relays, sink, processes, reader, usage, receipts):
    # The server has durably accepted the report, but the client cannot know.
    de = relays[GERMANY]
    with stream(GERMANY, sink) as channel:
        de.lose_ack()
        transfer(channel, 128, "u")
        require(de.dropped.wait(5), "did not capture uncertain report before restart")
        usage = {**usage, "u": "256"}
        wait_view(reader, relays, "pre-crash accepted balance", usage=usage)
        for relay in relays.values():
            relay.disconnect()
        stop(processes["central"], crash=True)
        processes["central"] = start(stack, binary, directory, "central", central("users.json"), run=2)
        receipts["changed_identity"] = exchange("seller", FEED, {"cursor": reader.cursor},
                                                expected_error="changed_identity")
        recovered = Reader()
        receipts["reopened"] = recovered.poll()
        require(recovered.rows[ALICE]["usage"] == usage and recovered.rows[ALICE]["activity"] is None,
                "server recovered wrong balance or restored disposable activity")
        for relay in relays.values():
            relay.reconnect()
        wait_view(recovered, relays, "durable replay", coverage="healthy", usage=usage)
        require(de.replays == 2, "server restart failed to settle the same immutable attempt")
        transfer(channel, 63, "u")
        usage = {**usage, "u": "382"}
        wait_view(recovered, relays, "post-crash accounting progress", usage=usage)

    # Kill the other location after its immutable attempt reaches the wire,
    # before the server sees any of it. Recovery must include this report once.
    nl = relays[NETHERLANDS]
    prior_replays = nl.replays
    with stream(NETHERLANDS, sink) as channel:
        nl.hold_next.set()
        transfer(channel, 111, "u")
        require(nl.held.wait(5), "no outgoing attempt before client crash")
        stop(processes[NETHERLANDS], crash=True)
    restarted = edge(NETHERLANDS, nl)
    restarted[0]["settings"].update({"compression": "brotli", "compression-min-bytes": 0})
    processes[NETHERLANDS] = start(stack, binary, directory, NETHERLANDS, restarted, run=2)
    usage = {**usage, "u": "493"}
    wait_view(recovered, relays, "journaled client replay", coverage="healthy", usage=usage)
    require(nl.replays == prior_replays + 1 and nl.compressed_replay,
            "client did not recover its journaled attempt in Brotli")
    admission_at_both(True)
    return usage


# Separate local diagnostic access lets the fixture observe a completed
# flush without opening or trusting the implementation's journal format.
DIAGNOSTIC_PORT = 29387
DIAGNOSTIC_AUTH = {"client": "journal-observer", "token": "78" * 32}


def local_status():
    request = {"id": "local", "selector": {"config": GERMANY, "node": "location"},
               "auth": DIAGNOSTIC_AUTH, "operation": "status", "content_type": "application/json",
               "body_encoding": "utf8", "body": json.dumps({"include_accounting": True})}
    with connect(DIAGNOSTIC_PORT) as sock, sock.makefile("rb") as reader:
        sock.sendall(frame(request))
        reply = response(reader, request["id"])
    require(not reply["error"] and reply["result"]["code"] == 0, "local status unavailable")
    status = json.loads(reply["result"]["body"])
    require(status["journal_enabled"] and not status["journal_failed"] and status["journal_failures"] == "0",
            "expected a healthy local journal")
    return status


def offline_journal(stack, binary, directory, relays, sink, processes, usage, receipts):
    location = relays[GERMANY]
    bounds, charged = [], 0
    with stream(GERMANY, sink) as channel:
        location.disconnect()
        for volume in (31, 32, 33, 34):
            # Leave more than one clock tick after the previous commit.
            time.sleep(.015)
            before = local_status()
            require(not before["authenticated"] and not before["unresolved_batch"],
                    "edge still had a connected or uncertain billing attempt")
            started = time.monotonic()
            charged += transfer(channel, volume, "u") * MULTIPLIER[GERMANY]
            while True:
                status = local_status()
                elapsed = (time.monotonic() - started) * 1000
                require(elapsed < 3000, "local journal failed to advance during disconnection")
                age = unsigned(status["journal_flush_age_ms"])
                if age <= elapsed + 1 and status["accounting_state"] == "available":
                    require(unsigned(status["locally_unacknowledged_upload_bytes"]) == charged,
                            "edge lost offline charges or included settled traffic")
                    bounds.append(round(elapsed, 2))
                    break
                time.sleep(.01)
        stop(processes[GERMANY], crash=True)
    location.reconnect()
    processes[GERMANY] = start(stack, binary, directory, GERMANY, edge(GERMANY, location), run=2)
    usage = {**usage, "u": str(unsigned(usage["u"]) + charged)}
    wait_view(Reader(), relays, "offline-only journal recovery", coverage="healthy", usage=usage)
    receipts["offline_journal"] = {"charged_upload_bytes": str(charged), "observation_ms": bounds}
    print(f"Offline journal observed within {max(bounds):.2f} ms across {len(bounds)} flushes", flush=True)
    return usage


def maintenance(stack, binary, tool, directory, usage, receipts):
    detail = offline(tool, directory, "get-user", id=ALICE)
    require(detail["user"]["usage"] == usage, "stopped account lost its final usage")
    exported = offline(tool, directory, "export", path="checkpoint")
    edited = offline(tool, directory, "update-user", id=ALICE, if_match=exported["edit_token"],
                     patch={"enabled": False})
    require(unsigned(edited["commit_revision"]) > unsigned(exported["commit_revision"]),
            "stopped update failed to advance revision")
    retired = offline(tool, directory, "get-user", id=BOB)
    deletion = offline(tool, directory, "delete-user", id=BOB, if_match=edited["edit_token"])
    offline(tool, directory, "create-user", id=BOB, if_match=deletion["edit_token"],
            password="new:p", config={"name": "Successor"})
    server = start(stack, binary, directory, "central", central("users.json"), run=3)
    updated = Reader()
    receipts["recreated"] = updated.poll()
    require(updated.rows[BOB]["membership"] != retired["membership"] and updated.rows[BOB]["usage"] == ZERO,
            "recreated account inherited its predecessor's identity")
    require(not updated.rows[ALICE]["eligible"] and updated.rows[ALICE]["usage"] == usage,
            "server ignored stopped edit or changed usage")
    stop(server)
    restored = offline(tool, directory, "restore", database="restored.json", path="checkpoint")
    require(exported["lineage"] != restored["lineage"], "historical restore preserved lineage")
    server = start(stack, binary, directory, "central", central("restored.json"), run=4)
    historical = Reader()
    receipts["restored"] = historical.poll()
    require(historical.rows[ALICE]["eligible"] and historical.rows[ALICE]["usage"] == usage,
            "restored image did not reproduce the archived public account")
    stop(server)


def run(binary, tool, directory, scale):
    initialize(directory)
    receipts = {"guide": {
        "source": "tests/cases/authentication_two_locations/probe.py" + (" --full-quota" if scale == 1000 else ""),
        "operation": FEED,
        "account": ALICE,
        "window_ms": INTERVAL,
        "quota_bytes": str(1_000_000 * scale),
        "units": "Rates are raw bytes per second. Usage counters are cumulative charged bytes.",
        "timing": "Bursts start 65 ms into the next common interval. Counts and rates have zero numeric tolerance.",
        "samples": "d_sample and u_sample capture raw rates. d_settled and u_settled show accepted balances.",
        "removal": f"before_removal is a frozen baseline. The next delta retires and replaces account {BOB}.",
        "scope": "Page arrays show decoded API replies. Cursors belong to this run. Denials are gateway envelopes. "
                 "The ledger and control counts are independent fixture observations.",
    }}
    with ExitStack() as stack:
        processes = {"central": start(stack, binary, directory, "central", central("users.json", allow_delete=True))}
        reader = Reader()
        receipts["baseline"] = reader.poll()
        require(reader.coverage["state"] == "missing" and reader.rows[ALICE]["activity"] is None,
                "missing locations became healthy zeros")
        offline(tool, directory, "validate", error="store_unavailable")
        held = page(limit=1)["continuation"]
        opened = time.monotonic()
        relays = {site: stack.enter_context(Relay(29385 + idx).running())
                  for idx, site in enumerate(SITES)}
        sink = stack.enter_context(socket.socket())
        configure_listener(sink, (HOST, 0), timeout=5)
        for site in SITES:
            nodes = edge(site, relays[site])
            if site == NETHERLANDS:
                nodes[0]["settings"]["compression"] = "none"
            else:
                nodes.extend([listener(DIAGNOSTIC_PORT, "diagnostics"),
                              node("diagnostics", "APIServer", {"clients": [{
                                  "name": DIAGNOSTIC_AUTH["client"], "token": DIAGNOSTIC_AUTH["token"], "allow": [
                                  {"config": GERMANY, "node": "location", "operations": ["status"]}]}]})])
            processes[site] = start(stack, binary, directory, site, nodes)
        check_cold_start(relays)
        cold_delta = reader.poll()
        require("5" not in reader.rows and reader.rows[ALICE]["eligible"]
                and any(change["id"] == "5" and change["kind"] == "remove"
                        for part in cold_delta for change in part["changes"]),
                "temporary account escaped its complete creation and retirement interval")
        reader = Reader()
        stale_token = check_reader(reader, receipts)
        reader = check_live_recreation(reader, relays, sink, receipts, stale_token)
        numerical_example(reader, relays, sink, receipts)
        print("Observed 14,000,000 download bytes/s, 12,000,000 charged bytes, 3 IPs, 23 connections", flush=True)
        disable_and_resume(reader, relays, sink, receipts)
        uncertain_reset(reader, relays, sink, receipts)
        usage = check_overshoot(reader, relays, sink, receipts, scale)
        expire_slow_reader(reader, relays, held, opened, receipts)
        usage = crash_recovery(stack, binary, directory, relays, sink, processes, reader, usage, receipts)
        usage = offline_journal(stack, binary, directory, relays, sink, processes, usage, receipts)
        for site in SITES:
            stop(processes[site])
        stop(processes["central"])
        receipts["control"] = {site: {"images": relay.images, "resumes": relay.resumes,
                                      "compressed_replay": relay.compressed_replay,
                                      "samples": relay.samples, "replays": relay.replays}
                               for site, relay in relays.items()}
        maintenance(stack, binary, tool, directory, usage, receipts)
    public = json.dumps(receipts, indent=2) + "\n"
    rendered = public.lower()
    require(all(marker not in rendered for marker in (*PRIVATE, "b:p", "r:p", "new:p")),
            "private field in generated examples")
    (directory / "public-examples.json").write_text(public)
    print("Two-location authentication and recovery passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("accounts", type=Path)
    parser.add_argument("--full-quota", action="store_true", help="use 1 GB instead of 1 MB remaining quota")
    args = parser.parse_args()
    require_private_network()
    install_termination_handler()
    with RunDirectory("waterwall-two-locations-") as directory:
        run(args.binary.resolve(), args.accounts.resolve(), directory, 1000 if args.full_quota else 1)


if __name__ == "__main__":
    main()
