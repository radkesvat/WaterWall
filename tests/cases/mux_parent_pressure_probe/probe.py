#!/usr/bin/env python3
"""Bounded TCP-carrier progress/scale probe; runs inside the namespace harness."""
import asyncio
from collections import Counter
import json
import os
from pathlib import Path
import re
import resource
import struct
import subprocess
import time

HEADER = struct.Struct("!cIII")
DURATION = float(os.getenv("MUX_PRESSURE_SECONDS", "7"))
CHILDREN = int(os.getenv("MUX_PRESSURE_CHILDREN", "12"))
HOT = int(os.getenv("MUX_PRESSURE_HOT", "4"))
BATCH = int(os.getenv("MUX_PRESSURE_BATCH", "1048576"))
DIRECTION = os.getenv("MUX_PRESSURE_DIRECTION", "both")
NETEM = os.getenv("MUX_PRESSURE_NETEM", "false") == "true"
STALL = float(os.getenv("MUX_PRESSURE_STALL", "5"))
STALLS = int(os.getenv("MUX_PRESSURE_STALLS", "1"))
RECEIVED = Counter()
ECHO_MS = Counter()
SOCKET_PEAKS = {}
COUNTS = {"upload_sent": 0, "upload_received": 0, "download_sent": 0, "download_received": 0, "exchanges": 0, "churn": 0}
ERRORS = []
HANDLERS = set()
WRITERS = set()
RUNTIME_PID = None
MAX_RSS_KIB = 0
MAX_FDS = 0


def payload(cid, sequence, length):
    tag = struct.pack("!II", cid, sequence)
    return (tag * ((length + 7) // 8))[:length]


async def produce(writer, cid, direction):
    # No per-batch acknowledgement. A paused reader must face sustained traffic.
    deadline = time.monotonic() + DURATION
    sequence = 0
    while time.monotonic() < deadline:
        sequence += 1
        writer.write(HEADER.pack(b"B", cid, sequence, BATCH))
        writer.write(payload(cid, sequence, BATCH))
        await writer.drain()
        COUNTS[direction + "_sent"] += BATCH
        await asyncio.sleep(0)  # drain() can complete inline even as sibling readers need CPU.
    writer.write(HEADER.pack(b"F", cid, sequence + 1, 0))
    await writer.drain()


async def consume(reader, cid, direction):
    warm = time.monotonic() + 1
    stall = cid < STALLS and STALL > 0
    resume = None
    sequence = 0
    while True:
        sequence += 1
        mode, child_id, number, length = HEADER.unpack(await reader.readexactly(HEADER.size))
        assert (child_id, number) == (cid, sequence), f"misordered {direction} batch cid={cid}"
        if mode == b"F":
            assert length == 0 and not stall and resume is None, f"cid={cid} missed stall or recovery"
            return
        assert mode == b"B" and length == BATCH
        received = await reader.readexactly(length)
        assert received == payload(cid, sequence, length), f"{direction} corruption cid={cid} sequence={sequence}"
        COUNTS[direction + "_received"] += length
        COUNTS["exchanges"] += 1
        RECEIVED[cid] += length
        if resume is not None:
            print(json.dumps({"recovered": cid, "first_batch_ms": round((time.monotonic() - resume) * 1000, 2)}),
                  flush=True)
            resume = None
        if stall and time.monotonic() >= warm:
            stall = False
            before = RECEIVED.copy()
            echoes = sum(ECHO_MS.values())
            await asyncio.sleep(STALL)
            resume = time.monotonic()
            progress = {i: RECEIVED[i] - before[i] for i in range(STALLS, HOT)}
            echoed = sum(ECHO_MS.values()) - echoes
            print(json.dumps({"stalled": cid, "direction": direction, "seconds": STALL, "bulk_progress": progress,
                              "echo_replies": echoed, **resources()}), flush=True)
            assert all(progress.values()), "a healthy bulk sibling stopped throughout the stall"
            if HOT < CHILDREN and STALL >= 1:
                assert echoed, "echo siblings stopped throughout the stall"


async def destination(reader, writer):
    task = asyncio.current_task()
    HANDLERS.add(task)
    WRITERS.add(writer)
    try:
        while True:
            mode, cid, sequence, length = HEADER.unpack(await reader.readexactly(HEADER.size))
            if mode == b"D":
                await produce(writer, cid, "download")
            elif mode == b"U":
                await consume(reader, cid, "upload")
                writer.write(b"K")
                await writer.drain()
            else:
                assert mode == b"E" and length in (16, 32)
                expected = payload(cid, sequence, length)
                received = await reader.readexactly(length)
                assert received == expected, f"echo corruption cid={cid} sequence={sequence}"
                writer.write(expected)
                await writer.drain()
    except asyncio.IncompleteReadError as exc:
        if exc.partial:
            ERRORS.append(f"partial destination frame: {len(exc.partial)} bytes")
    except (ConnectionError, AssertionError) as exc:
        ERRORS.append(str(exc))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError as exc:
            ERRORS.append(str(exc))
        WRITERS.discard(writer)
        HANDLERS.discard(task)


async def connect():
    for _ in range(100):
        try:
            return await asyncio.open_connection("127.0.0.1", 26880)
        except ConnectionRefusedError:
            await asyncio.sleep(0.05)
    raise AssertionError("source listener unavailable")


def child_mode(cid):
    if cid >= HOT:
        return b"E"
    upload = DIRECTION == "upload" or (DIRECTION == "both" and cid >= (HOT + 1) // 2)
    return b"U" if upload else b"D"


async def child(cid, ready, start):
    reader, writer = await connect()
    mode = child_mode(cid)
    sequence = 0
    try:
        # Prompt useful traffic avoids the initial idle timeout during scale setup.
        hello = payload(cid, sequence, 16)
        writer.write(HEADER.pack(b"E", cid, sequence, 16) + hello)
        await writer.drain()
        echoed = await reader.readexactly(16)
        assert echoed == hello
        ready[cid] = True
        await start.wait()
        if mode != b"E":
            writer.write(HEADER.pack(mode, cid, 0, 0))
            await writer.drain()
            if mode == b"U":
                await produce(writer, cid, "upload")
                ack = await reader.readexactly(1)
                assert ack == b"K"
            else:
                await consume(reader, cid, "download")
            return

        deadline = time.monotonic() + DURATION
        while time.monotonic() < deadline:
            sequence += 1
            expected = payload(cid, sequence, 32)
            sent = time.monotonic()
            writer.write(HEADER.pack(mode, cid, sequence, 32) + expected)
            await writer.drain()
            try:
                result = await asyncio.wait_for(reader.readexactly(32), 30)
            except asyncio.TimeoutError:
                print(json.dumps({"echo_timeout": cid, "sequence": sequence}), flush=True)
                raise
            assert result == expected, f"echo corruption cid={cid} sequence={sequence}"
            ECHO_MS[round((time.monotonic() - sent) * 1000)] += 1
            COUNTS["exchanges"] += 1
            # Bounded churn preserves a mostly stable population and the same parent.
            if cid % 100 == 4 and sequence % 4 == 0:
                writer.close()
                await writer.wait_closed()
                reader, writer = await connect()
                writer.write(HEADER.pack(b"E", cid, sequence, 16) + payload(cid, sequence, 16))
                await writer.drain()
                echoed = await reader.readexactly(16)
                assert echoed == payload(cid, sequence, 16)
                COUNTS["churn"] += 1
            await asyncio.sleep(0.2 if cid == HOT else min(10, max(0.2, DURATION / 10)))
    finally:
        writer.close()
        await writer.wait_closed()


def resources():
    global MAX_RSS_KIB, MAX_FDS
    if RUNTIME_PID is None:
        return {}
    status = Path(f"/proc/{RUNTIME_PID}/status").read_text()
    rss = int(re.search(r"VmRSS:\s+(\d+)", status)[1])
    fds = len(list(Path(f"/proc/{RUNTIME_PID}/fd").iterdir()))
    MAX_RSS_KIB = max(MAX_RSS_KIB, rss)
    MAX_FDS = max(MAX_FDS, fds)
    stat = Path(f"/proc/{RUNTIME_PID}/stat").read_text().rsplit(")", 1)[1].split()
    cpu_seconds = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
    return {"cpu_seconds": cpu_seconds, "rss_kib": rss, "fds": fds, "max_rss_kib": MAX_RSS_KIB, "max_fds": MAX_FDS}


def queue_samples():
    latest = {}
    for path in Path("log").glob("network*.log"):
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - 65536))
            lines = stream.read().decode(errors="replace").splitlines()
        for line in lines:
            for node in ("MuxClient", "MuxServer"):
                if f"{node}: main line stats" in line:
                    latest[node] = dict(re.findall(r"([a-z-]+)=([a-z0-9-]+)", line))
    return latest


def percentile(percent):
    count = 0
    threshold = sum(ECHO_MS.values()) * percent
    for ms in sorted(ECHO_MS):
        count += ECHO_MS[ms]
        if count * 100 >= threshold:
            return ms


def sample_ss():
    return subprocess.check_output(["ss", "-ntimH", "state", "established",
                                    "( sport = :26881 or dport = :26881 )"], timeout=3, text=True)


async def socket_samples(start):
    await start.wait()
    while True:
        # Execute outside the traffic loop. The short deadline bounds cleanup.
        output = await asyncio.get_running_loop().run_in_executor(None, sample_ss)
        assert output.count("skmem:") <= 2, "multiple live carrier connections"
        for record in re.split(r"(?m)^(?=\d)", output):
            if not record.strip():
                continue
            fields = record.split()
            node = "server" if fields[2].endswith(":26881") else "client"
            memory = re.search(r"skmem:\(r(\d+),rb(\d+)", record)
            unsent = re.search(r"notsent:(\d+)", record)
            assert memory, record
            values = {"receive_memory": int(memory[1]), "receive_limit": int(memory[2]),
                      "unread": int(fields[0]), "unsent": int(unsent[1]) if unsent else 0}
            peaks = SOCKET_PEAKS.setdefault(node, Counter())
            for key, value in values.items():
                peaks[key] = max(peaks[key], value)
        await asyncio.sleep(0.25)


async def samples(start):
    await start.wait()
    begin = time.monotonic()
    while True:
        await asyncio.sleep(5)
        print(json.dumps({"elapsed": round(time.monotonic() - begin, 2), **COUNTS, **resources(),
                          "queues": queue_samples(), "socket_peaks": SOCKET_PEAKS}), flush=True)


def pressure_events(stream, cycles, handoffs, peaks, stalled):
    # A cycle can end locally before the peer even learns of the pause.
    # Match the actual FIFO handoff by its per-direction serial as well.
    for line in stream:
        if "Mux pressure event=" not in line:
            yield line
            continue
        fields = dict(re.findall(r"([a-z-]+)=([a-z0-9-]+)", line))
        event = fields["event"]
        direction = fields["direction"]
        identity = (fields["wid"], fields["generation"], direction, fields["cid"])
        stats = peaks[direction]
        if event == "handoff":
            start = handoffs.pop((*identity, fields["serial"]), None)
            if start is not None:
                delay = int(fields["us"]) - start
                assert delay >= 0, "negative local pause delay"
                stats["peak_handoff_us"] = max(stats["peak_handoff_us"], delay)
            continue
        key = (*identity, fields["ordinal"])
        offset = int(fields["offset"])
        if event == "pause":
            handoffs[(*identity, fields["serial"])] = int(fields["us"])
            cycles[key] = (offset, None)
        elif event == "peer-pause" and key in cycles:
            decoded, _ = cycles[key]
            burst = offset - decoded
            assert burst >= 0, f"mismatched mux offsets for {key}: S={offset} C={decoded}"
            cycles[key] = (decoded, offset)
            stats["matched_pauses"] += 1
            if (direction, int(fields["cid"])) in stalled:
                stats["peak_stalled_s_minus_c"] = max(stats["peak_stalled_s_minus_c"], burst)
                stalled[direction, int(fields["cid"])] += 1
            stats["peak_s_minus_c"] = max(stats["peak_s_minus_c"], burst)
        elif event == "peer-resume":
            _, committed = cycles.pop(key, (0, None))
            if committed is not None:
                assert offset >= committed, f"decreasing commit offset on {key}"
                stats["later_admissions"] += offset - committed
        for field in ("peak-bytes", "peak-items", "peak-charge", "pending-controls", "fifo-items", "fifo-charge"):
            if field in fields:
                stats[field] = max(stats[field], int(fields[field]))


def expected_selection(settings):
    source = "default"
    if "flow-control" in settings:
        source = "both" if "wire-version" in settings else "flow-control"
    elif "wire-version" in settings:
        source = "wire-version"
    flow = settings.get("flow-control", "credit" if settings.get("wire-version") == 2 else "reactive")
    return {"flow-control": flow, "wire-version": "2" if flow == "credit" else "1",
            "selector-source": source, "adaptive-window": "yes" if settings.get("adaptive-window") else "no"}


def check_stats(*, failed=False):
    config = json.loads(Path("config.json").read_text())
    expected = {node["type"]: expected_selection(node["settings"]) for node in config["nodes"]
                if node["type"] in ("MuxClient", "MuxServer")}
    credit = expected["MuxClient"]["flow-control"] == "credit"
    peaks = {"download": Counter(), "upload": Counter()}
    stalled = {("upload" if child_mode(i) == b"U" else "download", i + 1): 0
               for i in range(STALLS) if STALL}
    cycles, handoffs = {}, {}
    samples, windows, failures = [], [], []
    for path in sorted(Path("log").glob("network*.log"), key=lambda item: item.stat().st_mtime):
        with path.open(errors="replace") as stream:
            for line in pressure_events(stream, cycles, handoffs, peaks, stalled):
                if "main line stats" in line or "pressure stats" in line or ": flow-control=" in line:
                    samples.append(line.strip())
                if "Credit Mux: negotiated slots=" in line:
                    if all(settings["adaptive-window"] == "yes" for settings in expected.values()):
                        assert "adaptive-window=yes" in line, "both senders must confirm adaptive-window=yes"
                    windows.append(int(re.search(r"tx-child=(\d+)", line)[1]))
                if len(failures) < 8 and any(reason in line for reason in (
                        "Mux: parent write queue admission refused", "Mux: carrier input cannot fit",
                        "Mux: complete split batch exceeds parent write limit", "Credit Mux: closing parent",
                        "Credit Mux: receive limit", "Credit Mux: closing deadline", "Credit Mux: resetting",
                        "Credit Mux: canceled uncommitted DATA")):
                    failures.append(line.strip())
    print(json.dumps({"feedback": peaks, "tx_windows": windows, "incomplete_cycles": len(cycles),
                      "pending_handoffs": len(handoffs), "close_reasons": failures}), flush=True)
    if failed:
        return
    assert not failures, failures
    assert len(windows) == (2 if credit else 0), "unexpected parent count or wire version"
    assert all(stalled.values()), f"missing matching FlowPause on a stalled CID: {stalled}"
    if credit:
        # Both endpoints use the same receive geometry in this fixture.
        assert windows[0] == windows[1], windows
        for direction, events in peaks.items():
            assert events["peak_s_minus_c"] <= windows[0], f"{direction} burst exceeds negotiated window"
            assert not events["later_admissions"], f"Credit Mux admitted {direction} DATA through peer Pause"
    for node in ("MuxClient", "MuxServer"):
        startup = [line for line in samples if f"{node}: flow-control=" in line]
        lines = [line for line in samples if f"{node}: main line stats" in line]
        assert len(startup) == 1, f"missing or ambiguous {node} startup diagnostics"
        for line in startup + lines:
            fields = dict(re.findall(r"([a-z-]+)=([a-z0-9-]+)", line))
            assert expected[node].items() <= fields.items(), f"unexpected {node} flow control: {line}"
        pressure = [line for line in samples if f"{node}: pressure stats" in line]
        assert pressure, f"missing {node} pressure statistics"
        limits = dict(re.findall(r"([a-z-]+)=(\d+)", startup[0]))
        parent_limit = int(limits["parent-buffer-limit"])
        child_limit = int(limits["child-buffer-limit"])
        for sample in pressure:
            fields = {k: int(v) for k, v in re.findall(r"([a-z-]+)=(\d+)", sample)}
            assert fields["generation"] == 1, f"replaced carrier on {node}"
            assert fields["peak-child-bytes"] <= fields["peak-child-charge"] <= child_limit
            assert fields["handoffs"] <= fields["pauses"]
            assert fields["peak-fifo-bytes"] <= fields["peak-fifo-charge"]
            if credit:
                assert fields["peak-staged-bytes"] <= fields["peak-staged-charge"] <= 64 << 20
                assert fields["largest-commit"] <= 1 << 20 and fields["canceled-bytes"] == 0
        assert lines, f"missing {node} statistics"
        for line in lines:
            for key in ("parent-output-queued-bytes", "parent-output-queue-charge", "parent-output-queue-items",
                        "parent-transport-paused", "parent-sources-throttled", "children-parent-write-paused",
                        "children-peer-flow-paused", "parent-output-throttle-ms", "parent-output-last-throttle-ms",
                        "parent-write-buffer-pause-threshold", "parent-write-buffer-resume-threshold", "parent-write-buffer-limit"):
                assert f"{key}=" in line, f"missing {key}"
            fields = dict(re.findall(r"([a-z-]+)=([a-z0-9]+)", line))
            assert int(fields["wire-session-count"]) >= int(fields["children-count"])
            # Carrier assembly and attached child deliveries share the same
            # receive allowance. The write FIFO has its own independent cap.
            receive = int(fields["parent-child-queue-charge"]) + int(fields["parent-input-queue-charge"])
            assert not parent_limit or receive <= parent_limit, f"{node} receive charge {receive} > {parent_limit}"
            charge = int(fields["parent-output-queue-charge"])
            wire = int(fields["parent-output-queued-bytes"])
            hard = int(fields["parent-write-buffer-limit"])
            pause = int(fields["parent-write-buffer-pause-threshold"])
            resume = int(fields["parent-write-buffer-resume-threshold"])
            assert 0 <= resume < pause < hard and wire <= charge <= hard
            if fields["parent-output-queue-items"] == "0":
                assert charge == wire == 0
            if fields["parent-sources-throttled"] == "no":
                assert fields["parent-output-throttle-ms"] == "0"
        # Single worker / fixed parent: establish that the measured parent held the population.
        observed = max(int(re.search(r"children-count=(\d+)", line)[1]) for line in lines)
        assert observed >= CHILDREN - max(1, CHILDREN // 100), f"{node} only observed {observed} attached children"
        print(json.dumps({"node": node, "max_children": observed, "last_stats": lines[-1],
                          "pressure": pressure[-1]}), flush=True)


def carrier_netem():
    # Only carrier packets enter band 3; each direction traverses one 40ms delay.
    commands = ["tc qdisc add dev lo root handle 1: prio bands 3 priomap " + "0 " * 16,
                "tc qdisc add dev lo parent 1:3 handle 30: netem delay 40ms rate 100mbit limit 10000"]
    for field in ("sport", "dport"):
        commands.append(f"tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip {field} 26881 0xffff flowid 1:3")
    for command in commands:
        subprocess.run(command.split(), check=True)


async def main():
    global RUNTIME_PID
    parent = os.getenv("WATERWALL_TEST_PARENT_NETNS", "")
    if not re.fullmatch(r"net:\[[0-9]+\]", parent) or os.readlink("/proc/self/ns/net") == parent:
        raise RuntimeError("run through tests/run_in_network_namespace.sh")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "cwd").resolve() == Path.cwd() and (entry / "exe").resolve().name == "Waterwall":
                RUNTIME_PID = int(entry.name)
                break
        except (OSError, RuntimeError):
            continue
    assert 1 <= HOT <= CHILDREN and DURATION >= 6 and BATCH > 0
    assert DIRECTION in ("upload", "download", "both")
    assert 0 <= STALLS <= HOT and 0 <= STALL < DURATION - 1
    print(json.dumps({"duration": DURATION, "children": CHILDREN, "batch": BATCH, "direction": DIRECTION,
                      "hot": HOT, "stall": STALL, "stalls": STALLS, "netem": NETEM,
                      "fd_limit": resource.getrlimit(resource.RLIMIT_NOFILE)}), flush=True)
    if NETEM:
        carrier_netem()
    server = await asyncio.start_server(destination, "127.0.0.1", 26882)
    ready = [False] * CHILDREN
    start = asyncio.Event()
    tasks = []
    sampler = asyncio.create_task(samples(start))
    sockets = asyncio.create_task(socket_samples(start))
    try:
        setup = time.monotonic()
        setup_deadline = setup + 60
        # The single worker assigns CIDs from one. Establish each stalled
        # connection first so it can be identified in the two mux logs.
        for end in sorted({*range(1, STALLS + 1), 1, CHILDREN}):
            tasks.extend(asyncio.create_task(child(cid, ready, start)) for cid in range(len(tasks), end))
            while not all(ready[:end]):
                for task in tasks:
                    if task.done():
                        task.result()
                assert time.monotonic() < setup_deadline, "scale setup did not establish every child"
                await asyncio.sleep(0.01)
            if end == 1:
                cold = time.monotonic() - setup
        tcp = {key: (Path("/proc/sys/net/ipv4") / key).read_text().strip()
               for key in ("tcp_rmem", "tcp_wmem", "tcp_moderate_rcvbuf")}
        print(json.dumps({"tcp": tcp, "cold_child_seconds": round(cold, 3),
                          "setup_seconds": round(time.monotonic() - setup, 3)}), flush=True)
        begin = time.monotonic()
        start.set()
        try:
            await asyncio.gather(*tasks)
            assert not ERRORS, ERRORS
        except Exception:
            # Even an early receive-limit close should leave the last matched burst.
            try:
                check_stats(failed=True)
            except Exception as diagnostic:
                print(f"Pressure diagnostics incomplete: {diagnostic}", flush=True)
            raise
        assert COUNTS["upload_sent"] == COUNTS["upload_received"]
        assert COUNTS["download_sent"] == COUNTS["download_received"]
        if sockets.done():
            sockets.result()
        assert set(SOCKET_PEAKS) == {"client", "server"}, SOCKET_PEAKS
        print(json.dumps({"echo_p50_ms": percentile(50), "echo_p99_ms": percentile(99),
                          "received_by_child": RECEIVED, "socket_peaks": SOCKET_PEAKS}), flush=True)
        check_stats()
        usage = resources()
        delivered = sum(RECEIVED.values())
        assert delivered > 0 and usage, "missing traffic or runtime CPU sample"
        print(json.dumps({"complete": True, "elapsed": round(time.monotonic() - begin, 2), **COUNTS, **usage,
                          "cpu_seconds_per_gib": round(usage["cpu_seconds"] * (1 << 30) / delivered, 3)}), flush=True)
        if NETEM:
            subprocess.run(["ss", "-tinm", "sport", "=", ":26881"], check=True)
    finally:
        sampler.cancel()
        sockets.cancel()
        await asyncio.gather(sampler, sockets, return_exceptions=True)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        server.close()
        await server.wait_closed()
        for writer in list(WRITERS):
            writer.close()
        await asyncio.gather(*list(HANDLERS), return_exceptions=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run the integrity probe with assertions enabled")
    asyncio.run(main())
