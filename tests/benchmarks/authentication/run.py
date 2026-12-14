"""Opt-in authentication workload. See README.md for the frozen decision rules."""

import argparse
import ctypes
import json
import os
from collections import Counter, defaultdict, deque
from contextlib import ExitStack
from functools import lru_cache
from pathlib import Path
import resource
import select
import shutil
import signal
import statistics
import subprocess
import sys
import time

sys.dont_write_bytecode = True
from workload import ACCOUNTS, SITES, SOCKS, STAGES, account, phase, quantiles
from wwtest import require
from wwtest.config import core_config
from wwtest.linux_commands import require_private_network
from wwtest.process import Process, install_termination_handler
from wwtest.run_directory import RunDirectory
from nodes import central, connector, listener, node, producer
from reader import exchange
from relay import HOST, Relay, envelope

CLOCK = time.monotonic
TICKS = os.sysconf("SC_CLK_TCK")
RELAY = 24100
PEAK = ("peak20", "peak100")
ROLES = ("usage", "live")


@lru_cache(maxsize=1)
def monitor_decoder():
    decode = ctypes.CDLL("libbrotlidec.so.1").BrotliDecoderDecompress
    decode.argtypes = [ctypes.c_size_t, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
    return decode


def live_window(body, compressed, length):
    """Observe producer timer intervals even when a window spans several envelopes."""
    if compressed:
        require(4 < len(body) < length <= 1048576, "invalid compressed live frame")
        restored = ctypes.create_string_buffer(length)
        capacity = ctypes.c_size_t(length)
        result = monitor_decoder()(len(body) - 4, body[4:], ctypes.byref(capacity), restored)
        require(result == 1 and capacity.value == length, "monitor could not read live frame")
        body = restored.raw
    return json.loads(body)


class Meter(Relay):
    """One bounded delay queue and observations per location. No session material in logs."""

    def __init__(self, number, scale, trace):
        super().__init__(RELAY + number)
        self.start = None
        self.scale = scale
        self.trace = trace
        self.ready = False
        self.cold_start = None
        self.cold_ms = None
        self.counts = defaultdict(Counter)
        self.times = defaultdict(list)

    def _forward(self, client, server):
        pending, last = {}, {}
        delayed = deque()
        while self.online.is_set() and not self.stop.is_set():
            while delayed and delayed[0][0] <= CLOCK():
                _, destination, wire, kind, stage, started, correlation = delayed.popleft()
                destination.sendall(wire)
                now = CLOCK()
                if kind == "usage":
                    pending[correlation] = (started, now)
                elif kind == "usage_ack":
                    submitted, forwarded = pending.pop(correlation)
                    self.times[stage, "ack_ms"].append((now - submitted) * 1000)
                    self.times[stage, "service_ms"].append((started - forwarded) * 1000)
                if kind in ("usage", "usage_ack", "live"):
                    self.times[stage, "transit_ms"].append((now - started) * 1000)
            wait = max(0, min(.025, delayed[0][0] - CLOCK())) if delayed else .025
            for source in select.select([client, server], [], [], wait)[0]:
                upstream = source is client
                result = envelope(source, upstream)
                if result is None:
                    return
                wire, operation, correlation, body = result
                now = CLOCK()
                stage, rtt = ("cold", 0) if self.start is None else phase((now - self.start) * self.scale)
                if upstream:
                    kind = {11: "usage", 15: "live"}.get(operation, "control")
                    if operation == 9 and self.cold_start is None:
                        self.cold_start = now
                    if operation == 16 and not self.ready:
                        self.cold_ms = (now - self.cold_start) * 1000
                        self.ready = True
                else:
                    require(wire[20] != 255, f"server refusal for correlation {correlation}")
                    kind = {3: "image", 5: "policy"}.get(operation, "control")
                    if operation == 4:
                        self.sessions += 1
                    if operation == 6:
                        self.counts[stage]["resumes"] += 1
                    if correlation in pending:
                        require(operation == 0, "missing usage confirmation")
                        kind = "usage_ack"
                compressed = bool(wire[68 if upstream else 20] & 128)
                size = int.from_bytes(body[:4], "big") if compressed else len(body)
                totals = self.counts[stage]
                totals[kind] += 1
                totals[kind + "_bytes"] += len(wire)
                totals["wire"] += len(wire)
                totals["original"] += len(wire) - len(body) + size
                totals["encoded"] += int(compressed)
                if kind != "control" and 1024 <= size <= 1048576:
                    totals["eligible"] += 1
                if self.trace and kind != "control" and 0 < size <= 1048576 and totals[kind] <= 8:
                    require(not compressed, "expected raw trace")
                    self.trace.write(size.to_bytes(4, "big") + body)
                complete_start = True
                if kind == "live":
                    window = live_window(body, compressed, size)
                    complete_start = window["part"] == 0
                    if complete_start:
                        totals["windows"] += 1
                        self.times[stage, "client_interval_ms"].append(window["elapsed"])
                if kind in ROLES and complete_start:
                    key = stage, kind
                    if key in last:
                        self.times[stage, kind + "_spacing_ms"].append((now - last[key]) * 1000)
                    last[key] = now
                # Preserve byte order across changes of simulated delay.
                due = max(now + rtt / 2000, delayed[-1][0] if delayed else 0)
                require(len(delayed) < 32, "relay capacity exceeded")
                delayed.append((due, server if upstream else client, wire, kind, stage, now, correlation))


def launch(stack, root, name, cpus, *args):
    return stack.enter_context(Process(["taskset", "-c", cpus, *args], cwd=root,
                                       log_path=root / f"{name}.log", cleanup_signal=signal.SIGTERM))


def service(stack, binary, root, index, mode):
    if index is None:
        name, cores = "central", "0,1"
        nodes = central("users.json")
        settings = next(n["settings"] for n in nodes if n["type"] == "AuthenticationServer")
        settings["auth-clients"] = [{**producer(f"site-{i}"), "allow-user-pull": True, "allow-stats-push": True}
                                    for i in range(SITES)]
    else:
        name, cores = f"site-{index}", str(2 + index % 3)
        settings = {**producer(name), "pull-interval-ms": 0, "push-interval-ms": 500,
                    "ping-interval-ms": 0, "reconnect-interval-ms": 250,
                    "request-timeout-ms": 60000, "journal-path": "local.journal"}
        nodes = [node("location", "AuthenticationClient", settings, "carrier"),
                 connector("carrier", HOST, RELAY + index), listener(SOCKS + index, "socks"),
                 node("socks", "Socks5Server", {"auth-client-node-name": "location", "connect": True,
                                               "udp": False}, "target"),
                 connector("target", "dest_context->address", "dest_context->port")]
    settings.update({"compression": mode, "compression-min-bytes": 1024})
    folder = root / name
    folder.mkdir()
    if index is None:
        (folder / "users.json").write_text(json.dumps({"users": [account(i) for i in range(1, ACCOUNTS + 1)]}))
    core = core_config(workers=2 if index is None else 1, ram_profile="minimal", loglevel="WARN",
                       splice=False, **{"tcp-tune": False})
    (folder / "core.json").write_text(json.dumps(core))
    (folder / "config.json").write_text(json.dumps({"name": name, "nodes": nodes}))
    return launch(stack, folder, name, cores, binary)


def resources(child):
    child.check_running("unexpected Waterwall exit")
    root = Path("/proc") / str(child.child.pid)
    fields = (root / "stat").read_text().split()
    rss = {line.split(":")[0]: int(line.split()[1]) for line in (root / "status").read_text().splitlines()
           if line.startswith(("VmRSS:", "VmHWM:"))}
    return (int(fields[13]) + int(fields[14])) / TICKS, rss["VmRSS"], rss["VmHWM"]


def measure(children, relays, start, scale):
    by_stage = {}
    last = None
    checkpoint = start
    for end, stage, _ in STAGES:
        target = start + end / scale
        while CLOCK() < target:
            for relay in relays:
                relay.check()
            time.sleep(min(.25, max(0, target - CLOCK())))
        samples = [resources(child) for child in children]
        if last is not None:
            wall = CLOCK() - checkpoint
            cpus = [round((a[0] - b[0]) / wall, 4) for a, b in zip(samples, last)]
            by_stage[previous] = {"cpu_server": cpus[0], "cpu_locations": cpus[1:],
                                  "rss_kib": [m[1] for m in samples], "peak_kib": [m[2] for m in samples]}
        last, previous, checkpoint = samples, stage, CLOCK()
        if stage == "reconnect":
            for relay in relays:
                relay.online.clear()
            for relay in relays:
                require(relay.down.wait(3), "control disconnect did not settle")
            for relay in relays:
                relay.reconnect()
    return by_stage


def report(result, relays, root):
    traffic = json.loads((root / "traffic.json").read_text())
    feed = json.loads((root / "feed.json").read_text())
    balances = feed.pop("totals")
    ticks = traffic["ticks"]
    for uid in range(1, ACCOUNTS + 1):
        count = ticks.get(str(uid), 0)
        expected = [uid + 64 * count, 2 * uid + 32 * count]
        require(balances[str(uid)] == expected,
                f"ledger mismatch on {uid}: expected {expected}, observed {balances[str(uid)]}")
    result["cold"] = {"install_ms": quantiles([r.cold_ms for r in relays])}
    result["warmup"] = {}
    for stage, stats in result.items():
        stats["link"] = sum((r.counts[stage] for r in relays), Counter())
        keys = {key for relay in relays for label, key in relay.times if stage == label}
        for key in keys:
            times = [d for relay in relays for d in relay.times[stage, key]]
            stats[key] = quantiles(times)
            if key == "ack_ms":
                stats["oldest_ack_ms"] = round(max(times), 3)
        if stage in PEAK:
            for role in ROLES:
                n = min(r.counts[stage][role] for r in relays)
                require(n > 0, f"no {role} progress at {stage}")
                stats[role + "_minimum"] = n
    for relay in relays:
        require(relay.sessions == 2, "unexpected session churn or missing reconnect")
        require(sum(c["resumes"] for c in relay.counts.values()) == 1, "did not resume once")
        require(not any(c["image"] for k, c in relay.counts.items() if k != "cold"), "unexpected new image")
    return {"stages": result, "feed": feed, "driver_drift_ms": traffic["driver_drift_ms"],
            "upload": 64 * sum(ticks.values()), "download": 32 * sum(ticks.values())}


def run(build, mode, trace, scale):
    with RunDirectory("auth-workload-", parent=build) as root, ExitStack() as stack:
        binary = build / "Release/Waterwall"
        children = [service(stack, binary, root, None, mode)]
        exchange("editor", "get-user", {"id": "1"})  # Actual management readiness.
        relays = [stack.enter_context(Meter(i, scale, trace if i == 0 else None).running()) for i in range(SITES)]
        children.extend(service(stack, binary, root, i, mode) for i in range(SITES))
        deadline = CLOCK() + 120
        while not all(relay.ready for relay in relays):
            require(CLOCK() < deadline, "cold load timed out")
            for child in children:
                child.check_running("cold load")
            for relay in relays:
                relay.check()
            time.sleep(.1)
        start = CLOCK() + 30 / scale
        for relay in relays:
            relay.start = start
        worker = Path(__file__).with_name("workload.py").resolve()
        participants = [launch(stack, root, role, str(cpu), sys.executable, "-B", worker, role,
                               str(start), str(scale)) for role, cpu in (("reader", 6), ("traffic", 7))]
        result = measure(children, relays, start, scale)
        for process in participants:
            require(process.wait(15) == 0, "load or reader failed")
        for relay in relays:
            relay.stop.set()
            relay.check()
        for process in children:
            process.terminate()
        for process in children:
            require(process.wait(15) == 128 + signal.SIGTERM, "unclean Waterwall shutdown")
        return report(result, relays, root)


def summary(results):
    def combined(sample):
        stages = sample["stages"]
        wire = cpu = 0
        for (start, name, _), (stop, _, _) in zip(STAGES, STAGES[1:]):
            item = stages[name]
            wire += item["link"]["wire"]
            cpu += (item["cpu_server"] + sum(item["cpu_locations"])) * (stop - start)
        return wire, cpu

    ratios = []
    for first, second in zip(results[::2], results[1::2]):
        raw, brotli = sorted((first, second), key=lambda r: r["mode"] == "brotli")
        require(raw["upload"] == brotli["upload"], "unequal workloads")
        a, b = combined(raw), combined(brotli)
        delays = [max(brotli["stages"][stage][key]["p99"] - raw["stages"][stage][key]["p99"]
                      for stage in PEAK) for key in ("live_spacing_ms", "client_interval_ms")]
        ratios.append([round(100 * (1 - b[0] / a[0]), 3), round(100 * (b[1] / a[1] - 1), 3),
                       *(round(delay, 3) for delay in delays)])
    peaks = [run["stages"]["drain"]["peak_kib"] for run in results]
    return {"pair_metrics": ["byte_reduction_pct", "cpu_increase_pct", "extra_live_p99_spacing_ms",
                             "extra_client_p99_interval_ms"],
            "pairs": ratios, "medians": list(map(statistics.median, zip(*ratios))),
            "max_aggregate_kib": max(map(sum, peaks)), "max_process_kib": max(map(max, peaks)),
            "max_peak_spacing_ms": max(s["stages"][stage][role + "_spacing_ms"]["p99"]
                                        for s in results for stage in PEAK for role in ROLES)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--check", action="store_true", help="functional rehearsal without decision samples")
    args = parser.parse_args()
    require_private_network()
    install_termination_handler()
    build = args.build.resolve(strict=True)
    require(resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 32768, "need 32768 file descriptors")
    require(os.sched_getaffinity(0) >= set(range(8)), "need CPUs 0 through 7")
    available = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                     if line.startswith("MemAvailable:"))
    require(available >= 12 * 2**20, "need 12 GiB available memory")
    os.sched_setaffinity(0, {5})
    if args.check:
        run(build, "none", None, 5)
        print("Functional rehearsal complete")
        return
    monitor_decoder()
    screen = (build / "tests/benchmarks/Release/authentication_brotli_screen").resolve(strict=True)
    outcome = RunDirectory("authentication-results-", parent=build)
    root = outcome.create()
    samples = []
    try:
        for index, mode in enumerate(["none", "brotli", "brotli", "none"] * 2 + ["none", "brotli"]):
            require(shutil.disk_usage(build).free >= 5 * 2**30, "disk budget")
            print(f"Starting sample {index + 1}/10 ({mode})", flush=True)
            if index == 0:
                with (root / "trace").open("w+b") as trace:
                    result = run(build, mode, trace, 1)
                    trace.seek(0)
                    with (root / "screen.csv").open("wb") as file:
                        subprocess.run([screen], stdin=trace, stdout=file, timeout=120, check=True)
                (root / "trace").unlink()
            else:
                result = run(build, mode, None, 1)
            samples.append({"mode": mode, **result})
            (root / f"sample-{index + 1}.json").write_text(json.dumps(samples[-1], indent=2))
        comparison = summary(samples)
        (root / "summary.json").write_text(json.dumps(comparison, indent=2))
        print(json.dumps(comparison))
    except BaseException:
        outcome.finish(1)
        raise
    outcome.finish(0, keep_success=True)


if __name__ == "__main__":
    main()
