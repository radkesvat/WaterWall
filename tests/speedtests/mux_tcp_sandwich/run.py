#!/usr/bin/env python3
"""Run one isolated, verified Mux direct or TCP comparison. See the adjacent README."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parents[1] / "support" / "python"))
from wwtest.config import core_config
from wwtest.linux_commands import require_private_network
from wwtest.process import Process, install_termination_handler
from wwtest.run_directory import RunDirectory


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--flow-control", choices=("reactive", "credit"))
    parser.add_argument("--version", type=int, choices=(1, 2), help="select via wire-version for compatibility")
    parser.add_argument("--adaptive-window", action="store_true", help="enable adaptive Credit Mux sending on both ends")
    parser.add_argument("--topology", choices=("direct", "tcp"), default="tcp")
    parser.add_argument("--parent-rx", choices=("fixed", "autotune"), default="fixed")
    parser.add_argument("--direction", choices=("upload", "download", "both"), default="download")
    parser.add_argument("--streams", type=int, choices=(1, 4), default=1)
    parser.add_argument("--splice", choices=("on", "off"), default="on")
    parser.add_argument("--threshold", choices=("production", "reduced"), default="production")
    parser.add_argument("--rtt-ms", type=int, choices=(0, 50, 100, 200), default=0)
    duration = parser.add_mutually_exclusive_group()
    duration.add_argument("--smoke", action="store_true", help="2 s correctness check only")
    duration.add_argument("--seconds", type=int, default=180, help="measured seconds after 5 s warmup (default 180)")
    args = parser.parse_args()
    if args.smoke:
        args.seconds = 2
    elif not 1 <= args.seconds <= (2**31 - 1 - 35000) // 1000:
        parser.error("--seconds must be positive and fit SpeedTestClient's timeout with warmup")
    if args.flow_control is None and args.version is None:
        parser.error("select --flow-control reactive or --flow-control credit")
    if args.flow_control is not None:
        args.selector_source = "both" if args.version is not None else "flow-control"
        version = 2 if args.flow_control == "credit" else 1
        if args.version is not None and args.version != version:
            parser.error("--flow-control conflicts with --version")
        args.version = version
    else:
        args.selector_source = "wire-version"
        args.flow_control = "credit" if args.version == 2 else "reactive"
    if args.adaptive_window and args.flow_control != "credit":
        parser.error("--adaptive-window requires Credit Mux")
    if args.topology == "direct" and (args.rtt_ms or args.parent_rx == "autotune"):
        parser.error("carrier delay and socket options require --topology tcp")
    try:
        require_private_network()
    except RuntimeError as error:
        parser.error(str(error))
    return args


def configuration(args):
    source = HERE if args.topology == "tcp" else HERE.parent / "mux_direct_pair"
    config = json.loads((source / "config.json").read_text())
    settings = {node["name"]: node["settings"] for node in config["nodes"]}
    settings["speedtest-client"].update({
        "direction": "bidirectional" if args.direction == "both" else args.direction,
        "connection-count": args.streams,
        "warmup-ms": 250 if args.smoke else 5000,
        "duration-ms": args.seconds * 1000,
    })
    for name in ("mux-client", "mux-server"):
        mux = settings[name]
        if args.selector_source != "wire-version":
            mux["flow-control"] = args.flow_control
        if args.selector_source != "flow-control":
            mux["wire-version"] = args.version
        if args.adaptive_window:
            mux["adaptive-window"] = True
        mux["log-main-line-stats"] = True
        # Match the pressure probe's budgets while keeping client worker pools.
        reduced = args.threshold == "reduced"
        mux.update({
            "max-children": 10000,
            "child-buffer-limit": 128 << 20,
            "parent-buffer-limit": 512 << 20,
            "parent-write-buffer-limit": 512 << 20,
            "parent-write-buffer-pause-threshold": 65536 if reduced else 128 << 20,
            "parent-write-buffer-resume-threshold": 32768 if reduced else 4 << 20,
        })
    if args.parent_rx == "autotune":
        # In a mixed run, vary only the download receiver.
        name = "mux-server-listener" if args.direction == "upload" else "mux-client-to-mux-server"
        settings[name]["large-recv-buffer"] = False
    return config


def delay_carrier(rtt_ms):
    # Unmatched traffic uses band 1. Only the two carrier directions traverse netem.
    commands = [
        "tc qdisc add dev lo root handle 1: prio bands 3 priomap " + "0 " * 16,
        f"tc qdisc add dev lo parent 1:3 handle 30: netem delay {rtt_ms // 2}ms limit 10000",
    ]
    for field in ("sport", "dport"):
        commands.append(f"tc filter add dev lo protocol ip parent 1: prio 1 u32 "
                        f"match ip {field} 27001 0xffff flowid 1:3")
    for command in commands:
        subprocess.run(command.split(), timeout=5, check=True)


def monitor(runtime, args, samples):
    proc = Path("/proc") / str(runtime.child.pid)
    start = time.monotonic()
    paired = False
    peak_rss = peak_fds = 0
    # Read the final CPU ticks before reaping the child. Exclude the ss sampler.
    while not os.waitid(os.P_PID, runtime.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
        elapsed = time.monotonic() - start
        if elapsed > (45 if args.smoke else args.seconds + 50):
            raise TimeoutError("SpeedTestClient did not finish")
        status = (proc / "status").read_text()
        rss = re.search(r"VmHWM:\s+(\d+)", status)
        if rss:
            peak_rss = max(peak_rss, int(rss[1]))
        peak_fds = max(peak_fds, len(list((proc / "fd").iterdir())))
        if args.topology == "tcp":
            data = subprocess.check_output(
                ["ss", "-tinmH", "state", "established", "( sport = :27001 or dport = :27001 )"],
                timeout=3, text=True)
            samples.write(f"\n{elapsed:.3f}s\n{data}")
            paired |= data.count("skmem:") == 2
        time.sleep(0.25)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    if runtime.wait(5) != 0:
        raise RuntimeError(f"Waterwall exited with status {runtime.returncode}")
    if args.topology == "tcp" and not paired:
        raise RuntimeError("no live socket memory sample for both carrier ends")
    return {"cpu_seconds": cpu, "sampled_peak_rss_kib": peak_rss, "sampled_peak_fds": peak_fds}


def delivered(log, args):
    lines = log.splitlines()
    expected = {"flow-control": args.flow_control, "wire-version": str(args.version),
                "selector-source": args.selector_source, "adaptive-window": "yes" if args.adaptive_window else "no"}
    for node in ("MuxClient", "MuxServer"):
        startup = [line for line in lines if f"{node}: flow-control=" in line]
        stats = [line for line in lines if f"{node}: main line stats" in line]
        if len(startup) != 1 or (not args.smoke and not stats):
            raise ValueError(f"missing or ambiguous {node} protocol diagnostics")
        for line in startup + stats:
            fields = dict(re.findall(r"([a-z-]+)=([a-z0-9-]+)", line))
            if not expected.items() <= fields.items():
                raise ValueError(f"unexpected {node} flow control: {line}")
    negotiations = [line for line in lines if "Credit Mux: negotiated slots=" in line]
    if len(negotiations) != (2 if args.flow_control == "credit" else 0):
        raise ValueError("unexpected flow control or parent count")
    if args.adaptive_window and any("adaptive-window=yes" not in line for line in negotiations):
        raise ValueError("both senders must confirm adaptive-window=yes")
    data, = re.findall(r"SpeedTestClient: json-summary (\{[^\n]*?\})", log)
    client = json.loads(data)
    if (not client["success"] or client["failed"] or client["streams"] != args.streams
            or not client["verification_enabled"] or client["lost_packets"] or client["validation_errors"]):
        raise ValueError(f"incomplete SpeedTestClient result: {client}")
    if re.search(r"SpeedTest(?:Server|Client): .*?\b(?:lost|dup|errors)=[1-9]", log):
        raise ValueError("transfer lost, duplicate or invalid packets")
    # Direct Finish can unwind the server before its local summary. Every stream
    # still owes one remote REPORT for each direction, in fixed 32 KiB units.
    for key, peer, disabled in (("sent_bytes", "receiver", "download"),
                                ("received_bytes", "sender", "upload")):
        counts = re.findall(rf"SpeedTestClient: stream (\d+) remote {peer} report .*?packets=(\d+)", log)
        expected = [] if args.direction == disabled else list(range(args.streams))
        if sorted(int(stream) for stream, _ in counts) != expected:
            raise ValueError(f"missing or duplicate remote {peer} report")
        if client[key] != sum(int(count) for _, count in counts) * 32768:
            raise ValueError(f"endpoints disagree on {key}")
        if not all(int(count) for _, count in counts):
            raise ValueError(f"stream made no progress on {key}")
    return client["sent_bytes"], client["received_bytes"]


def main():
    args = options()
    with RunDirectory("waterwall-mux-comparison-") as root:
        core = core_config(loglevel="INFO", splice=args.splice == "on", **{"tcp-tune": False})
        (root / "core.json").write_text(json.dumps(core, indent=2))
        (root / "config.json").write_text(json.dumps(configuration(args), indent=2))
        settings = {key: (Path("/proc/sys/net/ipv4") / key).read_text().strip()
                    for key in ("tcp_rmem", "tcp_wmem", "tcp_moderate_rcvbuf")}
        if args.rtt_ms:
            delay_carrier(args.rtt_ms)
        log = root / "stdout.log"
        with (root / "ss.log").open("w") as samples:
            with Process([args.binary.resolve()], cwd=root, log_path=log) as runtime:
                metrics = monitor(runtime, args, samples)
        upload, download = delivered(log.read_text(errors="replace"), args)
        measured = args.seconds
        total = upload + download
        result = json.dumps({**vars(args), "kernel": os.uname().release, "sysctls": settings,
                             "upload_bytes": upload, "download_bytes": download,
                             "measured_seconds": measured, "mbit_per_sec": total * 8 / measured / 1e6,
                             "cpu_seconds_per_gib": metrics["cpu_seconds"] * 2**30 / total,
                             **metrics}, default=str)
        (root / "summary.json").write_text(result + "\n")
        print(result)


if __name__ == "__main__":
    install_termination_handler()
    main()
