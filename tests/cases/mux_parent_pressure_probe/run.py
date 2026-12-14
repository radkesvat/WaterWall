#!/usr/bin/env python3
"""Select a paired mux pressure case and run it with the private Linux namespace harness."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "support" / "python"))
from wwtest.run_directory import RunDirectory


def main():
    case = Path(__file__).resolve().parent
    tests = case.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=tests.parent / "build/linux/Release/Waterwall")
    parser.add_argument("--flow-control", choices=("reactive", "credit"))
    parser.add_argument("--version", type=int, choices=(1, 2), help="select via wire-version for compatibility")
    parser.add_argument("--adaptive-window", action="store_true", help="enable adaptive Credit Mux sending on both ends")
    parser.add_argument("--parent-rx", choices=("fixed", "autotune"), default="fixed")
    parser.add_argument("--direction", choices=("upload", "download", "both"), default="download")
    parser.add_argument("--splice", choices=("on", "off"), default="on")
    parser.add_argument("--threshold", choices=("production", "reduced"), default="reduced")
    parser.add_argument("--seconds", type=int, default=7)
    parser.add_argument("--stall", type=float, default=5)
    parser.add_argument("--stalls", type=int, default=1)
    parser.add_argument("--children", type=int, default=12)
    parser.add_argument("--hot", type=int, default=4)
    parser.add_argument("--child-limit", type=int, help="override both child-buffer-limit values in bytes")
    args = parser.parse_args()
    if args.flow_control is not None and args.version is not None:
        if (args.flow_control == "credit") != (args.version == 2):
            parser.error("--flow-control conflicts with --version")
    if args.adaptive_window and args.flow_control != "credit" and args.version != 2:
        parser.error("--adaptive-window requires Credit Mux")
    if args.seconds < 6 or not 1 <= args.hot <= args.children or not 0 <= args.stalls <= args.hot:
        parser.error("require at least six seconds and 0 <= stalls <= hot <= children, hot >= 1")
    if not 0 <= args.stall < args.seconds - 1:
        parser.error("allow one second of warmup and time to recover before the end")
    config = json.loads((case / "config.json").read_text())
    for node in config["nodes"]:
        settings = node["settings"]
        if node["type"] in ("MuxClient", "MuxServer"):
            if args.flow_control is not None:
                settings["flow-control"] = args.flow_control
            if args.version is not None:
                settings["wire-version"] = args.version
            if args.adaptive_window:
                settings["adaptive-window"] = True
            if args.child_limit is not None:
                settings["child-buffer-limit"] = args.child_limit
            if args.threshold == "production":
                settings["parent-write-buffer-pause-threshold"] = 128 << 20
                settings["parent-write-buffer-resume-threshold"] = 4 << 20
        elif node["name"] == ("carrier-in" if args.direction == "upload" else "carrier-out"):
            settings["large-recv-buffer"] = args.parent_rx == "fixed"

    env = os.environ.copy()
    for key in ("seconds", "stall", "stalls", "children", "hot", "direction"):
        env["MUX_PRESSURE_" + key.upper()] = str(getattr(args, key))
    env["WATERWALL_TEST_SPLICE"] = "true" if args.splice == "on" else "false"
    with RunDirectory("mux-pressure-") as root:
        path = root / "tests/cases" / case.name
        path.mkdir(parents=True)
        shutil.copyfile(case / "probe.py", path / "probe.py")
        (path / "config.json").write_text(json.dumps(config))
        print(json.dumps(vars(args), default=str), flush=True)
        result = subprocess.run(["bash", tests / "run_in_network_namespace.sh", "bash",
                                 tests / "run_waterwall_probe_case.sh", args.binary, path,
                                 str(args.seconds + 160), sys.executable], env=env)
        if result.returncode:
            raise SystemExit(result.returncode)


if __name__ == "__main__":
    sys.exit(main())
