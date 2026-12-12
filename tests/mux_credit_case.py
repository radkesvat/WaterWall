"""Run a paired Credit Mux fixture in a private input copy.

CTest waterwall.mux_credit_* uses the same isolated shell runners, probes, worker
counts and success criteria as the corresponding Reactive Mux cases.
"""

import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS / "support" / "python"))
from wwtest.run_directory import RunDirectory


def main():
    bash, runner, binary, case, seconds, *refusal = sys.argv[1:]
    with RunDirectory("waterwall-mux-credit-") as root:
        # The runner mirrors this tree and resolves Python support from it.
        (root / "support").symlink_to(TESTS / "support", target_is_directory=True)
        target = root / "cases" / case
        shutil.copytree(TESTS / "cases" / case, target)
        path = target / "config.json"
        config = json.loads(path.read_text())
        endpoints = {}
        for node in config["nodes"]:
            if node["type"] not in ("MuxClient", "MuxServer"):
                continue
            settings = node.setdefault("settings", {})
            endpoints[node["type"]] = settings
            settings["flow-control"] = "credit"
            if case == "mux_parent_buffer_limit_roundtrip":
                # Both receivers need finite space for K floors, packed queues
                # and one whole first-frame reconstruction.
                settings.update({"max-children": 8, "child-buffer-limit": 3 << 20,
                                 "parent-buffer-limit": 16 << 20})
            elif case == "mux_parent_pressure_probe":
                settings["child-buffer-limit"] = 3 << 20
        if endpoints.keys() != {"MuxClient", "MuxServer"}:
            raise AssertionError(f"{case} must contain both Mux endpoints")
        command = [bash, str(TESTS / runner), binary, str(target), seconds]
        if refusal:
            endpoint, setting, value, diagnostic = refusal
            endpoints[endpoint][setting] = json.loads(value)
            command.insert(1, str(TESTS / "run_waterwall_expected_failure_case.sh"))
            command.append(diagnostic)
        elif runner == "run_waterwall_probe_case.sh":
            command.append(sys.executable)
        path.write_text(json.dumps(config, indent=2) + "\n")
        result = subprocess.run(command)
        if result.returncode:
            raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
