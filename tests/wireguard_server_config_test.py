"""Verify WireGuardServer startup refusals without requiring WireGuardClient.

Each case changes one server field from a working roundtrip. Native endpoint
and lifecycle fixtures check the constructor and rollback.
"""
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR", str(TESTS / "support" / "python")))
from wwtest.config import core_config
from wwtest.process import install_termination_handler
from wwtest.run_directory import RunDirectory
from wwtest.startup import check_startup


def run(binary, variant):
    connection = variant == "connection_missing_auth"
    case = TESTS / "cases" / ("wireguard_auth_udp_loopback" if connection else "wireguard_udpconnector_packet_roundtrip")
    source = json.loads((case / "config.json").read_text())["nodes"]
    settings, = (node["settings"] for node in source if node["type"] == "WireGuardServer")
    # All node types are loaded before construction. Keep the datagram input
    # and a named output, without pulling in the roundtrip's carrier stack.
    nodes = [
        {"name": "input", "type": "TesterClient", "next": "server",
         "settings": {"dest-context": {"protocol": "udp"}}},
        {"name": "server", "type": "WireGuardServer", "settings": settings, "next": "sink"},
        {"name": "sink", "type": "BlackHole", "settings": {"mode": "passive"}},
    ]
    if connection:
        # Keep the named authority available so a missing node cannot explain rejection.
        auth, = (node for node in source if node["name"] == settings["auth-client-node-name"])
        nodes.extend([{**auth, "next": "auth-sink"},
                      {"name": "auth-sink", "type": "BlackHole", "settings": {"mode": "passive"}}])
        del settings["auth-client-node-name"]
    elif variant == "server_missing_mode":
        del settings["mode"]
    elif variant == "server_bad_mode":
        settings["mode"] = "unknown"
    elif variant == "packet_overlapping_ranges":
        # The second peer's new prefix contains the first peer's 10.44.0.1/32.
        settings["peers"][1]["allowedips"] = "10.44.0.0/24"
    else:
        raise ValueError(f"unknown WireGuardServer variant {variant}")

    with RunDirectory("waterwall-wireguard-" + variant + "-") as root:
        workers = int((case / "workers.txt").read_text())
        (root / "core.json").write_text(json.dumps(core_config(workers=workers, splice=True)))
        (root / "config.json").write_text(json.dumps({"name": "wireguard_" + variant, "nodes": nodes}))
        check_startup([binary], root, variant, timeout=10, shutdown_timeout=10, error="WireGuardServer: invalid")


if __name__ == "__main__":
    install_termination_handler()
    run(str(Path(sys.argv[1]).resolve()), sys.argv[2])
