#!/usr/bin/env python3
"""Exercise pool-size and known context-dependent placement validation using
the real runtime. Every configuration uses private loopback endpoints.
CTest: waterwall.preconnect_config.
"""

import json
import os
from pathlib import Path
import signal
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest.config import core_config, STARTED_MARKER
from wwtest.process import Process, install_termination_handler
from wwtest.run_directory import RunDirectory


def node(name, kind, settings, next_name=None):
    value = {"name": name, "type": kind, "settings": settings}
    if next_name is not None:
        value["next"] = next_name
    return value


def connector(name="out", **settings):
    return node(name, "TcpConnector", settings or {"address": "127.0.0.1", "port": 27119})


def run_case(binary, name, pool_settings, suffix, diagnostic=None):
    nodes = [
        node("in", "TcpListener", {"address": "127.0.0.1", "port": 27118}, "pool"),
        node("pool", "PreConnectClient", pool_settings, suffix[0]["name"]),
        *suffix,
    ]
    with RunDirectory("waterwall-preconnect-config-" + name + "-") as root:
        (root / "core.json").write_text(json.dumps(core_config()))
        (root / "config.json").write_text(json.dumps({"name": name, "nodes": nodes}))
        output_path = root / "stdout.log"
        with Process([str(binary)], cwd=root, log_path=output_path) as process:
            deadline = time.monotonic() + 8
            while process.poll() is None and time.monotonic() < deadline:
                output = output_path.read_text(errors="replace")
                if STARTED_MARKER in output:
                    assert diagnostic is None, f"{name}: incompatible configuration reached startup"
                    process.send_signal(signal.SIGTERM)
                    assert process.wait(timeout=10) == 128 + signal.SIGTERM, name
                    return
                time.sleep(0.01)
            output = output_path.read_text(errors="replace")
            assert diagnostic is not None, f"{name}: valid configuration failed startup\n{output}"
            assert process.poll() is not None, f"{name}: invalid configuration did not exit"
            assert process.returncode > 0, f"{name}: invalid configuration succeeded or crashed\n{output}"
            assert diagnostic in output, f"{name}: missing diagnostic {diagnostic!r}\n{output}"
            assert "PreConnectClient" in output, f"{name}: wrong validation path\n{output}"


def main():
    binary = Path(sys.argv[1]).resolve()
    for value in (1, 4, 64):
        run_case(binary, f"minimum-{value}", {"minimum-unused": value}, [connector()])
    for value in (0, 65, 2147483647):
        run_case(binary, f"invalid-{value}", {"minimum-unused": value}, [connector()],
                 "settings.minimum-unused")
    fixed = {"address": "127.0.0.1", "port": 27119}
    for key, value in (("address", "dest_context->address"),
                       ("address", "src_context->address"),
                       ("port", "dest_context->port"),
                       ("port", "src_context->port")):
        run_case(binary, "dynamic-" + value, {}, [connector(**{**fixed, key: value})],
                 "incompatible upstream node out (TcpConnector)")
    run_case(binary, "dynamic-with-unused-alias", {}, [
        connector(address="dest_context->address", port=27119, **{"target-address": "127.0.0.1"})
    ], "incompatible upstream node out (TcpConnector)")
    weighted = {**fixed, "weight": 1}
    run_case(binary, "fixed-weighted", {}, [connector(addresses=[weighted, {**weighted, "port": 27120}])])
    run_case(binary, "dynamic-weighted", {}, [
        connector(addresses=[weighted, {**weighted, "port": "dest_context->port"}])
    ], "incompatible upstream node out (TcpConnector)")
    if "--router" in sys.argv:
        run_case(binary, "source-routing", {}, [
            node("route", "Router", {"rules": [{"source-ips": "127.0.0.1", "target": "other"}]}, "out"),
            connector(), connector("other", address="127.0.0.1", port=27120),
        ], "incompatible upstream node route (Router)")
    if "--ctp" in sys.argv:
        settings = {"source-ipv4": "10.90.0.1", "target-address": "10.90.0.2",
                    "port": 9001, "mtu": 1500,
                    "dns-behaviour": {"resolve": True, "strategy": "only-ipv4"}}
        def suffix(ctp_settings):
            return [node("ctp", "ConnectionToPackets", ctp_settings, "ptc"),
                    node("ptc", "PacketsToConnection", {}, "out"), connector()]
        run_case(binary, "fixed-ctp", {}, suffix(settings))
        run_case(binary, "implicit-ctp-address", {},
                 suffix({k: v for k, v in settings.items() if k != "target-address"}),
                 "incompatible upstream node ctp (ConnectionToPackets)")
        run_case(binary, "dynamic-ctp-port", {}, suffix({**settings, "port": "dest_context->port"}),
                 "incompatible upstream node ctp (ConnectionToPackets)")
    print("PreConnectClient pool size and context-dependent placement cases passed")


if __name__ == "__main__":
    install_termination_handler()
    main()
