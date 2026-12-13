#!/usr/bin/env python3
"""Exercise pool-size and known context-dependent placement validation using
the real runtime. Every configuration uses private loopback endpoints.
CTest: waterwall.preconnect_config.
"""

import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest import require
from wwtest.config import core_config
from wwtest.process import install_termination_handler
from wwtest.run_directory import RunDirectory
from wwtest.startup import check_startup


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
        output = check_startup([binary], root, name, timeout=8, shutdown_timeout=10, error=diagnostic)
        if diagnostic is not None:
            require("PreConnectClient" in output, f"{name}: wrong validation path")


def check_connector(binary, kind):
    fixed = {"address": "127.0.0.1", "port": 27119}
    diagnostic = f"incompatible upstream node out ({kind})"
    run_case(binary, f"{kind}-fixed", {}, [node("out", kind, fixed)])
    for key, value in (("address", "dest_context->address"),
                       ("address", "src_context->address"),
                       ("port", "dest_context->port"),
                       ("port", "src_context->port")):
        run_case(binary, f"{kind}-{value}", {}, [node("out", kind, {**fixed, key: value})], diagnostic)
    run_case(binary, f"{kind}-unused-alias", {}, [
        node("out", kind, {**fixed, "address": "dest_context->address", "target-address": "127.0.0.1"})
    ], diagnostic)
    weighted = {**fixed, "weight": 1}
    run_case(binary, f"{kind}-fixed-weighted", {}, [
        node("out", kind, {"addresses": [weighted, {**weighted, "port": 27120}]})
    ])
    for key in ("addresses", "adresses", "destinations"):
        run_case(binary, f"{kind}-dynamic-{key}", {}, [
            node("out", kind, {key: [weighted, {**weighted, "port": "dest_context->port"}]})
        ], diagnostic)


def check_header_client(binary):
    def suffix(data, **options):
        return [node("header", "HeaderClient", {"data": data, **options}, "out"), connector()]

    for data in (27118, "dest_context->protocol", "line->dest_ctx->protocol"):
        run_case(binary, f"header-{data}", {}, suffix(data))
    run_case(binary, "header-fixed-mark", {}, suffix("line-mark", mark="0" * 32))
    diagnostic = "incompatible upstream node header (HeaderClient)"
    for data in ("src_context->port", "line->src_ctx->port", "src_context->protocol",
                 "line->src_ctx->protocol", "line-mark"):
        run_case(binary, f"header-{data}", {}, suffix(data), diagnostic)
    for data in ("proxy-protocol", "proxy-protocol-v1", "proxy-protocol-v2"):
        run_case(binary, f"header-{data}", {}, suffix(data, **{"frontend-ipv4": "127.0.0.1"}), diagnostic)


def main():
    binary = Path(sys.argv[1]).resolve()
    for value in (1, 4, 64):
        run_case(binary, f"minimum-{value}", {"minimum-unused": value}, [connector()])
    for value in (0, 65, 2147483647):
        run_case(binary, f"invalid-{value}", {"minimum-unused": value}, [connector()],
                 "settings.minimum-unused")
    check_connector(binary, "TcpConnector")
    if "--tcp-udp-connector" in sys.argv:
        check_connector(binary, "TcpUdpConnector")
    if "--header-client" in sys.argv:
        check_header_client(binary)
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
