#!/usr/bin/env python3
"""Exercise pool-size and known context-dependent placement validation using
the real runtime. Every configuration uses private loopback endpoints.
CTest: waterwall.preconnect_config.
"""

import json
import os
from pathlib import Path
import signal
import socket
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest import require
from wwtest.config import core_config
from wwtest.fixtures.http_proxy import header
from wwtest.process import Process, install_termination_handler
from wwtest.run_directory import RunDirectory
from wwtest.sockets import configure_listener, connect_when_ready, exact
from wwtest.startup import check_startup


def node(name, kind, settings, next_name=None):
    value = {"name": name, "type": kind, "settings": settings}
    if next_name is not None:
        value["next"] = next_name
    return value


def connector(name="out", **settings):
    return node(name, "TcpConnector", settings or {"address": "127.0.0.1", "port": 27119})


def run_case(binary, name, pool_settings, suffix, diagnostic=None, *, before_pool=()):
    nodes = [
        node("in", "TcpListener", {"address": "127.0.0.1", "port": 27118},
             before_pool[0]["name"] if before_pool else "pool"),
        *before_pool,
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


def check_proxy_client(binary, kind):
    settings = {"address": "127.0.0.1", "port": 443, "protocol": "tcp"}
    if kind == "TrojanClient":
        settings["password"] = "test"
    if kind in ("VlessClient", "VmessClient"):
        settings["uuid"] = "5783a3e7-e373-51cd-8642-c83782b807c5"

    def proxy(**overrides):
        return node("proxy", kind, {**settings, **overrides}, "out")

    diagnostic = f"incompatible upstream node proxy ({kind})"
    run_case(binary, kind + "-fixed", {}, [proxy(), connector()])
    run_case(binary, kind + "-address", {}, [proxy(address="dest_context->address"), connector()], diagnostic)
    run_case(binary, kind + "-port", {}, [proxy(port="dest_context->port"), connector()], diagnostic)
    run_case(binary, kind + "-udp-only", {}, [proxy(protocol="udp"), connector()], diagnostic)

    # A direct TCP proxy publishes its target on the borrowed line. A UDP
    # association starts a fresh TCP carrier or control line without it.
    inherited = connector(address="dest_context->address", port="dest_context->port")
    for resolve in (False, True):
        direct = proxy(**{"dns-behaviour": {"resolve": resolve}})
        run_case(binary, f"{kind}-direct-{resolve}", {}, [direct, inherited])
    if "--udp-carrier" not in sys.argv:
        return
    # SOCKS also needs the same next node to accept the pinned UDP relay.
    output = "TcpUdpConnector" if kind == "Socks5Client" else "TcpConnector"
    if output == "TcpUdpConnector" and "--tcp-udp-connector" not in sys.argv:
        return
    header_node = node("header", "HeaderServer", {"override": 443}, "kcp")
    kcp = node("kcp", "KcpClient", {}, "proxy")
    for protocol in ("udp", "dest_context->protocol"):
        path = [header_node, kcp, proxy(protocol=protocol, port="dest_context->port")]
        fixed = node("out", output, {"address": "127.0.0.1", "port": 27119})
        missing = node("out", output, {"address": "127.0.0.1", "port": "dest_context->port"})
        run_case(binary, f"{kind}-control-{protocol}", {}, [*path, fixed])
        run_case(binary, f"{kind}-fresh-{protocol}", {}, [*path, missing],
                 f"incompatible upstream node out ({output})")


def check_udp_carrier(binary):
    header_node = node("header", "HeaderServer", {"override": 443}, "kcp")
    kcp = node("kcp", "KcpClient", {}, "out")
    diagnostic = "incompatible upstream node out (UdpConnector)"
    fixed = {"address": "127.0.0.1", "port": "random(27119,27120)"}
    inherited = {**fixed, "port": "dest_context->port"}
    weighted = {"addresses": [{**fixed, "weight": 1}, {**inherited, "weight": 1}]}
    run_case(binary, "udp-random", {}, [kcp, node("out", "UdpConnector", fixed)])
    run_case(binary, "udp-missing-port", {}, [kcp, node("out", "UdpConnector", weighted)], diagnostic)
    run_case(binary, "udp-provided-port", {}, [header_node, kcp, node("out", "UdpConnector", weighted)])
    source = {**fixed, "port": "src_context->port"}
    run_case(binary, "udp-needs-source", {}, [header_node, kcp, node("out", "UdpConnector", source)], diagnostic)


def check_proxy_spare(binary, resolve):
    host = "127.0.0.1"
    with RunDirectory("waterwall-preconnect-proxy-") as root, socket.socket() as proxy:
        configure_listener(proxy, (host, 0), timeout=8)
        proxy_port = proxy.getsockname()[1]
        # With local DNS the origin is written to the spare. Point the loopback
        # origin at the test socket so the connector can inherit both fields.
        origin_port = proxy_port if resolve else 443
        wait = resolve and "--first-byte" in sys.argv
        nodes = [
            node("in", "TcpListener", {"address": host, "port": 27118}, "pool"),
            node("pool", "PreConnectClient", {"minimum-unused": 1}, "header"),
            node("header", "HeaderServer", {"override": origin_port}, "proxy"),
            node("proxy", "HttpProxyClient", {"mode": "connect", "target-address": host,
                                              "port": "dest_context->port", "dns-behaviour": {"resolve": resolve}},
                 "wait" if wait else "out"),
        ]
        if wait:
            # The CONNECT request itself must open this first-byte gate.
            nodes.append(node("wait", "PreConnectServer", {}, "out"))
        nodes.append(connector(address="dest_context->address" if resolve else host,
                               port="dest_context->port" if resolve else proxy_port, fastopen=False))
        (root / "core.json").write_text(json.dumps(core_config(workers=1)))
        (root / "config.json").write_text(json.dumps({"name": "proxy-spare", "nodes": nodes}))
        with Process([binary], cwd=root, log_path=root / "stdout.log", cleanup_signal=signal.SIGTERM) as process:
            # Only the connection established before the first application can answer.
            # A direct pool miss or a later refill gets no proxy response.
            with proxy.accept()[0] as spare:
                spare.settimeout(8)
                request = header(spare)
                require(request.startswith(f"CONNECT {host}:{origin_port} HTTP/1.1\r\n".encode()), request)
                spare.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                with connect_when_ready(process, (host, 27118), deadline=time.monotonic() + 8, timeout=8,
                                        failure=lambda: AssertionError("proxy-spare exited during startup")) as client:
                    payload = b"preconnected"
                    client.sendall(payload)
                    received = exact(spare, len(payload))
                    require(received == payload, "the spare received the wrong application bytes")
                    spare.sendall(received)
                    require(exact(client, len(payload)) == payload, "the spare did not return the echo")
            process.send_signal(signal.SIGTERM)
            require(process.wait(timeout=10) == 128 + signal.SIGTERM, "unexpected proxy-spare shutdown status")


def check_proxy_placement(binary):
    diagnostic = "incompatible upstream node proxy (HttpProxyClient)"
    before = node("header", "HeaderServer", {"override": 443}, "pool")
    after = node("header", "HeaderServer", {"override": 443}, "proxy")
    for resolve in (False, True):
        fixed = {"target-address": "127.0.0.1", "port": 443, "dns-behaviour": {"resolve": resolve}}

        def suffix(**overrides):
            return [node("proxy", "HttpProxyClient", {**fixed, **overrides}, "out"), connector()]

        name = f"proxy-dns-{resolve}"
        dynamic = suffix(port="dest_context->port")
        run_case(binary, name + "-fixed", {}, suffix(), before_pool=[before])
        run_case(binary, name + "-published-origin", {},
                 [suffix()[0], connector(address="dest_context->address", port="dest_context->port")],
                 None if resolve else "incompatible upstream node out (TcpConnector)")
        run_case(binary, name + "-missing-port", {}, dynamic, diagnostic, before_pool=[before])
        run_case(binary, name + "-provided-port", {}, [after, *dynamic])
        run_case(binary, name + "-missing-address", {},
                 [after, *suffix(**{"target-address": "dest_context->address"})], diagnostic)
        if "--speed-limit" in sys.argv:
            limit = node("limit", "SpeedLimit",
                         {"limit-mode": "per-line", "work-mode": "pause", "bytes-per-sec": 4096}, "proxy")
            run_case(binary, name + "-via-limit", {}, [limit, *dynamic], diagnostic)
            run_case(binary, name + "-provided-via-limit", {}, [{**after, "next": "limit"}, limit, *dynamic])

        if "--http-carrier" in sys.argv:
            # Both modes open new lines. Only the HTTP/2 carrier inherits the destination.
            http = {"host": "127.0.0.1", "path": "/", "scheme": "http", "port": 80, "method": "POST"}
            carrier = node("http", "HttpClient", {**http, "http-version": "2", "stay-alive": True}, "proxy")
            split = node("http", "HttpClient", {**http, "http-version": "1.1", "http1-mode": "split"}, "proxy")
            supplier = {**after, "next": "http"}
            run_case(binary, name + "-carrier-missing-port", {}, [carrier, *dynamic], diagnostic)
            run_case(binary, name + "-split-missing-port", {}, [supplier, split, *dynamic], diagnostic)
            run_case(binary, name + "-carrier-provided-port", {}, [supplier, carrier, *dynamic])

    waiting = node("header", "HeaderServer", {"override": "dest_context->port"}, "out")
    run_case(binary, "header-needs-payload", {}, [waiting, connector()],
             "incompatible upstream node header (HeaderServer)")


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
    if "--resolver" in sys.argv:
        run_case(binary, "resolver-missing-address", {}, [
            node("dns", "DomainResolver", {}, "out"), connector()
        ], "incompatible upstream node dns (DomainResolver)")
        run_case(binary, "resolver-disabled", {}, [
            node("dns", "DomainResolver", {"resolve": False}, "out"), connector()
        ])
    if "--half-duplex" in sys.argv:
        split = node("split", "HalfDuplexClient", {"upload": "up", "download": "down"})
        run_case(binary, "split-fixed", {}, [split, connector("down"), connector("up")])
        run_case(binary, "split-upload", {}, [
            split, connector("down"), connector("up", address="127.0.0.1", port="dest_context->port")
        ], "incompatible upstream node up (TcpConnector)")
    if "--first-byte" in sys.argv:
        waiting = [node("wait", "PreConnectServer", {}, "out"), connector()]
        run_case(binary, "first-byte", {}, waiting, "incompatible upstream node wait (PreConnectServer)")
        for mode in sys.argv[2:]:
            if mode.startswith("--opener="):
                kind = mode.split("=", 1)[1]
                settings = {"MuxClient": {"mode": "fixed-connections-count", "per-worker-connections-count": 1},
                            "ConnectionStripeClient": {"connections": 2}}.get(kind, {})
                run_case(binary, "first-byte-" + kind, {}, [node("open", kind, settings, "wait"), *waiting])
    for mode in sys.argv[2:]:
        if mode.startswith("--proxy="):
            check_proxy_client(binary, mode.split("=", 1)[1])
    if "--http-proxy" in sys.argv:
        check_proxy_placement(binary)
        for resolve in (False, True):
            check_proxy_spare(binary, resolve)
    if "--udp-carrier" in sys.argv:
        check_udp_carrier(binary)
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
