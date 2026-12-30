#!/usr/bin/env python3
"""waterwall.http_proxy_open_failures. Exercise the real resolver and selected
TCP route in a private Linux namespace. Native tests cover grant lifetimes."""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import signal
import socket
import struct
import sys
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from domainresolver_transport_integration import DnsFixture, HOST, NATIVE, connector, node
from probe import Origin, Wire, expect_bad_gateway, local_auth
from wwtest import require
from wwtest.config import core_config
from wwtest.linux_commands import require_private_network
from wwtest.process import Process, install_termination_handler
from wwtest.run_directory import RunDirectory
from wwtest.sockets import connect_when_ready


def configure(root, ports, sentinel):
    nodes = []
    if "tracked" in ports:
        nodes = [n for n in json.loads((HERE / "config.json").read_text())["nodes"]
                 if n["name"] in ("auth-client", "auth-db")]
        shutil.copyfile(HERE / "users.json", root / "users.json")
    for route, port in ports.items():
        out = connector(route + "-out", "TcpConnector")
        # A delayed A record makes the source family incompatible. A numeric
        # IPv6 destination instead reaches connect() on this very same route.
        out["settings"].update({"source-ip": "::1", "dns-behaviour": {"resolve": True, "strategy": "only-ipv4"}})
        nodes.append(out)
        entry = out["name"]
        if route in ("metadata", "payload", "tracked"):
            rule = {"source-port": port} if route == "metadata" else {"protocol": "http1"}
            nodes.append(node(route + "-router", "Router", {"rules": [{**rule, "target": entry}]}, route + "-miss"))
            nodes.append(node(route + "-miss", "TcpConnector", {"address": HOST, "port": sentinel}))
            entry = route + "-router"
        elif route in ("pause", "drop"):
            nodes.append(node(route + "-limit", "SpeedLimit",
                              {"kilo-bytes-per-sec": 64, "limit-mode": "per-line", "work-mode": route}, entry))
            entry = route + "-limit"
        auth = {"auth-client-node-name": "auth-client"} if route == "tracked" else {"no-auth": True}
        nodes.append(node(route + "-proxy", "HttpProxyServer", auth, entry))
        nodes.append(node(route + "-in", "TcpListener", {"address": HOST, "port": port}, route + "-proxy"))
    core = core_config(workers=1)
    core["dns"] = {"servers": [f"{HOST}:{NATIVE}"], "lookups": "b", "query-cache-max-ttl": 0,
                   "timeout-ms": 1000, "tries": 1}
    (root / "core.json").write_text(json.dumps(core))
    (root / "config.json").write_text(json.dumps({"name": "proxy-open", "nodes": nodes}))


def exchange(process, ports, route, authority, expected=502, user=b"user:pass"):
    credentials = local_auth(user) if route == "tracked" else b""
    with connect_when_ready(process, (HOST, ports[route]), deadline=time.monotonic() + 8,
                            failure=lambda: AssertionError("proxy exited during startup")) as peer:
        wire = Wire(peer)
        peer.sendall(f"GET http://{authority}/open HTTP/1.1\r\nHost: a\r\n".encode() + credentials + b"\r\n")
        if expected == 502:
            expect_bad_gateway(wire, f"{route} to {authority}")
        elif expected is None:
            wire.expect_eof()
        else:
            require(wire.final_response()[0] == expected, "the failed grant did not consume quota")


def check_resets(port, origin):
    # Let the same destination accept the request before resetting the socket.
    # Wait for each prefix at the client so the reset cannot race its delivery.
    origin.listen()
    origin.settimeout(4)
    for status in (None, 103, 200):
        with socket.create_connection((HOST, port), timeout=4) as client:
            wire = Wire(client)
            client.sendall(f"GET http://[::1]:{origin.getsockname()[1]}/open HTTP/1.1\r\nHost: a\r\n\r\n".encode())
            with origin.accept()[0] as peer:
                require(Wire(peer).headers()[0] == b"GET /open HTTP/1.1", "missing forwarded request")
                if status == 103:
                    peer.sendall(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                    require(wire.response()[0] == 103)
                elif status == 200:
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nx")
                    require(wire.headers()[0].startswith(b"HTTP/1.1 200 ") and wire.exact(1) == b"x")
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            wire.expect_eof()


def main():
    require_private_network()
    install_termination_handler()
    routes = ["direct", "metadata", "payload"]
    if "--speed-limit" in sys.argv:
        routes.extend(("pause", "drop"))
    if "--tracked" in sys.argv:
        routes.append("tracked")
    ports = {route: 29110 + i for i, route in enumerate(routes)}
    with RunDirectory("ww-http-proxy-open-") as root, ExitStack() as stack:
        dns = DnsFixture(stack, HOST, NATIVE, spoof=False)
        sentinel = Origin()
        stack.callback(sentinel.close)
        refused = stack.enter_context(socket.socket(socket.AF_INET6))
        refused.bind(("::1", 0))
        configure(root, ports, sentinel.port)
        with Process([sys.argv[1]], cwd=root, log_path=root / "stdout.log", cleanup_signal=signal.SIGTERM) as process:
            # Only the payload-based Router has to forward the request header
            # into a waiting DNS gate before the connector rejects the source.
            for lookups, route in enumerate((r for r in routes if r != "drop"), 1):
                exchange(process, ports, route, f"slow.test.:{sentinel.port}")
                require(dns.names.get(("slow.test", "udp")) == lookups, f"{route} skipped the delayed lookup")
            exchange(process, ports, "payload", f"absent.test.:{sentinel.port}")
            require(dns.names.get(("absent.test", "udp")) == 1, "missing DNS rejection")
            if "tracked" in ports:
                # The Router opens the numeric route in the quota-crossing
                # grant itself. Its synchronous setup rejection must lose to Abort.
                for expected in (None, 407):
                    exchange(process, ports, "tracked", f"{HOST}:{sentinel.port}", expected, user=b"quota:pass")
            for route in routes:
                exchange(process, ports, route, f"[::1]:{refused.getsockname()[1]}",
                         expected=None if route == "drop" else 502)
            check_resets(ports["direct"], refused)
            process.send_signal(signal.SIGTERM)
            require(process.wait(timeout=8) == 128 + signal.SIGTERM, "proxy shutdown failed")
            require(not sentinel.connections, "unexpected origin connection or Router fallback")


if __name__ == "__main__":
    main()
