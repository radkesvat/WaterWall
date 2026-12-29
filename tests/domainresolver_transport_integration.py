#!/usr/bin/env python3
"""Resolver modes against loopback DNS, including TCP fallback and private TLS/VLESS.

Run only through the namespace harness. Core DNS points at an independent counter:
explicit line modes must never use it. This tests the actual runtime and connectors;
native units cover synchronous callback and storage failure paths.
"""
import concurrent.futures
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import signal
import select
import socket
import struct
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest import require
from wwtest.config import core_config
from wwtest.fixtures.http_proxy import header as http_header
from wwtest.linux_commands import require_private_network
from wwtest.process import Process, install_termination_handler
from wwtest.run_directory import RunDirectory
from wwtest.sockets import connect_when_ready, exact

HOST = "127.0.0.1"
DIRECT_SOURCE, VPN_SOURCE, VPN_SERVICE_HOST = "127.0.0.2", "127.0.0.3", "127.0.0.4"
APP, DNS, NATIVE, SERVICE, VPN = 26740, 26741, 26742, 26743, 26744
UUID = "5783a3e7-e373-51cd-8642-c83782b807c5"


def node(name, kind, settings, next_node=None):
    result = {"name": name, "type": kind, "settings": settings}
    if next_node is not None:
        result["next"] = next_node
    return result


def connector(name, kind="TcpUdpConnector"):
    return node(name, kind, {"address": "dest_context->address", "port": "dest_context->port",
                             "fastopen": False, "nodelay": True})


class DnsFixture:
    def __init__(self, stack, host, port, answer=HOST, spoof=True, answers=None):
        self.host, self.port, self.answer = host, port, answer
        self.answers = answers or {}
        self.spoof = spoof
        self.counts = {"udp": 0, "tcp": 0}
        self.names = {}
        self.query_types = {}
        self.sources = {}
        self.tcp_prefixes = []
        self.lock = threading.Lock()
        self.release_abandoned = threading.Event()
        self.release_balance = threading.Event()
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.udp = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        self.tcp = stack.enter_context(socket.socket(family))
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp.bind((host, port))
        self.tcp.bind((host, port))
        self.tcp.listen()
        self.start(self.serve_udp)
        self.start(self.serve_tcp)

    @staticmethod
    def start(callback, *args):
        threading.Thread(target=callback, args=args, daemon=True).start()

    def response(self, query, network, peer):
        position, labels = 12, []
        while query[position]:
            length = query[position]
            labels.append(query[position + 1:position + 1 + length].decode())
            position += length + 1
        name = ".".join(labels)
        question = query[12:position + 5]
        with self.lock:
            self.counts[network] += 1
            count = self.names[name, network] = self.names.get((name, network), 0) + 1
            self.query_types.setdefault(name, set()).add(question[-4:-2])
            self.sources.setdefault((name, network), set()).add(peer[0])
        if name.startswith("pending") or name.startswith("timeout"):
            return None
        if name.startswith("retry") and count == 1:
            return None
        if name.startswith("abandon"):
            self.release_abandoned.wait(timeout=3)
        if name == "tcp-balance.test" and network == "tcp" and not self.release_balance.wait(timeout=5):
            return None
        if name.startswith("slow"):
            time.sleep(.15)
        truncated = network == "udp" and name.startswith("tcp")
        absent = name.startswith("absent")
        is_a = question[-4:-2] == b"\x00\x01"
        answer = (b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" +
                  socket.inet_aton(self.answers.get(name, self.answer))) if is_a and not (truncated or absent) else b""
        flags = 0x8380 if truncated else 0x8183 if absent else 0x8180
        return query[:2] + struct.pack(">HHHHH", flags, 1, bool(answer), 0, 0) + question + answer

    def udp_reply(self, query, peer):
        reply = self.response(query, "udp", peer)
        if reply is None:
            return
        try:
            if b"malformed" in query:
                self.udp.sendto(query[:2] + b"\x81", peer)
                return
            # A matching ID from a different source port must not be admitted.
            if self.spoof and b"wrong-peer" in query:
                family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
                with socket.socket(family, socket.SOCK_DGRAM) as wrong:
                    wrong.bind((self.host, 0))
                    wrong.sendto(reply[:-4] + socket.inet_aton("127.0.0.2"), peer)
                time.sleep(.05)
            self.udp.sendto(reply, peer)
        except OSError:
            pass  # Fixture teardown may close a socket with a delayed answer pending.

    def serve_udp(self):
        while True:
            try:
                query, peer = self.udp.recvfrom(65536)
            except OSError:
                return
            self.start(self.udp_reply, query, peer)

    def tcp_peer(self, peer):
        with peer:
            peer.settimeout(5)
            try:
                while True:
                    prefix = exact(peer, 2)
                    self.tcp_prefixes.append(prefix)
                    length = struct.unpack(">H", prefix)[0]
                    reply = self.response(exact(peer, length), "tcp", peer.getpeername())
                    if reply is not None:
                        wire = struct.pack(">H", len(reply)) + reply
                        # Split the length prefix and DNS body across ordinary reads.
                        for offset in range(0, len(wire), 3):
                            peer.sendall(wire[offset:offset + 3])
                            time.sleep(.001)
            except (AssertionError, OSError, EOFError):
                return

    def serve_tcp(self):
        while True:
            try:
                peer, _ = self.tcp.accept()
            except OSError:
                return
            self.start(self.tcp_peer, peer)


def serve_echo(listener, observed_sources=None):
    def echo(peer):
        with peer:
            try:
                while data := peer.recv(65536):
                    peer.sendall(data)
            except OSError:
                pass
    while True:
        try:
            peer, address = listener.accept()
        except OSError:
            return
        if observed_sources is not None:
            observed_sources.append(address[0])
        DnsFixture.start(echo, peer)


def serve_dns_connect_proxy(listener, observed_headers):
    """An independent CONNECT peer forwards framed DNS only after proxy authentication."""
    def connection(peer):
        with peer:
            peer.settimeout(5)
            try:
                request_header = http_header(peer)
                observed_headers.append(request_header)
                expected = (f"CONNECT {HOST}:{DNS} HTTP/1.1\r\nHost: {HOST}:{DNS}\r\n"
                            "Proxy-Authorization: Basic Zml4dHVyZTpzZWNyZXQ=\r\n\r\n").encode()
                if request_header != expected:
                    return
                with socket.create_connection((HOST, DNS), timeout=5) as upstream:
                    peer.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    while True:
                        prefix = exact(peer, 2)
                        query = exact(peer, struct.unpack(">H", prefix)[0])
                        upstream.sendall(prefix + query)
                        prefix = exact(upstream, 2)
                        reply = exact(upstream, struct.unpack(">H", prefix)[0])
                        peer.sendall(prefix + reply)
            except (AssertionError, OSError):
                return
    while True:
        try:
            peer, _ = listener.accept()
        except OSError:
            return
        DnsFixture.start(connection, peer)


def request(process, name, port=APP, numeric=False):
    peer = connect_when_ready(process, (HOST, port), deadline=time.monotonic() + 8,
                              failure=lambda: AssertionError("resolver runtime exited"))
    try:
        peer.settimeout(8)
        peer.sendall(b"\x05\x01\x00")
        require(exact(peer, 2) == b"\x05\x00")
        address = b"\x01" + socket.inet_aton(name) if numeric else b"\x03" + bytes([len(name.encode())]) + name.encode()
        peer.sendall(b"\x05\x01\x00" + address + struct.pack(">H", SERVICE))
        return peer
    except BaseException:
        peer.close()
        raise


def roundtrip(process, name, port=APP, numeric=False):
    with request(process, name, port, numeric=numeric) as peer:
        complete_roundtrip(peer, name)


def complete_roundtrip(peer, name):
    require(exact(peer, 10)[:2] == b"\x05\x00", f"CONNECT failed for {name}")
    body = (name + "|ordered application data").encode() * 100
    peer.sendall(body)
    require(exact(peer, len(body)) == body, f"echo mismatch for {name}")


def udp_relay(control):
    control.sendall(b"\x05\x01\x00")
    require(exact(control, 2) == b"\x05\x00")
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = exact(control, 10)
    assert reply[:4] == b"\x05\x00\x00\x01", "UDP association failed"
    return (socket.inet_ntoa(reply[4:8]), struct.unpack(">H", reply[8:10])[0])


def fixed_udp_nodes(mode, endpoint):
    """The SOCKS request gives a different endpoint from the one selected during Router replay."""
    policy = {"resolve": True, "mode": mode, "strategy": "only-ipv4"}
    if mode == "direct":
        policy["servers"] = [endpoint]
    return [
        node("udp-in", "TcpUdpListener", {"address": HOST, "port": APP + 20}, "udp-socks"),
        node("udp-socks", "Socks5Server", {"no-auth": True, "connect": False, "udp": True,
                                           "ipv4": HOST}, "udp-router"),
        node("udp-router", "Router", {"rules": [
            {"network": "udp", "protocol": "http1", "destination-port": APP + 23, "target": "udp-wait"},
            {"network": "udp", "protocol": "http1", "target": "udp-name"}]}, "udp-numeric"),
        node("udp-numeric", "UdpConnector", {"address": HOST, "port": SERVICE}),
        node("udp-name", "UdpConnector", {"address": "fixed-udp.test", "port": SERVICE, "dns-behaviour": policy}),
        node("udp-wait", "UdpConnector", {"address": "pending-udp.test", "port": SERVICE, "dns-behaviour": policy}),
    ]


def check_fixed_udp(process, dns):
    """Force a payload-dependent route for numeric, resolved and canceled fixed peers."""
    with connect_when_ready(process, (HOST, APP + 20), deadline=time.monotonic() + 8,
                            failure=lambda: AssertionError("fixed UDP runtime exited")) as control, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as backend, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        control.settimeout(5)
        client.settimeout(5)
        backend.bind((HOST, SERVICE))
        relay = udp_relay(control)
        http = b"GET / HTTP/1.1\r\nHost: route.test\r\n\r\n"
        for index, first in enumerate((b"\x00numeric", http, http)):
            port = APP + 21 + index
            target = b"\x00\x00\x00\x01" + socket.inet_aton(DIRECT_SOURCE) + struct.pack(">H", port)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as requested:
                requested.bind((DIRECT_SOURCE, port))
                for body in (first, b"later"):
                    client.sendto(target + body, relay)
                    if index == 2:
                        wait_query(dns, "pending-udp.test")
                        return  # Cancel while this destination is still awaiting its answer.
                    ready, _, _ = select.select([backend, requested], [], [], 5)
                    require(ready == [backend], f"fixed datagram used the wrong recipient for {body!r}")
                    data, peer = backend.recvfrom(1024)
                    require(data == body, "fixed datagram payload changed")
                    backend.sendto(body, peer)
                    received, source = client.recvfrom(1024)
                    require(source == relay and received == target + body, f"wrong SOCKS reply: {received!r}")
                if index == 1:
                    require(("fixed-udp.test", "udp") in dns.names, "configured DNS policy did not resolve the peer")
                    require(dns.query_types["fixed-udp.test"] == {b"\x00\x01"},
                            "delayed lookup lost the selected IPv4-only policy")


def udp_application(process, name, numeric=False):
    """A SOCKS UDP application uses the combined owner's UDP child/provider."""
    with connect_when_ready(process, (HOST, APP), deadline=time.monotonic() + 8,
                            failure=lambda: AssertionError("UDP application runtime exited")) as control:
        control.settimeout(5)
        relay = udp_relay(control)
        address = b"\x01" + socket.inet_aton(name) if numeric else b"\x03" + bytes([len(name)]) + name.encode()
        header = b"\x00\x00\x00" + address + struct.pack(">H", SERVICE)
        body = b"combined provider UDP application"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(.2)
            deadline = time.monotonic() + 5
            while True:
                client.sendto(header + body, relay)
                try:
                    received, source = client.recvfrom(65536)
                    require(source == relay and received == header + body, f"UDP application echo changed: {received!r}")
                    return
                except TimeoutError:
                    assert time.monotonic() < deadline, "UDP application did not traverse combined provider"


def wait_query(fixture, name):
    deadline = time.monotonic() + 3
    while (name, "udp") not in fixture.names:
        assert time.monotonic() < deadline, f"DNS fixture did not receive {name}"
        time.sleep(.005)


def vless_nodes():
    return [node("dns-vless", "VlessClient", {"uuid": UUID, "address": "dest_context->address",
                 "port": "dest_context->port", "protocol": "dest_context->protocol",
                 "first-payload-timeout-ms": 0}, "tls-client"),
            node("tls-client", "TlsClient", {"sni": "tls.integration.test", "verify": False}, "vpn-out"),
            node("vpn-out", "TcpConnector", {"address": HOST, "port": VPN, "fastopen": False}),
            node("vpn-in", "TcpListener", {"address": HOST, "port": VPN}, "tls-server"),
            node("tls-server", "TlsServer", {"cert-file": "server.crt", "key-file": "server.key"}, "vless-server"),
            node("vless-server", "VlessServer", {"uuid": UUID, "connect": True, "udp": True}, "dns-out"),
            connector("dns-out")]


def config(mode, endpoint):
    settings = {"strategy": "only-ipv4"}
    if mode != "omitted":
        settings["mode"] = "native" if mode == "native" else "direct" if mode.startswith("direct") else "chain"
    if settings.get("mode") not in (None, "native"):
        settings["servers"] = [endpoint]
    nodes = [node("in", "TcpListener", {"address": HOST, "port": APP}, "socks"),
             node("socks", "Socks5Server", {"no-auth": True, "connect": True}, "resolve"),
             node("resolve", "DomainResolver", settings, "app-out"), connector("app-out", "TcpConnector")]
    if mode in ("shared", "shared-explicit"):
        if mode == "shared-explicit":
            settings["dns-next"] = "router"
        nodes[2]["next"] = "router"
        nodes += [node("router", "Router", {"rules": [{"resolver-dns": True, "target": "dns-out"}]}, "app-out"),
                  connector("dns-out")]
    elif mode == "chain-default":
        nodes[3] = connector("app-out")
    elif mode == "shared-vless":
        # Omitted dns-next shares the application Router. The DNS-origin rule
        # must precede the resolved-IP rule, since the DNS peer is also HOST.
        nodes[2]["next"] = "router"
        nodes[3]["settings"]["source-ip"] = DIRECT_SOURCE
        nodes += [node("router", "Router", {"rules": [
            {"resolver-dns": True, "target": "dns-vless"},
            {"destination-ip": HOST + "/32", "target": "app-out"}]}, "dns-vless")]
        nodes += vless_nodes()
        nodes[-1]["settings"]["source-ip"] = VPN_SOURCE
    elif mode in ("chain", "chain-sniff", "pinned", "rejected"):
        settings["dns-next"] = "dns-out"
        nodes += [node("dns-out", "BlackHole", {"mode": "active"}) if mode == "rejected" else connector("dns-out")]
        if mode == "rejected":
            # Compare a command refused during next Init with a DNS route
            # refused on its own worker turn after the stream was admitted.
            nodes += [node("reject-in", "TcpListener", {"address": HOST, "port": APP + 10}, "reject-socks"),
                      node("reject-socks", "Socks5Server", {"no-auth": True, "connect": True}, "reject-out"),
                      node("reject-out", "BlackHole", {"mode": "active"})]
        elif mode == "pinned":
            nodes[-1]["settings"].update({"address": HOST, "port": NATIVE})
        elif mode == "chain-sniff":
            settings["dns-next"] = "dns-router"
            # DNS is fully classified by the first rule. The unrelated TLS
            # rule must not make TCP fallback wait for its own first payload.
            nodes += [node("dns-router", "Router", {"rules": [
                {"resolver-dns": True, "target": "dns-out"},
                {"protocol": "tls", "target": "dns-out"}]}, "dns-out")]
    elif mode in ("vless", "vless-pinned"):
        settings["dns-next"] = "dns-vless"
        nodes += vless_nodes()
        if mode == "vless-pinned":
            # The logical DNS target and UDP/TCP selection are authoritative;
            # the fixed outer VPN connector must still use its separate peer.
            nodes[4]["settings"].update({"address": HOST, "port": NATIVE, "protocol": "tcp"})
    elif mode.startswith("http-pinned"):
        settings["dns-next"] = "dns-router"
        resolve = mode.endswith("-resolve")
        nodes += [node("dns-router", "Router", {"rules": [
            {"network": "udp", "target": "dns-udp"}]}, "dns-http"),
            connector("dns-udp", "UdpConnector"),
            node("dns-http", "HttpProxyClient", {
                "target-address": "must-not-resolve.test" if resolve else "dest_context->address",
                "port": NATIVE if resolve else "dest_context->port", "username": "fixture", "password": "secret",
                "dns-behaviour": {"resolve": resolve}}, "dns-proxy-out"),
            node("dns-proxy-out", "TcpConnector", {"address": HOST, "port": VPN, "fastopen": False})]
    elif mode == "ctp-pinned":
        settings["dns-next"] = "dns-ctp"
        nodes += [node("dns-ctp", "ConnectionToPackets", {
            "source-ipv4": "10.27.0.2", "target-address": HOST, "port": NATIVE,
            "dns-behaviour": {"resolve": False}}, "dns-ptc"),
            node("dns-ptc", "PacketsToConnection", {}, "dns-out"), connector("dns-out")]
    return nodes


def udp_balancing_config(mode, endpoint):
    policy = {"resolve": mode != "disabled"}
    if mode != "disabled":
        policy.update({"mode": mode, "strategy": "only-ipv4"})
        if mode != "native":
            policy["servers"] = [endpoint]
        if mode == "chain":
            policy["dns-next"] = "dns-out"
    # Absolute names keep the host's search domains out of the query list, even after NXDOMAIN.
    settings = {"balance-mode": "packet", "dns-behaviour": policy,
                "addresses": [{"address": address, "port": SERVICE, "weight": 1}
                              for address in (HOST, "udp-balance.test.", "absent-balance.test.", "tcp-balance.test.")]}
    nodes = [node("in", "UdpListener", {"address": HOST, "port": APP}, "out"),
             node("out", "UdpConnector", settings)]
    if mode == "chain":
        nodes.append(connector("dns-out"))
    return nodes


def run_udp_balancing(binary, mode):
    """Keep the first datagram pending through the final TCP answer, then reuse the prepared list."""
    install_termination_handler()
    with RunDirectory("ww-udp-dns-policy-") as root, ExitStack() as stack:
        fixture = DnsFixture(stack, HOST, DNS)
        native = DnsFixture(stack, HOST, NATIVE, spoof=False)
        echo = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        echo.bind((HOST, SERVICE))
        echo.settimeout(3)
        (root / "config.json").write_text(json.dumps({"name": "udp-dns-policy", "nodes":
            udp_balancing_config(mode, f"{HOST}:{DNS}")}))
        (root / "core.json").write_text(json.dumps({**core_config(workers=2), "dns": {
            "servers": [f"{HOST}:{NATIVE}"], "lookups": "b", "timeout-ms": 2000,
            "max-timeout-ms": 3000, "tries": 2}}))
        with Process([binary], cwd=root, log_path=root / "stdout.log",
                     cleanup_signal=signal.SIGTERM) as process:
            client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            client.settimeout(3)
            # Wait for the Linux listener bind so the very first application datagram
            # reaches the line exactly once. A readiness exchange would warm its DNS cache.
            deadline = time.monotonic() + 8
            while not any(row.split()[1].endswith(f":{APP:04X}")
                          for row in Path("/proc/net/udp").read_text().splitlines()[1:]):
                process.check_running("UDP DNS policy runtime exited before bind")
                require(time.monotonic() < deadline, "UDP DNS policy listener did not bind")
                time.sleep(.02)

            first = b"first datagram"
            client.sendto(first, (HOST, APP))
            expected, other = (native, fixture) if mode == "native" else (fixture, native)
            if mode != "disabled":
                queries = {("udp-balance.test", "udp"), ("absent-balance.test", "udp"),
                           ("tcp-balance.test", "udp"), ("tcp-balance.test", "tcp")}
                deadline = time.monotonic() + 3
                while ("tcp-balance.test", "tcp") not in expected.names:
                    process.check_running("UDP DNS policy runtime exited during preparation")
                    require(time.monotonic() < deadline, f"missing preparation queries: {expected.names}")
                    ready, _, _ = select.select([echo], [], [], .01)
                    require(not ready, "application data escaped before the final DNS query")
                ready, _, _ = select.select([echo], [], [], .1)
                require(not ready, "application data escaped while the final DNS answer was withheld")
                with expected.lock:
                    require(set(expected.names) == queries, f"wrong preparation queries: {expected.names}")
                    require(all(types == {b"\x00\x01"} for types in expected.query_types.values()),
                            "packet DNS did not honor the IPv4-only policy")
                    prepared = expected.names.copy()
                expected.release_balance.set()
            else:
                prepared = {}

            sender = None
            for index in range(17):
                body = first if index == 0 else f"datagram-{index}".encode()
                if index:
                    client.sendto(body, (HOST, APP))
                data, peer = echo.recvfrom(65536)
                require(data == body, f"wrong application datagram: {data!r}")
                require(sender is None or sender == peer, "outgoing line changed its UDP socket")
                sender = peer
                echo.sendto(data, peer)
                reply, source = client.recvfrom(65536)
                require(source == (HOST, APP) and reply == body, f"UDP echo changed: {reply!r}")
            process.send_signal(signal.SIGTERM)
            require(process.wait(timeout=8) == 128 + signal.SIGTERM, "UDP DNS shutdown failed")
            require(expected.names == prepared, f"unexpected UDP DNS activity: {expected.names}")
            require(other.counts == {"udp": 0, "tcp": 0}, f"UDP DNS transport fallback: {other.counts}")
    print(f"UDP packet balancing {mode} passed with one setup and no later DNS")
    return 0


def embedded_config(kind, mode, endpoint):
    """Exercise the same real DNS transport through a consumer-owned provider."""
    policy = {"resolve": mode != "disabled"}
    if mode != "disabled":
        policy.update({"mode": mode, "strategy": "only-ipv4"})
        if mode != "native":
            policy["servers"] = [endpoint]
    nodes = config("omitted", endpoint)
    nodes.pop(2)  # Resolution belongs to the consumer under test.
    nodes[1]["next"] = "consumer"
    if kind in ("tcp", "combined"):
        nodes[2]["name"] = "consumer"
        nodes[2]["type"] = "TcpConnector" if kind == "tcp" else "TcpUdpConnector"
        owner = nodes[2]
        if kind == "combined":
            nodes[0]["type"] = "TcpUdpListener"
            nodes[1]["settings"].update({"udp": True, "ipv4": HOST})
    elif kind == "router":
        settings = {"rules": [{"resolver-dns": True, "target": "dns-out"}]} if mode == "chain" else {}
        owner = node("consumer", "Router", settings, "app-out")
        nodes.append(owner)
        if mode == "chain":
            nodes.append(connector("dns-out"))
    elif kind == "ctp":
        owner = node("consumer", "ConnectionToPackets", {"source-ipv4": "10.27.0.2"}, "ptc")
        nodes += [owner, node("ptc", "PacketsToConnection", {}, "app-out")]
    else:
        # The peer must carry both DNS datagrams and TCP fallback.
        nodes[2] = connector("app-out")
        # All logical proxy targets remain separate from their numeric outer peer.
        peer_kind = {"vless": "Vless", "vmess": "Vmess", "trojan": "Trojan", "socks": "Socks5", "http": "HttpProxy"}[kind]
        settings = {"target-address": "dest_context->address", "port": "dest_context->port"}
        server_settings = {"connect": True, "udp": True}
        if kind in ("vless", "vmess"):
            settings["uuid"] = server_settings["uuid"] = UUID
        elif kind == "trojan":
            settings["password"] = server_settings["password"] = "dns-test-password"
        elif kind == "socks":
            server_settings.update({"no-auth": True, "ipv4": HOST})
        elif kind == "http":
            server_settings = {"no-auth": True}
        if kind != "http":
            settings["protocol"] = "dest_context->protocol"
        owner = node("consumer", peer_kind + "Client", settings, "vpn-out")
        nodes += [owner, node("vpn-out", "TcpConnector", {"address": HOST, "port": VPN, "fastopen": False}),
                  node("vpn-in", "TcpListener", {"address": HOST, "port": VPN}, "proxy-server"),
                  node("proxy-server", peer_kind + "Server", server_settings, "app-out")]
        if kind == "socks":
            nodes[-2]["type"] = "TcpUdpListener"
            nodes[-3]["type"] = "TcpUdpConnector"
    if mode == "chain" and kind in ("tcp", "combined", "ctp", "http"):
        policy["dns-next"] = "dns-out"
        nodes.append(connector("dns-out"))
    owner["settings"]["dns-behaviour"] = policy
    if mode == "disabled":
        for entry in nodes:
            if entry["name"] == "app-out":
                entry["settings"]["dns-behaviour"] = {"resolve": False}
    return nodes


def run_tcp_dispatch(binary, splice):
    """Direct TCP adapters with a private resolver, including reads before DNS completes."""
    install_termination_handler()
    require_private_network()
    with RunDirectory("ww-tcp-dispatch-") as root, ExitStack() as stack:
        dns = DnsFixture(stack, HOST, NATIVE, spoof=False)
        echo = stack.enter_context(socket.socket())
        echo.bind((HOST, SERVICE))
        echo.listen()
        DnsFixture.start(serve_echo, echo)
        nodes = []
        targets = [HOST, "slow.test", "tcp.test", "absent.test", "pending.test"]
        for i, target in enumerate(targets):
            nodes.append(node(f"in-{i}", "TcpListener", {"address": HOST, "port": APP + 10 + i}, f"out-{i}"))
            nodes.append(node(f"out-{i}", "TcpConnector", {
                "address": target, "port": SERVICE, "fastopen": False,
                "dns-behaviour": {"resolve": True, "mode": "native", "strategy": "only-ipv4"}}))
        (root / "config.json").write_text(json.dumps({"name": "tcp-dispatch", "nodes": nodes}))
        core = core_config(workers=2, splice=splice)
        core["dns"] = {"servers": [f"{HOST}:{NATIVE}"], "lookups": "b", "timeout-ms": 1000, "tries": 3}
        (root / "core.json").write_text(json.dumps(core))
        with Process([binary], cwd=root, log_path=root / "stdout.log", cleanup_signal=signal.SIGTERM) as process:
            def open_path(index):
                peer = connect_when_ready(process, (HOST, APP + 10 + index), deadline=time.monotonic() + 8,
                                          failure=lambda: AssertionError("TCP runtime exited during startup"))
                peer.settimeout(8)
                return peer

            for index in (0, 1, 2):
                with open_path(index) as peer:
                    first = bytes(range(256)) * 256
                    second = b"second read after early application input"
                    peer.sendall(first)
                    peer.sendall(second)
                    require(exact(peer, len(first) + len(second)) == first + second, "TCP reply lost or reordered data")
            require(dns.names.get(("tcp.test", "tcp"), 0) > 0, "missing DNS fallback to TCP")
            with open_path(3) as refused:
                try:
                    require(refused.recv(1) == b"", "failed lookup kept a socket open")
                except ConnectionResetError:
                    pass
            wait_query(dns, "absent.test")
            # Keep a healthy line and an unresolved line alive through worker drain.
            with open_path(0) as live, open_path(4) as pending:
                pending.sendall(b"still resolving")
                wait_query(dns, "pending.test")
                live.sendall(b"alive")
                require(exact(live, 5) == b"alive", "one failed lookup broke the next TCP connection")
                process.send_signal(signal.SIGTERM)
                require(process.wait(timeout=8) == 128 + signal.SIGTERM, "TCP dispatcher did not drain cleanly")
    return 0


def main():
    binary, mode = sys.argv[1:3]
    fixed_udp = "--check-fixed-udp" in sys.argv[3:]
    if mode.startswith("tcp-dispatch-"):
        return run_tcp_dispatch(binary, mode == "tcp-dispatch-splice")
    if mode.startswith("udp-balancing-"):
        return run_udp_balancing(binary, mode.removeprefix("udp-balancing-"))
    embedded = mode.split("-") if mode.startswith("embedded-") else None
    if embedded:
        _, consumer, mode = embedded
    install_termination_handler()
    with RunDirectory("ww-resolver-transport-") as root, ExitStack() as stack:
        dns_host = "::1" if mode == "direct6" else HOST
        if mode == "ctp-pinned":
            # The virtual lwIP stack keeps 127/8 local instead of emitting it
            # through CTP. Keep the real fixture on this namespace's loopback.
            require_private_network()
            dns_host = "10.27.0.53"
            subprocess.run(["ip", "address", "add", dns_host + "/32", "dev", "lo"], check=True, timeout=5)
            stack.callback(subprocess.run, ["ip", "address", "del", dns_host + "/32", "dev", "lo"],
                           check=True, timeout=5)
        fixture = DnsFixture(stack, dns_host, DNS, answers={
            "vpn.test": VPN_SERVICE_HOST, "tcp-vpn.test": VPN_SERVICE_HOST} if mode == "shared-vless" else None)
        native = DnsFixture(stack, HOST, NATIVE, spoof=False)
        proxy_headers = []
        if mode.startswith("http-pinned"):
            proxy = stack.enter_context(socket.socket())
            proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            proxy.bind((HOST, VPN))
            proxy.listen()
            DnsFixture.start(serve_dns_connect_proxy, proxy, proxy_headers)
        echo = stack.enter_context(socket.socket())
        echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo.bind((HOST, SERVICE))
        echo.listen()
        direct_sources, vpn_sources = [], []
        if mode != "rejected":
            DnsFixture.start(serve_echo, echo, direct_sources)
        if embedded and consumer == "combined":
            udp_echo = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp_echo.bind((HOST, SERVICE))

            def serve_application_datagrams():
                while True:
                    try:
                        data, peer = udp_echo.recvfrom(65536)
                        udp_echo.sendto(data, peer)
                    except OSError:
                        return

            DnsFixture.start(serve_application_datagrams)
        if mode == "shared-vless":
            vpn_echo = stack.enter_context(socket.socket())
            vpn_echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            vpn_echo.bind((VPN_SERVICE_HOST, SERVICE))
            vpn_echo.listen()
            DnsFixture.start(serve_echo, vpn_echo, vpn_sources)
        endpoint = f"[{dns_host}]:{DNS}" if ":" in dns_host else f"{dns_host}:{DNS}"
        if mode == "router-payload-first":
            nodes = embedded_config("router", "chain", endpoint)
            router = next(entry for entry in nodes if entry["type"] == "Router")
            dns_out = next(entry for entry in nodes if entry["name"] == "dns-out")
            # The shared Router defers its DNS route until the first query arrives.
            router["settings"]["rules"].insert(0, {"network": "tcp", "protocol": "http1", "target": "app-out"})
            dns_out["settings"]["source-ip"] = DIRECT_SOURCE
        elif embedded:
            nodes = embedded_config(consumer, mode, endpoint)
        else:
            nodes = config("direct" if mode == "isolation" else mode, endpoint)
        if fixed_udp:
            nodes += fixed_udp_nodes(mode, endpoint)
        if mode == "isolation":
            second = DnsFixture(stack, HOST, DNS + 4, answer="127.0.0.2")
            echo2 = stack.enter_context(socket.socket())
            echo2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            echo2.bind(("127.0.0.2", SERVICE))
            echo2.listen()
            DnsFixture.start(serve_echo, echo2)
            other = config("direct", f"{HOST}:{DNS + 4}")
            for entry in other:
                entry["name"] += "-second"
                if "next" in entry:
                    entry["next"] += "-second"
            other[0]["settings"]["port"] = APP + 10
            nodes += other
        (root / "config.json").write_text(json.dumps({"name": "resolver-transport", "nodes": nodes}))
        (root / "core.json").write_text(json.dumps({**core_config(workers=1 if mode == "chain" else 2, splice=True), "dns": {
            "servers": [f"{HOST}:{NATIVE}"], "lookups": "b", "timeout-ms": 500,
            "max-timeout-ms": 1000, "tries": 3}}))
        if mode in ("vless", "vless-pinned", "shared-vless"):
            for name in ("server.crt", "server.key"):
                shutil.copyfile(Path(__file__).parent / "speedtests/_shared" / name, root / name)
        with Process([binary], cwd=root, log_path=root / "stdout.log", cleanup_signal=signal.SIGTERM) as process:
            if fixed_udp:
                check_fixed_udp(process, native if mode == "native" else fixture)
            if embedded and mode == "disabled":
                roundtrip(process, HOST, numeric=True)
                with request(process, "disabled.test") as peer:
                    try:
                        reply = peer.recv(10)
                        if len(reply) >= 2 and reply[:2] == b"\x05\x00":
                            # Transport Est can precede a remote protocol's refusal.
                            peer.sendall(b"unresolved target must not be delivered")
                            require(peer.recv(4096) == b"", "unresolved destination carried application data")
                    except (ConnectionResetError, BrokenPipeError):
                        pass
                roundtrip(process, HOST, numeric=True)
                if consumer == "combined":
                    udp_application(process, HOST, numeric=True)
                assert fixture.counts == native.counts == {"udp": 0, "tcp": 0}, "disabled consumer queried DNS"
                process.send_signal(signal.SIGTERM)
                require(process.wait(timeout=8) == 128 + signal.SIGTERM, "disabled consumer shutdown failed")
                print(f"{consumer}: disabled lookup preserved numeric destinations and made no DNS queries")
                return 0
            if mode == "rejected":
                with request(process, "refused.test", APP + 10) as peer:
                    require(exact(peer, 10) == b"\x05\x01\x00\x01" + bytes(6),
                            "synchronous route rejection did not return one SOCKS failure")
                    require(peer.recv(1) == b"", "synchronous refusal kept the application open")
                with request(process, "blocked.test") as peer:
                    # SOCKS reports stream admission. The queued DNS lookup
                    # must then fail closed without a second command reply.
                    require(exact(peer, 10) == b"\x05\x00\x00\x01" + bytes(6),
                            "CONNECT admission did not precede the queued DNS lookup")
                    try:
                        peer.sendall(b"unresolved target must not be delivered")
                    except (ConnectionResetError, BrokenPipeError):
                        pass
                    try:
                        require(peer.recv(1) == b"", "rejected DNS route returned bytes or a second reply")
                    except ConnectionResetError:
                        pass
                process.send_signal(signal.SIGTERM)
                require(process.wait(timeout=8) == 128 + signal.SIGTERM)
                require(fixture.counts == native.counts == {"udp": 0, "tcp": 0}, "route rejection escaped")
                # No service thread consumes the listener backlog in this case.
                # Check it after shutdown so a late connect cannot escape.
                echo.setblocking(False)
                try:
                    unexpected, _ = echo.accept()
                except BlockingIOError:
                    pass
                else:
                    unexpected.close()
                    raise AssertionError("rejected DNS route reached the application service")
                return 0
            roundtrip(process, "udp.test")
            roundtrip(process, "tcp.test")
            if mode == "router-payload-first":
                for network in ("udp", "tcp"):
                    assert fixture.sources.get(("tcp.test", network)) == {DIRECT_SOURCE}, (
                        f"tcp.test/{network} bypassed the Router's DNS route: {fixture.sources}")
            if embedded and consumer == "combined":
                udp_application(process, "tcp-application.test")
                selected_dns = native if mode == "native" else fixture
                assert ("tcp-application.test", "udp") in selected_dns.names and ("tcp-application.test", "tcp") in selected_dns.names, "combined UDP application did not use its shared DNS policy"
            if mode == "shared-vless":
                roundtrip(process, "vpn.test")
                roundtrip(process, "tcp-vpn.test")
            roundtrip(process, "retry.test")
            roundtrip(process, "wrong-peer.test")
            # Both queries are admitted before close; chain mode uses one worker
            # so this necessarily exercises a shared channel's cancellation boundary.
            expected = native if mode in ("omitted", "native") else fixture
            with request(process, "abandon.test") as abandoned:
                wait_query(expected, "abandon.test")
                with request(process, "slow-survivor.test") as survivor:
                    wait_query(expected, "slow-survivor.test")
                    abandoned.close()
                    expected.release_abandoned.set()
                    complete_roundtrip(survivor, "slow-survivor.test")
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
                list(executor.map(lambda index: roundtrip(process, f"slow-{index}.test"), range(12)))
            roundtrip(process, "udp.test")  # May complete from the per-instance cache.
            if mode == "isolation":
                roundtrip(process, "udp.test", APP + 10)
                roundtrip(process, "tcp.test", APP + 10)
                assert second.counts["udp"] > 0 and second.counts["tcp"] > 0, "resolver instances shared cache"
            for name in ("absent.test", "timeout.test", "malformed.test"):
                with request(process, name) as peer:
                    try:
                        # CONNECT can succeed before an asynchronous DNS failure.
                        reply = exact(peer, 10, eof_returns_none=True)
                        if reply is not None:
                            assert reply[0] == 5, f"unexpected CONNECT reply for {name}: {reply!r}"
                            if reply[1] == 0:
                                peer.sendall(b"unresolved target must not be delivered")
                        require(peer.recv(1) == b"", f"unresolved destination carried application data for {name}")
                    except (ConnectionResetError, BrokenPipeError):
                        pass
            assert expected.counts["udp"] > 0 and expected.counts["tcp"] > 0, expected.counts
            if mode.startswith("http-pinned"):
                assert proxy_headers, "TCP fallback bypassed its configured HTTP proxy"
                assert all(header.startswith(f"CONNECT {HOST}:{DNS} HTTP/1.1\r\n".encode()) and
                           b"Proxy-Authorization: Basic Zml4dHVyZTpzZWNyZXQ=\r\n" in header
                           for header in proxy_headers), "proxy received the wrong DNS authority or credentials"
                assert b"CO" not in fixture.tcp_prefixes, "HTTP CONNECT/credentials escaped to the DNS server"
            if expected is fixture:
                assert native.counts == {"udp": 0, "tcp": 0}, f"native DNS escape: {native.counts}"
            else:
                assert fixture.counts == {"udp": 0, "tcp": 0}, "native mode used explicit fixture"
            if mode == "shared-vless":
                assert direct_sources and set(direct_sources) == {DIRECT_SOURCE}, direct_sources
                assert len(vpn_sources) == 2 and set(vpn_sources) == {VPN_SOURCE}, vpn_sources
                for name, network in (("udp.test", "udp"), ("tcp.test", "udp"), ("tcp.test", "tcp"),
                                      ("vpn.test", "udp"), ("tcp-vpn.test", "udp"), ("tcp-vpn.test", "tcp")):
                    assert fixture.sources.get((name, network)) == {VPN_SOURCE}, (
                        f"{name}/{network} bypassed the VPN DNS branch: {fixture.sources}")
            # Keep an unanswered request alive across worker quiescence/drain.
            with request(process, "pending.test"):
                wait_query(expected, "pending.test")
                process.send_signal(signal.SIGTERM)
                require(process.wait(timeout=8) == 128 + signal.SIGTERM, "resolver shutdown failed")
        print(f"{mode}: UDP/TCP, retry, wrong peer, concurrency, no escape and shutdown passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
