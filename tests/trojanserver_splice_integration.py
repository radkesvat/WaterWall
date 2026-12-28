#!/usr/bin/env python3
"""Local/database authentication and connection limits, TCP/fallback replay and local OPTIONS response;
UDP two-target empty/boundary preservation. Fixed loopback peers, positive splice and shutdown143;
requires strace/network namespaces. CTest: waterwall.trojanserver_fallback_http_splice_false,
waterwall.trojanserver_fallback_http_splice_true, waterwall.trojanserver_fallback_splice_false,
waterwall.trojanserver_fallback_splice_true, waterwall.trojanserver_tcp_db_splice_false,
waterwall.trojanserver_tcp_db_splice_true, waterwall.trojanserver_tcp_splice_false,
waterwall.trojanserver_tcp_splice_true, waterwall.trojanserver_udp_splice_false,
waterwall.trojanserver_udp_splice_true. The waterwall.trojanserver_{tcp,udp}_noauth_splice_{false,true}
variants send an arbitrary password hash to a no-auth server and keep two same-credential TCP sessions live."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import shutil
import signal
import socket
import sys
import os
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest import require
from wwtest.sockets import connect_when_ready
from wwtest.config import core_config
from wwtest.trace import positive_splice_counts
from wwtest.run_directory import RunDirectory
from wwtest.process import Process, close_on_error, install_termination_handler

from wwtest.sockets import exact


def address(port):
    return b"\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big")


def frame(port, data):
    return address(port) + len(data).to_bytes(2, "big") + b"\r\n" + data


def receive_frame(sock):
    header = exact(sock, 11)
    assert header[:5] == b"\x01\x7f\x00\x00\x01" and header[-2:] == b"\r\n", "bad UDP header"
    return int.from_bytes(header[5:7], "big"), exact(sock, int.from_bytes(header[7:9], "big"))


def run(binary, mode, enabled, fallback_delay=7):
    tracer = shutil.which("strace")
    if tracer is None:
        raise RuntimeError("strace is required to verify actual splice I/O")
    database = mode == "tcp_db"
    no_auth = mode in ("tcp_noauth", "udp_noauth")
    udp = mode in ("udp", "udp_noauth")
    local_fallback = mode == "fallback_http"
    fallback = mode == "fallback" or local_fallback
    with RunDirectory("waterwall-trojanserver-splice-") as directory:
        root = Path(directory)
        settings = {"connect": not udp, "udp": udp}
        if no_auth:
            settings["no-auth"] = True
        else:
            settings["users"] = [{"username": "alice", "password": "test"}]
        if fallback:
            settings.update({"fallback-node-name": "fallback", "fallback-intentional-delay-ms": fallback_delay,
                             "fallback-intentional-delay-jitter-ms": 1})
        nodes = [
            {"name": "listen", "type": "TcpListener", "next": "trojan",
             "settings": {"address": "127.0.0.1", "port": 27961, "nodelay": True}},
            {"name": "trojan", "type": "TrojanServer", "next": "connect", "settings": settings},
            {"name": "connect", "type": "UdpConnector" if udp else "TcpConnector",
             "settings": {"address": "dest_context->address", "port": "dest_context->port"}},
        ]
        backend_host = "127.0.0.1"
        if mode == "udp_noauth":
            # The connector sends both flows to a different loopback address.
            # The Trojan reply must still carry the requested 127.0.0.1 and port.
            backend_host = "127.0.0.2"
            nodes[2]["settings"]["address"] = backend_host
        if database:
            settings.pop("users")
            settings["auth-client-node-name"] = "auth-client"
            fixture = Path(__file__).parent / "cases" / "trojan_password_tcp_loopback" / "config.json"
            nodes = json.loads(fixture.read_text())["nodes"][:2] + nodes
            (root / "users.json").write_text(json.dumps({"users": [{"id": 1001, "name": "alice", "password": "test",
                                                                    "enabled": True, "limit": {"connections-out": 1}}]}))
        if local_fallback:
            nodes.extend([
                {"name": "fallback", "type": "HttpProxyServer", "next": "fallback-connect",
                 "settings": {"no-auth": True}},
                {"name": "fallback-connect", "type": "TcpConnector",
                 "settings": {"address": "dest_context->address", "port": "dest_context->port"}},
            ])
        elif fallback:
            nodes.append({"name": "fallback", "type": "TcpConnector",
                          "settings": {"address": "127.0.0.1", "port": 27962, "fastopen": False}})
        (root / "config.json").write_text(json.dumps({"name": "trojan-server-splice", "nodes": nodes}))
        (root / "core.json").write_text(json.dumps({
            "log": core_config()["log"],
            "configs": ["config.json"],
            "misc": {"workers": 1, "splice": enabled, "ram-profile": "minimal", "mtu": 1500,
                     "try-enabling-bbr": False},
        }))
        kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        with socket.socket(socket.AF_INET, kind) as backend, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
            backend.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            backend.bind((backend_host, 27962))
            backend.settimeout(15)
            second.bind((backend_host, 27963))
            second.settimeout(15)
            if not udp:
                backend.listen()
            with (root / "stdout.log").open("w+") as log:
                with Process([tracer, '-D', '-f', '-e', 'trace=splice', '-o', str(root / 'splice.log'), binary], cwd=root, log=log) as process:
                    deadline = time.monotonic() + 10
                    client = connect_when_ready(process, ('127.0.0.1', 27961), deadline=deadline,
                        failure=lambda: AssertionError(f'startup exited {process.returncode}'), timeout=1, pause=0.02)
                    with client:
                        client.settimeout(15)
                        if database:
                            while "AuthenticationClient: pulled 1 users" not in (root / "stdout.log").read_text():
                                if process.poll() is not None or time.monotonic() >= deadline:
                                    raise AssertionError("authentication database did not become ready")
                                time.sleep(0.02)
                        password = b"unconfigured" if no_auth else b"test"
                        header = hashlib.sha224(password).hexdigest().encode() + b"\r\n"
                        header += (b"\x03" + b"\x01" + b"\x00" * 6) if udp else b"\x01" + address(27962)
                        header += b"\r\n"
                        if local_fallback:
                            # Local HTTP responses need no outbound connection or Est.
                            # The fallback emits Payload and Finish in one callback.
                            client.sendall(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            response = (b"HTTP/1.1 200 OK\r\n"
                                        b"Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, CONNECT\r\n"
                                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                            require(exact(client, len(response)) == response, "local fallback response lost")
                            require(client.recv(1) == b"", "fallback did not finish after its response")
                        elif udp:
                            client.sendall(header)
                            payloads = [b"", b"a", bytes(range(256)) * 32, b"last", b""]
                            for peer, port in [(backend, 27962), (second, 27963)]:
                                for data in payloads:
                                    client.sendall(frame(port, data))
                                    received, origin = peer.recvfrom(9000)
                                    assert received == data, "UDP request boundary or empty datagram changed"
                                    peer.sendto(data[::-1], origin)
                                    require(receive_frame(client) == (port, data[::-1]), "UDP reply framing changed")
                            client.sendall(frame(27962, b"one") + frame(27963, b"two"))
                            for peer in (backend, second):
                                data, origin = peer.recvfrom(9000)
                                peer.sendto(data, origin)
                            require(dict(receive_frame(client) for _ in range(2)) == {27962: b"one", 27963: b"two"})
                        else:
                            data = bytes(range(256)) * 4096
                            # Larger than an ordinary receive pool tier; each batch
                            # stays below fallback's fixed 1 MiB retention limit.
                            probe = b"invalid Trojan probe\r\n" + data[:256 * 1024] if fallback else b""

                            def peer():
                                with backend.accept()[0] as conn:
                                    conn.settimeout(15)
                                    if fallback:
                                        require(exact(conn, len(probe)) == probe,
                                                "fallback replay changed inspected bytes")
                                    conn.sendall(b"server-first")
                                    require(exact(conn, len(data)) == data, "upstream TCP body changed")
                                    conn.sendall(data[::-1])
                                    require(conn.recv(1) == b"", "unexpected bytes during shutdown")

                            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor, close_on_error(client):
                                result = executor.submit(peer)
                                client.sendall(probe if fallback else header)
                                require(exact(client, 12) == b"server-first")
                                if database:
                                    with socket.create_connection(("127.0.0.1", 27961), timeout=5) as rejected:
                                        rejected.settimeout(5)
                                        rejected.sendall(header)
                                        require(rejected.recv(1) == b"",
                                                "UserController allowed a second active connection")
                                    require("UserController: rejected new connection: connection limit reached"
                                            in (root / "stdout.log").read_text(),
                                            "rejection did not reach UserController")
                                elif no_auth:
                                    with socket.create_connection(("127.0.0.1", 27961), timeout=5) as extra_client:
                                        extra_client.sendall(header)
                                        with backend.accept()[0] as extra_backend:
                                            extra_backend.sendall(b"second")
                                            require(exact(extra_client, 6) == b"second",
                                                    "no-auth refused a second session with the same credential")
                                # Bound fallback delay batches without depending on
                                # receive-pool geometry or socket segmentation.
                                if fallback:
                                    for offset in range(0, len(data), 256 * 1024):
                                        client.sendall(data[offset:offset + 256 * 1024])
                                        time.sleep(0.02)
                                else:
                                    client.sendall(data)
                                require(exact(client, len(data)) == data[::-1], "downstream TCP body changed")
                                client.shutdown(socket.SHUT_RDWR)
                                result.result(timeout=20)
                        # UDP keeps both backend lines live until the source owner drains them.
                        process.send_signal(signal.SIGTERM)
                        require(process.wait(timeout=10) == 128 + signal.SIGTERM, "unclean server shutdown")
                        if udp:
                            require(client.recv(1) == b"", "carrier survived server shutdown")
                    trace = (root / "splice.log").read_text()
                    successful = positive_splice_counts(trace)
                    # HttpProxyServer materializes its local OPTIONS input on the splice-capable chain.
                    assert bool(successful) == enabled, "server chain used unexpected splice mode"


if __name__ == "__main__":
    install_termination_handler()
    for delay in (0, 7) if sys.argv[2] == "fallback_http" else (7,):
        run(str(Path(sys.argv[1]).resolve()), sys.argv[2], sys.argv[3] == "true", delay)
    print("TrojanServer socket integrity, actual splice transfers and orderly shutdown passed")
