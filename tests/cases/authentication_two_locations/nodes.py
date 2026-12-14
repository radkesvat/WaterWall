"""Private, restartable WaterWall processes for the two-location scenario."""

import json
import signal
import socket
import subprocess
import time
from contextlib import contextmanager

from reader import FEED, PORT, TOKENS
from relay import HOST, SERVER
from wwtest import require
from wwtest.config import core_config
from wwtest.process import Process
from wwtest.sockets import exact


ALICE = "9007199254740993"
BOB = "18446744073709551615"
GERMANY, NETHERLANDS = "germany", "netherlands"
SITES = (GERMANY, NETHERLANDS)
MULTIPLIER = {GERMANY: 2, NETHERLANDS: 1}
SOCKS = {GERMANY: 29382, NETHERLANDS: 29383}


def node(name, kind, settings, next_name=None):
    value = {"name": name, "type": kind, "settings": settings}
    if next_name:
        value["next"] = next_name
    return value


def listener(port, target):
    return node(f"listen-{port}", "TcpListener", {"address": HOST, "port": port, "nodelay": True}, target)


def connector(name, address, port):
    return node(name, "TcpConnector", {"address": address, "port": port, "nodelay": True, "fastopen": False})


def producer(site):
    return {"name": site, "secret": "NeverExpose-" + site}


def central(database, *, allow_delete=False):
    grants = {"seller": [FEED], "list-only": ["list-users"],
              "editor": ["get-user", "update-user", "reset-user-traffic", "create-user"]}
    if allow_delete:
        grants["editor"].append("delete-user")
    return [
        listener(SERVER, "accounts"),
        node("accounts", "AuthenticationServer", {
            "db-path": database, "file-save-rate-ms": 600000,
            "auth-clients": [{**producer(site), "allow-user-pull": True, "allow-stats-push": True}
                             for site in SITES]}),
        listener(PORT, "management"),
        node("management", "APIServer", {
            "clients": [{"name": client, "token": TOKENS[client], "allow": [
                {"config": "central", "node": "accounts", "operations": operations}]}
                        for client, operations in grants.items()]}),
    ]


def edge(site, relay):
    return [
        node("location", "AuthenticationClient", {
            **producer(site), "traffic-multiplier": MULTIPLIER[site],
            "pull-interval-ms": 0, "ping-interval-ms": 0,
            "reconnect-interval-ms": 150, "request-timeout-ms": 15000,
            "journal-path": "location.journal"}, "carrier"),
        connector("carrier", HOST, relay.port),
        listener(SOCKS[site], "socks"),
        # Make an idle disable distinguish targeted closure from the fallback sweep.
        node("socks", "Socks5Server", {"auth-client-node-name": "location",
                                       "sweep-interval-ms": 60000}, "target"),
        connector("target", "dest_context->address", "dest_context->port"),
    ]


def initialize(directory):
    for name in ("central", *SITES):
        path = directory / name
        path.mkdir()
        (path / "core.json").write_text(json.dumps(core_config(
            workers=2, ram_profile="minimal", loglevel="WARN", splice=False, **{"tcp-tune": False})))
    users = [
        {"id": ALICE, "name": "Alice", "password": "u:p", "limit": {"ips": 2}},
        # Ensure the cold image exceeds the default threshold and compresses well.
        {"id": "2", "name": "Disabled", "password": "d:p", "enabled": False, "notes": "x" * 2048},
        {"id": "3", "name": "Expired", "password": "e:p", "time": {"expire-at-ms": "1"}},
        {"id": "4", "name": "Exhausted", "password": "q:p", "limit": {"traffic": {"total": 1}},
         "stats": {"traffic": {"up": 1}}},
    ]
    (directory / "central" / "users.json").write_text(json.dumps({"users": users}))


def start(stack, binary, directory, name, nodes, run=1):
    path = directory / name
    (path / "config.json").write_text(json.dumps({"name": name, "nodes": nodes}))
    return stack.enter_context(Process([binary], cwd=path, log_path=path / f"process-{run}.log"))


def stop(process, *, crash=False):
    process.check_running("unexpected WaterWall exit")
    if crash:
        process.kill()
        require(process.wait(5) == -signal.SIGKILL, "expected process kill")
    else:
        process.terminate()
        require(process.wait(10) == 128 + signal.SIGTERM, "unclean WaterWall shutdown")


def offline(tool, directory, operation, *, database="users.json", error=None, **fields):
    request = {"db_path": database, "operation": operation, **fields}
    result = subprocess.run([tool], cwd=directory / "central", input=json.dumps(request), text=True,
                            capture_output=True, timeout=8)
    reply = json.loads(result.stdout)
    if error is not None:
        require(result.returncode > 0 and reply["error"]["code"] == error, "unexpected tool refusal")
    else:
        require(result.returncode == 0, f"maintenance failed for {operation}")
    return reply


@contextmanager
def authenticate(site, source=HOST, username=b"u"):
    with socket.create_connection((HOST, SOCKS[site]), 4, source_address=(source, 0)) as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.sendall(b"\x05\x01\x02")
        require(exact(client, 2) == b"\x05\x02", "SOCKS5 method selection")
        client.sendall(b"\x01\x01" + username + b"\x01p")
        reply = exact(client, 2)
        require(reply in (b"\x01\x00", b"\x01\x01"), "SOCKS5 authentication reply")
        yield client if reply == b"\x01\x00" else None


def admission(site, expected, username=b"u", *, wait=False):
    deadline = time.monotonic() + 6
    while True:
        with authenticate(site, username=username) as sock:
            if (sock is not None) == expected:
                return
        require(wait and time.monotonic() < deadline, f"wrong SOCKS5 admission at {site}, expected {expected}")
        time.sleep(.025)


@contextmanager
def stream(site, sink, source=HOST, *, username=b"u"):
    with authenticate(site, source, username) as client:
        require(client is not None, f"SOCKS5 authentication failed at {site}")
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + sink.getsockname()[1].to_bytes(2, "big"))
        require(exact(client, 10) == b"\x05\x00\x00\x01" + bytes(6), "SOCKS5 CONNECT")
        with sink.accept()[0] as backend:
            backend.settimeout(4)
            backend.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            yield client, backend


def transfer(pair, count, direction):
    sender, receiver = pair if direction == "u" else reversed(pair)
    data = bytes(range(256)) * 256
    delivered = 0
    while delivered < count:
        message = data[:count - delivered]
        sender.sendall(message)
        got = exact(receiver, len(message))
        require(got == message, "traffic changed on the way to the sink")
        delivered += len(got)
    return delivered
