#!/usr/bin/env python3
"""Exercise real capture/conntrack rules inside run_in_network_namespace.sh. CTest:
waterwall.capture_linux_notrack,
waterwall.capture_linux_protocols_bypass,
waterwall.capture_linux_queues_multi, waterwall.capture_linux_queues_single.
Queue cases cover the default and all four requested opaque modes, fixed H32
native/prefix/peer placement, stable-key FIFO, exact bytes and owned-rule cleanup.
Multiqueue also checks a three-queue tree, upper-leaf bypass/NF_ACCEPT control
flow, admission misses, partial entry rollback and cleanup with a foreign root reference."""

import argparse
import contextlib
import json
from pathlib import Path
import re
import selectors
import shlex
import shutil
import socket
import struct
import sys
import signal
import os
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest import require
from wwtest.run_directory import RunDirectory
from wwtest.process import Process, install_termination_handler
from wwtest.linux_commands import command, iptables, require_private_network


def capture_rules_by_source(protocol_filter, direct_sources):
    raw = iptables("-t", "raw", "-S").splitlines()
    rules_by_source = {}
    reached_chains = set()
    graph_edges = set()
    entries = set()
    private_rules = {}
    for line in raw:
        fields = shlex.split(line)
        if fields[:1] == ["-A"] and re.fullmatch(r"WWCAP_[0-9A-F]{16}(?:_[0-9A-F]{3}|_O)?", fields[1]):
            private_rules.setdefault(fields[1], []).append(line)

    def collect_tree(root):
        ordered = []
        visited = set()

        def visit(chain):
            assert chain not in visited, ("cycle or shared selector child", chain)
            assert chain == root or re.fullmatch(re.escape(root) + r"_(?:[0-9A-F]{3}|O)", chain), chain
            assert len(chain) <= 26, chain
            visited.add(chain)
            rules = private_rules.get(chain, [])
            assert rules, ("empty published chain", chain)
            opaque = chain.endswith("_O")
            guard = int(chain == root and "-g " + root + "_O" in rules[0])
            if not opaque:
                assert len(rules) == 2 + guard, rules
            for index, rule in enumerate(rules):
                fields = shlex.split(rule)
                assert "-s" not in fields and "--dst-type" not in fields, rule
                assert "--comment" in fields, rule
                if opaque:
                    assert "--bytecode" not in fields and "-g" not in fields, rule
                    assert ("--mode" in fields) == (index < len(rules) - 1), rules
                    if "--mode" in fields:
                        assert fields[fields.index("--mode") + 1] == "random", rule
                        probability = float(fields[fields.index("--probability") + 1])
                        assert abs(probability - 1 / (len(rules) - index)) < 1e-8, rule
                else:
                    assert ("--bytecode" in fields) == (index < guard + 1), rule
                    assert "--mode" not in fields, rule
                ordered.append(rule)
                if "-g" in fields:
                    assert "-j" not in fields and "--queue-num" not in fields, rule
                    target = fields[fields.index("-g") + 1]
                    if target.endswith("_O"):
                        assert chain == root and index == 0, rule
                    graph_edges.add(rule)
                    visit(target)
                else:
                    assert fields[fields.index("-j") + 1] == "NFQUEUE" and "--queue-bypass" in fields, rule

        visit(root)
        queues = capture_queue_numbers(ordered)
        opaque_chains = int(root + "_O" in visited)
        assert len(visited) == len(queues) - 1 + opaque_chains, (visited, queues)
        assert len(ordered) == 2 * (len(queues) - 1) + opaque_chains * (len(queues) + 1), ordered
        if opaque_chains:
            opaque_queues = capture_queue_numbers(private_rules[root + "_O"])
            assert opaque_queues == queues, (opaque_queues, queues)
        reached_chains.update(visited)
        return ordered

    trees = {}
    for line in raw:
        if not line.startswith("-A PREROUTING ") or "WWCAP_" not in line:
            continue
        fields = shlex.split(line)
        assert fields[fields.index("--dst-type") + 1] == "LOCAL", line
        assert fields.count("--bytecode") == int(protocol_filter), line
        comment = fields[fields.index("--comment") + 1]
        target = fields[fields.index("-j") + 1]
        source = fields[fields.index("-s") + 1].removesuffix("/32")
        assert source not in rules_by_source, ("duplicate source entry", line)
        if source in direct_sources:
            assert re.fullmatch(r"WWCAP_[0-9A-F]{16}_[0-9A-F]{16}", comment), line
            assert target == "NFQUEUE" and "--queue-bypass" in fields, line
            rules_by_source[source] = [line]
        else:
            assert comment.startswith("WWCAP_ENTRY_") and re.fullmatch(r"WWCAP_[0-9A-F]{16}", target), line
            entries.add(line)
            if target not in trees:
                trees[target] = collect_tree(target)
            rules_by_source[source] = trees[target]
    declared_chains = {line.split()[1] for line in raw if line.startswith("-N WWCAP_")}
    assert declared_chains == reached_chains, ("unexpected private chains", declared_chains, reached_chains)
    # Every incoming edge must be a complete admission rule or an owned goto
    # reachable from one. This includes references from otherwise unowned chains.
    for line in raw:
        fields = shlex.split(line)
        for action in ("-j", "-g"):
            if action in fields and fields[fields.index(action) + 1] in declared_chains:
                assert line in entries or line in graph_edges, ("unguarded selector entry", line)
    return rules_by_source


def capture_queue_numbers(rules):
    return {int(match[1]) for line in rules if (match := re.search(r"--queue-num (\d+)", line))}


def counters(chain="WWCAP_TEST_CT", table="mangle"):
    rules = iptables("-t", table, "-L", chain, "-n", "-v", "-x", "--line-numbers")
    return tuple(int(match[1]) for match in re.finditer(r"^\s*\d+\s+(\d+)\s+\d+\s", rules, re.MULTILINE))


def expect_counters(expected, chain="WWCAP_TEST_CT"):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        actual = counters(chain)
        if actual == expected:
            return
        time.sleep(0.02)
    raise AssertionError(f"conntrack counters: expected {expected}, got {actual}")


def checksum(data):
    data += bytes(len(data) % 2)
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return ~value & 0xFFFF


def send_ipv4(sender, source, destination, protocol, payload, ident, fragmented=False, ttl=64):
    pieces = [(0, 0, payload)]
    if fragmented:
        pieces = [(0, 0x2000, payload[:800]), (100, 0, payload[800:])]
    sent_packets = []
    for offset, flags, body in pieces:
        header = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, flags | offset,
            ttl, protocol, 0, socket.inet_aton(source), socket.inet_aton(destination),
        )
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        sender.send(bytes(12) + b"\x08\x00" + header + body)
        sent_packets.append(header + body)
    return sent_packets


def send_packet(sender, source, destination, port, payload, ident, fragmented=False, ttl=64):
    udp = struct.pack("!HHHH", 41000 + ident, port, len(payload) + 8, 0) + payload
    send_ipv4(sender, source, destination, socket.IPPROTO_UDP, udp, ident, fragmented, ttl)


def exercise_protocol_exclusions(sender):
    # Count only packets injected from the capture source, after conntrack.
    iptables("-t", "mangle", "-N", "WWCAP_EXCLUDED_CT")
    iptables("-t", "mangle", "-A", "PREROUTING", "-s", "127.0.0.2", "-d", "127.0.0.1",
             "-j", "WWCAP_EXCLUDED_CT")
    iptables("-t", "mangle", "-A", "WWCAP_EXCLUDED_CT", "-m", "conntrack", "--ctstate", "UNTRACKED")
    iptables("-t", "mangle", "-A", "WWCAP_EXCLUDED_CT", "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED")
    command("sysctl", "-qw", "net.ipv4.icmp_ratelimit=0")

    def require_tracked(before):
        after = counters("WWCAP_EXCLUDED_CT")
        assert after[0] == 0 and after[1] > before[1], (before, after)

    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as receiver:
        receiver.bind(("127.0.0.2", 0))
        receiver.settimeout(3)
        echo = struct.pack("!BBHHH", 8, 0, 0, 0x4321, 1) + bytes(1400)
        echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
        before = counters("WWCAP_EXCLUDED_CT")
        send_ipv4(sender, "127.0.0.2", "127.0.0.1", 1, echo, 10, fragmented=True)
        reply = receiver.recv(4096)
        body = reply[(reply[0] & 15) * 4:]
        assert body[0] == 0 and body[4:] == echo[4:], "excluded fragmented ICMP did not reach host echo handling"
        require_tracked(before)

        # Exclusion must continue through the administrator's INPUT rules.
        iptables("-A", "INPUT", "-s", "127.0.0.2", "-p", "icmp", "-j", "DROP")
        send_ipv4(sender, "127.0.0.2", "127.0.0.1", 1, echo, 11)
        receiver.settimeout(0.3)
        expect_no_delivery(receiver)
        iptables("-D", "INPUT", "-s", "127.0.0.2", "-p", "icmp", "-j", "DROP")
        receiver.settimeout(3)

        # Zero reaches the host's protocol-unreachable handler. Protocol 255 is
        # delivered to IPPROTO_RAW sockets, so observe its host delivery directly.
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as raw_receiver:
            raw_receiver.bind(("127.0.0.1", 0))
            raw_receiver.settimeout(3)
            for protocol in (0, 255):
                before = counters("WWCAP_EXCLUDED_CT")
                send_ipv4(sender, "127.0.0.2", "127.0.0.1", protocol, bytes(8), 100 + protocol)
                if protocol == 0:
                    reply = receiver.recv(4096)
                    body = reply[(reply[0] & 15) * 4:]
                    assert body[:2] == bytes((3, 2)) and body[8 + 9] == 0, "protocol zero did not reach host stack"
                else:
                    reply = raw_receiver.recv(4096)
                    assert reply[9] == 255 and reply[20:] == bytes(8), "protocol 255 did not reach host raw socket"
                require_tracked(before)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        iptables("-t", "mangle", "-N", "WWCAP_HOST_SYNACK")
        iptables("-t", "mangle", "-A", "OUTPUT", "-s", "127.0.0.1", "-d", "127.0.0.2", "-p", "tcp",
                 "--sport", str(port), "--dport", "44007", "--tcp-flags", "SYN,ACK", "SYN,ACK", "-j", "WWCAP_HOST_SYNACK")
        iptables("-t", "mangle", "-A", "WWCAP_HOST_SYNACK")
        tcp = struct.pack("!HHIIBBHHH", 44007, port, 12345, 0, 0x50, 2, 32768, 0, 0)
        pseudo = socket.inet_aton("127.0.0.2") + socket.inet_aton("127.0.0.1") + struct.pack("!BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        before = counters("WWCAP_EXCLUDED_CT")
        send_ipv4(sender, "127.0.0.2", "127.0.0.1", 6, tcp, 12)
        deadline = time.monotonic() + 3
        while counters("WWCAP_HOST_SYNACK")[0] == 0:
            assert time.monotonic() < deadline, "excluded TCP did not reach the host listener"
            time.sleep(0.02)
        require_tracked(before)


def expect_no_delivery(receiver):
    try:
        packet = receiver.recv(65535)
    except TimeoutError:
        return
    raise AssertionError(f"captured packet reached the host UDP socket: {packet!r}")


def exercise_overlapping_sources(sender, rules_by_source, startup_log):
    primary = capture_queue_numbers(rules_by_source["127.0.0.2"])
    secondary = capture_queue_numbers(rules_by_source["127.0.0.2/31"])
    assert rules_by_source["127.0.0.2/31"] == rules_by_source["127.0.0.4"], rules_by_source
    assert len(primary) == 1 and len(secondary) == 2 and primary.isdisjoint(secondary), (primary, secondary)

    # -I gives the later-started device precedence. Independent tunnel chains
    # need not start in the order they appear in the configuration.
    primary_first = startup_log.index("CaptureDevice: notrack-test up") > startup_log.index("CaptureDevice: overlap up")
    sources = list(rules_by_source)
    assert (sources.index("127.0.0.2") < sources.index("127.0.0.2/31")) == primary_first, sources
    first_queues = primary if primary_first else secondary
    # Both devices accept 252. Only the primary accepts 251 and only the
    # secondary accepts 253, so an excluded protocol has to reach its peer.
    for protocol, expected_queues in ((252, first_queues), (251, primary), (253, secondary)):
        before = {q: row["sequence"] for q, row in queue_statistics().items()}
        send_ipv4(sender, "127.0.0.2", "127.0.0.1", protocol, bytes(8), protocol)
        expect_capture_count(sum(before.values()) + 1)
        after = queue_statistics()
        assert sum(after[q]["sequence"] - before[q] for q in expected_queues) == 1, (protocol, expected_queues, after)


def run(binary, directory, exclude_protocols):
    # Link-layer loopback injection starts at ingress, with no OUTPUT conntrack
    # attachment. These namespace-local settings admit its local source/route.
    command("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.lo.rp_filter=0",
            "net.ipv4.conf.lo.accept_local=1", "net.ipv4.conf.lo.route_localnet=1")
    command("ip", "route", "add", "203.0.113.0/24", "dev", "lo")

    config = {"name": "capture-notrack", "nodes": [
        {"name": "capture", "type": "RawSocket", "next": "sink", "settings": {
            "fragment-policy": "preserve-fragments", "capture-device-name": "notrack-test", "capture-ips": ["127.0.0.2"],
            "capture-filter-mode": "source-ip", "skip-sysctl": True,
        }},
        {"name": "sink", "type": "BlackHole", "settings": {"mode": "passive"}},
    ]}
    expected_queues = {"notrack-test": 1}
    if exclude_protocols:
        # A direct rule and a private-chain jump compete for the same source.
        config["nodes"][0]["settings"]["multi-queue"] = False
        expected_queues["overlap"] = 2
        config["nodes"][0]["settings"]["dont-capture-protocols"] = [0, 1, 6, 6, 253, 255]
        config["nodes"].extend([
            {"name": "overlap", "type": "RawSocket", "next": "overlap-sink", "settings": {
                "fragment-policy": "preserve-fragments", "capture-device-name": "overlap",
                "capture-ips": ["127.0.0.2/31", "127.0.0.4"], "capture-protocols": [252, 253],
                "capture-filter-mode": "source-ip", "skip-sysctl": True,
            }},
            {"name": "overlap-sink", "type": "BlackHole", "settings": {"mode": "passive"}},
        ])
    core = {
        "configs": ["config.json"],
        "misc": {"workers": max(expected_queues.values()), "ram-profile": "client", "mtu": 1500,
                 "try-enabling-bbr": False},
        "log": {"path": "log/", **{
            name: {"loglevel": "DEBUG", "file": name + ".log", "console": True}
            for name in ("internal", "core", "network", "dns")
        }},
    }
    (directory / "config.json").write_text(json.dumps(config))
    (directory / "core.json").write_text(json.dumps(core))

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, \
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(0.3)
        port = receiver.getsockname()[1]
        sender.bind(("lo", 0))
        iptables("-t", "mangle", "-N", "WWCAP_TEST_CT")
        iptables("-t", "mangle", "-A", "PREROUTING", "-p", "udp", "--dport", str(port), "-j", "WWCAP_TEST_CT")
        iptables("-t", "mangle", "-A", "WWCAP_TEST_CT", "-m", "conntrack", "--ctstate", "UNTRACKED")
        iptables("-t", "mangle", "-A", "WWCAP_TEST_CT", "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED")

        send_packet(sender, "127.0.0.2", "127.0.0.1", port, b"before", 1)
        require(receiver.recv(65535) == b"before")
        expect_counters((0, 1))

        with (directory / "stdout.log").open("w") as log:
            with Process([binary], cwd=directory, log=log, cleanup_signal=signal.SIGTERM, terminate_timeout=15) as process:
                deadline = time.monotonic() + 10
                while True:
                    startup_log = (directory / "stdout.log").read_text()
                    if all(f"CaptureDevice: {name} up with {count} worker-owned receive queue(s)" in startup_log
                           for name, count in expected_queues.items()):
                        break
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError("capture did not become ready")
                    time.sleep(0.05)

                input_rules = iptables("-S", "INPUT")
                assert "WWCAP_" not in input_rules, input_rules
                rules_by_source = capture_rules_by_source(exclude_protocols, direct_sources={"127.0.0.2"})
                expected_sources = {"127.0.0.2", "127.0.0.2/31", "127.0.0.4"} if exclude_protocols else {"127.0.0.2"}
                assert set(rules_by_source) == expected_sources, rules_by_source
                require("WWRAW_NOTRACK_" in iptables("-t", "raw", "-S", "OUTPUT"))

                send_packet(sender, "127.0.0.2", "127.0.0.1", port, b"captured", 2)
                expect_counters((0, 1))
                expect_capture_count(1)
                expect_no_delivery(receiver)

                # Ordinary raw priority preserves defragmentation: the two
                # wire fragments enter NFQUEUE as one complete datagram.
                send_packet(sender, "127.0.0.2", "127.0.0.1", port, bytes(1400), 3, fragmented=True)
                expect_counters((0, 1))
                expect_capture_count(2)
                expect_no_delivery(receiver)

                send_packet(sender, "127.0.0.3", "127.0.0.1", port, b"unrelated", 4)
                require(receiver.recv(65535) == b"unrelated")
                expect_counters((0, 2))
                # The miss must also traverse later rules in the same raw chain.
                late_drop = ("PREROUTING", "-s", "127.0.0.3", "-p", "udp", "--dport", str(port), "-j", "DROP")
                iptables("-t", "raw", "-A", *late_drop)
                send_packet(sender, "127.0.0.3", "127.0.0.1", port, b"blocked", 7)
                expect_no_delivery(receiver)
                expect_counters((0, 2))

                # Same capture source, nonlocal destination: keep tracking.
                # TTL 1 prevents recirculation if this namespace forwards on lo.
                send_packet(sender, "127.0.0.2", "203.0.113.1", port, b"transit", 5, ttl=1)
                expect_counters((0, 3))
                expect_capture_count(2)
                # A selected source is insufficient: early capture excludes
                # local broadcast/multicast destinations as well as transit.
                for index, destination in enumerate(("255.255.255.255", "239.1.2.3")):
                    send_packet(sender, "127.0.0.2", destination, port, b"non-unicast", 20 + index)
                    expect_counters((0, 4 + index))
                    expect_capture_count(2)
                require("WWCAP" not in iptables("-t", "raw", "-S", "OUTPUT"))

                if exclude_protocols:
                    exercise_protocol_exclusions(sender)
                    exercise_overlapping_sources(sender, rules_by_source, startup_log)

                process.terminate()
                require(process.wait(timeout=15) in (0, 143))
                require("WWCAP" not in iptables("-t", "raw", "-S"))
                iptables("-t", "raw", "-C", *late_drop)
                require("WWCAP" not in iptables("-S", "INPUT"))
                require("WWRAW_NOTRACK_" not in iptables("-t", "raw", "-S", "OUTPUT"))
                send_packet(sender, "127.0.0.2", "127.0.0.1", port, b"restored", 6)
                require(receiver.recv(65535) == b"restored")
                expect_counters((0, 6))


def queue_statistics():
    # NFQUEUE's proc row reports queue number, peer, backlog, copy settings,
    # kernel drops, userspace drops and the monotonically assigned packet ID.
    rows = {}
    for line in Path("/proc/net/netfilter/nfnetlink_queue").read_text().splitlines():
        fields = [int(value) for value in line.split()]
        assert len(fields) >= 8, line
        rows[fields[0]] = {"pending": fields[2], "dropped": fields[5],
                           "user_dropped": fields[6], "sequence": fields[7]}
    return rows


def expect_capture_count(expected):
    deadline = time.monotonic() + 3
    while True:
        actual = sum(row["sequence"] for row in queue_statistics().values())
        if actual == expected:
            return
        assert time.monotonic() < deadline, ("NFQUEUE packet count", expected, actual)
        time.sleep(0.02)


def receive_worker(protocol, source_word, destination_word, mode, workers):
    # Independent transcription of the frozen common32 contract for this
    # fixture's 127.0.0.2 -> 127.0.0.1 pair. Unsigned operations wrap at 32 bits.
    if protocol not in (socket.IPPROTO_TCP, socket.IPPROTO_UDP) and mode == "peer":
        source_word = destination_word = 0
    constant, mask = 0x9E3779B1, 0xFFFFFFFF
    source = int.from_bytes(socket.inet_aton("127.0.0.2"), "big")
    destination = int.from_bytes(socket.inet_aton("127.0.0.1"), "big")

    def endpoint_mix(value):
        value ^= value >> 16
        value = (value * 0x85EBCA6B) & mask
        return value ^ (value >> 13)

    first = endpoint_mix(source ^ ((source_word * constant) & mask))
    second = endpoint_mix(destination ^ ((destination_word * constant) & mask))
    value = (((first + second) & mask) ^ protocol) * constant & mask
    value ^= value >> 16
    return value % workers


class AcceptQueue:
    """One namespace-local NFQUEUE listener for the real NF_ACCEPT resume case."""

    def __init__(self, number):
        self.number = number
        self.sequence = 0
        self.socket = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)  # NETLINK_NETFILTER
        self.socket.bind((0, 0))
        self.socket.settimeout(3)
        try:
            self.request(2, 1, struct.pack("!BBH", 1, 0, 0))  # CFG_CMD_BIND
            self.request(2, 2, struct.pack("!IB", 65535, 2))  # COPY_PACKET
        except BaseException:
            self.socket.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.socket.close()

    def messages(self):
        data, address = self.socket.recvfrom(65536)
        assert address[0] == 0, ("NFQUEUE message was not from kernel", address)
        at = 0
        while at < len(data):
            assert len(data) - at >= 16, data
            length, kind, _flags, sequence, _pid = struct.unpack_from("=IHHII", data, at)
            assert 16 <= length <= len(data) - at, (length, len(data), at)
            yield kind, sequence, data[at + 16:at + length]
            at += (length + 3) & ~3

    def request(self, operation, attribute, payload):
        self.sequence += 1
        attribute_length = 4 + len(payload)
        body = struct.pack("!BBH", 0, 0, self.number)
        body += struct.pack("=HH", attribute_length, attribute) + payload
        body += bytes((-attribute_length) % 4)
        header = struct.pack("=IHHII", 16 + len(body), (3 << 8) | operation, 5,
                             self.sequence, 0)  # REQUEST | ACK
        self.socket.sendto(header + body, (0, 0))
        replies = list(self.messages())
        assert len(replies) == 1, replies
        kind, sequence, reply = replies[0]
        assert kind == 2 and sequence == self.sequence, replies  # NLMSG_ERROR carries ACK
        error = struct.unpack_from("=i", reply)[0]
        assert error == 0, ("NFQUEUE request failed", operation, attribute, error)

    def accept_one(self):
        messages = list(self.messages())
        assert len(messages) == 1 and messages[0][0] == 3 << 8, messages
        body = messages[0][2]
        assert len(body) >= 4 and struct.unpack_from("!H", body, 2)[0] == self.number, body
        attributes = {}
        at = 4
        while at < len(body):
            assert len(body) - at >= 4, body
            length, kind = struct.unpack_from("=HH", body, at)
            assert 4 <= length <= len(body) - at, (length, len(body), at)
            attributes[kind & 0x3fff] = body[at + 4:at + length]
            at += (length + 3) & ~3
        packet_id = struct.unpack_from("!I", attributes[1])[0]
        self.request(1, 2, struct.pack("!II", 1, packet_id))  # NF_ACCEPT / VERDICT_HDR
        return attributes[10]  # NFQA_PAYLOAD


def exercise_tree_boundaries_and_accept(sender, collector, process, expected, rules, queue_numbers):
    queues = sorted(queue_numbers)
    assert len(queues) == 3, queues
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(3)
        port = receiver.getsockname()[1]
        ports = {}
        for source_port in range(20000, 30000):
            lane = receive_worker(17, source_port, port, "prefix", 3)
            ports.setdefault(lane, source_port)
            if len(ports) == 3:
                break
        assert set(ports) == {0, 1, 2}, ports
        # Q=3 has global splits 1 and 2: this covers each split-1, split, and
        # both extreme buckets using real emitted filters in the raw table.
        for lane in range(3):
            ident = 60000 + lane
            payload = b"tree-boundary-" + bytes([lane])
            udp = struct.pack("!HHHH", ports[lane], port, len(payload) + 8, 0) + payload
            before = queue_statistics()
            expected[ident] = send_ipv4(sender, "127.0.0.2", "127.0.0.1", 17, udp, ident)[0]
            collector.wait(process, lambda: len(collector.packets) == len(expected), time.monotonic() + 5)
            after = queue_statistics()
            assert [after[q]["sequence"] - before[q]["sequence"] for q in queues] == \
                [int(index == lane) for index in range(3)], (lane, before, after)

        before = queue_statistics()
        send_packet(sender, "127.0.0.3", "127.0.0.1", port, b"source-miss", 700)
        require(receiver.recv(65535) == b"source-miss")
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, 253) as excluded:
            excluded.bind(("127.0.0.1", 0))
            excluded.settimeout(3)
            packet = send_ipv4(sender, "127.0.0.2", "127.0.0.1", 253, b"protocol-miss", 701)[0]
            require(excluded.recv(65535) == packet)
        command("ip", "route", "replace", "203.0.113.0/24", "dev", "lo")
        nonlocal_match = ("-s", "127.0.0.2", "-d", "203.0.113.1", "-p", "udp", "--dport", str(port))
        iptables("-t", "mangle", "-N", "WWFLOW_NONLOCAL")
        iptables("-t", "mangle", "-A", "PREROUTING", *nonlocal_match, "-j", "WWFLOW_NONLOCAL")
        iptables("-t", "mangle", "-A", "WWFLOW_NONLOCAL")
        try:
            send_packet(sender, "127.0.0.2", "203.0.113.1", port, b"nonlocal", 702, ttl=1)
            expect_counters((1,), "WWFLOW_NONLOCAL")
            require(queue_statistics() == before, "entry admission misses reached an NFQUEUE")
        finally:
            iptables("-t", "mangle", "-D", "PREROUTING", *nonlocal_match, "-j", "WWFLOW_NONLOCAL")
            iptables("-t", "mangle", "-D", "WWFLOW_NONLOCAL")
            iptables("-t", "mangle", "-X", "WWFLOW_NONLOCAL")

        # Redirect only the selected highest leaf to a test queue; preserve the
        # production predicates, all gotos, and every sibling's bound listener.
        # Restore the exact leaf before WaterWall's ownership cleanup runs.
        selected = [line for line in rules if capture_queue_numbers([line]) == {queues[-1]}]
        assert len(selected) == 1, selected
        original = shlex.split(selected[0])
        chain = original[1]
        chain_rules = [line for line in iptables("-t", "raw", "-S", chain).splitlines()
                       if line.startswith("-A ")]
        position = chain_rules.index(selected[0]) + 1
        unused = next(number for number in range(65000, 65536) if number not in queue_statistics())
        substitute = original[2:]
        substitute[substitute.index("--queue-num") + 1] = str(unused)
        witness = ("-s", "127.0.0.2", "-p", "udp", "--dport", str(port))
        for table, counter in (("raw", "WWFLOW_RAW"), ("mangle", "WWFLOW_HOST")):
            iptables("-t", table, "-N", counter)
            iptables("-t", table, "-A", "PREROUTING", *witness, "-j", counter)
            iptables("-t", table, "-A", counter)
        iptables("-t", "raw", "-R", chain, str(position), *substitute)
        try:
            for accepted in (False, True):
                listener = AcceptQueue(unused) if accepted else contextlib.nullcontext()
                with listener as queue:
                    before = queue_statistics()
                    payload = b"accept-once" if accepted else b"bypass-once"
                    udp = struct.pack("!HHHH", ports[2], port, len(payload) + 8, 0) + payload
                    packet = send_ipv4(sender, "127.0.0.2", "127.0.0.1", 17, udp, 60100 + int(accepted))[0]
                    if accepted:
                        require(queue.accept_one() == packet, "test listener did not receive the selected upper leaf")
                    require(receiver.recv(65535) == payload)
                    receiver.settimeout(0.1)
                    expect_no_delivery(receiver)
                    receiver.settimeout(3)
                    after = queue_statistics()
                    assert all(after[q]["sequence"] == before[q]["sequence"] for q in queues), \
                        ("accepted/bypassed packet fell through into a sibling queue", before, after)
            require(counters("WWFLOW_HOST") == (2,), "normal host processing did not run exactly once per packet")
            require(counters("WWFLOW_RAW", "raw") == (0,), "accepted packet resumed inside the queued table")
        finally:
            iptables("-t", "raw", "-R", chain, str(position), *original[2:])
            for table, counter in (("raw", "WWFLOW_RAW"), ("mangle", "WWFLOW_HOST")):
                iptables("-t", table, "-D", "PREROUTING", *witness, "-j", counter)
                iptables("-t", table, "-D", counter)
                iptables("-t", table, "-X", counter)


class PacketCollector:
    """Read the ordinary IPv4 framing on every real worker-owned TCP carrier."""

    def __init__(self, stack):
        self.stack = stack
        self.listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.setblocking(False)
        self.selector = stack.enter_context(selectors.DefaultSelector())
        self.selector.register(self.listener, selectors.EVENT_READ)
        self.buffers = {}
        self.packets = {}
        self.packet_streams = {}
        self.delivered = {}

    def wait(self, process, predicate, deadline):
        while not predicate():
            process.check_running("capture exited while collecting worker output")
            remaining = deadline - time.monotonic()
            assert remaining > 0, ("capture collector timed out", len(self.buffers), len(self.packets))
            for key, _ in self.selector.select(min(remaining, 0.1)):
                stream = key.fileobj
                if stream is self.listener:
                    stream, _ = self.listener.accept()
                    self.stack.enter_context(stream)
                    stream.setblocking(False)
                    self.selector.register(stream, selectors.EVENT_READ)
                    self.buffers[stream] = bytearray()
                    self.delivered[stream] = 0
                    continue
                data = stream.recv(65535)
                assert data, "worker carrier closed before capture finished"
                buffer = self.buffers[stream]
                buffer.extend(data)
                while len(buffer) >= 20:
                    length = struct.unpack_from("!H", buffer, 2)[0]
                    assert buffer[0] >> 4 == 4 and length >= 20, bytes(buffer[:20])
                    if len(buffer) < length:
                        break
                    packet = bytes(buffer[:length])
                    del buffer[:length]
                    ident = struct.unpack_from("!H", packet, 4)[0]
                    assert ident not in self.packets, ("duplicate captured packet", ident)
                    self.packets[ident] = packet
                    self.packet_streams[ident] = stream
                    self.delivered[stream] += 1


def run_queue_receive(binary, directory, single_queue, opaque_mode, workers=4):
    command("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.lo.rp_filter=0",
            "net.ipv4.conf.lo.accept_local=1", "net.ipv4.conf.lo.route_localnet=1")
    baseline_tasks = None
    # The write-only baseline has the same worker/carrier topology and avoids
    # assuming how many unrelated runtime service threads an installation uses.
    for capture in (False, True):
        case = directory / ("capture" if capture else "write-only")
        case.mkdir()
        with contextlib.ExitStack() as stack:
            collector = PacketCollector(stack)
            settings = {"raw-device-name": "queue-writer", "capture-device-name": "queue-test",
                        "fragment-policy": "preserve-fragments", "skip-sysctl": True}
            if opaque_mode is not None:
                settings["opaque-flow-mode"] = opaque_mode
            if capture:
                settings.update({"capture-ips": ["127.0.0.2"], "capture-filter-mode": "source-ip",
                                 "multi-queue": not single_queue, "dont-capture-protocols": [253]})
            nodes = [
                {"name": "capture", "type": "RawSocket", "next": "decoder", "settings": settings},
                # All injected protocols are unrelated to Ping6 protocol 58 and are
                # passed through unchanged. Auto still selects one peer mode
                # for the whole device; omission stays prefix at this decoder.
                {"name": "decoder", "type": "Ping6Server", "next": "packets", "settings": {}},
                {"name": "packets", "type": "PacketsToStream", "next": "output"},
                {"name": "output", "type": "TcpConnector", "settings": {
                    "address": "127.0.0.1", "port": collector.listener.getsockname()[1]}},
            ]
            core = {"configs": ["config.json"],
                    "misc": {"workers": workers, "ram-profile": "client", "mtu": 1500,
                             "try-enabling-bbr": False},
                    "log": {"path": "log/", **{
                        name: {"loglevel": "DEBUG", "file": name + ".log", "console": True}
                        for name in ("internal", "core", "network", "dns")}}}
            (case / "config.json").write_text(json.dumps({"name": "capture-queues", "nodes": nodes}))
            (case / "core.json").write_text(json.dumps(core))
            log = stack.enter_context((case / "stdout.log").open("w"))
            with Process([binary], cwd=case, log=log, cleanup_signal=signal.SIGTERM,
                         terminate_timeout=15) as process:
                deadline = time.monotonic() + 15
                collector.wait(process, lambda: len(collector.buffers) == workers, deadline)
                task_count = len(list(Path(f"/proc/{process.child.pid}/task").iterdir()))
                if not capture:
                    baseline_tasks = task_count
                    require("WWCAP_" not in iptables("-S", "INPUT"))
                    require("WWCAP_" not in iptables("-t", "raw", "-S"))
                else:
                    assert task_count == baseline_tasks, ("capture added a reader thread", baseline_tasks, task_count)
                    requested_mode = opaque_mode or "prefix"
                    effective_mode = "peer" if requested_mode == "auto" else requested_mode
                    selection_reason = "direct upstream Ping6Server decoder" if requested_mode == "auto" else "configured mode"
                    startup_log = (case / "stdout.log").read_text()
                    assert (f"opaque-flow-mode requested={requested_mode} effective={effective_mode} "
                            f"reason={selection_reason}") in startup_log
                    rules_by_source = capture_rules_by_source(protocol_filter=True,
                                                             direct_sources={"127.0.0.2"} if single_queue else set())
                    assert set(rules_by_source) == {"127.0.0.2"}, rules_by_source
                    rules = rules_by_source["127.0.0.2"]
                    require("WWCAP_" not in iptables("-S", "INPUT"))
                    queue_numbers = capture_queue_numbers(rules)
                    assert len(queue_numbers) == (1 if single_queue else workers), rules
                    assert f"up with {len(queue_numbers)} worker-owned receive queue(s), opaque-flow-mode={effective_mode}" in startup_log
                    spread = opaque_mode == "spread"
                    assert len(rules) == (1 if single_queue else 2 * (workers - 1) + (workers + 1 if spread else 0)), rules
                    if not single_queue:
                        opaque_rules = [line for line in rules if shlex.split(line)[1].endswith("_O")]
                        assert len(opaque_rules) == (workers if spread else 0), rules
                        assert sum("--mode random" in line for line in opaque_rules) == (workers - 1 if spread else 0), rules
                        assert all("--mode nth" not in line for line in opaque_rules), rules
                    before = queue_statistics()
                    assert queue_numbers == set(before), before

                    sender = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                                socket.htons(0x0800)))
                    sender.bind(("lo", 0))
                    expected = {}
                    # Fixed IP pair and destination ports: only source ports
                    # change within each protocol's 128 independent flows.
                    for protocol in (socket.IPPROTO_UDP, socket.IPPROTO_TCP):
                        protocol_before = queue_statistics()
                        delivery_before = collector.delivered.copy()
                        expected_lanes = [0] * workers
                        for number in range(128):
                            ident = 1000 + protocol * 128 + number
                            payload = struct.pack("!I", ident) + b"worker-owned-capture"
                            source_port = (20000 if protocol == socket.IPPROTO_UDP else 22000) + number
                            destination_port = 49000 if protocol == socket.IPPROTO_UDP else 49001
                            if protocol == socket.IPPROTO_UDP:
                                body = struct.pack("!HHHH", source_port, destination_port, len(payload) + 8, 0) + payload
                            else:
                                body = struct.pack("!HHIIBBHHH", source_port, destination_port,
                                                   ident, 0, 0x50, 2, 32768, 0, 0) + payload
                            expected_lanes[receive_worker(protocol, source_port, destination_port,
                                                          effective_mode, workers)] += 1
                            expected[ident] = send_ipv4(sender, "127.0.0.2", "127.0.0.1",
                                                        protocol, body, ident)[0]
                            if (number + 1) % 16 == 0:
                                collector.wait(process, lambda: len(collector.packets) == len(expected),
                                               time.monotonic() + 5)
                        protocol_after = queue_statistics()
                        protocol_deltas = {queue: protocol_after[queue]["sequence"]
                                           - protocol_before[queue]["sequence"] for queue in queue_numbers}
                        assert all(delta > 0 for delta in protocol_deltas.values()), \
                            ("protocol ports did not spread receive work", protocol, protocol_deltas)
                        expected_queue_counts = [128] if single_queue else expected_lanes
                        assert [protocol_deltas[queue] for queue in sorted(queue_numbers)] == expected_queue_counts, \
                            ("native kernel queue placement differs from H32", protocol, protocol_deltas, expected_lanes)
                        processing_deltas = [count - delivery_before[stream]
                                             for stream, count in collector.delivered.items()]
                        assert sorted(processing_deltas) == sorted(expected_lanes), \
                            ("native processing placement differs from H32", protocol, processing_deltas, expected_lanes)
                    # Stable prefixes ignore later bytes. Changing prefixes
                    # select H32 lanes in prefix mode; peer ignores those words.
                    # Spread retains its random queue/software cursor contract.
                    opaque_packets = 128
                    for protocol in (1, 49, 50, 132):
                        for varied_prefix in (False, True):
                            protocol_before = queue_statistics()
                            delivery_before = collector.delivered.copy()
                            expected_lanes = [0] * workers
                            batch_ids = []
                            for number in range(opaque_packets):
                                ident = (30000 if varied_prefix else 10000) + protocol * opaque_packets + number
                                source_word = 12000 + (number if varied_prefix else 0)
                                body = struct.pack("!HHI", source_word, 443, ident) + b"opaque-distribution"
                                expected[ident] = send_ipv4(sender, "127.0.0.2", "127.0.0.1", protocol, body, ident)[0]
                                batch_ids.append(ident)
                                if not spread:
                                    expected_lanes[receive_worker(protocol, source_word, 443,
                                                                  effective_mode, workers)] += 1
                                if (number + 1) % 16 == 0:
                                    collector.wait(process, lambda: len(collector.packets) == len(expected),
                                                   time.monotonic() + 5)
                            protocol_after = queue_statistics()
                            queue_deltas = {queue: protocol_after[queue]["sequence"] - protocol_before[queue]["sequence"]
                                            for queue in queue_numbers}
                            assert sum(queue_deltas.values()) == opaque_packets, (protocol, queue_deltas)
                            if spread:
                                assert all(queue_deltas.values()), ("opaque receive did not spread", protocol, queue_deltas)
                                if single_queue:
                                    expected_processing = [opaque_packets // workers] * workers
                                else:
                                    # Frozen broad gate for 128 packets on four
                                    # random lanes: each gets 8..64 packets.
                                    # Exact random/per-CPU sequences are not compared.
                                    assert all(8 <= count <= 64 for count in queue_deltas.values()), \
                                        ("opaque random queue distribution clustered", protocol, queue_deltas)
                                    expected_processing = sorted(queue_deltas.values())
                            else:
                                expected_queue_counts = [opaque_packets] if single_queue else expected_lanes
                                assert [queue_deltas[queue] for queue in sorted(queue_numbers)] == expected_queue_counts, \
                                    ("opaque kernel placement differs from H32", effective_mode, protocol,
                                     varied_prefix, queue_deltas, expected_lanes)
                                expected_processing = sorted(expected_lanes)
                                if not varied_prefix or effective_mode == "peer":
                                    assert sum(delta > 0 for delta in expected_lanes) == 1, expected_lanes
                                    streams = {collector.packet_streams[ident] for ident in batch_ids}
                                    batch_id_set = set(batch_ids)
                                    received_ids = [ident for ident in collector.packets if ident in batch_id_set]
                                    assert len(streams) == 1 and received_ids == batch_ids, \
                                        ("stable receive key lost FIFO order", effective_mode, protocol, received_ids)
                                else:
                                    assert all(expected_lanes), ("varied prefixes did not use every worker", expected_lanes)
                            processing_deltas = [count - delivery_before[stream]
                                                 for stream, count in collector.delivered.items()]
                            assert sorted(processing_deltas) == expected_processing, \
                                ("opaque processing did not follow mode/H32", opaque_mode, protocol,
                                 varied_prefix, processing_deltas, expected_processing)
                    if workers == 3:
                        exercise_tree_boundaries_and_accept(sender, collector, process, expected, rules, queue_numbers)
                    assert collector.packets == expected, "captured payload changed or was lost"
                    assert len(collector.delivered) == workers and all(collector.delivered.values()), \
                        ("packet processing did not use every configured worker", collector.delivered)
                    after = queue_statistics()
                    deltas = {queue: after[queue]["sequence"] - before[queue]["sequence"]
                              for queue in queue_numbers}
                    assert all(delta > 0 for delta in deltas.values()), ("ports did not spread receive work", deltas)
                    assert sum(deltas.values()) == len(expected), ("unexpected capture count", deltas, len(expected))
                    assert all(after[queue]["pending"] == 0 and after[queue]["dropped"] == 0
                               and after[queue]["user_dropped"] == 0 for queue in queue_numbers), after
                    print(f"opaque mode={requested_mode}/{effective_mode} receive queues={len(queue_numbers)} "
                          f"packets={deltas} processing workers={workers} "
                          f"threads={task_count} (write-only={baseline_tasks})")
                process.terminate()
                require(process.wait(timeout=15) in (0, 143))
                require("WWCAP" not in iptables("-S", "INPUT"))
                require("WWCAP" not in iptables("-t", "raw", "-S"))
                require("WWRAW_NOTRACK" not in iptables("-t", "raw", "-S", "OUTPUT"))
                if capture:
                    require(not queue_statistics(), "capture left a bound NFQUEUE after shutdown")


def run_busy_root_cleanup(binary, directory):
    """A foreign root reference must not retain unrelated empty child chains."""
    config = {"name": "busy-root", "nodes": [
        {"name": "capture", "type": "RawSocket", "next": "sink", "settings": {
            "capture-device-name": "busy-root", "capture-filter-mode": "source-ip",
            "capture-ips": ["127.0.0.2"], "capture-protocols": [17],
            "opaque-flow-mode": "prefix", "skip-sysctl": True}},
        {"name": "sink", "type": "BlackHole", "settings": {"mode": "passive"}},
    ]}
    core = {"configs": ["config.json"],
            "misc": {"workers": 4, "ram-profile": "client", "mtu": 1500, "try-enabling-bbr": False},
            "log": {"path": "log/", **{
                name: {"loglevel": "DEBUG", "file": name + ".log", "console": True}
                for name in ("internal", "core", "network", "dns")}}}
    (directory / "config.json").write_text(json.dumps(config))
    (directory / "core.json").write_text(json.dumps(core))
    administrator_chain = "WWADMIN_CAPTURE_REFERENCE"
    owned_chains = set()
    root = None
    foreign_chain_created = reference_installed = False
    try:
        with Process([binary], cwd=directory, log_path=directory / "stdout.log",
                     cleanup_signal=signal.SIGTERM, terminate_timeout=15) as process:
            deadline = time.monotonic() + 15
            while "CaptureDevice: busy-root up with 4 worker-owned receive queue(s)" not in process.log_path.read_text():
                process.check_running("capture failed to publish the busy-root tree")
                assert time.monotonic() < deadline, "busy-root tree did not become ready"
                time.sleep(0.05)
            before = iptables("-t", "raw", "-S").splitlines()
            owned_chains = {line.split()[1] for line in before if line.startswith("-N WWCAP_")}
            entries = [shlex.split(line) for line in before
                       if line.startswith("-A PREROUTING ") and "WWCAP_ENTRY_" in line]
            assert len(owned_chains) == 3 and len(entries) == 1, before
            root = entries[0][entries[0].index("-j") + 1]
            assert root in owned_chains, (root, owned_chains)
            iptables("-t", "raw", "-N", administrator_chain)
            foreign_chain_created = True
            iptables("-t", "raw", "-A", administrator_chain, "-j", root)
            reference_installed = True
            process.terminate()
            require(process.wait(timeout=15) in (0, 143))
            after = iptables("-t", "raw", "-S").splitlines()
            remaining = {line.split()[1] for line in after if line.startswith("-N WWCAP_")}
            rules = [shlex.split(line) for line in after if line.startswith("-A ")]
            assert not any(fields[1] in owned_chains or
                           ("--comment" in fields and fields[fields.index("--comment") + 1].startswith("WWCAP_"))
                           for fields in rules), ("shutdown retained owned rules", after)
            assert remaining == {root}, ("busy root stranded unrelated empty chains", remaining, {root})
            assert ["-A", administrator_chain, "-j", root] in rules, "cleanup removed the foreign reference"
            require(not queue_statistics(), "busy-root cleanup left bound queues")
    finally:
        if reference_installed:
            iptables("-t", "raw", "-D", administrator_chain, "-j", root)
        if foreign_chain_created:
            iptables("-t", "raw", "-X", administrator_chain)
        # The test owns this namespace and knows these exact generated names.
        # Remove intentionally retained empty chains after checking the result.
        remaining = {line.split()[1] for line in iptables("-t", "raw", "-S").splitlines()
                     if line.startswith("-N WWCAP_")}
        for chain in sorted(owned_chains & remaining):
            iptables("-t", "raw", "-X", chain)


def run_partial_tree_failure(binary, directory):
    """Refuse the second entry, then require complete rollback before fallback."""
    wrapper = directory / "bin"
    wrapper.mkdir()
    real_iptables = shutil.which("iptables")
    assert real_iptables, "iptables is unavailable"
    (wrapper / "iptables").write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, subprocess, sys\n"
        "from pathlib import Path\n"
        f"real = {real_iptables!r}\n"
        "args = sys.argv[1:]\n"
        "record = Path('entry-failure.json')\n"
        "state = json.loads(record.read_text()) if record.exists() else {'entries': 0}\n"
        "if '-I' in args and 'PREROUTING' in args and any(a.startswith('WWCAP_ENTRY_') for a in args):\n"
        "    state['entries'] += 1\n"
        "    if state['entries'] == 2:\n"
        "        state['snapshot'] = subprocess.check_output([real, '-w', '5', '-t', 'raw', '-S'], text=True, timeout=5)\n"
        "        record.write_text(json.dumps(state))\n"
        "        sys.exit(42)\n"
        "    record.write_text(json.dumps(state))\n"
        "os.execv(real, [real, *args])\n")
    (wrapper / "iptables").chmod(0o755)
    environment = os.environ.copy()
    environment["PATH"] = str(wrapper) + os.pathsep + environment["PATH"]
    config = {"name": "partial-tree", "nodes": [
        {"name": "capture", "type": "RawSocket", "next": "sink", "settings": {
            "capture-device-name": "partial-tree", "capture-filter-mode": "source-ip",
            "capture-ips": ["127.0.0.2", "127.0.0.4"], "capture-protocols": [17],
            "fragment-policy": "preserve-fragments", "opaque-flow-mode": "prefix", "skip-sysctl": True}},
        {"name": "sink", "type": "BlackHole", "settings": {"mode": "passive"}},
    ]}
    core = {"configs": ["config.json"],
            "misc": {"workers": 3, "ram-profile": "client", "mtu": 1500, "try-enabling-bbr": False},
            "log": {"path": "log/", **{
                name: {"loglevel": "DEBUG", "file": name + ".log", "console": True}
                for name in ("internal", "core", "network", "dns")}}}
    (directory / "config.json").write_text(json.dumps(config))
    (directory / "core.json").write_text(json.dumps(core))
    with Process([binary], cwd=directory, log_path=directory / "stdout.log", env=environment,
                 cleanup_signal=signal.SIGTERM, terminate_timeout=15) as process:
        deadline = time.monotonic() + 15
        while "CaptureDevice: partial-tree up with 1 worker-owned receive queue(s)" not in process.log_path.read_text():
            process.check_running("capture failed to recover from partial entry publication")
            assert time.monotonic() < deadline, "partial tree fallback did not become ready"
            time.sleep(0.05)
        state = json.loads((directory / "entry-failure.json").read_text())
        assert state["entries"] == 2, state
        snapshot = state["snapshot"].splitlines()
        assert len([line for line in snapshot if line.startswith("-N WWCAP_")]) == 2, snapshot
        assert len([line for line in snapshot if line.startswith("-A PREROUTING ") and "WWCAP_ENTRY_" in line]) == 1, snapshot
        rules = capture_rules_by_source(True, {"127.0.0.2", "127.0.0.4"})
        assert set(rules) == {"127.0.0.2", "127.0.0.4"}, rules
        require(len(queue_statistics()) == 1, "fallback retained extra bound queues")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
            sender.bind(("lo", 0))
            before = sum(row["sequence"] for row in queue_statistics().values())
            send_packet(sender, "127.0.0.4", "127.0.0.1", 49100, b"after-rollback", 800)
            expect_capture_count(before + 1)
        process.terminate()
        require(process.wait(timeout=15) in (0, 143))
        require("WWCAP" not in iptables("-t", "raw", "-S"), "partial startup left owned graph objects")
        require(not queue_statistics(), "partial startup left bound queues")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--exclude-protocols", action="store_true", help="exclude ICMP, TCP, and protocol-byte boundaries")
    parser.add_argument("--queue-mode", choices=("multi", "single"), help="exercise four worker capture and queue steering")
    args = parser.parse_args()
    require_private_network()
    binary = str(Path(args.binary).resolve())
    with RunDirectory(prefix="waterwall-capture-notrack-") as temporary:
        directory = Path(temporary)
        try:
            if args.queue_mode:
                for mode in (None, "prefix", "peer", "spread", "auto"):
                    mode_directory = directory / (mode or "default")
                    mode_directory.mkdir()
                    run_queue_receive(binary, mode_directory, args.queue_mode == "single", mode)
                if args.queue_mode == "multi":
                    tree_directory = directory / "three-queues"
                    tree_directory.mkdir()
                    run_queue_receive(binary, tree_directory, False, "prefix", workers=3)
                    failure_directory = directory / "partial-tree-failure"
                    failure_directory.mkdir()
                    run_partial_tree_failure(binary, failure_directory)
                    busy_directory = directory / "busy-root-cleanup"
                    busy_directory.mkdir()
                    run_busy_root_cleanup(binary, busy_directory)
            else:
                run(binary, directory, args.exclude_protocols)
        except Exception:
            for log in directory.rglob("stdout.log"):
                print(f"{log}:\n{log.read_text()[-20000:]}", file=sys.stderr)
            raise
    if args.queue_mode:
        print(f"Capture {args.queue_mode} queues, all opaque modes, H32 placement, FIFO, exact bytes and cleanup passed")
    else:
        print(f"Capture with mandatory bypass, exclusions={args.exclude_protocols}, fragments, scope, and cleanup passed")


if __name__ == "__main__":
    install_termination_handler()
    main()
