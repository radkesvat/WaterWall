#!/usr/bin/env python3
"""Explicit resolver settings/topology validation in a private namespace.

Check the worker-start checkpoint or an exact refusal status and diagnostic.
The companion transport integrations exercise actual DNS traffic.
CTest: waterwall.domainresolver_configuration.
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
from domainresolver_transport_integration import config, connector, node, UUID


def run(binary, label, nodes, valid=False, dns_options=None, diagnostic_name="DomainResolver", restricted=False,
        absent=()):
    with RunDirectory("ww-resolver-config-") as root:
        core = core_config()
        if dns_options:
            core["dns"] = dns_options
        (root / "core.json").write_text(json.dumps(core))
        (root / "config.json").write_text(json.dumps({"name": label, "nodes": nodes}))
        command = [binary, "--restricted-config"] if restricted else [binary]
        output = check_startup(command, root, label, timeout=8, shutdown_timeout=8,
                               error=None if valid else diagnostic_name)
        require(all(text not in output for text in absent), f"{label}: restricted diagnostic disclosed a name")
        require("Segmentation fault" not in output and "Assertion" not in output, f"{label}: abnormal exit")


CONSUMERS = ("TcpConnector", "UdpConnector", "TcpUdpConnector", "Router", "Socks5Client",
             "TrojanClient", "VlessClient", "VmessClient", "HttpProxyClient",
             "ConnectionToPackets")
SHARED = {"Router", "Socks5Client", "TrojanClient", "VlessClient", "VmessClient"}


def consumer_config(kind, policy="omitted", extra=None):
    settings = {"address": "dest_context->address", "port": "dest_context->port"}
    if kind in {"VlessClient", "VmessClient"}:
        settings.update(uuid=UUID, protocol="dest_context->protocol")
    elif kind == "TrojanClient":
        settings.update(password="dns-test-password", protocol="dest_context->protocol")
    elif kind == "Socks5Client":
        settings["protocol"] = "dest_context->protocol"
    elif kind == "Router":
        settings = {"rules": [{"resolver-dns": True, "target": "app-out"}]}
    elif kind == "HttpProxyClient":
        settings = {"target-address": "dest_context->address", "port": "dest_context->port"}
    elif kind == "ConnectionToPackets":
        settings = {"source-ipv4": "10.27.0.2"}
    if policy != "omitted":
        settings["dns-behaviour"] = policy
    settings.update(extra or {})
    listener = "UdpListener" if kind == "UdpConnector" else "TcpListener"
    nodes = [node("in", listener, {"address": "127.0.0.1", "port": 26750}, "consumer"),
             node("consumer", kind, settings)]
    if kind not in {"TcpConnector", "UdpConnector", "TcpUdpConnector"}:
        nodes[-1]["next"] = "app-out"
    if kind == "ConnectionToPackets":
        nodes.append(node("app-out", "BlackHole", {"mode": "passive"}))
    elif kind not in {"TcpConnector", "UdpConnector", "TcpUdpConnector"}:
        nodes.append(connector("app-out"))
    if isinstance(policy, dict) and policy.get("dns-next") == "dns-out":
        nodes.append(connector("dns-out"))
    return nodes


def packet_configuration(binary):
    # The same chain contains a normal TCP line before the bridge and a
    # shared worker packet line after it. Only the former can carry a per-flow destination.
    nodes = consumer_config("ConnectionToPackets")
    nodes[0]["next"] = "resolve"
    nodes.append(node("resolve", "DomainResolver", {}, "consumer"))
    run(binary, "mixed-normal-resolver", nodes, valid=True)

    # BlackHole accepts both layers. An independent L4 DNS route cannot
    # supply an application destination for the bridge's packet Init.
    application_error = "standalone resolution requires a layer-4 application edge"
    servers = ["127.0.0.1:53"]
    cases = (
        ("disabled", {"resolve": False}, None),
        ("native", {}, application_error),
        ("direct", {"mode": "direct", "servers": servers}, application_error),
        ("separate-dns", {"mode": "chain", "servers": servers, "dns-next": "dns-out"}, application_error),
        ("shared-dns", {"mode": "chain", "servers": servers}, "DNS egress must provide a layer-4 transport edge"),
    )
    for label, settings, refusal in cases:
        nodes = consumer_config("ConnectionToPackets")
        nodes[1]["next"] = "resolve"
        nodes.append(node("resolve", "DomainResolver", settings, "app-out"))
        if "dns-next" in settings:
            nodes.append(connector("dns-out"))
        run(binary, "packet-" + label, nodes, valid=refusal is None, diagnostic_name=refusal)


def embedded_configuration(binary, consumers):
    for kind in consumers:
        for label, policy in (("omitted", "omitted"), ("disabled", {"resolve": False}),
                              ("native", {"resolve": True}),
                              ("direct", {"resolve": True, "mode": "direct", "servers": ["127.0.0.1:53"]}),
                              ("branch", {"resolve": True, "mode": "chain", "servers": ["127.0.0.1:53"],
                                          "dns-next": "dns-out"})):
            run(binary, kind + "-" + label, consumer_config(kind, policy), True)
        # testSharedPolicy exercises malformed values once. Check that each
        # consumer invokes the parser and validates its own named branch.
        run(binary, kind + "-invalid-resolve", consumer_config(kind, {"resolve": 1}), diagnostic_name=kind)
        missing = {"resolve": True, "mode": "chain", "servers": ["127.0.0.1"], "dns-next": "missing"}
        run(binary, kind + "-missing-entry", consumer_config(kind, missing), diagnostic_name=kind)
        shared = {"resolve": True, "mode": "chain", "servers": ["127.0.0.1:53"]}
        run(binary, kind + "-default-entry", consumer_config(kind, shared), kind in SHARED, diagnostic_name=kind)
        if kind in SHARED:
            shared["dns-next"] = "consumer"
            run(binary, kind + "-named-owner", consumer_config(kind, shared), diagnostic_name=kind)

    # Top-level rejection lives in the common policy. Weighted destinations
    # have separate TCP and UDP readers, both of which must reject these keys.
    for field, value in (("domain-strategy", "only-ipv4"), ("resolve-domains", False)):
        if "TcpConnector" in consumers:
            for label, policy in (("alone", "omitted"), ("with-policy", {"resolve": False})):
                run(binary, f"TcpConnector-removed-{field}-{label}",
                    consumer_config("TcpConnector", policy, {field: value}), diagnostic_name="TcpConnector")
        for kind in ("TcpConnector", "UdpConnector"):
            if kind in consumers:
                nodes = consumer_config(kind)
                nodes[1]["settings"] = {"destinations": [
                    {"address": "127.0.0.1", "port": 53, "weight": 1, field: value}]}
                run(binary, f"{kind}-removed-weighted-{field}", nodes, diagnostic_name=kind)
    if "HttpProxyClient" in consumers:
        run(binary, "http-resolution-restriction", consumer_config("HttpProxyClient", {"resolve": True},
                                                                  {"mode": "http", "method": "GET", "body-mode": "none"}),
            diagnostic_name="HttpProxyClient")
    if "ConnectionToPackets" in consumers:
        run(binary, "ctp-family-restriction", consumer_config("ConnectionToPackets", {"resolve": True,
                                                                                    "strategy": "prefer-ipv4"}),
            diagnostic_name="ConnectionToPackets")

        packet_configuration(binary)

    if "Router" in consumers:
        shared = {"resolve": True, "mode": "chain", "servers": ["127.0.0.1:53"]}
        dns_rule = {"resolver-dns": True, "target": "app-out"}
        payload_rule = {"protocol": "http1", "target": "app-out"}
        cases = (
            ("root-sniff", shared, {"sniffing": ["http1"], "rules": [dns_rule]}),
            ("payload-first", shared, {"rules": [payload_rule, dns_rule]}),
            ("metadata-first", shared, {"rules": [dns_rule, payload_rule]}),
            ("udp-only-prefix", shared, {"rules": [dict(dns_rule, network="udp"), payload_rule]}),
            ("separate-branch", dict(shared, **{"dns-next": "dns-out"}),
             {"sniffing": ["http1"], "rules": [payload_rule]}),
            ("native", {"resolve": True}, {"sniffing": ["http1"], "rules": [payload_rule]}),
        )
        for label, policy, extra in cases:
            run(binary, "router-dns-" + label, consumer_config("Router", policy, extra), True)

    if "VmessClient" in consumers:
        shared = {"resolve": True, "mode": "chain", "servers": ["127.0.0.1:53"]}
        for framing, settings, refusal in (
                ("tcp-only", {"security": "zero", "protocol": "tcp"}, "accepts TCP streams only; cannot send UDP queries"),
                ("udp-only", {"security": "none", "protocol": "udp", "global-padding": True},
                 "accepts UDP datagrams only; cannot retry a truncated reply over TCP"),
                ("both", {"security": "aes-128-gcm", "protocol": "tcp"}, None)):
            if refusal:
                run(binary, "vmess-shared-" + framing, consumer_config("VmessClient", shared, settings),
                    diagnostic_name="shared DNS entry consumer framing " + refusal)
            for embedded in (False, True):
                if embedded:
                    nodes = consumer_config("VmessClient", {"resolve": True, "mode": "chain",
                        "servers": ["127.0.0.1:53"], "dns-next": "dns-out"})
                else:
                    nodes = config("chain", "127.0.0.1:53")
                # A selected VMess entry has no local DNS policy of its own.
                # Its per-instance framing still must accept UDP and TCP queries.
                nodes[-1] = node("dns-out", "VmessClient", {"uuid": UUID,
                    "target-address": "dest_context->address", "port": "dest_context->port", **settings}, "carrier")
                nodes.append(node("carrier", "TcpConnector", {"address": "127.0.0.1", "port": 26744,
                                                               "fastopen": False}))
                run(binary, f"vmess-entry-{framing}-{'embedded' if embedded else 'standalone'}", nodes,
                    valid=refusal is None, diagnostic_name="DNS entry dns-out (VmessClient) " + (refusal or ""))


def dns_entry_payload_modes(binary):
    for payload_mode in ("stream", "datagram", "dest_context->protocol"):
        nodes = config("chain", "127.0.0.1:53")
        nodes[-1] = node("dns-out", "UserController", {
            "auth-client-node-name": "accounts", "payload-mode": payload_mode}, "dns-peer")
        nodes.extend([connector("dns-peer"),
                      node("accounts", "AuthenticationClient", {"name": "edge", "secret": "fixture"}, "auth-out"),
                      node("auth-out", "BlackHole", {"mode": "passive"})])
        if payload_mode == "dest_context->protocol":
            run(binary, "dns-entry-dynamic", nodes, valid=True)
            continue
        detail = ("accepts TCP streams only; cannot send UDP queries" if payload_mode == "stream" else
                  "accepts UDP datagrams only; cannot retry a truncated reply over TCP")
        detail += '; set payload-mode to "dest_context->protocol"'
        run(binary, "dns-entry-" + payload_mode, nodes,
            diagnostic_name="DNS entry dns-out (UserController) " + detail)
        run(binary, "restricted-entry-" + payload_mode, nodes, restricted=True, absent=("dns-out",),
            diagnostic_name="DNS entry <restricted> (<restricted>) " + detail)

    # The embedded-owner follow-up must also hide its configured identifiers.
    nodes = [node("in", "TcpListener", {"address": "127.0.0.1", "port": 26750}, "private-owner-name"),
             node("private-owner-name", "TcpConnector", {"address": "dest_context->address",
                  "port": "dest_context->port", "dns-behaviour": {"resolve": True, "mode": "chain",
                  "dns-next": "private-entry-name", "servers": ["127.0.0.1:53"]}}),
             node("private-entry-name", "TcpConnector", {"address": "127.0.0.1", "port": 53})]
    run(binary, "restricted-embedded-entry", nodes, restricted=True,
        diagnostic_name="DNS entry <restricted> (<restricted>) accepts TCP streams only; cannot send UDP queries",
        absent=("private-owner-name", "private-entry-name", "payload-mode"))


def main():
    binary = sys.argv[1]
    install_termination_handler()
    dns_entry_payload_modes(binary)
    for mode in ("omitted", "native", "direct", "direct6", "chain", "chain-default", "shared", "shared-explicit"):
        run(binary, "valid-" + mode, config(mode, "[::1]:53" if mode == "direct6" else "127.0.0.1:53"), True)
    # An omitted DNS entry must reuse the resolved ordinary route. The combined
    # connector selects a private preparation helper separately on each line.
    nodes = config("omitted", "127.0.0.1:53")
    nodes[2]["settings"] = {"mode": "chain", "servers": ["127.0.0.1"]}
    nodes[3] = connector("app-out")
    run(binary, "valid-default-connector-entry", nodes, True)
    del nodes[2]["next"]
    nodes.pop()
    run(binary, "chain-no-default-next", nodes)
    cases = [
        ("numeric-strategy", {"strategy": 3}),
        ("uppercase-strategy", {"strategy": "ONLY-IPV4"}),
        ("strategy-alias", {"strategy": "ipv4"}),
        ("removed-domain-strategy", {"domain-strategy": "only-ipv4"}),
        ("removed-resolve-domains", {"resolve-domains": True}),
        ("mode-type", {"mode": 1}),
        ("mode-value", {"mode": "invalid"}),
        ("native-servers", {"mode": "native", "servers": ["127.0.0.1"]}),
        ("native-egress", {"dns-next": "app-out"}),
        ("direct-no-servers", {"mode": "direct"}),
        ("direct-empty-servers", {"mode": "direct", "servers": []}),
        ("direct-server-type", {"mode": "direct", "servers": [1]}),
        ("direct-server-hostname", {"mode": "direct", "servers": ["localhost:53"]}),
        ("direct-server-zero-port", {"mode": "direct", "servers": ["127.0.0.1:0"]}),
        ("direct-server-overflow-port", {"mode": "direct", "servers": ["127.0.0.1:65536"]}),
        ("direct-ignored-egress", {"mode": "direct", "servers": ["127.0.0.1"], "dns-next": "app-out"}),
        ("chain-null-egress", {"mode": "chain", "servers": ["127.0.0.1"], "dns-next": None}),
        ("chain-empty-egress", {"mode": "chain", "servers": ["127.0.0.1"], "dns-next": ""}),
        ("chain-missing-egress", {"mode": "chain", "servers": ["127.0.0.1"], "dns-next": "missing"}),
        ("chain-self", {"mode": "chain", "servers": ["127.0.0.1"], "dns-next": "resolve"}),
        ("chain-ancestor", {"mode": "chain", "servers": ["127.0.0.1"], "dns-next": "socks"}),
    ]
    for label, settings in cases:
        nodes = config("omitted", "127.0.0.1:53")
        nodes[2]["settings"] = settings
        run(binary, label, nodes)
    nodes = config("chain", "127.0.0.1:53")
    nodes += [node("other-in", "TcpListener", {"address": "127.0.0.1", "port": 26750}, "dns-out")]
    run(binary, "conflicting-predecessor", nodes, diagnostic_name="Topology:")
    nodes = config("chain", "127.0.0.1:53")
    nodes[-1] = node("dns-out", "DomainResolver", {"mode": "chain", "servers": ["127.0.0.1"],
                                                  "dns-next": "resolve"}, "bad-out")
    nodes += [node("bad-out", "BlackHole", {"mode": "passive"})]
    run(binary, "resolver-cycle", nodes, diagnostic_name="Topology:")
    for field, value in (("socket-send-buffer-size", 65536), ("socket-receive-buffer-size", 65536),
                         ("sortlist", "127.0.0.0/8"), ("resolvconf-path", "/etc/resolv.conf")):
        run(binary, "unsupported-" + field, config("direct", "127.0.0.1:53"),
            dns_options={field: value})
    embedded_configuration(binary, sys.argv[2:] or CONSUMERS)
    print("DomainResolver constructor and topology checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
