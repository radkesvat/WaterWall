"""Bounded namespace-local command mechanics; policy/rules stay in the test."""
import os
import re
import subprocess


def require_private_network():
    """Check the namespace wrapper's marker before modifying or cleaning up interfaces."""
    parent = os.environ.get("WATERWALL_TEST_PARENT_NETNS", "")
    if not re.fullmatch(r"net:\[[0-9]+\]", parent) or os.readlink("/proc/self/ns/net") == parent:
        raise RuntimeError("Run this fixture through tests/run_in_network_namespace.sh")


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=10)


def iptables(*args):
    return command("iptables", "-w", "5", *args)
