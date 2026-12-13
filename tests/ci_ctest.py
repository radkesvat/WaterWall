"""Run one CI CTest invocation or lane, checking required results and reporting wall time.

Use --only to select mandatory names, or --require to check them inside a wider
selection. Names omit the common waterwall. prefix. Example from the source root

    python3 tests/ci_ctest.py functional --require tls_roundtrip -- \
        bash tests/run_test_lane.sh functional build/linux Release
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


def skip_reason(output):
    # Export prerequisite categories only. Command output can include fixture
    # arguments, generated settings or arbitrary data from an external peer.
    for pattern, reason in (
        (r"two available CPUs", "needs two CPUs"),
        (r"kernel BPF", "kernel BPF unavailable"),
        (r"kernel WireGuard", "kernel WireGuard interface unavailable"),
        (r"requires wg", "wg or namespace harness unavailable"),
        (r"iperf3|WATERWALL_ENABLE_TUN_TCP_SPEEDTEST", "TUN benchmark disabled or iperf3 unavailable"),
        (r"ethtool", "offload tools or features unavailable"),
        (r"iptables|ip6tables", "packet filtering prerequisites unavailable"),
        (r"dbus|D-Bus", "D-Bus unavailable"),
        (r"namespace|/dev/net/tun|TUN|CAP_NET_ADMIN", "network namespace, privileges or TUN unavailable"),
    ):
        if re.search(pattern, output, re.I):
            return reason
    return "prerequisite unavailable, see job log"


def failure_detail(output):
    # Keep only recognized failure categories and source locations. Never
    # publish raw system-out, configuration files or a blanket TMPDIR archive.
    markers = ("AddressSanitizer", "ThreadSanitizer", "runtime error:", "AssertionError",
               "TimeoutError", "Build failed", "Lock acquisition failed", "execution failed")
    details = [marker for marker in markers if marker in output]
    locations = re.findall(r'(?:tests|ww|tunnels|core)/[\w./-]+\.(?:c|cc|cpp|h|py|sh)(?::|", line )\d+', output)
    details.extend(dict.fromkeys(locations[:8]))
    return ", ".join(details) or "see CTest failure output in job log"


def publish_summary(destination, lines):
    summary = "\n".join(lines) + "\n"
    print(summary, end="", flush=True)
    destination.with_suffix(".txt").write_text(summary, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)


def report(raw, destination, seconds, required, returncode):
    summary = [f"### {destination.stem} in {seconds:.2f} s (exit {returncode})"]
    if not raw.is_file():
        publish_summary(destination, summary + ["CTest stopped without producing a JUnit report."])
        return False
    suite = ET.parse(raw).getroot()
    suite.set("name", destination.stem)
    suite.set("time", f"{seconds:.3f}")
    passed = set()
    skipped = []
    failures = []
    for case in suite.findall("testcase"):
        name = case.attrib["name"]
        output = case.findtext("system-out", "")
        status = "fail" if case.find("failure") is not None else case.get("status")
        # Reconstruct the public result from the minimum CTest fields.
        case[:] = []
        if status == "run":
            passed.add(name)
        elif status in ("disabled", "notrun"):
            reason = "disabled" if status == "disabled" else skip_reason(output)
            ET.SubElement(case, "skipped", message=reason)
            skipped.append(f"- Skipped `{name}` ({reason})")
        else:
            reason = failure_detail(output)
            ET.SubElement(case, "failure", message=reason)
            failures.append(f"- Failed `{name}` ({reason})")

    missing = required - passed
    summary.extend([f"{len(passed)} passed, {len(failures)} failed, {len(skipped)} skipped or disabled",
                    *failures, *skipped])
    if missing:
        summary.append("Required cases without a pass " + ", ".join(sorted(missing)))
    publish_summary(destination, summary)
    ET.ElementTree(suite).write(destination, encoding="utf-8", xml_declaration=True)
    return bool(passed or skipped) and not failures and not missing


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--only", nargs="+")
    selection.add_argument("--require", nargs="+")
    if "--" not in argv or argv[-1] == "--":
        parser.error("supply the CTest or lane command after --")
    split = argv.index("--")
    args = parser.parse_args(argv[:split])
    command = argv[split + 1:]
    required = {"waterwall." + name for name in (args.only or args.require or [])}
    if args.only:
        command.extend(["-R", "^(" + "|".join(map(re.escape, sorted(required))) + ")$"])
    build = Path(__file__).resolve().parents[1] / "build"
    results = build / "ci-results"
    results.mkdir(parents=True, exist_ok=True)
    work = build / "ci-work" / args.name
    work.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    if sys.platform == "linux":
        env["TMPDIR"] = str(work)
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        raw = Path(temporary) / "ctest.xml"
        started = time.monotonic()
        result = subprocess.run(command + ["--no-tests=error", "--output-on-failure", "--output-junit", str(raw)],
                                env=env)
        elapsed = time.monotonic() - started
        ok = report(raw, results / (args.name + ".xml"), elapsed, required, result.returncode)
        return result.returncode or (0 if ok else 1)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
