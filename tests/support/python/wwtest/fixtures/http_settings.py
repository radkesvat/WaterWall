"""HTTP constructor checks through the JSON file loader in a private namespace."""
import json

from .. import require
from ..config import core_config
from ..run_directory import RunDirectory
from ..startup import check_startup


def run_case(binary, kind, port, name, extra, error=None):
    config = {"name": kind.lower() + "-close-drain-config", "nodes": [
        {"name": "listener", "type": "TcpListener", "next": "http",
         "settings": {"address": "127.0.0.1", "port": port}},
        {"name": "http", "type": kind, "next": "sink",
         "settings": {"http-version": "2", "host": "h2.example.test", **extra}},
        {"name": "sink", "type": "BlackHole", "settings": {"mode": "passive"}},
    ]}
    with RunDirectory(f"waterwall-{kind.lower()}-config-{name}-") as root:
        (root / "core.json").write_text(json.dumps(core_config(**{"line-close-timeout-ms": 5000})))
        (root / "config.json").write_text(json.dumps(config))
        output = check_startup([binary], root, f"{kind}/{name}", timeout=8, shutdown_timeout=10, error=error)
        if error is not None:
            require(any(kind in line and error in line and
                        (error != "close-drain-timeout-ms" or "remove" in line.lower())
                        for line in output.splitlines()),
                    f"{kind}/{name}: missing setting-specific refusal")


def check_limits(binary, kind, port):
    # http_settings_unit owns the full type and range table. Exercise each
    # endpoint's parser wiring and NUL evidence through the real file loader.
    drain = "close-drain-timeout-ms"
    limits = {"http2-data-limit": 2**21, "http2-stream-window": 65535, "http2-connection-window": 65535}
    run_case(binary, kind, port, "omitted", {})
    run_case(binary, kind, port, "explicit", limits)
    for value in (30000, None, 0):
        run_case(binary, kind, port, f"removed-timeout-{value}", {drain: value}, drain)
    if kind == "HttpClient":
        run_case(binary, kind, port, "stay-alive-timeout", {"stay-alive": True, drain: 30000}, drain)
    alias = drain + "\0suffix"
    run_case(binary, kind, port, "nul-alias", {alias: 1000}, drain)
    run_case(binary, kind, port, "nul-after-valid", {drain: 1000, alias: 1000}, drain)
    run_case(binary, kind, port, "nul-before-valid", {alias: 1000, drain: 1000}, drain)
    for key, minimum in limits.items():
        run_case(binary, kind, port, key + "-too-small", {key: minimum - 1}, key)
        run_case(binary, kind, port, key + "-alias", {key: minimum, key + "\0suffix": minimum}, key)
